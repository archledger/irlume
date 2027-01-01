// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-request OS authorization for enrollment and recovery management.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use dbus::arg::{PropMap, Variant};
use dbus::channel::Channel;
use dbus::Message;
use irlume_common::{Request, SecretBytes};

use super::{peer_gone, posture, uid_of, Peer};

const ACTION: &str = "org.irlume.enroll";
const AUTHORITY: &str = "org.freedesktop.PolicyKit1";
const OBJECT: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const APPROVAL_BUDGET: Duration = Duration::from_secs(60);
const QUEUE_FRESHNESS: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(100);
pub(super) const REFUSED: &str = "operation requires OS authorization; approve the system dialog or register a terminal agent with pkttyagent; if the action is unavailable, repair the Irlume policy installation";

pub(super) fn required(req: &Request, peer: &Peer) -> bool {
    peer.uid != 0 && approval_operation(req).is_some()
}

// Approval policy is independent of enrollment cache invalidation semantics.
// No wildcard arm, as in `posture`: a new Request variant does not compile
// until whoever adds it says whether a non-root peer needs OS approval for
// it. A wildcard let any new variant, a trust-adding one included, skip the
// approval without a compiler error.
fn approval_operation(req: &Request) -> Option<(&'static str, &'static str)> {
    Some(match req {
        Request::BackendProfileMutation { mutation, .. } => {
            return approval_operation(&mutation.clone().into_legacy_operation())
        }
        Request::DeleteAllFaceData { .. } => (ACTION, "delete all face data for this account"),
        Request::Enroll { reset: true, .. }
        | Request::EnrollOn { reset: true, .. }
        | Request::EnrollSplitOn { reset: true, .. } => (ACTION, "replace enrolled faces"),
        Request::Enroll { .. }
        | Request::EnrollOn { .. }
        | Request::EnrollSplitOn { .. }
        | Request::EnrollmentSession { improve: false, .. } => (ACTION, "enroll a face"),
        // A camera-group addition adds trusted templates on a new camera
        // (ADR-0024 §4): the same enrollment-trust approval class.
        Request::AddCameraGroup { .. }
        | Request::AddCameraGroupOn { .. }
        | Request::AddSplitCameraGroupOn { .. } => (ACTION, "enroll a face on another camera"),
        // Removal deletes that camera's templates and binding together.
        Request::RemoveCameraGroup { .. } => (ACTION, "remove an enrolled camera"),
        Request::RefreshScan { .. } => (ACTION, "add or replace face scans"),
        Request::AddScan { .. } | Request::EnrollmentSession { improve: true, .. } => {
            (ACTION, "add face scans")
        }
        // Either operation can remove the final profile and retire recovery.
        // Authorize before queue admission, without a racy storage preflight.
        Request::DeleteProfile { .. } => (ACTION, "delete a face profile"),
        Request::ForgetRecognizer { .. } => (ACTION, "remove a recognizer's face data"),
        Request::RecoverySetup { .. } => (
            "org.irlume.recovery-manage",
            "set or replace the recovery passphrase",
        ),
        Request::RecoveryForget { .. } => (
            "org.irlume.recovery-manage",
            "erase the recovery passphrase",
        ),
        // Everything else: no per-request OS approval. A variant whose
        // posture is AddsTrust never belongs here; the request catalog walk
        // in main.rs tests fails if one does.
        Request::Authenticate { .. }
        | Request::VerifyTest { .. }
        | Request::Identify
        | Request::SetCameras { .. }
        | Request::SetCamerasIfCurrent { .. }
        | Request::ListProfiles { .. }
        | Request::DeleteScan { .. }
        | Request::RenameProfile { .. }
        | Request::RenameScan { .. }
        | Request::SetRequireEyesOpen { .. }
        | Request::CaptureEarMedian { .. }
        | Request::SetClosureCalibration { .. }
        | Request::SetupIrEmitter { .. }
        | Request::TuneCaptureMode { .. }
        | Request::CaptureModeStatus
        | Request::FaceSensorStatus { .. }
        | Request::LastAttempts { .. }
        | Request::IdentifyFor { .. }
        | Request::PreferencesStatus
        | Request::SettingsStatus
        | Request::BackendStatus
        | Request::SealedStorage
        | Request::TpmReadiness
        | Request::TpmEndorsement
        | Request::SelfTest { .. }
        | Request::ListCameras
        | Request::CameraDiagnostics
        | Request::CameraDiagnosticsWithOptions(_)
        | Request::SupportSnapshot { .. }
        | Request::LiveStatus
        | Request::SupportProbe { .. }
        | Request::TraceSubscribe { .. }
        | Request::Ping
        | Request::Health
        | Request::PositionSample { .. }
        | Request::PositionSession { .. }
        | Request::SealPassword { .. }
        | Request::UnsealPassword { .. }
        | Request::UnsealKeyring { .. }
        | Request::HasSealedPassword { .. }
        | Request::KeyringMetadata { .. }
        | Request::KeyringInfo { .. }
        | Request::ForgetPassword { .. }
        | Request::DisarmKeyring { .. }
        | Request::ReleaseTokenForDisarm { .. }
        | Request::ResealPassword { .. }
        | Request::RecoveryRestore { .. }
        | Request::RecoveryStatus { .. }
        | Request::RetryStatus { .. }
        | Request::RetryReset { .. }
        | Request::ListSplitAuthorizations
        | Request::SplitStatus
        | Request::AddSplitAuthorization { .. }
        | Request::RemoveSplitAuthorization { .. }
        | Request::SelectSplitPair { .. } => return None,
    })
}

// RecoverySetup contains a passphrase. Protect both the retained binding and
// the comparison buffer with exact-size serialization so Vec growth never
// leaves an unwiped copy on the heap; Debug redaction does not affect serde.
fn request_binding(req: &Request) -> Result<SecretBytes, String> {
    let mut bytes = irlume_common::secret_json::to_vec(req).map_err(|_| REFUSED)?;
    Ok(SecretBytes::new(std::mem::take(&mut *bytes)))
}

/// An open proc directory keeps lookups on the original process even if its
/// numeric PID is reused. Every read also checks for exit and UID changes.
pub(super) struct Subject {
    directory: File,
    pid: u32,
    uid: u32,
    start: u64,
}

impl Subject {
    pub(super) fn capture(peer: &Peer) -> Result<Self, String> {
        let pid = u32::try_from(peer.pid)
            .ok()
            .filter(|pid| *pid != 0)
            .ok_or(REFUSED)?;
        i32::try_from(peer.uid).map_err(|_| REFUSED)?;
        let directory = File::open(format!("/proc/{pid}")).map_err(|_| REFUSED)?;
        let mut subject = Self {
            directory,
            pid,
            uid: peer.uid,
            start: 0,
        };
        subject.start = subject.current_start()?;
        subject.validate(peer)?;
        Ok(subject)
    }

    fn read(&self, name: &std::ffi::CStr) -> Result<String, String> {
        // SAFETY: directory is a live owned descriptor; name is a fixed,
        // NUL-terminated relative filename. A successful fd is owned below.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(REFUSED.into());
        }
        // SAFETY: openat returned a fresh descriptor; File takes ownership once.
        let file = unsafe { File::from_raw_fd(fd) };
        let mut text = String::new();
        file.take(16 * 1024)
            .read_to_string(&mut text)
            .map_err(|_| REFUSED)?;
        Ok(text)
    }

    fn current_start(&self) -> Result<u64, String> {
        parse_start(&self.read(c"stat")?).ok_or_else(|| REFUSED.into())
    }

    pub(super) fn validate(&self, peer: &Peer) -> Result<(), String> {
        if peer.pid <= 0
            || peer.pid as u32 != self.pid
            || peer.uid != self.uid
            || self.current_start()? != self.start
            || !uids_match(&self.read(c"status")?, self.uid)
        {
            return Err(REFUSED.into());
        }
        Ok(())
    }
}

fn parse_start(stat: &str) -> Option<u64> {
    // comm can contain spaces and ')' characters. Fields after the LAST ')'
    // start at state (field 3); starttime is field 22.
    let (_, rest) = stat.rsplit_once(')')?;
    let fields: Vec<_> = rest.split_whitespace().collect();
    if matches!(*fields.first()?, "Z" | "X" | "x") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

fn uids_match(status: &str, uid: u32) -> bool {
    let Some(line) = status.lines().find_map(|line| line.strip_prefix("Uid:")) else {
        return false;
    };
    let fields: Vec<_> = line.split_whitespace().collect();
    fields.len() == 4 && fields.iter().all(|field| field.parse::<u32>() == Ok(uid))
}

/// Not Clone or serializable. Only this module can issue a grant, and worker
/// dispatch consumes it before it can invalidate or mutate enrollment state.
pub(super) struct Grant {
    subject: Subject,
    request: SecretBytes,
    approved: Instant,
}

impl Grant {
    pub(super) fn consume(self, req: &Request, peer: &Peer) -> Result<(), String> {
        if self.approved.elapsed() >= QUEUE_FRESHNESS
            || request_binding(req)?.expose() != self.request.expose()
            || posture(req).user.and_then(uid_of) != Some(peer.uid)
        {
            return Err(REFUSED.into());
        }
        self.subject.validate(peer)
    }
}

#[derive(Default)]
struct Pending(Mutex<HashSet<u32>>);
struct Slot<'a> {
    pending: &'a Pending,
    uid: u32,
}
impl Pending {
    fn acquire(&self, uid: u32) -> Result<Slot<'_>, String> {
        let mut pending = self.0.lock().map_err(|_| REFUSED)?;
        if pending.len() >= 8 || !pending.insert(uid) {
            return Err("another Irlume approval is pending; try again after it finishes".into());
        }
        Ok(Slot { pending: self, uid })
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.0.lock() {
            pending.remove(&self.uid);
        }
    }
}

pub(super) fn authorize(
    req: &Request,
    peer: &Peer,
    stream: &UnixStream,
) -> Result<Option<Grant>, String> {
    authorize_using(req, peer, stream, |subject, req, deadline| {
        // Fixed system address, never a client/environment-selected session bus.
        let channel =
            Channel::open_private("unix:path=/run/dbus/system_bus_socket").map_err(|_| REFUSED)?;
        let hello = Message::new_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
        )
        .map_err(|_| REFUSED)?;
        channel
            .send_with_reply_and_block(hello, Duration::from_secs(2))
            .map_err(|_| REFUSED)?;
        check(&channel, subject, req, deadline, || peer_gone(stream))
    })
}

fn authorize_using(
    req: &Request,
    peer: &Peer,
    stream: &UnixStream,
    verify: impl FnOnce(&Subject, &Request, Instant) -> Result<(), String>,
) -> Result<Option<Grant>, String> {
    if !required(req, peer) {
        return Ok(None);
    }
    if posture(req).user.and_then(uid_of) != Some(peer.uid) {
        return Err(REFUSED.into());
    }
    static PENDING: OnceLock<Pending> = OnceLock::new();
    let _slot = PENDING.get_or_init(Pending::default).acquire(peer.uid)?;
    let subject = Subject::capture(peer)?;
    let request = request_binding(req)?;
    let deadline = Instant::now() + APPROVAL_BUDGET;
    verify(&subject, req, deadline)?;
    if peer_gone(stream) || Instant::now() >= deadline {
        return Err(REFUSED.into());
    }
    subject.validate(peer)?;
    Ok(Some(Grant {
        subject,
        request,
        approved: Instant::now(),
    }))
}

// Tests replace only the external approval decision. Subject/request binding,
// pending limits and freshness remain the production implementation.
#[cfg(test)]
pub(super) fn authorize_for_test(
    req: &Request,
    peer: &Peer,
    stream: &UnixStream,
) -> Result<Option<Grant>, String> {
    authorize_using(req, peer, stream, |_, _, _| Ok(()))
}

fn method(name: &str) -> Result<Message, String> {
    // AppArmor checks the message destination, not every name the peer owns.
    // Address the allowed well-known name; check() still pins reply senders to
    // the unique authority owner resolved before this request.
    Message::new_method_call(AUTHORITY, OBJECT, INTERFACE, name).map_err(|_| REFUSED.into())
}

fn approval_message(subject: &Subject, req: &Request) -> Result<Message, String> {
    let mut properties = PropMap::new();
    properties.insert("pid".into(), Variant(Box::new(subject.pid)));
    properties.insert("uid".into(), Variant(Box::new(subject.uid as i32)));
    properties.insert("start-time".into(), Variant(Box::new(subject.start)));
    let mut details = HashMap::<String, String>::new();
    details.insert("user".into(), posture(req).user.ok_or(REFUSED)?.into());
    let (action, operation) = approval_operation(req).ok_or(REFUSED)?;
    details.insert("operation".into(), operation.into());
    details.insert(
        "polkit.message".into(),
        "Authenticate to $(operation) for $(user) in Irlume".into(),
    );
    // One private bus connection per request makes this cancellation ID unique
    // for its caller without exposing a token to the socket client.
    Ok(method("CheckAuthorization")?
        .append3(("unix-process", properties), action, details)
        .append2(1u32, "enrollment"))
}

fn decode(mut reply: Message) -> Result<(), String> {
    reply.as_result().map_err(|_| REFUSED)?;
    let (allowed, _, _): (bool, bool, HashMap<String, String>) =
        reply.read1().map_err(|_| REFUSED)?;
    if allowed {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}

fn authority_owner(channel: &Channel, deadline: Instant) -> Result<String, String> {
    let bus_call = |name, message: Message| -> Result<Message, String> {
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(2));
        if budget.is_zero() {
            return Err(REFUSED.into());
        }
        let mut reply = channel
            .send_with_reply_and_block(message, budget)
            .map_err(|_| REFUSED)?;
        // Only the bus itself can answer name ownership and activation.
        if reply.sender().as_ref().map(|sender| sender.as_ref()) != Some("org.freedesktop.DBus") {
            return Err(format!("{REFUSED} ({name})"));
        }
        reply.as_result().map_err(|_| REFUSED)?;
        Ok(reply)
    };
    let message = |name| {
        Message::new_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            name,
        )
        .map_err(|_| REFUSED)
    };
    let reply =
        bus_call("authority", message("GetNameOwner")?.append1(AUTHORITY)).or_else(|_| {
            bus_call(
                "activation",
                message("StartServiceByName")?.append2(AUTHORITY, 0u32),
            )?;
            bus_call("authority", message("GetNameOwner")?.append1(AUTHORITY))
        })?;
    let owner: String = reply.read1().map_err(|_| REFUSED)?;
    if !owner.starts_with(':') {
        return Err(REFUSED.into());
    }
    Ok(owner)
}

fn check(
    channel: &Channel,
    subject: &Subject,
    req: &Request,
    deadline: Instant,
    mut gone: impl FnMut() -> bool,
) -> Result<(), String> {
    if gone() || Instant::now() >= deadline {
        return Err(REFUSED.into());
    }
    let owner = authority_owner(channel, deadline)?;
    let serial = channel
        .send(approval_message(subject, req)?)
        .map_err(|_| REFUSED)?;
    let outcome = loop {
        if gone() || Instant::now() >= deadline {
            break Err(REFUSED.into());
        }
        if channel.read_write(Some(POLL)).is_err() {
            break Err(REFUSED.into());
        }
        if let Some(reply) = channel.pop_message() {
            if reply.get_reply_serial() == Some(serial)
                && reply.sender().as_ref().map(|sender| sender.as_ref()) == Some(owner.as_str())
            {
                break decode(reply);
            }
        }
    };
    if outcome.is_err() {
        // Best effort, bounded cancellation on the SAME caller connection.
        // If the authority changed owners, its successor may receive this;
        // polkit cancels its authentication session when our private caller disconnects.
        if let Ok(cancel) = method("CancelCheckAuthorization") {
            let _ = channel.send_with_reply_and_block(
                cancel.append1("enrollment"),
                Duration::from_millis(250),
            );
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnrollmentEffect;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    fn peer() -> Peer {
        // SAFETY: these credential getters have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        Peer {
            uid,
            gid,
            pid: std::process::id() as i32,
        }
    }

    fn request(peer: &Peer) -> Request {
        Request::Enroll {
            user: crate::users::name_for_uid(peer.uid).unwrap(),
            profile: None,
            scans: None,
            reset: false,
        }
    }

    #[test]
    fn refresh_approval_discloses_replacement_with_or_without_a_generation() {
        let refresh = Request::RefreshScan {
            user: "tester".into(),
            profile: "Main".into(),
            scans: None,
            report_enrollment: true,
        };
        let bound = refresh.clone().bind_profile_generation([1; 16]);
        assert!(matches!(bound, Request::BackendProfileMutation { .. }));
        for request in [&refresh, &bound] {
            assert_eq!(
                approval_operation(request),
                Some((ACTION, "add or replace face scans"))
            );
        }
    }

    #[test]
    fn enrollment_removal_requires_bound_approval_but_scan_edits_do_not() {
        let _passwd = crate::tests::passwd_lock();
        let caller = peer();
        let user = crate::users::name_for_uid(caller.uid).unwrap();
        let owner = Peer {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };
        let root = Peer {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        for (req, changed, operation) in [
            (
                Request::DeleteProfile {
                    user: user.clone(),
                    profile: "primary".into(),
                },
                Request::DeleteProfile {
                    user: user.clone(),
                    profile: "other".into(),
                },
                "delete a face profile",
            ),
            (
                Request::ForgetRecognizer {
                    user: user.clone(),
                    space: "embed:one".into(),
                },
                Request::ForgetRecognizer {
                    user: user.clone(),
                    space: "embed:two".into(),
                },
                "remove a recognizer's face data",
            ),
        ] {
            assert!(
                required(&req, &owner),
                "removal can retire the recovery envelope"
            );
            assert!(!required(&req, &root), "root retains administration");
            let subject = Subject::capture(&caller).unwrap();
            let message = approval_message(&subject, &req).unwrap();
            type Args = (
                (String, PropMap),
                String,
                HashMap<String, String>,
                u32,
                String,
            );
            let (_, action, details, flags, _): Args = message.read_all().unwrap();
            assert_eq!(action, "org.irlume.enroll");
            assert_eq!(details["operation"], operation);
            assert_eq!(flags, 1);
            let grant = || Grant {
                subject: Subject::capture(&caller).unwrap(),
                request: request_binding(&req).unwrap(),
                approved: Instant::now(),
            };
            grant().consume(&req, &caller).unwrap();
            assert!(grant().consume(&changed, &caller).is_err());
        }
        for req in [
            Request::DeleteScan {
                user: user.clone(),
                profile: "primary".into(),
                scan: "one".into(),
            },
            Request::RenameProfile {
                user,
                profile: "primary".into(),
                new_name: "renamed".into(),
            },
        ] {
            assert!(!required(&req, &owner));
        }
    }

    #[test]
    fn recovery_management_requires_approval_but_restore_and_status_do_not() {
        let owner = Peer {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };
        let root = Peer {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        for req in [
            Request::RecoverySetup {
                user: "alice".into(),
                passphrase: irlume_common::SecretBytes::new(b"synthetic phrase".to_vec()),
            },
            Request::RecoveryForget {
                user: "alice".into(),
            },
        ] {
            assert!(
                required(&req, &owner),
                "same-user recovery management needs approval"
            );
            assert!(!required(&req, &root), "root retains administration");
            assert_eq!(posture(&req).enrollment, EnrollmentEffect::Mutates);
        }
        for req in [
            Request::RecoveryRestore {
                user: "alice".into(),
                passphrase: irlume_common::SecretBytes::new(b"synthetic phrase".to_vec()),
            },
            Request::RecoveryStatus {
                user: "alice".into(),
            },
        ] {
            assert!(!required(&req, &owner));
        }
    }

    #[test]
    fn recovery_approval_has_its_own_action_and_never_sends_the_secret_to_polkit() {
        let peer = peer();
        let subject = Subject::capture(&peer).unwrap();
        for (req, operation) in [
            (
                Request::RecoverySetup {
                    user: "alice".into(),
                    passphrase: irlume_common::SecretBytes::new(b"synthetic phrase".to_vec()),
                },
                "set or replace the recovery passphrase",
            ),
            (
                Request::RecoveryForget {
                    user: "alice".into(),
                },
                "erase the recovery passphrase",
            ),
        ] {
            let message = approval_message(&subject, &req).unwrap();
            type Args = (
                (String, PropMap),
                String,
                HashMap<String, String>,
                u32,
                String,
            );
            let (_, action, details, flags, _): Args = message.read_all().unwrap();
            assert_eq!(action, "org.irlume.recovery-manage");
            assert_eq!(flags, 1);
            assert_eq!(details["user"], "alice");
            assert_eq!(details["operation"], operation);
            assert_eq!(
                details.len(),
                3,
                "only user, operation and prompt may cross this boundary"
            );
        }
    }

    #[test]
    fn recovery_grant_redacts_binding_and_rejects_changed_secret_or_operation() {
        let _passwd = crate::tests::passwd_lock();
        let peer = peer();
        let user = crate::users::name_for_uid(peer.uid).unwrap();
        let req = Request::RecoverySetup {
            user: user.clone(),
            passphrase: irlume_common::SecretBytes::new(b"synthetic phrase".to_vec()),
        };
        let grant = || Grant {
            subject: Subject::capture(&peer).unwrap(),
            request: request_binding(&req).unwrap(),
            approved: Instant::now(),
        };
        assert!(
            !format!("{:?}", grant().request).contains("RecoverySetup"),
            "secret-bearing binding must have redacted Debug"
        );
        grant().consume(&req, &peer).unwrap();
        let changed = Request::RecoverySetup {
            user: user.clone(),
            passphrase: irlume_common::SecretBytes::new(b"different phrase".to_vec()),
        };
        assert!(grant().consume(&changed, &peer).is_err());
        assert!(grant()
            .consume(&Request::RecoveryForget { user }, &peer)
            .is_err());
        let mut expired = grant();
        expired.approved -= Duration::from_secs(16);
        assert!(expired.consume(&req, &peer).is_err());
    }

    #[test]
    fn process_identity_rejects_exit_uid_change_and_malformed_proc_records() {
        let peer = peer();
        let subject = Subject::capture(&peer).unwrap();
        subject.validate(&peer).unwrap();
        let changed = Peer {
            uid: peer.uid + 1,
            gid: peer.gid,
            pid: peer.pid,
        };
        assert!(subject.validate(&changed).is_err());
        assert!(!uids_match("Uid:\t1000 0 1000 1000\n", 1000));
        assert!(!uids_match("Uid:\t1000 1000 1000\n", 1000));
        assert!(!uids_match("Name:\tprocess\n", 1000));
        assert_eq!(
            parse_start("9 (strange ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777"),
            Some(777)
        );
        assert_eq!(
            parse_start("9 (zombie) Z 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777"),
            None
        );
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let child_peer = Peer {
            pid: child.id() as i32,
            uid: peer.uid,
            gid: peer.gid,
        };
        let pinned = Subject::capture(&child_peer).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(pinned.validate(&child_peer).is_err());
    }

    #[test]
    fn grant_is_bound_to_all_request_fields_and_expires_before_use() {
        let _passwd = crate::tests::passwd_lock();
        let peer = peer();
        let req = request(&peer);
        let grant = || Grant {
            subject: Subject::capture(&peer).unwrap(),
            request: request_binding(&req).unwrap(),
            approved: Instant::now(),
        };
        grant().consume(&req, &peer).unwrap();
        let mut changed = req.clone();
        if let Request::Enroll { reset, .. } = &mut changed {
            *reset = true;
        }
        assert!(grant().consume(&changed, &peer).is_err());
        let mut expired = grant();
        expired.approved -= Duration::from_secs(16);
        assert!(expired.consume(&req, &peer).is_err());
        let changed_peer = Peer {
            pid: peer.pid + 1,
            uid: peer.uid,
            gid: peer.gid,
        };
        assert!(grant().consume(&req, &changed_peer).is_err());
    }

    #[test]
    fn guided_approval_names_the_operation_and_binds_the_whole_capture_budget() {
        let _passwd = crate::tests::passwd_lock();
        let peer = peer();
        let user = crate::users::name_for_uid(peer.uid).unwrap();
        for improve in [false, true] {
            let req = Request::EnrollmentSession {
                user: user.clone(),
                profile: Some("Primary".into()),
                scans: 10,
                improve,
                viewfinder: false,
            };
            let subject = Subject::capture(&peer).unwrap();
            let message = approval_message(&subject, &req).unwrap();
            type Args = (
                (String, PropMap),
                String,
                HashMap<String, String>,
                u32,
                String,
            );
            let (_, action, details, flags, _): Args = message.read_all().unwrap();
            assert_eq!(action, ACTION);
            assert_eq!(flags, 1);
            assert_eq!(
                details["operation"],
                if improve {
                    "add face scans"
                } else {
                    "enroll a face"
                }
            );
            let grant = || Grant {
                subject: Subject::capture(&peer).unwrap(),
                request: request_binding(&req).unwrap(),
                approved: Instant::now(),
            };
            grant().consume(&req, &peer).unwrap();
            for changed in [
                Request::EnrollmentSession {
                    user: user.clone(),
                    profile: Some("Primary".into()),
                    scans: 11,
                    improve,
                    viewfinder: false,
                },
                Request::EnrollmentSession {
                    user: user.clone(),
                    profile: Some("Other".into()),
                    scans: 10,
                    improve,
                    viewfinder: false,
                },
                Request::EnrollmentSession {
                    user: user.clone(),
                    profile: Some("Primary".into()),
                    scans: 10,
                    improve: !improve,
                    viewfinder: false,
                },
                Request::EnrollmentSession {
                    user: "different-account".into(),
                    profile: Some("Primary".into()),
                    scans: 10,
                    improve,
                    viewfinder: false,
                },
            ] {
                assert!(grant().consume(&changed, &peer).is_err());
            }
        }
    }

    #[test]
    fn operation_choice_approval_binds_endpoints_and_displayed_incarnation() {
        let _passwd = crate::tests::passwd_lock();
        let peer = peer();
        let user = crate::users::name_for_uid(peer.uid).unwrap();
        let pair = irlume_common::live_camera::EnrollmentCameraChoice {
            rgb: "/dev/fixture-rgb".into(),
            ir: "/dev/fixture-ir".into(),
            expected: irlume_common::live_camera::CameraSelection {
                supervisor_id: "11111111111111111111111111111111".into(),
                candidate: irlume_common::live_camera::CameraCandidate {
                    instance_id: "22222222222222222222222222222222".into(),
                    generation: 1,
                    endpoint_paths: vec!["/dev/fixture-rgb".into(), "/dev/fixture-ir".into()],
                },
            },
        };
        for req in [
            Request::EnrollOn {
                user: user.clone(),
                profile: None,
                scans: Some(1),
                reset: false,
                pair: Box::new(pair.clone()),
            },
            Request::AddCameraGroupOn {
                user: user.clone(),
                profile: None,
                scans: Some(1),
                pair: Box::new(pair.clone()),
            },
        ] {
            let grant = || Grant {
                subject: Subject::capture(&peer).unwrap(),
                request: request_binding(&req).unwrap(),
                approved: Instant::now(),
            };
            grant().consume(&req, &peer).unwrap();
            for change in 0..4 {
                let mut changed = req.clone();
                let pair = match &mut changed {
                    Request::EnrollOn { pair, .. } | Request::AddCameraGroupOn { pair, .. } => pair,
                    _ => unreachable!(),
                };
                match change {
                    0 => std::mem::swap(&mut pair.rgb, &mut pair.ir),
                    1 => pair.expected.supervisor_id = "33333333333333333333333333333333".into(),
                    2 => pair.expected.candidate.generation += 1,
                    _ => {
                        pair.expected.candidate.instance_id =
                            "44444444444444444444444444444444".into()
                    }
                }
                assert!(
                    grant().consume(&changed, &peer).is_err(),
                    "altered operation choice reused approval"
                );
            }
        }
    }

    #[test]
    fn split_choice_approval_consumes_only_the_complete_original_request() {
        let _passwd = crate::tests::passwd_lock();
        let caller = peer();
        let user = crate::users::name_for_uid(caller.uid).unwrap();
        let choice = serde_json::json!({
            "expected": {
                "supervisor_id": "11".repeat(16), "revision": 7,
                "rgb": {"instance_id": "22".repeat(16), "generation": 3, "endpoint": "0123456789abcdef"},
                "ir": {"instance_id": "33".repeat(16), "generation": 4, "endpoint": "fedcba9876543210"}
            },
            "authorization": {"generation": 5, "token": "ab".repeat(32)}
        });
        for variant in ["EnrollSplitOn", "AddSplitCameraGroupOn"] {
            let mut payload =
                serde_json::json!({"user": user, "profile": "Face", "scans": 2, "pair": choice});
            if variant == "EnrollSplitOn" {
                payload["reset"] = serde_json::json!(true);
            }
            let original: Request =
                serde_json::from_value(serde_json::json!({variant: payload.clone()})).unwrap();
            assert!(required(
                &original,
                &Peer {
                    uid: 1000,
                    ..caller.clone()
                }
            ));
            assert!(!required(
                &original,
                &Peer {
                    uid: 0,
                    ..caller.clone()
                }
            ));
            let grant = || Grant {
                subject: Subject::capture(&caller).unwrap(),
                request: request_binding(&original).unwrap(),
                approved: Instant::now(),
            };
            grant().consume(&original, &caller).unwrap();
            let mut mutations = vec![
                ("/user", serde_json::json!("different-owner")),
                ("/profile", serde_json::json!("Different")),
                ("/scans", serde_json::json!(3)),
                (
                    "/pair/expected/supervisor_id",
                    serde_json::json!("44".repeat(16)),
                ),
                ("/pair/expected/revision", serde_json::json!(8)),
                (
                    "/pair/expected/rgb/instance_id",
                    serde_json::json!("55".repeat(16)),
                ),
                (
                    "/pair/expected/ir/instance_id",
                    serde_json::json!("66".repeat(16)),
                ),
                ("/pair/expected/rgb/generation", serde_json::json!(6)),
                ("/pair/expected/ir/generation", serde_json::json!(7)),
                (
                    "/pair/expected/rgb/endpoint",
                    serde_json::json!("different-rgb"),
                ),
                (
                    "/pair/expected/ir/endpoint",
                    serde_json::json!("different-ir"),
                ),
                ("/pair/authorization/generation", serde_json::json!(6)),
                (
                    "/pair/authorization/token",
                    serde_json::json!("cd".repeat(32)),
                ),
            ];
            if variant == "EnrollSplitOn" {
                mutations.push(("/reset", serde_json::json!(false)));
            }
            for (field, value) in mutations {
                let mut changed = payload.clone();
                *changed.pointer_mut(field).unwrap() = value;
                let changed: Request =
                    serde_json::from_value(serde_json::json!({variant: changed})).unwrap();
                assert!(
                    grant().consume(&changed, &caller).is_err(),
                    "{variant} {field} reused approval"
                );
            }
            let mut expired = grant();
            expired.approved = Instant::now() - QUEUE_FRESHNESS;
            assert!(expired.consume(&original, &caller).is_err());
            let other = if variant == "EnrollSplitOn" {
                "AddSplitCameraGroupOn"
            } else {
                "EnrollSplitOn"
            };
            let mut other_payload = payload.clone();
            other_payload.as_object_mut().unwrap().remove("reset");
            let changed: Request =
                serde_json::from_value(serde_json::json!({other: other_payload})).unwrap();
            assert!(
                grant().consume(&changed, &caller).is_err(),
                "variant changed under approval"
            );
        }
    }

    #[test]
    fn pending_approvals_are_bounded_and_released_on_drop() {
        let pending = Pending::default();
        let first = pending.acquire(1).unwrap();
        assert!(pending.acquire(1).is_err());
        let rest: Vec<_> = (2..=8).map(|uid| pending.acquire(uid).unwrap()).collect();
        assert!(pending.acquire(9).is_err());
        drop(first);
        let replacement = pending.acquire(9).unwrap();
        drop(rest);
        drop(replacement);
        assert!(pending.acquire(1).is_ok());
    }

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
            .unwrap();
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        (Bus(child), address.trim().into())
    }

    #[test]
    fn polkit_messages_match_shipped_apparmor_destinations() {
        let subject = Subject::capture(&peer()).unwrap();
        let req = Request::Enroll {
            user: "alice".into(),
            profile: None,
            scans: None,
            reset: false,
        };
        for message in [
            approval_message(&subject, &req).unwrap(),
            method("CancelCheckAuthorization").unwrap(),
        ] {
            assert_eq!(message.destination().as_deref(), Some(AUTHORITY));
            assert_eq!(message.path().as_deref(), Some(OBJECT));
            assert_eq!(message.interface().as_deref(), Some(INTERFACE));
        }
        for profile in [
            include_str!("../../../packaging/apparmor/usr.bin.irlumed"),
            include_str!("../../../packaging/apparmor/usr.local.bin.irlumed"),
        ] {
            let compact: String = profile.split_whitespace().collect();
            assert!(compact.contains(&format!(
                "dbus(send)bus=systempath={OBJECT}interface={INTERFACE}\
                 member={{CheckAuthorization,CancelCheckAuthorization}}peer=(name={AUTHORITY}),"
            )));
        }
    }

    #[test]
    fn real_dbus_exchange_checks_subject_action_denial_and_cancellation() {
        let _passwd = crate::tests::passwd_lock();
        for (mode, kind) in [
            "allow",
            "deny",
            "malformed",
            "cancel",
            "forged",
            "wrong-serial",
            "handoff",
        ]
        .into_iter()
        .flat_map(|mode| ["enroll", "recovery", "profile", "recognizer"].map(|kind| (mode, kind)))
        {
            let (_bus, address) = bus();
            let server = dbus::blocking::Connection::new_address(&address).unwrap();
            server.request_name(AUTHORITY, false, true, false).unwrap();
            let client = dbus::blocking::Connection::new_address(&address).unwrap();
            let peer = peer();
            let user = crate::users::name_for_uid(peer.uid).unwrap();
            let (req, expected_action, expected_operation) = match kind {
                "recovery" => (
                    Request::RecoverySetup {
                        user,
                        passphrase: SecretBytes::new(b"synthetic phrase".to_vec()),
                    },
                    "org.irlume.recovery-manage",
                    "set or replace the recovery passphrase",
                ),
                "profile" => (
                    Request::DeleteProfile {
                        user,
                        profile: "primary".into(),
                    },
                    "org.irlume.enroll",
                    "delete a face profile",
                ),
                "recognizer" => (
                    Request::ForgetRecognizer {
                        user,
                        space: "embed:synthetic".into(),
                    },
                    "org.irlume.enroll",
                    "remove a recognizer's face data",
                ),
                "enroll" => (request(&peer), "org.irlume.enroll", "enroll a face"),
                _ => unreachable!(),
            };
            let subject = Subject::capture(&peer).unwrap();
            let expected = (subject.pid, subject.uid, subject.start);
            let expected_user = posture(&req).user.unwrap().to_owned();
            let intruder = dbus::blocking::Connection::new_address(&address).unwrap();
            let worker = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut checked = false;
                let mut caller = None;
                while Instant::now() < deadline {
                    let receiver = if mode == "handoff" && checked {
                        &intruder
                    } else {
                        &server
                    };
                    receiver
                        .channel()
                        .read_write(Some(Duration::from_millis(10)))
                        .unwrap();
                    let Some(message) = receiver.channel().pop_message() else {
                        continue;
                    };
                    if message.member().as_ref().map(|m| m.as_ref()) == Some("CheckAuthorization") {
                        assert_eq!(message.destination().as_deref(), Some(AUTHORITY));
                        type Args = (
                            (String, PropMap),
                            String,
                            HashMap<String, String>,
                            u32,
                            String,
                        );
                        let (subject, action, details, flags, cancellation): Args =
                            message.read_all().unwrap();
                        assert_eq!(action, expected_action);
                        assert_eq!(flags, 1);
                        assert_eq!(subject.0, "unix-process");
                        assert_eq!(subject.1["pid"].0.as_u64(), Some(u64::from(expected.0)));
                        assert_eq!(subject.1["uid"].0.as_i64(), Some(i64::from(expected.1)));
                        assert_eq!(subject.1["start-time"].0.as_u64(), Some(expected.2));
                        assert_eq!(details["user"], expected_user);
                        assert_eq!(details["operation"], expected_operation);
                        assert_eq!(details.len(), 3);
                        assert_eq!(cancellation, "enrollment");
                        caller = message.sender().map(|sender| sender.to_string());
                        checked = true;
                        if mode == "handoff" {
                            server.release_name(AUTHORITY).unwrap();
                            intruder
                                .request_name(AUTHORITY, false, true, false)
                                .unwrap();
                        }
                        if matches!(mode, "forged" | "wrong-serial" | "handoff") {
                            let forger = if mode == "wrong-serial" {
                                &server
                            } else {
                                &intruder
                            };
                            let mut wrong_call = message.duplicate().unwrap();
                            wrong_call.set_serial(if mode == "wrong-serial" {
                                message.get_serial().unwrap().checked_add(1).unwrap()
                            } else {
                                message.get_serial().unwrap()
                            });
                            forger
                                .channel()
                                .send(wrong_call.method_return().append1((
                                    true,
                                    false,
                                    HashMap::<String, String>::new(),
                                )))
                                .unwrap();
                            // A bus round trip on the same connection ensures
                            // the forged reply is queued before the real denial.
                            let barrier = Message::new_method_call(
                                "org.freedesktop.DBus",
                                "/org/freedesktop/DBus",
                                "org.freedesktop.DBus",
                                "GetId",
                            )
                            .unwrap();
                            forger
                                .channel()
                                .send_with_reply_and_block(barrier, Duration::from_secs(1))
                                .unwrap();
                        }
                        if matches!(mode, "cancel" | "handoff") {
                            continue;
                        }
                        let reply = if mode == "malformed" {
                            message.method_return().append1(true)
                        } else {
                            message.method_return().append1((
                                mode == "allow",
                                false,
                                HashMap::<String, String>::new(),
                            ))
                        };
                        server.channel().send(reply).unwrap();
                        server
                            .channel()
                            .read_write(Some(Duration::from_millis(10)))
                            .unwrap();
                        if mode == "allow" {
                            return;
                        }
                    } else if message.member().as_ref().map(|m| m.as_ref())
                        == Some("CancelCheckAuthorization")
                    {
                        assert!(checked);
                        assert_eq!(message.destination().as_deref(), Some(AUTHORITY));
                        assert_eq!(message.sender().as_deref(), caller.as_deref());
                        assert_eq!(message.read1::<String>().unwrap(), "enrollment");
                        receiver.channel().send(message.method_return()).unwrap();
                        receiver
                            .channel()
                            .read_write(Some(Duration::from_millis(10)))
                            .unwrap();
                        return;
                    }
                }
                panic!("authorization exchange did not finish: {mode}");
            });
            let started = Instant::now();
            let result = check(
                client.channel(),
                &subject,
                &req,
                started + Duration::from_secs(2),
                || mode == "cancel" && started.elapsed() > Duration::from_millis(100),
            );
            worker.join().unwrap();
            assert_eq!(result.is_ok(), mode == "allow", "{mode}");
        }
    }
}
