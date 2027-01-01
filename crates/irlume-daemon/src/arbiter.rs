// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Who gets the camera next.
//!
//! The daemon serves requests from one worker that owns the [`Engine`], because
//! two threads driving V4L2 and ONNX over one device is not something to attempt
//! on an authentication path. That single worker is also the problem: before
//! this module, a local account running a legitimate self-enrollment held it for
//! as long as the enrollment took, and a lock-screen unlock arriving meanwhile
//! waited in the kernel accept backlog where the daemon could not even see it.
//!
//! So connections are now read and parsed off the worker, and what they parse
//! into is queued here. Two rules do the work:
//!
//! * **Authentication goes first.** A queued or running authentication is what
//!   makes every other camera request wait.
//! * **Non-authentication camera work is refused, not queued,** while
//!   authentication is pending, and each unprivileged uid may hold at most one
//!   camera slot. Refusing beats queueing: a preview client that is told to come
//!   back has lost a frame, while one that is queued behind an enrollment holds
//!   a slot the login path may want. The refusal does not say an
//!   authentication is why: the daemon gives an account other than root the
//!   same one while another account's work is pending, work its live status
//!   shows only as unknown (ADR-0030 §5), so being refused tells it no more.
//!
//! What this deliberately does not do is preempt by force. An operation already
//! running is ASKED to stop, through [`CancelToken`], and it answers at its own
//! next safe boundary, including between driver calls during IR preflight.
//! Nothing here unwinds a thread, closes a device out from under a capture, or
//! interrupts an ONNX session.
//!
//! [`Engine`]: irlume_auth::Engine

use irlume_common::Request;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// What a request costs and how much it may delay a login.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// The login path: face authentication, and the credential release that
    /// follows it. Never refused, always served before other camera work.
    Auth,
    /// Opens the camera without being an authentication: the framing guide,
    /// 1:N identify, enrollment, emitter setup, self-tests.
    Camera,
    /// Touches no camera: settings writes, seals, deletions, renames. These
    /// stay on the worker so every mutation of shared state stays serialized
    /// against captures and against each other.
    Plain,
    /// Status that can be answered on the CONNECTION THREAD without touching
    /// the camera, the engine, the TPM, or any shared mutable state: pure
    /// path checks, the published engine bits, and the worker-published
    /// enrollment summary. This class exists because `ListProfiles` is a TPM
    /// unseal that measured 10.8 seconds on a slow TPM, and queued behind
    /// the worker it made a concurrently arriving authentication wait that
    /// long (#212). Membership is strict on purpose: the physical TPM
    /// executes one command at a time (tpmrm queues, it does not
    /// parallelize), so ANY TPM-touching request serves from the worker,
    /// and a status answer that would need the TPM (an unpublished summary)
    /// falls through to the worker queue instead.
    Status,
}

/// Classify a request by what it does to the camera, not by who sent it.
///
/// `Authenticate` is the login path. The unseal operations are the credential
/// release that a successful authentication leads to, and delaying them behind a
/// preview would leave a user logged in with a locked keyring, so they share the
/// priority rather than competing with it.
///
/// Exhaustive with NO wildcard arm on purpose (#351). This is the same shape
/// the posture table took for #344, and it is kept separate from that table so
/// neither has to answer both "who may do this" and "what does this cost the
/// camera". The wildcard this replaced classified seventeen variants as
/// `Plain` without anyone deciding that, and a variant added tomorrow would
/// have joined them silently: a camera-touching one would not have been refused
/// while an authentication was pending nor charged the per-uid camera slot, so
/// it could hold the worker while a lock screen waited. That is availability on
/// the login path, and no test could have seen it, because both tests over this
/// function are hand-picked sample lists, not enumerations.
pub fn classify(req: &Request) -> Class {
    use Request::*;
    match req {
        BackendProfileMutation { mutation, .. } => classify(&mutation.clone().into_legacy_operation()),
        DeleteAllFaceData { .. } => Class::Plain,
        Authenticate { .. } | UnsealPassword { .. } | UnsealKeyring { .. } => Class::Auth,
        // Answerable from memory and path checks alone. ListProfiles is
        // here because its ANSWER comes from the worker-published summary
        // cache; a cache miss falls through to the worker queue, where the
        // real load (a TPM unseal that may also re-seal the template key)
        // stays serialized. KeyringInfo is NOT here: its PCR diagnosis is a
        // TPM command, and the TPM executes one command at a time, so it
        // serves from the worker with the other TPM users.
        Ping
        | Health
        | PreferencesStatus
        | SettingsStatus
        | BackendStatus
        | SealedStorage
        | LastAttempts { .. }
        | FaceSensorStatus { user: None }
        | HasSealedPassword { .. }
        | KeyringMetadata { .. }
        | RecoveryStatus { .. }
        | RetryStatus { .. }
        | RetryReset { .. } // connection-only operation; never a camera job
        | ListProfiles { .. }
        | SupportSnapshot { .. }
        | LiveStatus
        // Served directly by its connection thread before this classification
        // is consulted; Status documents that it never belongs to the camera
        // worker if a caller reaches this seam independently.
        | TraceSubscribe { .. }
        | ListSplitAuthorizations
        | SplitStatus => Class::Status,
        PositionSample { .. }
        | PositionSession { .. }
        | Identify
        // The account-scoped recognition test captures like Identify.
        | IdentifyFor { .. }
        // Tier-aware verification self-test stays off the PAM priority queue
        // (ADR-0046): refused while PAM auth is pending, capped to one slot per
        // non-root uid, and never preempting login or screen unlock.
        | VerifyTest { .. }
        | Enroll { .. }
        | EnrollOn { .. }
        | EnrollSplitOn { .. }
        | EnrollmentSession { .. }
        | AddScan { .. }
        | RefreshScan { .. }
        // An added camera group is an attended capture on the live pair
        // (ADR-0024 §4): same camera class as enrollment.
        | AddCameraGroup { .. }
        | AddCameraGroupOn { .. }
        | AddSplitCameraGroupOn { .. }
        | SetupIrEmitter { .. }
        | TuneCaptureMode { .. }
        | CaptureModeStatus
        | SelfTest { .. }
        | CameraDiagnostics
        | CameraDiagnosticsWithOptions(_)
        | SupportProbe { .. }
        // Enumeration OPENS every node, so it belongs to the camera class
        // even though it captures nothing (#187).
        | ListCameras => Class::Camera,

        // ---- Plain from here down. Everything below reaches the worker and
        // nothing below opens a camera node; that was checked arm by arm when
        // this table replaced the wildcard, not assumed from the name.

        // Storage and settings writes. No camera and no TPM, but they mutate
        // shared state, so they stay on the worker where mutations serialize
        // against captures and against each other.
        //
        // SetCameras is the surprising member: it is named for the camera and
        // still opens nothing. It assigns two device strings and reads sysfs
        // identity plus a path existence check, which is why it is a write and
        // not a capture.
        SetCameras { .. }
        | SetCamerasIfCurrent { .. }
        | AddSplitAuthorization { .. }
        | RemoveSplitAuthorization { .. }
        | SelectSplitPair { .. }
        | DeleteProfile { .. }
        | DeleteScan { .. }
        | ForgetRecognizer { .. }
        | RenameProfile { .. }
        | RenameScan { .. }
        | SetRequireEyesOpen { .. }
        // A group removal rewrites only the secondary store: a storage
        // write, never a capture (ADR-0024 §4.2).
        | RemoveCameraGroup { .. }
        // Retired calibration requests keep their privilege gates and worker
        // ordering, but the tombstones open no camera and write no storage.
        | CaptureEarMedian { .. }
        | SetClosureCalibration { .. } => Class::Plain,

        // TPM work. These are Plain rather than Status for the reason
        // `Class::Status` gives: the TPM executes one command at a time, so
        // anything that issues one serves from the worker with the other TPM
        // users instead of racing them from a connection thread.
        FaceSensorStatus { user: Some(_) }
        | SealPassword { .. }
        | TpmReadiness
        | TpmEndorsement
        | KeyringInfo { .. }
        | ForgetPassword { .. }
        | DisarmKeyring { .. }
        | ReleaseTokenForDisarm { .. }
        | RecoverySetup { .. }
        | RecoveryRestore { .. }
        | RecoveryForget { .. } => Class::Plain,

        // ResealPassword is the one row here that had a decision hiding in it,
        // and the wildcard is why nobody had to write the decision down.
        //
        // It is fired from the login SESSION phase, after authentication has
        // already succeeded, so an argument exists for giving it Auth priority:
        // as Plain it queues behind camera work that is already in flight, and
        // a session open can wait on an enrollment.
        //
        // It stays Plain anyway. Auth is not merely a priority, it is a
        // cancellation: submitting one asks the running capture loop to stop
        // and marks an authentication in flight, which refuses other camera
        // work. Opportunistic self-healing must not cancel a user's enrollment,
        // and the re-seal is exactly that: if it loses the race it is retried
        // on the next password login rather than lost.
        ResealPassword { .. } => Class::Plain,
    }
}

/// Why a request was turned away, in words a client can show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// An authentication is queued or running, so the camera belongs to it.
    /// The daemon also gives this refusal to an account other than root
    /// while another account's work, or work for an account that did not
    /// resolve, is queued or running: that account's live status shows the
    /// work as unknown, and one refusal for both says nothing more.
    Busy,
    /// This uid already has a camera or auth operation queued or running.
    AlreadyHoldsSlot,
    /// This uid already has a non-camera (`Plain` or `Status`) request queued or running.
    AlreadyHoldsPlainSlot,
    /// The arbiter is closed: the worker has drained and exited, so a queued
    /// job would never be taken. Unreachable while the accept loop lives
    /// (close() runs after it ends), but the doc above promises a refusal is
    /// the only way a submit is not served, and without this arm a post-close
    /// submit reported Ok and its caller waited out the full 300s reply
    /// timeout instead of getting an answer.
    ShuttingDown,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Busy => "camera busy: other work is in progress; retry in a moment",
            Refusal::AlreadyHoldsSlot => {
                "camera busy: this account already has a camera operation in flight"
            }
            Refusal::AlreadyHoldsPlainSlot => {
                "daemon busy: this account already has a request in flight; retry in a moment"
            }
            Refusal::ShuttingDown => "the daemon is shutting down; retry after it restarts",
        }
    }
}

/// A cooperative stop signal for long camera loops.
///
/// Enrollment yields between captures and between driver calls in IR preflight.
/// A scheduling yield is separate from the current client leaving:
/// queued authentication must not interrupt running authentication, while a
/// departed client's own request must stop. Neither interrupts a capture inside
/// V4L2 or an inference session, or fires while a profile is half-written.
#[derive(Clone, Default)]
pub struct CancelToken(Arc<StopRequests>);

#[derive(Default)]
struct StopRequests {
    yield_requested: AtomicBool,
    cancel_requested: AtomicBool,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the running long operation to stop at its next safe boundary.
    pub fn request_stop(&self) {
        self.0.yield_requested.store(true, Ordering::SeqCst);
    }

    /// The current client has left. Unlike scheduling preemption, this also
    /// stops authentication. The caller must hold that job's ownership guard.
    pub fn request_cancel(&self) {
        self.0.cancel_requested.store(true, Ordering::SeqCst);
    }

    pub fn cancel_requested(&self) -> bool {
        self.0.cancel_requested.load(Ordering::SeqCst)
    }

    /// True once a stop has been asked for.
    pub fn stop_requested(&self) -> bool {
        self.0.yield_requested.load(Ordering::SeqCst) || self.cancel_requested()
    }

    /// Clear the signal before the worker starts its next operation, so the one
    /// that yielded does not hand its cancellation to the one that follows.
    pub fn reset(&self) {
        self.0.yield_requested.store(false, Ordering::SeqCst);
        self.0.cancel_requested.store(false, Ordering::SeqCst);
    }
}

/// Camera work the daemon starts itself, with no client: the background role
/// classification (ADR-0029 §1). It runs on the worker like any camera
/// request and is given the arbiter's stop signal, so a waiting
/// authentication can take the camera back between nodes.
pub type BackgroundTask = Box<dyn FnOnce(&CancelToken) + Send>;

/// What the worker takes next: a queued request, or the daemon's own camera
/// work.
pub enum Work<T> {
    Job(Job<T>),
    Background(BackgroundTask),
}

/// One queued unit of work: what to run, and who asked.
pub struct Job<T> {
    pub class: Class,
    pub uid: u32,
    pub payload: T,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ActiveWork {
    Idle,
    Job { class: Class, uid: u32 },
    Background,
    Rebuilding,
}

fn release_slot(slots: &mut Vec<u32>, uid: u32) {
    if let Some(index) = slots.iter().position(|&u| u == uid) {
        slots.swap_remove(index);
    }
}

fn pop_prioritizing_root<T>(queue: &mut VecDeque<Job<T>>) -> Option<Job<T>> {
    if let Some(index) = queue.iter().position(|job| job.uid == 0) {
        queue.remove(index)
    } else {
        queue.pop_front()
    }
}

fn can_preempt(
    active: ActiveWork,
    requester_uid: u32,
    holds_active_seat: impl Fn(u32) -> bool,
) -> bool {
    if matches!(active, ActiveWork::Idle | ActiveWork::Rebuilding) {
        return false;
    }
    if requester_uid == 0 {
        return true;
    }
    match active {
        ActiveWork::Idle | ActiveWork::Rebuilding => false,
        ActiveWork::Background => true,
        ActiveWork::Job { class, uid } => {
            if class == Class::Auth {
                return false;
            }
            if uid == requester_uid {
                return true;
            }
            class == Class::Camera
                && uid != 0
                && holds_active_seat(requester_uid)
                && !holds_active_seat(uid)
        }
    }
}

struct Inner<T> {
    auth: VecDeque<Job<T>>,
    other: VecDeque<Job<T>>,
    /// The daemon's own camera work, taken after every queued request.
    background: VecDeque<BackgroundTask>,
    /// Non-root uids with a camera job queued or running (capped at 1 per uid).
    /// Root is never tracked: the greeter and PAM run as root, and holding
    /// them to one operation would be a denial of the login path rather than a
    /// fairness rule.
    camera_slots: Vec<u32>,
    /// Non-root uids with an auth job queued or running (capped at 1 per uid).
    auth_slots: Vec<u32>,
    /// Non-root uids with a plain/status job queued or running (capped at 1 per uid).
    plain_slots: Vec<u32>,
    /// What the worker is currently executing (used for preemption ownership
    /// boundaries and auth-pending checks).
    active: ActiveWork,
    closed: bool,
}

impl<T> Inner<T> {
    fn auth_pending(&self) -> bool {
        matches!(
            self.active,
            ActiveWork::Job {
                class: Class::Auth,
                ..
            }
        ) || !self.auth.is_empty()
    }

    fn auth_held_by_other(&self, uid: u32) -> bool {
        let active_other = matches!(
            self.active,
            ActiveWork::Job {
                class: Class::Auth,
                uid: active_uid,
            } if active_uid != uid
        );
        active_other || self.auth.iter().any(|job| job.uid != uid)
    }
}

/// The queue itself: submission decides admission, the worker takes what is next.
pub struct Arbiter<T> {
    inner: Mutex<Inner<T>>,
    ready: Condvar,
    closed_cv: Condvar,
    cancel: CancelToken,
}

impl<T> Default for Arbiter<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Arbiter<T> {
    pub fn new() -> Self {
        Arbiter {
            inner: Mutex::new(Inner {
                auth: VecDeque::new(),
                other: VecDeque::new(),
                background: VecDeque::new(),
                camera_slots: Vec::new(),
                auth_slots: Vec::new(),
                plain_slots: Vec::new(),
                active: ActiveWork::Idle,
                closed: false,
            }),
            ready: Condvar::new(),
            closed_cv: Condvar::new(),
            cancel: CancelToken::new(),
        }
    }

    /// The signal long operations poll. Shared, so an authentication arriving on
    /// any connection reaches an enrolment already in flight.
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }

    /// Offer a request to the queue.
    ///
    /// `Err(refusal)` means the caller should answer the client immediately; the
    /// job was not queued and holds nothing.
    #[cfg(test)]
    pub fn submit(&self, class: Class, uid: u32, payload: T) -> Result<(), Refusal> {
        self.submit_checked(class, uid, payload)
            .map_err(|(refusal, _)| refusal)
    }

    /// Offer a request to the queue, additionally reporting whether a
    /// `Refusal::Busy` was caused by another account holding an authentication
    /// slot so innocent peers are not penalized in the accept-loop throttle.
    #[cfg(test)]
    pub(crate) fn submit_checked(
        &self,
        class: Class,
        uid: u32,
        payload: T,
    ) -> Result<(), (Refusal, bool)> {
        self.submit_checked_with_seat(class, uid, payload, |_| true)
    }

    /// Offer a request to the queue, using `holds_active_seat` to determine
    /// whether an active-seat non-root `Class::Auth` may preempt another
    /// non-root account's off-seat `Class::Camera` operation.
    pub(crate) fn submit_checked_with_seat(
        &self,
        class: Class,
        uid: u32,
        payload: T,
        holds_active_seat: impl Fn(u32) -> bool,
    ) -> Result<(), (Refusal, bool)> {
        let mut inner = self.lock();
        if inner.closed {
            return Err((Refusal::ShuttingDown, false));
        }
        match class {
            Class::Auth => {
                if uid != 0 && inner.auth_slots.contains(&uid) {
                    return Err((Refusal::AlreadyHoldsSlot, false));
                }
                if uid != 0 {
                    inner.auth_slots.push(uid);
                }
                // Any admitted authentication (including non-root lock screens)
                // may preempt daemon background camera classification. Root may
                // preempt any active work; a non-root peer may yield its own
                // non-auth job, or preempt another non-root account's active
                // camera job when the requester holds an active local seat and
                // the camera owner no longer does.
                if can_preempt(inner.active, uid, holds_active_seat) {
                    self.cancel.request_stop();
                }
                inner.auth.push_back(Job {
                    class,
                    uid,
                    payload,
                });
            }
            Class::Camera => {
                if inner.auth_pending() {
                    return Err((Refusal::Busy, inner.auth_held_by_other(uid)));
                }
                if matches!(inner.active, ActiveWork::Rebuilding) {
                    return Err((Refusal::Busy, true));
                }
                if uid != 0 && inner.camera_slots.contains(&uid) {
                    return Err((Refusal::AlreadyHoldsSlot, false));
                }
                if uid != 0 {
                    inner.camera_slots.push(uid);
                }
                inner.other.push_back(Job {
                    class,
                    uid,
                    payload,
                });
            }
            // Status hits answer on the connection thread; `ListProfiles`
            // cache misses fall through to the worker as `Class::Status` and
            // share `Class::Plain` queueing and per-uid slot limits so non-root
            // peers cannot flood the worker behind slow TPM/storage operations.
            Class::Plain | Class::Status => {
                if uid != 0 && inner.plain_slots.contains(&uid) {
                    return Err((Refusal::AlreadyHoldsPlainSlot, false));
                }
                if uid != 0 {
                    inner.plain_slots.push(uid);
                }
                inner.other.push_back(Job {
                    class,
                    uid,
                    payload,
                });
            }
        }
        self.ready.notify_one();
        Ok(())
    }

    /// Removal competes with the worker's pop under the same lock. A withdrawn
    /// job never owned the worker, so do not call `finish` or reset its token;
    /// release any per-uid auth slot acquired at submit time.
    pub(super) fn withdraw_auth(&self, matches: impl Fn(&T) -> bool) -> Option<T> {
        let mut inner = self.lock();
        let index = inner.auth.iter().position(|job| matches(&job.payload))?;
        let job = inner.auth.remove(index)?;
        if job.uid != 0 {
            release_slot(&mut inner.auth_slots, job.uid);
        }
        Some(job.payload)
    }

    /// Withdraw a queued `Class::Camera` job before the worker pops it, freeing
    /// the non-root per-uid camera slot acquired at submit time.
    pub(super) fn withdraw_camera(&self, matches: impl Fn(&T) -> bool) -> Option<T> {
        let mut inner = self.lock();
        let index = inner
            .other
            .iter()
            .position(|job| job.class == Class::Camera && matches(&job.payload))?;
        let job = inner.other.remove(index)?;
        if job.uid != 0 {
            release_slot(&mut inner.camera_slots, job.uid);
        }
        Some(job.payload)
    }

    /// Withdraw a queued `Class::Plain` (or `Class::Status`) job before the
    /// worker pops it, freeing the non-root per-uid plain slot acquired at
    /// submit time.
    pub(super) fn withdraw_plain(&self, matches: impl Fn(&T) -> bool) -> Option<T> {
        let mut inner = self.lock();
        let index = inner.other.iter().position(|job| {
            matches!(job.class, Class::Plain | Class::Status) && matches(&job.payload)
        })?;
        let job = inner.other.remove(index)?;
        if job.uid != 0 {
            release_slot(&mut inner.plain_slots, job.uid);
        }
        Some(job.payload)
    }

    /// Block until there is work, and take the most urgent job.
    ///
    /// `None` once the arbiter is closed and drained. Never hands out
    /// background work; the worker takes through [`Arbiter::take_work`], and
    /// this is for tests of request scheduling.
    #[cfg(test)]
    pub fn take(&self) -> Option<Job<T>> {
        let mut inner = self.lock();
        loop {
            if let Some(job) = pop_prioritizing_root(&mut inner.auth) {
                inner.active = ActiveWork::Job {
                    class: job.class,
                    uid: job.uid,
                };
                // The stop that was asked for has been honoured by this
                // authentication reaching the front; clear it so the next long
                // operation does not start already cancelled.
                self.cancel.reset();
                return Some(job);
            }
            if let Some(job) = pop_prioritizing_root(&mut inner.other) {
                inner.active = ActiveWork::Job {
                    class: job.class,
                    uid: job.uid,
                };
                self.cancel.reset();
                return Some(job);
            }
            if inner.closed {
                return None;
            }
            inner = self
                .ready
                .wait(inner)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Offer the daemon's own camera work, admitted as client camera work is:
    /// refused while an authentication is pending or the queue is closed. It
    /// waits behind every queued request, and only [`Arbiter::take_work`]
    /// hands it out.
    pub fn submit_background(&self, task: BackgroundTask) -> Result<(), Refusal> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(Refusal::ShuttingDown);
        }
        if inner.auth_pending() || matches!(inner.active, ActiveWork::Rebuilding) {
            return Err(Refusal::Busy);
        }
        inner.background.push_back(task);
        self.ready.notify_one();
        Ok(())
    }

    /// The worker's take, which also runs the daemon's own
    /// camera work once no request is queued. `None` once the arbiter is
    /// closed and its requests are drained; background work still queued
    /// then is dropped unrun.
    pub fn take_work(&self) -> Option<Work<T>> {
        let mut inner = self.lock();
        loop {
            if let Some(job) = pop_prioritizing_root(&mut inner.auth) {
                inner.active = ActiveWork::Job {
                    class: job.class,
                    uid: job.uid,
                };
                self.cancel.reset();
                return Some(Work::Job(job));
            }
            if let Some(job) = pop_prioritizing_root(&mut inner.other) {
                inner.active = ActiveWork::Job {
                    class: job.class,
                    uid: job.uid,
                };
                self.cancel.reset();
                return Some(Work::Job(job));
            }
            if inner.closed {
                return None;
            }
            if let Some(task) = inner.background.pop_front() {
                inner.active = ActiveWork::Background;
                self.cancel.reset();
                return Some(Work::Background(task));
            }
            inner = self
                .ready
                .wait(inner)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Guard that releases the active worker slot on drop unless
    /// [`FinishGuard::finish`] already ran, keeping `ActiveWork` occupied
    /// across post-panic rebuilds while still freeing the slot on unwind.
    pub fn finish_guard(&self, job_class: Class, uid: u32) -> FinishGuard<'_, T> {
        FinishGuard {
            arbiter: self,
            class: job_class,
            uid,
            finished: false,
        }
    }

    fn enter_rebuild(&self) {
        let mut inner = self.lock();
        inner.active = ActiveWork::Rebuilding;
    }

    /// Release what a finished job held. Always call this, including when the
    /// job panicked: a slot that is never released is a uid locked out of the
    /// class until the daemon restarts.
    pub fn finish(&self, job_class: Class, uid: u32) {
        let mut inner = self.lock();
        inner.active = ActiveWork::Idle;
        if uid != 0 {
            match job_class {
                Class::Auth => release_slot(&mut inner.auth_slots, uid),
                Class::Camera => release_slot(&mut inner.camera_slots, uid),
                Class::Plain | Class::Status => release_slot(&mut inner.plain_slots, uid),
            }
        }
        // A camera request refused while this one ran can now be retried, and a
        // waiting worker needs waking if the queue filled while it slept.
        self.ready.notify_one();
    }

    /// Stop accepting work, drop any queued unrun background tasks, and wake
    /// the worker and close waiters so shutdown completes cleanly.
    pub fn close(&self) {
        let dropped = {
            let mut inner = self.lock();
            inner.closed = true;
            std::mem::take(&mut inner.background)
        };
        self.ready.notify_all();
        self.closed_cv.notify_all();
        drop(dropped);
    }

    /// Wait up to `timeout` for [`Self::close`] to be called, returning `true`
    /// if the arbiter closed before the deadline expired.
    pub(crate) fn wait_until_closed(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut inner = self.lock();
        while !inner.closed {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, result) = self
                .closed_cv
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner = guard;
            if result.timed_out() {
                return inner.closed;
            }
        }
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<T>> {
        // A poisoned queue is still a usable queue: the alternative is that one
        // panicking job takes down every future login.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// RAII slot guard returned by [`Arbiter::finish_guard`].
#[must_use = "slot and rebuild state are released when the guard drops"]
pub struct FinishGuard<'a, T> {
    arbiter: &'a Arbiter<T>,
    class: Class,
    uid: u32,
    finished: bool,
}

impl<T> FinishGuard<'_, T> {
    /// Keep the job's non-root slot occupied and mark the worker rebuilding so
    /// new `Class::Camera` and background tasks are refused while the engine
    /// reinitializes.
    pub fn begin_rebuild(&self) {
        self.arbiter.enter_rebuild();
    }

    /// Release the active worker slot immediately.
    pub fn finish(mut self) {
        self.finished = true;
        self.arbiter.finish(self.class, self.uid);
    }
}

impl<T> Drop for FinishGuard<'_, T> {
    fn drop(&mut self) {
        if !self.finished {
            self.arbiter.finish(self.class, self.uid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arb() -> Arbiter<&'static str> {
        Arbiter::new()
    }

    fn background(ran: &Arc<Mutex<Vec<&'static str>>>, name: &'static str) -> BackgroundTask {
        let ran = Arc::clone(ran);
        Box::new(move |_| ran.lock().unwrap().push(name))
    }

    fn run(work: Work<&'static str>) -> Option<&'static str> {
        match work {
            Work::Job(job) => Some(job.payload),
            Work::Background(task) => {
                task(&CancelToken::new());
                None
            }
        }
    }

    #[test]
    fn background_camera_work_waits_behind_every_request() {
        let a = arb();
        let ran = Arc::new(Mutex::new(Vec::new()));
        a.submit_background(background(&ran, "classify")).unwrap();
        a.submit(Class::Camera, 1000, "preview").unwrap();
        assert_eq!(run(a.take_work().unwrap()), Some("preview"));
        a.finish(Class::Camera, 1000);
        a.submit(Class::Auth, 0, "login").unwrap();
        assert_eq!(run(a.take_work().unwrap()), Some("login"));
        assert!(ran.lock().unwrap().is_empty());
        a.finish(Class::Auth, 0);
        assert_eq!(run(a.take_work().unwrap()), None);
        assert_eq!(*ran.lock().unwrap(), ["classify"]);
    }

    #[test]
    fn background_camera_work_is_refused_while_an_authentication_is_pending() {
        let a = arb();
        let ran = Arc::new(Mutex::new(Vec::new()));
        a.submit(Class::Auth, 0, "login").unwrap();
        assert_eq!(
            a.submit_background(background(&ran, "queued")).unwrap_err(),
            Refusal::Busy
        );
        // Still refused while it runs, not only while it queues.
        assert_eq!(run(a.take_work().unwrap()), Some("login"));
        assert_eq!(
            a.submit_background(background(&ran, "running"))
                .unwrap_err(),
            Refusal::Busy
        );
        a.finish(Class::Auth, 0);
        a.submit_background(background(&ran, "after")).unwrap();
        a.close();
        assert_eq!(
            a.submit_background(background(&ran, "closed")).unwrap_err(),
            Refusal::ShuttingDown
        );
        // Closing drops queued background work unrun.
        assert!(a.take_work().is_none());
        assert!(ran.lock().unwrap().is_empty());
    }

    #[test]
    fn an_authentication_asks_running_background_work_to_stop() {
        let a = arb();
        a.submit_background(Box::new(|_| {})).unwrap();
        let Some(Work::Background(task)) = a.take_work() else {
            panic!("background work was not taken");
        };
        let token = a.cancel_token();
        assert!(!token.stop_requested());
        a.submit(Class::Auth, 0, "login").unwrap();
        assert!(token.stop_requested(), "the running task sees the stop");
        task(&token);
    }

    #[test]
    fn take_never_hands_out_background_work() {
        let a = arb();
        a.submit_background(Box::new(|_| panic!("ran through take")))
            .unwrap();
        a.submit(Class::Plain, 1000, "listing").unwrap();
        assert_eq!(a.take().unwrap().payload, "listing");
        a.close();
        assert!(a.take().is_none());
    }

    #[test]
    fn authentication_is_taken_before_camera_work_that_arrived_first() {
        let a = arb();
        a.submit(Class::Camera, 1000, "preview").unwrap();
        a.submit(Class::Plain, 1000, "listing").unwrap();
        a.submit(Class::Auth, 0, "login").unwrap();
        // Queued last, served first: that is the whole point.
        assert_eq!(a.take().unwrap().payload, "login");
    }

    #[test]
    fn camera_work_is_refused_while_an_authentication_waits() {
        let a = arb();
        a.submit(Class::Auth, 0, "login").unwrap();
        assert_eq!(a.submit(Class::Camera, 1000, "preview"), Err(Refusal::Busy));
        // Refusing is not the same as blocking the machine: work that does not
        // touch the camera still goes through.
        assert!(a.submit(Class::Plain, 1000, "listing").is_ok());
    }

    #[test]
    fn camera_work_is_refused_while_an_authentication_runs() {
        let a = arb();
        a.submit(Class::Auth, 0, "login").unwrap();
        let job = a.take().unwrap();
        // The queue is empty now, so only `auth_running` can carry the refusal.
        assert_eq!(a.submit(Class::Camera, 1000, "preview"), Err(Refusal::Busy));
        a.finish(job.class, job.uid);
        assert!(a.submit(Class::Camera, 1000, "preview").is_ok());
    }

    #[test]
    fn one_camera_slot_per_unprivileged_uid_and_no_cap_on_root() {
        let a = arb();
        a.submit(Class::Camera, 1000, "first").unwrap();
        assert_eq!(
            a.submit(Class::Camera, 1000, "second"),
            Err(Refusal::AlreadyHoldsSlot)
        );
        // A different account is unaffected by this one's slot.
        assert!(a.submit(Class::Camera, 1001, "other user").is_ok());
        // Root is the greeter and PAM; capping it would deny the login path.
        assert!(a.submit(Class::Camera, 0, "greeter").is_ok());
        assert!(a.submit(Class::Camera, 0, "greeter again").is_ok());
    }

    #[test]
    fn a_finished_job_releases_its_slot() {
        let a = arb();
        a.submit(Class::Camera, 1000, "first").unwrap();
        let job = a.take().unwrap();
        a.finish(job.class, job.uid);
        assert!(a.submit(Class::Camera, 1000, "again").is_ok());
    }

    #[test]
    fn a_submitted_authentication_asks_a_running_loop_to_stop() {
        let a = arb();
        let token = a.cancel_token();
        a.submit(Class::Camera, 1000, "enrolment").unwrap();
        let job = a.take().unwrap();
        assert!(!token.stop_requested(), "nothing is waiting yet");
        a.submit(Class::Auth, 0, "login").unwrap();
        assert!(
            token.stop_requested(),
            "the enrolment must learn an authentication is waiting"
        );
        assert!(
            !token.cancel_requested(),
            "queued auth is not client cancellation"
        );
        a.finish(job.class, job.uid);
        let next = a.take().unwrap();
        assert_eq!(next.payload, "login");
        assert!(
            !token.stop_requested(),
            "the next operation must not inherit the cancellation"
        );
    }

    #[test]
    fn plain_work_keeps_its_order_behind_earlier_plain_work() {
        let a = arb();
        a.submit(Class::Plain, 1000, "first").unwrap();
        a.submit(Class::Plain, 1001, "second").unwrap();
        assert_eq!(a.take().unwrap().payload, "first");
        assert_eq!(a.take().unwrap().payload, "second");
    }

    #[test]
    fn a_closed_and_drained_arbiter_tells_the_worker_to_exit() {
        let a = arb();
        a.submit(Class::Plain, 0, "last").unwrap();
        a.close();
        assert_eq!(a.take().unwrap().payload, "last");
        assert!(a.take().is_none());
    }

    /// A submit after close must REFUSE, not queue. The worker has drained
    /// and exited, so a queued job is never taken and its caller sat out the
    /// 300s reply timeout; the submit doc promises a refusal is the only way
    /// a job is not served.
    #[test]
    fn a_submit_after_close_refuses_instead_of_queueing_forever() {
        let a = arb();
        a.close();
        assert_eq!(
            a.submit(Class::Plain, 1000, "late"),
            Err(Refusal::ShuttingDown)
        );
        assert_eq!(
            a.submit(Class::Auth, 0, "auth-late"),
            Err(Refusal::ShuttingDown),
            "even an authentication cannot be served by an exited worker"
        );
        assert!(a.take().is_none(), "nothing may have been queued");
    }

    #[test]
    fn the_worker_wakes_when_work_arrives() {
        use std::sync::Arc;
        let a = Arc::new(arb());
        let worker = {
            let a = Arc::clone(&a);
            std::thread::spawn(move || a.take().map(|j| j.payload))
        };
        // The worker is parked on the condvar; submitting must wake it rather
        // than leave it asleep with work queued.
        std::thread::sleep(std::time::Duration::from_millis(50));
        a.submit(Class::Auth, 0, "login").unwrap();
        assert_eq!(worker.join().unwrap(), Some("login"));
    }

    #[test]
    fn classification_follows_what_touches_the_camera() {
        use irlume_common::SecretBytes;
        assert_eq!(
            classify(&Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                brightness_boost_opt_in: false,
                structured_errors: false,
                user: "u".into(),
                service: None,
                intent_confirmation: None,
            }),
            Class::Auth
        );
        assert_eq!(
            classify(&Request::UnsealKeyring {
                user: "u".into(),
                service: None,
                have_password: false,
                auth_phase: false,
            }),
            Class::Auth
        );
        assert_eq!(
            classify(&Request::PositionSample { user: None }),
            Class::Camera
        );
        assert_eq!(
            classify(&Request::PositionSession {
                user: None,
                viewfinder: false,
            }),
            Class::Camera
        );
        // Both recognition tests capture: never a connection-thread status.
        assert_eq!(classify(&Request::Identify), Class::Camera);
        assert_eq!(
            classify(&Request::IdentifyFor { user: "u".into() }),
            Class::Camera
        );
        // Self-test verification stays off the PAM auth priority queue (ADR-0046).
        assert_eq!(
            classify(&Request::VerifyTest {
                guidance: false,
                extended_guidance: false,
                structured_errors: true,
                user: "u".into(),
            }),
            Class::Camera
        );
        // Read-only status answers on the connection thread (#212): a TPM-
        // bound listing must not make a login wait, and Ping must answer
        // while the worker grinds.
        assert_eq!(
            classify(&Request::ListProfiles {
                user: "u".into(),
                structured_errors: true,
                handles: false,
                report_backend_generation: false,
            }),
            Class::Status
        );
        assert_eq!(classify(&Request::Ping), Class::Status);
        assert_eq!(
            classify(&Request::SupportSnapshot { since_ms: 60_000 }),
            Class::Status
        );
        assert_eq!(
            classify(&Request::SupportProbe { since_ms: 60_000 }),
            Class::Camera
        );
        // A secret-carrying management request is not camera work.
        assert_eq!(
            classify(&Request::SealPassword {
                kind: None,
                user: "u".into(),
                password: SecretBytes::new(vec![1u8]),
                wallet_salt: None,
                wallet_salt_checked: true,
            }),
            Class::Plain
        );
    }

    /// The two rows whose class is a judgement rather than an observation.
    ///
    /// Exhaustiveness is the compiler's job now (#351), so this does not
    /// re-list the enum. It pins the two answers that a reader could
    /// reasonably expect to be the other way, so that changing either is a
    /// deliberate act with a failing test attached rather than a quiet edit.
    #[test]
    fn the_two_judged_classifications_stay_where_they_were_argued() {
        // Named for the camera, opens nothing: two string assignments, a sysfs
        // identity read and a path existence check.
        assert_eq!(
            classify(&Request::SetCameras {
                rgb: "/dev/video0".into(),
                ir: "/dev/video2".into(),
            }),
            Class::Plain
        );
        // Fired from the login session phase, so Auth priority is arguable.
        // Auth also CANCELS the running capture loop, and opportunistic
        // self-healing must not cancel a user's enrollment: a lost race is
        // retried on the next password login.
        assert_eq!(
            classify(&Request::ResealPassword {
                user: "u".into(),
                password: irlume_common::SecretBytes::new(vec![1u8]),
                wallet_salt: None,
                wallet_salt_checked: true,
            }),
            Class::Plain
        );
    }

    #[test]
    fn withdraw_camera_removes_job_and_releases_non_root_slot() {
        let a = Arbiter::new();
        assert_eq!(a.submit(Class::Camera, 1000, "verify-test"), Ok(()));
        assert_eq!(
            a.submit(Class::Camera, 1000, "second"),
            Err(Refusal::AlreadyHoldsSlot)
        );
        assert_eq!(
            a.withdraw_camera(|&payload| payload == "verify-test"),
            Some("verify-test")
        );
        assert_eq!(a.withdraw_camera(|&payload| payload == "verify-test"), None);
        // Releasing the slot lets the same non-root account submit again.
        assert_eq!(a.submit(Class::Camera, 1000, "fresh"), Ok(()));
    }

    #[test]
    fn finishing_plain_or_auth_job_preserves_queued_camera_slot_for_same_uid() {
        let a = Arbiter::new();
        // Queue a Plain job ahead of a Camera job for the same non-root uid.
        assert_eq!(a.submit(Class::Plain, 1000, "plain"), Ok(()));
        assert_eq!(a.submit(Class::Camera, 1000, "cam-1"), Ok(()));
        assert_eq!(
            a.submit(Class::Camera, 1000, "cam-dup"),
            Err(Refusal::AlreadyHoldsSlot)
        );

        // Finishing the Plain job must NOT clear uid 1000's camera slot.
        let plain = a.take().unwrap();
        assert_eq!(plain.class, Class::Plain);
        assert_eq!(plain.payload, "plain");
        a.finish(plain.class, plain.uid);
        assert_eq!(
            a.submit(Class::Camera, 1000, "cam-after-plain"),
            Err(Refusal::AlreadyHoldsSlot)
        );

        // An Auth job from the same non-root uid jumps ahead of the queued
        // Camera job; finishing Auth must also keep the queued camera slot.
        assert_eq!(a.submit(Class::Auth, 1000, "auth"), Ok(()));
        let auth = a.take().unwrap();
        assert_eq!(auth.class, Class::Auth);
        assert_eq!(auth.payload, "auth");
        a.finish(auth.class, auth.uid);
        assert_eq!(
            a.submit(Class::Camera, 1000, "cam-after-auth"),
            Err(Refusal::AlreadyHoldsSlot)
        );

        // Only finishing the Camera job itself releases uid 1000's slot.
        let cam = a.take().unwrap();
        assert_eq!(cam.class, Class::Camera);
        assert_eq!(cam.payload, "cam-1");
        a.finish(cam.class, cam.uid);
        assert_eq!(a.submit(Class::Camera, 1000, "cam-2"), Ok(()));
    }

    #[test]
    fn non_root_auth_cannot_preempt_root_or_other_uid_work() {
        let a = arb();
        let token = a.cancel_token();

        // Active root camera job: non-root Auth must NOT trigger stop_requested.
        a.submit(Class::Camera, 0, "root-cam").unwrap();
        let root_job = a.take().unwrap();
        assert!(!token.stop_requested());
        a.submit(Class::Auth, 1000, "user-auth").unwrap();
        assert!(
            !token.stop_requested(),
            "non-root Class::Auth must not preempt active root work"
        );
        // Root Auth DOES preempt active root non-auth work.
        a.submit(Class::Auth, 0, "root-auth").unwrap();
        assert!(
            token.stop_requested(),
            "root Class::Auth must still preempt active non-auth work"
        );
        a.finish(root_job.class, root_job.uid);
        // Root Auth pops AHEAD of the earlier queued non-root Auth!
        let next = a.take().unwrap();
        assert_eq!(next.payload, "root-auth");
        a.finish(next.class, next.uid);
        let user = a.take().unwrap();
        assert_eq!(user.payload, "user-auth");
        a.finish(user.class, user.uid);

        // Active uid 1001 camera job: uid 1000 Auth must NOT preempt it, while
        // uid 1001's own Auth MAY preempt its own non-auth job.
        a.submit(Class::Camera, 1001, "u1001-cam").unwrap();
        let u1001_cam = a.take().unwrap();
        a.submit(Class::Auth, 1000, "u1000-auth").unwrap();
        assert!(
            !token.stop_requested(),
            "uid 1000 Auth must not preempt uid 1001 work"
        );
        a.submit(Class::Auth, 1001, "u1001-auth").unwrap();
        assert!(
            token.stop_requested(),
            "non-root Auth may yield its own uid's non-auth job"
        );
        a.finish(u1001_cam.class, u1001_cam.uid);
    }

    #[test]
    fn non_root_auth_is_capped_to_one_slot_and_cannot_starve_root_auth() {
        let a = arb();
        // Same non-root uid cannot queue more than 1 in-flight Class::Auth job.
        assert_eq!(a.submit(Class::Auth, 1000, "u1000-1"), Ok(()));
        assert_eq!(
            a.submit(Class::Auth, 1000, "u1000-2"),
            Err(Refusal::AlreadyHoldsSlot)
        );
        // Withdrawing a queued non-root Auth job releases its slot.
        assert_eq!(a.withdraw_auth(|&p| p == "u1000-1"), Some("u1000-1"));
        assert_eq!(a.submit(Class::Auth, 1000, "u1000-retry"), Ok(()));

        // Queue 12 distinct non-root auth jobs, then submit root auth last.
        for uid in 1001..1012 {
            assert_eq!(a.submit(Class::Auth, uid, "non-root"), Ok(()));
        }
        assert_eq!(a.submit(Class::Auth, 0, "root-pam-1"), Ok(()));
        assert_eq!(a.submit(Class::Auth, 0, "root-pam-2"), Ok(()));

        // Root auth jobs jump ahead of all 12 queued non-root auth jobs in FIFO order.
        let first = a.take().unwrap();
        assert_eq!(first.payload, "root-pam-1");
        a.finish(first.class, first.uid);
        let second = a.take().unwrap();
        assert_eq!(second.payload, "root-pam-2");
        a.finish(second.class, second.uid);
    }

    #[test]
    fn non_root_plain_is_capped_to_one_slot_and_root_plain_is_prioritized() {
        let a = arb();
        assert_eq!(a.submit(Class::Plain, 1000, "u1000-p1"), Ok(()));
        let plain_refusal = a
            .submit(Class::Plain, 1000, "u1000-p2")
            .expect_err("second Plain job for same non-root uid must refuse");
        assert_eq!(plain_refusal, Refusal::AlreadyHoldsPlainSlot);
        assert!(
            !plain_refusal.message().contains("camera"),
            "Plain refusal must not mention camera: {}",
            plain_refusal.message()
        );
        assert_eq!(a.submit(Class::Plain, 1001, "u1001-p1"), Ok(()));
        assert_eq!(a.submit(Class::Plain, 0, "root-p1"), Ok(()));
        assert_eq!(a.submit(Class::Plain, 0, "root-p2"), Ok(()));

        let first = a.take().unwrap();
        assert_eq!(first.payload, "root-p1");
        a.finish(first.class, first.uid);
        let second = a.take().unwrap();
        assert_eq!(second.payload, "root-p2");
        a.finish(second.class, second.uid);
        let third = a.take().unwrap();
        assert_eq!(third.payload, "u1000-p1");
        a.finish(third.class, third.uid);
        // Once uid 1000's Plain job finishes, its slot is free again.
        assert_eq!(a.submit(Class::Plain, 1000, "u1000-p3"), Ok(()));
    }

    #[test]
    fn non_root_auth_preempts_background_work_while_non_auth_does_not() {
        let a = arb();
        a.submit_background(Box::new(|_| {})).unwrap();
        let Some(Work::Background(task)) = a.take_work() else {
            panic!("background work was not taken");
        };
        let token = a.cancel_token();
        assert!(!token.stop_requested());

        // Non-auth work (Camera, Plain) must NOT preempt running background work.
        a.submit(Class::Camera, 1000, "preview").unwrap();
        assert!(
            !token.stop_requested(),
            "non-root Class::Camera must not preempt background classification"
        );
        a.submit(Class::Plain, 1000, "settings").unwrap();
        assert!(
            !token.stop_requested(),
            "non-root Class::Plain must not preempt background classification"
        );
        a.submit(Class::Camera, 0, "root-preview").unwrap();
        assert!(
            !token.stop_requested(),
            "root Class::Camera must not preempt background classification"
        );

        // Non-root Class::Auth (e.g. kde/hyprlock/swaylock) MUST preempt
        // running daemon background work with a cooperative yield.
        a.submit(Class::Auth, 1000, "screen-unlock").unwrap();
        assert!(
            token.stop_requested(),
            "non-root Class::Auth must preempt daemon ActiveWork::Background"
        );
        assert!(
            !token.cancel_requested(),
            "preemption must use cooperative stop_requested, not cancel_requested"
        );
        task(&token);
        a.finish(Class::Camera, 0);

        // And the queued non-root Auth runs ahead of the queued Camera/Plain jobs.
        let Some(Work::Job(next)) = a.take_work() else {
            panic!("expected queued auth job next");
        };
        assert_eq!(next.payload, "screen-unlock");
        assert_eq!(next.class, Class::Auth);
        assert_eq!(next.uid, 1000);
        // Non-root Class::Auth still cannot preempt another user's active Auth.
        a.submit(Class::Auth, 1001, "other-user-auth").unwrap();
        assert!(
            !token.stop_requested(),
            "non-root Class::Auth must not preempt another user's active Auth"
        );
        a.finish(next.class, next.uid);
    }

    #[test]
    fn cross_account_auth_busy_is_distinguished_from_same_account_busy() {
        let a = arb();
        assert_eq!(a.submit(Class::Auth, 1000, "u1000-auth"), Ok(()));
        assert_eq!(
            a.submit_checked(Class::Camera, 2000, "u2000-cam"),
            Err((Refusal::Busy, true)),
            "another uid's auth must flag cross_account=true"
        );
        assert_eq!(
            a.submit_checked(Class::Camera, 1000, "u1000-cam"),
            Err((Refusal::Busy, false)),
            "same uid's own auth must flag cross_account=false"
        );
    }

    #[test]
    fn active_seat_non_root_auth_preempts_off_seat_camera_only() {
        let a = arb();
        let token = a.cancel_token();

        // Off-seat uid 1001 holds Class::Camera; active-seat uid 1000 Auth preempts it.
        a.submit(Class::Camera, 1001, "u1001-cam").unwrap();
        let cam = a.take().unwrap();
        assert!(!token.stop_requested());
        a.submit_checked_with_seat(Class::Auth, 1000, "u1000-lock", |uid| uid == 1000)
            .unwrap();
        assert!(
            token.stop_requested(),
            "active-seat non-root Auth must preempt off-seat non-root Camera"
        );
        assert!(
            !token.cancel_requested(),
            "seat preemption must use cooperative stop_requested, not cancel_requested"
        );
        a.finish(cam.class, cam.uid);
        let auth = a.take().unwrap();
        assert_eq!(auth.payload, "u1000-lock");
        a.finish(auth.class, auth.uid);

        // Multi-seat: both uid 1001 and uid 1000 hold active seats -> no preemption.
        a.submit(Class::Camera, 1001, "u1001-active-cam").unwrap();
        let cam = a.take().unwrap();
        a.submit_checked_with_seat(Class::Auth, 1000, "u1000-seat1", |_| true)
            .unwrap();
        assert!(
            !token.stop_requested(),
            "active-seat non-root Auth must not preempt another active-seat Camera"
        );
        a.finish(cam.class, cam.uid);
        let auth = a.take().unwrap();
        a.finish(auth.class, auth.uid);

        // Off-seat requester (uid 1000 not on seat) must not preempt off-seat Camera.
        a.submit(Class::Camera, 1001, "u1001-offseat-cam").unwrap();
        let cam = a.take().unwrap();
        a.submit_checked_with_seat(Class::Auth, 1000, "u1000-offseat-auth", |_| false)
            .unwrap();
        assert!(
            !token.stop_requested(),
            "off-seat requester must not preempt another uid's Camera"
        );
        a.finish(cam.class, cam.uid);
        let auth = a.take().unwrap();
        a.finish(auth.class, auth.uid);

        // Active-seat non-root Auth must NEVER preempt root Camera, off-seat Plain, or off-seat Auth.
        for (class, owner_uid, label) in [
            (Class::Camera, 0, "root-cam"),
            (Class::Plain, 1001, "u1001-plain"),
            (Class::Auth, 1001, "u1001-auth"),
        ] {
            a.submit(class, owner_uid, label).unwrap();
            let active = a.take().unwrap();
            a.submit_checked_with_seat(Class::Auth, 1000, "u1000-lock", |uid| uid == 1000)
                .unwrap();
            assert!(
                !token.stop_requested(),
                "active-seat non-root Auth must not preempt {label}"
            );
            a.finish(active.class, active.uid);
            let next = a.take().unwrap();
            a.finish(next.class, next.uid);
        }
    }

    #[test]
    fn wait_until_closed_wakes_on_close_and_returns_false_on_timeout() {
        let open = arb();
        assert!(!open.wait_until_closed(std::time::Duration::from_millis(5)));

        let shared = Arc::new(arb());
        let waiter = Arc::clone(&shared);
        let started = std::time::Instant::now();
        let handle =
            std::thread::spawn(move || waiter.wait_until_closed(std::time::Duration::from_secs(5)));
        std::thread::sleep(std::time::Duration::from_millis(20));
        shared.close();
        assert!(handle.join().unwrap());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "close() must wake wait_until_closed promptly"
        );
    }

    #[test]
    fn finish_guard_holds_rebuild_state_and_releases_on_finish_or_unwind() {
        let a = arb();
        a.submit(Class::Camera, 1000, "panicking-cam").unwrap();
        let Some(Work::Job(job)) = a.take_work() else {
            panic!("expected camera job");
        };
        let guard = a.finish_guard(job.class, job.uid);
        guard.begin_rebuild();

        // During rebuild, Camera and Background work are refused immediately
        // instead of queueing behind a rebuilding worker.
        assert_eq!(
            a.submit_checked(Class::Camera, 1000, "retry-cam"),
            Err((Refusal::Busy, true))
        );
        assert_eq!(
            a.submit_checked(Class::Camera, 2000, "other-cam"),
            Err((Refusal::Busy, true))
        );
        assert_eq!(
            a.submit_checked(Class::Camera, 0, "root-cam"),
            Err((Refusal::Busy, true))
        );
        let ran = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(
            a.submit_background(background(&ran, "bg")),
            Err(Refusal::Busy)
        );
        // Root Auth still queues to run first once rebuild ends, and does not
        // spuriously trip cancel during rebuild.
        a.submit(Class::Auth, 0, "root-login").unwrap();
        assert!(!a.cancel_token().stop_requested());

        guard.finish();
        let Some(Work::Job(next)) = a.take_work() else {
            panic!("expected queued root auth after rebuild finished");
        };
        assert_eq!(next.payload, "root-login");
        a.finish(next.class, next.uid);

        // Previous uid 1000 camera slot was released once finish ran.
        assert_eq!(a.submit(Class::Camera, 1000, "after-rebuild"), Ok(()));
        let Some(Work::Job(after)) = a.take_work() else {
            panic!("expected post-rebuild camera job");
        };
        a.finish(after.class, after.uid);

        // Double-panic unwind while holding FinishGuard must still release both
        // ActiveWork::Rebuilding and the non-root uid slot.
        a.submit(Class::Auth, 1000, "u1000-auth").unwrap();
        let Some(Work::Job(auth_job)) = a.take_work() else {
            panic!("expected auth job");
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let guard = a.finish_guard(auth_job.class, auth_job.uid);
            guard.begin_rebuild();
            assert_eq!(
                a.submit(Class::Auth, 1000, "dup-auth"),
                Err(Refusal::AlreadyHoldsSlot),
                "non-root auth slot must remain held during rebuild"
            );
            panic!("simulated double panic during rebuild");
        }));
        assert!(unwound.is_err());
        assert_eq!(
            a.submit(Class::Auth, 1000, "after-unwind-auth"),
            Ok(()),
            "FinishGuard::drop must release auth slot on unwind"
        );
        let Some(Work::Job(requeued)) = a.take_work() else {
            panic!("expected requeued auth job");
        };
        a.finish(requeued.class, requeued.uid);
        assert_eq!(
            a.submit(Class::Camera, 2000, "after-unwind-cam"),
            Ok(()),
            "FinishGuard::drop must clear ActiveWork::Rebuilding on unwind"
        );
    }
}
