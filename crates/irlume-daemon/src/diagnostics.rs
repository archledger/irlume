// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Process-local ownership for bounded, share-safe diagnostic history.

use irlume_common::diagnostics::{
    CaptureContextAge, CaptureContextSource, CaptureStatus, CategoricalOutcome, DiagnosticSink,
    OperationClass, OperationId, SanitizedCameraContext, ShareSafeEvent, ShareSafeEventKind,
    SupportSection, SupportSnapshot, SupportUnavailable, TraceEventKind, TraceLimits, TraceRecord,
    TraceWarning, UnavailableReason, CURRENT_TRACE_SCHEMA_VERSION, LEGACY_TRACE_SCHEMA_VERSION,
    MAX_HISTORY_MS, MAX_SHARE_SAFE_EVENTS, MAX_TRACE_LINE_BYTES, V2_TRACE_SCHEMA_VERSION,
    V3_TRACE_SCHEMA_VERSION, V4_TRACE_SCHEMA_VERSION, V5_TRACE_SCHEMA_VERSION,
    V6_TRACE_SCHEMA_VERSION, V7_TRACE_SCHEMA_VERSION, V8_TRACE_SCHEMA_VERSION,
};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::io::Read as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub(crate) trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

struct MonotonicClock(Instant);

impl Default for MonotonicClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[derive(Clone)]
pub(crate) struct DiagnosticState {
    shared: Arc<Shared>,
}

struct Shared {
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
    entropy: Mutex<Option<std::fs::File>>,
    fallback_sequence: AtomicU64,
    trace: Mutex<Option<Weak<TraceSubscriber>>>,
    live: OnceLock<crate::live::LiveState>,
}

const TRACE_CHANNEL_CAPACITY: usize = 1_024;

struct TraceSubscriber {
    sender: SyncSender<TraceRecord>,
    inner: Mutex<TraceInner>,
    limits: TraceLimits,
    started_at: Instant,
    deadline: Instant,
    trace_schema: u32,
}

struct TraceInner {
    next_sequence: u64,
    pending_dropped: u64,
    emitted_bytes: u64,
    finished: bool,
}

pub(crate) struct TraceSubscription {
    subscriber: Arc<TraceSubscriber>,
    receiver: Receiver<TraceRecord>,
    operation_id: OperationId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraceSubscribeError {
    NotRoot,
    Busy,
    UnsupportedSchema,
}

/// How many accounts keep a ring of recent events at once. Each ring holds
/// up to [`MAX_SHARE_SAFE_EVENTS`] events, the most one snapshot lists, so
/// the daemon-wide ring, the unresolved ring and these hold at most 34 x 256
/// events. One to a few accounts authenticate on a machine within the
/// 30 minutes a ring keeps; 32 leaves room for a shared host. A 33rd
/// account displaces the ring of the account whose latest event is oldest.
const MAX_ACCOUNT_RINGS: usize = 32;

/// Bounded per-uid eviction watermark table so an account whose ring was
/// displaced by [`MAX_ACCOUNT_RINGS`] still observes `events_truncated_by_cap`
/// without leaking eviction activity to other non-root accounts.
const MAX_EVICTED_ACCOUNT_WATERMARKS: usize = 256;

#[derive(Default)]
struct Inner {
    /// Recent events kept apart by whose operation they belong to
    /// ([`Owner`]), each ring in the order recorded. A reader's snapshot
    /// merges the rings it may read, so events it may not read never take
    /// the place of events it may: each ring drops only its own oldest
    /// events, and at most [`MAX_ACCOUNT_RINGS`] accounts keep a ring.
    rings: BTreeMap<Owner, VecDeque<TimedShareSafeEvent>>,
    /// Most recent monotonic timestamp at which each owner's ring evicted an
    /// event because it reached [`MAX_SHARE_SAFE_EVENTS`]. Kept per owner so a
    /// reader never learns whether another account's ring hit its cap.
    ring_evicted_ms: BTreeMap<Owner, u64>,
    /// Most recent unexpired event timestamp dropped when an account ring was
    /// displaced by [`MAX_ACCOUNT_RINGS`], visible only to root (`peer_uid == 0`).
    account_ring_evicted_ms: Option<u64>,
    /// Per-uid watermark of the most recent unexpired event timestamp lost when
    /// that uid's ring was displaced by [`MAX_ACCOUNT_RINGS`]. Bounded to
    /// [`MAX_EVICTED_ACCOUNT_WATERMARKS`] entries and pruned on retention expiry.
    evicted_account_watermarks: BTreeMap<u32, u64>,
    /// Most recent evicted timestamp dropped when [`Inner::evicted_account_watermarks`]
    /// reached [`MAX_EVICTED_ACCOUNT_WATERMARKS`]. Under bounded memory, while
    /// this timestamp falls within a non-root reader's queried window and the
    /// reader does not hold a continuous pre-overflow ring, the daemon reports
    /// coarse cache-overflow uncertainty (`events_truncated_by_cap: None`) with
    /// zero per-account count or identity disclosure.
    evicted_watermark_overflow_ms: Option<u64>,
    /// For any active account ring created while [`Inner::evicted_watermark_overflow_ms`]
    /// was set, records that overflow timestamp so a returning account whose
    /// earlier watermark overflowed cannot falsely claim completeness for a
    /// window spanning the overflow. Strictly bounded by [`MAX_ACCOUNT_RINGS`].
    ring_uncertain_before_ms: BTreeMap<Owner, u64>,
    /// Numbers every event in the order recorded, across all rings.
    next_sequence: u64,
    capture: Option<CaptureStatus>,
    cameras: Vec<SanitizedCameraContext>,
    context_published_ms: Option<u64>,
    context_operation_id: Option<OperationId>,
}

struct TimedShareSafeEvent {
    recorded_ms: u64,
    sequence: u64,
    operation_id: OperationId,
    operation: OperationClass,
    kind: ShareSafeEventKind,
}

/// Whose history an operation is, which decides who reads it in the two
/// views any local peer may ask for: the recent-event ring
/// (`SupportSnapshot`) and live status (`LiveStatus`). What an account does
/// through the daemon (a login, unlock, elevation or credential release, an
/// enrollment, a profile, wallet or recovery change) is that account's
/// history (ADR-0030 §5), readable by the account and root, whatever its
/// kind: hiding only authentications would let a reader tell them from the
/// account's other work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Owner {
    /// Work root started that names no account (camera setup and
    /// qualification, camera diagnostics, a support probe, a recognition
    /// test) and the daemon's own background work: no account's history,
    /// so every reader sees it.
    Daemon,
    /// Work for the account with this uid: that account and root see it.
    Account(u32),
    /// Work root started for an account that did not resolve: root alone
    /// sees it.
    Unresolved,
}

impl Owner {
    /// Whether the peer with uid `peer_uid` may read this operation: its
    /// events in the ring and its kind in live status.
    pub(crate) const fn visible_to(self, peer_uid: u32) -> bool {
        match self {
            Self::Daemon => true,
            Self::Account(uid) => peer_uid == 0 || uid == peer_uid,
            Self::Unresolved => peer_uid == 0,
        }
    }
}

impl Default for DiagnosticState {
    fn default() -> Self {
        Self::with_clock(Arc::new(MonotonicClock::default()))
    }
}

impl DiagnosticState {
    pub(crate) fn with_clock<C>(clock: Arc<C>) -> Self
    where
        C: Clock + 'static,
    {
        let state = Self {
            shared: Arc::new(Shared {
                clock,
                inner: Mutex::new(Inner {
                    next_sequence: 1,
                    ..Inner::default()
                }),
                entropy: Mutex::new(std::fs::File::open("/dev/urandom").ok()),
                fallback_sequence: AtomicU64::new(0),
                trace: Mutex::new(None),
                live: OnceLock::new(),
            }),
        };
        let _ = state.shared.live.set(crate::live::LiveState::new(
            state.next_operation_id(),
            Arc::clone(&state.shared.clock),
        ));
        state
    }

    pub(crate) fn live(&self) -> &crate::live::LiveState {
        // Initialized before DiagnosticState can escape its only constructor.
        self.shared.live.get().expect("live state initialized")
    }

    /// Track the known automatic camera task without inventing request/history
    /// records. The guard owns only copied observation metadata.
    pub(crate) fn begin_background_qualification(&self) -> crate::live::LiveGuard {
        let guard = self.live().register_background(self.next_operation_id());
        guard.running();
        guard
    }

    /// A daemon-wide operation, which every reader sees (tests; production
    /// scopes come from [`DiagnosticState::begin_for`]).
    #[cfg(test)]
    pub(crate) fn begin(&self, operation: OperationClass) -> OperationScope {
        self.begin_for(operation, Owner::Daemon)
    }

    /// Begin an operation whose history belongs to `owner`: its events reach
    /// a reader other than root only when [`Owner::visible_to`] says so.
    pub(crate) fn begin_for(&self, operation: OperationClass, owner: Owner) -> OperationScope {
        OperationScope {
            state: self.clone(),
            operation_id: self.next_operation_id(),
            operation,
            owner,
            finished: Arc::new(AtomicBool::new(false)),
            capture: Arc::new(Mutex::new(CaptureSpan::default())),
            guidance: None,
            brightness_boost: None,
        }
    }

    /// Every retained event: root's view, and what the root-only
    /// `SupportProbe` returns.
    #[cfg(test)]
    pub(crate) fn snapshot(&self, since: Duration) -> SupportSnapshot {
        self.snapshot_for(since, 0)
    }

    /// The events the peer with uid `peer_uid` may read, the latest
    /// [`MAX_SHARE_SAFE_EVENTS`] in the order recorded. Root reads them
    /// all. Another account reads those of its own operations and of
    /// daemon-wide ones ([`Owner::visible_to`]), never another account's or
    /// an unresolved one's, whatever their class, and its snapshot always
    /// lists recent events as `NotAuthorized` in `unavailable`, whether or
    /// not an event was left out, so the reader knows the list is partial
    /// and learns nothing from the marker itself. Those rings are kept
    /// apart from the others ([`Inner::rings`]), so what it reads does not
    /// depend on other accounts' activity. Its events are numbered from 1
    /// in order: the daemon's own sequence counts every event, so its gaps
    /// would count the ones left out.
    pub(crate) fn snapshot_for(&self, since: Duration, peer_uid: u32) -> SupportSnapshot {
        self.snapshot_for_operation(since, peer_uid, None)
    }

    fn snapshot_for_operation(
        &self,
        since: Duration,
        peer_uid: u32,
        current_operation: Option<OperationId>,
    ) -> SupportSnapshot {
        let since_ms = u64::try_from(since.as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_HISTORY_MS);
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_ms = self.shared.clock.now_ms();
        let inner = &mut *guard;
        prune_expired(inner, now_ms);
        let mut events: Vec<ShareSafeEvent> = inner
            .rings
            .iter()
            .filter(|(owner, _)| owner.visible_to(peer_uid))
            .flat_map(|(_, ring)| ring)
            .filter_map(|event| {
                let age_ms = now_ms.saturating_sub(event.recorded_ms);
                (age_ms <= since_ms).then(|| ShareSafeEvent {
                    sequence: event.sequence,
                    age_ms,
                    operation_id: event.operation_id,
                    operation: event.operation,
                    kind: event.kind.clone(),
                })
            })
            .collect();
        let ring_evicted_in_window = inner.ring_evicted_ms.iter().any(|(owner, evicted_ms)| {
            owner.visible_to(peer_uid) && now_ms.saturating_sub(*evicted_ms) <= since_ms
        });
        let account_evicted_in_window = if peer_uid == 0 {
            inner
                .account_ring_evicted_ms
                .is_some_and(|evicted_ms| now_ms.saturating_sub(evicted_ms) <= since_ms)
        } else {
            inner
                .evicted_account_watermarks
                .get(&peer_uid)
                .is_some_and(|evicted_ms| now_ms.saturating_sub(*evicted_ms) <= since_ms)
        };
        let has_active_account_ring =
            peer_uid != 0 && inner.rings.contains_key(&Owner::Account(peer_uid));
        let ring_uncertain_in_window = peer_uid != 0
            && inner
                .ring_uncertain_before_ms
                .get(&Owner::Account(peer_uid))
                .is_some_and(|&uncertain_ms| now_ms.saturating_sub(uncertain_ms) <= since_ms);
        let watermark_overflow_in_window = peer_uid != 0
            && inner
                .evicted_watermark_overflow_ms
                .is_some_and(|evicted_ms| now_ms.saturating_sub(evicted_ms) <= since_ms);
        let capture = inner.capture.clone().map(|mut capture| {
            let from_current_probe =
                current_operation.is_some() && inner.context_operation_id == current_operation;
            if from_current_probe {
                capture.context_source = Some(CaptureContextSource::LiveProbe);
                capture.context_age = Some(CaptureContextAge::CurrentOperation);
            } else {
                capture.context_source = Some(CaptureContextSource::Retained);
                capture.context_age = inner
                    .context_published_ms
                    .map(|ts| CaptureContextAge::from_age_ms(now_ms.saturating_sub(ts)));
            }
            capture
        });
        let cameras = inner.cameras.clone();
        drop(guard);
        events.sort_unstable_by_key(|event| event.sequence);
        // The latest the snapshot can list, before any renumbering, so a
        // reader other than root still reads its list numbered from 1.
        let merge_truncated = events.len() > MAX_SHARE_SAFE_EVENTS;
        if merge_truncated {
            events.drain(..events.len() - MAX_SHARE_SAFE_EVENTS);
        }
        if peer_uid != 0 {
            for (sequence, event) in (1_u64..).zip(&mut events) {
                event.sequence = sequence;
            }
        }
        let unavailable = if peer_uid == 0 {
            Vec::new()
        } else {
            vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::NotAuthorized,
            }]
        };
        let truncated_known_true =
            ring_evicted_in_window || account_evicted_in_window || merge_truncated;
        // Under bounded memory, once evicted_account_watermarks overflows, a
        // non-root reader without a continuous pre-overflow ring (either no
        // active ring, or a fresh ring created while overflow_ms was active
        // within the queried window) receives coarse cache-overflow uncertainty
        // (`None`) with zero per-account count or identity disclosure.
        let coverage_uncertain = peer_uid != 0
            && (ring_uncertain_in_window
                || (!has_active_account_ring && watermark_overflow_in_window));
        let events_truncated_by_cap = if truncated_known_true {
            Some(true)
        } else if coverage_uncertain {
            None
        } else {
            Some(false)
        };
        SupportSnapshot::bounded(
            now_ms,
            MAX_HISTORY_MS,
            capture,
            cameras,
            events,
            unavailable,
        )
        .with_query_metadata_opt(since_ms, events_truncated_by_cap)
    }

    fn publish_support_context(
        &self,
        operation_id: OperationId,
        capture: CaptureStatus,
        cameras: Vec<SanitizedCameraContext>,
    ) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_ms = self.shared.clock.now_ms();
        inner.capture = Some(capture);
        inner.cameras = cameras;
        inner.context_published_ms = Some(now_ms);
        inner.context_operation_id = Some(operation_id);
    }

    fn context_published_by(&self, operation_id: OperationId) -> bool {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.context_operation_id == Some(operation_id)
    }

    pub(crate) fn subscribe_trace(
        &self,
        peer_uid: u32,
        duration_ms: u64,
        trace_schema: Option<u32>,
    ) -> Result<TraceSubscription, TraceSubscribeError> {
        self.subscribe_trace_with_capacity(
            peer_uid,
            duration_ms,
            trace_schema,
            TRACE_CHANNEL_CAPACITY,
        )
    }

    fn subscribe_trace_with_capacity(
        &self,
        peer_uid: u32,
        duration_ms: u64,
        trace_schema: Option<u32>,
        capacity: usize,
    ) -> Result<TraceSubscription, TraceSubscribeError> {
        if peer_uid != 0 {
            return Err(TraceSubscribeError::NotRoot);
        }
        let trace_schema = trace_schema.unwrap_or(LEGACY_TRACE_SCHEMA_VERSION);
        if !matches!(
            trace_schema,
            LEGACY_TRACE_SCHEMA_VERSION
                | V2_TRACE_SCHEMA_VERSION
                | V3_TRACE_SCHEMA_VERSION
                | V4_TRACE_SCHEMA_VERSION
                | V5_TRACE_SCHEMA_VERSION
                | V6_TRACE_SCHEMA_VERSION
                | V7_TRACE_SCHEMA_VERSION
                | V8_TRACE_SCHEMA_VERSION
                | CURRENT_TRACE_SCHEMA_VERSION
        ) {
            return Err(TraceSubscribeError::UnsupportedSchema);
        }
        // Entropy acquisition must not hold the lock producers use to find
        // their subscriber. Publish only after startup has been queued.
        let operation_id = self.next_operation_id();
        let mut active = self
            .shared
            .trace
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if active
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|subscriber| subscriber.is_collecting())
        {
            return Err(TraceSubscribeError::Busy);
        }

        let limits = TraceLimits::bounded(duration_ms);
        let started_at = Instant::now();
        let (sender, receiver) = std::sync::mpsc::sync_channel(capacity);
        let subscriber = Arc::new(TraceSubscriber {
            sender,
            inner: Mutex::new(TraceInner {
                next_sequence: 0,
                pending_dropped: 0,
                emitted_bytes: 0,
                finished: false,
            }),
            limits,
            started_at,
            deadline: started_at + Duration::from_millis(limits.duration_ms),
            trace_schema,
        });
        let mut inner = subscriber.inner.lock().unwrap_or_else(|e| e.into_inner());
        let startup_queued = subscriber.try_send_locked(
            &mut inner,
            operation_id,
            OperationClass::Status,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
            started_at,
        );
        // Capacity and limits are internal: the fresh production queue always
        // has room for this bounded control record. It has no observation data
        // and retains sequence/timestamp zero even if initialization is delayed.
        assert!(
            startup_queued,
            "fresh trace queue must accept its startup record"
        );
        drop(inner);
        *active = Some(Arc::downgrade(&subscriber));
        drop(active);
        Ok(TraceSubscription {
            subscriber,
            receiver,
            operation_id,
        })
    }

    fn emit_trace(
        &self,
        operation_id: OperationId,
        operation: OperationClass,
        kind: TraceEventKind,
    ) {
        let subscriber = self
            .shared
            .trace
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(Weak::upgrade);
        if let Some(subscriber) = subscriber {
            subscriber.emit(operation_id, operation, kind);
        }
    }

    fn record(
        &self,
        operation_id: OperationId,
        operation: OperationClass,
        owner: Owner,
        kind: ShareSafeEventKind,
    ) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_ms = self.shared.clock.now_ms();
        record_locked(&mut inner, now_ms, operation_id, operation, owner, kind);
    }

    fn record_if_unfinished(
        &self,
        operation_id: OperationId,
        operation: OperationClass,
        owner: Owner,
        kind: ShareSafeEventKind,
        finished: &AtomicBool,
    ) -> bool {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Checked while holding the same ring lock terminal insertion takes.
        // Either this event lands first, or finish flips the bit and no later
        // event can cross the terminal boundary.
        if finished.load(Ordering::Acquire) {
            return false;
        }
        let now_ms = self.shared.clock.now_ms();
        record_locked(&mut inner, now_ms, operation_id, operation, owner, kind);
        true
    }

    fn next_operation_id(&self) -> OperationId {
        let mut bytes = [0_u8; 16];
        let mut entropy = self
            .shared
            .entropy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entropy
            .as_mut()
            .is_some_and(|source| source.read_exact(&mut bytes).is_ok())
            && bytes != [0; 16]
        {
            return OperationId::from_bytes(bytes);
        }
        *entropy = None;
        drop(entropy);

        let sequence = self
            .shared
            .fallback_sequence
            .fetch_add(1, Ordering::Relaxed);
        let mut hash = Sha256::new();
        hash.update(b"irlume-operation-id-fallback-v1");
        hash.update(std::process::id().to_le_bytes());
        hash.update(self.shared.clock.now_ms().to_le_bytes());
        hash.update(sequence.to_le_bytes());
        let digest = hash.finalize();
        bytes.copy_from_slice(&digest[..16]);
        OperationId::from_bytes(bytes)
    }
}

impl TraceSubscriber {
    fn is_collecting(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !inner.finished && Instant::now() < self.deadline
    }

    fn emit(&self, operation_id: OperationId, operation: OperationClass, kind: TraceEventKind) {
        // Vocabulary negotiation is not backpressure: omitted newer events
        // must not occupy capacity, flush drop markers, or consume sequence IDs.
        let Some(kind) = kind.for_schema(self.trace_schema) else {
            return;
        };
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let admitted_at = Instant::now();
        if inner.finished || admitted_at >= self.deadline {
            return;
        }
        if inner.pending_dropped > 0 {
            let dropped = inner.pending_dropped;
            if !self.try_send_locked(
                &mut inner,
                operation_id,
                operation,
                TraceEventKind::EventsDropped { count: dropped },
                false,
                admitted_at,
            ) {
                inner.pending_dropped = inner.pending_dropped.saturating_add(1);
                return;
            }
            inner.pending_dropped = 0;
        }
        // A drop marker's serialization can cross the observation boundary.
        // Expiry is not backpressure loss and must not grow pending_dropped.
        let admitted_at = Instant::now();
        if admitted_at >= self.deadline {
            return;
        }
        if !self.try_send_locked(
            &mut inner,
            operation_id,
            operation,
            kind,
            false,
            admitted_at,
        ) {
            inner.pending_dropped = inner.pending_dropped.saturating_add(1);
        }
    }

    fn try_send_locked(
        &self,
        inner: &mut TraceInner,
        operation_id: OperationId,
        operation: OperationClass,
        event: TraceEventKind,
        terminal: bool,
        admitted_at: Instant,
    ) -> bool {
        // Reserve a drop marker plus terminal marker, both written by the
        // owning connection after it has stopped accepting producer events.
        if !terminal && inner.next_sequence >= self.limits.max_events.saturating_sub(2) {
            return false;
        }
        let record = self.record(
            inner.next_sequence,
            operation_id,
            operation,
            event,
            terminal,
            admitted_at,
        );
        let Ok(serialized) = serde_json::to_vec(&record) else {
            return false;
        };
        let bytes = u64::try_from(serialized.len().saturating_add(1)).unwrap_or(u64::MAX);
        let terminal_reserve = u64::try_from(MAX_TRACE_LINE_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        if serialized.len() > MAX_TRACE_LINE_BYTES
            || (!terminal
                && inner.emitted_bytes.saturating_add(bytes)
                    > self.limits.max_bytes.saturating_sub(terminal_reserve))
        {
            return false;
        }
        match self.sender.try_send(record) {
            Ok(()) => {
                inner.next_sequence = inner.next_sequence.saturating_add(1);
                inner.emitted_bytes = inner.emitted_bytes.saturating_add(bytes);
                true
            }
            Err(TrySendError::Full(_)) => false,
            Err(TrySendError::Disconnected(_)) => {
                inner.finished = true;
                false
            }
        }
    }

    fn record(
        &self,
        sequence: u64,
        operation_id: OperationId,
        operation: OperationClass,
        event: TraceEventKind,
        terminal: bool,
        admitted_at: Instant,
    ) -> TraceRecord {
        TraceRecord {
            trace_schema: self.trace_schema,
            sequence,
            // Use the same instant checked under the admission lock. A later
            // clock read could date an admitted event outside its window.
            monotonic_us: u64::try_from(
                admitted_at
                    .saturating_duration_since(self.started_at)
                    .as_micros(),
            )
            .unwrap_or(u64::MAX),
            utc_unix_ms: utc_unix_ms(),
            operation_id,
            operation,
            event,
            terminal,
        }
    }
}

impl TraceSubscription {
    pub(crate) fn limits(&self) -> TraceLimits {
        self.subscriber.limits
    }

    pub(crate) fn observation_deadline(&self) -> Instant {
        self.subscriber.deadline
    }

    pub(crate) fn recv_timeout(&self, timeout: Duration) -> Result<TraceRecord, RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    pub(crate) fn finish(&self, outcome: CategoricalOutcome) -> Vec<TraceRecord> {
        let mut inner = self
            .subscriber
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.finished {
            return Vec::new();
        }
        inner.finished = true;
        let finished_at = Instant::now();
        let mut records = Vec::with_capacity(2);
        if inner.pending_dropped > 0
            && inner.next_sequence < self.subscriber.limits.max_events.saturating_sub(1)
        {
            records.push(self.subscriber.record(
                inner.next_sequence,
                self.operation_id,
                OperationClass::Status,
                TraceEventKind::EventsDropped {
                    count: inner.pending_dropped,
                },
                false,
                finished_at,
            ));
            inner.next_sequence = inner.next_sequence.saturating_add(1);
            inner.pending_dropped = 0;
        }
        records.push(self.subscriber.record(
            inner.next_sequence,
            self.operation_id,
            OperationClass::Status,
            TraceEventKind::Finished { outcome },
            true,
            finished_at,
        ));
        inner.next_sequence = inner.next_sequence.saturating_add(1);
        records
    }
}

impl Drop for TraceSubscription {
    fn drop(&mut self) {
        // Transport ownership, not the last producer Arc, controls admission.
        // Close it before receiver destruction, on every return/unwind path.
        // Only finish creates terminal records; never clear the global Weak,
        // which may already name a replacement collector.
        let mut inner = self
            .subscriber
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        inner.finished = true;
    }
}

fn utc_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn record_locked(
    inner: &mut Inner,
    now_ms: u64,
    operation_id: OperationId,
    operation: OperationClass,
    owner: Owner,
    kind: ShareSafeEventKind,
) {
    prune_expired(inner, now_ms);
    if matches!(owner, Owner::Account(_)) && !inner.rings.contains_key(&owner) {
        make_room_for_an_account(inner);
        if let Some(overflow_ms) = inner.evicted_watermark_overflow_ms {
            inner.ring_uncertain_before_ms.insert(owner, overflow_ms);
        }
    }
    let sequence = inner.next_sequence;
    inner.next_sequence = inner.next_sequence.saturating_add(1);
    let ring = inner.rings.entry(owner).or_default();
    let mut latest_evicted_ms: Option<u64> = None;
    while ring.len() >= MAX_SHARE_SAFE_EVENTS {
        if let Some(popped) = ring.pop_front() {
            latest_evicted_ms = Some(
                latest_evicted_ms.map_or(popped.recorded_ms, |prev| prev.max(popped.recorded_ms)),
            );
        }
    }
    if let Some(evicted_ms) = latest_evicted_ms {
        inner
            .ring_evicted_ms
            .entry(owner)
            .and_modify(|prev| *prev = (*prev).max(evicted_ms))
            .or_insert(evicted_ms);
    }
    ring.push_back(TimedShareSafeEvent {
        recorded_ms: now_ms,
        sequence,
        operation_id,
        operation,
        kind,
    });
}

/// Before an account without a ring gets one: when [`MAX_ACCOUNT_RINGS`]
/// accounts already keep one, drop the ring of the account whose latest
/// event is oldest. The daemon-wide and unresolved rings are never dropped
/// for an account. Preserves bounded, visibility-aware eviction timestamps so
/// root and the displaced account still observe `events_truncated_by_cap`
/// without leaking eviction activity to other non-root accounts.
fn make_room_for_an_account(inner: &mut Inner) {
    let accounts = inner
        .rings
        .keys()
        .filter(|owner| matches!(owner, Owner::Account(_)))
        .count();
    if accounts < MAX_ACCOUNT_RINGS {
        return;
    }
    let least_recent = inner
        .rings
        .iter()
        .filter(|(owner, _)| matches!(owner, Owner::Account(_)))
        .min_by_key(|(_, ring)| ring.back().map_or(0, |event| event.sequence))
        .map(|(owner, _)| *owner);
    if let Some(owner) = least_recent {
        let latest_event_ms = inner
            .rings
            .remove(&owner)
            .and_then(|ring| ring.iter().map(|event| event.recorded_ms).max());
        let prior_evicted_ms = inner.ring_evicted_ms.remove(&owner);
        inner.ring_uncertain_before_ms.remove(&owner);
        let evicted_ms = match (latest_event_ms, prior_evicted_ms) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let Some(ts) = evicted_ms {
            inner.account_ring_evicted_ms = Some(
                inner
                    .account_ring_evicted_ms
                    .map_or(ts, |prev| prev.max(ts)),
            );
            if let Owner::Account(uid) = owner {
                if !inner.evicted_account_watermarks.contains_key(&uid)
                    && inner.evicted_account_watermarks.len() >= MAX_EVICTED_ACCOUNT_WATERMARKS
                {
                    if let Some((oldest_uid, dropped_ts)) = inner
                        .evicted_account_watermarks
                        .iter()
                        .min_by_key(|(_, evicted_ts)| **evicted_ts)
                        .map(|(&u, &evicted_ts)| (u, evicted_ts))
                    {
                        inner.evicted_account_watermarks.remove(&oldest_uid);
                        inner.evicted_watermark_overflow_ms = Some(
                            inner
                                .evicted_watermark_overflow_ms
                                .map_or(dropped_ts, |prev| prev.max(dropped_ts)),
                        );
                    }
                }
                inner
                    .evicted_account_watermarks
                    .entry(uid)
                    .and_modify(|prev| *prev = (*prev).max(ts))
                    .or_insert(ts);
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct OperationScope {
    state: DiagnosticState,
    operation_id: OperationId,
    operation: OperationClass,
    /// Whose history the operation is; see [`Owner`].
    owner: Owner,
    finished: Arc<AtomicBool>,
    /// The capture time for the attempt record's `capture_ms` (ADR-0030
    /// §5), accumulated per capture round from the stage timings this
    /// scope relays; see [`CaptureSpan`].
    capture: Arc<Mutex<CaptureSpan>>,
    pub(super) guidance: Option<Arc<VerificationHint>>,
    pub(super) brightness_boost: Option<Arc<AtomicBool>>,
}

struct VerificationHintState {
    desired: Option<(irlume_common::AuthGuidance, Instant)>,
    cleared: bool,
}

/// The latest desired guidance state for this connection. The worker never
/// waits for the reader. Only sending a hint uses up the connection's
/// allowance.
pub(super) struct VerificationHint {
    extended: bool,
    state: Mutex<VerificationHintState>,
}

impl VerificationHint {
    pub(super) fn new(extended: bool) -> Self {
        Self {
            extended,
            state: Mutex::new(VerificationHintState {
                desired: None,
                cleared: false,
            }),
        }
    }

    pub(super) fn is_extended(&self) -> bool {
        self.extended
    }

    pub(super) fn desired_at(
        &self,
        now: Instant,
        shown: Option<irlume_common::AuthGuidance>,
    ) -> Option<irlume_common::AuthGuidance> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.extended {
            // Only the waiter knows whether the show reached the socket. Before
            // that, an unsent interval may be replaced. Afterward, latch its
            // first clear even if a new streak starts before the next poll.
            if shown.is_none() {
                guard.cleared = false;
            }
            if guard.cleared {
                return None;
            }
            return match guard.desired {
                Some((irlume_common::AuthGuidance::LookTowardCamera, end)) if now < end => {
                    Some(irlume_common::AuthGuidance::LookTowardCamera)
                }
                _ => None,
            };
        }
        match guard.desired {
            Some((hint, end)) if now < end => Some(hint),
            _ => None,
        }
    }

    pub(super) fn active_until(&self) -> Option<Instant> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.extended && guard.cleared {
            return None;
        }
        guard.desired.map(|(_, end)| end)
    }

    fn publish(&self, state: Option<(irlume_common::AuthGuidance, Instant)>) {
        let normalized = state.and_then(|(hint, end)| match hint {
            irlume_common::AuthGuidance::Clear | irlume_common::AuthGuidance::Unknown => None,
            other => Some((other, end)),
        });
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.extended {
            match normalized {
                Some((irlume_common::AuthGuidance::LookTowardCamera, end)) => {
                    guard.desired = Some((irlume_common::AuthGuidance::LookTowardCamera, end));
                }
                _ => {
                    guard.desired = None;
                    guard.cleared = true;
                }
            }
            return;
        }
        guard.desired = normalized;
    }
}

/// Capture time per round: a round runs from the start of its first
/// capture stage (its event's arrival minus its own duration) to the
/// arrival of its last, and closes when any non-overlapping stage reports,
/// so the detection, liveness and matching between retry rounds are not
/// counted. Concurrent roles overlap within a round; sequential roles add up.
#[derive(Default)]
struct CaptureSpan {
    /// A capture route started (setup, stream arming or a capture stage
    /// reported), whether or not a capture stage finished.
    reached: bool,
    round_start: Option<std::time::Instant>,
    round_end: Option<std::time::Instant>,
    closed_us: u64,
    longest_stage_us: u64,
}

/// What the operation's capture stages tell the attempt record (ADR-0030
/// §5): whether a camera was reached, and the capture time once a capture
/// stage reported.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CaptureEvidence {
    /// A capture route started: the camera was reached even when the
    /// attempt was cancelled or timed out before a capture stage reported.
    pub(crate) reached: bool,
    /// The closed rounds' wall time summed, at least the longest single
    /// stage; `None` when no capture stage reported.
    pub(crate) capture_ms: Option<u64>,
}

impl CaptureEvidence {
    /// A path that never reached a capture route.
    pub(crate) const NONE: Self = Self {
        reached: false,
        capture_ms: None,
    };
}

impl CaptureSpan {
    fn close_round(&mut self) {
        if let (Some(start), Some(end)) = (self.round_start.take(), self.round_end.take()) {
            self.closed_us = self.closed_us.saturating_add(
                u64::try_from(end.saturating_duration_since(start).as_micros()).unwrap_or(u64::MAX),
            );
        }
    }

    fn record_stage_at(
        &mut self,
        stage: irlume_common::diagnostics::TraceStage,
        elapsed_us: u64,
        now: Instant,
    ) {
        use irlume_common::diagnostics::TraceStage;
        match stage {
            // A capture route started; the camera is reached before any
            // capture stage can report.
            TraceStage::CaptureSetup
            | TraceStage::StreamArm
            | TraceStage::RateEstablishment
            | TraceStage::SequentialRgbStart
            | TraceStage::SequentialIrStart => {
                self.reached = true;
                self.close_round();
            }
            TraceStage::RgbCapture | TraceStage::IrCapture => {
                self.reached = true;
                let started = now
                    .checked_sub(Duration::from_micros(elapsed_us))
                    .unwrap_or(now);
                let start = self.round_start.map_or(started, |s| s.min(started));
                let end = self.round_end.map_or(now, |e| e.max(now));
                self.round_start = Some(start);
                self.round_end = Some(end);
                self.longest_stage_us = self.longest_stage_us.max(elapsed_us);
            }
            TraceStage::SequentialRgbSample | TraceStage::SequentialIrSample => {
                // Sequential grouped sample phases never overlap each other:
                // close any open concurrent round and sum each reported
                // sample duration directly without counting evaluation or
                // release teardown stages.
                self.reached = true;
                self.close_round();
                self.closed_us = self.closed_us.saturating_add(elapsed_us);
                self.longest_stage_us = self.longest_stage_us.max(elapsed_us);
            }
            TraceStage::SpeculativeIdentityInference => {
                // Speculative identity runs concurrently with the next
                // concurrent capture round and may report before, between, or
                // after the RGB and IR callbacks without closing the active
                // round or adding inference time to capture_ms.
            }
            // Any other stage reporting means the round's capture is over.
            _ => self.close_round(),
        }
    }

    fn evidence(&mut self) -> CaptureEvidence {
        let capture_ms = (self.longest_stage_us > 0).then(|| {
            self.close_round();
            (self.closed_us / 1000).max(self.longest_stage_us.div_ceil(1000))
        });
        CaptureEvidence {
            reached: self.reached,
            capture_ms,
        }
    }
}

impl OperationScope {
    pub(crate) const fn operation_id(&self) -> OperationId {
        self.operation_id
    }

    /// Whose history this operation is, as [`DiagnosticState::begin_for`]
    /// was given it; live status uses it for the same reader rule.
    pub(crate) const fn owner(&self) -> Owner {
        self.owner
    }

    /// The capture evidence so far (ADR-0030 §5); a still-open capture
    /// round closes here.
    pub(crate) fn capture_evidence(&self) -> CaptureEvidence {
        let mut span = self.capture.lock().unwrap_or_else(|e| e.into_inner());
        span.evidence()
    }

    fn emit_trace_with_instant(&self, kind: TraceEventKind, now: Instant) {
        if let TraceEventKind::StageTiming { stage, elapsed_us } = &kind {
            let mut span = self.capture.lock().unwrap_or_else(|e| e.into_inner());
            span.record_stage_at(*stage, *elapsed_us, now);
        }
        if !self.finished.load(Ordering::Acquire) {
            self.state
                .emit_trace(self.operation_id, self.operation, kind);
        }
    }

    #[cfg(test)]
    pub(crate) const fn operation_class(&self) -> OperationClass {
        self.operation
    }

    pub(crate) fn emit(&self, kind: ShareSafeEventKind) {
        if self.state.record_if_unfinished(
            self.operation_id,
            self.operation,
            self.owner,
            kind.clone(),
            &self.finished,
        ) {
            self.state.emit_trace(
                self.operation_id,
                self.operation,
                TraceEventKind::Shared { transition: kind },
            );
        }
    }

    pub(crate) fn finish(&self, outcome: CategoricalOutcome) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let kind = ShareSafeEventKind::OperationFinished { outcome };
        self.state
            .record(self.operation_id, self.operation, self.owner, kind.clone());
        self.state.emit_trace(
            self.operation_id,
            self.operation,
            TraceEventKind::Shared { transition: kind },
        );
    }

    pub(crate) fn snapshot(&self, since: Duration) -> SupportSnapshot {
        self.state
            .snapshot_for_operation(since, 0, Some(self.operation_id))
    }

    pub(crate) fn published_context(&self) -> bool {
        self.state.context_published_by(self.operation_id)
    }
}

impl DiagnosticSink for OperationScope {
    fn wants_verification_guidance(&self) -> bool {
        self.guidance.is_some()
    }

    fn wants_extended_verification_guidance(&self) -> bool {
        self.guidance
            .as_ref()
            .is_some_and(|hint| hint.is_extended())
    }

    fn verification_guidance(&self, state: Option<(irlume_common::AuthGuidance, Instant)>) {
        if let Some(hint) = &self.guidance {
            hint.publish(state);
        }
    }

    fn wants_brightness_boost(&self) -> bool {
        self.brightness_boost.is_some()
    }

    fn brightness_boost(&self, active: bool) {
        if let Some(flag) = &self.brightness_boost {
            flag.store(active, Ordering::Release);
        }
    }

    fn emit_share_safe(&self, kind: ShareSafeEventKind) {
        self.emit(kind);
    }

    fn emit_trace(&self, kind: TraceEventKind) {
        self.emit_trace_with_instant(kind, std::time::Instant::now());
    }

    fn publish_support_context(
        &self,
        capture: CaptureStatus,
        cameras: Vec<SanitizedCameraContext>,
    ) {
        if !self.finished.load(Ordering::Acquire) {
            self.state
                .publish_support_context(self.operation_id, capture, cameras);
        }
    }
}

/// Drop every event older than [`MAX_HISTORY_MS`], and a ring left empty.
fn prune_expired(inner: &mut Inner, now_ms: u64) {
    let cutoff = now_ms.saturating_sub(MAX_HISTORY_MS);
    inner.rings.retain(|_, events| {
        events.retain(|event| event.recorded_ms >= cutoff);
        !events.is_empty()
    });
    inner
        .ring_evicted_ms
        .retain(|_, evicted_ms| *evicted_ms >= cutoff);
    inner
        .evicted_account_watermarks
        .retain(|_, evicted_ms| *evicted_ms >= cutoff);
    if inner
        .account_ring_evicted_ms
        .is_some_and(|evicted_ms| evicted_ms < cutoff)
    {
        inner.account_ring_evicted_ms = None;
    }
    if inner
        .evicted_watermark_overflow_ms
        .is_some_and(|evicted_ms| evicted_ms < cutoff)
    {
        inner.evicted_watermark_overflow_ms = None;
    }
    inner
        .ring_uncertain_before_ms
        .retain(|owner, uncertain_ms| *uncertain_ms >= cutoff && inner.rings.contains_key(owner));
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::diagnostics::{
        CameraRoleLabel, CaptureSchedule, CaptureScheduleSource, CategoricalOutcome, DigestToken,
        ExactFraction, ExactStreamContract, FourCc, QualificationState, SafeLabel,
        ShareSafeEventKind,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct FakeClock(AtomicU64);

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl FakeClock {
        fn advance(&self, duration: std::time::Duration) {
            self.0.fetch_add(
                u64::try_from(duration.as_millis()).unwrap(),
                Ordering::Relaxed,
            );
        }
    }

    fn selected() -> ShareSafeEventKind {
        ShareSafeEventKind::CaptureScheduleSelected {
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::SequentialDefault,
        }
    }

    fn camera() -> SanitizedCameraContext {
        let stream = ExactStreamContract {
            width: 640,
            height: 480,
            fourcc: FourCc::new(*b"YUYV").unwrap(),
            interval: ExactFraction::new(1, 30).unwrap(),
        };
        SanitizedCameraContext {
            vid: 0x046d,
            pid: 0x085e,
            role: CameraRoleLabel::Rgb,
            interface_number: 0,
            driver: SafeLabel::new("uvcvideo").unwrap(),
            backend: SafeLabel::new("uvc-v4l2").unwrap(),
            speed_millimbps: 5_000_000,
            controller: SafeLabel::new("0000:0d:00.3").unwrap(),
            usb_bus: 4,
            usb_port_chain: vec![2],
            lifecycle_generation: 3,
            serial_present: true,
            descriptor_token: DigestToken::from_bytes([1; 8]),
            qualification_token: Some(DigestToken::from_bytes([2; 8])),
            uvc_descriptor: None,
            requested: stream.clone(),
            accepted: stream,
        }
    }

    #[test]
    fn latest_support_context_is_retained_without_reopening_a_camera() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::SupportProbe);
        let capture = CaptureStatus {
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            runtime_context: Some(DigestToken::from_bytes([3; 8])),
            qualification_state: QualificationState::MeasuredSequential,
            qualification_reason: None,
            qualification_context: Some(DigestToken::from_bytes([2; 8])),
            runtime_degradation: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            context_source: None,
            context_age: None,
        };

        operation.publish_support_context(capture.clone(), vec![camera()]);
        let snapshot = operation.snapshot(Duration::from_secs(60));
        let mut expected_live = capture.clone();
        expected_live.context_source = Some(CaptureContextSource::LiveProbe);
        expected_live.context_age = Some(CaptureContextAge::CurrentOperation);

        assert_eq!(snapshot.capture(), Some(&expected_live));
        assert_eq!(snapshot.cameras(), &[camera()]);

        let passive = state.snapshot(Duration::from_secs(60));
        let mut expected_retained = capture;
        expected_retained.context_source = Some(CaptureContextSource::Retained);
        expected_retained.context_age = Some(CaptureContextAge::Under1m);
        assert_eq!(passive.capture(), Some(&expected_retained));
    }

    #[test]
    fn history_keeps_at_most_256_events_and_30_minutes() {
        let clock = std::sync::Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(clock.clone());
        for _ in 0..300 {
            let operation = state.begin(OperationClass::Authentication);
            operation.emit(selected());
        }
        assert_eq!(
            state
                .snapshot(std::time::Duration::from_secs(1_800))
                .events()
                .len(),
            256
        );
        clock.advance(std::time::Duration::from_secs(1_801));
        assert!(state
            .snapshot(std::time::Duration::from_secs(1_800))
            .events()
            .is_empty());
    }

    /// Root reads every retained event. Another account reads the events of
    /// its own operations and of daemon-wide ones only, never another
    /// account's or an unresolved one's, whatever their class, and is told
    /// the list is partial even when nothing was left out.
    #[test]
    fn a_reader_other_than_root_sees_only_its_own_and_daemon_wide_operations() {
        let state = DiagnosticState::default();
        let theirs = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        theirs.emit(selected());
        theirs.finish(CategoricalOutcome::Denied);
        let mine = state.begin_for(OperationClass::Authentication, Owner::Account(2_000));
        mine.finish(CategoricalOutcome::Granted);
        let unresolved = state.begin_for(OperationClass::Authentication, Owner::Unresolved);
        unresolved.finish(CategoricalOutcome::Granted);
        let their_enrollment = state.begin_for(OperationClass::Enrollment, Owner::Account(1_000));
        their_enrollment.emit(selected());
        their_enrollment.finish(CategoricalOutcome::Completed);
        let my_update = state.begin_for(OperationClass::Status, Owner::Account(2_000));
        my_update.finish(CategoricalOutcome::Completed);
        let unresolved_update = state.begin_for(OperationClass::Status, Owner::Unresolved);
        unresolved_update.finish(CategoricalOutcome::Failed);
        let daemon = state.begin(OperationClass::CameraDiagnostics);
        daemon.emit(selected());
        daemon.finish(CategoricalOutcome::Completed);
        let since = Duration::from_secs(60);
        let operations = |snapshot: &SupportSnapshot| {
            snapshot
                .events()
                .iter()
                .map(|event| event.operation_id)
                .collect::<Vec<_>>()
        };
        let withheld = [SupportUnavailable {
            section: SupportSection::RecentEvents,
            reason: UnavailableReason::NotAuthorized,
        }];

        let root = state.snapshot_for(since, 0);
        // Root's view is the unfiltered snapshot. Taken a moment apart, the
        // two may differ in their clock fields (uptime, event ages), so
        // everything but those is compared.
        let untimed = |snapshot: &SupportSnapshot| {
            (
                snapshot
                    .events()
                    .iter()
                    .map(|event| {
                        (
                            event.sequence,
                            event.operation_id,
                            event.operation,
                            format!("{:?}", event.kind),
                        )
                    })
                    .collect::<Vec<_>>(),
                snapshot.unavailable().to_vec(),
            )
        };
        assert_eq!(untimed(&root), untimed(&state.snapshot(since)));
        assert_eq!(
            operations(&root),
            [
                theirs.operation_id,
                theirs.operation_id,
                mine.operation_id,
                unresolved.operation_id,
                their_enrollment.operation_id,
                their_enrollment.operation_id,
                my_update.operation_id,
                unresolved_update.operation_id,
                daemon.operation_id,
                daemon.operation_id,
            ]
        );
        assert!(root.unavailable().is_empty());

        let own = state.snapshot_for(since, 2_000);
        assert_eq!(
            operations(&own),
            [
                mine.operation_id,
                my_update.operation_id,
                daemon.operation_id,
                daemon.operation_id,
            ]
        );
        assert_eq!(own.unavailable(), withheld.as_slice());

        let stranger = state.snapshot_for(since, 3_000);
        assert_eq!(
            operations(&stranger),
            [daemon.operation_id, daemon.operation_id]
        );
        assert_eq!(stranger.unavailable(), withheld.as_slice());

        // With nothing of another account retained the marker is the same,
        // so it says nothing about whether another account did anything.
        let quiet = DiagnosticState::default();
        quiet
            .begin(OperationClass::Enrollment)
            .finish(CategoricalOutcome::Completed);
        assert_eq!(
            quiet.snapshot_for(since, 3_000).unavailable(),
            withheld.as_slice()
        );
    }

    /// The ring numbers every event it keeps, so a reader other than root
    /// reads its events numbered afresh from 1, and its view is the same
    /// whether or not other accounts authenticated in between. Root reads
    /// the ring's own numbers.
    #[test]
    fn a_reader_other_than_root_reads_no_gap_where_events_were_left_out() {
        let since = Duration::from_secs(60);
        let record = |state: &DiagnosticState, others: bool| {
            state
                .begin(OperationClass::Enrollment)
                .finish(CategoricalOutcome::Completed);
            if others {
                let theirs = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
                theirs.emit(selected());
                theirs.finish(CategoricalOutcome::Denied);
                state
                    .begin_for(OperationClass::Authentication, Owner::Unresolved)
                    .finish(CategoricalOutcome::Granted);
            }
            state
                .begin_for(OperationClass::Authentication, Owner::Account(2_000))
                .finish(CategoricalOutcome::Granted);
            state
                .begin(OperationClass::CameraDiagnostics)
                .finish(CategoricalOutcome::Completed);
        };
        let busy = DiagnosticState::default();
        record(&busy, true);
        let quiet = DiagnosticState::default();
        record(&quiet, false);
        let view = |state: &DiagnosticState, uid: u32| {
            state
                .snapshot_for(since, uid)
                .events()
                .iter()
                .map(|event| (event.sequence, event.operation, event.kind.clone()))
                .collect::<Vec<_>>()
        };
        let numbers = |state: &DiagnosticState, uid: u32| {
            view(state, uid)
                .into_iter()
                .map(|(sequence, ..)| sequence)
                .collect::<Vec<_>>()
        };

        assert_eq!(numbers(&busy, 2_000), [1, 2, 3]);
        assert_eq!(view(&busy, 2_000), view(&quiet, 2_000));
        assert_eq!(numbers(&busy, 3_000), [1, 2]);
        assert_eq!(view(&busy, 3_000), view(&quiet, 3_000));
        assert_eq!(numbers(&busy, 0), [1, 2, 3, 4, 5, 6]);
        assert_eq!(numbers(&quiet, 0), [1, 2, 3]);
    }

    /// Events a reader may not read never take the place of events it may:
    /// hundreds of other accounts' and unresolved events recorded between
    /// a reader's own leave its view as it is on a daemon where nothing
    /// else happened. Root still reads the latest 256 events of every
    /// account, numbered by the daemon's sequence without a gap.
    #[test]
    fn other_accounts_events_do_not_displace_a_readers_own() {
        let since = Duration::from_secs(1_800);
        let record = |state: &DiagnosticState, others: bool| {
            for _ in 0..20 {
                state
                    .begin(OperationClass::CameraDiagnostics)
                    .finish(CategoricalOutcome::Completed);
                let mine = state.begin_for(OperationClass::Authentication, Owner::Account(2_000));
                mine.emit(selected());
                mine.finish(CategoricalOutcome::Granted);
                if others {
                    for _ in 0..15 {
                        let theirs =
                            state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
                        theirs.emit(selected());
                        theirs.finish(CategoricalOutcome::Denied);
                    }
                    for _ in 0..5 {
                        state
                            .begin_for(OperationClass::Enrollment, Owner::Unresolved)
                            .finish(CategoricalOutcome::Failed);
                    }
                }
            }
        };
        let busy = DiagnosticState::default();
        record(&busy, true);
        let quiet = DiagnosticState::default();
        record(&quiet, false);
        let view = |state: &DiagnosticState, uid: u32| {
            state
                .snapshot_for(since, uid)
                .events()
                .iter()
                .map(|event| (event.sequence, event.operation, event.kind.clone()))
                .collect::<Vec<_>>()
        };

        // 20 daemon-wide events and 40 of its own, all of them.
        assert_eq!(view(&quiet, 2_000).len(), 60);
        assert_eq!(view(&busy, 2_000), view(&quiet, 2_000));
        assert_eq!(view(&busy, 3_000).len(), 20);
        assert_eq!(view(&busy, 3_000), view(&quiet, 3_000));
        // 20 rounds of 38 events: root reads the last 256 of the 760.
        let root: Vec<u64> = view(&busy, 0)
            .into_iter()
            .map(|(sequence, ..)| sequence)
            .collect();
        assert_eq!(root, (505..=760).collect::<Vec<_>>());
    }

    /// A reader's view lists the latest 256 events it may read, numbered
    /// from 1, even when its own and the daemon-wide rings hold more.
    #[test]
    fn a_readers_view_lists_its_latest_events_numbered_from_1() {
        let state = DiagnosticState::default();
        for _ in 0..200 {
            state
                .begin(OperationClass::CameraDiagnostics)
                .finish(CategoricalOutcome::Completed);
            state
                .begin_for(OperationClass::Authentication, Owner::Account(2_000))
                .finish(CategoricalOutcome::Granted);
        }
        let own = state.snapshot_for(Duration::from_secs(1_800), 2_000);
        let numbers: Vec<u64> = own.events().iter().map(|event| event.sequence).collect();
        assert_eq!(numbers, (1..=256).collect::<Vec<_>>());
        assert_eq!(
            own.events().last().map(|event| event.operation),
            Some(OperationClass::Authentication),
            "the latest event is the account's last"
        );
        let root: Vec<u64> = state
            .snapshot(Duration::from_secs(1_800))
            .events()
            .iter()
            .map(|event| event.sequence)
            .collect();
        assert_eq!(root, (145..=400).collect::<Vec<_>>());
    }

    /// At most 32 accounts keep a ring. Another account displaces the ring
    /// of the account whose latest event is oldest, never the daemon-wide
    /// or unresolved ring, so what the daemon keeps stays bounded however
    /// many uids record events.
    #[test]
    fn only_a_33rd_account_displaces_an_account_ring() {
        let since = Duration::from_secs(1_800);
        let state = DiagnosticState::default();
        let record = |owner: Owner| {
            state
                .begin_for(OperationClass::Authentication, owner)
                .finish(CategoricalOutcome::Denied);
        };
        let events_of = |uid: u32| state.snapshot_for(since, uid).events().len();
        state
            .begin(OperationClass::CameraDiagnostics)
            .finish(CategoricalOutcome::Completed);
        record(Owner::Unresolved);
        let accounts = u32::try_from(MAX_ACCOUNT_RINGS).unwrap();
        for uid in 1..=accounts {
            record(Owner::Account(uid));
        }
        // Account 1 records again, so account 2 is now the least recent.
        record(Owner::Account(1));
        for uid in 1..=accounts {
            assert_eq!(events_of(uid), 1 + usize::from(uid == 1) + 1, "{uid}");
        }

        record(Owner::Account(accounts + 1));
        assert_eq!(events_of(2), 1, "account 2's ring made way");
        assert_eq!(events_of(1), 3);
        assert_eq!(events_of(3), 2);
        assert_eq!(events_of(accounts + 1), 2);
        let root = state.snapshot(since);
        assert_eq!(
            root.events()
                .iter()
                .filter(|event| event.operation == OperationClass::CameraDiagnostics)
                .count(),
            1,
            "the daemon-wide ring stays"
        );
        // The daemon-wide and unresolved events, account 1's two, one each
        // of the 30 other accounts left, and account 33's.
        assert_eq!(root.events().len(), 1 + 1 + 2 + 30 + 1);

        for uid in 1_000..2_000 {
            for _ in 0..3 {
                record(Owner::Account(uid));
            }
        }
        let inner = state.shared.inner.lock().unwrap();
        let accounts_kept = inner
            .rings
            .keys()
            .filter(|owner| matches!(owner, Owner::Account(_)))
            .count();
        assert_eq!(accounts_kept, MAX_ACCOUNT_RINGS);
        assert_eq!(inner.rings.len(), MAX_ACCOUNT_RINGS + 2);
        assert!(inner
            .rings
            .values()
            .all(|ring| ring.len() <= MAX_SHARE_SAFE_EVENTS));
    }

    #[test]
    fn daemon_generates_one_opaque_id_for_all_events_in_a_request() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::Authentication);
        operation.emit(selected());
        operation.finish(CategoricalOutcome::Denied);
        let events = state
            .snapshot(std::time::Duration::from_secs(60))
            .events()
            .to_vec();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].operation_id, events[1].operation_id);
        assert_ne!(events[0].operation_id.as_bytes(), &[0; 16]);
    }

    #[test]
    fn finishing_cloned_scopes_records_exactly_one_terminal_event() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::Enrollment);
        operation.clone().finish(CategoricalOutcome::Completed);
        operation.finish(CategoricalOutcome::Failed);
        operation.emit(selected());
        let events = state
            .snapshot(std::time::Duration::from_secs(60))
            .events()
            .to_vec();
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0].kind,
            ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Completed
            }
        ));
    }

    #[test]
    fn trace_subscription_is_root_only_and_single_owner() {
        let state = DiagnosticState::default();
        assert!(matches!(
            state.subscribe_trace(1_000, 60_000, None),
            Err(TraceSubscribeError::NotRoot)
        ));
        let subscription = state.subscribe_trace(0, 60_000, None).unwrap();
        assert!(matches!(
            state.subscribe_trace(0, 60_000, None),
            Err(TraceSubscribeError::Busy)
        ));
        drop(subscription);
        assert!(state.subscribe_trace(0, 60_000, None).is_ok());
    }

    #[test]
    fn trace_deadline_is_checked_after_a_waiting_producer_acquires_the_lock() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::Status);
        let subscription = state
            .subscribe_trace(0, 20, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let startup = subscription.recv_timeout(Duration::ZERO).unwrap();
        let guard = subscription.subscriber.inner.lock().unwrap();
        let (started, producer_started) = std::sync::mpsc::channel();
        let producer = std::thread::spawn(move || {
            started.send(()).unwrap();
            operation.emit_trace(TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::IdentityInference,
                elapsed_us: 424_242,
            });
        });
        producer_started
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        drop(guard);
        producer.join().unwrap();
        let mut records = vec![startup];
        records.extend(subscription.receiver.try_iter());
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert!(subscription.finish(CategoricalOutcome::Failed).is_empty());
        assert_eq!(records.iter().filter(|record| record.terminal).count(), 1);
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(
            !records.iter().any(|record| matches!(
                record.event,
                TraceEventKind::StageTiming {
                    elapsed_us: 424_242,
                    ..
                }
            )),
            "an event waiting across expiry was admitted: {records:?}"
        );
    }

    #[test]
    fn trace_deadline_startup_precedes_publication_to_concurrent_producers() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::Status);
        let entropy = state.shared.entropy.lock().unwrap();
        let subscribing = state.clone();
        let (started, started_receiver) = std::sync::mpsc::channel();
        let producer = std::thread::spawn(move || {
            started.send(()).unwrap();
            subscribing
                .subscribe_trace(0, 1_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
                .unwrap()
        });
        started_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let wait_until = Instant::now() + Duration::from_millis(100);
        let mut published_before_initialization = false;
        while Instant::now() < wait_until {
            let visible = state
                .shared
                .trace
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some();
            if visible {
                published_before_initialization = true;
                operation.emit_trace(TraceEventKind::StageTiming {
                    stage: irlume_common::diagnostics::TraceStage::IdentityInference,
                    elapsed_us: 1,
                });
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(entropy);
        let subscription = producer.join().unwrap();
        if !published_before_initialization {
            operation.emit_trace(TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::IdentityInference,
                elapsed_us: 1,
            });
        }
        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert!(
            matches!(records[0].event, TraceEventKind::TraceStarted { .. }),
            "startup was published after a producer record: {records:?}"
        );
        assert!(!published_before_initialization);
    }

    #[test]
    fn trace_expired_owner_can_be_replaced_without_old_cleanup_erasing_the_new_owner() {
        let state = DiagnosticState::default();
        let operation = state.begin(OperationClass::Status);
        let old = state
            .subscribe_trace(0, 1, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let new = state
            .subscribe_trace(0, 5_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let old_terminal = old.finish(CategoricalOutcome::Completed);
        assert_eq!(
            old_terminal.iter().filter(|record| record.terminal).count(),
            1
        );
        drop(old);
        assert!(matches!(
            state.subscribe_trace(0, 5_000, Some(CURRENT_TRACE_SCHEMA_VERSION)),
            Err(TraceSubscribeError::Busy)
        ));
        operation.emit_trace(TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::IdentityInference,
            elapsed_us: 7,
        });
        let mut records: Vec<_> = new.receiver.try_iter().collect();
        records.extend(new.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 3);
        assert!(matches!(
            records[0].event,
            TraceEventKind::TraceStarted { .. }
        ));
        assert!(matches!(
            records[1].event,
            TraceEventKind::StageTiming { elapsed_us: 7, .. }
        ));
        assert!(records[2].terminal);
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
    }

    #[test]
    fn trace_transport_drop_closes_collection_with_a_suspended_producer_arc() {
        let state = DiagnosticState::default();
        let subscription = state
            .subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let retained_producer = subscription.subscriber.clone();
        let old_operation = subscription.operation_id;
        // The producer has upgraded the global Weak but has not called emit.
        // Transport teardown must close admission even while that Arc survives.
        drop(subscription);
        let closed_before_producer_resume = !retained_producer.is_collecting();
        let replacement = state.subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap_or_else(|error| panic!("transport ended but replacement refused: {error:?}; closed_before_resume={closed_before_producer_resume}"));
        assert!(closed_before_producer_resume);
        retained_producer.emit(
            old_operation,
            OperationClass::Status,
            TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::IdentityInference,
                elapsed_us: 424_242,
            },
        );
        drop(retained_producer);
        let mut records: Vec<_> = replacement.receiver.try_iter().collect();
        records.extend(replacement.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0].event,
            TraceEventKind::TraceStarted { .. }
        ));
        assert!(records[1].terminal);
    }

    #[test]
    fn trace_startup_control_survives_initialization_delayed_beyond_a_one_ms_window() {
        let limits = TraceLimits::bounded(1);
        let started_at = Instant::now();
        let deadline = started_at + Duration::from_millis(1);
        std::thread::sleep(Duration::from_millis(20));
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let subscriber = Arc::new(TraceSubscriber {
            sender,
            inner: Mutex::new(TraceInner {
                next_sequence: 0,
                pending_dropped: 0,
                emitted_bytes: 0,
                finished: false,
            }),
            limits,
            started_at,
            deadline,
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
        });
        let operation_id = OperationId::from_bytes([42; 16]);
        let mut inner = subscriber.inner.lock().unwrap();
        assert!(subscriber.try_send_locked(
            &mut inner,
            operation_id,
            OperationClass::Status,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle
            },
            false,
            started_at,
        ));
        drop(inner);
        subscriber.emit(
            operation_id,
            OperationClass::Status,
            TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::IdentityInference,
                elapsed_us: 424_242,
            },
        );
        let subscription = TraceSubscription {
            subscriber,
            receiver,
            operation_id,
        };
        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0].event,
            TraceEventKind::TraceStarted { .. }
        ));
        assert_eq!(records[0].sequence, 0);
        assert_eq!(records[0].monotonic_us, 0);
        assert!(records[1].terminal);
        assert_eq!(records[1].sequence, 1);
        assert!(subscription
            .finish(CategoricalOutcome::Completed)
            .is_empty());
    }

    #[test]
    fn trace_negotiation_defaults_to_legacy_and_rejects_unknown_versions_without_ownership() {
        let state = DiagnosticState::default();
        for unsupported in [0, CURRENT_TRACE_SCHEMA_VERSION + 1, u32::MAX] {
            assert!(matches!(
                state.subscribe_trace(0, 60_000, Some(unsupported)),
                Err(TraceSubscribeError::UnsupportedSchema)
            ));
        }
        for (requested, expected) in [
            (None, 1),
            (Some(1), 1),
            (Some(2), 2),
            (Some(3), 3),
            (Some(4), 4),
            (Some(5), 5),
            (Some(6), 6),
            (Some(7), 7),
            (Some(8), 8),
        ] {
            let subscription = state.subscribe_trace(0, 60_000, requested).unwrap();
            let mut records: Vec<_> = subscription.receiver.try_iter().collect();
            records.extend(subscription.finish(CategoricalOutcome::Completed));
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|record| record.trace_schema == expected));
        }
    }

    #[test]
    fn modern_trace_delivers_refusal_and_identity_release_timings() {
        use irlume_common::diagnostics::{TraceRefusalReason, TraceStage};
        let state = DiagnosticState::default();
        let subscription = state.subscribe_trace(0, 60_000, Some(2)).unwrap();
        let operation = state.begin(OperationClass::Authentication);
        let expected = [
            TraceEventKind::AuthenticationRefusal {
                reason: TraceRefusalReason::RgbPadPending,
            },
            TraceEventKind::StageTiming {
                stage: TraceStage::IdentityInference,
                elapsed_us: 12,
            },
            TraceEventKind::StageTiming {
                stage: TraceStage::StreamOwnerRelease,
                elapsed_us: 34,
            },
        ];
        for event in &expected {
            operation.emit_trace(event.clone());
        }
        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 5);
        assert!(records.iter().all(|record| record.trace_schema == 2));
        for (record, expected) in records[1..4].iter().zip(expected) {
            assert_eq!(record.event, expected);
            assert_eq!(record.operation_id, operation.operation_id);
            assert_eq!(record.operation, OperationClass::Authentication);
        }
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(records.last().unwrap().terminal);
    }

    #[test]
    fn legacy_trace_omits_new_events_before_queue_drop_and_sequence_accounting() {
        use irlume_common::diagnostics::{TraceRefusalReason, TraceStage};
        let state = DiagnosticState::default();
        // The initial record fills this queue. New vocabulary must neither
        // consume capacity nor be misreported as a lost legacy record.
        let subscription = state
            .subscribe_trace_with_capacity(0, 60_000, None, 1)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        for _ in 0..100 {
            operation.emit_trace(TraceEventKind::AuthenticationRefusal {
                reason: TraceRefusalReason::RgbPadPending,
            });
            for stage in [
                TraceStage::IdentityInference,
                TraceStage::StreamOwnerRelease,
            ] {
                operation.emit_trace(TraceEventKind::StageTiming {
                    stage,
                    elapsed_us: 12,
                });
            }
        }
        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        // Ordinary events still take the next sequence and remain deliverable.
        operation.emit(selected());
        records.extend(subscription.receiver.try_iter());
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|record| record.trace_schema == 1));
        assert!(matches!(records[1].event, TraceEventKind::Shared { .. }));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(!records
            .iter()
            .any(|record| matches!(record.event, TraceEventKind::EventsDropped { .. })));
        assert!(records.last().unwrap().terminal);
    }

    /// A schema 3 subscriber keeps working and never receives the schema 4
    /// setup/finalization stages; a schema 4 subscriber receives them.
    #[test]
    fn schema_3_subscriber_omits_setup_and_finalization_stages() {
        use irlume_common::diagnostics::TraceStage;
        let state = DiagnosticState::default();
        let older = state
            .subscribe_trace_with_capacity(0, 60_000, Some(V3_TRACE_SCHEMA_VERSION), 8)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        for stage in [
            TraceStage::CaptureSetup,
            TraceStage::Finalization,
            TraceStage::CredentialUnseal,
        ] {
            operation.emit_trace(TraceEventKind::StageTiming {
                stage,
                elapsed_us: 7,
            });
        }
        let mut records: Vec<_> = older.receiver.try_iter().collect();
        records.extend(older.finish(CategoricalOutcome::Completed));
        assert!(records.iter().all(|record| record.trace_schema == 3));
        let stages: Vec<_> = records
            .iter()
            .filter_map(|record| match record.event {
                TraceEventKind::StageTiming { stage, .. } => Some(stage),
                _ => None,
            })
            .collect();
        assert_eq!(stages, [TraceStage::CredentialUnseal], "{records:?}");
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        drop(operation);
        drop(older);

        let v4 = state
            .subscribe_trace_with_capacity(0, 60_000, Some(V4_TRACE_SCHEMA_VERSION), 8)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        for stage in [TraceStage::CaptureSetup, TraceStage::Finalization] {
            operation.emit_trace(TraceEventKind::StageTiming {
                stage,
                elapsed_us: 7,
            });
        }
        let records: Vec<_> = v4.receiver.try_iter().collect();
        let stages: Vec<_> = records
            .iter()
            .filter_map(|record| match record.event {
                TraceEventKind::StageTiming { stage, .. } => Some(stage),
                _ => None,
            })
            .collect();
        assert_eq!(stages, [TraceStage::CaptureSetup, TraceStage::Finalization]);
        assert!(records.iter().all(|record| record.trace_schema == 4));
    }

    /// A schema 4 subscriber (the previous current tier) keeps working and
    /// never receives the schema 5 sequential capture phases or the grouped
    /// evaluation, before queue, sequence and drop accounting; a schema 5
    /// subscriber receives them in emission order.
    #[test]
    fn schema_4_subscriber_omits_sequential_capture_stages() {
        use irlume_common::diagnostics::TraceStage;
        const SCHEMA_5: [TraceStage; 7] = [
            TraceStage::SequentialRgbStart,
            TraceStage::SequentialRgbSample,
            TraceStage::SequentialRgbRelease,
            TraceStage::SequentialIrStart,
            TraceStage::SequentialIrSample,
            TraceStage::SequentialIrRelease,
            TraceStage::GroupedEvaluation,
        ];
        let stages_of = |records: &[TraceRecord]| -> Vec<TraceStage> {
            records
                .iter()
                .filter_map(|record| match record.event {
                    TraceEventKind::StageTiming { stage, .. } => Some(stage),
                    _ => None,
                })
                .collect()
        };
        let state = DiagnosticState::default();
        // The initial record and the one real stage fill this queue: the
        // omitted stages must neither take capacity nor count as drops.
        let older = state
            .subscribe_trace_with_capacity(0, 60_000, Some(V4_TRACE_SCHEMA_VERSION), 2)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        operation.emit_trace(TraceEventKind::StageTiming {
            stage: TraceStage::CaptureSetup,
            elapsed_us: 7,
        });
        for _ in 0..10 {
            for stage in SCHEMA_5 {
                operation.emit_trace(TraceEventKind::StageTiming {
                    stage,
                    elapsed_us: 7,
                });
            }
        }
        let mut records: Vec<_> = older.receiver.try_iter().collect();
        records.extend(older.finish(CategoricalOutcome::Completed));
        assert!(records.iter().all(|record| record.trace_schema == 4));
        assert_eq!(
            stages_of(&records),
            [TraceStage::CaptureSetup],
            "{records:?}"
        );
        assert!(!records
            .iter()
            .any(|record| matches!(record.event, TraceEventKind::EventsDropped { .. })));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(records.last().unwrap().terminal);
        drop(operation);
        drop(older);

        // Named by tier, not as "current": schema 6 is current now and this
        // subscriber is the one that negotiated the tier under test.
        let schema_5 = state
            .subscribe_trace_with_capacity(0, 60_000, Some(V5_TRACE_SCHEMA_VERSION), 16)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        for stage in SCHEMA_5 {
            operation.emit_trace(TraceEventKind::StageTiming {
                stage,
                elapsed_us: 7,
            });
        }
        let records: Vec<_> = schema_5.receiver.try_iter().collect();
        assert_eq!(stages_of(&records), SCHEMA_5);
        assert!(records.iter().all(|record| record.trace_schema == 5));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
    }

    /// A schema 5 subscriber (the previous current tier) keeps working and
    /// never receives the schema 6 rate evidence, before queue, sequence
    /// and drop accounting; a schema 6 subscriber receives it in emission
    /// order and every earlier event with it.
    #[test]
    fn schema_5_subscriber_omits_rate_evidence() {
        use irlume_common::diagnostics::{CameraRoleLabel, RateEvidenceDecision, TraceStage};
        let rate_evidence =
            |role: CameraRoleLabel, decision: RateEvidenceDecision| TraceEventKind::RateEvidence {
                role,
                decision,
                deltas: 30,
                probe_deltas: None,
                offset_us: 0,
                elapsed_us: 7,
                parked_startup_buffers: None,
            };
        let evidence_of = |records: &[TraceRecord]| -> Vec<CameraRoleLabel> {
            records
                .iter()
                .filter_map(|record| match record.event {
                    TraceEventKind::RateEvidence { role, .. } => Some(role),
                    _ => None,
                })
                .collect()
        };
        let state = DiagnosticState::default();
        // The initial record and the one real stage fill this queue: the
        // omitted records must neither take capacity nor count as drops.
        let older = state
            .subscribe_trace_with_capacity(0, 60_000, Some(V5_TRACE_SCHEMA_VERSION), 2)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        operation.emit_trace(TraceEventKind::StageTiming {
            stage: TraceStage::RateEstablishment,
            elapsed_us: 7,
        });
        for _ in 0..10 {
            for role in [CameraRoleLabel::Rgb, CameraRoleLabel::Ir] {
                operation.emit_trace(rate_evidence(role, RateEvidenceDecision::FullWindow));
            }
        }
        let mut records: Vec<_> = older.receiver.try_iter().collect();
        records.extend(older.finish(CategoricalOutcome::Completed));
        assert!(records.iter().all(|record| record.trace_schema == 5));
        assert_eq!(evidence_of(&records), Vec::new(), "{records:?}");
        assert!(
            records.iter().any(|record| matches!(
                record.event,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RateEstablishment,
                    ..
                }
            )),
            "{records:?}"
        );
        assert!(!records
            .iter()
            .any(|record| matches!(record.event, TraceEventKind::EventsDropped { .. })));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(records.last().unwrap().terminal);
        drop(operation);
        drop(older);

        let current = state
            .subscribe_trace_with_capacity(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION), 16)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        operation.emit_trace(TraceEventKind::StageTiming {
            stage: TraceStage::RateEstablishment,
            elapsed_us: 7,
        });
        operation.emit_trace(rate_evidence(
            CameraRoleLabel::Rgb,
            RateEvidenceDecision::FullWindow,
        ));
        operation.emit_trace(rate_evidence(
            CameraRoleLabel::Ir,
            RateEvidenceDecision::ProbeMissed,
        ));
        let records: Vec<_> = current.receiver.try_iter().collect();
        assert_eq!(
            evidence_of(&records),
            [CameraRoleLabel::Rgb, CameraRoleLabel::Ir]
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| matches!(record.event, TraceEventKind::StageTiming { .. }))
                .count(),
            1,
            "the earlier stage still reaches a schema 6 subscriber"
        );
        assert!(records
            .iter()
            .all(|record| record.trace_schema == CURRENT_TRACE_SCHEMA_VERSION));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
    }

    #[test]
    fn legacy_trace_omissions_do_not_flush_or_inflate_real_pending_drops() {
        use irlume_common::diagnostics::TraceRefusalReason;
        let state = DiagnosticState::default();
        let subscription = state
            .subscribe_trace_with_capacity(0, 60_000, None, 1)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        operation.emit(selected()); // one real event lost while trace_started fills the queue
        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        for _ in 0..100 {
            operation.emit_trace(TraceEventKind::AuthenticationRefusal {
                reason: TraceRefusalReason::RgbPadPending,
            });
        }
        assert!(
            subscription.receiver.try_iter().next().is_none(),
            "filtered vocabulary must not flush a pending legacy drop marker"
        );
        records.extend(subscription.finish(CategoricalOutcome::Completed));
        assert_eq!(records.len(), 3);
        assert!(matches!(
            records[1].event,
            TraceEventKind::EventsDropped { count: 1 }
        ));
        assert_eq!(records[2].sequence, 2);
    }

    #[test]
    fn slow_trace_reader_never_blocks_producers_and_gets_an_explicit_drop_marker() {
        let state = DiagnosticState::default();
        let subscription = state
            .subscribe_trace_with_capacity(0, 60_000, None, 2)
            .unwrap();
        let operation = state.begin(OperationClass::Authentication);
        let started = std::time::Instant::now();
        for _ in 0..10_000 {
            operation.emit(selected());
        }
        assert!(started.elapsed() < Duration::from_secs(2));

        let mut records: Vec<_> = subscription.receiver.try_iter().collect();
        operation.emit(selected());
        records.extend(subscription.receiver.try_iter());
        records.extend(subscription.finish(CategoricalOutcome::Completed));

        assert!(records.iter().any(
            |record| matches!(record.event, TraceEventKind::EventsDropped { count } if count > 0)
        ));
        assert!(records
            .iter()
            .enumerate()
            .all(|(index, record)| record.sequence == index as u64));
        assert!(matches!(
            records.last(),
            Some(TraceRecord {
                event: TraceEventKind::Finished { .. },
                terminal: true,
                ..
            })
        ));
    }

    #[test]
    fn trace_projects_share_safe_events_with_the_originating_operation_id() {
        let state = DiagnosticState::default();
        let subscription = state.subscribe_trace(0, 60_000, None).unwrap();
        let operation = state.begin(OperationClass::Enrollment);
        operation.emit(selected());
        operation.finish(CategoricalOutcome::Completed);
        let records: Vec<_> = subscription.receiver.try_iter().collect();
        assert_eq!(records.len(), 3);
        assert!(matches!(records[1].event, TraceEventKind::Shared { .. }));
        assert_eq!(records[1].operation_id, operation.operation_id);
        assert_eq!(records[1].operation, OperationClass::Enrollment);
        assert!(matches!(
            records[2].event,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed
                }
            }
        ));
        assert_eq!(records[2].operation_id, operation.operation_id);
    }

    #[test]
    fn capture_evidence_marks_the_camera_reached_and_counts_only_capture_rounds() {
        use irlume_common::diagnostics::TraceStage;
        let state = DiagnosticState::default();
        let scope = state.begin(OperationClass::Authentication);
        let stage = |stage: TraceStage, elapsed_us: u64| {
            scope.emit_trace(TraceEventKind::StageTiming { stage, elapsed_us })
        };
        assert_eq!(scope.capture_evidence(), CaptureEvidence::NONE);

        // Setup started a capture route: reached, but nothing captured yet
        // (a cancellation here keeps its camera without a capture time).
        stage(TraceStage::CaptureSetup, 5_000);
        assert_eq!(
            scope.capture_evidence(),
            CaptureEvidence {
                reached: true,
                capture_ms: None,
            }
        );

        // Two concurrent roles overlap within a round; the inference between
        // rounds is not capture time; a second round adds its own span.
        stage(TraceStage::RgbCapture, 40_000);
        stage(TraceStage::IrCapture, 30_000);
        stage(TraceStage::Detection, 400_000);
        stage(TraceStage::Liveness, 400_000);
        stage(TraceStage::RgbCapture, 20_000);
        stage(TraceStage::IrCapture, 20_000);
        let evidence = scope.capture_evidence();
        assert!(evidence.reached);
        let capture_ms = evidence.capture_ms.expect("capture stages reported");
        // At least the longest single stage, never the two inference stages.
        assert!((40..400).contains(&capture_ms), "capture_ms = {capture_ms}");
        // Reading the evidence again neither loses nor double-counts a round.
        assert_eq!(scope.capture_evidence().capture_ms, Some(capture_ms));
    }

    #[test]
    fn capture_evidence_accounts_for_sequential_grouped_sample_durations() {
        use irlume_common::diagnostics::TraceStage;
        let state = DiagnosticState::default();
        let scope = state.begin(OperationClass::Authentication);
        let stage = |stage: TraceStage, elapsed_us: u64| {
            scope.emit_trace(TraceEventKind::StageTiming { stage, elapsed_us })
        };

        // Sequential stream startup marks the camera reached without inventing capture_ms.
        stage(TraceStage::SequentialRgbStart, 15_000);
        assert_eq!(
            scope.capture_evidence(),
            CaptureEvidence {
                reached: true,
                capture_ms: None,
            }
        );

        // Sequential RGB + IR sample phases sum cleanly; release, overlapped
        // inference, and grouped evaluation do not inflate capture_ms.
        stage(TraceStage::SequentialRgbSample, 35_000);
        stage(TraceStage::SequentialRgbSample, 25_000);
        stage(TraceStage::SequentialRgbRelease, 90_000);
        stage(TraceStage::SequentialIrStart, 45_000);
        stage(TraceStage::Detection, 250_000);
        stage(TraceStage::SequentialIrSample, 40_000);
        stage(TraceStage::SequentialIrSample, 20_000);
        stage(TraceStage::GroupedEvaluation, 300_000);
        stage(TraceStage::SequentialIrRelease, 110_000);

        assert_eq!(
            scope.capture_evidence(),
            CaptureEvidence {
                reached: true,
                capture_ms: Some(120),
            }
        );
        // Second read stays idempotent.
        assert_eq!(scope.capture_evidence().capture_ms, Some(120));
    }

    #[test]
    fn capture_evidence_keeps_concurrent_round_merged_across_speculative_inference() {
        use irlume_common::diagnostics::TraceStage;
        let state = DiagnosticState::default();
        let scope = state.begin(OperationClass::Authentication);
        let stage = |stage: TraceStage, elapsed_us: u64| {
            scope.emit_trace(TraceEventKind::StageTiming { stage, elapsed_us })
        };

        // Background speculative inference before capture starts must not mark
        // the camera reached or invent capture time.
        stage(TraceStage::SpeculativeIdentityInference, 50_000);
        assert_eq!(scope.capture_evidence(), CaptureEvidence::NONE);

        // Speculative inference completing between concurrent RgbCapture and
        // IrCapture must keep the round merged (wall-clock union ~200 ms, not
        // the 400 ms split sum).
        let before = std::time::Instant::now();
        stage(TraceStage::RgbCapture, 200_000);
        stage(TraceStage::SpeculativeIdentityInference, 150_000);
        stage(TraceStage::IrCapture, 200_000);
        let after = std::time::Instant::now();
        let slack_ms =
            u64::try_from(after.saturating_duration_since(before).as_millis()).unwrap_or(u64::MAX);

        let evidence = scope.capture_evidence();
        assert!(evidence.reached);
        let capture_ms = evidence.capture_ms.expect("capture stages reported");
        assert!(
            (200..=200_u64.saturating_add(slack_ms).saturating_add(1)).contains(&capture_ms)
                && capture_ms < 400,
            "SpeculativeIdentityInference must not split an overlapping capture round: capture_ms={capture_ms}, slack_ms={slack_ms}"
        );
    }

    #[test]
    fn trace_subscriber_honors_schemas_6_and_7_projects_parked_and_refuses_unknown() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, RateEvidenceDecision, V6_TRACE_SCHEMA_VERSION,
        };
        let state = DiagnosticState::default();
        assert!(matches!(
            state.subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION + 1)),
            Err(TraceSubscribeError::UnsupportedSchema)
        ));
        let parked_event = TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Ir,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            offset_us: 410_000,
            elapsed_us: 1_000_000,
            parked_startup_buffers: Some(1),
        };

        // Schema 7 preserves parked_startup_buffers.
        let sub7 = state
            .subscribe_trace(0, 60_000, Some(V7_TRACE_SCHEMA_VERSION))
            .unwrap();
        let op7 = state.begin(OperationClass::Authentication);
        op7.emit_trace(parked_event.clone());
        let mut records7: Vec<_> = sub7.receiver.try_iter().collect();
        records7.extend(sub7.finish(CategoricalOutcome::Completed));
        assert!(records7.iter().all(|r| r.trace_schema == 7));
        assert_eq!(records7[1].event, parked_event);

        // Schema 6 receives projected RateEvidence with parked_startup_buffers: None.
        let sub6 = state
            .subscribe_trace(0, 60_000, Some(V6_TRACE_SCHEMA_VERSION))
            .unwrap();
        let op6 = state.begin(OperationClass::Authentication);
        op6.emit_trace(parked_event);
        let mut records6: Vec<_> = sub6.receiver.try_iter().collect();
        records6.extend(sub6.finish(CategoricalOutcome::Completed));
        assert!(records6.iter().all(|r| r.trace_schema == 6));
        assert!(matches!(
            records6[1].event,
            TraceEventKind::RateEvidence {
                role: CameraRoleLabel::Ir,
                parked_startup_buffers: None,
                ..
            }
        ));
    }

    #[test]
    fn schema_6_projection_participates_in_backpressure_while_schema_5_omits() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, RateEvidenceDecision, V5_TRACE_SCHEMA_VERSION, V6_TRACE_SCHEMA_VERSION,
        };
        let parked_event = TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Ir,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            offset_us: 100_000,
            elapsed_us: 1_000_000,
            parked_startup_buffers: Some(1),
        };

        // Capacity-1 channel is full from TraceStarted; schema 6 projects RateEvidence
        // and must count it as dropped under backpressure.
        let state6 = DiagnosticState::default();
        let sub6 = state6
            .subscribe_trace_with_capacity(0, 60_000, Some(V6_TRACE_SCHEMA_VERSION), 1)
            .unwrap();
        let op6 = state6.begin(OperationClass::Authentication);
        op6.emit_trace(parked_event.clone());
        let mut records6: Vec<_> = sub6.receiver.try_iter().collect();
        records6.extend(sub6.finish(CategoricalOutcome::Completed));
        assert!(
            records6
                .iter()
                .any(|r| matches!(r.event, TraceEventKind::EventsDropped { count: 1 })),
            "schema 6 must account projected RateEvidence drop: {records6:?}"
        );

        // Schema 5 omits RateEvidence before backpressure: zero drops, sequence stays contiguous.
        let state5 = DiagnosticState::default();
        let sub5 = state5
            .subscribe_trace_with_capacity(0, 60_000, Some(V5_TRACE_SCHEMA_VERSION), 1)
            .unwrap();
        let op5 = state5.begin(OperationClass::Authentication);
        op5.emit_trace(parked_event);
        let mut records5: Vec<_> = sub5.receiver.try_iter().collect();
        records5.extend(sub5.finish(CategoricalOutcome::Completed));
        assert!(
            !records5
                .iter()
                .any(|r| matches!(r.event, TraceEventKind::EventsDropped { .. })),
            "schema 5 must not drop omitted RateEvidence: {records5:?}"
        );
        assert_eq!(records5.len(), 2);
        assert_eq!(records5[0].sequence, 0);
        assert_eq!(records5[1].sequence, 1);
    }

    #[test]
    fn schema_8_ir_face_roi_and_settle_stage_deliver_to_v8_and_omit_for_v7() {
        use irlume_common::diagnostics::{IrFaceRoiTraceOutcome, TraceStage};
        let roi_event = TraceEventKind::IrFaceRoi {
            outcome: IrFaceRoiTraceOutcome::Applied,
            proactive: false,
            settle_ir_frames: Some(24),
            settle_lit_frames: Some(12),
            settle_rgb_frames: Some(9),
        };
        let proactive_roi_event = TraceEventKind::IrFaceRoi {
            outcome: IrFaceRoiTraceOutcome::Applied,
            proactive: true,
            settle_ir_frames: None,
            settle_lit_frames: None,
            settle_rgb_frames: None,
        };
        let settle_event = TraceEventKind::StageTiming {
            stage: TraceStage::IrFaceRoiSettle,
            elapsed_us: 1_200_000,
        };

        // Schema 8 receives both IrFaceRoiSettle and IrFaceRoi.
        let state8 = DiagnosticState::default();
        let sub8 = state8
            .subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let op8 = state8.begin(OperationClass::Authentication);
        op8.emit_trace(settle_event.clone());
        op8.emit_trace(roi_event.clone());
        op8.emit_trace(proactive_roi_event.clone());
        let mut records8: Vec<_> = sub8.receiver.try_iter().collect();
        records8.extend(sub8.finish(CategoricalOutcome::Completed));
        assert!(records8
            .iter()
            .all(|r| r.trace_schema == CURRENT_TRACE_SCHEMA_VERSION));
        assert_eq!(records8[1].event, settle_event);
        assert_eq!(records8[2].event, roi_event);
        assert_eq!(records8[3].event, proactive_roi_event);

        // Schema 7 omits both before backpressure: zero drops, sequence contiguous.
        let state7 = DiagnosticState::default();
        let sub7 = state7
            .subscribe_trace_with_capacity(0, 60_000, Some(V7_TRACE_SCHEMA_VERSION), 1)
            .unwrap();
        let op7 = state7.begin(OperationClass::Authentication);
        op7.emit_trace(settle_event.clone());
        op7.emit_trace(roi_event.clone());
        op7.emit_trace(proactive_roi_event.clone());
        let mut records7: Vec<_> = sub7.receiver.try_iter().collect();
        records7.extend(sub7.finish(CategoricalOutcome::Completed));
        assert!(records7
            .iter()
            .all(|r| r.trace_schema == V7_TRACE_SCHEMA_VERSION));
        assert!(
            !records7
                .iter()
                .any(|r| matches!(r.event, TraceEventKind::EventsDropped { .. })),
            "schema 7 must omit schema-8 ROI events before backpressure: {records7:?}"
        );
        assert_eq!(records7.len(), 2);
        assert_eq!(records7[0].sequence, 0);
        assert_eq!(records7[1].sequence, 1);

        // Omitted schema-8 events must not flush or inflate an existing pending drop on schema 7.
        let state7_drop = DiagnosticState::default();
        let sub7_drop = state7_drop
            .subscribe_trace_with_capacity(0, 60_000, Some(V7_TRACE_SCHEMA_VERSION), 1)
            .unwrap();
        let op7_drop = state7_drop.begin(OperationClass::Authentication);
        op7_drop.emit(selected()); // 1 real event lost while TraceStarted fills the queue
        let mut records7_drop: Vec<_> = sub7_drop.receiver.try_iter().collect();
        for _ in 0..10 {
            op7_drop.emit_trace(settle_event.clone());
            op7_drop.emit_trace(roi_event.clone());
        }
        assert!(
            sub7_drop.receiver.try_iter().next().is_none(),
            "omitted schema-8 records must not flush pending_dropped on schema 7"
        );
        records7_drop.extend(sub7_drop.finish(CategoricalOutcome::Completed));
        assert!(
            records7_drop
                .iter()
                .any(|r| matches!(r.event, TraceEventKind::EventsDropped { count: 1 })),
            "pending drop count must remain 1, never inflated by omitted schema-8 events: {records7_drop:?}"
        );
    }

    #[test]
    fn failed_probe_does_not_inherit_prior_pair_qualification_even_after_events_expire() {
        let clock = Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(clock.clone());

        // Pair A succeeds and publishes context and events at t=0.
        let op_a = state.begin(OperationClass::SupportProbe);
        let capture_a = CaptureStatus {
            schedule: CaptureSchedule::Concurrent,
            source: CaptureScheduleSource::StoredQualification,
            runtime_context: Some(DigestToken::from_bytes([0xaa; 8])),
            qualification_state: QualificationState::QualifiedConcurrent,
            qualification_reason: None,
            qualification_context: Some(DigestToken::from_bytes([0xbb; 8])),
            runtime_degradation: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            context_source: None,
            context_age: None,
        };
        op_a.publish_support_context(capture_a, vec![camera()]);
        op_a.emit(selected());
        op_a.finish(CategoricalOutcome::Completed);

        clock.advance(Duration::from_secs(10));
        let passive_recent = state.snapshot(Duration::from_secs(600));
        let recent_cap = passive_recent.capture().expect("pair A retained");
        assert_eq!(
            recent_cap.context_source,
            Some(CaptureContextSource::Retained)
        );
        assert_eq!(recent_cap.context_age, Some(CaptureContextAge::Under1m));
        assert!(!passive_recent.events().is_empty());

        // Advance past the 30-minute retention window so all pair A events expire.
        clock.advance(Duration::from_secs(31 * 60));

        // Probe B fails before publishing any context (lease or conversion failure).
        let op_b = state.begin(OperationClass::SupportProbe);
        assert!(!op_b.published_context());
        let snap_b = op_b.snapshot(Duration::from_secs(600));
        assert!(snap_b.events().is_empty(), "all pair A events expired");
        let retained_a = snap_b
            .capture()
            .expect("pair A preserved as explicitly historical");
        assert_eq!(
            retained_a.context_source,
            Some(CaptureContextSource::Retained),
            "failed probe B must never mark pair A as live_probe"
        );
        assert_eq!(
            retained_a.context_age,
            Some(CaptureContextAge::Over30m),
            "expired pair A must carry over_30m coarse age"
        );
    }

    #[test]
    fn events_truncated_by_cap_is_per_owner_and_never_leaks_other_accounts() {
        let clock = Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(clock);

        // Account 1000 overflows its own 256-event ring.
        for _ in 0..300 {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
            op.emit(selected());
        }
        // Account 2000 records only 2 events.
        let op_other = state.begin_for(OperationClass::Authentication, Owner::Account(2_000));
        op_other.emit(selected());
        op_other.finish(CategoricalOutcome::Granted);

        let snap_1000 = state.snapshot_for(Duration::from_secs(600), 1_000);
        assert_eq!(snap_1000.events_truncated_by_cap(), Some(true));
        assert_eq!(snap_1000.queried_since_ms(), Some(600_000));
        assert_eq!(snap_1000.max_events(), Some(256));

        // Account 2000 must NOT learn that account 1000 hit its event cap.
        let snap_2000 = state.snapshot_for(Duration::from_secs(600), 2_000);
        assert_eq!(snap_2000.events_truncated_by_cap(), Some(false));
        assert_eq!(snap_2000.events().len(), 2);

        // Root sees all rings, including account 1000's cap eviction.
        let snap_root = state.snapshot_for(Duration::from_secs(600), 0);
        assert_eq!(snap_root.events_truncated_by_cap(), Some(true));
    }

    #[test]
    fn evicting_old_event_only_marks_queries_covering_evicted_timestamp_truncated() {
        let clock = Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(Arc::clone(&clock));

        // Fill the ring to its exact 256-event capacity at t = 0 without evicting.
        for _ in 0..MAX_SHARE_SAFE_EVENTS {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
            op.emit(selected());
        }
        let exact_fit = state.snapshot_for(Duration::from_secs(600), 1_000);
        assert_eq!(exact_fit.events().len(), MAX_SHARE_SAFE_EVENTS);
        assert_eq!(exact_fit.events_truncated_by_cap(), Some(false));

        // Advance 20 minutes and record one new event, evicting a t = 0 event
        // (20 minutes old).
        clock.advance(Duration::from_secs(20 * 60));
        let op_new = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        op_new.emit(selected());

        // A 10-second query does not span the 20-minute-old evicted event.
        let short_window = state.snapshot_for(Duration::from_secs(10), 1_000);
        assert_eq!(short_window.events().len(), 1);
        assert_eq!(short_window.events_truncated_by_cap(), Some(false));

        // A 30-minute query spans the 20-minute-old evicted event and reports truncation.
        let full_window = state.snapshot_for(Duration::from_secs(30 * 60), 1_000);
        assert_eq!(full_window.events_truncated_by_cap(), Some(true));
    }

    #[test]
    fn evicting_account_ring_reports_truncation_for_root_and_evicted_account_without_leaking() {
        let clock = Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(Arc::clone(&clock));

        // Account 1000 records an event at t = 0.
        let op_first = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        op_first.emit(selected());

        // Advance 20 minutes, then activate 32 more accounts (1001..=1032),
        // which exceeds MAX_ACCOUNT_RINGS (32) and evicts account 1000's ring.
        clock.advance(Duration::from_secs(20 * 60));
        for uid in 1_001_u32..=1_032 {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(uid));
            op.emit(selected());
        }

        // Root sees truncation when the query spans the 20m-old evicted ring,
        // and false when querying only the last 10s.
        let root_short = state.snapshot_for(Duration::from_secs(10), 0);
        assert_eq!(root_short.events_truncated_by_cap(), Some(false));
        let root_full = state.snapshot_for(Duration::from_secs(30 * 60), 0);
        assert_eq!(root_full.events_truncated_by_cap(), Some(true));

        // Evicted account 1000 has 0 retained events and sees truncation for
        // windows spanning its evicted t = 0 event, not for a 10s window.
        let evicted_short = state.snapshot_for(Duration::from_secs(10), 1_000);
        assert!(evicted_short.events().is_empty());
        assert_eq!(evicted_short.events_truncated_by_cap(), Some(false));
        let evicted_full = state.snapshot_for(Duration::from_secs(30 * 60), 1_000);
        assert!(evicted_full.events().is_empty());
        assert_eq!(evicted_full.events_truncated_by_cap(), Some(true));

        // Surviving active account 1032 and inactive account 9999 must NOT
        // learn that another account's ring was evicted.
        let active_other = state.snapshot_for(Duration::from_secs(30 * 60), 1_032);
        assert_eq!(active_other.events().len(), 1);
        assert_eq!(active_other.events_truncated_by_cap(), Some(false));
        let bystander = state.snapshot_for(Duration::from_secs(30 * 60), 9_999);
        assert!(bystander.events().is_empty());
        assert_eq!(bystander.events_truncated_by_cap(), Some(false));

        // Once the evicted t = 0 event ages past 30 minutes, pruning clears
        // both root and per-account watermarks.
        clock.advance(Duration::from_secs(11 * 60));
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(30 * 60), 0)
                .events_truncated_by_cap(),
            Some(false)
        );
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(30 * 60), 1_000)
                .events_truncated_by_cap(),
            Some(false)
        );
    }

    #[test]
    fn evicted_watermark_overflow_reports_unknown_instead_of_false_for_displaced_uid() {
        let clock = Arc::new(FakeClock::default());
        let state = DiagnosticState::with_clock(Arc::clone(&clock));

        // Account 1000 records an event at t = 0.
        let op_oldest = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        op_oldest.emit(selected());

        // At t = 5m, activate MAX_EVICTED_ACCOUNT_WATERMARKS (256) additional
        // accounts (1001..=1256), pushing 1000 into evicted_account_watermarks.
        clock.advance(Duration::from_secs(5 * 60));
        let mid_end = 1_000_u32 + u32::try_from(MAX_EVICTED_ACCOUNT_WATERMARKS).unwrap();
        for uid in 1_001_u32..=mid_end {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(uid));
            op.emit(selected());
        }

        // At t = 20m, activate MAX_ACCOUNT_RINGS (32) more accounts so all 256
        // mid-batch accounts enter evicted_account_watermarks and displace
        // account 1000's t = 0 watermark into evicted_watermark_overflow_ms.
        clock.advance(Duration::from_secs(15 * 60));
        let active_start = mid_end + 1;
        let active_end = mid_end + u32::try_from(MAX_ACCOUNT_RINGS).unwrap();
        for uid in active_start..=active_end {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(uid));
            op.emit(selected());
        }

        // Displaced oldest account 1000 has no surviving ring and its t = 0
        // watermark overflowed; for a 30m window spanning t = 0 it must get
        // None (coverage unknown), never a false Some(false).
        let displaced_full = state.snapshot_for(Duration::from_secs(30 * 60), 1_000);
        assert!(displaced_full.events().is_empty());
        assert_eq!(displaced_full.events_truncated_by_cap(), None);

        // For a 10s window that does not span t = 0 (20m ago), Some(false) holds.
        let displaced_short = state.snapshot_for(Duration::from_secs(10), 1_000);
        assert_eq!(displaced_short.events_truncated_by_cap(), Some(false));

        // A still-tracked evicted mid-batch account reports Some(true).
        let tracked_evicted = state.snapshot_for(Duration::from_secs(30 * 60), mid_end);
        assert_eq!(tracked_evicted.events_truncated_by_cap(), Some(true));

        // A surviving continuous active account created BEFORE watermark
        // overflow reports Some(false) and learns nothing about other accounts.
        let surviving = state.snapshot_for(Duration::from_secs(30 * 60), active_start);
        assert_eq!(surviving.events().len(), 1);
        assert_eq!(surviving.events_truncated_by_cap(), Some(false));

        // An unrelated inactive non-root account with no events observes coarse
        // overflow uncertainty (None) with zero events inside the overflow
        // window, and Some(false) for a narrow window after the overflow.
        let inactive_full = state.snapshot_for(Duration::from_secs(30 * 60), 9_999);
        assert!(inactive_full.events().is_empty());
        assert_eq!(inactive_full.events_truncated_by_cap(), None);
        let inactive_short = state.snapshot_for(Duration::from_secs(10), 9_999);
        assert!(inactive_short.events().is_empty());
        assert_eq!(inactive_short.events_truncated_by_cap(), Some(false));

        // Root always observes accurate truncation via account_ring_evicted_ms.
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(30 * 60), 0)
                .events_truncated_by_cap(),
            Some(true)
        );
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(10), 0)
                .events_truncated_by_cap(),
            Some(false)
        );

        // Returning account after watermark overflow: at t = 21m, displaced
        // account 1000 records a new event (creating a fresh active ring while
        // evicted_watermark_overflow_ms is active). A 30m window spanning the
        // overflow must still return None (not a false Some(false)), while a
        // narrow 10s window strictly after the overflow returns Some(false).
        clock.advance(Duration::from_secs(60));
        let op_return = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        op_return.emit(selected());

        let returned_full = state.snapshot_for(Duration::from_secs(30 * 60), 1_000);
        assert_eq!(returned_full.events().len(), 1);
        assert_eq!(returned_full.events_truncated_by_cap(), None);

        let returned_short = state.snapshot_for(Duration::from_secs(10), 1_000);
        assert_eq!(returned_short.events().len(), 1);
        assert_eq!(returned_short.events_truncated_by_cap(), Some(false));

        // A surviving continuous pre-overflow account not displaced by the
        // return still keeps exact Some(false).
        let surviving_still = state.snapshot_for(Duration::from_secs(30 * 60), active_start + 1);
        assert_eq!(surviving_still.events().len(), 1);
        assert_eq!(surviving_still.events_truncated_by_cap(), Some(false));

        // Once both the t = 0 and t = 5m overflow watermarks age past 30m
        // (t = 36m), pruning clears overflow uncertainty for both returning
        // account 1000 and unrelated inactive account 9999.
        clock.advance(Duration::from_secs(15 * 60));
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(30 * 60), 1_000)
                .events_truncated_by_cap(),
            Some(false)
        );
        assert_eq!(
            state
                .snapshot_for(Duration::from_secs(30 * 60), 9_999)
                .events_truncated_by_cap(),
            Some(false)
        );
    }

    #[test]
    fn schema_9_speculative_identity_delivers_to_v9_and_omits_for_v8_without_drop_or_seq_drift() {
        use irlume_common::diagnostics::{SpeculativeIdentityOutcome, TraceStage};
        let stage_ev = TraceEventKind::StageTiming {
            stage: TraceStage::SpeculativeIdentityInference,
            elapsed_us: 20_000,
        };
        let consumed_ev = TraceEventKind::SpeculativeIdentity {
            outcome: SpeculativeIdentityOutcome::Consumed,
        };

        // Schema 9 delivers both in monotonic sequence order.
        let state9 = DiagnosticState::default();
        let sub9 = state9
            .subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let op9 = state9.begin(OperationClass::Authentication);
        op9.emit_trace(stage_ev.clone());
        op9.emit_trace(consumed_ev.clone());
        let mut records9: Vec<_> = sub9.receiver.try_iter().collect();
        records9.extend(sub9.finish(CategoricalOutcome::Completed));
        assert!(records9
            .iter()
            .all(|r| r.trace_schema == CURRENT_TRACE_SCHEMA_VERSION));
        assert_eq!(records9[1].event, stage_ev);
        assert_eq!(records9[2].event, consumed_ev);
        assert!(records9[1].monotonic_us <= records9[2].monotonic_us);
        assert_eq!(records9[0].sequence, 0);
        assert_eq!(records9[1].sequence, 1);
        assert_eq!(records9[2].sequence, 2);
        assert_eq!(records9[3].sequence, 3);

        // Schema 8 omits both before backpressure: zero drops, sequence stays contiguous.
        let state8 = DiagnosticState::default();
        let sub8 = state8
            .subscribe_trace_with_capacity(0, 60_000, Some(V8_TRACE_SCHEMA_VERSION), 1)
            .unwrap();
        let op8 = state8.begin(OperationClass::Authentication);
        op8.emit_trace(stage_ev.clone());
        op8.emit_trace(consumed_ev.clone());
        let mut records8: Vec<_> = sub8.receiver.try_iter().collect();
        records8.extend(sub8.finish(CategoricalOutcome::Completed));
        assert!(records8
            .iter()
            .all(|r| r.trace_schema == V8_TRACE_SCHEMA_VERSION));
        assert!(!records8
            .iter()
            .any(|r| matches!(r.event, TraceEventKind::EventsDropped { .. })));
        assert_eq!(records8.len(), 2);
        assert_eq!(records8[0].sequence, 0);
        assert_eq!(records8[1].sequence, 1);
    }

    #[test]
    fn padded_fourcc_stream_contract_is_omitted_for_legacy_trace_subscribers() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, ExactFraction, ExactStreamContract, FourCc,
        };

        let make_contract = |fourcc: &[u8; 4]| ExactStreamContract {
            width: 640,
            height: 480,
            fourcc: FourCc::new(*fourcc).unwrap(),
            interval: ExactFraction::new(1, 30).unwrap(),
        };
        let padded_ev = TraceEventKind::StreamContract {
            role: CameraRoleLabel::Ir,
            requested: make_contract(b"Y8  "),
            accepted: make_contract(b"Y16 "),
        };
        let graphic_ev = TraceEventKind::StreamContract {
            role: CameraRoleLabel::Rgb,
            requested: make_contract(b"YUYV"),
            accepted: make_contract(b"MJPG"),
        };

        // Schema 9 delivers both contracts in monotonic sequence order.
        let state9 = DiagnosticState::default();
        let sub9 = state9
            .subscribe_trace(0, 60_000, Some(CURRENT_TRACE_SCHEMA_VERSION))
            .unwrap();
        let op9 = state9.begin(OperationClass::Authentication);
        op9.emit_trace(padded_ev.clone());
        op9.emit_trace(graphic_ev.clone());
        let mut records9: Vec<_> = sub9.receiver.try_iter().collect();
        records9.extend(sub9.finish(CategoricalOutcome::Completed));
        assert_eq!(records9.len(), 4);
        assert_eq!(records9[1].event, padded_ev);
        assert_eq!(records9[2].event, graphic_ev);
        assert_eq!(records9[3].sequence, 3);

        // Legacy subscribers (schemas 1..=8) omit the padded StreamContract
        // before queue accounting while still receiving graphic-only contracts.
        for older in [LEGACY_TRACE_SCHEMA_VERSION, V8_TRACE_SCHEMA_VERSION] {
            let state = DiagnosticState::default();
            let sub = state
                .subscribe_trace_with_capacity(0, 60_000, Some(older), 2)
                .unwrap();
            let op = state.begin(OperationClass::Authentication);
            op.emit_trace(padded_ev.clone());
            op.emit_trace(graphic_ev.clone());
            let mut records: Vec<_> = sub.receiver.try_iter().collect();
            records.extend(sub.finish(CategoricalOutcome::Completed));
            assert!(records.iter().all(|r| r.trace_schema == older));
            assert!(!records
                .iter()
                .any(|r| matches!(r.event, TraceEventKind::EventsDropped { .. })));
            assert_eq!(records.len(), 3, "schema {older}: {records:?}");
            assert_eq!(records[0].sequence, 0);
            assert_eq!(records[1].event, graphic_ev);
            assert_eq!(records[1].sequence, 1);
            assert_eq!(records[2].sequence, 2);
        }
    }

    #[test]
    fn speculative_identity_inference_does_not_split_active_capture_round() {
        use irlume_common::diagnostics::{SpeculativeIdentityOutcome, TraceStage};

        #[derive(Clone, Copy)]
        enum WorkerSlot {
            Absent,
            Before,
            Between,
            After,
        }

        let role_orders = [
            (
                TraceStage::RgbCapture,
                40_000_u64,
                TraceStage::IrCapture,
                30_000_u64,
            ),
            (
                TraceStage::IrCapture,
                30_000_u64,
                TraceStage::RgbCapture,
                40_000_u64,
            ),
        ];
        let worker_slots = [
            WorkerSlot::Absent,
            WorkerSlot::Before,
            WorkerSlot::Between,
            WorkerSlot::After,
        ];
        let outcomes = [
            SpeculativeIdentityOutcome::Consumed,
            SpeculativeIdentityOutcome::Discarded,
        ];
        let subscribers: [Option<u32>; 3] = [
            None,
            Some(V8_TRACE_SCHEMA_VERSION),
            Some(CURRENT_TRACE_SCHEMA_VERSION),
        ];

        // Speculative inference alone must neither mark camera reached nor invent capture_ms.
        let idle_state = DiagnosticState::default();
        let idle_scope = idle_state.begin(OperationClass::Authentication);
        idle_scope.emit_trace(TraceEventKind::StageTiming {
            stage: TraceStage::SpeculativeIdentityInference,
            elapsed_us: 18_000,
        });
        assert_eq!(idle_scope.capture_evidence(), CaptureEvidence::NONE);

        let base = Instant::now();
        let t_round1_a = base + Duration::from_millis(50);
        let t_round1_worker = base + Duration::from_millis(52);
        let t_round1_b = base + Duration::from_millis(55);
        let t_detect = base + Duration::from_millis(120);
        let t_round2_a = base + Duration::from_millis(160);
        let t_round2_worker = base + Duration::from_millis(161);
        let t_round2_b = base + Duration::from_millis(162);

        for &schema in &subscribers {
            for &(first_role, first_us, second_role, second_us) in &role_orders {
                let mut baseline_ms = None;
                for &slot in &worker_slots {
                    for &outcome in &outcomes {
                        let state = DiagnosticState::default();
                        let subscription =
                            schema.map(|ver| state.subscribe_trace(0, 60_000, Some(ver)).unwrap());
                        let scope = state.begin(OperationClass::Authentication);

                        let emit_stage = |stage: TraceStage, elapsed_us: u64, at: Instant| {
                            scope.emit_trace_with_instant(
                                TraceEventKind::StageTiming { stage, elapsed_us },
                                at,
                            );
                        };
                        let emit_spec = |at: Instant| {
                            emit_stage(TraceStage::SpeculativeIdentityInference, 18_000, at);
                            scope.emit_trace_with_instant(
                                TraceEventKind::SpeculativeIdentity { outcome },
                                at,
                            );
                        };

                        // Round 1: overlapping concurrent capture with optional speculative worker.
                        if matches!(slot, WorkerSlot::Before) {
                            emit_spec(t_round1_a);
                        }
                        emit_stage(first_role, first_us, t_round1_a);
                        if matches!(slot, WorkerSlot::Between) {
                            emit_spec(t_round1_worker);
                        }
                        emit_stage(second_role, second_us, t_round1_b);
                        if matches!(slot, WorkerSlot::After) {
                            emit_spec(t_round1_b);
                        }

                        // Genuine inter-round boundary: Detection closes Round 1.
                        emit_stage(TraceStage::Detection, 45_000, t_detect);

                        // Round 2: another overlapping concurrent capture (25 ms and 20 ms).
                        if matches!(slot, WorkerSlot::Before) {
                            emit_spec(t_round2_a);
                        }
                        emit_stage(first_role, 25_000, t_round2_a);
                        if matches!(slot, WorkerSlot::Between) {
                            emit_spec(t_round2_worker);
                        }
                        emit_stage(second_role, 20_000, t_round2_b);
                        if matches!(slot, WorkerSlot::After) {
                            emit_spec(t_round2_b);
                        }

                        let evidence = scope.capture_evidence();
                        assert!(evidence.reached);
                        let capture_ms = evidence.capture_ms.expect("capture stages reported");
                        if let Some(expected) = baseline_ms {
                            assert_eq!(
                                capture_ms, expected,
                                "speculative inference changed capture_ms for schema {schema:?}"
                            );
                        } else {
                            baseline_ms = Some(capture_ms);
                        }
                        // Round 1 spans 45 ms (Rgb 40ms + 5ms skew) or 40 ms depending on order;
                        // Round 2 spans 27 ms; neither round is ever double-counted (~115 ms).
                        assert!(
                            (65..=75).contains(&capture_ms),
                            "unexpected capture_ms = {capture_ms}"
                        );

                        if let Some(sub) = subscription {
                            let mut records: Vec<_> = sub.receiver.try_iter().collect();
                            records.extend(sub.finish(CategoricalOutcome::Completed));
                            let has_spec_stage = records.iter().any(|r| {
                                matches!(
                                    r.event,
                                    TraceEventKind::StageTiming {
                                        stage: TraceStage::SpeculativeIdentityInference,
                                        ..
                                    }
                                )
                            });
                            let expected_spec = !matches!(slot, WorkerSlot::Absent)
                                && schema == Some(CURRENT_TRACE_SCHEMA_VERSION);
                            assert_eq!(has_spec_stage, expected_spec);
                        }
                    }
                }
            }
        }

        // Exercise the live DiagnosticSink::emit_trace path directly across all
        // three subscriber configurations with speculative timing between roles.
        for &schema in &subscribers {
            let state = DiagnosticState::default();
            let _subscription =
                schema.map(|ver| state.subscribe_trace(0, 60_000, Some(ver)).unwrap());
            let scope = state.begin(OperationClass::Authentication);
            scope.emit_trace(TraceEventKind::StageTiming {
                stage: TraceStage::RgbCapture,
                elapsed_us: 40_000,
            });
            scope.emit_trace(TraceEventKind::StageTiming {
                stage: TraceStage::SpeculativeIdentityInference,
                elapsed_us: 18_000,
            });
            scope.emit_trace(TraceEventKind::StageTiming {
                stage: TraceStage::IrCapture,
                elapsed_us: 30_000,
            });
            let capture_ms = scope
                .capture_evidence()
                .capture_ms
                .expect("capture stages reported");
            assert!(
                (40..65).contains(&capture_ms),
                "live emit_trace double-counted concurrent round: {capture_ms} ms"
            );
        }
    }

    #[test]
    fn concurrent_writers_sample_clock_under_ring_lock_preserving_eviction_watermark() {
        use std::sync::{Barrier, Condvar};

        struct RaceClock {
            state: Mutex<RaceClockState>,
            cv: Condvar,
        }

        struct RaceClockState {
            armed: bool,
            call_count: usize,
            active_readers: usize,
            saw_concurrent_clock_read: bool,
            current_ms: u64,
        }

        impl RaceClock {
            fn new() -> Self {
                Self {
                    state: Mutex::new(RaceClockState {
                        armed: true,
                        call_count: 0,
                        active_readers: 0,
                        saw_concurrent_clock_read: false,
                        current_ms: 1_000,
                    }),
                    cv: Condvar::new(),
                }
            }

            fn set_steady(&self, now_ms: u64) {
                let mut st = self.state.lock().unwrap();
                st.armed = false;
                st.current_ms = now_ms;
                self.cv.notify_all();
            }

            fn saw_concurrent_clock_read(&self) -> bool {
                self.state.lock().unwrap().saw_concurrent_clock_read
            }
        }

        impl Clock for RaceClock {
            fn now_ms(&self) -> u64 {
                let mut st = self.state.lock().unwrap();
                if !st.armed {
                    return st.current_ms;
                }
                if st.active_readers > 0 {
                    st.saw_concurrent_clock_read = true;
                }
                st.active_readers += 1;
                let call = st.call_count;
                st.call_count += 1;
                if call == 0 {
                    // Hold briefly while the second thread tries to enter. If
                    // the clock were sampled outside the ring lock, the second
                    // writer would enter now_ms(), receive 1010, and commit
                    // before this writer commits 1000.
                    let (guard, _) = self
                        .cv
                        .wait_timeout_while(st, Duration::from_millis(40), |s| s.call_count < 2)
                        .unwrap();
                    st = guard;
                    st.active_readers -= 1;
                    1_000
                } else {
                    self.cv.notify_all();
                    st.active_readers -= 1;
                    1_010
                }
            }
        }

        let clock = Arc::new(RaceClock::new());
        let state = DiagnosticState::with_clock(Arc::clone(&clock));
        let op_emit = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        let op_finish = state.begin_for(OperationClass::Authentication, Owner::Account(1_000));
        let start = Arc::new(Barrier::new(2));

        let s1 = Arc::clone(&start);
        let t1 = std::thread::spawn(move || {
            s1.wait();
            op_emit.emit(selected());
        });
        let s2 = Arc::clone(&start);
        let t2 = std::thread::spawn(move || {
            s2.wait();
            op_finish.finish(CategoricalOutcome::Granted);
        });
        t1.join().unwrap();
        t2.join().unwrap();

        assert!(
            !clock.saw_concurrent_clock_read(),
            "clock reads for ring insertions must be serialized under the ring lock"
        );

        // Query at t = 2005 ms: event ages are 1005 ms and 995 ms.
        clock.set_steady(2_005);
        let before = state.snapshot_for(Duration::from_millis(1_000), 1_000);
        assert_eq!(before.events().len(), 1);
        assert_eq!(before.events()[0].age_ms, 995);
        assert_eq!(before.events_truncated_by_cap(), Some(false));

        // Evict account 1000 by activating MAX_ACCOUNT_RINGS other accounts at t = 2005 ms.
        for uid in 2_000_u32..(2_000 + u32::try_from(MAX_ACCOUNT_RINGS).unwrap()) {
            let op = state.begin_for(OperationClass::Authentication, Owner::Account(uid));
            op.emit(selected());
        }

        // Inside the 1000 ms window (lost event age = 995 ms <= 1000 ms), both
        // account 1000 and root must report truncation.
        let account_inside = state.snapshot_for(Duration::from_millis(1_000), 1_000);
        assert!(account_inside.events().is_empty());
        assert_eq!(account_inside.events_truncated_by_cap(), Some(true));
        let root_inside = state.snapshot_for(Duration::from_millis(1_000), 0);
        assert_eq!(root_inside.events_truncated_by_cap(), Some(true));

        // Control outside the window (990 ms < 995 ms) reports Some(false).
        let account_outside = state.snapshot_for(Duration::from_millis(990), 1_000);
        assert_eq!(account_outside.events_truncated_by_cap(), Some(false));
        let root_outside = state.snapshot_for(Duration::from_millis(990), 0);
        assert_eq!(root_outside.events_truncated_by_cap(), Some(false));
    }

    #[test]
    fn eviction_and_pruning_handle_non_monotonic_timestamps_defensively() {
        let _passwd = crate::test_support::env_read();
        let mut inner = Inner {
            next_sequence: 1,
            ..Inner::default()
        };
        let op_id = OperationId::from_bytes([7; 16]);
        let mut ring = VecDeque::new();
        ring.push_back(TimedShareSafeEvent {
            recorded_ms: 1_010,
            sequence: 1,
            operation_id: op_id,
            operation: OperationClass::Authentication,
            kind: selected(),
        });
        ring.push_back(TimedShareSafeEvent {
            recorded_ms: 1_000,
            sequence: 2,
            operation_id: op_id,
            operation: OperationClass::Authentication,
            kind: selected(),
        });
        inner.rings.insert(Owner::Account(1_000), ring);

        // Pruning at cutoff 1_005 must drop 1_000 even though 1_010 is ahead of it.
        prune_expired(&mut inner, 1_005 + MAX_HISTORY_MS);
        let retained = inner.rings.get(&Owner::Account(1_000)).unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].recorded_ms, 1_010);

        // Re-insert an older trailing event and verify eviction uses the max timestamp.
        inner
            .rings
            .get_mut(&Owner::Account(1_000))
            .unwrap()
            .push_back(TimedShareSafeEvent {
                recorded_ms: 1_000,
                sequence: 3,
                operation_id: op_id,
                operation: OperationClass::Authentication,
                kind: selected(),
            });
        for offset in 0..MAX_ACCOUNT_RINGS {
            let uid = 2_000_u32 + u32::try_from(offset).unwrap();
            let mut other = VecDeque::new();
            other.push_back(TimedShareSafeEvent {
                recorded_ms: 2_000,
                sequence: 10 + u64::try_from(offset).unwrap(),
                operation_id: op_id,
                operation: OperationClass::Authentication,
                kind: selected(),
            });
            inner.rings.insert(Owner::Account(uid), other);
        }
        make_room_for_an_account(&mut inner);
        assert_eq!(inner.evicted_account_watermarks.get(&1_000), Some(&1_010));
        assert_eq!(inner.account_ring_evicted_ms, Some(1_010));
    }
}
