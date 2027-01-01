// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Bounded cross-session reuse of completed delivered-rate evidence
//! (ADR-0021). A sequential pair re-pays open, flush and a 30-delta
//! observation window per stream per attempt; when the same node and role
//! completed a full window recently in this process and nothing invalidating
//! happened since, a 5-delta continuity probe through the same exact
//! `meets_floor` arithmetic may admit the session instead. The per-frame
//! sliding judgment keeps running for the whole burst either way. Every
//! fill records which of the two happened and why ([`rate_evidence`]).

use crate::contracts::StreamRole;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Positive deltas in the continuity probe. Five deltas at the 15 fps floor
/// is ~0.33 s. Judged only as confirmation of a prior full window, never as
/// sole evidence (ADR-0021; the slice-8 measurement invalidated that).
pub(crate) const CONTINUITY_PROBE_DELTAS: usize = 5;

/// The escalated probe width. A first-stage miss collects up to this many
/// deltas before the cached evidence is invalidated: live-measured startup
/// shapes that a 5-delta point sample cannot carry are (a) one ~616 ms
/// queue-refill stall inside the first concurrent-window frames (the RGB
/// side of the N930W pair) and (b) a ~1.2% early-delivery slope that settles
/// within a handful of frames (its IR side). A 15-delta window meets the
/// same exact floor arithmetic over both measured shapes, while a genuinely
/// slow stream still escalates to miss, invalidate, and re-establish from
/// scratch - the probe never passes anything the full fill would not.
pub(crate) const CONTINUITY_PROBE_ESCALATED_DELTAS: usize = 15;

/// How long a completed full window stays reusable. ADR-0021's bound,
/// raised from 5 minutes to 24 hours by its 2026-09-22 amendment: the
/// evidence that admits a session is the probe on THIS session (5 deltas,
/// escalating to 15) plus the per-frame judgment, so the bound only says
/// how long ago the stream's full shape was last seen. Five minutes made
/// almost every real unlock (after more than five minutes away) re-pay the
/// full 30-delta fill, measured at +1.5 s on a NexiGo N930W pair.
pub(crate) const MAX_STALENESS: Duration = Duration::from_secs(24 * 60 * 60);

/// Rollback valve, house style: `IRLUME_RATE_AMORTIZATION=0` disables reuse.
pub(crate) fn enabled() -> bool {
    // Deliberately not cached: this is read once per capture session start,
    // and caching would freeze a debug toggle for the process lifetime.
    !matches!(std::env::var("IRLUME_RATE_AMORTIZATION"), Ok(v) if v == "0")
}

/// Rollback valve for skipping the IR role startup flush on warm continuity
/// probes after a cold full fill empirically proved frames `0..=5` already
/// cleared the IR floor without parks, gaps, or corruption (ADR-0021
/// amendment 2026-12-24). `IRLUME_ADAPTIVE_IR_FLUSH=0` or
/// `IRLUME_RATE_AMORTIZATION=0` restores the fixed 5-frame IR startup flush.
pub(crate) fn adaptive_ir_flush_enabled() -> bool {
    enabled()
        && !matches!(
            std::env::var("IRLUME_ADAPTIVE_IR_FLUSH"),
            Ok(v) if v.trim() == "0"
        )
}

/// Negotiated stream contract used to scope rate-evidence amortization so a
/// completion recorded for one format, geometry, or interval (for example YUYV
/// after fallback) never authorizes short-probe admission for a different
/// stream contract (for example MJPG) on the same device node (ADR-0023 §5).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct StreamContract {
    pub(crate) fourcc: [u8; 4],
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) interval: (u32, u32),
}

impl StreamContract {
    pub(crate) fn from_negotiated(
        fmt: &v4l::Format,
        interval: crate::frame_interval::FrameInterval,
    ) -> Self {
        Self {
            fourcc: fmt.fourcc.repr,
            width: fmt.width,
            height: fmt.height,
            interval: interval.parts(),
        }
    }
}

/// Identity of one physical capture stream role (and negotiated contract, when
/// bound to a V4L2 open) on one node, within this process. Entries are evicted
/// when camera inventory retires, changes, invalidates, or re-adds topologies
/// so a replugged or swapped camera reusing the same node path (or a symlink
/// targeting it) never inherits stale delivered-rate evidence.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct Key {
    node: String,
    resolved_node: Option<String>,
    role: StreamRole,
    contract: Option<StreamContract>,
}

fn resolve_node(node: &str) -> Option<String> {
    std::fs::canonicalize(node)
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

impl Key {
    #[cfg(test)]
    pub(crate) fn new(node: &str, role: StreamRole) -> Self {
        Self {
            node: node.to_owned(),
            resolved_node: resolve_node(node),
            role,
            contract: None,
        }
    }

    pub(crate) fn for_stream(node: &str, role: StreamRole, contract: StreamContract) -> Self {
        Self {
            node: node.to_owned(),
            resolved_node: resolve_node(node),
            role,
            contract: Some(contract),
        }
    }
}

// Allocation identity of `completed_at` distinguishes a replacement even at
// the same clock tick.
#[derive(Clone)]
struct CacheEntry {
    completed_at: Arc<Instant>,
    startup_flush_settled: bool,
}

type Cache = Mutex<HashMap<Key, CacheEntry>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Whether a session for this key may try the continuity probe, and when
/// not, why. [`Reuse::lookup_with_flush`] returns `Recent` together with
/// its completion reference and warm zero-flush eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reuse {
    /// Reuse is switched off by `IRLUME_RATE_AMORTIZATION=0`.
    Disabled,
    /// No completion is recorded for this key: the first session for this
    /// node and role in the process, a changed node, or an earlier
    /// invalidating event removed it.
    Unrecorded,
    /// A completion is recorded but older than [`MAX_STALENESS`].
    Stale,
    /// A completion within the staleness bound.
    Recent,
}

impl Reuse {
    /// Why a session for `key` may or may not try the continuity probe. A
    /// session created without an amortization key has nothing recorded.
    #[cfg(test)]
    pub(crate) fn for_key(key: Option<&Key>) -> Self {
        Self::lookup(key).0
    }

    /// Keep the exact record that authorized a probe, without a second lookup.
    #[cfg(test)]
    pub(crate) fn lookup(key: Option<&Key>) -> (Self, Option<Arc<Instant>>) {
        let (reuse, reference, _) = Self::lookup_with_flush(key);
        (reuse, reference)
    }

    /// Keep the exact record that authorized a probe and whether warm IR
    /// zero-flush startup is authorized, atomically under one cache lock.
    pub(crate) fn lookup_with_flush(key: Option<&Key>) -> (Self, Option<Arc<Instant>>, bool) {
        let Some(key) = key else {
            return (Self::Unrecorded, None, false);
        };
        if !enabled() {
            return (Self::Disabled, None, false);
        }
        let entries = cache().lock().unwrap_or_else(|e| e.into_inner());
        match entries.get(key) {
            Some(entry) if entry.completed_at.elapsed() <= MAX_STALENESS => {
                let zero_ir_flush = key.role == StreamRole::Ir
                    && entry.startup_flush_settled
                    && adaptive_ir_flush_enabled();
                (
                    Self::Recent,
                    Some(Arc::clone(&entry.completed_at)),
                    zero_ir_flush,
                )
            }
            Some(_) => (Self::Stale, None, false),
            None => (Self::Unrecorded, None, false),
        }
    }
}

/// Whether a warm IR continuity probe for `key` may skip the fixed 5-frame IR
/// startup flush because a recent full fill for the exact same stream contract
/// empirically proved frames `0..=5` cleared the IR floor without parks, gaps,
/// or corruption.
#[cfg(test)]
pub(crate) fn warm_ir_zero_flush_eligible(key: Option<&Key>) -> bool {
    Reuse::lookup_with_flush(key).2
}

/// Whether a session for this key may admit on a continuity probe: enabled,
/// and a full window completed within the staleness bound.
#[cfg(test)]
pub(crate) fn amortizable(key: &Key) -> bool {
    Reuse::for_key(Some(key)) == Reuse::Recent
}

/// Record that a full 30-delta window completed for this key now.
#[cfg(test)]
pub(crate) fn record_completion(key: Key) {
    record_completion_at(key, Instant::now());
}

#[cfg(test)]
pub(crate) fn record_completion_at(key: Key, completed_at: Instant) -> Arc<Instant> {
    record_completion_with_startup_flush(key, completed_at, false)
}

pub(crate) fn record_completion_with_startup_flush(
    key: Key,
    completed_at: Instant,
    startup_flush_settled: bool,
) -> Arc<Instant> {
    let record = Arc::new(completed_at);
    let settled = startup_flush_settled && key.role == StreamRole::Ir;
    cache().lock().unwrap_or_else(|e| e.into_inner()).insert(
        key,
        CacheEntry {
            completed_at: Arc::clone(&record),
            startup_flush_settled: settled,
        },
    );
    record
}

/// Revoke only the empirical zero-flush flag for `key` (for example after a
/// warm zero-flush IR probe had to escalate past 5 deltas) while keeping the
/// underlying 24-hour completion record unless a full probe miss invalidates
/// the key.
pub(crate) fn revoke_startup_flush_settled(key: &Key) {
    let mut entries = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = entries.get_mut(key) {
        entry.startup_flush_settled = false;
    }
}

/// Remove any cached evidence for this key. Called on every invalidating
/// event: stream recovery, dequeue I/O errors, and a failed probe.
pub(crate) fn invalidate(key: &Key) {
    cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(key);
}

/// Remove every cached completion record whose device node path or
/// canonicalized target path matches any endpoint in `endpoints`. Called on
/// camera hotplug, topology retirement, and topology changes so a replugged or
/// swapped device reusing the same `/dev/videoN` path or a symlink targeting
/// it never reuses stale delivered-rate evidence.
pub(crate) fn invalidate_endpoints<S: AsRef<str>>(endpoints: &[S]) {
    if endpoints.is_empty() {
        return;
    }
    let resolved: Vec<Option<String>> = endpoints
        .iter()
        .map(|endpoint| resolve_node(endpoint.as_ref()))
        .collect();
    let mut entries = cache().lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|key, _| {
        !endpoints
            .iter()
            .zip(resolved.iter())
            .any(|(endpoint, resolved_ep)| {
                let ep = endpoint.as_ref();
                key.node == ep
                    || key.resolved_node.as_deref() == Some(ep)
                    || resolved_ep.as_deref().is_some_and(|target| {
                        key.node == target || key.resolved_node.as_deref() == Some(target)
                    })
            })
    });
}

/// Remove every cached completion record in this process. Called after a
/// detected suspend-resume gap so post-resume sessions re-establish
/// delivered-rate evidence cleanly.
pub(crate) fn invalidate_all() {
    cache().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// One held stream's evidence at its own startup decision, before peer drains.
pub(super) struct Admission {
    reference: Option<Arc<Instant>>,
    gaps: u64,
    pub(super) checked: Option<Instant>,
}

impl<S> crate::TrackedStream<S> {
    pub(super) fn full_rate_passed(&self) -> bool {
        let policy = self.rate_config.policy();
        self.rate_window.count() == crate::rate_gate::RATE_WINDOW_CAPACITY
            && self.rate_window.meets_floor(
                policy.floor_num(),
                policy.floor_den(),
                policy.tolerance_percent(),
            )
    }

    pub(super) fn note_rate_admission(&mut self, reference: Option<Arc<Instant>>) {
        self.admission = self.sequence.drops_since_start().map(|gaps| Admission {
            reference,
            gaps,
            checked: None,
        });
    }

    fn take_completion(&mut self, role: StreamRole) -> Option<Completion> {
        let admission = self.admission.take()?;
        let key = self.amort_key.as_ref()?;
        if self.rate_config.role() != role
            || key.role != role
            || self.stream.is_none()
            || self.recovery_epoch_pending
            || self.observations != self.sound_observations
            || self.sequence.drops_since_start()? != admission.gaps
            || (role == StreamRole::Ir && (!self.health_admitted || admission.gaps != 0))
            || !self.full_rate_passed()
            || self.control.check_io().is_err()
        {
            return None;
        }
        Some(Completion {
            key: key.clone(),
            previous: admission.reference?,
            measured: admission.checked?,
            control: self.control.clone(),
        })
    }
}

impl Admission {
    pub(super) fn recorded(&mut self, record: Arc<Instant>) {
        // Only a stale-full RGB window awaits a reference. Never rebase a
        // probe whose trailing startup drain already replaced its record.
        self.reference.get_or_insert(record);
    }
}

struct Completion {
    key: Key,
    previous: Arc<Instant>,
    measured: Instant,
    control: crate::CaptureControl,
}

/// One-use transport observation. Contains no frames, scores or account data.
#[must_use]
pub struct IrRateRenewal {
    rgb: Completion,
    ir: Completion,
}

impl IrRateRenewal {
    /// Take the evidence from the final pair, without publishing either window.
    pub fn take(rgb: &mut crate::RgbSession<'_>, ir: &mut crate::IrSession<'_>) -> Option<Self> {
        Self::from_streams(&mut rgb.stream, &mut ir.stream)
    }

    pub(super) fn from_streams<R, I>(
        rgb: &mut crate::TrackedStream<R>,
        ir: &mut crate::TrackedStream<I>,
    ) -> Option<Self> {
        let r = rgb.take_completion(StreamRole::Rgb);
        let i = ir.take_completion(StreamRole::Ir);
        Some(Self { rgb: r?, ir: i? })
    }

    /// Call on the worker only after clean release and confirmed grant delivery.
    /// A late, invalidated or superseded measurement is discarded.
    pub fn commit(self) {
        self.commit_at(Instant::now);
    }

    pub(super) fn commit_at(self, clock: impl FnOnce() -> Instant) {
        if !enabled() || self.rgb.control.check_io().is_err() || self.ir.control.check_io().is_err()
        {
            return;
        }
        let Ok(mut entries) = cache().try_lock() else {
            return;
        };
        let now = clock();
        for completion in [&self.rgb, &self.ir] {
            let Some(current) = entries.get(&completion.key) else {
                return;
            };
            if !Arc::ptr_eq(&current.completed_at, &completion.previous)
                || completion.measured <= *current.completed_at
                || completion.measured > now
                || now.duration_since(*current.completed_at) > MAX_STALENESS
            {
                return;
            }
        }
        let startup_flush_settled = entries
            .get(&self.ir.key)
            .is_some_and(|entry| entry.startup_flush_settled);
        entries.insert(
            self.ir.key,
            CacheEntry {
                completed_at: Arc::new(self.ir.measured),
                startup_flush_settled,
            },
        );
    }
}

/// The decision under which a session paid its full window, given what its
/// probe could have reused and whether a probe missed first.
pub(crate) fn full_window_decision(
    reuse: Reuse,
    probe_missed: bool,
) -> irlume_common::diagnostics::RateEvidenceDecision {
    use irlume_common::diagnostics::RateEvidenceDecision as Decision;
    if probe_missed {
        return Decision::ProbeMissed;
    }
    match reuse {
        Reuse::Disabled => Decision::DisabledFullWindow,
        Reuse::Stale => Decision::StaleFullWindow,
        // A recent entry can lapse between checks. Only an actual probe
        // admission or miss changes how the fill is reported.
        Reuse::Unrecorded | Reuse::Recent => Decision::FullWindow,
    }
}

/// The schema 6/7 trace record for one stream's established rate window.
pub(crate) fn rate_evidence(
    role: StreamRole,
    decision: irlume_common::diagnostics::RateEvidenceDecision,
    deltas: usize,
    probe_deltas: Option<usize>,
    offset: Duration,
    elapsed: Duration,
    parked_startup_buffers: Option<u32>,
) -> irlume_common::diagnostics::TraceEventKind {
    let micros = |duration: Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
    irlume_common::diagnostics::TraceEventKind::RateEvidence {
        role: match role {
            StreamRole::Rgb => irlume_common::diagnostics::CameraRoleLabel::Rgb,
            StreamRole::Ir => irlume_common::diagnostics::CameraRoleLabel::Ir,
        },
        decision,
        deltas: u32::try_from(deltas).unwrap_or(u32::MAX),
        probe_deltas: probe_deltas.map(|deltas| u32::try_from(deltas).unwrap_or(u32::MAX)),
        offset_us: micros(offset),
        elapsed_us: micros(elapsed),
        parked_startup_buffers,
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Install an entry with an arbitrary completion instant, or remove it.
    pub(crate) fn force_completion(key: Key, completed_at: Option<Instant>) {
        force_completion_with_flush(key, completed_at, false);
    }

    /// Install an entry with explicit completion instant and empirical IR
    /// zero-flush eligibility, or remove it.
    pub(crate) fn force_completion_with_flush(
        key: Key,
        completed_at: Option<Instant>,
        startup_flush_settled: bool,
    ) {
        let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        match completed_at {
            Some(at) => {
                let settled = startup_flush_settled && key.role == StreamRole::Ir;
                guard.insert(
                    key,
                    CacheEntry {
                        completed_at: Arc::new(at),
                        startup_flush_settled: settled,
                    },
                );
            }
            None => {
                guard.remove(&key);
            }
        }
    }

    /// The stored completion instant for a key, so a test can show an entry
    /// was (not) renewed by an exact instant comparison instead of sleeping
    /// out the staleness bound.
    pub(crate) fn completion_instant(key: &Key) -> Option<Instant> {
        cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .map(|entry| *entry.completed_at)
    }

    pub(crate) fn startup_flush_settled(key: &Key) -> bool {
        cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .is_some_and(|entry| entry.startup_flush_settled)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::force_completion;
    use super::*;
    // The kill switch reads the process environment, so every test that
    // touches `IRLUME_RATE_AMORTIZATION` (here and the stream-level tests in
    // `lib.rs`) serializes on the ONE crate-wide lock; a module-local mutex
    // would leave them racing each other across modules.
    use crate::testenv::{env_lock, EnvGuard};

    fn key() -> Key {
        Key::new("/dev/video-probe", StreamRole::Rgb)
    }

    #[test]
    fn a_recent_completion_is_amortizable_and_invalidation_removes_it() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        force_completion(key(), Some(Instant::now()));
        assert!(amortizable(&key()));
        invalidate(&key());
        assert!(!amortizable(&key()));
    }

    #[test]
    fn a_stale_completion_is_not_amortizable() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        force_completion(
            key(),
            Some(Instant::now() - MAX_STALENESS - Duration::from_secs(1)),
        );
        assert!(!amortizable(&key()));
        force_completion(key(), None);
    }

    /// The bound covers a working day of unlocks: a window completed hours
    /// ago still admits the probe, which is the evidence that matters
    /// (ADR-0021 amendment of 2026-09-22).
    #[test]
    fn a_completion_from_earlier_the_same_day_is_still_amortizable() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        force_completion(
            key(),
            Some(Instant::now() - Duration::from_secs(8 * 60 * 60)),
        );
        assert!(amortizable(&key()));
        force_completion(key(), None);
    }

    #[test]
    fn the_kill_switch_disables_reuse_even_with_a_fresh_completion() {
        let _g = env_lock();
        force_completion(key(), Some(Instant::now()));
        {
            let _off = EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
            assert!(!amortizable(&key()));
        }
        let _on = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        assert!(amortizable(&key()));
        force_completion(key(), None);
    }

    #[test]
    fn stream_contract_scopes_rate_evidence_per_format_geometry_and_interval() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        let node = "/dev/video-contract-scope";
        let yuyv = StreamContract {
            fourcc: *b"YUYV",
            width: 640,
            height: 480,
            interval: (1, 30),
        };
        let mjpg = StreamContract {
            fourcc: *b"MJPG",
            ..yuyv
        };
        let big = StreamContract {
            width: 800,
            height: 600,
            ..yuyv
        };
        let slow = StreamContract {
            interval: (1, 15),
            ..yuyv
        };

        let yuyv_key = Key::for_stream(node, StreamRole::Rgb, yuyv);
        let mjpg_key = Key::for_stream(node, StreamRole::Rgb, mjpg);
        let big_key = Key::for_stream(node, StreamRole::Rgb, big);
        let slow_key = Key::for_stream(node, StreamRole::Rgb, slow);

        record_completion(yuyv_key.clone());
        assert_eq!(Reuse::for_key(Some(&yuyv_key)), Reuse::Recent);
        assert_eq!(
            Reuse::for_key(Some(&mjpg_key)),
            Reuse::Unrecorded,
            "YUYV completion must not authorize short-probe admission for MJPG"
        );
        assert_eq!(Reuse::for_key(Some(&big_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&slow_key)), Reuse::Unrecorded);

        record_completion(mjpg_key.clone());
        assert_eq!(Reuse::for_key(Some(&mjpg_key)), Reuse::Recent);
        invalidate(&mjpg_key);
        assert_eq!(Reuse::for_key(Some(&mjpg_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&yuyv_key)), Reuse::Recent);

        invalidate(&yuyv_key);
    }

    #[test]
    fn invalidate_all_clears_every_cached_completion() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        let rgb = Key::new("/dev/video-suspend-rgb", StreamRole::Rgb);
        let ir = Key::new("/dev/video-suspend-ir", StreamRole::Ir);
        force_completion(rgb.clone(), Some(Instant::now()));
        force_completion(ir.clone(), Some(Instant::now()));
        assert!(amortizable(&rgb));
        assert!(amortizable(&ir));
        invalidate_all();
        assert!(!amortizable(&rgb));
        assert!(!amortizable(&ir));
    }

    #[test]
    fn adaptive_ir_zero_flush_respects_role_staleness_revocation_and_valves() {
        struct ClearKeys(Vec<Key>);
        impl Drop for ClearKeys {
            fn drop(&mut self) {
                for key in &self.0 {
                    invalidate(key);
                }
            }
        }
        let _g = env_lock();
        let _amort = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        let _flush = EnvGuard::unset("IRLUME_ADAPTIVE_IR_FLUSH");
        let ir = Key::new("/dev/video-adaptive-flush-ir", StreamRole::Ir);
        let rgb = Key::new("/dev/video-adaptive-flush-rgb", StreamRole::Rgb);
        let _cleanup = ClearKeys(vec![ir.clone(), rgb.clone()]);

        // Default force_completion leaves zero-flush disabled.
        force_completion(ir.clone(), Some(Instant::now()));
        assert!(!warm_ir_zero_flush_eligible(Some(&ir)));

        // Recording a clean settled IR full window enables zero-flush for IR only.
        record_completion_with_startup_flush(ir.clone(), Instant::now(), true);
        record_completion_with_startup_flush(rgb.clone(), Instant::now(), true);
        assert!(warm_ir_zero_flush_eligible(Some(&ir)));
        assert!(!warm_ir_zero_flush_eligible(Some(&rgb)));

        // Rollback valves disable zero-flush immediately.
        {
            let _off = EnvGuard::set("IRLUME_ADAPTIVE_IR_FLUSH", "0");
            assert!(!warm_ir_zero_flush_eligible(Some(&ir)));
            assert!(
                amortizable(&ir),
                "IRLUME_ADAPTIVE_IR_FLUSH=0 keeps rate amortization on"
            );
        }
        {
            let _off = EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
            assert!(!warm_ir_zero_flush_eligible(Some(&ir)));
        }
        assert!(warm_ir_zero_flush_eligible(Some(&ir)));

        // Revoking startup_flush_settled keeps the 24h completion alive while restoring 5-frame flush.
        revoke_startup_flush_settled(&ir);
        assert!(!warm_ir_zero_flush_eligible(Some(&ir)));
        assert!(amortizable(&ir));

        // Stale settled entry is never eligible.
        test_support::force_completion_with_flush(
            ir.clone(),
            Some(Instant::now() - MAX_STALENESS - Duration::from_secs(1)),
            true,
        );
        assert!(!warm_ir_zero_flush_eligible(Some(&ir)));

        invalidate(&ir);
        invalidate(&rgb);
    }

    #[test]
    fn invalidate_endpoints_evicts_direct_and_symlink_keys_without_touching_other_nodes() {
        let _g = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

        let dir =
            std::env::temp_dir().join(format!("irlume-rate-amort-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("video-target");
        std::fs::write(&target, b"").unwrap();
        let symlink = dir.join("by-id-camera");
        std::os::unix::fs::symlink(&target, &symlink).unwrap();

        let canonical_target = std::fs::canonicalize(&target)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let symlink_str = symlink.to_string_lossy().into_owned();
        let contract = StreamContract {
            fourcc: *b"MJPG",
            width: 640,
            height: 480,
            interval: (1, 30),
        };
        let direct_key = Key::for_stream(&canonical_target, StreamRole::Rgb, contract);
        let symlink_key = Key::for_stream(&symlink_str, StreamRole::Ir, contract);
        let other_key = Key::for_stream("/dev/video-unrelated-keep", StreamRole::Rgb, contract);

        record_completion(direct_key.clone());
        record_completion(symlink_key.clone());
        record_completion(other_key.clone());
        assert_eq!(Reuse::for_key(Some(&direct_key)), Reuse::Recent);
        assert_eq!(Reuse::for_key(Some(&symlink_key)), Reuse::Recent);
        assert_eq!(Reuse::for_key(Some(&other_key)), Reuse::Recent);

        // Even if the symlink disappears upon USB unplug before retirement runs,
        // retiring the canonical endpoint evicts both the direct and symlink keys.
        std::fs::remove_file(&symlink).unwrap();
        invalidate_endpoints(&[canonical_target]);
        assert_eq!(Reuse::for_key(Some(&direct_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&symlink_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&other_key)), Reuse::Recent);

        invalidate(&other_key);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
