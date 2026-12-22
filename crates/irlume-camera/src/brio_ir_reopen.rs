// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Fd-scoped, cooldown-gated Logitech BRIO (`046d:085e`) IR auto-exposure
//! reopen warmup.
//!
//! Hardware characterization of the Logitech BRIO (`046d:085e`) shows that
//! reopening the IR stream within ~2 seconds of closing it exhibits a ~54% IR
//! brightness undershoot across `seq 11..21` before converging by `seq 23`.
//! Cold starts, idle reopens (`>= 2.5 s`), full 30-delta rate fills, and all
//! non-BRIO cameras require zero additional warmup discards.

use crate::uvc_descriptor;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Reopen gap below which a Logitech BRIO IR stream requires additional AE
/// convergence discards after stream start.
pub(crate) const BRIO_IR_REOPEN_COOLDOWN: Duration = Duration::from_millis(2500);

/// Target number of sound IR frames observed in the current stream epoch before
/// delivering Burst 1 on a rapid BRIO reopen (`seq >= 24`).
pub(crate) const BRIO_IR_REOPEN_AE_SETTLE_FRAMES: u64 = 24;

/// Maximum number of distinct physical BRIO IR endpoints tracked simultaneously
/// in the process-local close-timestamp map.
pub(crate) const MAX_TRACKED_KEYS: usize = 16;

/// Maximum non-stalling RGB frames drained per IR settle step on the paired
/// concurrent path.
pub(crate) const MAX_PAIRED_RGB_DRAIN_PER_IR_STEP: usize = 4;

/// Environment rollback switch (`IRLUME_BRIO_IR_REOPEN_WARMUP=0` disables).
pub(crate) const BRIO_IR_REOPEN_WARMUP_ENV: &str = "IRLUME_BRIO_IR_REOPEN_WARMUP";

/// Fd-bound identity for one physical Logitech BRIO IR video endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BrioIrReopenKey {
    device: String,
    usb_devpath: String,
    serial: Option<String>,
    vid: u16,
    pid: u16,
}

impl BrioIrReopenKey {
    /// Build a reopen key from an already-collected fd camera context.
    ///
    /// Returns `None` for non-BRIO devices or incomplete sysfs topology.
    pub(crate) fn from_fd_context(
        device: &str,
        context: &uvc_descriptor::FdCameraContext,
    ) -> Option<Self> {
        if device.is_empty()
            || !brio_ir_reopen_endpoint(context)
            || context.identity.usb_devpath.is_empty()
        {
            return None;
        }
        Some(Self {
            device: device.to_owned(),
            usb_devpath: context.identity.usb_devpath.clone(),
            serial: context.identity.serial.clone(),
            vid: context.identity.vid,
            pid: context.identity.pid,
        })
    }
}

/// Match an fd-bound Logitech BRIO 4K (`046d:085e`) UVC VideoControl interface
/// under `uvcvideo`, regardless of negotiated USB link speed or pixel format.
pub(crate) fn brio_ir_reopen_endpoint(context: &uvc_descriptor::FdCameraContext) -> bool {
    let identity = &context.identity;
    (
        identity.vid,
        identity.pid,
        identity.active_configuration,
        identity.interface_number,
    ) == (0x046d, 0x085e, 1, 0)
        && context.connection.driver == "uvcvideo"
}

/// Whether the BRIO IR reopen warmup is enabled (`IRLUME_BRIO_IR_REOPEN_WARMUP=0` disables).
pub(crate) fn brio_ir_reopen_warmup_enabled() -> bool {
    !matches!(std::env::var(BRIO_IR_REOPEN_WARMUP_ENV), Ok(v) if v.trim() == "0")
}

/// Process-local bounded map tracking the most recent IR stream close timestamp
/// per physical Logitech BRIO IR endpoint.
pub(crate) struct BrioIrCloseTracker {
    max_entries: usize,
    entries: Mutex<HashMap<BrioIrReopenKey, Instant>>,
}

impl Default for BrioIrCloseTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of evaluating whether a Logitech BRIO IR open falls inside the
/// rapid-reopen cooldown window and how many extra discards remain to reach
/// [`BRIO_IR_REOPEN_AE_SETTLE_FRAMES`].
///
/// Separating `rapid_reopen` from `remaining_discards` lets callers clear
/// retained pre-settle frames (`seq <= 23`) even when the paired rate fill
/// already observed `24..=33` frames (`remaining_discards == 0`), while
/// leaving non-rapid reopens and fully settled retained tails untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReopenSettlePlan {
    pub(crate) rapid_reopen: bool,
    pub(crate) remaining_discards: usize,
}

impl BrioIrCloseTracker {
    pub(crate) fn new() -> Self {
        Self::with_capacity_limit(MAX_TRACKED_KEYS)
    }

    pub(crate) fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn record_close(&self, key: BrioIrReopenKey, now: Instant) {
        if self.max_entries == 0 {
            return;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = entries.get_mut(&key) {
            if now > *existing {
                *existing = now;
            }
            return;
        }
        if entries.len() >= self.max_entries {
            entries.retain(|_, closed_at| {
                now.saturating_duration_since(*closed_at) < BRIO_IR_REOPEN_COOLDOWN
            });
        }
        while entries.len() >= self.max_entries {
            let oldest = entries
                .iter()
                .min_by_key(|(_, closed_at)| **closed_at)
                .map(|(k, _)| k.clone());
            let Some(oldest) = oldest else {
                break;
            };
            entries.remove(&oldest);
        }
        entries.insert(key, now);
    }

    pub(crate) fn reopen_settle_plan(
        &self,
        enabled: bool,
        key: Option<&BrioIrReopenKey>,
        now: Instant,
        observed_in_epoch: u64,
    ) -> ReopenSettlePlan {
        if !enabled {
            return ReopenSettlePlan {
                rapid_reopen: false,
                remaining_discards: 0,
            };
        }
        let Some(key) = key else {
            return ReopenSettlePlan {
                rapid_reopen: false,
                remaining_discards: 0,
            };
        };
        let last_close = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .copied();
        let Some(last_close) = last_close else {
            return ReopenSettlePlan {
                rapid_reopen: false,
                remaining_discards: 0,
            };
        };
        if now.saturating_duration_since(last_close) >= BRIO_IR_REOPEN_COOLDOWN {
            return ReopenSettlePlan {
                rapid_reopen: false,
                remaining_discards: 0,
            };
        }
        let remaining_discards =
            usize::try_from(BRIO_IR_REOPEN_AE_SETTLE_FRAMES.saturating_sub(observed_in_epoch))
                .unwrap_or(usize::MAX);
        ReopenSettlePlan {
            rapid_reopen: true,
            remaining_discards,
        }
    }

    #[cfg(test)]
    pub(crate) fn remaining_reopen_discards(
        &self,
        enabled: bool,
        key: Option<&BrioIrReopenKey>,
        now: Instant,
        observed_in_epoch: u64,
    ) -> usize {
        self.reopen_settle_plan(enabled, key, now, observed_in_epoch)
            .remaining_discards
    }

    pub(crate) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

static GLOBAL_CLOSE_TRACKER: OnceLock<BrioIrCloseTracker> = OnceLock::new();

pub(crate) fn global_tracker() -> &'static BrioIrCloseTracker {
    GLOBAL_CLOSE_TRACKER.get_or_init(BrioIrCloseTracker::new)
}

pub(crate) fn record_brio_ir_close(key: Option<&BrioIrReopenKey>) {
    if let Some(key) = key {
        global_tracker().record_close(key.clone(), Instant::now());
    }
}

/// Clear all cached BRIO IR close timestamps (for example after host
/// suspend/resume when `CLOCK_MONOTONIC` paused while hardware sat idle).
pub(crate) fn clear_global_tracker() {
    global_tracker().clear();
}

/// Summary of a single-stream BRIO IR reopen AE settle drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct SingleReopenSettleSummary {
    pub(crate) discarded_ir_frames: usize,
}

/// Summary of a paired RGB+IR BRIO IR reopen AE settle drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct PairedReopenSettleSummary {
    pub(crate) discarded_ir_frames: usize,
    pub(crate) drained_rgb_frames: usize,
}

/// Discard `discards` validated IR frames on the single-stream IR path.
pub(crate) fn drain_brio_ir_reopen_single<C>(
    ctx: &mut C,
    discards: usize,
    clear_ir_retained: impl FnOnce(&mut C),
    mut check_boundary: impl FnMut(&mut C) -> irlume_common::Result<()>,
    mut discard_ir: impl FnMut(&mut C) -> irlume_common::Result<()>,
    mut drain_ir_meta: impl FnMut(&mut C),
) -> irlume_common::Result<SingleReopenSettleSummary> {
    if discards == 0 {
        return Ok(SingleReopenSettleSummary::default());
    }
    clear_ir_retained(ctx);
    check_boundary(ctx)?;
    drain_ir_meta(ctx);
    let mut discarded_ir_frames = 0;
    for _ in 0..discards {
        check_boundary(ctx)?;
        discard_ir(ctx)?;
        drain_ir_meta(ctx);
        discarded_ir_frames += 1;
    }
    check_boundary(ctx)?;
    Ok(SingleReopenSettleSummary {
        discarded_ir_frames,
    })
}

/// Discard `discards` validated IR frames while draining ready RGB frames
/// non-stalling on the paired concurrent path.
pub(crate) fn drain_brio_ir_reopen_paired<C>(
    ctx: &mut C,
    discards: usize,
    clear_retained_both: impl FnOnce(&mut C),
    mut check_boundary: impl FnMut(&mut C) -> irlume_common::Result<()>,
    mut drain_rgb_ready: impl FnMut(&mut C) -> irlume_common::Result<usize>,
    mut discard_ir: impl FnMut(&mut C) -> irlume_common::Result<()>,
    mut drain_ir_meta: impl FnMut(&mut C),
) -> irlume_common::Result<PairedReopenSettleSummary> {
    if discards == 0 {
        return Ok(PairedReopenSettleSummary::default());
    }
    clear_retained_both(ctx);
    check_boundary(ctx)?;
    drain_ir_meta(ctx);
    let mut summary = PairedReopenSettleSummary::default();
    for _ in 0..discards {
        check_boundary(ctx)?;
        summary.drained_rgb_frames = summary
            .drained_rgb_frames
            .saturating_add(drain_rgb_ready(ctx)?);
        check_boundary(ctx)?;
        discard_ir(ctx)?;
        drain_ir_meta(ctx);
        summary.discarded_ir_frames += 1;
    }
    check_boundary(ctx)?;
    summary.drained_rgb_frames = summary
        .drained_rgb_frames
        .saturating_add(drain_rgb_ready(ctx)?);
    check_boundary(ctx)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::Error;

    fn make_brio_context(speed_millimbps: u64) -> uvc_descriptor::FdCameraContext {
        uvc_descriptor::FdCameraContext {
            identity: uvc_descriptor::CameraIdentity {
                vid: 0x046d,
                pid: 0x085e,
                active_configuration: 1,
                interface_number: 0,
                descriptors: Vec::new(),
                serial: Some("BRIO-001".into()),
                usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb2/2-2".into(),
            },
            connection: uvc_descriptor::UsbConnectionFacts {
                controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
                speed_millimbps,
                driver: "uvcvideo".into(),
            },
        }
    }

    fn make_key(device: &str, devpath: &str, serial: Option<&str>) -> BrioIrReopenKey {
        let mut ctx = make_brio_context(5_000_000);
        ctx.identity.usb_devpath = devpath.into();
        ctx.identity.serial = serial.map(str::to_owned);
        BrioIrReopenKey::from_fd_context(device, &ctx).expect("valid BRIO key")
    }

    struct ScopedEnv {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl ScopedEnv {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn brio_ir_reopen_endpoint_matches_only_fd_bound_uvcvideo_brio() {
        for speed in [12_000, 480_000, 5_000_000, 10_000_000] {
            let ctx = make_brio_context(speed);
            assert!(
                brio_ir_reopen_endpoint(&ctx),
                "BRIO IR must match at link speed {speed}"
            );
            assert!(BrioIrReopenKey::from_fd_context("/dev/video2", &ctx).is_some());
        }

        type ContextMutator = fn(&mut uvc_descriptor::FdCameraContext);
        let mutators: [(&str, ContextMutator); 5] = [
            ("wrong vid", |c| c.identity.vid = 0x3277),
            ("wrong pid", |c| c.identity.pid = 0x085f),
            ("wrong config", |c| c.identity.active_configuration = 2),
            ("wrong interface", |c| c.identity.interface_number = 2),
            ("wrong driver", |c| {
                c.connection.driver = "v4l2loopback".into()
            }),
        ];
        for (label, mutate) in mutators {
            let mut ctx = make_brio_context(5_000_000);
            mutate(&mut ctx);
            assert!(
                !brio_ir_reopen_endpoint(&ctx),
                "endpoint predicate must reject {label}"
            );
            assert!(
                BrioIrReopenKey::from_fd_context("/dev/video2", &ctx).is_none(),
                "key constructor must reject {label}"
            );
        }

        let mut empty_path = make_brio_context(5_000_000);
        empty_path.identity.usb_devpath.clear();
        assert!(BrioIrReopenKey::from_fd_context("/dev/video2", &empty_path).is_none());

        let valid = make_brio_context(5_000_000);
        assert!(BrioIrReopenKey::from_fd_context("", &valid).is_none());

        let k1 = make_key("/dev/video2", "/devices/usb2/2-2", Some("A"));
        let k2 = make_key("/dev/video2", "/devices/usb2/2-2", Some("B"));
        let k3 = make_key("/dev/video4", "/devices/usb2/2-2", Some("A"));
        let k4 = make_key("/dev/video2", "/devices/usb2/2-3", Some("A"));
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }

    #[test]
    fn brio_ir_reopen_warmup_env_switch_honors_zero_rollback() {
        let _lock = crate::testenv::env_lock();
        {
            let _unset = ScopedEnv::unset(BRIO_IR_REOPEN_WARMUP_ENV);
            assert!(brio_ir_reopen_warmup_enabled());
        }
        {
            let _off = ScopedEnv::set(BRIO_IR_REOPEN_WARMUP_ENV, "0");
            assert!(!brio_ir_reopen_warmup_enabled());
        }
        {
            let _off_ws = ScopedEnv::set(BRIO_IR_REOPEN_WARMUP_ENV, " 0 ");
            assert!(!brio_ir_reopen_warmup_enabled());
        }
        {
            let _on = ScopedEnv::set(BRIO_IR_REOPEN_WARMUP_ENV, "1");
            assert!(brio_ir_reopen_warmup_enabled());
        }
    }

    #[test]
    fn remaining_reopen_discards_enforces_zero_overhead_and_cooldown_bounds() {
        let tracker = BrioIrCloseTracker::new();
        let key = make_key("/dev/video2", "/devices/usb2/2-2", Some("S1"));
        let other_key = make_key("/dev/video4", "/devices/usb2/2-3", Some("S2"));
        let t0 = Instant::now();

        // Cold BRIO start: never closed -> 0 discards.
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0, 12),
            0
        );

        tracker.record_close(key.clone(), t0);

        // 0 ms immediate reopen after 12 observed frames -> 12 discards (24 - 12).
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0, 12),
            12
        );
        // Just inside cooldown (2499 ms) -> still settles.
        assert_eq!(
            tracker.remaining_reopen_discards(
                true,
                Some(&key),
                t0 + Duration::from_millis(2499),
                12,
            ),
            12
        );
        // Observed 0 -> full 24 discards; observed 23 -> 1 discard.
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0, 0),
            24
        );
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0, 23),
            1
        );

        // Zero-overhead guarantees:
        // 1. Disabled rollback valve
        assert_eq!(
            tracker.remaining_reopen_discards(false, Some(&key), t0, 12),
            0
        );
        // 2. Non-BRIO camera / missing key (BrioIrReopenKey can only be built for BRIO IR)
        assert_eq!(tracker.remaining_reopen_discards(true, None, t0, 12), 0);
        // 3. Different physical camera key
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&other_key), t0, 12),
            0
        );
        // 4. Idle BRIO reopen at or beyond 2.5 s cooldown
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0 + BRIO_IR_REOPEN_COOLDOWN, 12),
            0
        );
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0 + Duration::from_secs(5), 12),
            0
        );
        // 5. Rapid reopen with >= 24 frames observed owes 0 discards yet still
        // reports rapid_reopen=true so callers can evict retained seq<=23 frames.
        for observed in [24, 28, 32, 34, 38] {
            assert_eq!(
                tracker.reopen_settle_plan(true, Some(&key), t0, observed),
                ReopenSettlePlan {
                    rapid_reopen: true,
                    remaining_discards: 0,
                }
            );
            assert_eq!(
                tracker.remaining_reopen_discards(true, Some(&key), t0, observed),
                0
            );
        }
        // Idle reopen reports rapid_reopen=false even when observed >= 24.
        assert_eq!(
            tracker.reopen_settle_plan(true, Some(&key), t0 + BRIO_IR_REOPEN_COOLDOWN, 28),
            ReopenSettlePlan {
                rapid_reopen: false,
                remaining_discards: 0,
            }
        );

        // Monotonic clock edge: now earlier than recorded close must not panic
        // and uses saturating_duration_since (Duration::ZERO < cooldown).
        let later = t0 + Duration::from_secs(1);
        tracker.record_close(key.clone(), later);
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&key), t0, 12),
            12
        );
    }

    #[test]
    fn tracker_bounds_capacity_evicts_expired_then_oldest_and_recovers_from_poison() {
        let tracker = BrioIrCloseTracker::with_capacity_limit(3);
        let t0 = Instant::now();
        let k1 = make_key("/dev/video2", "/devices/usb2/2-1", Some("1"));
        let k2 = make_key("/dev/video4", "/devices/usb2/2-2", Some("2"));
        let k3 = make_key("/dev/video6", "/devices/usb2/2-3", Some("3"));
        let k4 = make_key("/dev/video8", "/devices/usb2/2-4", Some("4"));

        tracker.record_close(k1.clone(), t0);
        tracker.record_close(k2.clone(), t0 + Duration::from_millis(100));
        tracker.record_close(k3.clone(), t0 + Duration::from_millis(200));
        assert_eq!(tracker.len(), 3);

        // Updating an existing key never grows map size.
        tracker.record_close(k2.clone(), t0 + Duration::from_millis(250));
        assert_eq!(tracker.len(), 3);

        // Inserting k4 while all 3 are hot evicts the oldest (k1).
        tracker.record_close(k4.clone(), t0 + Duration::from_millis(300));
        assert_eq!(tracker.len(), 3);
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&k1), t0 + Duration::from_millis(300), 12),
            0,
            "oldest entry k1 must have been evicted"
        );
        assert_eq!(
            tracker.remaining_reopen_discards(true, Some(&k4), t0 + Duration::from_millis(300), 12),
            12
        );

        // Expired entries are pruned on overflow before live entries.
        let t_later = t0 + Duration::from_secs(10);
        tracker.record_close(k1.clone(), t_later);
        assert_eq!(tracker.len(), 1, "expired entries must be pruned on insert");

        // Poisoned mutex recovery: panic while holding the lock, then verify
        // both record_close and remaining_reopen_discards still succeed cleanly.
        let shared = std::sync::Arc::new(BrioIrCloseTracker::with_capacity_limit(4));
        let poison_target = std::sync::Arc::clone(&shared);
        let join = std::thread::spawn(move || {
            let _guard = poison_target.entries.lock().expect("lock before panic");
            panic!("deliberate poison test");
        })
        .join();
        assert!(join.is_err(), "poisoning thread must panic");

        shared.record_close(k1.clone(), t_later);
        assert_eq!(
            shared.remaining_reopen_discards(true, Some(&k1), t_later, 12),
            12
        );
        shared.clear();
        assert_eq!(shared.len(), 0);
    }

    #[test]
    fn drain_brio_ir_reopen_single_clears_retained_before_discards_and_zero_is_noop() {
        // discards == 0: complete no-op.
        let mut called = false;
        let summary = drain_brio_ir_reopen_single(
            &mut called,
            0,
            |c| *c = true,
            |c| {
                *c = true;
                Ok(())
            },
            |c| {
                *c = true;
                Ok(())
            },
            |c| *c = true,
        )
        .expect("zero discards succeeds");
        assert_eq!(summary.discarded_ir_frames, 0);
        assert!(!called, "discards == 0 must invoke zero callbacks");

        // discards == 12: clears retained probe frames, checks boundary before initial
        // metadata drain, and discards 12 frames with per-step boundary + metadata servicing.
        let mut events = Vec::<&'static str>::new();
        let summary = drain_brio_ir_reopen_single(
            &mut events,
            12,
            |log| log.push("clear-ir-retained"),
            |log| {
                log.push("check");
                Ok(())
            },
            |log| {
                log.push("discard-ir");
                Ok(())
            },
            |log| log.push("drain-meta"),
        )
        .expect("12 discards succeeds");
        assert_eq!(summary.discarded_ir_frames, 12);
        assert_eq!(events[0], "clear-ir-retained");
        assert_eq!(events[1], "check");
        assert_eq!(events[2], "drain-meta");
        let first_discard = events.iter().position(|&e| e == "discard-ir").unwrap();
        assert!(0 < first_discard, "retained frames cleared before discard");
        assert_eq!(events.iter().filter(|&&e| e == "discard-ir").count(), 12);
        assert_eq!(events.iter().filter(|&&e| e == "check").count(), 14);
        assert_eq!(events.iter().filter(|&&e| e == "drain-meta").count(), 13);
    }

    #[test]
    fn drain_brio_ir_reopen_single_stops_on_cancel_deadline_privacy_and_lease() {
        // Preempted mid-settle on the 4th per-step check (check #5 overall: 1 initial + 4 loop).
        let mut state = (0usize, 0usize);
        let err = drain_brio_ir_reopen_single(
            &mut state,
            12,
            |_| {},
            |(checks, _)| {
                *checks += 1;
                if *checks == 5 {
                    Err(Error::Preempted("cancelled".into()))
                } else {
                    Ok(())
                }
            },
            |(_, discarded)| {
                *discarded += 1;
                Ok(())
            },
            |_| {},
        )
        .expect_err("cancellation must abort settle");
        assert!(matches!(err, Error::Preempted(_)));
        assert_eq!(state.1, 3);

        // Already-expired deadline aborts BEFORE initial metadata I/O (zero meta drains).
        let mut expired_meta_drains = 0usize;
        let err = drain_brio_ir_reopen_single(
            &mut expired_meta_drains,
            12,
            |_| {},
            |_| Err(Error::DeadlineExpired),
            |_| panic!("must not discard after deadline expiry"),
            |drains| *drains += 1,
        )
        .expect_err("deadline must abort settle");
        assert!(matches!(err, Error::DeadlineExpired));
        assert_eq!(
            expired_meta_drains, 0,
            "expired session must issue zero metadata ioctls"
        );

        // Privacy refusal during discard aborts immediately without post-error meta drain.
        let mut priv_state = (0usize, 0usize);
        let err = drain_brio_ir_reopen_single(
            &mut priv_state,
            12,
            |_| {},
            |_| Ok(()),
            |(step, _)| {
                *step += 1;
                if *step == 2 {
                    Err(Error::Hardware("privacy shutter engaged".into()))
                } else {
                    Ok(())
                }
            },
            |(_, meta_drains)| *meta_drains += 1,
        )
        .expect_err("privacy refusal must abort settle");
        assert!(matches!(err, Error::Hardware(_)));
        assert_eq!(priv_state.0, 2);
        assert_eq!(
            priv_state.1, 2,
            "must drain once initially and once after step 1, never after privacy failure"
        );
    }

    #[test]
    fn drain_brio_ir_reopen_paired_clears_both_retained_and_drains_rgb_non_stalling() {
        // discards == 0: complete no-op; retains both probe rings untouched.
        let mut called = false;
        let summary = drain_brio_ir_reopen_paired(
            &mut called,
            0,
            |c| *c = true,
            |c| {
                *c = true;
                Ok(())
            },
            |c| {
                *c = true;
                Ok(1)
            },
            |c| {
                *c = true;
                Ok(())
            },
            |c| *c = true,
        )
        .expect("zero discards succeeds");
        assert_eq!(summary, PairedReopenSettleSummary::default());
        assert!(!called);

        // discards == 12: clears both retained rings, checks boundary before initial
        // metadata drain, drains RGB non-stalling on each IR step plus a final sweep.
        let mut state = (Vec::<&'static str>::new(), 0usize);
        let summary = drain_brio_ir_reopen_paired(
            &mut state,
            12,
            |(log, _)| log.push("clear-both-retained"),
            |(log, _)| {
                log.push("check");
                Ok(())
            },
            |(log, rgb_poll_turn)| {
                log.push("drain-rgb");
                *rgb_poll_turn += 1;
                // Simulate 15 fps RGB alongside 30 fps IR: 1 ready every other step,
                // plus 1 ready on the final post-IR sweep.
                if *rgb_poll_turn % 2 == 1 {
                    Ok(1)
                } else {
                    Ok(0)
                }
            },
            |(log, _)| {
                log.push("discard-ir");
                Ok(())
            },
            |(log, _)| log.push("drain-meta"),
        )
        .expect("paired settle succeeds");
        assert_eq!(summary.discarded_ir_frames, 12);
        assert_eq!(summary.drained_rgb_frames, 7);
        let log = &state.0;
        assert_eq!(log[0], "clear-both-retained");
        assert_eq!(log[1], "check");
        assert_eq!(log[2], "drain-meta");
        assert_eq!(log.iter().filter(|&&e| e == "discard-ir").count(), 12);
        assert_eq!(log.iter().filter(|&&e| e == "drain-rgb").count(), 13);
        let last_ir = log.iter().rposition(|&e| e == "discard-ir").unwrap();
        let last_rgb = log.iter().rposition(|&e| e == "drain-rgb").unwrap();
        assert!(
            last_rgb > last_ir,
            "final non-stalling RGB drain sweep must run after last IR discard"
        );
    }

    #[test]
    fn drain_brio_ir_reopen_paired_stops_on_cancel_privacy_lease_and_rgb_error() {
        // Already-expired deadline aborts BEFORE initial metadata I/O or RGB polling.
        let mut expired_state = (0usize, 0usize);
        let err = drain_brio_ir_reopen_paired(
            &mut expired_state,
            12,
            |_| {},
            |_| Err(Error::DeadlineExpired),
            |(rgb_calls, _)| {
                *rgb_calls += 1;
                Ok(0)
            },
            |_| panic!("must not discard IR after deadline expiry"),
            |(_, meta_drains)| *meta_drains += 1,
        )
        .expect_err("already-expired paired settle must fail immediately");
        assert!(matches!(err, Error::DeadlineExpired));
        assert_eq!(
            expired_state,
            (0, 0),
            "zero RGB polls and zero metadata drains"
        );

        // Cancellation mid-settle stops immediately (check #4 = 1 initial + 2 step-1 + 1 step-2).
        let mut cancel_state = (0usize, 0usize);
        let err = drain_brio_ir_reopen_paired(
            &mut cancel_state,
            12,
            |_| {},
            |(checks, _)| {
                *checks += 1;
                if *checks == 4 {
                    Err(Error::Preempted("cancelled".into()))
                } else {
                    Ok(())
                }
            },
            |_| Ok(1),
            |(_, ir_discards)| {
                *ir_discards += 1;
                Ok(())
            },
            |_| {},
        )
        .expect_err("cancellation must abort paired settle");
        assert!(matches!(err, Error::Preempted(_)));
        assert_eq!(cancel_state.1, 1);

        // RGB transport error aborts before discarding IR on that step.
        let mut ir_calls = 0usize;
        let err = drain_brio_ir_reopen_paired(
            &mut ir_calls,
            12,
            |_| {},
            |_| Ok(()),
            |_| Err(Error::Hardware("rgb ring fault".into())),
            |calls| {
                *calls += 1;
                Ok(())
            },
            |_| {},
        )
        .expect_err("rgb error must abort paired settle");
        assert!(matches!(err, Error::Hardware(_)));
        assert_eq!(ir_calls, 0);

        // IR privacy refusal aborts without post-error meta drain or trailing RGB sweep.
        let mut priv_state = (0usize, 0usize);
        let err = drain_brio_ir_reopen_paired(
            &mut priv_state,
            12,
            |_| {},
            |_| Ok(()),
            |(rgb_drains, _)| {
                *rgb_drains += 1;
                Ok(0)
            },
            |_| Err(Error::Hardware("ir privacy refused".into())),
            |(_, meta_drains)| *meta_drains += 1,
        )
        .expect_err("ir privacy refusal must abort paired settle");
        assert!(matches!(err, Error::Hardware(_)));
        assert_eq!(priv_state.0, 1);
        assert_eq!(priv_state.1, 1, "only initial pre-loop meta drain ran");
    }
}
