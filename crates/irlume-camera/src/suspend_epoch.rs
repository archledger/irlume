// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Lazy post-suspend clock-gap detection and camera cache invalidation.
//!
//! Linux pauses `CLOCK_MONOTONIC` during S3/s2idle suspend while
//! `CLOCK_BOOTTIME` continues advancing, so `boottime - monotonic` increases
//! by the suspend duration across a sleep-resume cycle. Checking the gap
//! lazily at explicit camera-request boundaries invalidates stale process-local
//! camera caches without running any background wake listener or opening any
//! camera on resume (#603).

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Minimum jump in `CLOCK_BOOTTIME - CLOCK_MONOTONIC` treated as a suspend
/// cycle rather than inter-syscall scheduling jitter.
pub const SUSPEND_GAP_THRESHOLD: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(crate) struct SuspendTracker {
    last_offset: Option<Duration>,
}

impl SuspendTracker {
    pub(crate) const fn new() -> Self {
        Self { last_offset: None }
    }

    /// Record a `(boottime, monotonic)` sample and return `Some(slept)` when
    /// `boottime - monotonic` jumped by at least [`SUSPEND_GAP_THRESHOLD`]
    /// since the prior sample.
    pub(crate) fn observe(&mut self, boottime: Duration, monotonic: Duration) -> Option<Duration> {
        let offset = boottime.saturating_sub(monotonic);
        let prev = self.last_offset.replace(offset)?;
        let gap = offset.saturating_sub(prev);
        if gap >= SUSPEND_GAP_THRESHOLD {
            Some(gap)
        } else {
            None
        }
    }

    /// Record an explicit post-resume `(boottime, monotonic)` baseline so a
    /// subsequent lazy clock-gap check does not re-trigger for the same sleep
    /// cycle minutes later.
    pub(crate) fn mark_resumed(&mut self, boottime: Duration, monotonic: Duration) {
        self.last_offset = Some(boottime.saturating_sub(monotonic));
    }
}

fn tracker() -> &'static Mutex<SuspendTracker> {
    static TRACKER: OnceLock<Mutex<SuspendTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(SuspendTracker::new()))
}

fn read_clock(clock_id: libc::clockid_t) -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `libc::timespec` and `clock_id` is a
    // standard Linux POSIX clock identifier (`CLOCK_BOOTTIME` or
    // `CLOCK_MONOTONIC`).
    if unsafe { libc::clock_gettime(clock_id, &mut ts) } != 0 {
        return None;
    }
    let secs = u64::try_from(ts.tv_sec).ok()?;
    let nanos = u32::try_from(ts.tv_nsec).ok()?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    Some(Duration::new(secs, nanos))
}

fn check_suspend_with(
    read_clocks: impl FnOnce() -> Option<(Duration, Duration)>,
) -> Option<Duration> {
    let (boottime, monotonic) = read_clocks()?;
    let slept = tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe(boottime, monotonic)?;
    crate::rate_amortization::invalidate_all();
    crate::ir_emitter::clear_override_memo();
    crate::brio_ir_reopen::clear_global_tracker();
    Some(slept)
}

fn mark_suspend_resumed_with(read_clocks: impl FnOnce() -> Option<(Duration, Duration)>) {
    if let Some((boottime, monotonic)) = read_clocks() {
        tracker()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_resumed(boottime, monotonic);
    }
    crate::rate_amortization::invalidate_all();
    crate::ir_emitter::clear_override_memo();
    crate::brio_ir_reopen::clear_global_tracker();
}

/// Read the current `CLOCK_BOOTTIME - CLOCK_MONOTONIC` suspend-duration offset
/// without modifying the suspend tracker state.
#[must_use]
pub fn suspend_clock_offset() -> Option<Duration> {
    let monotonic = read_clock(libc::CLOCK_MONOTONIC)?;
    let boottime = read_clock(libc::CLOCK_BOOTTIME)?;
    Some(boottime.saturating_sub(monotonic))
}

/// Record an explicit host resume notification (such as `logind`
/// `PrepareForSleep(false)`), advancing the suspend tracker baseline so a
/// later lazy clock check does not double-trigger, and invalidating
/// process-local camera caches without opening any device (#603).
pub fn mark_suspend_resumed() {
    mark_suspend_resumed_with(|| {
        let monotonic = read_clock(libc::CLOCK_MONOTONIC)?;
        let boottime = read_clock(libc::CLOCK_BOOTTIME)?;
        Some((boottime, monotonic))
    });
}

/// Whether a camera-open error reflects a transient post-resume sensor or USB
/// enumeration delay (`ENODEV`, `ENOENT`, `EIO`, `EAGAIN`, `ETIMEDOUT`,
/// `ENOSPC`, `EPIPE`, `EPROTO`) rather than a terminal permission, busy,
/// privacy-shutter, lease, policy, or cancellation refusal.
#[must_use]
pub fn is_transient_resume_open_error(error: &irlume_common::Error) -> bool {
    let irlume_common::Error::CameraUnavailable(msg) = error else {
        return false;
    };
    const TRANSIENT_ERRNOS: [i32; 8] = [
        libc::ENODEV,
        libc::ENOENT,
        libc::EIO,
        libc::EAGAIN,
        libc::ETIMEDOUT,
        libc::ENOSPC,
        libc::EPIPE,
        libc::EPROTO,
    ];
    msg.split("(os error ")
        .skip(1)
        .filter_map(|rest| rest.split_once(')')?.0.parse::<i32>().ok())
        .any(|code| TRANSIENT_ERRNOS.contains(&code))
}

/// Detect a host suspend-resume gap (`CLOCK_BOOTTIME - CLOCK_MONOTONIC`
/// jumping by at least 5 seconds since the previous check) and invalidate
/// process-local camera caches when one occurred.
///
/// Runs strictly lazily on explicit camera requests; never spawns a
/// background thread or opens a device.
pub fn check_suspend_and_invalidate() -> Option<Duration> {
    check_suspend_with(|| {
        // Read monotonic before boottime so a suspend occurring between the
        // two syscalls is reflected immediately rather than delayed.
        let monotonic = read_clock(libc::CLOCK_MONOTONIC)?;
        let boottime = read_clock(libc::CLOCK_BOOTTIME)?;
        Some((boottime, monotonic))
    })
}

#[cfg(test)]
fn reset_tracker_for_test() {
    *tracker().lock().unwrap_or_else(|e| e.into_inner()) = SuspendTracker::new();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::StreamRole;
    use crate::rate_amortization::{self, Key};
    use crate::testenv::{env_lock, EnvGuard};
    use std::time::Instant;

    #[test]
    fn first_sample_returns_none() {
        let mut tracker = SuspendTracker::new();
        assert_eq!(
            tracker.observe(Duration::from_secs(100), Duration::from_secs(100)),
            None
        );
    }

    #[test]
    fn normal_tick_and_jitter_below_threshold_return_none() {
        let mut tracker = SuspendTracker::new();
        assert_eq!(
            tracker.observe(Duration::from_secs(100), Duration::from_secs(100)),
            None
        );
        // Normal awake tick: both clocks advance equally.
        assert_eq!(
            tracker.observe(Duration::from_secs(200), Duration::from_secs(200)),
            None
        );
        // Jitter below 5 s threshold (4.999 s) does not fire.
        assert_eq!(
            tracker.observe(
                Duration::from_millis(205_999),
                Duration::from_millis(201_000),
            ),
            None
        );
    }

    #[test]
    fn boottime_gap_at_or_above_threshold_returns_slept_duration_once() {
        let mut tracker = SuspendTracker::new();
        assert_eq!(
            tracker.observe(Duration::from_secs(100), Duration::from_secs(100)),
            None
        );
        // Exact threshold: 5 s gap fires.
        assert_eq!(
            tracker.observe(Duration::from_secs(106), Duration::from_secs(101)),
            Some(SUSPEND_GAP_THRESHOLD)
        );
        // Immediate follow-up sample at the same offset returns None.
        assert_eq!(
            tracker.observe(Duration::from_secs(107), Duration::from_secs(102)),
            None
        );
        // A later 30-minute suspend fires again with the new delta only.
        assert_eq!(
            tracker.observe(Duration::from_secs(1908), Duration::from_secs(103)),
            Some(Duration::from_secs(1800))
        );
    }

    #[test]
    fn backward_clock_anomaly_does_not_panic_or_trigger() {
        let mut tracker = SuspendTracker::new();
        assert_eq!(
            tracker.observe(Duration::from_secs(120), Duration::from_secs(100)),
            None
        );
        // Offset shrinks from 20 s to 0 s (or boottime < monotonic): saturates cleanly.
        assert_eq!(
            tracker.observe(Duration::from_secs(90), Duration::from_secs(100)),
            None
        );
        assert_eq!(
            tracker.observe(Duration::from_secs(104), Duration::from_secs(100)),
            None
        );
    }

    #[test]
    fn suspend_gap_invalidates_rate_amortization_and_override_memo() {
        let _lock = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        reset_tracker_for_test();

        let key = Key::new("/dev/video-suspend-test", StreamRole::Rgb);
        let brio_ctx = crate::uvc_descriptor::FdCameraContext {
            identity: crate::uvc_descriptor::CameraIdentity {
                vid: 0x046d,
                pid: 0x085e,
                active_configuration: 1,
                interface_number: 0,
                descriptors: Vec::new(),
                serial: Some("SUSPEND-TEST".into()),
                usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb2/2-7".into(),
            },
            connection: crate::uvc_descriptor::UsbConnectionFacts {
                controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
                speed_millimbps: 5_000_000,
                driver: "uvcvideo".into(),
            },
        };
        let brio_key = crate::brio_ir_reopen::BrioIrReopenKey::from_fd_context(
            "/dev/video-suspend-brio-ir",
            &brio_ctx,
        )
        .expect("valid BRIO key");
        let close_now = Instant::now();
        crate::brio_ir_reopen::global_tracker().record_close(brio_key.clone(), close_now);
        assert_eq!(
            crate::brio_ir_reopen::global_tracker().remaining_reopen_discards(
                true,
                Some(&brio_key),
                close_now,
                12
            ),
            12
        );
        rate_amortization::test_support::force_completion(key.clone(), Some(Instant::now()));
        crate::ir_emitter::seed_override_memo_for_test(true);
        crate::ir_emitter::seed_override_memo_for_test(false);
        assert!(rate_amortization::amortizable(&key));
        assert!(crate::ir_emitter::override_memo_contains_for_test(true));
        assert!(crate::ir_emitter::override_memo_contains_for_test(false));

        // Initial baseline sample does not clear caches.
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(50), Duration::from_secs(50)))),
            None
        );
        assert!(rate_amortization::amortizable(&key));
        assert!(crate::ir_emitter::override_memo_contains_for_test(true));
        assert!(crate::ir_emitter::override_memo_contains_for_test(false));

        // Jitter below threshold does not clear caches.
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(54), Duration::from_secs(50)))),
            None
        );
        assert!(rate_amortization::amortizable(&key));
        assert!(crate::ir_emitter::override_memo_contains_for_test(true));
        assert!(crate::ir_emitter::override_memo_contains_for_test(false));

        // A 60 s sleep jump clears rate amortization and successful override
        // memos, while preserving failed/refused write-limiter decisions.
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(115), Duration::from_secs(51)))),
            Some(Duration::from_secs(60))
        );
        assert!(!rate_amortization::amortizable(&key));
        assert!(
            !crate::ir_emitter::override_memo_contains_for_test(true),
            "successful override memo must clear across suspend"
        );
        assert!(
            crate::ir_emitter::override_memo_contains_for_test(false),
            "failed/refused override memo must be preserved across suspend"
        );
        assert_eq!(
            crate::brio_ir_reopen::global_tracker().remaining_reopen_discards(
                true,
                Some(&brio_key),
                close_now,
                12
            ),
            0,
            "BRIO IR close timestamps must clear across suspend"
        );
        crate::ir_emitter::remove_suspend_test_override_keys_for_test();

        // Immediate follow-up sample is a no-op.
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(116), Duration::from_secs(52)))),
            None
        );
    }

    #[test]
    fn live_clock_probe_succeeds_without_false_suspend() {
        let _lock = env_lock();
        reset_tracker_for_test();
        assert!(read_clock(libc::CLOCK_MONOTONIC).is_some());
        assert!(read_clock(libc::CLOCK_BOOTTIME).is_some());
        assert_eq!(check_suspend_and_invalidate(), None);
        assert_eq!(check_suspend_and_invalidate(), None);
    }

    #[test]
    fn mark_suspend_resumed_advances_offset_clears_caches_and_prevents_later_false_gap() {
        let _lock = env_lock();
        let _env = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        reset_tracker_for_test();

        let key = Key::new("/dev/video-resume-mark-test", StreamRole::Rgb);
        let brio_ctx = crate::uvc_descriptor::FdCameraContext {
            identity: crate::uvc_descriptor::CameraIdentity {
                vid: 0x046d,
                pid: 0x085e,
                active_configuration: 1,
                interface_number: 0,
                descriptors: Vec::new(),
                serial: Some("RESUME-MARK-TEST".into()),
                usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb2/2-6".into(),
            },
            connection: crate::uvc_descriptor::UsbConnectionFacts {
                controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
                speed_millimbps: 5_000_000,
                driver: "uvcvideo".into(),
            },
        };
        let brio_key = crate::brio_ir_reopen::BrioIrReopenKey::from_fd_context(
            "/dev/video-resume-brio-ir",
            &brio_ctx,
        )
        .expect("valid BRIO key");
        let close_now = Instant::now();
        crate::brio_ir_reopen::global_tracker().record_close(brio_key.clone(), close_now);
        rate_amortization::test_support::force_completion(key.clone(), Some(Instant::now()));
        crate::ir_emitter::seed_override_memo_for_test(true);
        crate::ir_emitter::seed_override_memo_for_test(false);

        // Baseline awake offset (0 s).
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(100), Duration::from_secs(100)))),
            None
        );

        // Host wakes after a 60 s suspend and logind calls mark_suspend_resumed.
        mark_suspend_resumed_with(|| Some((Duration::from_secs(161), Duration::from_secs(101))));
        assert!(!rate_amortization::amortizable(&key));
        assert!(!crate::ir_emitter::override_memo_contains_for_test(true));
        assert!(crate::ir_emitter::override_memo_contains_for_test(false));
        assert_eq!(
            crate::brio_ir_reopen::global_tracker().remaining_reopen_discards(
                true,
                Some(&brio_key),
                close_now,
                12
            ),
            0,
            "BRIO IR close timestamps must clear on mark_suspend_resumed"
        );
        crate::ir_emitter::remove_suspend_test_override_keys_for_test();

        // Authentication minutes later sees the updated offset and does NOT re-trigger.
        assert_eq!(
            check_suspend_with(|| Some((Duration::from_secs(461), Duration::from_secs(401)))),
            None
        );
    }

    #[test]
    fn transient_resume_open_error_matches_only_allowlisted_unavailable_errnos() {
        for code in [
            libc::ENODEV,
            libc::ENOENT,
            libc::EIO,
            libc::EAGAIN,
            libc::ETIMEDOUT,
            libc::ENOSPC,
            libc::EPIPE,
            libc::EPROTO,
        ] {
            let err = irlume_common::Error::CameraUnavailable(format!(
                "/dev/video0: open failed (os error {code})"
            ));
            assert!(is_transient_resume_open_error(&err), "errno {code}");
        }
        for code in [libc::EACCES, libc::EPERM, libc::EBUSY, libc::EINVAL] {
            let err = irlume_common::Error::CameraUnavailable(format!(
                "/dev/video0: refused (os error {code})"
            ));
            assert!(!is_transient_resume_open_error(&err), "errno {code}");
        }
        assert!(!is_transient_resume_open_error(
            &irlume_common::Error::CameraBusy("/dev/video0: busy".into())
        ));
        assert!(!is_transient_resume_open_error(
            &irlume_common::Error::Hardware("stale lease".into())
        ));
        assert!(!is_transient_resume_open_error(
            &irlume_common::Error::CameraUnavailable("/dev/video0: prefix (os error 50)".into())
        ));
        assert!(!is_transient_resume_open_error(
            &irlume_common::Error::CameraUnavailable("/dev/video0: unclosed (os error 19".into())
        ));
        assert!(!is_transient_resume_open_error(
            &irlume_common::Error::PrivacyShutter("/dev/video0: shutter".into())
        ));
    }
}
