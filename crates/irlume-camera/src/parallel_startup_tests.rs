// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// Software-only unit tests for Track 2A-4: PairStartupOrder eligibility,
// parallel stream activation, automatic one-shot RGB-first fallback,
// process-local blocklist, and strict non-fallback boundaries.

struct ScriptedStartupFixture {
    initial_error: Option<std::io::Error>,
    fail_after_sound: Option<(usize, std::io::Error)>,
    barrier_after_first: Option<std::sync::Arc<std::sync::Barrier>>,
    sound_delivered: usize,
    inner: QueuedContinuityFixture,
}

impl ScriptedStartupFixture {
    fn healthy(frames: usize) -> Self {
        Self {
            initial_error: None,
            fail_after_sound: None,
            barrier_after_first: None,
            sound_delivered: 0,
            inner: delta_queue(&floor_deltas(frames)),
        }
    }

    fn fail_immediately(error: std::io::Error) -> Self {
        Self {
            initial_error: Some(error),
            fail_after_sound: None,
            barrier_after_first: None,
            sound_delivered: 0,
            inner: delta_queue(&floor_deltas(80)),
        }
    }

    fn fail_after(sound_frames: usize, error: std::io::Error) -> Self {
        Self {
            initial_error: None,
            fail_after_sound: Some((sound_frames, error)),
            barrier_after_first: None,
            sound_delivered: 0,
            inner: delta_queue(&floor_deltas(80)),
        }
    }

    fn with_first_frame_barrier(mut self, barrier: std::sync::Arc<std::sync::Barrier>) -> Self {
        self.barrier_after_first = Some(barrier);
        self
    }
}

impl ValidatedStream for ScriptedStartupFixture {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        if self.sound_delivered == 1 {
            if let Some(barrier) = self.barrier_after_first.take() {
                barrier.wait();
            }
        }
        if let Some(error) = self.initial_error.take() {
            return Err(ValidatedDequeueError::Io(error));
        }
        if let Some((limit, _)) = &self.fail_after_sound {
            if self.sound_delivered >= *limit {
                let (_, error) = self.fail_after_sound.take().unwrap();
                return Err(ValidatedDequeueError::Io(error));
            }
        }
        let res = self.inner.next_validated()?;
        self.sound_delivered += 1;
        Ok(res)
    }
}

struct TestPairRateTarget {
    rgb_device: String,
    ir_device: String,
    rgb: TrackedStream<ScriptedStartupFixture>,
    ir: TrackedStream<ScriptedStartupFixture>,
    ir_meta: Option<ir_metadata::IlluminationLog>,
    progress: Progress,
    privacy_refused: bool,
    recover_calls: usize,
}

impl TestPairRateTarget {
    fn new(
        rgb_device: &str,
        ir_device: &str,
        rgb_fixture: ScriptedStartupFixture,
        ir_fixture: ScriptedStartupFixture,
    ) -> Self {
        let rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(rgb_device);
        let ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(ir_device);
        Self {
            rgb_device: rgb_device.to_owned(),
            ir_device: ir_device.to_owned(),
            rgb,
            ir,
            ir_meta: None,
            progress: no_progress(),
            privacy_refused: false,
            recover_calls: 0,
        }
    }
}

impl PairRateTarget for TestPairRateTarget {
    type RgbStream = ScriptedStartupFixture;
    type IrStream = ScriptedStartupFixture;

    fn rgb_device(&self) -> &str {
        &self.rgb_device
    }

    fn ir_device(&self) -> &str {
        &self.ir_device
    }

    fn rgb_progress(&self) -> Progress {
        self.progress.clone()
    }

    fn streams_and_meta(
        &mut self,
    ) -> (
        &mut TrackedStream<Self::RgbStream>,
        &mut TrackedStream<Self::IrStream>,
        &mut Option<ir_metadata::IlluminationLog>,
    ) {
        (&mut self.rgb, &mut self.ir, &mut self.ir_meta)
    }

    fn privacy_refused(&self) -> bool {
        self.privacy_refused
    }

    fn recover_both(&mut self) -> irlume_common::Result<()> {
        self.recover_calls += 1;
        let _ = self.rgb.take();
        let _ = self.ir.take();
        let mut rgb_rep = Some(ScriptedStartupFixture::healthy(120));
        let mut ir_rep = Some(ScriptedStartupFixture::healthy(120));
        self.rgb
            .install_recovered(&mut rgb_rep)
            .map_err(|e| Error::Hardware(e.to_string()))?;
        self.ir
            .install_recovered(&mut ir_rep)
            .map_err(|e| Error::Hardware(e.to_string()))?;
        Ok(())
    }
}

#[test]
fn resolve_pair_startup_order_truth_table() {
    // 1. Split pairs NEVER overlap, regardless of env or profile.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), true, Some(true), Some("1"), false),
        PairStartupOrder::RgbBeforeIr
    );

    // 2. IRLUME_PARALLEL_STREAM_START=0 is a hard rollback valve.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, Some(true), Some("0"), false),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, Some(true), Some(" 0 "), false),
        PairStartupOrder::RgbBeforeIr
    );

    // 3. Blocklisted pair always stays RgbBeforeIr, even with env=1 or profile=true.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, Some(true), Some("1"), true),
        PairStartupOrder::RgbBeforeIr
    );

    // 4. Explicit env=1 enables ParallelWithRgbFallback on non-split, non-blocklisted pairs.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(0), false, None, Some("1"), false),
        PairStartupOrder::ParallelWithRgbFallback
    );
    assert_eq!(
        resolve_pair_startup_order(None, None, false, Some(false), Some(" 1 "), false),
        PairStartupOrder::ParallelWithRgbFallback
    );

    // 5. Profile opt-in requires distinct USB interfaces.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, Some(true), None, false),
        PairStartupOrder::ParallelWithRgbFallback
    );
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(0), false, Some(true), None, false),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(Some(0), None, false, Some(true), None, false),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(None, Some(2), false, Some(true), None, false),
        PairStartupOrder::RgbBeforeIr
    );

    // 6. Default (unprofiled / false / unrecognized env) stays RgbBeforeIr.
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, None, None, false),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, Some(false), None, false),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(Some(0), Some(2), false, None, Some("auto"), false),
        PairStartupOrder::RgbBeforeIr
    );
}

#[test]
fn parallel_startup_recoverable_errors_trigger_oneshot_fallback_and_blocklist() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    clear_parallel_startup_blocklist();

    type ErrorFactory = fn() -> std::io::Error;
    let cases: [(&str, ErrorFactory); 4] = [
        ("enospc", || std::io::Error::from_raw_os_error(libc::ENOSPC)),
        ("eio", || std::io::Error::from_raw_os_error(libc::EIO)),
        ("timed_out", || {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "uvc startup timeout")
        }),
        ("would_block", || {
            std::io::Error::new(std::io::ErrorKind::WouldBlock, "uvc startup would block")
        }),
    ];

    for (tag, make_err) in cases {
        let rgb_node = format!("/dev/video-par-rgb-{tag}");
        let ir_node = format!("/dev/video-par-ir-{tag}");
        assert!(!is_parallel_startup_blocklisted(&rgb_node, &ir_node));

        let mut target = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(make_err()),
        );
        target.rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
        target.ir.enable_probe_retention(IR_BURST, 1);

        establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
            .unwrap_or_else(|e| panic!("{tag}: fallback should succeed, got {e}"));
        assert_eq!(
            target.recover_calls, 1,
            "{tag}: must execute exactly one recovery + sequential fallback"
        );
        assert!(
            is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            "{tag}: failing pair must be process-blocklisted"
        );
        assert_eq!(
            resolve_pair_startup_order(
                Some(0),
                Some(2),
                false,
                Some(true),
                Some("1"),
                is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            ),
            PairStartupOrder::RgbBeforeIr,
            "{tag}: subsequent requests must route straight to RgbBeforeIr"
        );
        assert!(
            target.rgb.retained_probe_timestamps().is_empty()
                && target.ir.retained_probe_timestamps().is_empty(),
            "{tag}: fallback after recovery must leave no stale retained frames"
        );

        rate_amortization::invalidate(&rate_amortization::Key::new(
            &rgb_node,
            contracts::StreamRole::Rgb,
        ));
        rate_amortization::invalidate(&rate_amortization::Key::new(
            &ir_node,
            contracts::StreamRole::Ir,
        ));
    }

    // Error AFTER both streams have observed a sound frame must NOT fall back or blocklist.
    let rgb_post = "/dev/video-par-rgb-postsound";
    let ir_post = "/dev/video-par-ir-postsound";
    let both_delivered_first = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut post_target = TestPairRateTarget::new(
        rgb_post,
        ir_post,
        ScriptedStartupFixture::healthy(120)
            .with_first_frame_barrier(both_delivered_first.clone()),
        ScriptedStartupFixture::fail_after(3, std::io::Error::from_raw_os_error(libc::EIO))
            .with_first_frame_barrier(both_delivered_first),
    );
    // Prime both sides with one sound observation so both have delivered before the fault,
    // using a clean fresh stream that fails on frame 4 after both delivered >= 1 sound frame.
    let result = establish_pair_rate_target(
        &mut post_target,
        PairStartupOrder::ParallelWithRgbFallback,
    );
    assert!(result.is_err(), "mid-stream EIO after startup must fail");
    assert_eq!(
        post_target.recover_calls, 0,
        "post-startup failure after both streams delivered sound frames must not trigger parallel fallback"
    );
    assert!(
        !is_parallel_startup_blocklisted(rgb_post, ir_post),
        "post-startup failure must not blocklist the pair"
    );

    clear_parallel_startup_blocklist();
}

#[test]
fn parallel_startup_never_falls_back_on_privacy_deadline_cancel_or_lease_error() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    clear_parallel_startup_blocklist();

    // 1. Privacy refusal propagates immediately with zero fallback and zero blocklist.
    let mut privacy_target = TestPairRateTarget::new(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "hardware privacy switch is ON",
        )),
    );
    privacy_target.privacy_refused = true;
    let err = establish_pair_rate_target(
        &mut privacy_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("privacy refusal must fail");
    assert_eq!(privacy_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir"
    ));
    let _ = err;

    // 2. DeadlineExpired (wraps ErrorKind::TimedOut!) MUST NEVER trigger fallback.
    let mut expired_target = TestPairRateTarget::new(
        "/dev/video-par-exp-rgb",
        "/dev/video-par-exp-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    let past = std::time::Instant::now() - Duration::from_millis(10);
    expired_target.ir.control =
        CaptureControl::with_progress(no_progress()).with_deadline(Some(past));
    let err = establish_pair_rate_target(
        &mut expired_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("expired deadline must fail");
    assert!(matches!(err, Error::DeadlineExpired), "got {err:?}");
    assert_eq!(expired_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-exp-rgb",
        "/dev/video-par-exp-ir"
    ));

    // 3. Cancelled (Preempted) MUST NEVER trigger fallback.
    let mut cancelled_target = TestPairRateTarget::new(
        "/dev/video-par-cancel-rgb",
        "/dev/video-par-cancel-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    cancelled_target.ir.control =
        CaptureControl::new(no_progress(), std::sync::Arc::new(|| true));
    let err = establish_pair_rate_target(
        &mut cancelled_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("cancelled capture must fail");
    assert!(matches!(err, Error::Preempted(_)), "got {err:?}");
    assert_eq!(cancelled_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-cancel-rgb",
        "/dev/video-par-cancel-ir"
    ));

    // 4. CameraLeaseError MUST NEVER trigger fallback.
    let mut lease_target = TestPairRateTarget::new(
        "/dev/video-par-lease-rgb",
        "/dev/video-par-lease-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::other(
            lease::CameraLeaseError::Stale,
        )),
    );
    let err = establish_pair_rate_target(
        &mut lease_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("CameraLeaseError must fail");
    assert_eq!(lease_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-lease-rgb",
        "/dev/video-par-lease-ir"
    ));
    let _ = err;

    clear_parallel_startup_blocklist();
}
