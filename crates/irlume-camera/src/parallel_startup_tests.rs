// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// Software-only unit tests for Track 2A-4: PairStartupOrder eligibility,
// parallel stream activation, automatic one-shot RGB-first fallback,
// process-local blocklist, and strict non-fallback boundaries.

struct ScriptedStartupFixture {
    initial_error: Option<std::io::Error>,
    fail_after_sound: Option<(usize, std::io::Error)>,
    barrier_before_initial_error: Option<std::sync::Arc<std::sync::Barrier>>,
    barrier_after_first: Option<std::sync::Arc<std::sync::Barrier>>,
    sound_delivered: usize,
    next_sequence: u32,
    next_timestamp_us: i64,
    payload: [u8; 1],
}

impl ScriptedStartupFixture {
    fn healthy(_frames: usize) -> Self {
        Self {
            initial_error: None,
            fail_after_sound: None,
            barrier_before_initial_error: None,
            barrier_after_first: None,
            sound_delivered: 0,
            next_sequence: 1,
            next_timestamp_us: 1_000_000,
            payload: [0x80],
        }
    }

    fn fail_immediately(error: std::io::Error) -> Self {
        Self {
            initial_error: Some(error),
            ..Self::healthy(0)
        }
    }

    fn fail_after(sound_frames: usize, error: std::io::Error) -> Self {
        Self {
            fail_after_sound: Some((sound_frames, error)),
            ..Self::healthy(0)
        }
    }

    fn with_first_frame_barrier(mut self, barrier: std::sync::Arc<std::sync::Barrier>) -> Self {
        self.barrier_after_first = Some(barrier);
        self
    }

    fn with_initial_error_barrier(mut self, barrier: std::sync::Arc<std::sync::Barrier>) -> Self {
        self.barrier_before_initial_error = Some(barrier);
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
            if let Some(barrier) = self.barrier_before_initial_error.take() {
                barrier.wait();
            }
            return Err(ValidatedDequeueError::Io(error));
        }
        if let Some((limit, _)) = &self.fail_after_sound {
            if self.sound_delivered >= *limit {
                let (_, error) = self.fail_after_sound.take().unwrap();
                return Err(ValidatedDequeueError::Io(error));
            }
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let micros = self.next_timestamp_us;
        self.next_timestamp_us += 33_333;
        let metadata = v4l::buffer::Metadata {
            bytesused: 1,
            sequence,
            flags: v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
            timestamp: v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000),
            ..v4l::buffer::Metadata::default()
        };
        let layout =
            frame_provenance::PayloadLayout::new(*b"GREY", 1, 1, 1).expect("fixture layout");
        let res = validate_dequeued(&self.payload, &metadata, layout)?;
        self.sound_delivered += 1;
        std::thread::yield_now();
        Ok(res)
    }
}

struct TestPairRateTarget {
    rgb_device: String,
    ir_device: String,
    is_split: bool,
    rgb: TrackedStream<ScriptedStartupFixture>,
    ir: TrackedStream<ScriptedStartupFixture>,
    ir_meta: Option<ir_metadata::IlluminationLog>,
    progress: Progress,
    privacy_refused: bool,
    recover_calls: usize,
    recover_error: Option<Error>,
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
            is_split: false,
            rgb,
            ir,
            ir_meta: None,
            progress: no_progress(),
            privacy_refused: false,
            recover_calls: 0,
            recover_error: None,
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

    fn is_split_pair(&self) -> bool {
        self.is_split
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
        if let Some(error) = self.recover_error.take() {
            return Err(error);
        }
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
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    type ErrorFactory = fn() -> std::io::Error;
    let cases: [(&str, ErrorFactory); 8] = [
        ("enospc", || std::io::Error::from_raw_os_error(libc::ENOSPC)),
        ("eio", || std::io::Error::from_raw_os_error(libc::EIO)),
        ("ebusy", || std::io::Error::from_raw_os_error(libc::EBUSY)),
        ("epipe", || std::io::Error::from_raw_os_error(libc::EPIPE)),
        ("wrapped_eio", || {
            mmap_capture::start_operation_error_for_test(std::io::Error::from_raw_os_error(
                libc::EIO,
            ))
        }),
        ("wrapped_ebusy", || {
            mmap_capture::start_operation_error_for_test(std::io::Error::from_raw_os_error(
                libc::EBUSY,
            ))
        }),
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
        target
            .rgb
            .enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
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
        ScriptedStartupFixture::healthy(120).with_first_frame_barrier(both_delivered_first.clone()),
        ScriptedStartupFixture::fail_after(3, std::io::Error::from_raw_os_error(libc::EIO))
            .with_first_frame_barrier(both_delivered_first),
    );
    // Prime both sides with one sound observation so both have delivered before the fault,
    // using a clean fresh stream that fails on frame 4 after both delivered >= 1 sound frame.
    let result =
        establish_pair_rate_target(&mut post_target, PairStartupOrder::ParallelWithRgbFallback);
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
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. Privacy refusal (typed PrivacyBoundaryRefusal) propagates with zero fallback and zero blocklist.
    let mut privacy_target = TestPairRateTarget::new(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(privacy_boundary_error(
            "hardware privacy switch is ON".to_owned(),
        )),
    );
    privacy_target.privacy_refused = true;
    let err = establish_pair_rate_target(
        &mut privacy_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("privacy refusal must fail");
    assert!(
        matches!(&err, Error::PrivacyShutter(msg) if msg.contains("hardware privacy switch is ON")),
        "expected PrivacyShutter carrying refusal message, got {err:?}"
    );
    assert_eq!(privacy_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir"
    ));

    // 1b. PrivacyBoundaryRefusal even when privacy_refused flag is not set on target
    // (or wrapped inside CaptureIoError) must still never fall back.
    let mut wrapped_privacy_target = TestPairRateTarget::new(
        "/dev/video-par-privwrap-rgb",
        "/dev/video-par-privwrap-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(mmap_capture::start_operation_error_for_test(
            privacy_boundary_error("privacy shutter closed during start".to_owned()),
        )),
    );
    let err = establish_pair_rate_target(
        &mut wrapped_privacy_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("wrapped privacy refusal must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("privacy shutter closed during start")),
        "expected CameraUnavailable carrying wrapped privacy text, got {err:?}"
    );
    assert_eq!(wrapped_privacy_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-privwrap-rgb",
        "/dev/video-par-privwrap-ir"
    ));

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

    // 2b. CaptureExpired wrapped inside CaptureIoError (source kind TimedOut)
    // MUST STILL NEVER trigger fallback.
    let expired_io = CaptureControl::with_progress(no_progress())
        .with_deadline(Some(past))
        .check_io()
        .expect_err("past deadline must produce CaptureExpired");
    let mut wrapped_expired_target = TestPairRateTarget::new(
        "/dev/video-par-expwrap-rgb",
        "/dev/video-par-expwrap-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(mmap_capture::start_operation_error_for_test(
            expired_io,
        )),
    );
    let err = establish_pair_rate_target(
        &mut wrapped_expired_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("wrapped CaptureExpired must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("authentication window expired")),
        "expected wrapped CaptureExpired failure, got {err:?}"
    );
    assert_eq!(wrapped_expired_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-expwrap-rgb",
        "/dev/video-par-expwrap-ir"
    ));

    // 3. Cancelled (Preempted) MUST NEVER trigger fallback.
    let mut cancelled_target = TestPairRateTarget::new(
        "/dev/video-par-cancel-rgb",
        "/dev/video-par-cancel-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    cancelled_target.ir.control = CaptureControl::new(no_progress(), std::sync::Arc::new(|| true));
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
    let err =
        establish_pair_rate_target(&mut lease_target, PairStartupOrder::ParallelWithRgbFallback)
            .expect_err("CameraLeaseError must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("camera lifecycle reference is stale")),
        "expected CameraUnavailable carrying CameraLeaseError::Stale, got {err:?}"
    );
    assert_eq!(lease_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-lease-rgb",
        "/dev/video-par-lease-ir"
    ));

    // 5. UnconfirmedShutdown MUST NEVER trigger fallback.
    let mut shutdown_target = TestPairRateTarget::new(
        "/dev/video-par-shut-rgb",
        "/dev/video-par-shut-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(capture_shutdown::fault_for_test()),
    );
    let err = establish_pair_rate_target(
        &mut shutdown_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("UnconfirmedShutdown must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("stream stop was not confirmed")),
        "expected CameraUnavailable carrying UnconfirmedShutdown, got {err:?}"
    );
    assert_eq!(shutdown_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-shut-rgb",
        "/dev/video-par-shut-ir"
    ));

    // 6. StreamBoundaryRefusal MUST NEVER trigger fallback.
    let mut boundary_target = TestPairRateTarget::new(
        "/dev/video-par-bound-rgb",
        "/dev/video-par-bound-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::other(StreamBoundaryRefusal(
            Error::Hardware("format snapshot drifted at first dequeue".to_owned()),
        ))),
    );
    let err = establish_pair_rate_target(
        &mut boundary_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("StreamBoundaryRefusal must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("format snapshot drifted at first dequeue")),
        "expected CameraUnavailable carrying StreamBoundaryRefusal, got {err:?}"
    );
    assert_eq!(boundary_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-bound-rgb",
        "/dev/video-par-bound-ir"
    ));

    clear_parallel_startup_blocklist();
}

#[test]
fn parallel_startup_companion_non_recoverable_wins_and_recovery_refusal_does_not_blocklist() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. Primary (RGB) hits recoverable ENOSPC while secondary (IR) simultaneously
    // hits non-recoverable CameraLeaseError::Stale or UnconfirmedShutdown: the
    // non-recoverable companion error MUST win, preventing fallback and blocklist.
    type NonRecCase = (&'static str, fn() -> std::io::Error, &'static str);
    let companion_cases: [NonRecCase; 3] = [
        (
            "lease",
            || std::io::Error::other(lease::CameraLeaseError::Stale),
            "camera lifecycle reference is stale",
        ),
        (
            "shutdown",
            capture_shutdown::fault_for_test,
            "stream stop was not confirmed",
        ),
        (
            "boundary",
            || {
                std::io::Error::other(StreamBoundaryRefusal(Error::Hardware(
                    "frozen format drift".to_owned(),
                )))
            },
            "frozen format drift",
        ),
    ];

    for (tag, make_secondary_err, expected_fragment) in companion_cases {
        let rgb_node = format!("/dev/video-par-comp-rgb-{tag}");
        let ir_node = format!("/dev/video-par-comp-ir-{tag}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut target = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            ))
            .with_initial_error_barrier(barrier.clone()),
            ScriptedStartupFixture::fail_immediately(make_secondary_err())
                .with_initial_error_barrier(barrier),
        );
        let err =
            establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("companion non-recoverable error must fail");
        assert!(
            matches!(&err, Error::CameraUnavailable(msg) if msg.contains(expected_fragment)),
            "{tag}: expected companion non-recoverable error ({expected_fragment}), got {err:?}"
        );
        assert_eq!(
            target.recover_calls, 0,
            "{tag}: companion non-recoverable error must prevent parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            "{tag}: companion non-recoverable error must not blocklist the pair"
        );
    }

    // 2. If recover_both() fails (e.g. deadline expired or lease became stale
    // during recovery), the pair MUST NOT be permanently blocklisted.
    let rgb_rec = "/dev/video-par-recfail-rgb";
    let ir_rec = "/dev/video-par-recfail-ir";
    let mut rec_fail_target = TestPairRateTarget::new(
        rgb_rec,
        ir_rec,
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(libc::ENOSPC)),
    );
    rec_fail_target.recover_error = Some(Error::DeadlineExpired);
    let err = establish_pair_rate_target(
        &mut rec_fail_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("recovery failure must propagate");
    assert!(matches!(err, Error::DeadlineExpired), "got {err:?}");
    assert_eq!(rec_fail_target.recover_calls, 1);
    assert!(
        !is_parallel_startup_blocklisted(rgb_rec, ir_rec),
        "failed recover_both() must not permanently blocklist the pair"
    );

    clear_parallel_startup_blocklist();
}

#[test]
fn explicit_parallel_order_still_honors_split_and_env_zero_guards() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    clear_parallel_startup_blocklist();

    // 1. Even when the caller passes ParallelWithRgbFallback explicitly,
    // IRLUME_PARALLEL_STREAM_START=0 forces RgbBeforeIr: RGB runs
    // start_rgb_before_ir first (no parallel fallback or blocklisting).
    {
        let _parallel = crate::testenv::EnvGuard::set("IRLUME_PARALLEL_STREAM_START", "0");
        let rgb_node = "/dev/video-par-env0-rgb";
        let ir_node = "/dev/video-par-env0-ir";
        let mut target = TestPairRateTarget::new(
            rgb_node,
            ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            )),
        );
        let err =
            establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("RgbBeforeIr path must propagate IR ENOSPC without parallel fallback");
        assert!(
            matches!(&err, Error::CameraUnavailable(_)),
            "expected CameraUnavailable, got {err:?}"
        );
        assert_eq!(
            target.recover_calls, 0,
            "IRLUME_PARALLEL_STREAM_START=0 must force RgbBeforeIr and skip parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(rgb_node, ir_node),
            "IRLUME_PARALLEL_STREAM_START=0 must never blocklist the pair"
        );
    }

    // 2. ADR-0032 split pairs MUST ALSO clamp explicit ParallelWithRgbFallback
    // back to RgbBeforeIr even when IRLUME_PARALLEL_STREAM_START=1.
    {
        let _parallel = crate::testenv::EnvGuard::set("IRLUME_PARALLEL_STREAM_START", "1");
        let rgb_node = "/dev/video-par-split-rgb";
        let ir_node = "/dev/video-par-split-ir";
        let mut split_target = TestPairRateTarget::new(
            rgb_node,
            ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            )),
        );
        split_target.is_split = true;
        let err = establish_pair_rate_target(
            &mut split_target,
            PairStartupOrder::ParallelWithRgbFallback,
        )
        .expect_err("split pair must force RgbBeforeIr without parallel fallback");
        assert!(
            matches!(&err, Error::CameraUnavailable(_)),
            "expected CameraUnavailable, got {err:?}"
        );
        assert_eq!(
            split_target.recover_calls, 0,
            "split pair must never attempt parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(rgb_node, ir_node),
            "split pair must never enter the parallel blocklist"
        );
    }

    clear_parallel_startup_blocklist();
}
