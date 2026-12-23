// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// First 42 driver timestamp deltas in the two 2026-11-22 NexiGo N930W
// probe sessions. These are relative timings only; no image is used.
const FIRST_IR_SESSION_US: [i64; 42] = [
    432_010, 68_003, 67_987, 68_020, 80_010, 83_990, 88_063, 95_945, 80_003, 64_022, 67_874,
    67_949, 68_159, 68_030, 67_986, 67_996, 64_025, 68_002, 67_998, 68_010, 68_006, 67_998,
    71_998, 64_011, 67_991, 68_009, 67_887, 68_115, 68_006, 67_996, 64_014, 67_999, 68_011,
    67_998, 67_999, 68_013, 68_071, 63_994, 67_900, 68_041, 67_983, 67_841,
];
const SECOND_IR_SESSION_US: [i64; 42] = [
    164_029, 67_807, 68_221, 71_967, 72_088, 71_809, 68_118, 68_008, 67_992, 67_985, 68_000,
    64_045, 67_993, 67_989, 67_996, 68_032, 67_977, 67_975, 64_052, 67_993, 67_898, 72_115,
    67_988, 67_902, 68_027, 64_094, 68_004, 67_870, 68_141, 67_996, 68_071, 67_888, 64_046,
    68_006, 68_012, 67_882, 68_121, 67_990, 67_907, 64_011, 68_100, 67_874,
];

fn ir_startup_timing_fixture(deltas: &[i64; 42]) -> TrackedStream<QueuedContinuityFixture> {
    let mut stream = rate_fill_fixture(contracts::StreamRole::Ir, 43, 66_667);
    let interval = frame_interval::FrameInterval::new(1, 30).unwrap();
    stream.rate_config =
        rate_gate::StreamRateConfig::new(contracts::StreamRole::Ir, interval, interval);
    let mut micros = 1_000_000;
    let metadata = &mut stream.stream_mut().unwrap().metadata;
    metadata[0].timestamp = v4l::timestamp::Timestamp::new(1, 0);
    for (frame, delta) in metadata.iter_mut().skip(1).zip(deltas) {
        micros += delta;
        frame.timestamp = v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000);
    }
    stream
}

#[test]
fn first_session_settle_fixed_startup_delivers_on_the_measured_first_session() {
    let mut stream = ir_startup_timing_fixture(&FIRST_IR_SESSION_US);
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut stream, || true).unwrap();
    assert_eq!(stream.accounting().0, 40);
    // Calling the fill again cannot recheck another window in this session.
    startup
        .fill_with_recheck(&mut stream, || panic!("already filled"))
        .unwrap();
    let (_, frame, _, _, evidence) = stream.next().unwrap();
    assert_eq!(frame.sequence_raw(), 41);
    assert_eq!(evidence.window_count(), 30);
    assert_eq!(evidence.window_span_us(), 2_028_086);
}

#[test]
fn first_session_settle_recheck_does_not_admit_a_uniformly_slow_stream() {
    let mut stream = ir_startup_timing_fixture(&[71_429; 42]);
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut stream, || true).unwrap();
    assert_eq!(stream.accounting().0, 40);
    let Err(DeliveryError::BelowFloor(evidence)) = stream.next() else {
        panic!("a uniformly slow IR stream must get a typed rate refusal");
    };
    assert_eq!(evidence.window_count, 30);
    assert_eq!(evidence.floor_num, 15);
    assert_eq!(evidence.tolerance_percent, 97);
    assert_eq!(evidence.window_span_us, 30 * 71_429);
    assert!(!evidence.meets_floor);
}

#[test]
fn first_session_settle_unrecognized_profile_gets_the_original_typed_refusal() {
    let mut stream = ir_startup_timing_fixture(&FIRST_IR_SESSION_US);
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut stream, || false).unwrap();
    assert_eq!(stream.accounting().0, 37);
    let Err(DeliveryError::BelowFloor(evidence)) = stream.next() else {
        panic!("unknown profiles must not get a startup recheck");
    };
    assert_eq!(evidence.window_span_us, 2_068_121);
}

#[test]
fn first_session_settle_fixed_startup_delivers_at_the_original_offset_on_the_measured_second_session() {
    let mut stream = ir_startup_timing_fixture(&SECOND_IR_SESSION_US);
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup
        .fill_with_recheck(&mut stream, || panic!("healthy startup must not check the profile"))
        .unwrap();
    let (_, frame, _, _, evidence) = stream.next().unwrap();
    assert_eq!(frame.sequence_raw(), 38);
    assert_eq!(evidence.window_count(), 30);
    assert_eq!(evidence.window_span_us(), 2_028_098);
}

#[test]
fn first_session_settle_a_startup_sequence_gap_does_not_get_a_recheck() {
    let mut stream = ir_startup_timing_fixture(&FIRST_IR_SESSION_US);
    for frame in stream.stream_mut().unwrap().metadata.iter_mut().skip(9) {
        frame.sequence += 1;
    }
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup
        .fill_with_recheck(&mut stream, || panic!("startup had a sequence gap"))
        .unwrap();
    let Err(DeliveryError::BelowFloor(evidence)) = stream.next() else {
        panic!("expected the original rate refusal");
    };
    assert_eq!(evidence.cumulative_drops, 1);
}

#[test]
fn first_session_settle_recheck_honors_cancellation_before_dequeue() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut stream = ir_startup_timing_fixture(&FIRST_IR_SESSION_US);
    let cancelled = std::sync::Arc::new(AtomicBool::new(false));
    let signal = std::sync::Arc::clone(&cancelled);
    stream.control =
        CaptureControl::new(no_progress(), std::sync::Arc::new(move || signal.load(Ordering::Acquire)));
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    let error = startup
        .fill_with_recheck(&mut stream, || {
            cancelled.store(true, Ordering::Release);
            true
        })
        .unwrap_err();
    assert!(capture_control::is_cancelled(&error));
    assert_eq!(stream.accounting().0, 37);
}

#[test]
fn first_session_settle_recheck_matches_only_the_measured_contract() {
    let grey = v4l::Format::new(640, 360, FourCC::new(b"GREY"));
    let fps30 = frame_interval::FrameInterval::new(1, 30).unwrap();
    let fps15 = frame_interval::FrameInterval::new(1, 15).unwrap();
    assert!(nexigo_ir_recheck_contract(&grey, fps30, fps30));
    assert!(!nexigo_ir_recheck_contract(&grey, fps15, fps30));
    assert!(!nexigo_ir_recheck_contract(&grey, fps30, fps15));
    for other in [
        v4l::Format::new(640, 360, FourCC::new(b"YUYV")),
        v4l::Format::new(640, 480, FourCC::new(b"GREY")),
    ] {
        assert!(!nexigo_ir_recheck_contract(&other, fps30, fps30));
    }
}

#[test]
fn first_session_settle_recheck_matches_only_the_recorded_usb_endpoint_and_link() {
    let context = || uvc_descriptor::FdCameraContext {
        identity: uvc_descriptor::CameraIdentity {
            vid: 0x3443,
            pid: 0xc803,
            active_configuration: 1,
            interface_number: 2,
            descriptors: include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors").to_vec(),
            serial: None,
            usb_devpath: "/devices/usb1/1-3.1".to_owned(),
        },
        connection: uvc_descriptor::UsbConnectionFacts {
            controller_devpath: "/devices/controller".to_owned(),
            speed_millimbps: 480_000,
            driver: "uvcvideo".to_owned(),
        },
    };
    assert!(nexigo_ir_recheck_endpoint(&context()));
    for alter in [
        (|facts: &mut uvc_descriptor::FdCameraContext| facts.identity.pid = 0x930d)
            as fn(&mut uvc_descriptor::FdCameraContext),
        |facts| facts.identity.vid = 0x046d,
        |facts| facts.identity.interface_number = 0,
        |facts| facts.identity.active_configuration = 2,
        |facts| facts.identity.descriptors[12] ^= 1,
        |facts| facts.connection.speed_millimbps = 5_000_000,
        |facts| facts.connection.driver = "v4l2loopback".to_owned(),
    ] {
        let mut facts = context();
        alter(&mut facts);
        assert!(!nexigo_ir_recheck_endpoint(&facts));
    }
}

#[test]
fn adaptive_ir_records_rate_amortization_after_sliding_past_slow_startup_tail() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let node = "/dev/video-adaptive-ir-amort-slide";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&key);

    // Round 1: NexiGo N930W measured session has a 164 ms initial delta, so
    // the initial 30-delta window seeded at dequeue 0 misses the 14.55 fps
    // floor, and `adaptive_ir` slides past the slow initial delta until the
    // full 30-delta window passes.
    let mut round1 = ir_startup_timing_fixture(&SECOND_IR_SESSION_US).with_rate_amortization(node);
    let startup = IrSessionStartup::Adaptive;
    startup
        .warm_up("fixture", &mut round1, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut round1, || false).unwrap();
    let policy = round1.rate_config.policy();
    let round1_cached = rate_amortization::amortizable(&key);

    // Round 2: with the completion recorded, a healthy warm session admits on
    // the short continuity probe instead of re-paying the full 30-delta fill.
    let mut round2 = ir_startup_timing_fixture(&SECOND_IR_SESSION_US).with_rate_amortization(node);
    startup
        .warm_up("fixture", &mut round2, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut round2, || false).unwrap();
    let round2_delivered = round2.next().is_ok();
    rate_amortization::invalidate(&key);

    assert!(
        round1.accounting().0 > 31,
        "test fixture must require adaptive_ir sliding past the slow initial delta (observed {})",
        round1.accounting().0
    );
    assert!(
        round1.rate_window.ready()
            && round1.rate_window.meets_floor(
                policy.floor_num(),
                policy.floor_den(),
                policy.tolerance_percent(),
            ),
        "adaptive startup must settle on a floor-passing full window"
    );
    assert!(
        round1_cached,
        "adaptive IR must record rate-amortization completion once its full post-slide window meets the floor"
    );
    assert!(
        round2.health_admitted,
        "warm second session must admit through the ADR-0021 continuity probe"
    );
    assert!(
        round2.accounting().0 < 20,
        "continuity probe must not pay a full 30-delta fill (observed {} frames)",
        round2.accounting().0
    );
    assert!(
        round2_delivered,
        "probe-admitted warm second session must deliver its first frame"
    );
}

#[test]
fn fixed_startup_recheck_records_rate_amortization_only_when_recheck_window_passes_floor() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let pass_node = "/dev/video-nexigo-recheck-amort-pass";
    let pass_key = rate_amortization::Key::new(pass_node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&pass_key);

    let mut settled =
        ir_startup_timing_fixture(&FIRST_IR_SESSION_US).with_rate_amortization(pass_node);
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut settled, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut settled, || true).unwrap();
    let settled_obs = settled.accounting().0;
    let recheck_ran = settled.take_startup_window_refused().is_some();
    let settled_cached = rate_amortization::amortizable(&pass_key);

    // Follow-up warm session on the same node admits via continuity probe.
    let mut warm_follow_up =
        ir_startup_timing_fixture(&SECOND_IR_SESSION_US).with_rate_amortization(pass_node);
    startup
        .warm_up("fixture", &mut warm_follow_up, &no_progress())
        .unwrap();
    startup
        .fill_with_recheck(&mut warm_follow_up, || false)
        .unwrap();
    let warm_admitted = warm_follow_up.health_admitted;
    let warm_obs = warm_follow_up.accounting().0;
    let warm_delivered = warm_follow_up.next().is_ok();
    rate_amortization::invalidate(&pass_key);

    assert_eq!(
        settled_obs, 40,
        "positive Fixed+recheck test must consume all 3 bounded recheck discards"
    );
    assert!(
        recheck_ran,
        "positive Fixed+recheck test must have exercised the startup recheck path"
    );
    assert!(
        settled_cached,
        "a measured-profile recheck whose clean 30-delta window meets the floor must record completion"
    );
    assert!(
        warm_admitted && warm_obs < 20 && warm_delivered,
        "warm session after clean Fixed+recheck must admit via continuity probe and deliver (admitted={warm_admitted}, obs={warm_obs}, delivered={warm_delivered})"
    );

    // Unrecognized profile skips recheck and must never record completion.
    let unmatched_node = "/dev/video-nexigo-recheck-amort-unmatched";
    let unmatched_key = rate_amortization::Key::new(unmatched_node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&unmatched_key);
    let mut unmatched =
        ir_startup_timing_fixture(&FIRST_IR_SESSION_US).with_rate_amortization(unmatched_node);
    startup
        .warm_up("fixture", &mut unmatched, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut unmatched, || false).unwrap();
    let unmatched_cached = rate_amortization::amortizable(&unmatched_key);
    rate_amortization::invalidate(&unmatched_key);
    assert!(
        !unmatched_cached,
        "skipped recheck on unrecognized profile must not record rate amortization"
    );

    // A uniformly slow stream must never record amortization under either
    // Fixed+recheck or Adaptive startup.
    let slow_fixed_node = "/dev/video-nexigo-recheck-amort-slow-fixed";
    let slow_fixed_key = rate_amortization::Key::new(slow_fixed_node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&slow_fixed_key);
    let mut slow_fixed =
        ir_startup_timing_fixture(&[71_429; 42]).with_rate_amortization(slow_fixed_node);
    IrSessionStartup::Fixed
        .warm_up("fixture", &mut slow_fixed, &no_progress())
        .unwrap();
    IrSessionStartup::Fixed
        .fill_with_recheck(&mut slow_fixed, || true)
        .unwrap();
    let slow_fixed_cached = rate_amortization::amortizable(&slow_fixed_key);
    rate_amortization::invalidate(&slow_fixed_key);
    assert!(
        !slow_fixed_cached,
        "uniformly slow Fixed+recheck stream must not record rate amortization"
    );

    let slow_adaptive_node = "/dev/video-nexigo-recheck-amort-slow-adaptive";
    let slow_adaptive_key =
        rate_amortization::Key::new(slow_adaptive_node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&slow_adaptive_key);
    let mut slow_adaptive =
        ir_startup_timing_fixture(&[71_429; 42]).with_rate_amortization(slow_adaptive_node);
    IrSessionStartup::Adaptive
        .warm_up("fixture", &mut slow_adaptive, &no_progress())
        .unwrap();
    IrSessionStartup::Adaptive
        .fill_with_recheck(&mut slow_adaptive, || false)
        .unwrap();
    let slow_adaptive_cached = rate_amortization::amortizable(&slow_adaptive_key);
    rate_amortization::invalidate(&slow_adaptive_key);
    assert!(
        !slow_adaptive_cached,
        "uniformly slow Adaptive IR stream must not record rate amortization"
    );
}

#[test]
fn fixed_startup_recheck_with_corrupt_trailing_discard_never_records_amortization() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let node = "/dev/video-nexigo-recheck-corrupt-tail";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::invalidate(&key);

    // Discard #2 of the 3-frame recheck restores meets_floor, but discard #3
    // (metadata[39]) is driver-marked ERROR (Corrupt), leaving rate_window at
    // its stale pre-corruption snapshot until stream.next() spans the corrupt
    // frame and fails BelowFloor. Must fail closed and never cache completion.
    let mut stream = ir_startup_timing_fixture(&FIRST_IR_SESSION_US).with_rate_amortization(node);
    stream.stream_mut().unwrap().metadata[39].flags |= v4l::buffer::Flags::ERROR;
    let startup = IrSessionStartup::Fixed;
    startup
        .warm_up("fixture", &mut stream, &no_progress())
        .unwrap();
    startup.fill_with_recheck(&mut stream, || true).unwrap();
    let cached = rate_amortization::amortizable(&key);
    let delivery = stream.next();
    rate_amortization::invalidate(&key);

    assert!(
        !cached,
        "corrupt discard during Fixed+recheck must never record rate amortization on a stale pre-corruption window"
    );
    assert!(
        matches!(delivery, Err(DeliveryError::BelowFloor(_))),
        "first delivery spanning the corrupt recheck frame must still fail BelowFloor"
    );
}
