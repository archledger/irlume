// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// Software-only unit tests for Track 2A-2: bounded raw-payload probe-frame
// retention on `TrackedStream` and per-dequeue phase hooks during paired
// rate establishment.

struct RawPayloadContinuityFixture {
    fourcc: [u8; 4],
    width: u32,
    height: u32,
    stride: u32,
    current_payload: Vec<u8>,
    frames: std::collections::VecDeque<(Vec<u8>, v4l::buffer::Metadata)>,
}

impl RawPayloadContinuityFixture {
    fn new(
        fourcc: [u8; 4],
        width: u32,
        height: u32,
        stride: u32,
        count: u32,
        interval_us: i64,
        mut payload_for_seq: impl FnMut(u32) -> Vec<u8>,
    ) -> Self {
        let mut frames = std::collections::VecDeque::with_capacity(count as usize);
        for sequence in 1..=count {
            let payload = payload_for_seq(sequence);
            let micros = 1_000_000 + i64::from(sequence) * interval_us;
            let metadata = v4l::buffer::Metadata {
                bytesused: payload.len() as u32,
                sequence,
                flags: v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
                timestamp: v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000),
                ..v4l::buffer::Metadata::default()
            };
            frames.push_back((payload, metadata));
        }
        Self {
            fourcc,
            width,
            height,
            stride,
            current_payload: Vec::new(),
            frames,
        }
    }
}

impl ValidatedStream for RawPayloadContinuityFixture {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        let (payload, metadata) = self.frames.pop_front().ok_or_else(|| {
            ValidatedDequeueError::Io(std::io::Error::other("raw fixture exhausted"))
        })?;
        self.current_payload = payload;
        let layout =
            frame_provenance::PayloadLayout::new(self.fourcc, self.width, self.height, self.stride)
                .expect("raw fixture layout");
        validate_dequeued(&self.current_payload, &metadata, layout)
    }
}

fn raw_yuyv_stream(
    role: contracts::StreamRole,
    node: &str,
    count: u32,
    interval_us: i64,
) -> TrackedStream<RawPayloadContinuityFixture> {
    let fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, count, interval_us, |seq| {
        let y = (seq % 200) as u8;
        vec![y, 128, y.wrapping_add(1), 128]
    });
    TrackedStream::new(fixture, role_config(role)).with_rate_amortization(node)
}

#[test]
fn probe_retention_enforces_capacity_and_ae_warmup_floor_with_raw_payloads() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");

    let node = "/dev/video-probe-retain-cap";
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);

    // Warm IR 5-delta continuity probe (twin already ready): 5 flush + 1 seed + 5 deltas = 11.
    // Must retain the 5 measured floor-passing post-flush raw YUYV frames (sequences 7..=11),
    // excluding the unmeasured zero-delta seed (sequence 6).
    rate_amortization::test_support::force_completion(
        ir_key.clone(),
        Some(std::time::Instant::now()),
    );
    let mut ir = raw_yuyv_stream(contracts::StreamRole::Ir, node, 60, 66_667);
    ir.enable_probe_retention(IR_BURST, 1);
    let ready = std::sync::atomic::AtomicUsize::new(1);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let mut parked = 0u32;
    drain_until_both_ready_with_hook(
        &mut ir,
        &ready,
        &cancelled,
        &mut parked,
        None,
        true,
        &mut |_| {},
    )
    .expect("warm IR probe admission");
    let retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(
        retained.len(),
        5,
        "5 measured probe deltas after 5-frame IR flush (zero-delta seed excluded)"
    );
    for (offset, frame) in retained.iter().enumerate() {
        let seq = 7 + offset as u32;
        assert_eq!(frame.sequence.raw(), seq);
        assert_eq!(frame.facts.sequence_raw(), seq);
        let y = (seq % 200) as u8;
        assert_eq!(frame.payload, vec![y, 128, y.wrapping_add(1), 128]);
        assert_eq!(
            frame.rate_evidence.latest_timestamp_us(),
            frame.timestamp.micros()
        );
        assert!(frame.rate_evidence.window_count() > 0);
        assert!(frame.rate_evidence.meets_floor());
    }
    assert!(retained.back().unwrap().rate_evidence.meets_floor());
    // Taking clears the ring so a second take yields nothing.
    assert!(ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

    // Cold IR 30-delta full fill (> 10 post-flush frames): ring caps at IR_BURST (10) newest.
    rate_amortization::test_support::force_completion(ir_key.clone(), None);
    let mut ir_cold = raw_yuyv_stream(contracts::StreamRole::Ir, node, 80, 66_667);
    ir_cold.enable_probe_retention(IR_BURST, 1);
    let ready = std::sync::atomic::AtomicUsize::new(1);
    drain_until_both_ready_with_hook(
        &mut ir_cold,
        &ready,
        &cancelled,
        &mut 0,
        None,
        true,
        &mut |_| {},
    )
    .expect("cold IR full fill");
    let cold_retained = ir_cold.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(cold_retained.len(), IR_BURST);
    // 5 flush + 31 full-window frames = 36 total; newest 10 are sequences 27..=36.
    let seqs: Vec<u32> = cold_retained.iter().map(|f| f.sequence.raw()).collect();
    assert_eq!(seqs, (27..=36).collect::<Vec<u32>>());

    // Standard RGB (AE_WARMUP = 6 -> skip sound_observations 1..=7, retain >= 8, cap = RGB_BURST = 5).
    rate_amortization::test_support::force_completion(
        rgb_key.clone(),
        Some(std::time::Instant::now()),
    );
    let mut rgb_std = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 60, 66_667);
    rgb_std.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    for _ in 0..7 {
        rgb_std
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .expect("pre-AE warmup frame");
    }
    assert!(
        rgb_std.retained_probe_timestamps().is_empty(),
        "pre-AE warmup frames 1..=7 must never enter the RGB retained ring"
    );
    for _ in 0..5 {
        rgb_std
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .expect("post-AE frame");
    }
    let rgb_retained = rgb_std.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(rgb_retained.len(), RGB_BURST);
    let rgb_seqs: Vec<u32> = rgb_retained.iter().map(|f| f.sequence.raw()).collect();
    assert_eq!(rgb_seqs, vec![8, 9, 10, 11, 12]);

    // BRIO RGB (BRIO_RGB_AE_WARMUP = 14 -> skip 1..=15, retain >= 16, cap = RGB_BURST = 5).
    let mut rgb_brio = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 60, 33_333);
    rgb_brio.enable_probe_retention(RGB_BURST, 2 + BRIO_RGB_AE_WARMUP as u64);
    for _ in 0..15 {
        rgb_brio
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .expect("BRIO warmup frame");
    }
    assert!(
        rgb_brio.retained_probe_timestamps().is_empty(),
        "BRIO pre-AE frames 1..=15 must never enter the retained ring"
    );
    for _ in 0..7 {
        rgb_brio
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .expect("BRIO post-AE frame");
    }
    let brio_retained = rgb_brio.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(brio_retained.len(), RGB_BURST);
    let brio_seqs: Vec<u32> = brio_retained.iter().map(|f| f.sequence.raw()).collect();
    assert_eq!(brio_seqs, vec![18, 19, 20, 21, 22]);

    rate_amortization::test_support::force_completion(ir_key, None);
    rate_amortization::test_support::force_completion(rgb_key, None);
}

#[test]
fn probe_retention_clears_on_park_corrupt_error_reset_recovery_disable_and_env() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-retain-clear";
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    rate_amortization::test_support::force_completion(
        ir_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion(
        rgb_key.clone(),
        Some(std::time::Instant::now()),
    );

    let seed_retained = || {
        let mut s = raw_yuyv_stream(contracts::StreamRole::Ir, node, 60, 66_667);
        s.enable_probe_retention(IR_BURST, 1);
        for _ in 0..6 {
            s.next_discarded_tracking_parks_inner(&mut 0, true).unwrap();
        }
        assert_eq!(s.retained_probe_timestamps().len(), 5);
        s
    };

    // 1. reset_paired_rate_admission clears retained frames.
    let mut s = seed_retained();
    reset_paired_rate_admission(&mut s);
    assert!(s.retained_probe_timestamps().is_empty());

    // 2. invalidate_rate_evidence clears retained frames.
    let mut s = seed_retained();
    s.invalidate_rate_evidence();
    assert!(s.retained_probe_timestamps().is_empty());

    // 3. Non-retaining next_discarded (warm_up discard) clears retained frames.
    let mut s = seed_retained();
    s.next_discarded().unwrap();
    assert!(s.retained_probe_timestamps().is_empty());

    // 4. disable_rate_amortization clears and disables retention.
    let mut s = seed_retained();
    s.disable_rate_amortization();
    assert!(s.retained_probe_timestamps().is_empty());
    s.enable_probe_retention(IR_BURST, 1);
    assert!(!s.probe_retention_enabled());

    // 5. Corrupt frame during retention clears retained frames immediately.
    let mut s = seed_retained();
    s.stream_mut().unwrap().frames.front_mut().unwrap().1.flags |= v4l::buffer::Flags::ERROR;
    s.next_discarded_tracking_parks_inner(&mut 0, true).unwrap();
    assert!(s.retained_probe_timestamps().is_empty());

    // 6. Stream error during retention clears retained frames immediately.
    let mut s = seed_retained();
    s.stream_mut().unwrap().frames.clear();
    assert!(s.next_discarded_tracking_parks_inner(&mut 0, true).is_err());
    assert!(s.retained_probe_timestamps().is_empty());

    // 7. Recovery (install_recovered) clears retained frames and bumps epoch.
    let mut s = seed_retained();
    let _ = s.take();
    let mut replacement = Some(RawPayloadContinuityFixture::new(
        *b"YUYV",
        2,
        1,
        4,
        20,
        66_667,
        |seq| vec![seq as u8, 128, seq as u8, 128],
    ));
    s.install_recovered(&mut replacement).unwrap();
    assert!(s.retained_probe_timestamps().is_empty());
    // Post-recovery frames must not be retained under the pre-recovery epoch.
    for _ in 0..6 {
        s.next_discarded_tracking_parks_inner(&mut 0, true).unwrap();
    }
    assert!(s
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

    // 8. A parked startup buffer inside a pass clears previously retained frames
    // immediately and blocks further retention in that pass; a clean Pass 2 after
    // Pass 1 park retains Pass 2 frames (covered by
    // `probe_retention_clean_pass2_after_ir_park_retains_pass2_frames_and_preserves_telemetry`).
    let park_now = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut park_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(30, 66_667));
    park_fixture.park_on_flag = Some(std::sync::Arc::clone(&park_now));
    let mut park_stream =
        TrackedStream::new(park_fixture, role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(node);
    park_stream.enable_probe_retention(IR_BURST, 1);
    let mut parked_in_pass = 0u32;
    for _ in 0..6 {
        park_stream
            .next_discarded_tracking_parks_inner(&mut parked_in_pass, true)
            .unwrap();
    }
    assert_eq!(
        park_stream.retained_probe_timestamps().len(),
        5,
        "precondition: 5 floor-passing frames retained before in-pass park"
    );
    park_now.store(true, std::sync::atomic::Ordering::Release);
    assert!(park_stream
        .next_discarded_tracking_parks_inner(&mut parked_in_pass, true)
        .is_err());
    assert_eq!(parked_in_pass, 1);
    assert!(
        park_stream.retained_probe_timestamps().is_empty(),
        "in-pass park must clear previously retained frames immediately"
    );
    for _ in 0..8 {
        park_stream
            .next_discarded_tracking_parks_inner(&mut parked_in_pass, true)
            .unwrap();
    }
    assert!(
        park_stream
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty(),
        "a pass with nonzero in-pass parked count must retain zero frames"
    );

    // 9. IRLUME_RETAINED_PROBE_BURST=0 disables enabling AND prevents taking.
    let mut s = seed_retained();
    {
        let _off = crate::testenv::EnvGuard::set("IRLUME_RETAINED_PROBE_BURST", "0");
        assert!(s
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty());
        let mut s2 = raw_yuyv_stream(contracts::StreamRole::Ir, node, 20, 66_667);
        s2.enable_probe_retention(IR_BURST, 1);
        assert!(!s2.probe_retention_enabled());
    }

    rate_amortization::test_support::force_completion(ir_key, None);
    rate_amortization::test_support::force_completion(rgb_key, None);
}

// Worst-case frames for one concurrent warm-probe pass: IR startup flush (5),
// seed plus continuity probe deltas (6), and the trailing drain budget
// (`2 * MAX_RATE_FILL_ATTEMPTS` = 128) total 139 frames. Match the `260`-frame
// headroom in `lib.rs` so thread scheduling skew cannot exhaust the fixture.
const SINGLE_PASS_CONCURRENT_PROBE_FRAMES: u32 = 260;

#[test]
fn probe_retention_dequeue_phase_hook_drives_flush_and_post_flush_metadata_retention() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-hook";
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    rate_amortization::test_support::force_completion(
        ir_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion(
        rgb_key.clone(),
        Some(std::time::Instant::now()),
    );

    let mut rgb = raw_yuyv_stream(
        contracts::StreamRole::Rgb,
        node,
        SINGLE_PASS_CONCURRENT_PROBE_FRAMES,
        66_667,
    );
    let mut ir = raw_yuyv_stream(
        contracts::StreamRole::Ir,
        node,
        SINGLE_PASS_CONCURRENT_PROBE_FRAMES,
        66_667,
    );
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut rgb_phases = Vec::new();
    let mut ir_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |phase| rgb_phases.push(phase),
        &mut |phase| ir_phases.push(phase),
    )
    .expect("paired warm probe succeeds");

    // RGB startup_flush is 0, so every RGB dequeue is PostFlushRetaining.
    assert!(rgb_phases
        .iter()
        .all(|&p| p == DequeuePhase::PostFlushRetaining));
    assert!(rgb_phases.len() >= 6);

    // IR startup_flush is 5, so first 5 callbacks are StartupFlush and the rest PostFlushRetaining.
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);
    assert_eq!(ir_flush, 5);
    assert!(ir_phases.len() >= ir_flush + 6);
    assert!(ir_phases[..ir_flush]
        .iter()
        .all(|&p| p == DequeuePhase::StartupFlush));
    assert!(ir_phases[ir_flush..]
        .iter()
        .all(|&p| p == DequeuePhase::PostFlushRetaining));

    // Verify finish_paired_rate_metadata retains timestamps on Ok + retained,
    // drains on Err or empty retained, and skips on privacy_refused.
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = ir_metadata::IlluminationLog::test_sentinel(events.clone());
    let mut meta = Some(log);
    let ok = finish_paired_rate_metadata(Ok::<(), &str>(()), false, &[10_000, 20_000], &mut meta);
    assert!(ok.is_ok());
    assert_eq!(*events.lock().unwrap(), ["metadata-drain"]);

    events.lock().unwrap().clear();
    let err = finish_paired_rate_metadata(Err::<(), _>("io error"), false, &[], &mut meta);
    assert!(err.is_err());
    assert_eq!(*events.lock().unwrap(), ["metadata-drain"]);

    events.lock().unwrap().clear();
    let priv_err = finish_paired_rate_metadata(Err::<(), _>("privacy"), true, &[], &mut meta);
    assert!(priv_err.is_err());
    assert!(events.lock().unwrap().is_empty());

    rate_amortization::test_support::force_completion(ir_key, None);
    rate_amortization::test_support::force_completion(rgb_key, None);
}

#[test]
fn probe_retention_hook_survives_full_trailing_drain_under_scheduling_skew() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-hook-skew";
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    rate_amortization::test_support::force_completion(
        ir_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion(
        rgb_key.clone(),
        Some(std::time::Instant::now()),
    );

    let mut rgb = raw_yuyv_stream(
        contracts::StreamRole::Rgb,
        node,
        SINGLE_PASS_CONCURRENT_PROBE_FRAMES,
        66_667,
    );
    let mut ir = raw_yuyv_stream(
        contracts::StreamRole::Ir,
        node,
        SINGLE_PASS_CONCURRENT_PROBE_FRAMES,
        66_667,
    );
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    // Hold IR on its first flush callback until RGB completes its warm probe
    // plus the entire `2 * MAX_RATE_FILL_ATTEMPTS` trailing drain budget so
    // worst-case OS scheduling skew is exercised deterministically.
    let expected_rgb_full_drain =
        1 + rate_amortization::CONTINUITY_PROBE_DELTAS + 2 * MAX_RATE_FILL_ATTEMPTS;
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled_for_ir = std::sync::Arc::clone(&cancelled);
    let (rgb_drained_tx, rgb_drained_rx) = std::sync::mpsc::channel();
    let rgb_drained_rx = std::sync::Mutex::new(rgb_drained_rx);
    let mut rgb_phases = Vec::new();
    let mut ir_phases = Vec::new();
    let mut ir_waited = false;
    let result = establish_concurrent_rate_with_hooks(
        &mut rgb,
        &mut ir,
        cancelled,
        &mut |phase| {
            rgb_phases.push(phase);
            if rgb_phases.len() == expected_rgb_full_drain {
                let _ = rgb_drained_tx.send(());
            }
        },
        &mut |phase| {
            ir_phases.push(phase);
            if !ir_waited {
                ir_waited = true;
                let rx = rgb_drained_rx.lock().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !cancelled_for_ir.load(std::sync::atomic::Ordering::Acquire) {
                    let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                        break;
                    };
                    match rx.recv_timeout(rem.min(Duration::from_millis(5))) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            }
        },
    );
    rate_amortization::test_support::force_completion(ir_key, None);
    rate_amortization::test_support::force_completion(rgb_key, None);

    result.expect("paired warm probe survives full trailing drain under scheduling skew");
    assert_eq!(rgb_phases.len(), expected_rgb_full_drain);
    assert!(rgb_phases
        .iter()
        .all(|&p| p == DequeuePhase::PostFlushRetaining));
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);
    assert!(
        (SINGLE_PASS_CONCURRENT_PROBE_FRAMES as usize)
            >= ir_flush + 1 + rate_amortization::CONTINUITY_PROBE_DELTAS + 2 * MAX_RATE_FILL_ATTEMPTS,
        "fixture must exceed IR worst-case flush + probe + trailing drain budget"
    );
    assert_eq!(
        ir_phases.len(),
        ir_flush + 1 + rate_amortization::CONTINUITY_PROBE_DELTAS
    );
    assert!(ir_phases[..ir_flush]
        .iter()
        .all(|&p| p == DequeuePhase::StartupFlush));
    assert!(ir_phases[ir_flush..]
        .iter()
        .all(|&p| p == DequeuePhase::PostFlushRetaining));
}

fn test_frame_binding(role: contracts::StreamRole) -> frame_provenance::FrameBinding {
    frame_provenance::FrameBinding::new(
        contracts::CameraInstanceId::new("11111111111111111111111111111111").unwrap(),
        contracts::CameraGeneration::INITIAL,
        role,
    )
}

fn test_yuyv_2x1_format() -> frame_provenance::ValidatedFormatIdentity {
    let fmt = v4l::Format {
        width: 2,
        height: 1,
        fourcc: v4l::FourCC::new(b"YUYV"),
        field_order: v4l::format::FieldOrder::Any,
        stride: 4,
        size: 4,
        flags: v4l::format::Flags::empty(),
        colorspace: v4l::format::Colorspace::Default,
        quantization: v4l::format::Quantization::LimitedRange,
        transfer: v4l::format::TransferFunction::Default,
    };
    frame_provenance::ValidatedFormatIdentity::from_stable_format(&fmt)
}

#[test]
fn ir_burst_reuses_retained_raw_yuyv_frames_through_latch_and_correlates_all_ten_metadata() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-ir-burst";
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(
        ir_key.clone(),
        Some(std::time::Instant::now()),
    );

    // 2x1 limited-range YUYV alternating bright/dark frames (chroma neutral 128,
    // luma within legal 16..=235 footroom).
    let mut ir = TrackedStream::new(
        RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 40, 66_667, |seq| {
            let y = if seq % 2 == 0 { 120u8 } else { 30u8 };
            vec![y, 128, y, 128]
        }),
        role_config(contracts::StreamRole::Ir),
    )
    .with_rate_amortization(node);
    ir.enable_probe_retention(IR_BURST, 1);

    let ready = std::sync::atomic::AtomicUsize::new(1);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    drain_until_both_ready_with_hook(&mut ir, &ready, &cancelled, &mut 0, None, true, &mut |_| {})
        .expect("warm IR probe admission");
    // 5 flush + 1 seed + 5 measured deltas = 11 observations, 5 measured retained (seqs 7..=11).
    assert_eq!(ir.observations, 11);
    let retained_ts = ir.retained_probe_timestamps();
    assert_eq!(retained_ts.len(), 5);

    // Populate metadata for all 10 burst timestamps (5 retained + 5 fresh, seqs 7..=16).
    let all_records = (7u32..=16).map(|seq| {
        let ts = 1_000_000 + i64::from(seq) * 66_667;
        let lit = seq % 2 == 0;
        (
            ts,
            ir_metadata::ParsedFrameMetadata {
                illumination: Some(if lit {
                    ir_metadata::Illumination::Lit
                } else {
                    ir_metadata::Illumination::Dark
                }),
                capture_stats: Some(ir_metadata::FrameCaptureStats {
                    exposure_time_100ns: Some(if lit { 40_000 } else { 20_000 }),
                    iso_speed: Some(400),
                    sensor_framerate_num: Some(15),
                    sensor_framerate_den: Some(1),
                }),
            },
        )
    });
    let mut meta = Some(ir_metadata::IlluminationLog::test_with_records(all_records));
    let mut latch = Some(yuyv_exposure::YuyvContentLatch::new(
        yuyv_exposure::tests_support::limited_2x1(),
    ));
    let mut dec = IrDecoder::new(IrPixel::YuyvLuma, Quantization::LimitedRange);
    let mut retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(retained.len(), 5);
    begin_ir_burst_metadata(&mut meta, !retained.is_empty());

    let binding = test_frame_binding(contracts::StreamRole::Ir);
    let format = test_yuyv_2x1_format();
    let mut sequences = Vec::with_capacity(IR_BURST);
    let mut contributors = Vec::with_capacity(IR_BURST);
    for _ in 0..IR_BURST {
        let retained_frame = ir
            .pop_retained_probe_frame(&mut retained, !sequences.is_empty())
            .expect("retained boundary check passes");
        let (buf, bmeta, sequence, timestamp, frame_taken, rate_evidence) =
            if let Some(frame) = retained_frame.as_ref() {
                (
                    frame.payload.as_slice(),
                    frame.facts.clone(),
                    frame.sequence,
                    frame.timestamp,
                    frame.observed_at,
                    frame.rate_evidence,
                )
            } else {
                let (buf, bmeta, sequence, timestamp, rate_evidence) = ir.next().expect("fresh");
                (
                    buf,
                    bmeta,
                    sequence,
                    timestamp,
                    std::time::Instant::now(),
                    rate_evidence,
                )
            };
        assert!(
            latch.as_mut().unwrap().observe(buf).is_none(),
            "clean YUYV bytes must not trip latch"
        );
        let decoded = dec
            .decode(buf, 2, 1)
            .expect("YUYV luma decode must succeed");
        assert_eq!(decoded.len(), 2);
        if retained_frame.is_some() {
            ir.check_dequeue_boundary()
                .expect("post-decode retained boundary check passes");
        }
        sequences.push(sequence.raw());
        let illum = meta
            .as_ref()
            .and_then(|log| log.illumination_at(bmeta.timestamp_micros()));
        assert!(
            illum.is_some(),
            "illumination_at must resolve for seq {}",
            sequence.raw()
        );
        assert!(
            meta.as_ref()
                .and_then(|log| log.capture_stats_at(bmeta.timestamp_micros()))
                .is_some(),
            "capture_stats_at must resolve for seq {}",
            sequence.raw()
        );
        contributors.push(
            checked_single_evidence(
                binding.clone(),
                format.clone(),
                bmeta,
                sequence,
                timestamp,
                frame_taken,
                illumination_provenance(illum),
                rate_evidence,
            )
            .expect("valid single evidence"),
        );
    }
    // Only 5 fresh frames were dequeued (11 + 5 = 16 total instead of 21).
    assert_eq!(ir.observations, 16);
    assert_eq!(sequences, (7..=16).collect::<Vec<u32>>());
    assert_eq!(latch.as_ref().unwrap().inspected(), IR_BURST as u64);
    let agg = checked_aggregate_provenance(
        contributors,
        frame_provenance::ContributorSelection::Selected { index: 0 },
    )
    .expect("contiguous aggregate provenance across retained + fresh seam");
    assert!(agg.is_continuous());
    assert!(agg.rate_evidence().meets_floor());

    // Now inject a non-flat chroma violation (U = 220, V = 40) into a RETAINED frame
    // and verify raw YUYV bytes still trip YuyvContentLatch before decode.
    let mut ir_bad = TrackedStream::new(
        RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 40, 66_667, |seq| {
            if seq == 8 {
                vec![120, 220, 120, 40] // non-flat chroma violation inside retained window
            } else {
                vec![120, 128, 120, 128]
            }
        }),
        role_config(contracts::StreamRole::Ir),
    )
    .with_rate_amortization(node);
    ir_bad.enable_probe_retention(IR_BURST, 1);
    let ready = std::sync::atomic::AtomicUsize::new(1);
    drain_until_both_ready_with_hook(
        &mut ir_bad,
        &ready,
        &cancelled,
        &mut 0,
        None,
        true,
        &mut |_| {},
    )
    .expect("warm IR probe admission");
    let mut bad_retained = ir_bad.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(bad_retained.len(), 5);
    let mut bad_latch =
        yuyv_exposure::YuyvContentLatch::new(yuyv_exposure::tests_support::limited_2x1());
    let mut burst_started = false;
    while let Some(frame) = ir_bad
        .pop_retained_probe_frame(&mut bad_retained, burst_started)
        .expect("boundary check")
    {
        burst_started = true;
        let _ = bad_latch.observe(frame.payload.as_slice());
    }
    assert!(
        bad_latch.refusal().is_some(),
        "raw YUYV chroma violation in a retained frame must trip YuyvContentLatch before decode"
    );

    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn rgb_burst_reuses_five_retained_post_warmup_frames_and_clears_on_warmup_discard() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-rgb-burst";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    rate_amortization::test_support::force_completion(
        rgb_key.clone(),
        Some(std::time::Instant::now()),
    );

    let binding = test_frame_binding(contracts::StreamRole::Rgb);
    let format = test_yuyv_2x1_format();

    // Case A: 5 retained post-warmup frames -> burst(RGB_BURST) dequeues 0 fresh frames.
    let mut rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 40, 66_667);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    for _ in 0..(1 + AE_WARMUP + RGB_BURST) {
        rgb.next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    rgb.health_admitted = true;
    let obs_before = rgb.observations;
    assert_eq!(obs_before, 12);
    let frames = capture_rgb_burst_from_stream(
        &mut rgb,
        RGB_BURST,
        true,
        node,
        *b"YUYV",
        2,
        1,
        binding.clone(),
        format.clone(),
        || Ok(()),
    )
    .expect("5 retained RGB frames form burst");
    assert_eq!(frames.len(), RGB_BURST);
    assert_eq!(
        rgb.observations, obs_before,
        "0 fresh frames should be dequeued when 5 retained frames exist"
    );
    let median = median_frame(frames).expect("median_frame succeeds on retained burst");
    assert!(median.provenance().is_continuous());
    assert!(median.provenance().rate_evidence().meets_floor());

    // Case B: 2 retained post-warmup frames -> burst(RGB_BURST) dequeues 3 fresh frames seamlessly.
    let mut rgb2 = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 40, 66_667);
    rgb2.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    for _ in 0..(1 + AE_WARMUP + 2) {
        rgb2.next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    rgb2.health_admitted = true;
    assert_eq!(rgb2.observations, 9);
    let frames2 = capture_rgb_burst_from_stream(
        &mut rgb2,
        RGB_BURST,
        true,
        node,
        *b"YUYV",
        2,
        1,
        binding.clone(),
        format.clone(),
        || Ok(()),
    )
    .expect("2 retained + 3 fresh RGB frames form burst");
    assert_eq!(frames2.len(), RGB_BURST);
    assert_eq!(rgb2.observations, 12, "only 3 fresh frames dequeued");
    let median2 = median_frame(frames2).expect("median_frame succeeds across retained+fresh seam");
    assert!(median2.provenance().is_continuous());
    assert!(median2.provenance().rate_evidence().meets_floor());

    // Case C: warm_up_ae_discards executing >= 1 discard clears retained frames first.
    let mut rgb3 = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 40, 66_667);
    rgb3.enable_probe_retention(RGB_BURST, 1);
    for _ in 0..6 {
        rgb3.next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    rgb3.health_admitted = true;
    assert_eq!(rgb3.retained_probe_timestamps().len(), 5);
    warm_up_ae_discards(&mut rgb3, AE_WARMUP, 0, node, || Ok(())).expect("warmup discards");
    assert!(
        rgb3.retained_probe_timestamps().is_empty(),
        "warm_up executing >= 1 discard must clear retained frames"
    );
    let obs_after_warmup = rgb3.observations;
    let frames3 = capture_rgb_burst_from_stream(
        &mut rgb3,
        RGB_BURST,
        true,
        node,
        *b"YUYV",
        2,
        1,
        binding,
        format,
        || Ok(()),
    )
    .expect("post-warmup fresh burst");
    assert_eq!(frames3.len(), RGB_BURST);
    assert_eq!(rgb3.observations, obs_after_warmup + RGB_BURST as u64);

    rate_amortization::test_support::force_completion(rgb_key, None);
}

#[test]
fn retained_probe_frames_discarded_when_stale_or_epoch_mismatched() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-stale-epoch";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));

    let make_seeded = || {
        let mut s = raw_yuyv_stream(contracts::StreamRole::Ir, node, 40, 66_667);
        s.enable_probe_retention(IR_BURST, 1);
        for _ in 0..6 {
            s.next_discarded_tracking_parks_inner(&mut 0, true).unwrap();
        }
        s
    };

    // Stale (> MAX_RETAINED_FRAME_AGE = 500 ms) is rejected and cleared.
    let mut stale = make_seeded();
    let future = std::time::Instant::now() + MAX_RETAINED_FRAME_AGE + Duration::from_millis(1);
    assert!(stale.take_retained_probe_frames(future).is_empty());
    assert!(stale.retained_probe_timestamps().is_empty());

    // Exact age boundary (<= 500 ms) is accepted.
    let mut exact = make_seeded();
    let newest_at = match &exact.probe_retention {
        ProbeRetention::Enabled { frames, .. } => frames.back().unwrap().observed_at,
        ProbeRetention::Disabled => panic!("expected enabled"),
    };
    assert_eq!(
        exact
            .take_retained_probe_frames(newest_at + MAX_RETAINED_FRAME_AGE)
            .len(),
        5
    );

    // Epoch mismatch is rejected and cleared even when frames were not cleared.
    let mut mismatched = make_seeded();
    mismatched.retention_epoch = mismatched.retention_epoch.wrapping_add(1);
    assert!(mismatched
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
    assert!(mismatched.retained_probe_timestamps().is_empty());

    rate_amortization::test_support::force_completion(key, None);
}
#[test]
fn capture_pair_with_skew_guard_protects_brio_parallel_and_preserves_15fps_laptops() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-skew-guard";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));

    let seed_ir = || {
        let mut ir = raw_yuyv_stream(contracts::StreamRole::Ir, node, 40, 66_667);
        ir.enable_probe_retention(IR_BURST, 1);
        for _ in 0..6 {
            ir.next_discarded_tracking_parks_inner(&mut 0, true)
                .unwrap();
        }
        assert_eq!(ir.retained_probe_timestamps().len(), 5);
        ir
    };

    // 15 fps laptop (AE_WARMUP = 6): RGB observed 11 >= 7 -> warmup satisfied -> keep IR retained.
    let laptop_rgb_satisfied = remaining_ae_warmup_discards(AE_WARMUP, 11) == 0;
    assert!(laptop_rgb_satisfied);
    let mut laptop_ir = seed_ir();
    enforce_pair_retention_skew_guard(laptop_rgb_satisfied, &mut laptop_ir);
    assert_eq!(
        laptop_ir
            .take_retained_probe_frames(std::time::Instant::now())
            .len(),
        5
    );

    // BRIO parallel (BRIO_RGB_AE_WARMUP = 14): RGB observed 9 < 15 -> warmup unsatisfied -> clear IR.
    let brio_rgb_satisfied = remaining_ae_warmup_discards(BRIO_RGB_AE_WARMUP, 9) == 0;
    assert!(!brio_rgb_satisfied);
    let mut brio_ir = seed_ir();
    enforce_pair_retention_skew_guard(brio_rgb_satisfied, &mut brio_ir);
    assert!(brio_ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

    rate_amortization::test_support::force_completion(key, None);
}
#[test]
fn diagnostics_keep_probe_retention_disabled() {
    let lib = include_str!("lib.rs");
    let production = &lib[..lib
        .find("\n#[cfg(test)]\nmod tests {")
        .expect("tests module")];
    // Diagnostic paths in irlume-camera must never opt into probe retention.
    assert_eq!(
        production.matches("enable_retained_probe_burst").count(),
        2,
        "only the RgbSession and IrSession method definitions exist in irlume-camera; diagnostics never opt in"
    );
}

#[test]
fn rate_amortization_disable_prevents_probe_retention_and_consumption() {
    let _lock = crate::testenv::env_lock();
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-amort-disabled";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));

    // 1. With IRLUME_RATE_AMORTIZATION=0 set up front, enable_probe_retention
    // must keep retention disabled and retain zero frames.
    {
        let _amort = crate::testenv::EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
        let mut ir = raw_yuyv_stream(contracts::StreamRole::Ir, node, 40, 66_667);
        ir.enable_probe_retention(IR_BURST, 1);
        assert!(
            !ir.probe_retention_enabled(),
            "IRLUME_RATE_AMORTIZATION=0 must keep probe retention disabled"
        );
        for _ in 0..8 {
            ir.next_discarded_tracking_parks_inner(&mut 0, true)
                .unwrap();
        }
        assert!(ir.retained_probe_timestamps().is_empty());
        assert!(ir
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty());
    }

    // 2. If enabled while amortization was on, toggling IRLUME_RATE_AMORTIZATION=0
    // before retention or consumption must prevent retaining new frames and
    // must clear + return empty from take_retained_probe_frames.
    let mut ir = {
        let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        let mut s = raw_yuyv_stream(contracts::StreamRole::Ir, node, 40, 66_667);
        s.enable_probe_retention(IR_BURST, 1);
        assert!(s.probe_retention_enabled());
        for _ in 0..6 {
            s.next_discarded_tracking_parks_inner(&mut 0, true).unwrap();
        }
        assert_eq!(s.retained_probe_timestamps().len(), 5);
        s
    };

    {
        let _amort = crate::testenv::EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
        assert!(
            !ir.probe_retention_enabled(),
            "probe_retention_enabled must reflect IRLUME_RATE_AMORTIZATION=0"
        );
        assert!(
            ir.take_retained_probe_frames(std::time::Instant::now())
                .is_empty(),
            "IRLUME_RATE_AMORTIZATION=0 must refuse consuming buffered frames"
        );
        assert!(
            ir.retained_probe_timestamps().is_empty(),
            "failed take_retained_probe_frames under IRLUME_RATE_AMORTIZATION=0 must clear buffer"
        );
        // Further post-flush dequeues while toggled off must also retain nothing.
        ir.next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
        assert!(ir.retained_probe_timestamps().is_empty());
    }

    rate_amortization::test_support::force_completion(key, None);
}
#[test]
fn probe_retention_keeps_only_contiguous_measured_passing_suffix_and_stays_off_after_corruption() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-suffix-and-corrupt";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));

    let make_delta_stream = |deltas_us: Vec<i64>| {
        let mut frames = std::collections::VecDeque::with_capacity(deltas_us.len());
        let mut micros = 1_000_000i64;
        for (idx, dt) in deltas_us.into_iter().enumerate() {
            let sequence = (idx + 1) as u32;
            micros += dt;
            let payload = vec![(sequence % 200) as u8, 128, (sequence % 200) as u8, 128];
            let metadata = v4l::buffer::Metadata {
                bytesused: payload.len() as u32,
                sequence,
                flags: v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
                timestamp: v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000),
                ..v4l::buffer::Metadata::default()
            };
            frames.push_back((payload, metadata));
        }
        let fixture = RawPayloadContinuityFixture {
            fourcc: *b"YUYV",
            width: 2,
            height: 1,
            stride: 4,
            current_payload: Vec::new(),
            frames,
        };
        TrackedStream::new(fixture, role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(node)
    };

    // 1a. Warm IR probe with 5 flush frames, 1 zero-delta seed (seq 6), then
    // deltas [100ms, 60ms, 60ms, 60ms, 60ms]: cumulative rates are 10.00,
    // 12.50, 13.64, 14.29 (all below the 15 fps * 96% = 14.40 fps floor) and
    // 14.71 fps (PASS at seq 11). Only seq 11 may be reused.
    let mut ir = make_delta_stream(vec![
        66_667, 66_667, 66_667, 66_667, 66_667, // 5 flush (seqs 1..=5)
        66_667, // seed (seq 6)
        100_000, // delta 1 -> 10.00 fps (FAIL, seq 7)
        60_000,  // delta 2 -> 12.50 fps (FAIL, seq 8)
        60_000,  // delta 3 -> 13.64 fps (FAIL, seq 9)
        60_000,  // delta 4 -> 14.29 fps (FAIL, seq 10)
        60_000,  // delta 5 -> 14.71 fps (PASS, seq 11)
        66_667, 66_667, 66_667, 66_667, 66_667,
    ]);
    ir.enable_probe_retention(IR_BURST, 1);
    let ready = std::sync::atomic::AtomicUsize::new(1);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    drain_until_both_ready_with_hook(&mut ir, &ready, &cancelled, &mut 0, None, true, &mut |_| {})
        .expect("overall 14.71 fps warm probe passes");
    let retained = ir.take_retained_probe_frames(std::time::Instant::now());
    let seqs: Vec<u32> = retained.iter().map(|f| f.sequence.raw()).collect();
    assert_eq!(
        seqs,
        vec![11],
        "only the contiguous suffix passing the per-frame IR floor (14.40 fps) may be reused"
    );
    assert!(retained
        .iter()
        .all(|f| f.rate_evidence.window_count() > 0 && f.rate_evidence.meets_floor()));

    // 1b. Deltas [100ms (10.00 FAIL), 40ms (14.29 FAIL), 60ms (15.00 PASS),
    // 60ms (15.38 PASS), 60ms (15.63 PASS)] keep the 3-frame passing suffix [9, 10, 11].
    let mut ir_suffix = make_delta_stream(vec![
        66_667, 66_667, 66_667, 66_667, 66_667, // 5 flush (seqs 1..=5)
        66_667, // seed (seq 6)
        100_000, // delta 1 -> 10.00 fps (FAIL, seq 7)
        40_000,  // delta 2 -> 14.29 fps (FAIL, seq 8)
        60_000,  // delta 3 -> 15.00 fps (PASS, seq 9)
        60_000,  // delta 4 -> 15.38 fps (PASS, seq 10)
        60_000,  // delta 5 -> 15.63 fps (PASS, seq 11)
        66_667, 66_667,
    ]);
    ir_suffix.enable_probe_retention(IR_BURST, 1);
    let ready_suffix = std::sync::atomic::AtomicUsize::new(1);
    drain_until_both_ready_with_hook(
        &mut ir_suffix,
        &ready_suffix,
        &cancelled,
        &mut 0,
        None,
        true,
        &mut |_| {},
    )
    .expect("overall 15.63 fps warm probe passes");
    let suffix_retained = ir_suffix.take_retained_probe_frames(std::time::Instant::now());
    let suffix_seqs: Vec<u32> = suffix_retained.iter().map(|f| f.sequence.raw()).collect();
    assert_eq!(suffix_seqs, vec![9, 10, 11]);
    assert!(suffix_retained
        .iter()
        .all(|f| f.rate_evidence.window_count() > 0 && f.rate_evidence.meets_floor()));

    // 2. Driver-marked corruption taints the fill: subsequent sound frames may
    // still establish rate evidence (enough to roll past the corrupt gap and
    // pass the floor), but must not repopulate the retained ring.
    let mut ir_corrupt = raw_yuyv_stream(contracts::StreamRole::Ir, node, 60, 66_667);
    ir_corrupt.enable_probe_retention(IR_BURST, 1);
    for _ in 0..3 {
        ir_corrupt
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    ir_corrupt
        .stream_mut()
        .unwrap()
        .frames
        .front_mut()
        .unwrap()
        .1
        .flags |= v4l::buffer::Flags::ERROR;
    ir_corrupt
        .next_discarded_tracking_parks_inner(&mut 0, true)
        .unwrap();
    assert!(ir_corrupt.retained_probe_timestamps().is_empty());
    for _ in 0..32 {
        ir_corrupt
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    assert!(
        ir_corrupt.current_window_meets_floor(),
        "sound frames after corruption still establish rate evidence"
    );
    assert!(
        ir_corrupt.retained_probe_timestamps().is_empty(),
        "corruption must keep retention disabled for the remainder of the fill"
    );
    assert!(
        ir_corrupt
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty(),
        "Sample 1 must capture fresh after driver-marked corruption during the fill"
    );

    rate_amortization::test_support::force_completion(key, None);
}

#[test]
fn retained_ir_frames_recheck_live_privacy_boundary_before_delivery() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-privacy-boundary";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));

    // Helper: produce 10 valid retained frames (full IR_BURST) from a software
    // fixture so zero fresh dequeues would occur if privacy were not rechecked.
    let mut donor = raw_yuyv_stream(contracts::StreamRole::Ir, node, 40, 66_667);
    donor.enable_probe_retention(IR_BURST, 1);
    for _ in 0..(1 + IR_BURST) {
        donor
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .unwrap();
    }
    let donor_frames = donor.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(donor_frames.len(), IR_BURST);

    // Test both pre-delivery (call 1) and post-delivery (call 2) privacy
    // transitions while consuming a full 10-frame retained IR burst.
    for fail_at in [1usize, 2usize] {
        let format = fake_format(b"YUYV");
        let (mut state, calls) = FakeCameraState::new(format);
        state.fail_dequeue_boundary_at = Some(fail_at);
        let cam_stream = CameraStateStream::open(state, node, &(), &format)
            .expect("stream opens before simulated privacy transition");
        let mut tracked =
            TrackedStream::new(cam_stream, role_config(contracts::StreamRole::Ir))
                .with_rate_amortization(node);
        for step in 0..=5i64 {
            tracked
                .rate_window
                .observe_success(1_000_000 + step * 66_667)
                .unwrap();
        }
        tracked.probe_retention = ProbeRetention::Enabled {
            capacity: IR_BURST,
            min_sound_observation: 1,
            frames: donor_frames
                .iter()
                .map(|f| RetainedFrame {
                    payload: f.payload.clone(),
                    from_drain: false,
                    sound_observation: f.sound_observation,
                    facts: f.facts.clone(),
                    sequence: f.sequence,
                    timestamp: f.timestamp,
                    observed_at: std::time::Instant::now(),
                    rate_evidence: f.rate_evidence,
                })
                .collect(),
            epoch: tracked.retention_epoch,
            tainted_by_corruption: false,
        };

        let mut retained = tracked.take_retained_probe_frames(std::time::Instant::now());
        assert_eq!(retained.len(), IR_BURST);
        let result: std::io::Result<()> = (|| {
            let popped = tracked.pop_retained_probe_frame(&mut retained, false)?;
            assert!(popped.is_some());
            tracked.check_dequeue_boundary()?;
            Ok(())
        })();
        let err = result.expect_err("live privacy transition must refuse retained IR delivery");
        assert!(
            err.to_string().contains("privacy boundary failure"),
            "fail_at={fail_at}: {err}"
        );
        assert!(
            tracked.stream_mut().unwrap().take_privacy_refusal(),
            "fail_at={fail_at}: privacy_refused must be recorded so capture_with_stats runs teardown"
        );
        assert!(
            tracked.retained_probe_timestamps().is_empty(),
            "fail_at={fail_at}: remaining retained frames must be cleared on refusal"
        );
        if fail_at == 1 {
            assert!(
                retained.is_empty(),
                "pre-delivery refusal must clear the local retained queue"
            );
        }
        let log = calls.borrow();
        assert!(
            log.contains(&"privacy_refusal"),
            "fail_at={fail_at}: require_dequeue_boundary must run: {log:?}"
        );
        assert!(
            !log.contains(&"dequeue"),
            "fail_at={fail_at}: refused retained delivery must not fall through to fresh dequeue: {log:?}"
        );
    }

    rate_amortization::test_support::force_completion(key, None);
}

struct ParkedRawPayloadFixture {
    inner: RawPayloadContinuityFixture,
    park_on_calls: std::collections::VecDeque<usize>,
    park_on_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    corrupt_on_calls: std::collections::VecDeque<usize>,
    slow_delta_when: Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, i64)>,
    last_micros: i64,
    default_interval_us: i64,
    calls: usize,
    wait_for_peer_on_call: Option<(usize, std::sync::Arc<std::sync::atomic::AtomicUsize>, usize)>,
    notify_count: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    on_sound_call: Option<Box<dyn FnMut(usize) + Send>>,
}

impl ParkedRawPayloadFixture {
    fn new(inner: RawPayloadContinuityFixture) -> Self {
        let default_interval_us = if inner.frames.len() >= 2 {
            let t0 = inner.frames[0].1.timestamp;
            let t1 = inner.frames[1].1.timestamp;
            (t1.sec * 1_000_000 + t1.usec) - (t0.sec * 1_000_000 + t0.usec)
        } else {
            66_667
        };
        Self {
            inner,
            park_on_calls: std::collections::VecDeque::new(),
            park_on_flag: None,
            corrupt_on_calls: std::collections::VecDeque::new(),
            slow_delta_when: None,
            last_micros: 1_000_000,
            default_interval_us,
            calls: 0,
            wait_for_peer_on_call: None,
            notify_count: None,
            on_sound_call: None,
        }
    }
}

impl ValidatedStream for ParkedRawPayloadFixture {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        self.calls += 1;
        if let Some((on_call, counter, target)) = &self.wait_for_peer_on_call {
            if self.calls == *on_call {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while counter.load(std::sync::atomic::Ordering::Acquire) < *target
                    && std::time::Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
            }
        }
        if self.park_on_calls.front().copied() == Some(self.calls) {
            self.park_on_calls.pop_front();
            return Err(ValidatedDequeueError::Io(
                mmap_capture::parked_error_for_test(),
            ));
        }
        if let Some(flag) = &self.park_on_flag {
            if flag.swap(false, std::sync::atomic::Ordering::AcqRel) {
                return Err(ValidatedDequeueError::Io(
                    mmap_capture::parked_error_for_test(),
                ));
            }
        }
        if let Some((slow_flag, slow_us)) = &self.slow_delta_when {
            let step = if slow_flag.load(std::sync::atomic::Ordering::Acquire) {
                *slow_us
            } else {
                self.default_interval_us
            };
            self.last_micros += step;
            if let Some((_, meta)) = self.inner.frames.front_mut() {
                meta.timestamp = v4l::timestamp::Timestamp::new(
                    self.last_micros / 1_000_000,
                    self.last_micros % 1_000_000,
                );
            }
        }
        if self.corrupt_on_calls.front().copied() == Some(self.calls) {
            self.corrupt_on_calls.pop_front();
            if let Some((_, meta)) = self.inner.frames.front_mut() {
                meta.flags |= v4l::buffer::Flags::ERROR;
            }
        }
        let res = self.inner.next_validated();
        if res.is_ok() {
            if let Some(callback) = self.on_sound_call.as_mut() {
                callback(self.calls);
            }
            if let Some(counter) = &self.notify_count {
                counter.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
        }
        res
    }
}

fn raw_yuyv_fixture(count: u32, interval_us: i64) -> RawPayloadContinuityFixture {
    RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, count, interval_us, |seq| {
        let y = (seq % 200) as u8;
        vec![y, 128, y.wrapping_add(1), 128]
    })
}

#[test]
fn probe_retention_clean_pass2_after_ir_park_retains_pass2_frames_and_preserves_telemetry() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");

    // (a) Cold full-window pair matching 04f2:b6bf (7.45 fps RGB, 14.91 fps IR,
    // IR parks 1 buffer on Pass 1, Pass 2 runs cleanly).
    let cold_node = "/dev/video-probe-pass2-cold";
    let cold_rgb_key = rate_amortization::Key::new(cold_node, contracts::StreamRole::Rgb);
    let cold_ir_key = rate_amortization::Key::new(cold_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(cold_rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(cold_ir_key.clone(), None);

    let rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 134_130));
    let mut ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 67_065));
    ir_fixture.park_on_calls.push_back(1);
    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(cold_node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(cold_node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    start_rgb_before_ir(cold_node, &mut rgb, &ir, &no_progress()).expect("RGB priming succeeds");
    let mut rgb_phases = Vec::new();
    let mut ir_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |phase| rgb_phases.push(phase),
        &mut |phase| ir_phases.push(phase),
    )
    .expect("cold Pass 2 after IR park succeeds");

    assert_eq!(rgb.parked_startup_buffers(), 0);
    assert_eq!(ir.parked_startup_buffers(), 1);
    assert_eq!(recorded_parked_startup_buffers(&rgb), None);
    assert_eq!(recorded_parked_startup_buffers(&ir), Some(1));

    // IR Pass 1 ran 1 StartupFlush (park + 1 sound frame, plus any Pass 1
    // trailing PostFlushRetaining dequeues under scheduling skew), then Pass 2
    // ran a fresh contiguous 5-frame StartupFlush before Pass 2's >= 31
    // PostFlushRetaining frames (wiping any Pass 1 metadata).
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);
    let total_flushes = ir_phases
        .iter()
        .filter(|&&p| p == DequeuePhase::StartupFlush)
        .count();
    assert_eq!(
        total_flushes,
        1 + ir_flush,
        "IR must run 1 Pass 1 flush + {ir_flush} Pass 2 flushes: {ir_phases:?}"
    );
    let last_flush = ir_phases
        .iter()
        .rposition(|&p| p == DequeuePhase::StartupFlush)
        .expect("IR emitted Pass 2 StartupFlush phases");
    assert!(
        last_flush + 1 >= ir_flush
            && ir_phases[last_flush + 1 - ir_flush..=last_flush]
                .iter()
                .all(|&p| p == DequeuePhase::StartupFlush),
        "Pass 2 must execute a contiguous {ir_flush}-frame StartupFlush run"
    );
    assert!(
        ir_phases[last_flush + 1..].len() >= 31
            && ir_phases[last_flush + 1..]
                .iter()
                .all(|&p| p == DequeuePhase::PostFlushRetaining),
        "Pass 2 must follow its flush with >= 31 PostFlushRetaining frames"
    );

    let rgb_retained = rgb.take_retained_probe_frames(std::time::Instant::now());
    let ir_retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(
        rgb_retained.len(),
        RGB_BURST,
        "clean cold Pass 2 must retain a full RGB burst"
    );
    assert_eq!(
        ir_retained.len(),
        IR_BURST,
        "clean cold Pass 2 must retain a full IR burst"
    );
    // Every retained IR frame must be strictly past Pass 1's single sound frame
    // plus Pass 2's 5-frame startup flush plus Pass 2's zero-delta seed (> 7).
    assert!(
        ir_retained.iter().all(|f| f.sequence.raw() >= 8),
        "IR retained frames must come strictly from Pass 2 post-flush measured window: {:?}",
        ir_retained
            .iter()
            .map(|f| f.sequence.raw())
            .collect::<Vec<_>>()
    );
    // Every retained RGB frame must be strictly post-AE-warmup (>= 8) and
    // contiguous at the live tail of Pass 2.
    assert!(
        rgb_retained.iter().all(|f| f.sequence.raw() >= 8),
        "RGB retained frames must be strictly post-AE-warmup: {:?}",
        rgb_retained
            .iter()
            .map(|f| f.sequence.raw())
            .collect::<Vec<_>>()
    );
    for pair in rgb_retained.iter().collect::<Vec<_>>().windows(2) {
        assert_eq!(pair[1].sequence.raw(), pair[0].sequence.raw() + 1);
    }
    for pair in ir_retained.iter().collect::<Vec<_>>().windows(2) {
        assert_eq!(pair[1].sequence.raw(), pair[0].sequence.raw() + 1);
    }

    // (b) Warm continuity-probe pair matching 04f2:b6bf Operation 4:
    // RGB priming (1 sound) + Pass 1 (RGB observes 2 sound frames while IR parks 1
    // and observes 1 sound frame) + Pass 2 (5-delta probe on both).
    let warm_node = "/dev/video-probe-pass2-warm";
    let warm_rgb_key = rate_amortization::Key::new(warm_node, contracts::StreamRole::Rgb);
    let warm_ir_key = rate_amortization::Key::new(warm_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(
        warm_rgb_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion(
        warm_ir_key.clone(),
        Some(std::time::Instant::now()),
    );

    let rgb_pass1_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut warm_rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 134_130));
    warm_rgb_fixture.notify_count = Some(std::sync::Arc::clone(&rgb_pass1_count));
    let mut warm_ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 67_065));
    warm_ir_fixture.park_on_calls.push_back(1);
    // Hold IR's Pass 1 park until RGB has observed priming (1) + 2 Pass 1 frames = 3,
    // matching 04f2:b6bf Op 4 where RGB reaches 9+ total sound observations by the
    // end of Pass 2's 5-delta probe.
    warm_ir_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&rgb_pass1_count), 3));

    let mut warm_rgb = TrackedStream::new(warm_rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(warm_node);
    let mut warm_ir = TrackedStream::new(warm_ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(warm_node);
    warm_rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    warm_ir.enable_probe_retention(IR_BURST, 1);

    start_rgb_before_ir(warm_node, &mut warm_rgb, &warm_ir, &no_progress())
        .expect("warm RGB priming succeeds");
    establish_concurrent_rate(&mut warm_rgb, &mut warm_ir)
        .expect("warm Pass 2 after IR park succeeds");

    assert_eq!(warm_rgb.parked_startup_buffers(), 0);
    assert_eq!(warm_ir.parked_startup_buffers(), 1);
    assert_eq!(recorded_parked_startup_buffers(&warm_ir), Some(1));

    let warm_rgb_retained = warm_rgb.take_retained_probe_frames(std::time::Instant::now());
    let warm_ir_retained = warm_ir.take_retained_probe_frames(std::time::Instant::now());
    assert!(
        (2..=RGB_BURST).contains(&warm_rgb_retained.len()),
        "warm Pass 2 must retain post-AE RGB frames (>= 2): got {}",
        warm_rgb_retained.len()
    );
    assert!(
        (5..=IR_BURST).contains(&warm_ir_retained.len()),
        "warm Pass 2 must retain post-flush IR probe frames (>= 5): got {}",
        warm_ir_retained.len()
    );
    assert!(warm_rgb_retained.iter().all(|f| f.sequence.raw() >= 8));
    assert!(warm_ir_retained.iter().all(|f| f.sequence.raw() >= 8));

    rate_amortization::test_support::force_completion(cold_rgb_key, None);
    rate_amortization::test_support::force_completion(cold_ir_key, None);
    rate_amortization::test_support::force_completion(warm_rgb_key, None);
    rate_amortization::test_support::force_completion(warm_ir_key, None);
}

#[test]
fn probe_retention_clean_pass1_after_rgb_priming_park_retains_frames_and_preserves_telemetry() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let node = "/dev/video-probe-primed-park";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(ir_key.clone(), None);

    let mut rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    rgb_fixture.park_on_calls.push_back(1);
    let ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    start_rgb_before_ir(node, &mut rgb, &ir, &no_progress())
        .expect("RGB priming absorbs 1 startup park");
    establish_concurrent_rate(&mut rgb, &mut ir)
        .expect("clean Pass 1 after RGB priming park succeeds");

    assert_eq!(rgb.parked_startup_buffers(), 1);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert_eq!(recorded_parked_startup_buffers(&rgb), Some(1));
    assert_eq!(recorded_parked_startup_buffers(&ir), None);

    let rgb_retained = rgb.take_retained_probe_frames(std::time::Instant::now());
    let ir_retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(rgb_retained.len(), RGB_BURST);
    assert_eq!(ir_retained.len(), IR_BURST);
    assert!(rgb_retained.iter().all(|f| f.sequence.raw() >= 8));
    assert!(ir_retained.iter().all(|f| f.sequence.raw() >= 7));

    // A corrupt frame during RGB priming (with retention already enabled) keeps
    // `tainted_by_corruption` sticky through a clean Pass 1.
    let corrupt_node = "/dev/video-probe-primed-corrupt";
    let corrupt_rgb_key = rate_amortization::Key::new(corrupt_node, contracts::StreamRole::Rgb);
    let corrupt_ir_key = rate_amortization::Key::new(corrupt_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(corrupt_rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(corrupt_ir_key.clone(), None);
    let mut priming_corrupt_rgb_fixture =
        ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    priming_corrupt_rgb_fixture.corrupt_on_calls.push_back(1);
    let priming_corrupt_ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    let mut priming_rgb = TrackedStream::new(
        priming_corrupt_rgb_fixture,
        role_config(contracts::StreamRole::Rgb),
    )
    .with_rate_amortization(corrupt_node);
    let mut priming_ir = TrackedStream::new(
        priming_corrupt_ir_fixture,
        role_config(contracts::StreamRole::Ir),
    )
    .with_rate_amortization(corrupt_node);
    priming_rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    priming_ir.enable_probe_retention(IR_BURST, 1);
    start_rgb_before_ir(corrupt_node, &mut priming_rgb, &priming_ir, &no_progress())
        .expect("RGB priming tolerates corrupt frame before sound frame");
    establish_concurrent_rate(&mut priming_rgb, &mut priming_ir)
        .expect("Pass 1 succeeds after priming corruption");
    assert!(
        priming_rgb
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty(),
        "priming corruption must leave tainted_by_corruption sticky through Pass 1"
    );
    assert_eq!(
        priming_ir
            .take_retained_probe_frames(std::time::Instant::now())
            .len(),
        IR_BURST,
        "clean IR peer must still retain frames when only RGB saw priming corruption"
    );

    rate_amortization::test_support::force_completion(corrupt_rgb_key, None);
    rate_amortization::test_support::force_completion(corrupt_ir_key, None);
    rate_amortization::test_support::force_completion(rgb_key, None);
    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn probe_retention_pass2_park_pass1_corrupt_and_pass2_floor_miss_still_clear_retained_frames() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");

    // (a) Second park deterministically injected inside Pass 2 fails closed and
    // clears retained frames on both streams.
    let park2_node = "/dev/video-probe-pass2-park-fail";
    let park2_rgb_key = rate_amortization::Key::new(park2_node, contracts::StreamRole::Rgb);
    let park2_ir_key = rate_amortization::Key::new(park2_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(park2_rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(park2_ir_key.clone(), None);

    let pass2_park_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    let mut ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    // Call 1 parks in Pass 1; the 2nd StartupFlush callback (guaranteed Pass 2
    // flush #1) arms `pass2_park_flag` so the next IR dequeue parks inside Pass 2.
    ir_fixture.park_on_calls.push_back(1);
    ir_fixture.park_on_flag = Some(std::sync::Arc::clone(&pass2_park_flag));
    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(park2_node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(park2_node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut ir_flush_callbacks = 0usize;
    let res = establish_concurrent_rate_with_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |phase| {
            if phase == DequeuePhase::StartupFlush {
                ir_flush_callbacks += 1;
                if ir_flush_callbacks == 2 {
                    pass2_park_flag.store(true, std::sync::atomic::Ordering::Release);
                }
            }
        },
    );
    assert!(res.is_err(), "a parked buffer during Pass 2 must fail closed");
    assert!(
        ir_flush_callbacks >= 2,
        "second park must have been injected inside Pass 2 (got {ir_flush_callbacks} flushes)"
    );
    assert_eq!(rgb.parked_startup_buffers(), 0);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert!(rgb.retained_probe_timestamps().is_empty());
    assert!(ir.retained_probe_timestamps().is_empty());
    assert!(rgb
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
    assert!(ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

    // (b) Corrupt frame on RGB during Pass 1 stays sticky across a clean Pass 2
    // while the clean IR peer still retains its Pass 2 frames.
    let corrupt_node = "/dev/video-probe-pass1-corrupt";
    let corrupt_rgb_key = rate_amortization::Key::new(corrupt_node, contracts::StreamRole::Rgb);
    let corrupt_ir_key = rate_amortization::Key::new(corrupt_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(corrupt_rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(corrupt_ir_key.clone(), None);

    let rgb_pass1_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut corrupt_rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    corrupt_rgb_fixture.corrupt_on_calls.push_back(1);
    corrupt_rgb_fixture.notify_count = Some(std::sync::Arc::clone(&rgb_pass1_seen));
    let mut corrupt_ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    corrupt_ir_fixture.park_on_calls.push_back(1);
    // Ensure RGB observes its corrupt frame (call 1) and 1 sound frame (call 2)
    // in Pass 1 before IR triggers Pass 1 exit.
    corrupt_ir_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&rgb_pass1_seen), 1));
    let mut corrupt_rgb =
        TrackedStream::new(corrupt_rgb_fixture, role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(corrupt_node);
    let mut corrupt_ir =
        TrackedStream::new(corrupt_ir_fixture, role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(corrupt_node);
    corrupt_rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    corrupt_ir.enable_probe_retention(IR_BURST, 1);

    establish_concurrent_rate(&mut corrupt_rgb, &mut corrupt_ir)
        .expect("clean Pass 2 succeeds despite Pass 1 corruption");
    assert_eq!(corrupt_ir.parked_startup_buffers(), 1);
    assert!(
        corrupt_rgb.retained_probe_timestamps().is_empty(),
        "tainted_by_corruption from Pass 1 must remain sticky through Pass 2"
    );
    assert!(
        corrupt_rgb
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty(),
        "corrupted stream must yield zero retained frames after Pass 2"
    );
    assert_eq!(
        corrupt_ir
            .take_retained_probe_frames(std::time::Instant::now())
            .len(),
        IR_BURST,
        "clean IR peer must still retain Pass 2 frames"
    );

    // (c) Pass 2 trailing-drain floor miss clears retained timestamps before
    // returning Ok: IR deterministically admits ProbeAdmitted in Pass 2 (after
    // 1 seed + 5 fast deltas), then switches to 250_000 us slow trailing frames
    // while RGB finishes its cold 30-delta Pass 2 window.
    let slow_node = "/dev/video-probe-pass2-floor-miss";
    let slow_rgb_key = rate_amortization::Key::new(slow_node, contracts::StreamRole::Rgb);
    let slow_ir_key = rate_amortization::Key::new(slow_node, contracts::StreamRole::Ir);
    rate_amortization::test_support::force_completion(slow_rgb_key.clone(), None);
    rate_amortization::test_support::force_completion(
        slow_ir_key.clone(),
        Some(std::time::Instant::now()),
    );

    let use_slow_deltas = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slow_trailing_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ir_pass1_sound = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut slow_rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 134_130));
    // Hold RGB's first Pass 1 dequeue until IR has parked (call 1), completed
    // its Pass 1 StartupFlush frame (sound #1, setting pair_parked and
    // ready_count=1), and entered Pass 1's trailing loop (sound #2). RGB then
    // observes pair_parked=true and ready_count=1 on its very first Pass 1
    // PostFlushRetaining callback, bringing ready_count to 2 and exiting
    // Pass 1 after exactly one PostFlushRetaining callback.
    slow_rgb_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&ir_pass1_sound), 2));
    let mut slow_ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    slow_ir_fixture.park_on_calls.push_back(1);
    slow_ir_fixture.notify_count = Some(std::sync::Arc::clone(&ir_pass1_sound));
    slow_ir_fixture.slow_delta_when = Some((std::sync::Arc::clone(&use_slow_deltas), 250_000));

    let mut slow_rgb = TrackedStream::new(slow_rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(slow_node);
    let mut slow_ir = TrackedStream::new(slow_ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(slow_node);
    slow_rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    slow_ir.enable_probe_retention(IR_BURST, 1);

    let ir_sound_for_rgb = std::sync::Arc::clone(&ir_pass1_sound);
    let slow_seen_for_rgb = std::sync::Arc::clone(&slow_trailing_seen);
    let mut rgb_post_flush = 0usize;
    let mut rgb_waited_in_pass2 = false;
    let mut ir_flushes = 0usize;
    let mut ir_pass2_post_flush = 0usize;
    let slow_flag_for_ir = std::sync::Arc::clone(&use_slow_deltas);
    let slow_seen_for_ir = std::sync::Arc::clone(&slow_trailing_seen);
    establish_concurrent_rate_with_hooks(
        &mut slow_rgb,
        &mut slow_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |phase| {
            if matches!(phase, DequeuePhase::PostFlushRetaining) {
                rgb_post_flush += 1;
                if rgb_post_flush == 1 {
                    assert!(
                        ir_sound_for_rgb.load(std::sync::atomic::Ordering::Acquire) >= 2,
                        "test precondition: Pass 1 handshake timed out before IR reached trailing drain"
                    );
                } else if rgb_post_flush == 2 {
                    // Because RGB has zero startup flushes and exits Pass 1
                    // after exactly 1 PostFlushRetaining callback (handshake
                    // via ir_pass1_sound >= 2), callback #2 is unconditionally
                    // RGB's first Pass 2 frame, well before its cold 30-delta
                    // window can finish. Hold here even if RGB wins the Pass 2
                    // scheduling race against IR's StartupFlush.
                    rgb_waited_in_pass2 = true;
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    while slow_seen_for_rgb.load(std::sync::atomic::Ordering::Acquire) < 3
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::yield_now();
                    }
                    assert!(
                        slow_seen_for_rgb.load(std::sync::atomic::Ordering::Acquire) >= 3,
                        "IR never completed 3 slow Pass 2 trailing-drain dequeues before deadline"
                    );
                }
            }
        },
        &mut |phase| match phase {
            DequeuePhase::StartupFlush => {
                ir_flushes += 1;
            }
            DequeuePhase::PostFlushRetaining => {
                if ir_flushes > rate_gate::startup_flush(contracts::StreamRole::Ir) {
                    ir_pass2_post_flush += 1;
                    // After 1 seed + 5 fast deltas = 6 Pass 2 post-flush frames,
                    // IR has admitted ProbeAdmitted and buffered retained frames;
                    // switch subsequent trailing frames to 250_000 us (4 fps).
                    if ir_pass2_post_flush == 6 {
                        slow_flag_for_ir.store(true, std::sync::atomic::Ordering::Release);
                    } else if ir_pass2_post_flush > 6 {
                        slow_seen_for_ir.fetch_add(1, std::sync::atomic::Ordering::Release);
                    }
                }
            }
        },
    )
    .expect("Pass 2 succeeds after IR admits and RGB finishes");
    assert!(
        rgb_waited_in_pass2,
        "test precondition: RGB must have synchronized with IR's slow Pass 2 drain"
    );
    assert!(
        matches!(
            &slow_ir.rate_evidence,
            Some(irlume_common::diagnostics::TraceEventKind::RateEvidence {
                decision: irlume_common::diagnostics::RateEvidenceDecision::ProbeAdmitted,
                ..
            })
        ),
        "test precondition: IR must have admitted ProbeAdmitted in Pass 2 before slowing: {:?}",
        slow_ir.rate_evidence
    );
    assert!(
        !slow_ir.current_window_meets_floor(),
        "test precondition: IR trailing drain must drop its window below floor"
    );
    assert!(
        slow_ir.retained_probe_timestamps().is_empty(),
        "below-floor Pass 2 trailing drain must clear retained IR timestamps before return"
    );
    assert!(slow_ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

    rate_amortization::test_support::force_completion(park2_rgb_key, None);
    rate_amortization::test_support::force_completion(park2_ir_key, None);
    rate_amortization::test_support::force_completion(corrupt_rgb_key, None);
    rate_amortization::test_support::force_completion(corrupt_ir_key, None);
    rate_amortization::test_support::force_completion(slow_rgb_key, None);
    rate_amortization::test_support::force_completion(slow_ir_key, None);
}

#[test]
fn pass2_startup_flush_count_credits_only_clean_peer_observations() {
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);
    assert_eq!(ir_flush, 5);
    let snap = |sound_observations, observations, sequence_span_sum| Pass1StreamSnapshot {
        sound_observations,
        observations,
        sequence_span_sum,
        recovery_epoch_pending: false,
        tainted_by_corruption: false,
    };

    // Clean IR peer on a fresh stream (start_obs = 0) credits Pass 1 sound frames.
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(0, 0, 0), 0, 0),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(2, 2, 1), 0, 0),
        3
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(5, 5, 4), 0, 0),
        0
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(12, 12, 11), 0, 0),
        0
    );

    // Clean IR peer that already had observations before Pass 1 (start_obs > 0)
    // expects delta_seq_span == pass1_sound.
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(1, 1, 0), snap(4, 4, 3), 0, 0),
        2
    );

    // Any own park, primed park, pre/post pending recovery, pre/post corruption
    // taint, corrupt dequeue, sequence gap, or inverted snapshot keeps the full
    // flush fail-closed.
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(5, 5, 4), 1, 0),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(5, 5, 4), 0, 1),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(
            ir_flush,
            Pass1StreamSnapshot {
                recovery_epoch_pending: true,
                ..snap(2, 2, 1)
            },
            snap(7, 7, 6),
            0,
            0,
        ),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(
            ir_flush,
            snap(0, 0, 0),
            Pass1StreamSnapshot {
                recovery_epoch_pending: true,
                ..snap(5, 5, 4)
            },
            0,
            0,
        ),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(
            ir_flush,
            Pass1StreamSnapshot {
                tainted_by_corruption: true,
                ..snap(0, 0, 0)
            },
            snap(5, 5, 4),
            0,
            0,
        ),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(
            ir_flush,
            snap(0, 0, 0),
            Pass1StreamSnapshot {
                tainted_by_corruption: true,
                ..snap(5, 5, 4)
            },
            0,
            0,
        ),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(5, 6, 4), 0, 0),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(0, 0, 0), snap(5, 5, 5), 0, 0),
        5
    );
    assert_eq!(
        pass2_startup_flush_count(ir_flush, snap(5, 5, 4), snap(2, 2, 1), 0, 0),
        5
    );

    // RGB role (required_flush == 0) always returns 0.
    assert_eq!(
        pass2_startup_flush_count(
            rate_gate::startup_flush(contracts::StreamRole::Rgb),
            snap(0, 0, 0),
            snap(0, 0, 0),
            1,
            0,
        ),
        0
    );
}

#[test]
fn pass2_skips_duplicate_ir_flush_when_only_rgb_parked_after_ir_flushed_cleanly() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);

    // Warm pair: RGB parks on call 1 after IR has already completed all 5 clean
    // STREAMON startup flushes during Pass 1 (the Logitech BRIO startup shape).
    let node = "/dev/video-probe-pass2-skip-ir-flush";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let now = std::time::Instant::now();
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(now));
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(now));

    let ir_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 33_333));
    rgb_fixture.park_on_calls.push_back(1);
    rgb_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&ir_seen), ir_flush));
    let mut ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 33_333));
    ir_fixture.notify_count = Some(std::sync::Arc::clone(&ir_seen));

    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut ir_events: Vec<(Option<DequeuePhase>, u64)> = Vec::new();
    let mut rgb_resets = 0usize;
    establish_concurrent_rate_with_obs_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |phase, _| {
            if phase.is_none() {
                rgb_resets += 1;
            }
            None
        },
        &mut |phase, sound_obs| {
            ir_events.push((phase, sound_obs));
            None
        },
    )
    .expect("warm Pass 2 after RGB park succeeds without duplicate IR flush");

    assert_eq!(rgb.parked_startup_buffers(), 1);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert_eq!(recorded_parked_startup_buffers(&rgb), Some(1));
    assert_eq!(recorded_parked_startup_buffers(&ir), None);
    assert_eq!(rgb_resets, 1, "Pass 1 -> Pass 2 boundary must fire once");

    let reset_idx = ir_events
        .iter()
        .position(|(phase, _)| phase.is_none())
        .expect("IR must observe Pass 1 -> Pass 2 metadata reset boundary");
    let pass1_flushes = ir_events[..reset_idx]
        .iter()
        .filter(|(phase, _)| *phase == Some(DequeuePhase::StartupFlush))
        .count();
    let pass2_flushes = ir_events[reset_idx + 1..]
        .iter()
        .filter(|(phase, _)| *phase == Some(DequeuePhase::StartupFlush))
        .count();
    assert_eq!(pass1_flushes, ir_flush);
    assert_eq!(
        pass2_flushes, 0,
        "clean IR peer that finished its {ir_flush}-frame flush in Pass 1 must not flush again in Pass 2: {ir_events:?}"
    );
    assert!(
        ir_events[reset_idx + 1..]
            .iter()
            .all(|(phase, _)| *phase == Some(DequeuePhase::PostFlushRetaining)),
        "Pass 2 on clean IR peer must move directly to PostFlushRetaining after boundary reset"
    );

    let pass1_end_sound = ir_events[reset_idx].1;
    let ir_retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert!(
        (5..=IR_BURST).contains(&ir_retained.len()),
        "clean IR Pass 2 must retain its validated probe frames (got {})",
        ir_retained.len()
    );
    assert!(
        ir_retained
            .iter()
            .all(|frame| frame.sound_observation > pass1_end_sound),
        "retained IR frames must come strictly from Pass 2, never Pass 1"
    );

    rate_amortization::test_support::force_completion(rgb_key, None);
    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn pass2_completes_exact_remaining_ir_flush_after_partial_pass1() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);

    let node = "/dev/video-probe-pass2-partial-ir-flush";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let now = std::time::Instant::now();
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(now));
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(now));

    let ir_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rgb_pass1_ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    rgb_fixture.park_on_calls.push_back(1);
    // Allow RGB to park as soon as IR has observed 2 frames (< 5), and hold IR
    // on its 2nd StartupFlush callback until RGB enters its Pass 1 trailing
    // drain (`PostFlushRetaining`, strictly after RGB has incremented
    // `ready_count` to 1). Because IR observes `ready_count >= 1` via the
    // Acquire load on `rgb_pass1_ready`, IR increments `ready_count` to 2 and
    // exits Pass 1 with `pass1_sound == 2` deterministically.
    rgb_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&ir_seen), 2));
    let mut ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 66_667));
    ir_fixture.notify_count = Some(std::sync::Arc::clone(&ir_seen));

    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut ir_events: Vec<(Option<DequeuePhase>, u64)> = Vec::new();
    let rgb_ready_flag = std::sync::Arc::clone(&rgb_pass1_ready);
    let mut rgb_saw_boundary = false;
    establish_concurrent_rate_with_obs_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |phase, sound_obs| {
            if phase.is_none() {
                rgb_saw_boundary = true;
            } else if !rgb_saw_boundary
                && phase == Some(DequeuePhase::PostFlushRetaining)
                && sound_obs >= 2
            {
                rgb_ready_flag.store(true, std::sync::atomic::Ordering::Release);
                // Pace Pass 1 trailing drain so RGB cannot exhaust its drain
                // budget before IR wakes and increments `ready_count` to 2.
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            None
        },
        &mut |phase, sound_obs| {
            ir_events.push((phase, sound_obs));
            if phase == Some(DequeuePhase::StartupFlush) && sound_obs == 2 {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !rgb_pass1_ready.load(std::sync::atomic::Ordering::Acquire)
                    && std::time::Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
            }
            None
        },
    )
    .expect("Pass 2 completes remaining IR flush and succeeds");

    let reset_idx = ir_events
        .iter()
        .position(|(phase, _)| phase.is_none())
        .expect("IR must observe Pass 1 -> Pass 2 boundary");
    let pass1_sound = ir_events[reset_idx].1;
    assert_eq!(
        pass1_sound, 2,
        "partial Pass 1 handshake must stop IR at exactly 2 clean Pass 1 frames"
    );
    let pass2_flushes = ir_events[reset_idx + 1..]
        .iter()
        .filter(|(phase, _)| *phase == Some(DequeuePhase::StartupFlush))
        .count();
    assert_eq!(
        pass2_flushes,
        ir_flush - 2,
        "Pass 2 must flush exactly {} remaining frames after 2 clean Pass 1 frames",
        ir_flush - 2
    );
    let first_pass2_retaining_obs = ir_events[reset_idx + 1..]
        .iter()
        .find_map(|(phase, obs)| (*phase == Some(DequeuePhase::PostFlushRetaining)).then_some(*obs))
        .expect("Pass 2 must reach PostFlushRetaining");
    assert!(
        first_pass2_retaining_obs > ir_flush as u64,
        "first Pass 2 rate-window frame ({first_pass2_retaining_obs}) must follow at least {ir_flush} clean STREAMON discards"
    );

    rate_amortization::test_support::force_completion(rgb_key, None);
    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn pass2_keeps_full_ir_flush_after_recovery_with_pass1_sequence_gap() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);

    let node = "/dev/video-probe-pass2-recovered-gap";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let now = std::time::Instant::now();
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(now));
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(now));

    let ir_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 33_333));
    rgb_fixture.park_on_calls.push_back(1);
    rgb_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&ir_seen), ir_flush));

    // Pre-recovery IR stream observes 2 clean frames so `before.observations == 2`.
    let mut ir = TrackedStream::new(
        ParkedRawPayloadFixture::new(raw_yuyv_fixture(20, 33_333)),
        role_config(contracts::StreamRole::Ir),
    )
    .with_rate_amortization(node);
    ir.next_discarded().expect("pre-recovery frame 1");
    ir.next_discarded().expect("pre-recovery frame 2");
    assert_eq!(ir.observations, 2);

    // Recovered replacement stream drops sequence 3 (`1, 2, 4, 5, 6, ...`), so
    // across 5 Pass 1 sound frames `delta_seq_span = 0 + 1 + 2 + 1 + 1 == 5`,
    // matching `pass1_sound` even though a frame dropped. Because recovery was
    // pending BEFORE Pass 1, Pass 2 must stay fail-closed with the full flush.
    let mut recovered_raw = raw_yuyv_fixture(400, 33_333);
    for (idx, (_, meta)) in recovered_raw.frames.iter_mut().enumerate() {
        if idx >= 2 {
            meta.sequence += 1;
        }
    }
    let mut recovered_ir = ParkedRawPayloadFixture::new(recovered_raw);
    recovered_ir.notify_count = Some(std::sync::Arc::clone(&ir_seen));
    let _ = ir.take();
    ir.install_recovered(&mut Some(recovered_ir))
        .expect("install recovered IR stream");
    assert!(ir.recovery_epoch_pending);

    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut ir_events: Vec<(Option<DequeuePhase>, u64)> = Vec::new();
    establish_concurrent_rate_with_obs_hooks(
        &mut rgb,
        &mut ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_, _| None,
        &mut |phase, sound_obs| {
            ir_events.push((phase, sound_obs));
            None
        },
    )
    .expect("recovered IR with Pass 1 gap completes full Pass 2 flush");

    let reset_idx = ir_events
        .iter()
        .position(|(phase, _)| phase.is_none())
        .expect("IR must observe Pass 1 -> Pass 2 boundary");
    let pass2_flushes = ir_events[reset_idx + 1..]
        .iter()
        .filter(|(phase, _)| *phase == Some(DequeuePhase::StartupFlush))
        .count();
    assert_eq!(
        pass2_flushes, ir_flush,
        "recovered stream with Pass 1 sequence gap must keep the full {ir_flush}-frame Pass 2 flush"
    );

    rate_amortization::test_support::force_completion(rgb_key, None);
    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn run_concurrent_pair_rate_clears_pass1_metadata_at_boundary_without_pass2_ir_flush() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let ir_flush = rate_gate::startup_flush(contracts::StreamRole::Ir);

    const PASS1_TS: i64 = 1_200_000;
    const PASS2_TS: i64 = 2_200_000;

    let node = "/dev/video-probe-pass2-meta-boundary";
    let rgb_key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(node, contracts::StreamRole::Ir);
    let now = std::time::Instant::now();
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(now));
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(now));

    let (log, push_ts, _peer) = ir_metadata::scripted_lit_test_log();
    let push_ts = std::sync::Arc::new(push_ts);
    let mut ir_meta = Some(log);
    let mut ir_uvch = None;

    let ir_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pass2_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pass2_meta_stage = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let mut rgb_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(2000, 33_333));
    rgb_fixture.park_on_calls.push_back(1);
    // Hold RGB's parked call 1 until IR has completed 5 StartupFlush frames
    // plus at least 2 PostFlushRetaining frames (ensuring call 6's `ir_hook`
    // has already drained PASS1_TS into `ir_meta` before Pass 1 ends).
    rgb_fixture.wait_for_peer_on_call = Some((1, std::sync::Arc::clone(&ir_seen), ir_flush + 2));
    let rgb_ir_seen = std::sync::Arc::clone(&ir_seen);
    let rgb_wait_stage = std::sync::Arc::clone(&pass2_meta_stage);
    rgb_fixture.on_sound_call = Some(Box::new(move |call| {
        if call == 2 {
            // Runs strictly after call 1 parked (`pair_parked = true`) and
            // before RGB increments `ready_count`. Wait for IR to dequeue two
            // more frames so IR observes `pair_parked` and increments
            // `ready_count` first, guaranteeing RGB exits Pass 1 immediately
            // after call 2 (`sound_obs == 1`) so call 3 (`sound_obs == 2`) and
            // call 5 execute strictly inside Pass 2.
            let baseline = rgb_ir_seen.load(std::sync::atomic::Ordering::Acquire);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while rgb_ir_seen.load(std::sync::atomic::Ordering::Acquire) < baseline + 2
                && std::time::Instant::now() < deadline
            {
                std::thread::yield_now();
            }
        } else if call == 5 {
            // Strictly inside Pass 2 while RGB is still below probe admission,
            // so IR stays active and deterministically drains PASS2_TS.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while rgb_wait_stage.load(std::sync::atomic::Ordering::Acquire) < 2
                && std::time::Instant::now() < deadline
            {
                std::thread::yield_now();
            }
        }
    }));

    let mut ir_fixture = ParkedRawPayloadFixture::new(raw_yuyv_fixture(2000, 33_333));
    ir_fixture.notify_count = Some(std::sync::Arc::clone(&ir_seen));
    let ir_push_ts = std::sync::Arc::clone(&push_ts);
    let ir_pass2_started = std::sync::Arc::clone(&pass2_started);
    let ir_stage = std::sync::Arc::clone(&pass2_meta_stage);
    ir_fixture.on_sound_call = Some(Box::new(move |call| {
        if call == ir_flush + 1 {
            ir_push_ts(PASS1_TS);
        } else if ir_pass2_started.load(std::sync::atomic::Ordering::Acquire) {
            let stage = ir_stage.load(std::sync::atomic::Ordering::Acquire);
            if stage == 0 {
                ir_push_ts(PASS2_TS);
                ir_stage.store(1, std::sync::atomic::Ordering::Release);
            } else if stage == 1 {
                // Reaching the next dequeue guarantees the previous dequeue's
                // `ir_hook(PostFlushRetaining)` already drained PASS2_TS.
                ir_stage.store(2, std::sync::atomic::Ordering::Release);
            }
        } else if call > ir_flush + 2 {
            // Pace IR slightly until RGB starts Pass 2 (`sound_obs == 2`) so
            // IR cannot burn its 128-frame trailing budget before RGB call 3.
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }));

    let mut rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    let mut ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);

    let mut rgb_hook_obs: Vec<u64> = Vec::new();
    let rgb_pass2_started = std::sync::Arc::clone(&pass2_started);
    let mut rgb_hook = |_phase: DequeuePhase, sound_obs: u64| {
        rgb_hook_obs.push(sound_obs);
        if sound_obs == 2 {
            rgb_pass2_started.store(true, std::sync::atomic::Ordering::Release);
        }
        None
    };
    run_concurrent_pair_rate_with_rgb_hook(&mut rgb, &mut ir, &mut ir_meta, &mut ir_uvch, &mut rgb_hook)
        .expect("run_concurrent_pair_rate_with_rgb_hook succeeds across Pass 1 -> Pass 2 boundary");

    assert_eq!(rgb.parked_startup_buffers(), 1);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert_eq!(
        pass2_meta_stage.load(std::sync::atomic::Ordering::Acquire),
        2,
        "Pass 2 metadata drain handshake must complete"
    );
    assert_eq!(
        ir_meta.as_ref().unwrap().illumination_at(PASS1_TS),
        None,
        "Pass 1 -> Pass 2 boundary must clear Pass 1 metadata via drain_bounded(0) even when Pass 2 runs 0 IR startup flushes"
    );
    assert_eq!(
        ir_meta.as_ref().unwrap().illumination_at(PASS2_TS),
        Some(ir_metadata::Illumination::Lit),
        "Pass 2 PostFlushRetaining must retain Pass 2 metadata"
    );
    assert_eq!(
        rgb_hook_obs,
        (1..=rgb.sound_observations).collect::<Vec<u64>>(),
        "rgb_hook must run strictly once per real RGB sound dequeue and never on the None boundary"
    );

    rate_amortization::test_support::force_completion(rgb_key, None);
    rate_amortization::test_support::force_completion(ir_key, None);
}

#[test]
fn adaptive_ir_startup_flush_skips_warm_flush_only_when_cold_fill_proved_settled_start() {
    struct ClearKeys(Vec<rate_amortization::Key>);
    impl Drop for ClearKeys {
        fn drop(&mut self) {
            for key in &self.0 {
                rate_amortization::test_support::force_completion(key.clone(), None);
            }
        }
    }

    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _flush = crate::testenv::EnvGuard::unset("IRLUME_ADAPTIVE_IR_FLUSH");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");

    let rgb_node = "/dev/video-t2-steady-rgb";
    let ir_node = "/dev/video-t2-steady-ir";
    let nexigo_rgb_node = "/dev/video-t2-nexigo-rgb";
    let nexigo_ir_node = "/dev/video-t2-nexigo-ir";
    let seq_ir_node = "/dev/video-t2-seq-ir";
    let park_rgb_node = "/dev/video-t2-park-rgb";
    let park_ir_node = "/dev/video-t2-park-ir";
    let rgb_key = rate_amortization::Key::new(rgb_node, contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new(ir_node, contracts::StreamRole::Ir);
    let nexigo_rgb_key = rate_amortization::Key::new(nexigo_rgb_node, contracts::StreamRole::Rgb);
    let nexigo_ir_key = rate_amortization::Key::new(nexigo_ir_node, contracts::StreamRole::Ir);
    let seq_ir_key = rate_amortization::Key::new(seq_ir_node, contracts::StreamRole::Ir);
    let park_rgb_key = rate_amortization::Key::new(park_rgb_node, contracts::StreamRole::Rgb);
    let park_ir_key = rate_amortization::Key::new(park_ir_node, contracts::StreamRole::Ir);
    let _cleanup = ClearKeys(vec![
        rgb_key.clone(),
        ir_key.clone(),
        nexigo_rgb_key.clone(),
        nexigo_ir_key.clone(),
        seq_ir_key.clone(),
        park_rgb_key.clone(),
        park_ir_key.clone(),
    ]);
    for k in [
        &rgb_key,
        &ir_key,
        &nexigo_rgb_key,
        &nexigo_ir_key,
        &seq_ir_key,
        &park_rgb_key,
        &park_ir_key,
    ] {
        rate_amortization::test_support::force_completion(k.clone(), None);
    }

    // 1. Cold paired fill with steady 15 fps IR from frame 0 -> proves startup_flush_settled.
    let mut cold_rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, rgb_node, 250, 33_333);
    let mut cold_ir = raw_yuyv_stream(contracts::StreamRole::Ir, ir_node, 250, 66_667);
    let mut cold_ir_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut cold_rgb,
        &mut cold_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |p| cold_ir_phases.push(p),
    )
    .expect("cold steady pair fill succeeds");
    assert_eq!(
        cold_ir_phases
            .iter()
            .filter(|&&p| p == DequeuePhase::StartupFlush)
            .count(),
        rate_gate::startup_flush(contracts::StreamRole::Ir),
        "cold fill must still execute full 5-frame IR startup flush"
    );
    assert!(
        rate_amortization::test_support::startup_flush_settled(&ir_key),
        "clean steady 15 fps cold fill from frame 0 must record startup_flush_settled"
    );

    // 2. Warm paired repeat skips all 5 IR startup flushes (0 StartupFlush) and admits on 5 deltas.
    let mut warm_rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, rgb_node, 200, 33_333);
    let mut warm_ir = raw_yuyv_stream(contracts::StreamRole::Ir, ir_node, 200, 66_667);
    let mut warm_ir_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut warm_rgb,
        &mut warm_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |p| warm_ir_phases.push(p),
    )
    .expect("warm zero-flush pair fill succeeds");
    assert_eq!(
        warm_ir_phases
            .iter()
            .filter(|&&p| p == DequeuePhase::StartupFlush)
            .count(),
        0,
        "warm repeat on empirically settled IR stream must skip 5-frame flush"
    );
    assert!(warm_ir.health_admitted);
    let (warm_decision, warm_deltas, _, _, _) = recorded_evidence(&warm_ir);
    assert_eq!(
        warm_decision,
        irlume_common::diagnostics::RateEvidenceDecision::ProbeAdmitted
    );
    assert_eq!(
        warm_deltas,
        rate_amortization::CONTINUITY_PROBE_DELTAS as u32,
        "warm zero-flush probe must snapshot admission at exact 5-delta continuity probe"
    );
    assert!(rate_amortization::test_support::startup_flush_settled(
        &ir_key
    ));

    // 3. Rollback valve IRLUME_ADAPTIVE_IR_FLUSH=0 restores the 5-frame flush
    //    immediately (driven with twin already ready so trailing drain cannot
    //    race to 30 deltas and alter the cached completion before Step 4).
    {
        let _off = crate::testenv::EnvGuard::set("IRLUME_ADAPTIVE_IR_FLUSH", "0");
        let mut off_ir = raw_yuyv_stream(contracts::StreamRole::Ir, ir_node, 200, 66_667);
        let mut off_ir_phases = Vec::new();
        let mut hook = |phase: Option<DequeuePhase>, _: u64| {
            if let Some(phase) = phase {
                off_ir_phases.push(phase);
            }
            None
        };
        let off_done = drain_until_both_ready_with_obs_hook(
            &mut off_ir,
            &std::sync::atomic::AtomicUsize::new(1),
            &std::sync::atomic::AtomicBool::new(false),
            &mut 0,
            None,
            true,
            None,
            &mut hook,
        )
        .expect("rollback valve IR probe succeeds");
        record_paired_rate_completion(&mut off_ir, off_done);
        assert_eq!(
            off_ir_phases
                .iter()
                .filter(|&&p| p == DequeuePhase::StartupFlush)
                .count(),
            rate_gate::startup_flush(contracts::StreamRole::Ir),
            "IRLUME_ADAPTIVE_IR_FLUSH=0 must restore full 5-frame IR flush"
        );
    }

    // 4. Escalation on a warm zero-flush IR probe (misses 5-delta floor at
    //    360_001 us = 13.89 fps, clears floor at 13 deltas = 893_337 us = 14.552 fps)
    //    admits via ProbeAdmitted WITHOUT invalidating the 24h completion, and
    //    revokes startup_flush_settled fail-closed so the next warm repeat pays
    //    the full 5-frame flush. Driven with twin already ready so trailing
    //    drain cannot race to 30 deltas and overwrite `completed_at`.
    let prior_instant = rate_amortization::test_support::completion_instant(&ir_key)
        .expect("settled key has completion instant");
    let mut esc_deltas = vec![80_000i64; 2];
    esc_deltas.extend(std::iter::repeat_n(66_667i64, 200));
    let mut esc_ir =
        stream_with_deltas(contracts::StreamRole::Ir, &esc_deltas).with_rate_amortization(ir_node);
    let mut esc_phases = Vec::new();
    let mut esc_hook = |phase: Option<DequeuePhase>, _: u64| {
        if let Some(phase) = phase {
            esc_phases.push(phase);
        }
        None
    };
    let esc_done = drain_until_both_ready_with_obs_hook(
        &mut esc_ir,
        &std::sync::atomic::AtomicUsize::new(1),
        &std::sync::atomic::AtomicBool::new(false),
        &mut 0,
        None,
        true,
        None,
        &mut esc_hook,
    )
    .expect("escalated warm probe still admits cleanly");
    record_paired_rate_completion(&mut esc_ir, esc_done);
    assert_eq!(
        esc_phases
            .iter()
            .filter(|&&p| p == DequeuePhase::StartupFlush)
            .count(),
        0,
        "step 4 must enter the zero-flush path before escalating"
    );
    assert!(esc_ir.health_admitted);
    let (esc_decision, esc_deltas_count, _, _, _) = recorded_evidence(&esc_ir);
    assert_eq!(
        esc_decision,
        irlume_common::diagnostics::RateEvidenceDecision::ProbeAdmitted,
        "step 4 must exercise escalated ProbeAdmitted, not ProbeMissed"
    );
    assert!(
        (rate_amortization::CONTINUITY_PROBE_DELTAS as u32 + 1
            ..=rate_amortization::CONTINUITY_PROBE_ESCALATED_DELTAS as u32)
            .contains(&esc_deltas_count),
        "escalated probe must admit in 6..=15 deltas (got {esc_deltas_count})"
    );
    assert_eq!(
        rate_amortization::test_support::completion_instant(&ir_key),
        Some(prior_instant),
        "escalated ProbeAdmitted keeps the prior 24h completion instant without refilling"
    );
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&ir_key),
        "warm zero-flush escalation must revoke startup_flush_settled"
    );
    let mut post_esc_rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, rgb_node, 200, 33_333);
    let mut post_esc_ir = raw_yuyv_stream(contracts::StreamRole::Ir, ir_node, 200, 66_667);
    let mut post_esc_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut post_esc_rgb,
        &mut post_esc_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |p| post_esc_phases.push(p),
    )
    .expect("post-revocation warm pair succeeds");
    assert_eq!(
        post_esc_phases
            .iter()
            .filter(|&&p| p == DequeuePhase::StartupFlush)
            .count(),
        rate_gate::startup_flush(contracts::StreamRole::Ir),
        "revoked warm repeat must restore the 5-frame IR startup flush"
    );

    // 5. Cold NexiGo-like IR with slow initial frames (0..4 at 95 ms, then 66.667 ms)
    //    must NOT set startup_flush_settled and keeps full 5-frame flush on warm repeat.
    let mut nexigo_deltas = vec![95_000i64; 4];
    nexigo_deltas.extend(std::iter::repeat_n(66_667i64, 250));
    let mut nex_rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, nexigo_rgb_node, 250, 33_333);
    let mut nex_ir = stream_with_deltas(contracts::StreamRole::Ir, &nexigo_deltas)
        .with_rate_amortization(nexigo_ir_node);
    establish_concurrent_rate_with_hooks(
        &mut nex_rgb,
        &mut nex_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |_| {},
    )
    .expect("cold NexiGo-like pair fill succeeds after 5-frame flush");
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&nexigo_ir_key),
        "slow initial IR frames must keep startup_flush_settled = false"
    );

    let mut nex_warm_rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, nexigo_rgb_node, 200, 33_333);
    let mut nex_warm_ir = stream_with_deltas(contracts::StreamRole::Ir, &nexigo_deltas)
        .with_rate_amortization(nexigo_ir_node);
    let mut nex_warm_phases = Vec::new();
    establish_concurrent_rate_with_hooks(
        &mut nex_warm_rgb,
        &mut nex_warm_ir,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        &mut |_| {},
        &mut |p| nex_warm_phases.push(p),
    )
    .expect("warm NexiGo-like repeat succeeds with full 5-frame flush");
    assert_eq!(
        nex_warm_phases
            .iter()
            .filter(|&&p| p == DequeuePhase::StartupFlush)
            .count(),
        rate_gate::startup_flush(contracts::StreamRole::Ir),
        "slow-start IR camera must preserve full 5-frame startup flush on warm repeats"
    );

    // 6. Single-stream adaptive cold fill, warm zero-flush, priming-park
    //    rejection/revocation, and warm escalation revocation.
    let steady_deltas = vec![66_667i64; 80];
    let mut seq_parked_cold = stream_with_deltas(contracts::StreamRole::Ir, &steady_deltas)
        .with_rate_amortization(seq_ir_node);
    seq_parked_cold.primed_parked_startup_buffers = 1;
    seq_parked_cold.next_discarded().expect("warm-up seed");
    seq_parked_cold
        .fill_rate_evidence_with_recheck(true, || false)
        .expect("cold adaptive fill after priming park succeeds");
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&seq_ir_key),
        "priming park during warm_up_stream must prevent recording startup_flush_settled"
    );

    rate_amortization::test_support::force_completion(seq_ir_key.clone(), None);
    let mut seq_cold = stream_with_deltas(contracts::StreamRole::Ir, &steady_deltas)
        .with_rate_amortization(seq_ir_node);
    seq_cold.next_discarded().expect("warm-up seed");
    seq_cold
        .fill_rate_evidence_with_recheck(true, || false)
        .expect("cold adaptive single-stream fill succeeds");
    assert!(rate_amortization::test_support::startup_flush_settled(
        &seq_ir_key
    ));

    let mut seq_warm = stream_with_deltas(contracts::StreamRole::Ir, &steady_deltas)
        .with_rate_amortization(seq_ir_node);
    seq_warm.next_discarded().expect("warm-up seed");
    seq_warm
        .fill_rate_evidence_with_recheck(true, || false)
        .expect("warm zero-flush single-stream probe succeeds");
    assert_eq!(
        seq_warm.sound_observations,
        1 + rate_amortization::CONTINUITY_PROBE_DELTAS as u64,
        "warm single-stream zero-flush IR probe reuses warm-up seed + 5 deltas (6 frames vs 12)"
    );

    // Priming park on a warm single-stream repeat revokes startup_flush_settled
    // and immediately restores the 5-frame flush.
    let mut seq_warm_park = stream_with_deltas(contracts::StreamRole::Ir, &steady_deltas)
        .with_rate_amortization(seq_ir_node);
    seq_warm_park.primed_parked_startup_buffers = 1;
    seq_warm_park.next_discarded().expect("warm-up seed");
    seq_warm_park
        .fill_rate_evidence_with_recheck(true, || false)
        .expect("warm single-stream repeat with priming park succeeds");
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&seq_ir_key),
        "priming park on warm single-stream repeat must revoke startup_flush_settled"
    );
    assert_eq!(
        seq_warm_park.sound_observations,
        1 + rate_gate::startup_flush(contracts::StreamRole::Ir) as u64
            + 1
            + rate_amortization::CONTINUITY_PROBE_DELTAS as u64,
        "priming park on warm repeat must pay full 5-frame flush + seed + 5 deltas"
    );

    // Warm single-stream escalation also revokes startup_flush_settled.
    rate_amortization::test_support::force_completion_with_flush(
        seq_ir_key.clone(),
        Some(std::time::Instant::now()),
        true,
    );
    let mut seq_esc = stream_with_deltas(contracts::StreamRole::Ir, &esc_deltas)
        .with_rate_amortization(seq_ir_node);
    seq_esc.next_discarded().expect("warm-up seed");
    seq_esc
        .fill_rate_evidence_with_recheck(true, || false)
        .expect("warm single-stream escalated probe admits");
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&seq_ir_key),
        "warm single-stream escalation must revoke startup_flush_settled"
    );

    // 7. Paired Pass 1 warm zero-flush encountering an IR self-park revokes
    //    startup_flush_settled and completes cleanly through Pass 2.
    rate_amortization::test_support::force_completion(
        park_rgb_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion_with_flush(
        park_ir_key.clone(),
        Some(std::time::Instant::now()),
        true,
    );
    let (mut park_rgb, mut park_ir) = parked_pair(2, &floor_deltas(400), Duration::ZERO);
    park_rgb.amort_key = Some(park_rgb_key.clone());
    park_ir.amort_key = Some(park_ir_key.clone());
    establish_concurrent_rate(&mut park_rgb, &mut park_ir)
        .expect("IR self-park Pass 1 -> Pass 2 completes cleanly");
    assert_eq!(park_ir.parked_startup_buffers(), 1);
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&park_ir_key),
        "paired Pass 1 IR self-park during zero-flush probe must revoke startup_flush_settled"
    );

    // 8. Paired Pass 1 warm zero-flush encountering a peer RGB park revokes
    //    startup_flush_settled while Pass 2 finishes any remaining IR flush
    //    via `pass2_startup_flush_count`.
    rate_amortization::test_support::force_completion(
        park_rgb_key.clone(),
        Some(std::time::Instant::now()),
    );
    rate_amortization::test_support::force_completion_with_flush(
        park_ir_key.clone(),
        Some(std::time::Instant::now()),
        true,
    );
    let mut peer_park_rgb_fix = ParkedRawPayloadFixture::new(raw_yuyv_fixture(400, 33_333));
    peer_park_rgb_fix.park_on_calls.push_back(1);
    let mut peer_park_rgb =
        TrackedStream::new(peer_park_rgb_fix, role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(park_rgb_node);
    let mut peer_park_ir = raw_yuyv_stream(contracts::StreamRole::Ir, park_ir_node, 400, 66_667);
    establish_concurrent_rate(&mut peer_park_rgb, &mut peer_park_ir)
        .expect("peer RGB park Pass 1 -> Pass 2 completes cleanly");
    assert_eq!(peer_park_rgb.parked_startup_buffers(), 1);
    assert_eq!(peer_park_ir.parked_startup_buffers(), 0);
    assert!(
        !rate_amortization::test_support::startup_flush_settled(&park_ir_key),
        "paired Pass 1 peer RGB park during zero-flush IR probe must revoke startup_flush_settled"
    );
}
