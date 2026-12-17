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
    // Must retain the 6 post-flush raw YUYV frames (sequences 6..=11) verbatim.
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
        6,
        "1 seed + 5 probe deltas after 5-frame IR flush"
    );
    for (offset, frame) in retained.iter().enumerate() {
        let seq = 6 + offset as u32;
        assert_eq!(frame.sequence.raw(), seq);
        assert_eq!(frame.facts.sequence_raw(), seq);
        let y = (seq % 200) as u8;
        assert_eq!(frame.payload, vec![y, 128, y.wrapping_add(1), 128]);
        assert_eq!(
            frame.rate_evidence.latest_timestamp_us(),
            frame.timestamp.micros()
        );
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
        assert_eq!(s.retained_probe_timestamps().len(), 6);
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

    // 8. Parked startup buffer during paired fill yields zero retained frames on both streams.
    let mut rgb = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(200)),
            parks_remaining: 1,
        },
        role_config(contracts::StreamRole::Rgb),
    )
    .with_rate_amortization(node);
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &floor_deltas(200))
        .with_rate_amortization(node);
    rgb.enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
    ir.enable_probe_retention(IR_BURST, 1);
    establish_concurrent_rate(&mut rgb, &mut ir).expect("paired retry after park succeeds");
    assert!(rgb
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
    assert!(ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());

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

    let mut rgb = raw_yuyv_stream(contracts::StreamRole::Rgb, node, 120, 66_667);
    let mut ir = raw_yuyv_stream(contracts::StreamRole::Ir, node, 120, 66_667);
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
fn ir_burst_reuses_six_retained_raw_yuyv_frames_through_latch_and_correlates_all_ten_metadata() {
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
    // 5 flush + 6 probe = 11 observations, 6 retained (sequences 6..=11).
    assert_eq!(ir.observations, 11);
    let retained_ts = ir.retained_probe_timestamps();
    assert_eq!(retained_ts.len(), 6);

    // Populate metadata for all 10 burst timestamps (6 retained + 4 fresh, seqs 6..=15).
    let all_records = (6u32..=15).map(|seq| {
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
    assert_eq!(retained.len(), 6);
    if let Some(log) = meta.as_mut() {
        if retained.is_empty() {
            log.begin_burst();
        } else {
            log.begin_burst_preserving_retained();
        }
    }

    let binding = test_frame_binding(contracts::StreamRole::Ir);
    let format = test_yuyv_2x1_format();
    let mut sequences = Vec::with_capacity(IR_BURST);
    let mut stamps = Vec::with_capacity(IR_BURST);
    let mut contributors = Vec::with_capacity(IR_BURST);
    for _ in 0..IR_BURST {
        let retained_frame = retained.pop_front();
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
        let decoded = dec.decode(buf, 2, 1);
        assert_eq!(decoded.len(), 2);
        sequences.push(sequence.raw());
        stamps.push(bmeta.timestamp_micros());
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
    // Only 4 fresh frames were dequeued (11 + 4 = 15 total instead of 21).
    assert_eq!(ir.observations, 15);
    assert_eq!(sequences, (6..=15).collect::<Vec<u32>>());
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
    assert_eq!(bad_retained.len(), 6);
    let mut bad_latch =
        yuyv_exposure::YuyvContentLatch::new(yuyv_exposure::tests_support::limited_2x1());
    let mut latched = false;
    while let Some(frame) = bad_retained.pop_front() {
        if bad_latch.observe(frame.payload.as_slice()).is_some() {
            latched = true;
        }
    }
    assert!(
        latched,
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
    for _ in 0..5 {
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
        6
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
        assert_eq!(ir.retained_probe_timestamps().len(), 6);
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
        6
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
        assert_eq!(s.retained_probe_timestamps().len(), 6);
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
