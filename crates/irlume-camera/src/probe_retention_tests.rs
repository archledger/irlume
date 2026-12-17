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
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(std::time::Instant::now()));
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
    assert_eq!(retained.len(), 6, "1 seed + 5 probe deltas after 5-frame IR flush");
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
    assert!(ir.take_retained_probe_frames(std::time::Instant::now()).is_empty());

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
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(std::time::Instant::now()));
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
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(std::time::Instant::now()));
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(std::time::Instant::now()));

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
    assert!(s.take_retained_probe_frames(std::time::Instant::now()).is_empty());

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
    assert!(rgb.take_retained_probe_frames(std::time::Instant::now()).is_empty());
    assert!(ir.take_retained_probe_frames(std::time::Instant::now()).is_empty());

    // 9. IRLUME_RETAINED_PROBE_BURST=0 disables enabling AND prevents taking.
    let mut s = seed_retained();
    {
        let _off = crate::testenv::EnvGuard::set("IRLUME_RETAINED_PROBE_BURST", "0");
        assert!(s.take_retained_probe_frames(std::time::Instant::now()).is_empty());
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
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(std::time::Instant::now()));
    rate_amortization::test_support::force_completion(rgb_key.clone(), Some(std::time::Instant::now()));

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
    assert!(rgb_phases.iter().all(|&p| p == DequeuePhase::PostFlushRetaining));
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
