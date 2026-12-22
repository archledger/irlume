// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// Software-only unit tests for Tier 2.1a: P3-neutral inter-vote `DrainRetention`
// on `TrackedStream`, payload buffer reuse, age front-trimming, continuity
// enforcement, and independent `IRLUME_DRAIN_RETENTION=0` rollback.

fn establish_full_window_raw_stream(
    role: contracts::StreamRole,
    node: &str,
    count: u32,
    interval_us: i64,
) -> TrackedStream<RawPayloadContinuityFixture> {
    let mut stream = raw_yuyv_stream(role, node, count, interval_us);
    stream
        .fill_rate_evidence()
        .expect("full 30-delta rate fill");
    stream
}

#[test]
fn drain_retention_retains_bounded_tail_and_recycles_payload_buffers() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    // 1) Direct pointer-reuse verification on `DrainRetention::push`: once the
    // ring reaches capacity, overwriting the oldest slot must reuse its heap
    // allocation instead of reallocating a full camera frame buffer.
    let mut stream = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-recycle",
        80,
        33_333,
    );
    for _ in 0..RGB_BURST {
        drain_pair_frame_retaining(&mut stream, "/dev/video-drain-recycle", true)
            .expect("initial fill of RGB drain ring");
    }
    assert_eq!(stream.drain_retention.frames.len(), RGB_BURST);
    let evicted_ptr = stream.drain_retention.frames[0].payload.as_ptr();
    let evicted_cap = stream.drain_retention.frames[0].payload.capacity();
    let first_seq_before = stream.drain_retention.frames[0].sequence.raw();

    drain_pair_frame_retaining(&mut stream, "/dev/video-drain-recycle", true)
        .expect("overwrite oldest slot in RGB drain ring");
    assert_eq!(stream.drain_retention.frames.len(), RGB_BURST);
    let newest = stream.drain_retention.frames.back().expect("newest frame");
    assert_eq!(
        newest.payload.as_ptr(),
        evicted_ptr,
        "ring overwrite must recycle the evicted Vec<u8> allocation"
    );
    assert_eq!(newest.payload.capacity(), evicted_cap);
    assert_eq!(
        stream.drain_retention.frames[0].sequence.raw(),
        first_seq_before + 1
    );

    // 2) IR ring bounds strictly to `IR_BURST` (10) newest contiguous frames.
    let mut ir = establish_full_window_raw_stream(
        contracts::StreamRole::Ir,
        "/dev/video-drain-ir-cap",
        100,
        66_667,
    );
    for _ in 0..(IR_BURST + 7) {
        drain_pair_frame_retaining(&mut ir, "/dev/video-drain-ir-cap", true)
            .expect("drain retaining IR frame");
    }
    let taken = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(taken.len(), IR_BURST);
    for pair in taken.iter().zip(taken.iter().skip(1)) {
        assert_eq!(pair.1.sequence.raw(), pair.0.sequence.raw() + 1);
        assert!(pair.1.facts.timestamp_micros() > pair.0.facts.timestamp_micros());
    }
    // Second take is empty (single-consumption semantics).
    assert!(ir
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
}

#[test]
fn drain_retention_rollback_valve_is_independent_of_rate_amortization() {
    let _lock = crate::testenv::env_lock();

    // Disabling `IRLUME_DRAIN_RETENTION=0` suppresses retention even when
    // rate amortization and probe retention are enabled.
    {
        let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        let _probe = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
        let _drain = crate::testenv::EnvGuard::set("IRLUME_DRAIN_RETENTION", "0");

        let mut rgb = establish_full_window_raw_stream(
            contracts::StreamRole::Rgb,
            "/dev/video-drain-valve-off",
            60,
            33_333,
        );
        for _ in 0..RGB_BURST {
            drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-valve-off", true)
                .expect("drain still succeeds when retention is disabled");
        }
        assert!(rgb
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty());
    }

    // Disabling `IRLUME_RATE_AMORTIZATION=0` does NOT disable `DrainRetention`,
    // because drain retention operates strictly after the full window is ready.
    {
        let _amort = crate::testenv::EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
        let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

        let mut rgb = establish_full_window_raw_stream(
            contracts::StreamRole::Rgb,
            "/dev/video-drain-amort-off",
            60,
            33_333,
        );
        for _ in 0..RGB_BURST {
            drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-amort-off", true)
                .expect("drain retains independently of rate amortization");
        }
        let taken = rgb.take_retained_probe_frames(std::time::Instant::now());
        assert_eq!(taken.len(), RGB_BURST);
    }

    // Toggling `IRLUME_DRAIN_RETENTION=0` after frames are buffered clears them
    // at consumption time.
    {
        let mut rgb = establish_full_window_raw_stream(
            contracts::StreamRole::Rgb,
            "/dev/video-drain-late-off",
            60,
            33_333,
        );
        {
            let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");
            for _ in 0..3 {
                drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-late-off", true)
                    .expect("buffer 3 drained frames");
            }
            assert_eq!(rgb.drain_retention.frames.len(), 3);
        }
        let _drain_off = crate::testenv::EnvGuard::set("IRLUME_DRAIN_RETENTION", "0");
        assert!(rgb
            .take_retained_probe_frames(std::time::Instant::now())
            .is_empty());
        assert!(rgb.drain_retention.frames.is_empty());
    }
}

#[test]
fn drain_retention_front_trims_frames_older_than_max_age() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    let mut rgb = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-age",
        60,
        33_333,
    );
    for _ in 0..RGB_BURST {
        drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-age", true)
            .expect("retain 5 RGB frames");
    }
    let now = std::time::Instant::now();
    // Anchor the first two frames well before the 500 ms freshness limit and
    // keep the newest three within it; consumption must front-trim only the
    // two stale frames and return the fresh contiguous tail.
    let stale_cutoff = now + std::time::Duration::from_millis(600);
    for frame in rgb.drain_retention.frames.iter_mut().skip(2) {
        frame.observed_at = now + std::time::Duration::from_millis(500);
    }
    let expected_first_seq = rgb.drain_retention.frames[2].sequence.raw();
    let taken = rgb.take_retained_probe_frames(stale_cutoff);
    assert_eq!(taken.len(), RGB_BURST - 2);
    assert_eq!(taken[0].sequence.raw(), expected_first_seq);

    // When even the newest frame exceeds `MAX_RETAINED_FRAME_AGE`, clear all.
    for _ in 0..3 {
        drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-age", true)
            .expect("retain 3 more RGB frames");
    }
    let all_stale =
        std::time::Instant::now() + MAX_RETAINED_FRAME_AGE + std::time::Duration::from_millis(10);
    assert!(rgb.take_retained_probe_frames(all_stale).is_empty());
    assert!(rgb.drain_retention.frames.is_empty());
}

#[test]
fn drain_retention_refuses_expired_frames_after_the_burst_has_started() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");
    let device = "/dev/video-drain-delay";
    let mut rgb = establish_full_window_raw_stream(contracts::StreamRole::Rgb, device, 60, 33_333);
    for _ in 0..RGB_BURST {
        drain_pair_frame_retaining(&mut rgb, device, true).unwrap();
    }
    let mut batch = rgb.take_retained_probe_frames(std::time::Instant::now());
    assert!(rgb.pop_retained_probe_frame(&mut batch).unwrap().is_some());
    batch[0].observed_at =
        std::time::Instant::now() - MAX_RETAINED_FRAME_AGE - std::time::Duration::from_millis(1);
    assert!(rgb.pop_retained_probe_frame(&mut batch).is_err());
    assert!(batch.is_empty());
}

#[test]
fn drain_retention_clears_on_next_disallowed_clear_gap_corruption_and_non_monotonic_clock() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    // 1) Ordinary `next()` clears `drain_retention` while `drain_pair_frame_retaining`
    // keeps accumulating across calls.
    let mut rgb = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-next-clear",
        80,
        33_333,
    );
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-next-clear", true).unwrap();
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-next-clear", true).unwrap();
    assert_eq!(rgb.drain_retention.frames.len(), 2);
    let _ = rgb.next().expect("ordinary next succeeds");
    assert!(
        rgb.drain_retention.frames.is_empty(),
        "ordinary next() must wipe stale drain-retained frames"
    );

    // 2) `allow_retain == false` (pre-AE-warmup RGB or inactive IR emitter)
    // clears previously retained frames so no gap can hide in the ring.
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-next-clear", true).unwrap();
    assert_eq!(rgb.drain_retention.frames.len(), 1);
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-next-clear", false).unwrap();
    assert!(rgb.drain_retention.frames.is_empty());

    // 3) `clear_retained_probe_frames()` clears `drain_retention` (covering
    // washout ROI apply and privacy teardown).
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-next-clear", true).unwrap();
    assert_eq!(rgb.drain_retention.frames.len(), 1);
    rgb.clear_retained_probe_frames();
    assert!(rgb.drain_retention.frames.is_empty());

    // 4) Sequence gap during drain errors AND clears `drain_retention`.
    let mut gap_fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 45, 33_333, |seq| {
        vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
    });
    // Introduce a 1-frame sequence skip on the 35th frame (index 34: after 31-frame
    // fill_rate_evidence [0..=30] + 3 drains [31..=33]).
    if let Some((_, meta)) = gap_fixture.frames.get_mut(34) {
        meta.sequence += 1;
    }
    let mut gap_stream = TrackedStream::new(gap_fixture, role_config(contracts::StreamRole::Rgb));
    gap_stream.fill_rate_evidence().unwrap();
    for _ in 0..3 {
        drain_pair_frame_retaining(&mut gap_stream, "/dev/video-drain-gap", true).unwrap();
    }
    assert_eq!(gap_stream.drain_retention.frames.len(), 3);
    let err = drain_pair_frame_retaining(&mut gap_stream, "/dev/video-drain-gap", true)
        .expect_err("sequence gap must fail drain");
    assert!(err.to_string().contains("continuity failed"), "{err}");
    assert!(gap_stream.drain_retention.frames.is_empty());

    // 5) Corrupt dequeue permanently taints `drain_retention` for the session.
    let mut corrupt_fixture =
        RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 45, 33_333, |seq| {
            vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
        });
    if let Some((_, meta)) = corrupt_fixture.frames.get_mut(33) {
        meta.flags |= v4l::buffer::Flags::ERROR;
    }
    let mut corrupt_stream =
        TrackedStream::new(corrupt_fixture, role_config(contracts::StreamRole::Rgb));
    corrupt_stream.fill_rate_evidence().unwrap();
    for _ in 0..2 {
        drain_pair_frame_retaining(&mut corrupt_stream, "/dev/video-drain-corrupt", true).unwrap();
    }
    assert_eq!(corrupt_stream.drain_retention.frames.len(), 2);
    assert!(
        drain_pair_frame_retaining(&mut corrupt_stream, "/dev/video-drain-corrupt", true).is_err()
    );
    assert!(corrupt_stream.drain_retention.tainted_by_corruption);
    assert!(corrupt_stream.drain_retention.frames.is_empty());
    // Subsequent valid frames must not repopulate a corruption-tainted ring.
    drain_pair_frame_retaining(&mut corrupt_stream, "/dev/video-drain-corrupt", true).unwrap();
    assert!(corrupt_stream.drain_retention.frames.is_empty());

    // 6) Non-monotonic clock (`TimestampClock::Unknown`) mid-drain fails and clears retention.
    let mut bad_clock_fixture =
        RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 45, 33_333, |seq| {
            vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
        });
    if let Some((_, meta)) = bad_clock_fixture.frames.get_mut(33) {
        meta.flags = v4l::buffer::Flags::default();
    }
    let mut bad_clock_stream =
        TrackedStream::new(bad_clock_fixture, role_config(contracts::StreamRole::Rgb));
    bad_clock_stream.fill_rate_evidence().unwrap();
    for _ in 0..2 {
        drain_pair_frame_retaining(&mut bad_clock_stream, "/dev/video-drain-clock", true).unwrap();
    }
    assert_eq!(bad_clock_stream.drain_retention.frames.len(), 2);
    assert!(
        drain_pair_frame_retaining(&mut bad_clock_stream, "/dev/video-drain-clock", true).is_err()
    );
    assert!(bad_clock_stream.drain_retention.frames.is_empty());
}

#[test]
fn drain_retention_feeds_rgb_burst_without_extra_dequeues_and_preserves_raw_yuyv_for_latch() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    // 1) RGB burst consumes all 5 drain-retained frames with zero fresh dequeues.
    let mut rgb = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-rgb-burst",
        60,
        33_333,
    );
    for _ in 0..RGB_BURST {
        drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-rgb-burst", true).unwrap();
    }
    let obs_before = rgb.observations;
    let format = test_yuyv_2x1_format();
    let binding = test_frame_binding(contracts::StreamRole::Rgb);
    let burst = capture_rgb_burst_from_stream(
        &mut rgb,
        RGB_BURST,
        true,
        "/dev/video-drain-rgb-burst",
        *b"YUYV",
        2,
        1,
        binding,
        format,
        || Ok(()),
    )
    .expect("RGB burst from drain-retained frames");
    assert_eq!(burst.len(), RGB_BURST);
    assert_eq!(
        rgb.observations, obs_before,
        "full drain-retained RGB burst must require zero extra V4L2 dequeues"
    );

    // 2) Raw YUYV payloads remain intact in `drain_retention` so
    // `YuyvContentLatch::observe` sees chroma violations on retained IR frames.
    let yuyv_fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 50, 66_667, |seq| {
        if seq == 40 {
            // Non-neutral chroma violates ADR-0031 §4 YUYV monochrome latch.
            vec![100, 12, 100, 240]
        } else {
            vec![100, 128, 100, 128]
        }
    });
    let mut ir = TrackedStream::new(yuyv_fixture, role_config(contracts::StreamRole::Ir));
    ir.fill_rate_evidence().unwrap();
    for _ in 0..IR_BURST {
        drain_pair_frame_retaining(&mut ir, "/dev/video-drain-yuyv-latch", true).unwrap();
    }
    let retained = ir.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(retained.len(), IR_BURST);
    let mut latch =
        yuyv_exposure::YuyvContentLatch::new(yuyv_exposure::tests_support::limited_2x1());
    let tripped = retained
        .iter()
        .any(|frame| latch.observe(&frame.payload).is_some());
    assert!(
        tripped,
        "YuyvContentLatch must observe raw chroma violation inside drain-retained IR payloads"
    );
}

#[test]
fn drain_retention_clears_pre_recovery_frames_on_epoch_advance() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    let mut rgb = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-recovery",
        50,
        33_333,
    );
    for _ in 0..3 {
        drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-recovery", true).unwrap();
    }
    assert_eq!(rgb.drain_retention.frames.len(), 3);
    let old_epoch = rgb.retention_epoch;
    drop(rgb.take());
    let replacement = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 50, 33_333, |seq| {
        vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
    });
    rgb.install_recovered(&mut Some(replacement))
        .expect("install recovered stream");
    assert_eq!(rgb.retention_epoch, old_epoch + 1);
    assert!(rgb.drain_retention.frames.is_empty());
    assert!(rgb
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
}

#[test]
fn drain_retention_preserves_admission_checked_on_success_and_clears_on_failure() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    let mut rgb = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-admission",
        60,
        33_333,
    );
    rgb.note_rate_admission(Some(std::sync::Arc::new(std::time::Instant::now())));
    assert!(rgb.admission.as_ref().is_some_and(|a| a.checked.is_none()));
    drain_pair_frame_retaining(&mut rgb, "/dev/video-drain-admission", true).unwrap();
    assert!(
        rgb.admission.as_ref().is_some_and(|a| a.checked.is_some()),
        "successful drain_pair_frame_retaining must update admission.checked for ADR-0021 renewal"
    );

    // Continuity gap must revoke admission and clear retained frames.
    let mut gap_fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 45, 33_333, |seq| {
        vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
    });
    if let Some((_, meta)) = gap_fixture.frames.get_mut(32) {
        meta.sequence += 1;
    }
    let mut gap_stream = TrackedStream::new(gap_fixture, role_config(contracts::StreamRole::Rgb));
    gap_stream.fill_rate_evidence().unwrap();
    gap_stream.note_rate_admission(Some(std::sync::Arc::new(std::time::Instant::now())));
    drain_pair_frame_retaining(&mut gap_stream, "/dev/video-drain-adm-gap", true).unwrap();
    assert!(gap_stream.admission.is_some());
    assert!(drain_pair_frame_retaining(&mut gap_stream, "/dev/video-drain-adm-gap", true).is_err());
    assert!(gap_stream.admission.is_none());
    assert!(gap_stream.drain_retention.frames.is_empty());
}

#[test]
fn drain_retention_take_clears_on_recovery_pending_below_floor_and_mid_ring_break() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    // 1) `recovery_epoch_pending` clears drain_retention on take.
    let mut s1 = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-pending",
        60,
        33_333,
    );
    for _ in 0..3 {
        drain_pair_frame_retaining(&mut s1, "/dev/video-drain-pending", true).unwrap();
    }
    s1.recovery_epoch_pending = true;
    assert!(s1
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
    assert!(s1.drain_retention.frames.is_empty());

    // 2) `current_window_meets_floor == false` clears drain_retention on take.
    let mut s2 = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-floor",
        60,
        33_333,
    );
    for _ in 0..3 {
        drain_pair_frame_retaining(&mut s2, "/dev/video-drain-floor", true).unwrap();
    }
    // Inject a 20-second stall into the sliding window so current_window_meets_floor fails.
    s2.rate_window
        .observe_success(
            s2.drain_retention
                .frames
                .back()
                .unwrap()
                .facts
                .timestamp_micros()
                + 20_000_000,
        )
        .unwrap();
    assert!(!s2.current_window_meets_floor());
    assert!(s2
        .take_retained_probe_frames(std::time::Instant::now())
        .is_empty());
    assert!(s2.drain_retention.frames.is_empty());

    // 3) Mid-ring non-contiguous sequence returns ONLY the contiguous tail after the break.
    let mut s3 = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-drain-mid-break",
        60,
        33_333,
    );
    for _ in 0..5 {
        drain_pair_frame_retaining(&mut s3, "/dev/video-drain-mid-break", true).unwrap();
    }
    // Remove index 2 in-place to create a non-contiguous gap between [0, 1] and [3, 4].
    let expected_tail_first = s3.drain_retention.frames[3].sequence.raw();
    s3.drain_retention.frames.remove(2);
    let taken = s3.take_retained_probe_frames(std::time::Instant::now());
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].sequence.raw(), expected_tail_first);
}

#[test]
fn probe_retention_preserves_newest_anchored_age_while_drain_front_trims() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");

    let mut s = establish_full_window_raw_stream(
        contracts::StreamRole::Rgb,
        "/dev/video-suffix-age",
        60,
        33_333,
    );
    for _ in 0..RGB_BURST {
        drain_pair_frame_retaining(&mut s, "/dev/video-suffix-age", true).unwrap();
    }
    let base = std::time::Instant::now();
    for (idx, frame) in s.drain_retention.frames.iter_mut().enumerate() {
        frame.observed_at = if idx < 2 {
            base
        } else {
            base + std::time::Duration::from_millis(450)
        };
    }
    let now = base + std::time::Duration::from_millis(600);
    // Clone via probe_retention semantics (`front_trim_age == false`) vs drain (`true`):
    let mut probe_copy = std::collections::VecDeque::new();
    for frame in &s.drain_retention.frames {
        probe_copy.push_back(RetainedFrame {
            payload: frame.payload.clone(),
            from_drain: false,
            sound_observation: frame.sound_observation,
            facts: frame.facts.clone(),
            sequence: frame.sequence,
            timestamp: frame.timestamp,
            observed_at: frame.observed_at,
            rate_evidence: frame.rate_evidence,
        });
    }
    let probe_taken = take_valid_retained_suffix(&mut probe_copy, now, false);
    assert_eq!(
        probe_taken.len(),
        RGB_BURST,
        "ProbeRetention keeps all 5 frames when newest is <= 500 ms"
    );
    let drain_taken = take_valid_retained_suffix(&mut s.drain_retention.frames, now, true);
    assert_eq!(
        drain_taken.len(),
        RGB_BURST - 2,
        "DrainRetention front-trims leading frames older than 500 ms"
    );
}

#[test]
fn ir_drain_emitter_gates_avoid_ioctls_when_disabled_and_check_before_and_after() {
    let mut calls = 0usize;
    assert!(!ir_drain_emitter_gate(false, true, || {
        calls += 1;
        true
    }));
    assert_eq!(calls, 0, "disabled retention must skip still_active ioctls");

    assert!(ir_drain_emitter_gate(true, false, || {
        calls += 1;
        false
    }));
    assert_eq!(
        calls, 0,
        "non-attested IR streams must skip attested-YUYV still_active ioctls"
    );

    assert!(!ir_drain_emitter_gate(true, true, || {
        calls += 1;
        false
    }));
    assert_eq!(calls, 1);
    // When pre-dequeue gate returned false, post-dequeue must not re-query.
    assert!(ir_drain_post_emitter_ok(false, true, || {
        calls += 1;
        false
    }));
    assert_eq!(calls, 1);

    // When pre-dequeue gate returned true on attested YUYV, post-dequeue catches mid-drain off.
    assert!(ir_drain_emitter_gate(true, true, || {
        calls += 1;
        true
    }));
    assert!(!ir_drain_post_emitter_ok(true, true, || {
        calls += 1;
        false
    }));
    assert_eq!(calls, 3);
}

#[test]
fn paired_processing_clears_retention_when_final_control_panics() {
    let mut clears = 0;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = paired_processing::finish_pair_while_draining(
            &mut clears,
            Ok(Ok(())),
            |_| panic!("cancelled during final control check"),
            |_| Ok(()),
            |count| *count += 1,
        );
    }));
    assert!(result.is_err());
    assert_eq!(clears, 1);
}

#[test]
fn paired_processing_finish_clears_both_rings_on_error_and_panic_unwind() {
    // 1) Clean success does not clear retained frames.
    let mut cleared = 0usize;
    let ok = paired_processing::finish_pair_while_draining(
        &mut cleared,
        Ok(Ok(42usize)),
        |_| Ok(()),
        |_| Ok(()),
        |c| *c += 1,
    );
    assert_eq!(ok.unwrap(), 42);
    assert_eq!(cleared, 0);

    // 2) Drain/transport error clears both rings.
    let mut cleared = 0usize;
    let err = paired_processing::finish_pair_while_draining::<usize, usize>(
        &mut cleared,
        Ok(Err(Error::Hardware("drain failed".into()))),
        |_| Ok(()),
        |_| Ok(()),
        |c| *c += 1,
    );
    assert!(err.is_err());
    assert_eq!(cleared, 1);

    // 3) Exit control or lease error clears both rings even when callback succeeded.
    let mut cleared = 0usize;
    let err = paired_processing::finish_pair_while_draining(
        &mut cleared,
        Ok(Ok(42usize)),
        |_| Err(Error::DeadlineExpired),
        |_| Ok(()),
        |c| *c += 1,
    );
    assert!(matches!(err, Err(Error::DeadlineExpired)));
    assert_eq!(cleared, 1);

    let mut cleared = 0usize;
    let err = paired_processing::finish_pair_while_draining(
        &mut cleared,
        Ok(Ok(42usize)),
        |_| Ok(()),
        |_| Err(Error::Hardware("stale lease".into())),
        |c| *c += 1,
    );
    assert!(err.is_err());
    assert_eq!(cleared, 1);

    // 4) Panic unwind clears both rings BEFORE resuming unwind.
    let cleared = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cleared_ref = std::sync::Arc::clone(&cleared);
    let panic_payload: Box<dyn std::any::Any + Send> = Box::new("boom");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut slot = cleared_ref;
        let _ = paired_processing::finish_pair_while_draining::<_, usize>(
            &mut slot,
            Err(panic_payload),
            |_| Ok(()),
            |_| Ok(()),
            |c| {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        );
    }));
    assert!(caught.is_err());
    assert_eq!(cleared.load(std::sync::atomic::Ordering::SeqCst), 1);
}

struct ClearAmortKey(rate_amortization::Key);

impl Drop for ClearAmortKey {
    fn drop(&mut self) {
        rate_amortization::test_support::force_completion(self.0.clone(), None);
    }
}

#[test]
fn drain_retention_revokes_rate_amortization_on_fault_even_when_cancellation_wins() {
    let _lock = crate::testenv::env_lock();
    let _drain = crate::testenv::EnvGuard::unset("IRLUME_DRAIN_RETENTION");
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    // 1) Continuity gap during drain revokes cached ADR-0021 rate evidence even
    //    when a concurrent Preempted control signal wins in finish_pair_while_draining.
    let gap_node = "/dev/video-drain-gap-cancel-wins";
    let gap_key = rate_amortization::Key::new(gap_node, contracts::StreamRole::Rgb);
    let _gap_cleanup = ClearAmortKey(gap_key.clone());
    rate_amortization::test_support::force_completion(gap_key.clone(), None);
    let mut gap_fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 45, 33_333, |seq| {
        vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
    });
    if let Some((_, meta)) = gap_fixture.frames.get_mut(32) {
        meta.sequence += 1;
    }
    let mut gap_stream = TrackedStream::new(gap_fixture, role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(gap_node);
    gap_stream.fill_rate_evidence().unwrap();
    rate_amortization::test_support::force_completion(
        gap_key.clone(),
        Some(std::time::Instant::now()),
    );
    gap_stream.note_rate_admission(Some(std::sync::Arc::new(std::time::Instant::now())));
    drain_pair_frame_retaining(&mut gap_stream, gap_node, true).unwrap();
    assert_eq!(
        rate_amortization::Reuse::for_key(Some(&gap_key)),
        rate_amortization::Reuse::Recent
    );

    let gap_err = drain_pair_frame_retaining(&mut gap_stream, gap_node, true)
        .expect_err("continuity gap must fail drain");
    let mut cleared = 0usize;
    let final_err = paired_processing::finish_pair_while_draining::<_, ()>(
        &mut cleared,
        Ok(Err(gap_err)),
        |_| Err(Error::Preempted("cancelled after drain fault".into())),
        |_| Ok(()),
        |c| *c += 1,
    );
    assert!(matches!(final_err, Err(Error::Preempted(_))));
    assert_eq!(cleared, 1);
    assert!(gap_stream.admission.is_none());
    assert!(gap_stream.drain_retention.frames.is_empty());
    assert_eq!(
        rate_amortization::Reuse::for_key(Some(&gap_key)),
        rate_amortization::Reuse::Unrecorded,
        "observed continuity gap must revoke cached rate evidence even when Preempted wins"
    );

    // 2) Below-floor rate during drain revokes cached rate evidence even when
    //    DeadlineExpired wins in finish_pair_while_draining.
    let slow_node = "/dev/video-drain-floor-deadline-wins";
    let slow_key = rate_amortization::Key::new(slow_node, contracts::StreamRole::Ir);
    let _slow_cleanup = ClearAmortKey(slow_key.clone());
    let mut slow_stream = rate_fill_fixture(contracts::StreamRole::Ir, 60, 200_000)
        .with_rate_amortization(slow_node);
    rate_amortization::test_support::force_completion(
        slow_key.clone(),
        Some(std::time::Instant::now()),
    );
    let mut slow_err = None;
    for _ in 0..40 {
        if let Err(error) = drain_pair_frame_retaining(&mut slow_stream, slow_node, true) {
            slow_err = Some(error);
            break;
        }
    }
    let slow_err = slow_err.expect("below-floor stream must fail drain");
    assert!(matches!(slow_err, Error::DeliveredRate(_)), "{slow_err:?}");
    let mut cleared = 0usize;
    let final_err = paired_processing::finish_pair_while_draining::<_, ()>(
        &mut cleared,
        Ok(Err(slow_err)),
        |_| Err(Error::DeadlineExpired),
        |_| Ok(()),
        |c| *c += 1,
    );
    assert!(matches!(final_err, Err(Error::DeadlineExpired)));
    assert_eq!(
        rate_amortization::Reuse::for_key(Some(&slow_key)),
        rate_amortization::Reuse::Unrecorded,
        "observed below-floor drain fault must revoke cached rate evidence even when DeadlineExpired wins"
    );

    // 3) Pure cancellation and pure deadline expiry without a stream fault
    //    must preserve cached ADR-0021 rate evidence.
    for (node, cancelled, expected_deadline) in [
        ("/dev/video-drain-pure-cancel", true, false),
        ("/dev/video-drain-pure-deadline", false, true),
    ] {
        let key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
        let _cleanup = ClearAmortKey(key.clone());
        let fixture = RawPayloadContinuityFixture::new(*b"YUYV", 2, 1, 4, 40, 33_333, |seq| {
            vec![(seq % 200) as u8, 128, (seq % 200) as u8, 128]
        });
        let control = if cancelled {
            CaptureControl::new(no_progress(), std::sync::Arc::new(|| true))
        } else {
            CaptureControl::new(no_progress(), std::sync::Arc::new(|| false)).with_deadline(Some(
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .unwrap_or_else(std::time::Instant::now),
            ))
        };
        let mut stream = TrackedStream::new(fixture, role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(node)
            .with_control(&control);
        rate_amortization::test_support::force_completion(
            key.clone(),
            Some(std::time::Instant::now()),
        );
        let err = drain_pair_frame_retaining(&mut stream, node, true)
            .expect_err("control stop must fail drain");
        if expected_deadline {
            assert!(matches!(err, Error::DeadlineExpired), "{err:?}");
        } else {
            assert!(matches!(err, Error::Preempted(_)), "{err:?}");
        }
        assert_eq!(
            rate_amortization::Reuse::for_key(Some(&key)),
            rate_amortization::Reuse::Recent,
            "cancellation/deadline alone must not revoke cached rate evidence"
        );
    }
}

#[test]
fn paired_processing_revoke_on_drain_fault_preserves_revocation_under_peer_cancellation() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc,
    };
    let wait = std::time::Duration::from_secs(2);

    // 1) RGB non-cancellation fault + IR Preempted -> Preempted wins, only RGB revokes.
    let rgb_revokes = Arc::new(AtomicUsize::new(0));
    let ir_revokes = Arc::new(AtomicUsize::new(0));
    let (started, waiting) = mpsc::channel();
    let (release_rgb, rgb_released) = mpsc::channel();
    let (release_ir, ir_released) = mpsc::channel();
    let rgb_revokes_w = Arc::clone(&rgb_revokes);
    let ir_revokes_w = Arc::clone(&ir_revokes);
    let started_rgb = started.clone();
    let result = paired_processing::process_with_pair_drains(
        || {
            waiting.recv_timeout(wait).unwrap();
            waiting.recv_timeout(wait).unwrap();
            release_rgb.send(()).unwrap();
            release_ir.send(()).unwrap();
            7usize
        },
        move || {
            started_rgb.send(()).unwrap();
            rgb_released.recv_timeout(wait).unwrap();
            paired_processing::revoke_on_drain_fault(
                Err(Error::Hardware("rgb warmup or lease fault".into())),
                || {
                    rgb_revokes_w.fetch_add(1, Ordering::SeqCst);
                },
            )
        },
        move || {
            started.send(()).unwrap();
            ir_released.recv_timeout(wait).unwrap();
            paired_processing::revoke_on_drain_fault(
                Err(Error::Preempted("request cancelled".into())),
                || {
                    ir_revokes_w.fetch_add(1, Ordering::SeqCst);
                },
            )
        },
    );
    assert!(matches!(result, Err(Error::Preempted(_))));
    assert_eq!(rgb_revokes.load(Ordering::SeqCst), 1);
    assert_eq!(ir_revokes.load(Ordering::SeqCst), 0);

    // 2) IR non-cancellation fault + RGB DeadlineExpired -> DeadlineExpired wins, only IR revokes.
    let rgb_revokes = Arc::new(AtomicUsize::new(0));
    let ir_revokes = Arc::new(AtomicUsize::new(0));
    let (started, waiting) = mpsc::channel();
    let (release_rgb, rgb_released) = mpsc::channel();
    let (release_ir, ir_released) = mpsc::channel();
    let rgb_revokes_w = Arc::clone(&rgb_revokes);
    let ir_revokes_w = Arc::clone(&ir_revokes);
    let started_rgb = started.clone();
    let result = paired_processing::process_with_pair_drains(
        || {
            waiting.recv_timeout(wait).unwrap();
            waiting.recv_timeout(wait).unwrap();
            release_rgb.send(()).unwrap();
            release_ir.send(()).unwrap();
            7usize
        },
        move || {
            started_rgb.send(()).unwrap();
            rgb_released.recv_timeout(wait).unwrap();
            paired_processing::revoke_on_drain_fault(Err(Error::DeadlineExpired), || {
                rgb_revokes_w.fetch_add(1, Ordering::SeqCst);
            })
        },
        move || {
            started.send(()).unwrap();
            ir_released.recv_timeout(wait).unwrap();
            paired_processing::revoke_on_drain_fault(
                Err(Error::PrivacyShutter("ir shutter closed".into())),
                || {
                    ir_revokes_w.fetch_add(1, Ordering::SeqCst);
                },
            )
        },
    );
    assert!(matches!(result, Err(Error::DeadlineExpired)));
    assert_eq!(rgb_revokes.load(Ordering::SeqCst), 0);
    assert_eq!(ir_revokes.load(Ordering::SeqCst), 1);

    // 3) Pure cancellation + deadline revokes neither side.
    let rgb_revokes = AtomicUsize::new(0);
    let ir_revokes = AtomicUsize::new(0);
    let _ = paired_processing::revoke_on_drain_fault(Err(Error::Preempted("cancel".into())), || {
        rgb_revokes.fetch_add(1, Ordering::SeqCst);
    });
    let _ = paired_processing::revoke_on_drain_fault(Err(Error::DeadlineExpired), || {
        ir_revokes.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(rgb_revokes.load(Ordering::SeqCst), 0);
    assert_eq!(ir_revokes.load(Ordering::SeqCst), 0);

    // 4) Source-wiring guard: process_pair_while_draining wraps both streams.
    let src = include_str!("paired_processing.rs");
    let start = src
        .find("pub fn process_pair_while_draining<T>(")
        .expect("process_pair_while_draining definition");
    let end = src[start..]
        .find("\npub(super) fn revoke_on_drain_fault(")
        .map(|offset| start + offset)
        .expect("end of process_pair_while_draining");
    let body = &src[start..end];
    assert!(body.contains("revoke_on_drain_fault("));
    assert!(body.contains("rgb.invalidate_rate_evidence()"));
    assert!(body.contains("ir.invalidate_rate_evidence()"));
}
