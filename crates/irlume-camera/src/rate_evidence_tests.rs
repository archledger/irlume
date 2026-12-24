// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// The rate evidence each fill records (the schema 6 `RateEvidence` record):
// the decision, the delta counts and the stream's own timing, on the
// single-stream fill and on the paired concurrent fill. Every fixture here
// is software-only; no camera is opened.

use irlume_common::diagnostics::{CameraRoleLabel, RateEvidenceDecision, TraceEventKind};
use std::{sync::mpsc, time::Duration};

/// The recorded `(decision, deltas, probe_deltas, offset_us, elapsed_us)`.
fn recorded_evidence<S>(stream: &TrackedStream<S>) -> (RateEvidenceDecision, u32, Option<u32>, u64, u64) {
    match stream.rate_evidence.clone() {
        Some(TraceEventKind::RateEvidence {
            decision,
            deltas,
            probe_deltas,
            offset_us,
            elapsed_us,
            ..
        }) => (decision, deltas, probe_deltas, offset_us, elapsed_us),
        other => panic!("no rate evidence recorded: {other:?}"),
    }
}

/// A frame queue whose first frame seeds and whose later frames arrive
/// after the given deltas, in microseconds.
fn delta_queue(deltas_us: &[i64]) -> QueuedContinuityFixture {
    let mut micros = 1_000_000_i64;
    let mut metadata = std::collections::VecDeque::new();
    metadata.push_back(continuity_metadata(
        1,
        1,
        v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
    ));
    for (index, delta) in deltas_us.iter().enumerate() {
        micros += delta;
        let mut frame = continuity_metadata(
            index as u32 + 2,
            micros / 1_000_000,
            v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
        );
        frame.timestamp = v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000);
        metadata.push_back(frame);
    }
    QueuedContinuityFixture {
        payload: [1],
        metadata,
    }
}

fn role_config(role: contracts::StreamRole) -> rate_gate::StreamRateConfig {
    let interval = frame_interval::FrameInterval::new(1, 15).unwrap();
    rate_gate::StreamRateConfig::new(role, interval, interval)
}

fn stream_with_deltas(
    role: contracts::StreamRole,
    deltas_us: &[i64],
) -> TrackedStream<QueuedContinuityFixture> {
    TrackedStream::new(delta_queue(deltas_us), role_config(role))
}

/// `count` deltas at the 15 fps fleet floor.
fn floor_deltas(count: usize) -> Vec<i64> {
    vec![66_667; count]
}

/// A queue that delivers each frame after a real pause, so a test can read
/// the wall time a window's collection took. A pair can rendezvous on a
/// specific dequeue to control which stream reports readiness first.
struct PacedQueue {
    inner: QueuedContinuityFixture,
    interval: Duration,
    before_rendezvous: usize,
    rendezvous: Option<FillRendezvous>,
    park_delay: Option<Duration>,
}

type FillRendezvous = (mpsc::Sender<()>, mpsc::Receiver<()>);

impl ValidatedStream for PacedQueue {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        if self.before_rendezvous == 0 {
            if let Some((entered, peer_entered)) = self.rendezvous.take() {
                entered.send(()).expect("peer still connected");
                // A hang guard, not a bound on the recorded timing.
                peer_entered
                    .recv_timeout(Duration::from_secs(10))
                    .expect("peer entered its collection");
            }
        } else {
            self.before_rendezvous -= 1;
        }
        if let Some(delay) = self.park_delay.take() {
            std::thread::sleep(delay);
            return Err(ValidatedDequeueError::Io(
                mmap_capture::parked_error_for_test(),
            ));
        }
        std::thread::sleep(self.interval);
        self.inner.next_validated()
    }
}

fn paced_stream(
    role: contracts::StreamRole,
    interval: Duration,
    rendezvous: Option<FillRendezvous>,
) -> TrackedStream<PacedQueue> {
    TrackedStream::new(
        PacedQueue {
            // Allow for the trailing drain budget on both passes.
            inner: delta_queue(&floor_deltas(400)),
            interval,
            before_rendezvous: rate_gate::startup_flush(role),
            rendezvous,
            park_delay: None,
        },
        role_config(role),
    )
}

#[test]
fn rate_evidence_a_cold_single_stream_reports_its_full_window() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let node = "/dev/video-evidence-cold";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    rate_amortization::test_support::force_completion(key.clone(), None);
    let mut stream = TrackedStream::new(delta_queue(&floor_deltas(40)), role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(node);
    assert!(stream.rate_evidence.is_none(), "nothing is established yet");
    stream.fill_rate_evidence().expect("full fill");
    let recorded = stream.rate_evidence.clone();
    assert!(matches!(
        recorded,
        Some(TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Rgb,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            offset_us: 0,
            elapsed_us: 0..=1_000_000,
            parked_startup_buffers: None,
        })
    ));
    // A ready window is not established again, so its record stays as it was.
    stream.fill_rate_evidence().expect("ready window");
    assert_eq!(stream.rate_evidence, recorded);

    // A session created without an amortization key has nothing recorded.
    let mut unkeyed = TrackedStream::new(delta_queue(&floor_deltas(40)), role_config(contracts::StreamRole::Ir));
    unkeyed.fill_rate_evidence().expect("full fill");
    assert!(matches!(
        unkeyed.rate_evidence,
        Some(TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Ir,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            offset_us: 0,
            ..
        })
    ));
    rate_amortization::test_support::force_completion(key, None);
}

#[test]
fn rate_evidence_a_stale_completion_and_the_kill_switch_are_named() {
    let _lock = crate::testenv::env_lock();
    let node = "/dev/video-evidence-stale";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let cold = || {
        TrackedStream::new(delta_queue(&floor_deltas(40)), role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(node)
    };
    {
        let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
        rate_amortization::test_support::force_completion(
            key.clone(),
            Some(
                std::time::Instant::now()
                    - rate_amortization::MAX_STALENESS
                    - std::time::Duration::from_secs(1),
            ),
        );
        // One second past the bound: the completion is older than 24 hours.
        let mut stale = cold();
        stale.fill_rate_evidence().expect("full fill");
        assert_eq!(recorded_evidence(&stale).0, RateEvidenceDecision::StaleFullWindow);
    }
    rate_amortization::test_support::force_completion(key.clone(), None);
    {
        let _off = crate::testenv::EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0");
        rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));
        let mut disabled = cold();
        disabled.fill_rate_evidence().expect("full fill");
        let (decision, deltas, probe_deltas, offset_us, _) = recorded_evidence(&disabled);
        assert_eq!(
            (decision, deltas, probe_deltas, offset_us),
            (RateEvidenceDecision::DisabledFullWindow, 30, None, 0)
        );
    }
    rate_amortization::test_support::force_completion(key, None);
}

#[test]
fn rate_evidence_a_probe_admission_reports_the_deltas_it_admitted_on() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let (first_node, wide_node) = (
        "/dev/video-evidence-admitted",
        "/dev/video-evidence-escalated",
    );
    let first_key = rate_amortization::Key::new(first_node, contracts::StreamRole::Ir);
    let wide_key = rate_amortization::Key::new(wide_node, contracts::StreamRole::Rgb);
    for key in [&first_key, &wide_key] {
        rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));
    }

    // A recent completion admits on seed + 5 deltas, after the IR flush.
    let mut first = TrackedStream::new(delta_queue(&floor_deltas(40)), role_config(contracts::StreamRole::Ir))
        .with_rate_amortization(first_node);
    first
        .fill_rate_evidence_with_startup(false)
        .expect("probe admission");
    let (decision, deltas, probe_deltas, offset_us, elapsed_us) = recorded_evidence(&first);
    assert_eq!(
        (decision, deltas, probe_deltas, offset_us),
        (RateEvidenceDecision::ProbeAdmitted, 5, None, 0)
    );
    assert!(elapsed_us < 1_000_000, "{elapsed_us} us");
    assert!(first.health_admitted);

    // The measured N930W RGB startup shape: one ~616 ms queue-refill stall
    // inside the first deltas misses the 5-delta point sample and clears
    // the floor only once the window has widened past it.
    let widened_deltas: Vec<i64> = [616_000].into_iter().chain(floor_deltas(40)).collect();
    let mut widened = stream_with_deltas(contracts::StreamRole::Rgb, &widened_deltas)
        .with_rate_amortization(wide_node);
    widened.fill_rate_evidence().expect("escalated admission");
    let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&widened);
    assert_eq!(decision, RateEvidenceDecision::ProbeAdmitted);
    assert!(
        deltas > rate_amortization::CONTINUITY_PROBE_DELTAS as u32
            && deltas <= rate_amortization::CONTINUITY_PROBE_ESCALATED_DELTAS as u32,
        "only the widened window admitted: {deltas} deltas"
    );
    assert_eq!(probe_deltas, None, "an admission is not a miss");
    assert!(widened.health_admitted);

    for key in [first_key, wide_key] {
        rate_amortization::test_support::force_completion(key, None);
    }
}

#[test]
fn rate_evidence_a_missed_probe_reports_the_miss_and_the_full_window() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let (slow_node, blind_node) = (
        "/dev/video-evidence-missed",
        "/dev/video-evidence-missed-blind",
    );
    let slow_key = rate_amortization::Key::new(slow_node, contracts::StreamRole::Ir);
    let blind_key = rate_amortization::Key::new(blind_node, contracts::StreamRole::Rgb);
    for key in [&slow_key, &blind_key] {
        rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));
    }

    // IR at 10 fps: below the 14.55 fps floor, so the probe misses at the
    // escalated width and the full window is paid after it (#1034's rule
    // keeps the fill itself from judging the floor).
    let mut slow = stream_with_deltas(contracts::StreamRole::Ir, &vec![100_000; 80])
        .with_rate_amortization(slow_node);
    slow.fill_rate_evidence().expect("window fills regardless");
    let (decision, deltas, probe_deltas, offset_us, elapsed_us) = recorded_evidence(&slow);
    assert_eq!(
        (decision, deltas, probe_deltas, offset_us),
        (RateEvidenceDecision::ProbeMissed, 30, Some(15), 0)
    );
    assert!(elapsed_us < 1_000_000, "{elapsed_us} us");
    assert!(!slow.health_admitted);
    assert!(
        !rate_amortization::amortizable(&slow_key),
        "the missed probe revoked the completion"
    );

    // A probe whose dequeues were all driver-marked errors collects no
    // delta and never admits: the miss reports the zero it collected.
    let mut blind = TrackedStream::new(delta_queue(&floor_deltas(MAX_PROBE_FILL_ATTEMPTS + 40)), role_config(contracts::StreamRole::Rgb))
        .with_rate_amortization(blind_node);
    for metadata in blind
        .stream_mut()
        .unwrap()
        .metadata
        .iter_mut()
        .skip(1)
        .take(MAX_PROBE_FILL_ATTEMPTS)
    {
        metadata.flags |= v4l::buffer::Flags::ERROR;
    }
    blind
        .fill_rate_evidence()
        .expect("full fill after the missed probe");
    let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&blind);
    assert_eq!(
        (decision, deltas, probe_deltas),
        (RateEvidenceDecision::ProbeMissed, 30, Some(0))
    );
    assert!(!blind.health_admitted);

    for key in [slow_key, blind_key] {
        rate_amortization::test_support::force_completion(key, None);
    }
}

#[test]
fn rate_evidence_a_cold_pair_reports_each_streams_full_window_then_its_probes() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let (rgb_node, ir_node) = (
        "/dev/video-evidence-pair-rgb",
        "/dev/video-evidence-pair-ir",
    );
    let (rgb_key, ir_key) = (
        rate_amortization::Key::new(rgb_node, contracts::StreamRole::Rgb),
        rate_amortization::Key::new(ir_node, contracts::StreamRole::Ir),
    );
    for key in [&rgb_key, &ir_key] {
        rate_amortization::test_support::force_completion(key.clone(), None);
    }
    // The stream that is ready first keeps dequeuing while its twin
    // finishes, within the fill budget; both queues hold more frames than
    // that budget plus a window, so the drain cannot run them dry.
    let rgb = || {
        TrackedStream::new(delta_queue(&floor_deltas(200)), role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(rgb_node)
    };
    let ir = || {
        TrackedStream::new(delta_queue(&floor_deltas(200)), role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(ir_node)
    };

    let (mut cold_rgb, mut cold_ir) = (rgb(), ir());
    establish_concurrent_rate(&mut cold_rgb, &mut cold_ir).expect("cold pair fill");
    for (stream, role) in [(&cold_rgb, CameraRoleLabel::Rgb), (&cold_ir, CameraRoleLabel::Ir)] {
        let (decision, deltas, probe_deltas, offset_us, elapsed_us) = recorded_evidence(stream);
        assert_eq!((decision, deltas, probe_deltas), (RateEvidenceDecision::FullWindow, 30, None));
        // Each collection began with the pair fill and is measured to its
        // own window alone: the trailing drain while the twin finishes,
        // and IR's five-frame flush, are outside `elapsed_us`.
        assert!(offset_us < 1_000_000, "{role:?} offset {offset_us} us");
        assert!(elapsed_us < 1_000_000, "{role:?} elapsed {elapsed_us} us");
        assert!(matches!(
            stream.rate_evidence,
            Some(TraceEventKind::RateEvidence { role: recorded, .. }) if recorded == role
        ));
        assert!(!stream.health_admitted);
    }

    // The next pair on the same nodes and roles admits each stream on the
    // probe, so the record says so with the five deltas it admitted on.
    let (mut warm_rgb, mut warm_ir) = (rgb(), ir());
    establish_concurrent_rate(&mut warm_rgb, &mut warm_ir).expect("warm pair fill");
    for stream in [&warm_rgb, &warm_ir] {
        let (decision, deltas, probe_deltas, offset_us, _) = recorded_evidence(stream);
        assert_eq!((decision, deltas, probe_deltas), (RateEvidenceDecision::ProbeAdmitted, 5, None));
        assert!(offset_us < 1_000_000, "offset {offset_us} us");
        assert!(stream.health_admitted);
    }

    for key in [rgb_key, ir_key] {
        rate_amortization::test_support::force_completion(key, None);
    }
}

#[test]
fn rate_evidence_a_pair_reports_a_probe_miss_on_the_stream_that_missed() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let (rgb_node, ir_node) = (
        "/dev/video-evidence-pair-miss-rgb",
        "/dev/video-evidence-pair-miss-ir",
    );
    let (rgb_key, ir_key) = (
        rate_amortization::Key::new(rgb_node, contracts::StreamRole::Rgb),
        rate_amortization::Key::new(ir_node, contracts::StreamRole::Ir),
    );
    for key in [&rgb_key, &ir_key] {
        rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));
    }
    // RGB, ready first, drains while IR pays its miss and a full window.
    let mut rgb = TrackedStream::new(
        delta_queue(&floor_deltas(200)),
        role_config(contracts::StreamRole::Rgb),
    )
    .with_rate_amortization(rgb_node);
    // IR at 10 fps misses its probe; its twin's probe still admits.
    let mut ir = TrackedStream::new(
        delta_queue(&vec![100_000; 200]),
        role_config(contracts::StreamRole::Ir),
    )
    .with_rate_amortization(ir_node);
    establish_concurrent_rate(&mut rgb, &mut ir).expect("pair fill completes on readiness");
    let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&rgb);
    assert_eq!((decision, deltas, probe_deltas), (RateEvidenceDecision::ProbeAdmitted, 5, None));
    assert!(rgb.health_admitted);
    let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&ir);
    assert_eq!(
        (decision, deltas, probe_deltas),
        (RateEvidenceDecision::ProbeMissed, 30, Some(15))
    );
    assert!(!ir.health_admitted);
    let rgb_cached = rate_amortization::amortizable(&rgb_key);
    let ir_cached = rate_amortization::amortizable(&ir_key);
    for key in [rgb_key, ir_key] {
        rate_amortization::test_support::force_completion(key, None);
    }
    assert!(rgb_cached, "the admitted stream's completion stays");
    assert!(!ir_cached, "the missed probe revoked only its own completion");
}

/// The record carries enough to tell a pair fill that collects both windows
/// at once from one that fills them one after the other: each stream's
/// collection start relative to the pair fill, and its own duration.
#[test]
fn rate_evidence_shows_whether_a_pair_fill_collects_both_windows_at_once() {
    use contracts::StreamRole::{Ir, Rgb};
    let interval = Duration::from_millis(1);
    let interval_us = u64::try_from(interval.as_micros()).unwrap();
    let window_min = (rate_gate::RATE_WINDOW_CAPACITY as u64 + 1) * interval_us;
    let ir_flush_min = rate_gate::startup_flush(Ir) as u64 * interval_us;
    let pair = |rgb, ir| {
        (
            paced_stream(Rgb, interval, rgb),
            paced_stream(Ir, interval, ir),
        )
    };

    // Both timings have started before either first collection dequeue can
    // finish. The pause in that dequeue leaves overlap even after rounding
    // to microseconds, regardless of which worker starts or finishes first.
    let (rgb_entered, ir_peer) = mpsc::channel();
    let (ir_entered, rgb_peer) = mpsc::channel();
    let (mut rgb, mut ir) = pair(Some((rgb_entered, rgb_peer)), Some((ir_entered, ir_peer)));
    establish_concurrent_rate(&mut rgb, &mut ir).expect("concurrent pair fill");
    let (_, _, _, rgb_offset, rgb_elapsed) = recorded_evidence(&rgb);
    let (_, _, _, ir_offset, ir_elapsed) = recorded_evidence(&ir);
    assert!(rgb_elapsed >= window_min, "rgb elapsed {rgb_elapsed} us");
    assert!(ir_elapsed >= window_min, "ir elapsed {ir_elapsed} us");
    assert!(ir_offset >= ir_flush_min, "ir offset {ir_offset} us");
    let overlap_start = rgb_offset.max(ir_offset);
    let overlap_end = (rgb_offset + rgb_elapsed).min(ir_offset + ir_elapsed);
    assert!(
        overlap_start < overlap_end,
        "collections do not overlap: rgb ({rgb_offset}, {rgb_elapsed}), ir ({ir_offset}, {ir_elapsed})"
    );

    // Serial control: the same streams without a rendezvous, filled in
    // turn from one origin. IR starts after RGB finishes and its own flush.
    let (mut rgb, mut ir) = pair(None, None);
    let started = std::time::Instant::now();
    rgb.pair_fill_started = Some(started);
    ir.pair_fill_started = Some(started);
    // Each call reports into a count that already holds the other stream.
    let alone = || std::sync::atomic::AtomicUsize::new(1);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    drain_until_both_ready(&mut rgb, &alone(), &cancelled, &mut 0).expect("first fill");
    drain_until_both_ready(&mut ir, &alone(), &cancelled, &mut 0).expect("second fill");
    let (_, _, _, rgb_offset, rgb_elapsed) = recorded_evidence(&rgb);
    let (_, _, _, ir_offset, ir_elapsed) = recorded_evidence(&ir);
    assert!(rgb_elapsed >= window_min, "rgb elapsed {rgb_elapsed} us");
    assert!(ir_elapsed >= window_min, "ir elapsed {ir_elapsed} us");
    assert!(
        ir_offset >= rgb_offset + rgb_elapsed + ir_flush_min,
        "ir collection starts before rgb finished and ir flushed: ir starts {ir_offset} us, rgb done {} us",
        rgb_offset + rgb_elapsed
    );
}

/// A stream that a standalone fill established keeps no record of that
/// window once the paired fill resets it: a paired fill that then fails at
/// its next dequeue reports nothing, not how a window that no longer
/// stands was established.
#[test]
fn rate_evidence_a_failed_paired_fill_leaves_no_record_of_an_earlier_window() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    for (role, flush) in [
        (contracts::StreamRole::Rgb, 0_usize),
        (
            contracts::StreamRole::Ir,
            rate_gate::startup_flush(contracts::StreamRole::Ir),
        ),
    ] {
        // One seed, then enough frames for the standalone fill and after
        // it for the paired fill's own flush alone.
        let frames = flush + rate_gate::RATE_WINDOW_CAPACITY + flush;
        let mut stream = stream_with_deltas(role, &floor_deltas(frames));
        stream.fill_rate_evidence().expect("standalone full fill");
        assert_eq!(recorded_evidence(&stream).0, RateEvidenceDecision::FullWindow);

        // A fill that fails sets its own cancel flag, so each stream gets
        // a fresh one: the second is not refused for the first's failure.
        let failed = drain_until_both_ready(
            &mut stream,
            &std::sync::atomic::AtomicUsize::new(1),
            &std::sync::atomic::AtomicBool::new(false),
            &mut 0,
        );
        assert!(failed.is_err(), "the paired fill runs out of frames");
        assert!(
            stream.rate_evidence.is_none(),
            "{role:?}: the record of the reset window is gone"
        );
        assert!(!stream.rate_window.ready() && !stream.health_admitted);
    }
}

#[test]
fn rate_evidence_a_standalone_fill_uses_no_offset_after_a_failed_pair() {
    let mut rgb = stream_with_deltas(contracts::StreamRole::Rgb, &[]);
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &[]);
    rgb.stream_mut().unwrap().metadata.clear();
    ir.stream_mut().unwrap().metadata.clear();
    assert!(establish_concurrent_rate(&mut rgb, &mut ir).is_err());
    assert!(rgb.rate_evidence.is_none());
    assert!(ir.rate_evidence.is_none());

    // The next dequeues succeed on the same synthetic streams. Make the
    // previous pair's start distinguishable at microsecond precision.
    std::thread::sleep(Duration::from_millis(2));
    for stream in [&mut rgb, &mut ir] {
        stream.stream_mut().unwrap().metadata = delta_queue(&floor_deltas(40)).metadata;
        stream.fill_rate_evidence().expect("standalone retry");
        let (decision, deltas, probe_deltas, offset_us, _) = recorded_evidence(stream);
        assert_eq!(
            (decision, deltas, probe_deltas, offset_us),
            (RateEvidenceDecision::FullWindow, 30, None, 0)
        );
    }
}

// Park IR only once RGB enters its trailing drain. IR then needs exactly
// one sound frame in preparation, regardless of worker scheduling.
fn parked_pair(
    rgb_ready_after: usize,
    ir_deltas: &[i64],
    delay: Duration,
) -> (TrackedStream<PacedQueue>, TrackedStream<PacedQueue>) {
    use contracts::StreamRole::{Ir, Rgb};
    let (rgb_entered, ir_peer) = mpsc::channel();
    let (ir_entered, rgb_peer) = mpsc::channel();
    let mut rgb = paced_stream(Rgb, Duration::ZERO, Some((rgb_entered, rgb_peer)));
    rgb.stream_mut().unwrap().before_rendezvous = rgb_ready_after;
    let ir = TrackedStream::new(
        PacedQueue {
            inner: delta_queue(ir_deltas),
            interval: Duration::ZERO,
            before_rendezvous: 0,
            rendezvous: Some((ir_entered, ir_peer)),
            park_delay: Some(delay),
        },
        role_config(Ir),
    );
    (rgb, ir)
}

#[test]
fn rate_evidence_offsets_include_parked_pair_preparation() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let preparation = Duration::from_millis(100);
    let (mut rgb, mut ir) = parked_pair(31, &floor_deltas(200), preparation);
    let rgb_key = rate_amortization::Key::new("park-cold", contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new("park-stale", contracts::StreamRole::Ir);
    let stale =
        std::time::Instant::now() - rate_amortization::MAX_STALENESS - Duration::from_secs(1);
    rate_amortization::test_support::force_completion(ir_key.clone(), Some(stale));
    rgb.amort_key = Some(rgb_key.clone());
    ir.amort_key = Some(ir_key.clone());

    establish_concurrent_rate(&mut rgb, &mut ir).expect("fresh fill after Parked");
    rate_amortization::invalidate(&rgb_key);
    rate_amortization::invalidate(&ir_key);
    assert!(ir.stream_mut().unwrap().park_delay.is_none());
    assert_eq!(recorded_evidence(&rgb).0, RateEvidenceDecision::FullWindow);
    assert_eq!(
        recorded_evidence(&ir).0,
        RateEvidenceDecision::StaleFullWindow
    );
    let minimum = preparation.as_micros() as u64;
    for (role, evidence) in [
        ("RGB", recorded_evidence(&rgb)),
        ("IR", recorded_evidence(&ir)),
    ] {
        let (_, deltas, _, offset_us, _) = evidence;
        assert_eq!(deltas, 30);
        assert!(
            offset_us >= minimum,
            "{role} offset {offset_us} us must include at least {minimum} us of preparation"
        );
    }
    assert!(rgb.pair_fill_started.is_none());
    assert!(ir.pair_fill_started.is_none());
}

#[test]
fn rate_evidence_warm_parked_pair_admits_on_post_park_probe_with_preparation_offset() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    let preparation = Duration::from_millis(80);
    let rgb_key = rate_amortization::Key::new("rate-ev-warm-park-rgb", contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new("rate-ev-warm-park-ir", contracts::StreamRole::Ir);
    rate_amortization::record_completion(rgb_key.clone());
    rate_amortization::record_completion(ir_key.clone());

    let (mut rgb, mut ir) = parked_pair(6, &floor_deltas(200), preparation);
    rgb.amort_key = Some(rgb_key.clone());
    ir.amort_key = Some(ir_key.clone());

    let result = establish_concurrent_rate(&mut rgb, &mut ir);
    rate_amortization::invalidate(&rgb_key);
    rate_amortization::invalidate(&ir_key);
    result.expect("warm post-park pair must admit on continuity probe");

    let minimum = preparation.as_micros() as u64;
    for (role, evidence) in [
        ("RGB", recorded_evidence(&rgb)),
        ("IR", recorded_evidence(&ir)),
    ] {
        let (decision, deltas, probe_deltas, offset_us, _) = evidence;
        assert_eq!(decision, RateEvidenceDecision::ProbeAdmitted, "{role}");
        assert_eq!(deltas, 5, "{role}");
        assert_eq!(probe_deltas, None, "{role}");
        assert!(
            offset_us >= minimum,
            "{role} offset {offset_us} us must include at least {minimum} us of parked preparation"
        );
    }
}

#[test]
fn rate_evidence_warm_parked_slow_post_park_probe_misses_and_falls_back_to_full_window() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    let key = rate_amortization::Key::new("park-miss", contracts::StreamRole::Ir);
    for recovers in [false, true] {
        rate_amortization::record_completion(key.clone());
        // IR: one preparation frame, five flushes, seed and 15 slow deltas.
        let mut deltas = vec![120_000; 200];
        if recovers {
            deltas[21..].fill(66_667);
        }
        let (mut rgb, mut ir) = parked_pair(31, &deltas, Duration::ZERO);
        ir.amort_key = Some(key.clone());
        establish_concurrent_rate(&mut rgb, &mut ir).expect("completed full fill");
        let cached = rate_amortization::amortizable(&key);
        rate_amortization::invalidate(&key);
        let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&ir);
        assert_eq!(
            (decision, deltas, probe_deltas),
            (RateEvidenceDecision::ProbeMissed, 30, Some(15))
        );
        assert!(!ir.health_admitted);
        assert_eq!(cached, recovers);
        if recovers {
            assert!(ir.next().is_ok());
        } else {
            assert!(matches!(ir.next(), Err(DeliveryError::BelowFloor(_))));
        }
    }
}

#[test]
fn paired_preparation_cannot_publish_a_full_window_before_its_peer_reports() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let node = "park-late-companion";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);
    let aged = std::time::Instant::now() - Duration::from_secs(10);
    for previous in [None, Some(aged)] {
        rate_amortization::test_support::force_completion(key.clone(), previous);
        let mut rgb = stream_with_deltas(contracts::StreamRole::Rgb, &floor_deltas(200))
            .with_rate_amortization(node);
        // This side drains to its budget before the peer has even dequeued.
        // A late Parked on the peer can still revoke this entire pass.
        let completed_at = drain_until_both_ready_with_parked(
            &mut rgb,
            &std::sync::atomic::AtomicUsize::new(0),
            &std::sync::atomic::AtomicBool::new(false),
            &mut 0,
            Some(&std::sync::atomic::AtomicBool::new(false)),
        )
        .unwrap();
        let recorded = rate_amortization::test_support::completion_instant(&key);
        rate_amortization::invalidate(&key);
        assert!(rgb.rate_window.ready());
        assert_eq!(recorded, previous);

        // The peer's remaining work must not extend the 24-hour limit.
        record_paired_rate_completion(&mut rgb, completed_at);
        let published = rate_amortization::test_support::completion_instant(&key).unwrap();
        rate_amortization::invalidate(&key);
        assert_eq!(published, completed_at.completed_at);
    }
}

#[test]
fn failed_post_park_fill_revokes_both_cached_completions_and_admissions() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let rgb_key = rate_amortization::Key::new("park-fail", contracts::StreamRole::Rgb);
    let ir_key = rate_amortization::Key::new("park-fail", contracts::StreamRole::Ir);
    rate_amortization::record_completion(rgb_key.clone());
    rate_amortization::record_completion(ir_key.clone());
    // Only enough IR frames to begin the fresh probe, never to complete it.
    let (mut rgb, mut ir) = parked_pair(6, &floor_deltas(9), Duration::ZERO);
    rgb.amort_key = Some(rgb_key.clone());
    ir.amort_key = Some(ir_key.clone());
    let err = establish_concurrent_rate(&mut rgb, &mut ir).unwrap_err();
    assert!(err.to_string().contains("fixture exhausted"), "{err}");
    for key in [rgb_key, ir_key] {
        assert!(!rate_amortization::amortizable(&key));
    }
    assert!(!rgb.health_admitted && !ir.health_admitted);
    assert_eq!((rgb.rate_window.count(), ir.rate_window.count()), (0, 0));
    assert!(rgb.rate_evidence.is_none() && ir.rate_evidence.is_none());
}

#[test]
fn rate_evidence_a_window_established_before_a_trailing_error_keeps_its_record() {
    let mut stream = stream_with_deltas(
        contracts::StreamRole::Rgb,
        &floor_deltas(rate_gate::RATE_WINDOW_CAPACITY),
    );
    let ready = std::sync::atomic::AtomicUsize::new(0);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    assert!(drain_until_both_ready(&mut stream, &ready, &cancelled, &mut 0).is_err());
    assert!(stream.rate_window.ready());
    let (decision, deltas, probe_deltas, _, _) = recorded_evidence(&stream);
    assert_eq!(
        (decision, deltas, probe_deltas),
        (RateEvidenceDecision::FullWindow, 30, None)
    );
}

#[test]
fn rate_evidence_is_cleared_when_the_established_window_is_revoked() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let (ready, cancelled) = (
        std::sync::atomic::AtomicUsize::new(1),
        std::sync::atomic::AtomicBool::new(false),
    );
    let mut stream = TrackedStream::new(delta_queue(&floor_deltas(80)), role_config(contracts::StreamRole::Rgb));
    drain_until_both_ready(&mut stream, &ready, &cancelled, &mut 0).expect("fill");
    assert_eq!(recorded_evidence(&stream).0, RateEvidenceDecision::FullWindow);

    // The paired Parked handling revokes both admissions and their windows.
    invalidate_paired_rate_admission(&mut stream);
    assert!(
        stream.rate_evidence.is_none(),
        "a revoked window leaves no record behind"
    );
    ready.store(1, std::sync::atomic::Ordering::Release);
    drain_until_both_ready(&mut stream, &ready, &cancelled, &mut 0).expect("refill");
    assert!(stream.rate_evidence.is_some());

    // So does a recovery epoch: the recovered stream owes a new window.
    stream.take();
    let mut replacement = stream_with_deltas(contracts::StreamRole::Rgb, &floor_deltas(40)).take();
    stream.install_recovered(&mut replacement).expect("recovered stream");
    assert!(stream.rate_evidence.is_none());
}

#[test]
fn rate_evidence_full_window_decisions_and_the_record_are_typed() {
    use rate_amortization::Reuse;
    for (reuse, expected) in [
        (Reuse::Unrecorded, RateEvidenceDecision::FullWindow),
        (Reuse::Stale, RateEvidenceDecision::StaleFullWindow),
        (Reuse::Disabled, RateEvidenceDecision::DisabledFullWindow),
        (
            Reuse::Recent,
            RateEvidenceDecision::FullWindow,
        ),
    ] {
        assert_eq!(
            rate_amortization::full_window_decision(reuse, false),
            expected,
            "{reuse:?}"
        );
        assert_eq!(
            rate_amortization::full_window_decision(reuse, true),
            RateEvidenceDecision::ProbeMissed,
            "{reuse:?}: a missed probe is reported whatever it could reuse"
        );
    }
    assert_eq!(
        rate_amortization::rate_evidence(
            contracts::StreamRole::Ir,
            RateEvidenceDecision::ProbeMissed,
            30,
            Some(15),
            std::time::Duration::from_micros(333_555),
            std::time::Duration::from_micros(2_010_000),
            Some(1),
        ),
        TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Ir,
            decision: RateEvidenceDecision::ProbeMissed,
            deltas: 30,
            probe_deltas: Some(15),
            offset_us: 333_555,
            elapsed_us: 2_010_000,
            parked_startup_buffers: Some(1),
        }
    );
    // A count or duration that does not fit saturates; it never panics on
    // the capture path.
    assert_eq!(
        rate_amortization::rate_evidence(
            contracts::StreamRole::Rgb,
            RateEvidenceDecision::ProbeAdmitted,
            usize::MAX,
            Some(usize::MAX),
            std::time::Duration::MAX,
            std::time::Duration::MAX,
            None,
        ),
        TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Rgb,
            decision: RateEvidenceDecision::ProbeAdmitted,
            deltas: u32::MAX,
            probe_deltas: Some(u32::MAX),
            offset_us: u64::MAX,
            elapsed_us: u64::MAX,
            parked_startup_buffers: None,
        }
    );
}

/// `RgbSession` and `IrSession` exist only with a camera, so the accessors
/// that hand their stream's record to the trace are pinned by shape; the
/// record itself is exercised by the tests above.
#[test]
fn sessions_hand_their_streams_rate_evidence_to_the_trace() {
    let lib = include_str!("lib.rs");
    for owner in ["\nimpl<'a> RgbSession<'a> {", "\nimpl IrSession<'_> {"] {
        let body = source_body(lib, owner);
        let start = body
            .find("pub fn diagnostic_rate_evidence(")
            .unwrap_or_else(|| panic!("{owner} lost its rate evidence accessor"));
        // The method ends at column 4; the next such brace after its start.
        let end = body[start..]
            .find("\n    }")
            .expect("a method that ends at column 4");
        let accessor = &body[start..start + end];
        assert!(
            accessor.contains("self.stream.rate_evidence.clone()"),
            "{owner} must return its stream's record"
        );
        assert!(
            accessor.contains("-> Option<irlume_common::diagnostics::TraceEventKind>"),
            "{owner} must return the typed record"
        );
    }
}

fn recorded_parked_startup_buffers<S>(stream: &TrackedStream<S>) -> Option<u32> {
    match stream.rate_evidence.clone() {
        Some(TraceEventKind::RateEvidence {
            parked_startup_buffers,
            ..
        }) => parked_startup_buffers,
        other => panic!("no rate evidence recorded: {other:?}"),
    }
}

struct MultiParkQueue {
    inner: QueuedContinuityFixture,
    parks_remaining: u32,
}

impl ValidatedStream for MultiParkQueue {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        if self.parks_remaining > 0 {
            self.parks_remaining -= 1;
            return Err(ValidatedDequeueError::Io(
                mmap_capture::parked_error_for_test(),
            ));
        }
        self.inner.next_validated()
    }
}

#[test]
fn paired_rate_evidence_records_parked_startup_buffers_per_role() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    // Case 1: RGB parks 0, IR parks 1.
    // Give every two-pass concurrent stream 400 deltas (same headroom as
    // `paced_stream`: 2 passes * (startup_flush + 2 * MAX_RATE_FILL_ATTEMPTS)
    // <= 268) so slow thread scheduling under coverage cannot exhaust the queue.
    let (mut rgb, mut ir) = parked_pair(31, &floor_deltas(400), Duration::ZERO);
    establish_concurrent_rate(&mut rgb, &mut ir).expect("fresh fill after IR park");
    assert_eq!(recorded_parked_startup_buffers(&rgb), None);
    assert_eq!(recorded_parked_startup_buffers(&ir), Some(1));

    // Case 2: RGB parks 1, IR parks 2.
    let mut rgb = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(400)),
            parks_remaining: 1,
        },
        role_config(contracts::StreamRole::Rgb),
    );
    let mut ir = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(400)),
            parks_remaining: 2,
        },
        role_config(contracts::StreamRole::Ir),
    );
    establish_concurrent_rate(&mut rgb, &mut ir).expect("fresh fill after both park");
    assert_eq!(recorded_parked_startup_buffers(&rgb), Some(1));
    assert_eq!(recorded_parked_startup_buffers(&ir), Some(2));

    // Case 3: Neither parks -> both omit parked_startup_buffers.
    let mut rgb = stream_with_deltas(contracts::StreamRole::Rgb, &floor_deltas(400));
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &floor_deltas(400));
    establish_concurrent_rate(&mut rgb, &mut ir).expect("clean concurrent fill");
    assert_eq!(recorded_parked_startup_buffers(&rgb), None);
    assert_eq!(recorded_parked_startup_buffers(&ir), None);
}

#[test]
fn paired_rate_evidence_counts_startup_buffers_parked_during_rgb_priming() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    // Case 1: RGB parks 2 during priming before IR starts, then paired fill sees 0 parks.
    // Must report 2 parked on RGB without triggering a second paired-fill retry pass.
    let mut rgb = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(400)),
            parks_remaining: 2,
        },
        role_config(contracts::StreamRole::Rgb),
    );
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &floor_deltas(400));
    start_rgb_before_ir("rgb", &mut rgb, &ir, &no_progress()).expect("prime rgb");
    establish_concurrent_rate(&mut rgb, &mut ir).expect("paired fill after primed parks");
    assert_eq!(rgb.parked_startup_buffers(), 2);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert_eq!(recorded_parked_startup_buffers(&rgb), Some(2));
    assert_eq!(recorded_parked_startup_buffers(&ir), None);
    assert!(
        rgb.observations.min(ir.observations) <= 40,
        "priming parks must not trigger an extra paired-fill retry pass: rgb={}, ir={}",
        rgb.observations,
        ir.observations
    );

    // Case 2: RGB parks 1 during priming and IR parks 2 during paired fill.
    // Both priming and paired-fill counts must be preserved across the paired retry pass.
    let mut rgb = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(400)),
            parks_remaining: 1,
        },
        role_config(contracts::StreamRole::Rgb),
    );
    let mut ir = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(400)),
            parks_remaining: 2,
        },
        role_config(contracts::StreamRole::Ir),
    );
    start_rgb_before_ir("rgb", &mut rgb, &ir, &no_progress()).expect("prime rgb");
    establish_concurrent_rate(&mut rgb, &mut ir).expect("paired retry after IR parks");
    assert_eq!(rgb.parked_startup_buffers(), 1);
    assert_eq!(ir.parked_startup_buffers(), 2);
    assert_eq!(recorded_parked_startup_buffers(&rgb), Some(1));
    assert_eq!(recorded_parked_startup_buffers(&ir), Some(2));

    // Case 3: Neither priming nor paired fill parks -> both stay 0 / omitted.
    let mut rgb = stream_with_deltas(contracts::StreamRole::Rgb, &floor_deltas(400));
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &floor_deltas(400));
    start_rgb_before_ir("rgb", &mut rgb, &ir, &no_progress()).expect("clean prime");
    establish_concurrent_rate(&mut rgb, &mut ir).expect("clean paired fill");
    assert_eq!(rgb.parked_startup_buffers(), 0);
    assert_eq!(ir.parked_startup_buffers(), 0);
    assert_eq!(recorded_parked_startup_buffers(&rgb), None);
    assert_eq!(recorded_parked_startup_buffers(&ir), None);

    // Case 4: RGB parks 1 during priming, then paired fill fails with 0 paired parks -> cleared.
    let mut rgb = TrackedStream::new(
        MultiParkQueue {
            inner: delta_queue(&floor_deltas(4)),
            parks_remaining: 1,
        },
        role_config(contracts::StreamRole::Rgb),
    );
    let mut ir = stream_with_deltas(contracts::StreamRole::Ir, &floor_deltas(4));
    start_rgb_before_ir("rgb", &mut rgb, &ir, &no_progress()).expect("prime rgb before failure");
    assert!(establish_concurrent_rate(&mut rgb, &mut ir).is_err());
    assert_eq!(rgb.parked_startup_buffers(), 0);
    assert_eq!(ir.parked_startup_buffers(), 0);
}

#[test]
fn failed_pass_after_parked_startup_clears_parked_buffer_count() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    // Pass 1 parks 1 on IR; Pass 2 runs out of frames and fails.
    let (mut rgb, mut ir) = parked_pair(6, &floor_deltas(9), Duration::ZERO);
    let err = establish_concurrent_rate(&mut rgb, &mut ir).unwrap_err();
    assert!(err.to_string().contains("fixture exhausted"), "{err}");
    assert_eq!(rgb.parked_startup_buffers, 0);
    assert_eq!(ir.parked_startup_buffers, 0);

    // Replace both streams via recovery and establish cleanly: must not inherit stale count.
    let mut rgb_replacement = Some(PacedQueue {
        inner: delta_queue(&floor_deltas(200)),
        interval: Duration::ZERO,
        before_rendezvous: 0,
        rendezvous: None,
        park_delay: None,
    });
    let mut ir_replacement = Some(PacedQueue {
        inner: delta_queue(&floor_deltas(200)),
        interval: Duration::ZERO,
        before_rendezvous: 0,
        rendezvous: None,
        park_delay: None,
    });
    let _ = rgb.take();
    let _ = ir.take();
    rgb.install_recovered(&mut rgb_replacement).unwrap();
    ir.install_recovered(&mut ir_replacement).unwrap();
    establish_concurrent_rate(&mut rgb, &mut ir).expect("clean fill after recovery");
    assert_eq!(recorded_parked_startup_buffers(&rgb), None);
    assert_eq!(recorded_parked_startup_buffers(&ir), None);
}

#[test]
fn diagnostic_stream_without_rate_amortization_never_reads_writes_or_invalidates_cache() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let node = "/dev/video-diag-unamortized";
    let key = rate_amortization::Key::new(node, contracts::StreamRole::Rgb);

    // Pre-seed a fresh authentication completion in ADR-0021's cache.
    rate_amortization::test_support::force_completion(key.clone(), Some(std::time::Instant::now()));
    assert!(rate_amortization::amortizable(&key));

    // A diagnostic stream built without an amortization key must ignore the cached
    // completion, collect a genuine full 30-delta window, and leave the cache intact.
    let mut diag = TrackedStream::new(
        delta_queue(&floor_deltas(40)),
        role_config(contracts::StreamRole::Rgb),
    );
    diag.amort_key = Some(key.clone());
    diag.disable_rate_amortization();
    assert!(diag.amort_key.is_none());
    diag.fill_rate_evidence().expect("full diagnostic fill");
    assert!(matches!(
        diag.rate_evidence,
        Some(TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Rgb,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            ..
        })
    ));
    assert!(
        rate_amortization::amortizable(&key),
        "diagnostic fill must not invalidate authentication's amortization cache"
    );

    // Even invalidation on a diagnostic stream fault must leave authentication's entry intact.
    diag.invalidate_rate_evidence();
    assert!(
        rate_amortization::amortizable(&key),
        "diagnostic fault invalidation must not evict authentication's amortization cache"
    );

    // And with an empty cache, a diagnostic fill must never insert a new completion.
    rate_amortization::test_support::force_completion(key.clone(), None);
    assert!(!rate_amortization::amortizable(&key));
    let mut cold_diag = TrackedStream::new(
        delta_queue(&floor_deltas(40)),
        role_config(contracts::StreamRole::Rgb),
    );
    cold_diag.fill_rate_evidence().expect("cold diagnostic fill");
    assert!(
        !rate_amortization::amortizable(&key),
        "diagnostic fill must never populate authentication's amortization cache"
    );
}
