// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use contracts::StreamRole::{self, Ir, Rgb};
use rate_amortization::{test_support::*, Key, MAX_STALENESS};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Instant;

const NODE: &str = "fixture:paired-ir-renewal";

fn key(role: StreamRole) -> Key {
    Key::new(NODE, role)
}

fn fill(
    role: StreamRole,
    prior: Option<Instant>,
    early_gap: bool,
) -> TrackedStream<QueuedContinuityFixture> {
    force_completion(key(role), prior);
    let mut stream = stream_with_deltas(role, &[33_333; 130]).with_rate_amortization(NODE);
    if early_gap {
        for frame in stream.stream_mut().unwrap().metadata.iter_mut().skip(2) {
            frame.sequence += 2;
        }
    }
    drain_until_both_ready(
        &mut stream,
        &AtomicUsize::new(1),
        &AtomicBool::new(false),
        &mut 0,
    )
    .unwrap();
    stream
}

#[test]
fn full_windows_after_a_probe_refresh_only_ir_at_the_measurement() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let old = Instant::now() - Duration::from_secs(20 * 3600);
    for rgb_prior in [old, old - MAX_STALENESS] {
        let mut rgb = fill(Rgb, Some(rgb_prior), true);
        let mut ir = fill(Ir, Some(old), false);
        let reference = completion_instant(&key(Rgb));
        assert_eq!(recorded_evidence(&ir).1, 5);
        assert_eq!(
            recorded_evidence(&rgb).1,
            if rgb_prior == old { 5 } else { 30 }
        );
        for _ in 0..25 {
            rgb.next().unwrap();
            ir.next().unwrap();
        }
        let before = Instant::now();
        ir.next().unwrap();
        let after = Instant::now();
        let renewal = IrRateRenewal::from_streams(&mut rgb, &mut ir).unwrap();
        assert!(IrRateRenewal::from_streams(&mut rgb, &mut ir).is_none());
        assert_eq!(completion_instant(&key(Ir)), Some(old));
        renewal.commit();
        let measured = completion_instant(&key(Ir)).unwrap();
        assert!((before..=after).contains(&measured));
        assert_eq!(completion_instant(&key(Rgb)), reference);
        assert_eq!(recorded_evidence(&ir).1, 5);
    }
    for role in [Rgb, Ir] {
        force_completion(key(role), None);
    }
}

#[test]
fn either_partial_ring_or_a_gap_after_admission_withholds_renewal() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let old = Instant::now() - Duration::from_secs(60);
    for case in [
        "short",
        "late gap",
        "early IR",
        "cold",
        "revoked",
        "failed tail",
        "unchecked discard",
        "new epoch",
    ] {
        for role in [Rgb, Ir] {
            let prior = |side| (case != "cold" || role != side).then_some(old);
            let mut rgb = fill(Rgb, prior(Rgb), true);
            let mut ir = fill(Ir, prior(Ir), case == "early IR");
            for (side, stream) in [(Rgb, &mut rgb), (Ir, &mut ir)] {
                if role == side && case == "late gap" {
                    for f in &mut stream.stream_mut().unwrap().metadata {
                        f.sequence += 1;
                    }
                    // The gap can precede the first non-startup frame.
                    stream.next_discarded().unwrap();
                }
                for _ in 0..if role == side && case == "short" {
                    24
                } else {
                    31
                } {
                    stream.next().unwrap();
                }
                if role == side && case == "revoked" {
                    reset_paired_rate_admission(stream);
                }
                if role == side && case == "failed tail" {
                    stream.stream_mut().unwrap().metadata.clear();
                    assert!(stream.next().is_err());
                }
                if role == side && case == "unchecked discard" {
                    stream.next_discarded().unwrap();
                }
                if role == side && case == "new epoch" {
                    stream.sequence.begin_new_epoch().unwrap();
                }
            }
            assert!(
                IrRateRenewal::from_streams(&mut rgb, &mut ir).is_none(),
                "{role:?} {case}"
            );
        }
    }
    for role in [Rgb, Ir] {
        force_completion(key(role), None);
    }
}

#[test]
fn publication_matches_both_admissions_and_rechecks_age_and_cancellation() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let old = Instant::now() - Duration::from_secs(3600);
    for case in [
        "same rgb",
        "new ir",
        "remove rgb",
        "remove ir",
        "expired",
        "disabled",
        "cancel rgb",
        "cancel ir",
        "boundary",
    ] {
        let mut rgb = fill(Rgb, Some(old), false);
        let mut ir = fill(Ir, Some(old), false);
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        let controlled = if case == "cancel rgb" {
            &mut rgb
        } else {
            &mut ir
        };
        controlled.control = CaptureControl::new(
            no_progress(),
            std::sync::Arc::new(move || signal.load(std::sync::atomic::Ordering::Acquire)),
        );
        for _ in 0..25 {
            rgb.next().unwrap();
            ir.next().unwrap();
        }
        let renewal = IrRateRenewal::from_streams(&mut rgb, &mut ir).unwrap();
        let _off = (case == "disabled")
            .then(|| crate::testenv::EnvGuard::set("IRLUME_RATE_AMORTIZATION", "0"));
        match case {
            "same rgb" => force_completion(key(Rgb), Some(old)),
            "new ir" => force_completion(key(Ir), Some(Instant::now())),
            "remove rgb" => rate_amortization::invalidate(&key(Rgb)),
            "remove ir" => rate_amortization::invalidate(&key(Ir)),
            "cancel rgb" | "cancel ir" => {
                cancelled.store(true, std::sync::atomic::Ordering::Release)
            }
            _ => {}
        }
        let times = || [Rgb, Ir].map(|role| completion_instant(&key(role)));
        let before = times();
        renewal
            .commit_at(|| old + MAX_STALENESS + Duration::from_nanos(u64::from(case == "expired")));
        if case == "boundary" {
            assert_eq!(times()[0], Some(old));
            assert!(times()[1].unwrap() > old);
        } else {
            assert_eq!(times(), before, "{case}");
        }
    }
    for role in [Rgb, Ir] {
        force_completion(key(role), None);
    }
}

#[test]
fn stale_rgb_must_pass_at_its_own_decision_and_at_pair_completion() {
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let old = Instant::now() - Duration::from_secs(90);
    for fail_first in [true, false] {
        force_completion(key(Rgb), Some(old - MAX_STALENESS));
        let mut deltas = vec![33_333; 100];
        let start = rate_gate::startup_flush(Rgb) + if fail_first { 0 } else { 30 };
        deltas[start..start + 30].fill(200_000); // 5 fps is below the 7.5 fps RGB floor.
        let mut rgb = stream_with_deltas(Rgb, &deltas).with_rate_amortization(NODE);
        drain_until_both_ready_with_parked(
            &mut rgb,
            &AtomicUsize::new(1),
            &AtomicBool::new(false),
            &mut 0,
            None,
        )
        .unwrap();
        assert_eq!(rgb.full_rate_passed(), !fail_first);
        for _ in 0..30 {
            rgb.next_discarded().unwrap();
        }
        assert_eq!(rgb.full_rate_passed(), fail_first);
        record_paired_rate_completion(
            &mut rgb,
            PairedRateCompletion {
                completed_at: Instant::now(),
                startup_flush_settled: false,
            },
        );
        for _ in 0..30 {
            rgb.next_discarded().unwrap();
        }
        rgb.next().unwrap();
        let mut ir = fill(Ir, Some(old), false);
        for _ in 0..25 {
            ir.next().unwrap();
        }
        assert!(IrRateRenewal::from_streams(&mut rgb, &mut ir).is_none());
        assert_eq!(completion_instant(&key(Ir)), Some(old));
    }
    for role in [Rgb, Ir] {
        force_completion(key(role), None);
    }
}

#[test]
fn ir_rate_renewal_preserves_startup_flush_settled_flag() {
    struct ClearNode;
    impl Drop for ClearNode {
        fn drop(&mut self) {
            for role in [Rgb, Ir] {
                force_completion(key(role), None);
            }
        }
    }
    let _lock = crate::testenv::env_lock();
    let _env = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _adaptive = crate::testenv::EnvGuard::unset("IRLUME_ADAPTIVE_IR_FLUSH");
    let _cleanup = ClearNode;
    let old = Instant::now() - Duration::from_secs(90);
    for (settled, revoke_before_commit) in [(true, false), (false, false), (true, true)] {
        let mut rgb = fill(Rgb, Some(old), false);
        rate_amortization::test_support::force_completion_with_flush(key(Ir), Some(old), settled);
        let mut ir = stream_with_deltas(Ir, &[33_333; 130]).with_rate_amortization(NODE);
        let mut noop = |_: Option<DequeuePhase>, _: u64| None;
        let completion = drain_until_both_ready_with_obs_hook(
            &mut ir,
            &AtomicUsize::new(1),
            &AtomicBool::new(false),
            &mut 0,
            None,
            true,
            None,
            &mut noop,
        )
        .unwrap();
        // Partial warm probe must never extend the 24-hour completion instant.
        record_paired_rate_completion(&mut ir, completion);
        assert_eq!(completion_instant(&key(Ir)), Some(old));
        for _ in 0..25 {
            rgb.next().unwrap();
            ir.next().unwrap();
        }
        let renewal = IrRateRenewal::from_streams(&mut rgb, &mut ir)
            .expect("clean steady probe-admitted streams build a renewal");
        if revoke_before_commit {
            rate_amortization::revoke_startup_flush_settled(&key(Ir));
        }
        renewal.commit_at(Instant::now);
        assert!(completion_instant(&key(Ir)).unwrap() > old);
        let expected = settled && !revoke_before_commit;
        assert_eq!(
            rate_amortization::test_support::startup_flush_settled(&key(Ir)),
            expected,
            "renewal must preserve live startup_flush_settled={expected} (initial={settled}, revoked={revoke_before_commit})"
        );
    }
}
