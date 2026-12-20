// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use crate::{IrSession, RgbSession, MAX_RATE_FILL_ATTEMPTS};
use irlume_common::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};

/// Process captured evidence on the calling thread while both queues are serviced.
///
/// Use after [`crate::capture_pair_with`] on the same held sessions. Each queue
/// is drained independently, preserving delivered-rate, continuity, lease and
/// IR metadata/privacy checks. Neither processing nor its result needs `Send`.
/// An authentication result may remain nested inside the outer transport result.
///
/// Both scoped workers are joined, including their in-flight tail dequeues,
/// before a result is returned. Caller-owned sessions remain held; this function
/// neither captures a new pair nor recovers a failed stream. Cancellation is
/// cooperative at returned driver-call boundaries and cannot interrupt the
/// processing callback. Each worker has a bounded discard budget.
///
/// # Errors
/// Returns cancellation, deadline, stale-lease or either worker's transport
/// error, discarding even a successful processing result. The caller must also
/// discard any authentication evidence the callback mutated outside its return
/// value; this function cannot roll back callback side effects.
///
/// # Panics
/// Resumes a processing or drain panic after both workers have been joined.
pub fn process_pair_while_draining<T>(
    rgb: &mut RgbSession<'_>,
    ir: &mut IrSession<'_>,
    process: impl FnOnce() -> T,
) -> Result<T> {
    let mut started = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        check_pair(rgb, ir)?;
        started = true;
        let rgb_lease = rgb.cam.lease.clone();
        let ir_lease = ir.cam.lease.clone();
        process_with_pair_drains(
            process,
            || rgb_lease.run_active(|| rgb.discard_frame_retaining()),
            || ir_lease.run_active(|| ir.discard_frame_retaining()),
        )
    }));
    let mut pair = (rgb, ir);
    finish_pair_while_draining(
        &mut pair,
        result,
        |(rgb, ir)| {
            if started {
                check_controls(rgb, ir)
            } else {
                Ok(())
            }
        },
        |(rgb, ir)| check_leases(rgb, ir),
        |(rgb, ir)| {
            rgb.clear_retained_probe_frames();
            ir.clear_retained_probe_frames();
        },
    )
}

pub(super) fn finish_pair_while_draining<S, T>(
    state: &mut S,
    result: std::thread::Result<Result<T>>,
    check_control: impl FnOnce(&S) -> Result<()>,
    check_lease: impl FnOnce(&S) -> Result<()>,
    clear_both: impl FnOnce(&mut S),
) -> Result<T> {
    let result = result.and_then(|processed| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            finish_processing(processed, || check_control(state), || check_lease(state))
        }))
    });
    if !matches!(result, Ok(Ok(_))) {
        clear_both(state);
    }
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn check_pair(rgb: &RgbSession<'_>, ir: &IrSession<'_>) -> Result<()> {
    check_controls(rgb, ir)?;
    check_leases(rgb, ir)
}

fn check_controls(rgb: &RgbSession<'_>, ir: &IrSession<'_>) -> Result<()> {
    merge_checks(rgb.stream.control.check(), ir.stream.control.check())
}

fn check_leases(rgb: &RgbSession<'_>, ir: &IrSession<'_>) -> Result<()> {
    rgb.cam
        .lease
        .require_endpoint(&rgb.cam.device)
        .and_then(|()| ir.cam.lease.require_endpoint(&ir.cam.device))
        .map_err(|error| Error::Hardware(error.to_string()))
}

// This final gate is also reached on transport failure so request control can
// take precedence before the caller classifies a camera fault.
pub(super) fn finish_processing<T>(
    processed: Result<T>,
    check_control: impl FnOnce() -> Result<()>,
    check_lease: impl FnOnce() -> Result<()>,
) -> Result<T> {
    match (processed, check_control()) {
        (Ok(result), Ok(())) => {
            check_lease()?;
            Ok(result)
        }
        (Err(transport), Err(control)) => Err(prefer_control_error(transport, control)),
        (Err(transport), Ok(())) => Err(transport),
        (Ok(_), Err(control)) => Err(control),
    }
}

fn merge_checks(first: Result<()>, second: Result<()>) -> Result<()> {
    match (first, second) {
        (Err(first), Err(second)) => Err(prefer_control_error(first, second)),
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn prefer_control_error(first: Error, second: Error) -> Error {
    // A request cancellation must not become a hardware fallback, even when
    // the other worker observed its deadline or a transport error first.
    match (first, second) {
        (error @ Error::Preempted(_), _) | (_, error @ Error::Preempted(_)) => error,
        (error @ Error::DeadlineExpired, _) | (_, error @ Error::DeadlineExpired) => error,
        (first, _) => first,
    }
}

/// Discard frames on both queues until the startup worker signals completion.
/// A drain failure also sets `stop` to release the other queue.
///
/// # Errors
/// Returns control, lease or stream failures, including a bounded drain overrun.
///
/// # Panics
/// Propagates a drain panic after the companion worker exits.
pub fn discard_pair_until_ready(
    rgb: &mut RgbSession<'_>,
    ir: &mut IrSession<'_>,
    stop: &AtomicBool,
) -> Result<()> {
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    rgb.clear_retained_probe_frames();
    ir.clear_retained_probe_frames();
    check_pair(rgb, ir)?;
    let rgb_lease = rgb.cam.lease.clone();
    let ir_lease = ir.cam.lease.clone();
    let result = discard_until_ready(
        stop,
        || rgb_lease.run_active(|| rgb.discard_frame()),
        || ir_lease.run_active(|| ir.discard_frame()),
    );
    finish_processing(result, || check_controls(rgb, ir), || check_leases(rgb, ir))
}

fn discard_until_ready(
    stop: &AtomicBool,
    rgb: impl FnMut() -> Result<()> + Send,
    ir: impl FnMut() -> Result<()> + Send,
) -> Result<()> {
    std::thread::scope(|scope| {
        let rgb = scope.spawn(crate::hostfs::inherit(|| drain_until_finished(stop, rgb)));
        let ir = drain_until_finished(stop, ir);
        let rgb = rgb
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        merge_checks(rgb, ir)
    })
}

#[test]
fn startup_wait_services_both_queues_until_ready_or_failed() {
    let stop = AtomicBool::new(false);
    let mut rgb = 0;
    let mut ir = 0;
    let (rgb_tx, rgb_rx) = std::sync::mpsc::channel();
    let (ir_tx, ir_rx) = std::sync::mpsc::channel();
    let timeout = std::time::Duration::from_secs(5);
    let (rgb_count, ir_count, signal) = (&mut rgb, &mut ir, &stop);
    discard_until_ready(
        &stop,
        move || {
            *rgb_count += 1;
            rgb_tx.send(()).unwrap();
            ir_rx.recv_timeout(timeout).unwrap();
            signal.store(true, Ordering::Release);
            Ok(())
        },
        move || {
            *ir_count += 1;
            ir_tx.send(()).unwrap();
            rgb_rx.recv_timeout(timeout).unwrap();
            signal.store(true, Ordering::Release);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!((rgb, ir), (1, 1));
    discard_until_ready(&stop, || unreachable!(), || unreachable!()).unwrap();
    stop.store(false, Ordering::Release);
    let error = discard_until_ready(
        &stop,
        || Err(Error::DeadlineExpired),
        || Err(Error::DeadlineExpired),
    );
    assert!(matches!(error, Err(Error::DeadlineExpired)));
    assert!(stop.load(Ordering::Acquire));
}

struct Finished<'a>(&'a AtomicBool);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) fn drain_until_finished(
    finished: &AtomicBool,
    mut drain: impl FnMut() -> Result<()>,
) -> Result<()> {
    // A transport error or panic must also release the companion worker.
    let _finished = Finished(finished);
    for _ in 0..2 * MAX_RATE_FILL_ATTEMPTS {
        if finished.load(Ordering::Acquire) {
            return Ok(());
        }
        drain()?;
    }
    if finished.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(Error::Hardware(
            "paired processing exceeded its bounded drain".into(),
        ))
    }
}

/// Run processing while servicing both queues; exposed to downstream tests
/// through `test_support` only.
///
/// # Errors
/// Returns a drain failure even if processing succeeded.
///
/// # Panics
/// Propagates a worker or processing panic after joining both workers.
pub fn process_with_pair_drains<T>(
    process: impl FnOnce() -> T,
    rgb_drain: impl FnMut() -> Result<()> + Send,
    ir_drain: impl FnMut() -> Result<()> + Send,
) -> Result<T> {
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // Declare before spawning: a failed second spawn must not strand the
        // first worker while the scope waits for it to terminate.
        let completion = Finished(&finished);
        let rgb = scope.spawn(crate::hostfs::inherit(|| {
            drain_until_finished(&finished, rgb_drain)
        }));
        let ir = scope.spawn(crate::hostfs::inherit(|| {
            drain_until_finished(&finished, ir_drain)
        }));
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(process));
        drop(completion);
        let rgb = rgb.join();
        let ir = ir.join();
        // Join both before propagating either panic or error. A successful
        // callback result is still discarded if an in-flight dequeue failed.
        let result = processed.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let rgb = rgb.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let ir = ir.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        merge_checks(rgb, ir)?;
        Ok(result)
    })
}
