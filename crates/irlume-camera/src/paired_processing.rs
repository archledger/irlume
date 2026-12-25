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
            || {
                revoke_on_drain_fault(
                    rgb_lease.run_active(|| rgb.discard_frame_retaining()),
                    || rgb.invalidate_rate_evidence(),
                )
            },
            || {
                revoke_on_drain_fault(ir_lease.run_active(|| ir.discard_frame_retaining()), || {
                    ir.invalidate_rate_evidence()
                })
            },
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

pub(super) fn revoke_on_drain_fault(result: Result<()>, revoke: impl FnOnce()) -> Result<()> {
    if let Err(error) = &result {
        if !matches!(error, Error::Preempted(_) | Error::DeadlineExpired) {
            revoke();
        }
    }
    result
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

fn check_rgb_lease(rgb: &RgbSession<'_>) -> Result<()> {
    rgb.cam
        .lease
        .require_endpoint(&rgb.cam.device)
        .map_err(|error| Error::Hardware(error.to_string()))
}

fn check_rgb(rgb: &RgbSession<'_>) -> Result<()> {
    rgb.stream.control.check()?;
    check_rgb_lease(rgb)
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

pub(super) fn merge_checks(first: Result<()>, second: Result<()>) -> Result<()> {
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

/// How a startup wait ended when neither queue failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum StartupWait {
    /// The startup worker signalled completion within the drain bound.
    Ready,
    /// A queue reached the drain bound before the startup worker signalled
    /// completion. Neither stream reported a fault.
    Exhausted,
}

/// Discards each queue of one held pair may spend while it waits for the
/// enrollment: the startup wait and the post-load authorization service draw
/// on the same per-queue bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupDrainBudget {
    rgb: usize,
    ir: usize,
}

impl Default for StartupDrainBudget {
    fn default() -> Self {
        Self {
            rgb: 2 * MAX_RATE_FILL_ATTEMPTS,
            ir: 2 * MAX_RATE_FILL_ATTEMPTS,
        }
    }
}

/// Discard frames on both queues until the startup worker signals completion.
/// Each queue spends its share of `budget` and reports
/// [`StartupWait::Exhausted`] when it runs out first. Either queue's exit also
/// sets `stop` to release the other queue.
///
/// # Errors
/// Returns control, lease or stream failures from either queue. These take
/// precedence over [`StartupWait::Exhausted`].
///
/// # Panics
/// Propagates a drain panic after the companion worker exits.
pub fn discard_pair_until_ready(
    rgb: &mut RgbSession<'_>,
    ir: &mut IrSession<'_>,
    stop: &AtomicBool,
    budget: &mut StartupDrainBudget,
) -> Result<StartupWait> {
    if stop.load(Ordering::Acquire) {
        return Ok(StartupWait::Ready);
    }
    rgb.clear_retained_probe_frames();
    ir.clear_retained_probe_frames();
    check_pair(rgb, ir)?;
    let rgb_lease = rgb.cam.lease.clone();
    let ir_lease = ir.cam.lease.clone();
    let result = discard_until_ready(
        stop,
        budget,
        || rgb_lease.run_active(|| rgb.discard_startup_frame()),
        || ir_lease.run_active(|| ir.discard_frame()),
    );
    finish_processing(result, || check_controls(rgb, ir), || check_leases(rgb, ir))
}

/// Warm up one RGB session (stream start, recovery discards, stale-ROI reset,
/// AE settle, and delivered-rate window fill) and, if `stop` has not risen yet,
/// keep discarding validated frames until the overlapped enrollment loader
/// finishes or `budget` runs out.
///
/// Only validated discards run here: no frame pixels are decoded or retained.
///
/// # Errors
/// Returns control, lease, warm-up, rate, continuity, or transport failures.
/// These take precedence over [`StartupWait::Exhausted`].
pub fn warm_up_rgb_until_ready(
    rgb: &mut RgbSession<'_>,
    stop: &AtomicBool,
    budget: &mut StartupDrainBudget,
) -> Result<StartupWait> {
    finish_processing(
        Ok(()),
        || rgb.stream.control.check(),
        || check_rgb_lease(rgb),
    )?;
    rgb.clear_retained_probe_frames();
    let rgb_lease = rgb.cam.lease.clone();
    let established = rgb_lease.run_active(|| rgb.establish_rate_window());
    if let Err(error) = established {
        return finish_processing(
            Err(error),
            || rgb.stream.control.check(),
            || check_rgb_lease(rgb),
        );
    }
    if stop.load(Ordering::Acquire) {
        return finish_processing(
            Ok(StartupWait::Ready),
            || rgb.stream.control.check(),
            || check_rgb_lease(rgb),
        );
    }
    rgb.clear_retained_probe_frames();
    finish_processing(
        Ok(()),
        || rgb.stream.control.check(),
        || check_rgb_lease(rgb),
    )?;
    let result = wait_until_ready(stop, &mut budget.rgb, || {
        rgb_lease.run_active(|| rgb.discard_startup_frame())
    });
    finish_processing(
        result,
        || rgb.stream.control.check(),
        || check_rgb_lease(rgb),
    )
}

fn discard_until_ready(
    stop: &AtomicBool,
    budget: &mut StartupDrainBudget,
    rgb: impl FnMut() -> Result<()> + Send,
    ir: impl FnMut() -> Result<()> + Send,
) -> Result<StartupWait> {
    let StartupDrainBudget {
        rgb: rgb_left,
        ir: ir_left,
    } = budget;
    std::thread::scope(|scope| {
        let rgb = scope.spawn(crate::hostfs::inherit(|| {
            wait_until_ready(stop, rgb_left, rgb)
        }));
        let ir = wait_until_ready(stop, ir_left, ir);
        let rgb = rgb
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        merge_waits(rgb, ir)
    })
}

// One queue's startup wait with the shared drain bound. Running out of the
// bound is a typed result, not a stream fault. Any exit releases the companion.
fn wait_until_ready(
    ready: &AtomicBool,
    left: &mut usize,
    mut drain: impl FnMut() -> Result<()>,
) -> Result<StartupWait> {
    let _release = Finished(ready);
    while *left > 0 {
        if ready.load(Ordering::Acquire) {
            return Ok(StartupWait::Ready);
        }
        drain()?;
        *left -= 1;
    }
    Ok(if ready.load(Ordering::Acquire) {
        StartupWait::Ready
    } else {
        StartupWait::Exhausted
    })
}

/// Keep both queues of a held pair serviced while `authorize` runs on the
/// calling thread, after the enrollment load has finished.
///
/// Each queue polls for a readable frame with a short readiness timeout,
/// enforcing control, lease and IR privacy, and discards only a frame that is
/// already readable, so a finished authorization does not wait for a new
/// frame. A discard already in progress, a blocking driver call or scheduling
/// delay can still hold the join for longer. Discards are validated
/// and retained nowhere: a discard invalidates any retained startup frames,
/// and when nothing was discarded they stay eligible for the first burst. The
/// service spends what `budget` has left after the startup wait.
///
/// The authorization result is always returned. The service result reports
/// control, lease or stream failures from either queue ahead of
/// [`StartupWait::Exhausted`], and cancellation or expiry ahead of both.
///
/// # Panics
/// Resumes an authorization or service panic after both workers have joined.
pub fn serve_pair_while_authorizing<T>(
    rgb: &mut RgbSession<'_>,
    ir: &mut IrSession<'_>,
    budget: &mut StartupDrainBudget,
    authorize: impl FnOnce() -> T,
) -> (T, Result<StartupWait>) {
    let (authorized, served) = match check_pair(rgb, ir) {
        Ok(()) => {
            let (authorized, served) = serve_while(budget, rgb, ir, authorize);
            let served =
                finish_processing(served, || check_controls(rgb, ir), || check_leases(rgb, ir));
            (authorized, served)
        }
        // Nothing can be serviced, but the caller still needs the decision.
        Err(error) => (authorize(), Err(error)),
    };
    if !matches!(served, Ok(StartupWait::Ready)) {
        rgb.clear_retained_probe_frames();
        ir.clear_retained_probe_frames();
    }
    (authorized, served)
}

/// Keep one held RGB session serviced with validated discards while `authorize`
/// runs on the calling thread after an overlapped enrollment load finishes.
///
/// Mirrors [`serve_pair_while_authorizing`] for RGB-only sessions so the V4L2
/// queue cannot overflow during post-load authorization and policy checks.
///
/// # Panics
/// Resumes an authorization or service panic after the service worker joins.
pub fn serve_rgb_while_authorizing<T>(
    rgb: &mut RgbSession<'_>,
    budget: &mut StartupDrainBudget,
    authorize: impl FnOnce() -> T,
) -> (T, Result<StartupWait>) {
    let (authorized, served) = match check_rgb(rgb) {
        Ok(()) => {
            let (authorized, served) = serve_rgb_while(budget, rgb, authorize);
            let served = finish_processing(
                served,
                || rgb.stream.control.check(),
                || check_rgb_lease(rgb),
            );
            (authorized, served)
        }
        Err(error) => (authorize(), Err(error)),
    };
    if !matches!(served, Ok(StartupWait::Ready)) {
        rgb.clear_retained_probe_frames();
    }
    (authorized, served)
}

fn serve_rgb_while<T>(
    budget: &mut StartupDrainBudget,
    rgb: &mut (impl ServedQueue + Send),
    authorize: impl FnOnce() -> T,
) -> (T, Result<StartupWait>) {
    let finished = AtomicBool::new(false);
    let rgb_left = &mut budget.rgb;
    std::thread::scope(|scope| {
        let finished = &finished;
        let completion = Finished(finished);
        let rgb = scope.spawn(crate::hostfs::inherit(move || {
            serve_until_finished(finished, rgb_left, rgb)
        }));
        let authorized = std::panic::catch_unwind(std::panic::AssertUnwindSafe(authorize));
        drop(completion);
        let rgb = rgb.join();
        let authorized = authorized.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let rgb = rgb.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (authorized, rgb)
    })
}

// The post-load service's readiness timeout, not a bound on the join: a
// discard already in progress (whose dequeue polls again), a blocking driver
// call or scheduling delay can extend it. When the IR stream must keep its
// privacy shutter released, each readiness check reads the privacy control,
// which can cost a device call, so the poll is not shorter.
const SERVICE_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// One held queue as the post-load service sees it.
trait ServedQueue {
    /// Whether a frame is readable now, after at most a short poll.
    fn readable(&mut self) -> Result<bool>;
    /// Validate and discard one frame without retaining it.
    fn discard(&mut self) -> Result<()>;
}

impl ServedQueue for RgbSession<'_> {
    fn readable(&mut self) -> Result<bool> {
        let lease = self.cam.lease.clone();
        lease.run_active(|| {
            crate::poll_ready_within(&mut self.stream, poll_ms())
                .map_err(|error| crate::map_io(&self.cam.device, error))
        })
    }
    // Not `discard_frame`: its lazy AE warm-up can block on several frames.
    // The first burst still runs that warm-up after any ROI reset.
    fn discard(&mut self) -> Result<()> {
        let lease = self.cam.lease.clone();
        lease.run_active(|| {
            self.cam
                .lease
                .require_endpoint(&self.cam.device)
                .map_err(|error| Error::Hardware(error.to_string()))?;
            crate::drain_pair_frame(&mut self.stream, &self.cam.device)
        })
    }
}

fn poll_ms() -> i32 {
    i32::try_from(SERVICE_POLL.as_millis()).unwrap_or(i32::MAX)
}

impl ServedQueue for IrSession<'_> {
    fn readable(&mut self) -> Result<bool> {
        let lease = self.cam.lease.clone();
        lease.run_active(|| self.wait_ready_until(std::time::Instant::now() + SERVICE_POLL))
    }
    fn discard(&mut self) -> Result<()> {
        let lease = self.cam.lease.clone();
        lease.run_active(|| self.discard_frame())
    }
}

fn serve_while<T>(
    budget: &mut StartupDrainBudget,
    rgb: &mut (impl ServedQueue + Send),
    ir: &mut (impl ServedQueue + Send),
    authorize: impl FnOnce() -> T,
) -> (T, Result<StartupWait>) {
    let finished = AtomicBool::new(false);
    let StartupDrainBudget {
        rgb: rgb_left,
        ir: ir_left,
    } = budget;
    std::thread::scope(|scope| {
        let finished = &finished;
        // Declare before spawning: a failed second spawn must not strand the
        // first worker while the scope waits for it to terminate.
        let completion = Finished(finished);
        let rgb = scope.spawn(crate::hostfs::inherit(move || {
            serve_until_finished(finished, rgb_left, rgb)
        }));
        let ir = scope.spawn(crate::hostfs::inherit(move || {
            serve_until_finished(finished, ir_left, ir)
        }));
        let authorized = std::panic::catch_unwind(std::panic::AssertUnwindSafe(authorize));
        drop(completion);
        let rgb = rgb.join();
        let ir = ir.join();
        let authorized = authorized.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let rgb = rgb.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let ir = ir.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (authorized, merge_waits(rgb, ir))
    })
}

// One queue's post-load service: discard only frames that are already
// readable, spending what the startup wait left of the bound. Any exit
// releases the companion.
fn serve_until_finished(
    finished: &AtomicBool,
    left: &mut usize,
    queue: &mut impl ServedQueue,
) -> Result<StartupWait> {
    let _release = Finished(finished);
    while !finished.load(Ordering::Acquire) {
        // A frame that is readable only once authorization has finished stays
        // queued for the first burst.
        if !queue.readable()? || finished.load(Ordering::Acquire) {
            continue;
        }
        let Some(next) = left.checked_sub(1) else {
            return Ok(StartupWait::Exhausted);
        };
        queue.discard()?;
        *left = next;
    }
    Ok(StartupWait::Ready)
}

// A queue released by its companion reports `Ready`, so the companion's own
// fault or exhaustion decides the pair.
fn merge_waits(first: Result<StartupWait>, second: Result<StartupWait>) -> Result<StartupWait> {
    match (first, second) {
        (Err(first), Err(second)) => Err(prefer_control_error(first, second)),
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(StartupWait::Exhausted), _) | (_, Ok(StartupWait::Exhausted)) => {
            Ok(StartupWait::Exhausted)
        }
        (Ok(StartupWait::Ready), Ok(StartupWait::Ready)) => Ok(StartupWait::Ready),
    }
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
    let mut budget = StartupDrainBudget::default();
    let wait = discard_until_ready(
        &stop,
        &mut budget,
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
    );
    assert_eq!(wait.unwrap(), StartupWait::Ready);
    assert_eq!((rgb, ir), (1, 1));
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    assert_eq!(
        (budget.rgb, budget.ir),
        (BOUND - 1, BOUND - 1),
        "each queue spends its own share of the bound"
    );
    let wait = discard_until_ready(&stop, &mut budget, || unreachable!(), || unreachable!());
    assert_eq!(wait.unwrap(), StartupWait::Ready);
    assert_eq!((budget.rgb, budget.ir), (BOUND - 1, BOUND - 1));
    stop.store(false, Ordering::Release);
    let error = discard_until_ready(
        &stop,
        &mut budget,
        || Err(Error::DeadlineExpired),
        || Err(Error::DeadlineExpired),
    );
    assert!(matches!(error, Err(Error::DeadlineExpired)));
    assert!(stop.load(Ordering::Acquire));
}

#[test]
fn startup_wait_reports_exhaustion_at_the_shared_drain_bound() {
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    let ready = AtomicBool::new(false);
    let mut drains = 0;
    let mut left = BOUND;
    let wait = wait_until_ready(&ready, &mut left, || {
        drains += 1;
        Ok(())
    });
    assert_eq!(wait.unwrap(), StartupWait::Exhausted);
    assert_eq!(drains, BOUND);
    assert_eq!(left, 0);
    assert!(
        ready.load(Ordering::Acquire),
        "exhaustion releases the companion"
    );

    // Completion signalled during the final allowed drain is still ready.
    ready.store(false, Ordering::Release);
    let mut drains = 0;
    let mut left = BOUND;
    let wait = wait_until_ready(&ready, &mut left, || {
        drains += 1;
        if drains == BOUND {
            ready.store(true, Ordering::Release);
        }
        Ok(())
    });
    assert_eq!(wait.unwrap(), StartupWait::Ready);
    assert_eq!(drains, BOUND);

    // A fault on the final allowed drain stays a fault.
    ready.store(false, Ordering::Release);
    let mut drains = 0;
    let mut left = BOUND;
    let wait = wait_until_ready(&ready, &mut left, || {
        drains += 1;
        if drains == BOUND {
            return Err(Error::CameraUnavailable("lease lost".into()));
        }
        Ok(())
    });
    assert!(matches!(wait, Err(Error::CameraUnavailable(_))), "{wait:?}");
    assert_eq!(drains, BOUND);

    // Two healthy queues that outlast the bound end exhausted, not failed.
    let stop = AtomicBool::new(false);
    let (mut rgb, mut ir) = (0, 0);
    let (rgb_count, ir_count) = (&mut rgb, &mut ir);
    let mut budget = StartupDrainBudget::default();
    let wait = discard_until_ready(
        &stop,
        &mut budget,
        move || {
            *rgb_count += 1;
            Ok(())
        },
        move || {
            *ir_count += 1;
            Ok(())
        },
    );
    assert_eq!(wait.unwrap(), StartupWait::Exhausted);
    assert_eq!(rgb.max(ir), BOUND, "({rgb}, {ir})");
    assert!(rgb <= BOUND && ir <= BOUND, "({rgb}, {ir})");
}

#[test]
fn startup_wait_keeps_a_final_drain_fault_over_companion_exhaustion() {
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    let timeout = std::time::Duration::from_secs(5);
    for faulty_rgb in [true, false] {
        let stop = AtomicBool::new(false);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let signal = &stop;
        // The faulty queue enters its final drain, then fails only after the
        // healthy queue has exhausted the bound and released it.
        let mut faulty_drains = 0;
        let faulty = move || {
            faulty_drains += 1;
            if faulty_drains < BOUND {
                return Ok(());
            }
            entered_tx.send(()).unwrap();
            let started = std::time::Instant::now();
            while !signal.load(Ordering::Acquire) {
                assert!(started.elapsed() < timeout, "companion never exhausted");
                std::thread::yield_now();
            }
            Err(Error::CameraUnavailable("lease lost".into()))
        };
        let mut healthy_drains = 0;
        let healthy = move || {
            healthy_drains += 1;
            if healthy_drains == BOUND {
                entered_rx.recv_timeout(timeout).unwrap();
            }
            Ok(())
        };
        let mut budget = StartupDrainBudget::default();
        let wait = if faulty_rgb {
            discard_until_ready(&stop, &mut budget, faulty, healthy)
        } else {
            discard_until_ready(&stop, &mut budget, healthy, faulty)
        };
        assert!(
            matches!(wait, Err(Error::CameraUnavailable(_))),
            "faulty_rgb={faulty_rgb}: {wait:?}"
        );
    }
}

#[test]
fn startup_wait_keeps_control_and_lease_precedence_over_exhaustion() {
    let exhausted = || Ok(StartupWait::Exhausted);
    let deadline = merge_waits(exhausted(), Err(Error::DeadlineExpired));
    assert!(
        matches!(deadline, Err(Error::DeadlineExpired)),
        "{deadline:?}"
    );
    let cancelled = merge_waits(
        Err(Error::Hardware("transport".into())),
        Err(Error::Preempted("cancelled".into())),
    );
    assert!(
        matches!(cancelled, Err(Error::Preempted(_))),
        "{cancelled:?}"
    );
    assert_eq!(
        merge_waits(exhausted(), Ok(StartupWait::Ready)).unwrap(),
        StartupWait::Exhausted
    );
    let control = finish_processing(exhausted(), || Err(Error::DeadlineExpired), || Ok(()));
    assert!(
        matches!(control, Err(Error::DeadlineExpired)),
        "{control:?}"
    );
    let lease = finish_processing(
        exhausted(),
        || Ok(()),
        || Err(Error::CameraUnavailable("stale lease".into())),
    );
    assert!(
        matches!(lease, Err(Error::CameraUnavailable(_))),
        "{lease:?}"
    );
}

#[cfg(test)]
struct FakeQueue<P, D> {
    readable: P,
    discard: D,
}

#[cfg(test)]
impl<P: FnMut() -> Result<bool>, D: FnMut() -> Result<()>> ServedQueue for FakeQueue<P, D> {
    fn readable(&mut self) -> Result<bool> {
        (self.readable)()
    }
    fn discard(&mut self) -> Result<()> {
        (self.discard)()
    }
}

#[test]
fn post_load_service_discards_frames_that_arrive_while_authorization_runs() {
    use std::sync::atomic::AtomicUsize;
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    let timeout = std::time::Duration::from_secs(5);
    let (rgb_arrived, rgb_discarded) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let (ir_arrived, ir_discarded) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let mut rgb = FakeQueue {
        readable: || Ok(rgb_arrived.load(Ordering::Acquire) > rgb_discarded.load(Ordering::Acquire)),
        discard: || {
            rgb_discarded.fetch_add(1, Ordering::AcqRel);
            Ok(())
        },
    };
    let mut ir = FakeQueue {
        readable: || Ok(ir_arrived.load(Ordering::Acquire) > ir_discarded.load(Ordering::Acquire)),
        discard: || {
            ir_discarded.fetch_add(1, Ordering::AcqRel);
            Ok(())
        },
    };
    let mut budget = StartupDrainBudget::default();
    // A slow authorization: frames keep arriving on both queues, and each is
    // discarded before the next arrives, so none waits for the first burst.
    let (authorized, served) = serve_while(&mut budget, &mut rgb, &mut ir, || {
        for _ in 0..3 {
            rgb_arrived.fetch_add(1, Ordering::AcqRel);
            ir_arrived.fetch_add(1, Ordering::AcqRel);
            let started = std::time::Instant::now();
            while rgb_discarded.load(Ordering::Acquire) < rgb_arrived.load(Ordering::Acquire)
                || ir_discarded.load(Ordering::Acquire) < ir_arrived.load(Ordering::Acquire)
            {
                assert!(
                    started.elapsed() < timeout,
                    "a frame that arrives during authorization must be discarded during it"
                );
                std::thread::yield_now();
            }
        }
        "authorized"
    });
    assert_eq!(authorized, "authorized");
    assert_eq!(served.unwrap(), StartupWait::Ready);
    assert_eq!(
        (rgb_discarded.into_inner(), ir_discarded.into_inner()),
        (3, 3),
        "no late frame is left queued"
    );
    assert_eq!((budget.rgb, budget.ir), (BOUND - 3, BOUND - 3));
}

#[test]
fn post_load_service_never_waits_for_a_frame() {
    let idle = || FakeQueue {
        readable: || Ok(false),
        discard: || -> Result<()> { panic!("no frame was readable") },
    };
    let (mut rgb, mut ir) = (idle(), idle());
    let mut budget = StartupDrainBudget::default();
    let (value, served) = serve_while(&mut budget, &mut rgb, &mut ir, || 7);
    assert_eq!(value, 7);
    assert_eq!(served.unwrap(), StartupWait::Ready);
    assert_eq!(
        budget,
        StartupDrainBudget::default(),
        "nothing was discarded"
    );

    // A frame that becomes readable only as authorization finishes stays
    // queued for the first burst, so retained startup frames stay eligible.
    let finished = AtomicBool::new(false);
    let mut left = 1;
    let mut late = FakeQueue {
        readable: || {
            finished.store(true, Ordering::Release);
            Ok(true)
        },
        discard: || -> Result<()> { panic!("a finished service must not discard") },
    };
    assert_eq!(
        serve_until_finished(&finished, &mut left, &mut late).unwrap(),
        StartupWait::Ready
    );
    assert_eq!(left, 1);

    // An authorization panic joins both workers before it resumes.
    let (mut rgb, mut ir) = (idle(), idle());
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serve_while(&mut budget, &mut rgb, &mut ir, || {
            panic!("authorization panicked")
        })
    }));
    assert!(panicked.is_err());
}

#[test]
fn post_load_rgb_service_discards_without_the_blocking_warm_up() {
    let source = include_str!("paired_processing.rs");
    let start = source
        .find("impl ServedQueue for RgbSession<'_> {")
        .expect("RGB service impl");
    let body = &source[start..start + source[start..].find("\n}\n").expect("impl end")];
    assert!(
        body.contains("crate::drain_pair_frame(&mut self.stream"),
        "{body}"
    );
    assert!(body.contains("require_endpoint"), "{body}");
    for call in ["self.discard_frame()", "self.warm_up()", "self.burst("] {
        assert!(!body.contains(call), "the RGB service must not call {call}");
    }
}

#[test]
fn startup_wait_charges_one_rgb_frame_per_budget_unit() {
    // `discard_frame` first runs any owed AE warm-up, several frames for one
    // unit of the bound. The startup wait must dequeue one frame per unit.
    let source = include_str!("paired_processing.rs");
    let start = source
        .find("pub fn discard_pair_until_ready(")
        .expect("startup wait");
    let body = &source[start..start + source[start..].find("\n}\n").expect("function end")];
    assert!(body.contains("rgb.discard_startup_frame()"), "{body}");
    assert!(!body.contains("rgb.discard_frame()"), "{body}");

    let lib = include_str!("lib.rs");
    let start = lib
        .find("pub(crate) fn discard_startup_frame(&mut self)")
        .expect("RGB startup discard");
    let helper = &lib[start..start + lib[start..].find("\n    }\n").expect("method end")];
    let reset = helper
        .find("self.ensure_post_streamon_rgb_roi_reset();")
        .expect("the pending stale-ROI reset still runs during the wait");
    let drain = helper
        .find("drain_pair_frame(&mut self.stream, &self.cam.device)")
        .expect("one validated frame");
    assert!(reset < drain, "{helper}");
    assert!(helper.contains("require_endpoint"), "{helper}");
    for call in [
        "self.warm_up()",
        "warm_up_ae_discards(",
        "self.discard_frame()",
    ] {
        assert!(
            !helper.contains(call),
            "the startup discard must not call {call}"
        );
    }
}

#[test]
fn startup_wait_and_post_load_service_share_one_discard_bound() {
    use std::sync::atomic::AtomicUsize;
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    let ready = AtomicBool::new(false);
    let mut left = BOUND;
    let mut drains = 0;
    let wait = wait_until_ready(&ready, &mut left, || {
        drains += 1;
        if drains == 5 {
            ready.store(true, Ordering::Release);
        }
        Ok(())
    });
    assert_eq!(wait.unwrap(), StartupWait::Ready);
    assert_eq!(left, BOUND - 5);

    let finished = AtomicBool::new(false);
    let discards = AtomicUsize::new(0);
    let mut busy = FakeQueue {
        readable: || Ok(true),
        discard: || {
            let spent = drains + discards.fetch_add(1, Ordering::AcqRel) + 1;
            assert!(
                spent <= BOUND,
                "the service discarded past the shared bound"
            );
            Ok(())
        },
    };
    let served = serve_until_finished(&finished, &mut left, &mut busy);
    assert_eq!(served.unwrap(), StartupWait::Exhausted);
    assert_eq!(
        drains + discards.into_inner(),
        BOUND,
        "the service spends what the startup wait left, not a fresh bound"
    );
    assert_eq!(left, 0);
    assert!(
        finished.load(Ordering::Acquire),
        "exhaustion releases the companion"
    );
}

#[test]
fn post_load_service_reports_a_fault_and_still_returns_the_authorization() {
    let timeout = std::time::Duration::from_secs(5);
    for faulty_rgb in [true, false] {
        for fault in [
            Error::Hardware("real v4l2 EIO".into()),
            Error::PrivacyShutter("privacy shutter closed".into()),
            Error::Preempted("cancelled".into()),
        ] {
            let (seen_tx, seen_rx) = std::sync::mpsc::channel();
            let mut fault = Some(fault);
            let faulty = FakeQueue {
                readable: || Ok(true),
                discard: move || {
                    seen_tx.send(()).unwrap();
                    Err(fault.take().expect("one fault"))
                },
            };
            let healthy = FakeQueue {
                readable: || Ok(false),
                discard: || -> Result<()> { panic!("no frame was readable") },
            };
            let mut budget = StartupDrainBudget::default();
            let authorize = || {
                seen_rx
                    .recv_timeout(timeout)
                    .expect("the fault is observed while authorization runs");
                "authorized"
            };
            let (authorized, served) = if faulty_rgb {
                let (mut rgb, mut ir) = (faulty, healthy);
                serve_while(&mut budget, &mut rgb, &mut ir, authorize)
            } else {
                let (mut rgb, mut ir) = (healthy, faulty);
                serve_while(&mut budget, &mut rgb, &mut ir, authorize)
            };
            assert_eq!(authorized, "authorized");
            assert!(
                matches!(
                    served,
                    Err(Error::Hardware(_) | Error::PrivacyShutter(_) | Error::Preempted(_))
                ),
                "faulty_rgb={faulty_rgb}: {served:?}"
            );
        }
    }
}

#[test]
fn serve_rgb_while_discards_arriving_frames_and_enforces_budget_and_panic_join() {
    use std::sync::atomic::AtomicUsize;
    const BOUND: usize = 2 * MAX_RATE_FILL_ATTEMPTS;
    let timeout = std::time::Duration::from_secs(5);
    let (arrived, discarded) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let mut rgb = FakeQueue {
        readable: || Ok(arrived.load(Ordering::Acquire) > discarded.load(Ordering::Acquire)),
        discard: || {
            discarded.fetch_add(1, Ordering::AcqRel);
            Ok(())
        },
    };
    let mut budget = StartupDrainBudget::default();
    let (authorized, served) = serve_rgb_while(&mut budget, &mut rgb, || {
        for _ in 0..3 {
            arrived.fetch_add(1, Ordering::AcqRel);
            let started = std::time::Instant::now();
            while discarded.load(Ordering::Acquire) < arrived.load(Ordering::Acquire) {
                assert!(
                    started.elapsed() < timeout,
                    "arriving RGB frame must be discarded during authorization"
                );
                std::thread::yield_now();
            }
        }
        "authorized"
    });
    assert_eq!(authorized, "authorized");
    assert_eq!(served.unwrap(), StartupWait::Ready);
    assert_eq!(discarded.into_inner(), 3);
    assert_eq!((budget.rgb, budget.ir), (BOUND - 3, BOUND));

    // Deterministic exhaustion under a 1-frame bound (zero sleep races).
    let finished = AtomicBool::new(false);
    let mut left = 1;
    let mut busy = FakeQueue {
        readable: || Ok(true),
        discard: || Ok(()),
    };
    assert_eq!(
        serve_until_finished(&finished, &mut left, &mut busy).unwrap(),
        StartupWait::Exhausted
    );
    assert_eq!(left, 0);
    assert!(finished.load(Ordering::Acquire));

    // A service fault still returns the authorization value and reports the fault.
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let mut seen_tx = Some(seen_tx);
    let mut fault = Some(Error::Hardware("real v4l2 EIO".into()));
    let mut faulty = FakeQueue {
        readable: || Ok(true),
        discard: || {
            if let Some(tx) = seen_tx.take() {
                let _ = tx.send(());
            }
            Err(fault.take().expect("one fault"))
        },
    };
    let mut fault_budget = StartupDrainBudget::default();
    let (value, served) = serve_rgb_while(&mut fault_budget, &mut faulty, || {
        seen_rx.recv_timeout(timeout).unwrap();
        42
    });
    assert_eq!(value, 42);
    assert!(matches!(served, Err(Error::Hardware(_))), "{served:?}");

    // Authorization panic joins the RGB worker before resuming unwind.
    let mut idle = FakeQueue {
        readable: || Ok(false),
        discard: || -> Result<()> { panic!("no frame was readable") },
    };
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serve_rgb_while(&mut budget, &mut idle, || panic!("rgb auth panic"))
    }));
    assert!(panicked.is_err());

    // Source-shape check: `warm_up_rgb_until_ready` establishes the full
    // delivered-rate window before returning or entering `serve_rgb_while_authorizing`.
    let paired_src = include_str!("paired_processing.rs");
    let warm_start = paired_src
        .find("pub fn warm_up_rgb_until_ready(")
        .expect("warm_up_rgb_until_ready");
    let warm_body = &paired_src
        [warm_start..warm_start + paired_src[warm_start..].find("\n}\n").expect("fn end")];
    assert!(
        warm_body.contains("rgb.establish_rate_window()"),
        "warm_up_rgb_until_ready must establish the delivered-rate window: {warm_body}"
    );
    let lib_src = include_str!("lib.rs");
    let est_start = lib_src
        .find("pub(crate) fn establish_rate_window(&mut self)")
        .expect("establish_rate_window");
    let est_body = &lib_src
        [est_start..est_start + lib_src[est_start..].find("\n    }\n").expect("method end")];
    assert!(
        est_body.contains("self.warm_up()?;")
            && est_body.contains("self.stream\n            .fill_rate_evidence()"),
        "establish_rate_window must run warm_up then fill_rate_evidence: {est_body}"
    );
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
