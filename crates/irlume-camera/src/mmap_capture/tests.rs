// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

mod warmup;

pub(super) struct FakeIo {
    queued: Vec<bool>,
    polls: VecDeque<Result<i32, i32>>,
    poll_timeouts: Vec<i32>,
    streamon_delay: Duration,
    qbuf_delay: Duration,
    poll_delay: Option<Duration>,
    dequeues: VecDeque<Result<u32, i32>>,
    events: Vec<String>,
    fail: Option<&'static str>,
    fail_errno: i32,
    fail_map: Option<u32>,
    mapped: usize,
    granted: u32,
    sequence: u32,
    flags: u32,
    /// Flags for successive DQBUFs; `flags` applies once this is exhausted.
    next_flags: VecDeque<u32>,
    consume_on_error: bool,
    shared_events: Option<Arc<Mutex<Vec<&'static str>>>>,
}

impl Default for FakeIo {
    fn default() -> Self {
        Self {
            queued: Vec::new(),
            polls: VecDeque::new(),
            poll_timeouts: Vec::new(),
            streamon_delay: Duration::ZERO,
            qbuf_delay: Duration::ZERO,
            poll_delay: None,
            dequeues: VecDeque::new(),
            events: Vec::new(),
            fail: None,
            fail_errno: libc::EIO,
            fail_map: None,
            mapped: 0,
            granted: 4,
            sequence: 0,
            flags: 0x2000, // V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC
            next_flags: VecDeque::new(),
            consume_on_error: false,
            shared_events: None,
        }
    }
}

impl FakeIo {
    pub(super) fn view_created(&mut self) {
        self.events.push("view".into());
    }

    pub(super) fn poll(&mut self, timeout_ms: i32) -> io::Result<i32> {
        self.events.push("poll".into());
        self.poll_timeouts.push(timeout_ms);
        if let Some(delay) = self.poll_delay {
            std::thread::sleep(delay);
        }
        self.polls
            .pop_front()
            .unwrap_or(Ok(1))
            .map_err(io::Error::from_raw_os_error)
    }

    pub(super) fn unmapped(&mut self) {
        assert!(self.mapped > 0, "unmap without a live mapping");
        self.mapped -= 1;
        self.events.push("unmap".into());
        if let Some(events) = &self.shared_events {
            events.lock().unwrap().push("image-unmap");
        }
    }

    /// # Safety
    /// `arg` must name the initialized, writable ABI structure for `request`.
    pub(super) unsafe fn ioctl(
        &mut self,
        request: vidioc::_IOC_TYPE,
        arg: *mut libc::c_void,
        operation: &str,
    ) -> io::Result<()> {
        self.events.push(operation.into());
        if let Some(events) = &self.shared_events {
            match operation {
                "STREAMOFF" => events.lock().unwrap().push("image-stop"),
                "REQBUFS(0)" => events.lock().unwrap().push("image-release"),
                _ => {}
            }
        }
        if self.fail == Some(operation)
            || (self.fail == Some("teardown") && matches!(operation, "STREAMOFF" | "REQBUFS(0)"))
        {
            return Err(io::Error::from_raw_os_error(self.fail_errno));
        }
        if request == vidioc::VIDIOC_REQBUFS {
            // SAFETY: the request identifies the caller's requestbuffers.
            let req = unsafe { &mut *arg.cast::<v4l2_requestbuffers>() };
            assert_eq!((req.type_, req.memory), (1, 1));
            if req.count == 0 {
                assert_eq!(self.mapped, 0, "unmap before releasing the ring");
                self.queued.clear();
            } else {
                req.count = self.granted;
                self.queued = vec![false; self.granted as usize];
            }
        } else if request == vidioc::VIDIOC_STREAMON || request == vidioc::VIDIOC_STREAMOFF {
            // SAFETY: STREAMON/OFF takes a buffer-type integer.
            assert_eq!(unsafe { *arg.cast::<u32>() }, 1);
            if request == vidioc::VIDIOC_STREAMON {
                if !self.streamon_delay.is_zero() {
                    std::thread::sleep(self.streamon_delay);
                }
                assert!(self.queued.iter().all(|q| *q));
            } else {
                self.queued.fill(false);
            }
        } else {
            // SAFETY: QUERYBUF/QBUF/DQBUF takes the caller's v4l2_buffer.
            let buf = unsafe { &mut *arg.cast::<v4l2_buffer>() };
            assert_eq!((buf.type_, buf.memory), (1, 1));
            if request == vidioc::VIDIOC_QUERYBUF {
                buf.length = 16;
            } else if request == vidioc::VIDIOC_QBUF {
                if buf.index == 0 && !self.qbuf_delay.is_zero() {
                    std::thread::sleep(self.qbuf_delay);
                }
                let Some(queued) = self.queued.get_mut(buf.index as usize) else {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                };
                if *queued {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                *queued = true;
            } else if request == vidioc::VIDIOC_DQBUF {
                let result = self.dequeues.pop_front().unwrap_or_else(|| {
                    self.queued
                        .iter()
                        .position(|q| *q)
                        .map(|i| i as u32)
                        .ok_or(libc::EAGAIN)
                });
                if result.is_err() && self.consume_on_error {
                    if let Some(index) = self.queued.iter().position(|q| *q) {
                        self.queued[index] = false;
                    }
                }
                buf.index = result.map_err(io::Error::from_raw_os_error)?;
                if let Some(queued) = self.queued.get_mut(buf.index as usize) {
                    assert!(*queued, "dequeue only kernel-owned buffers");
                    *queued = false;
                }
                self.sequence += 1;
                buf.sequence = self.sequence;
                buf.bytesused = 16;
                buf.flags = self.next_flags.pop_front().unwrap_or(self.flags);
                buf.timestamp.tv_usec = i64::from(self.sequence) * 1000;
            } else {
                panic!("unexpected request {operation}");
            }
        }
        Ok(())
    }
}

pub(super) fn map(fake: &Arc<Mutex<FakeIo>>, buf: &v4l2_buffer) -> io::Result<Mapping> {
    let mut state = fake.lock().unwrap();
    state.events.push("map".into());
    if state.fail_map == Some(buf.index) {
        return Err(io::Error::from_raw_os_error(libc::ENOMEM));
    }
    assert_eq!(buf.length, 16);
    // SAFETY: this positive-size anonymous mapping is privately owned by the
    // returned Mapping, whose production Drop performs munmap.
    let ptr = unsafe {
        v4l2::mmap(
            std::ptr::null_mut(),
            16,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )?
    };
    let ptr = std::ptr::NonNull::new(ptr).unwrap();
    // SAFETY: all 16 bytes belong to this writable anonymous mapping.
    unsafe { ptr.as_ptr().cast::<u8>().write_bytes(42, 16) };
    state.mapped += 1;
    Ok(Mapping {
        ptr,
        len: 16,
        fake: Some(fake.clone()),
    })
}

fn stream(fake: &Arc<Mutex<FakeIo>>) -> MmapCapture {
    // The fake intercepts only kernel operations; Handle lifetime and mappings
    // remain real. This path never opens a camera.
    let device = Device::with_path("/dev/null").unwrap();
    let mut stream = MmapCapture::test_new(device.handle(), 5000);
    stream.fake = Some(fake.clone());
    stream.allocate(4).unwrap();
    stream
}

fn calls(fake: &Arc<Mutex<FakeIo>>, operation: &str) -> usize {
    fake.lock()
        .unwrap()
        .events
        .iter()
        .filter(|e| *e == operation)
        .count()
}

fn dequeue_error(stream: &mut MmapCapture) -> io::Error {
    stream.dequeue().err().expect("expected dequeue failure")
}

#[test]
fn timeout_before_first_frame_does_not_queue_a_kernel_owned_buffer() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(0), Ok(0), Ok(1)].into();
    let mut stream = stream(&fake);
    for _ in 0..2 {
        assert_eq!(dequeue_error(&mut stream).kind(), io::ErrorKind::TimedOut);
    }
    let (bytes, meta) = stream.dequeue().unwrap();
    assert_eq!(bytes, &[42; 16]);
    assert_eq!(meta.sequence, 1);
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "poll"), 3);
    assert_eq!(calls(&fake, "DQBUF"), 1);
    assert_eq!(calls(&fake, "STREAMON"), 1);
}

#[test]
fn timeout_after_success_returns_the_held_buffer_only_once() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(1), Ok(0), Ok(0), Ok(1), Ok(1)].into();
    let mut stream = stream(&fake);
    assert_eq!(stream.dequeue().unwrap().1.sequence, 1);
    for _ in 0..2 {
        assert_eq!(dequeue_error(&mut stream).kind(), io::ErrorKind::TimedOut);
    }
    assert_eq!(stream.dequeue().unwrap().1.sequence, 2);
    assert_eq!(calls(&fake, "QBUF"), 5);
    assert_eq!(stream.dequeue().unwrap().1.sequence, 3);
    assert_eq!(calls(&fake, "QBUF"), 6);
    assert_eq!(calls(&fake, "STREAMON"), 1);
}

#[test]
fn poll_interrupt_and_dequeue_eagain_retry_without_duplicate_queue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut f = fake.lock().unwrap();
        f.polls = [Err(libc::EINTR), Ok(1), Ok(1)].into();
        f.dequeues = [Err(libc::EAGAIN), Ok(0)].into();
    }
    let mut stream = stream(&fake);
    assert_eq!(
        source_io(&dequeue_error(&mut stream)).raw_os_error(),
        Some(libc::EINTR)
    );
    assert_eq!(
        source_io(&dequeue_error(&mut stream)).raw_os_error(),
        Some(libc::EAGAIN)
    );
    stream.dequeue().unwrap();
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "poll"), 3);
}

#[test]
fn dequeue_error_with_unknown_consumed_buffer_never_guesses_an_index() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut f = fake.lock().unwrap();
        f.consume_on_error = true;
        f.dequeues = [Err(libc::EIO), Ok(1)].into();
    }
    let mut stream = stream(&fake);
    assert_eq!(
        source_io(&dequeue_error(&mut stream)).raw_os_error(),
        Some(libc::EIO)
    );
    stream.dequeue().unwrap();
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert!(!fake.lock().unwrap().queued[0]);
}

#[test]
fn setup_or_queue_failure_refuses_further_io_and_still_releases() {
    for failure in ["QBUF", "STREAMON"] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        let mut stream = stream(&fake);
        fake.lock().unwrap().fail = Some(failure);
        assert_eq!(
            source_io(&dequeue_error(&mut stream)).raw_os_error(),
            Some(libc::EIO)
        );
        let before = fake.lock().unwrap().events.clone();
        assert!(stream.dequeue().is_err());
        assert_eq!(fake.lock().unwrap().events, before);
        drop(stream);
        assert_eq!(calls(&fake, "STREAMOFF"), 1);
        assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
        assert_eq!(fake.lock().unwrap().mapped, 0);
    }
}

#[test]
fn a_failed_requeue_after_a_frame_is_not_retried_speculatively() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);
    stream.dequeue().unwrap();
    fake.lock().unwrap().fail = Some("QBUF");
    assert_eq!(
        source_io(&dequeue_error(&mut stream)).raw_os_error(),
        Some(libc::EIO)
    );
    assert!(stream.dequeue().is_err());
    assert_eq!(calls(&fake, "QBUF"), 5);
    assert_eq!(calls(&fake, "DQBUF"), 1);
}

#[test]
fn invalid_dequeued_index_returns_no_bytes_and_retires_the_queue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().dequeues.push_back(Ok(4));
    let mut stream = stream(&fake);
    assert_eq!(
        dequeue_error(&mut stream).kind(),
        io::ErrorKind::InvalidData
    );
    assert!(stream.dequeue().is_err());
    assert_eq!(calls(&fake, "DQBUF"), 1);
    assert_eq!(calls(&fake, "QBUF"), 4);
}

#[test]
fn cleanup_after_timeout_stops_then_unmaps_then_releases_once() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls.push_back(Ok(0));
    let mut stream = stream(&fake);
    let weak = Arc::downgrade(&stream.handle);
    assert!(stream.dequeue().is_err());
    drop(stream);
    assert!(
        weak.upgrade().is_none(),
        "the final device handle was released"
    );
    let state = fake.lock().unwrap();
    let stop = state.events.iter().position(|e| e == "STREAMOFF").unwrap();
    assert_eq!(
        &state.events[stop..],
        &[
            "STREAMOFF",
            "unmap",
            "unmap",
            "unmap",
            "unmap",
            "REQBUFS(0)"
        ]
    );
}

#[test]
fn partial_mapping_and_allocation_errors_release_every_acquired_resource() {
    for failure in ["REQBUFS", "QUERYBUF", "map"] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        {
            let mut state = fake.lock().unwrap();
            if failure == "map" {
                state.fail_map = Some(2);
            } else {
                state.fail = Some(failure);
            }
        }
        let device = Device::with_path("/dev/null").unwrap();
        let mut stream = MmapCapture::test_new(device.handle(), 5000);
        stream.fake = Some(fake.clone());
        assert!(stream.allocate(4).is_err());
        drop(stream);
        assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
        assert_eq!(fake.lock().unwrap().mapped, 0);
    }
}

#[test]
fn teardown_distinguishes_unconfirmed_stop_from_failed_release() {
    for failure in ["STREAMOFF", "REQBUFS(0)"] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        let mut stream = stream(&fake);
        let producer = stream.producer();
        stream.dequeue().unwrap();
        fake.lock().unwrap().fail = Some(failure);
        drop(stream);
        assert_eq!(calls(&fake, "STREAMOFF"), 1);
        if failure == "STREAMOFF" {
            assert_eq!(calls(&fake, "REQBUFS(0)"), 0);
            assert_eq!(fake.lock().unwrap().mapped, 4);
            assert!(producer.check().is_err());
        } else {
            assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
            assert_eq!(fake.lock().unwrap().mapped, 0);
            assert!(producer.check().is_ok());
        }
    }
}

#[test]
fn delivered_corruption_never_reaches_the_trusted_boundary() {
    // A start-up ERROR buffer is parked and reported as a retryable boundary;
    // its bytes are never borrowed. The following sound frame is delivered.
    // After a delivered frame, ERROR retires the ring (covered below).
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().flags |= 0x40; // V4L2_BUF_FLAG_ERROR
    let mut stream = stream(&fake);
    let layout = crate::frame_provenance::PayloadLayout::new(*b"GREY", 4, 4, 4).unwrap();
    assert!(crate::dequeue_validated_typed(&mut stream, layout, || Ok(())).is_err());
    assert_eq!(calls(&fake, "view"), 0);
    fake.lock().unwrap().flags = 0x2000;
    assert!(crate::dequeue_validated_typed(&mut stream, layout, || Ok(())).is_ok());
    assert_eq!(calls(&fake, "view"), 1);
    assert_eq!(
        calls(&fake, "QBUF"),
        4,
        "the parked buffer is never requeued"
    );
}

#[test]
fn persistent_error_buffers_retire_the_ring_without_any_mapped_view_or_requeue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().flags |= 0x40;
    let mut stream = stream(&fake);
    for _ in 0..MAX_PARKED_STARTUP_ERRORS {
        let error = dequeue_error(&mut stream);
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(warmup_retry(&error), Some(true));
    }
    assert_eq!(
        dequeue_error(&mut stream).kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(calls(&fake, "view"), 0);
    assert!(stream.dequeue().is_err());
    assert_eq!(
        calls(&fake, "DQBUF"),
        MAX_PARKED_STARTUP_ERRORS as usize + 1
    );
    assert_eq!(calls(&fake, "QBUF"), 4);
}

#[test]
fn startup_error_buffer_is_parked_without_view_or_requeue_and_capture_continues() {
    // A Logitech BRIO marks the first IR buffer after RGB use as ERROR; every
    // following frame is sound. The parked buffer returns to the caller as a
    // retryable boundary so cancellation, leases and the watchdog heartbeat
    // run between driver returns, exactly as for a timed-out window.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().next_flags = [0x2040].into();
    let mut stream = stream(&fake);
    let error = dequeue_error(&mut stream);
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(warmup_retry(&error), Some(true));
    assert!(parked(&error));
    assert_eq!(calls(&fake, "view"), 0);
    assert_eq!(calls(&fake, "DQBUF"), 1);
    let sequence = stream.dequeue().unwrap().1.sequence;
    assert_eq!(sequence, 2, "the parked buffer is never delivered");
    assert_eq!(calls(&fake, "view"), 1);
    assert_eq!(calls(&fake, "QBUF"), 4);
    stream.dequeue().unwrap();
    stream.dequeue().unwrap();
    // Only delivered buffers were requeued; index 0 stays parked.
    assert_eq!(calls(&fake, "QBUF"), 6);
    assert!(!fake.lock().unwrap().queued[0]);
    drop(stream);
    assert_eq!(fake.lock().unwrap().mapped, 0);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
}

#[test]
fn error_after_a_delivered_frame_still_retires_the_ring() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().next_flags = [0x2000, 0x2040].into();
    let mut stream = stream(&fake);
    stream.dequeue().unwrap();
    assert_eq!(
        dequeue_error(&mut stream).kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(calls(&fake, "view"), 1);
    assert!(stream.dequeue().is_err());
    assert_eq!(calls(&fake, "DQBUF"), 2);
}

#[test]
fn startup_parking_never_starves_a_small_ring() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut f = fake.lock().unwrap();
        f.granted = 2;
        f.next_flags = [0x2040, 0x2040].into();
    }
    let device = Device::with_path("/dev/null").unwrap();
    let mut stream = MmapCapture::test_new(device.handle(), 5000);
    stream.fake = Some(fake.clone());
    stream.allocate(2).unwrap();
    assert_eq!(
        dequeue_error(&mut stream).kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        dequeue_error(&mut stream).kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(calls(&fake, "view"), 0);
    assert_eq!(calls(&fake, "DQBUF"), 2);
    assert_eq!(calls(&fake, "QBUF"), 2);
}

#[test]
fn unconfirmed_stop_retains_mappings_instead_of_releasing_the_ring() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);
    stream.dequeue().unwrap();
    let producer = stream.producer();
    fake.lock().unwrap().fail = Some("STREAMOFF");
    drop(stream);
    assert_eq!(fake.lock().unwrap().mapped, 4);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 0);
    assert!(producer.check().is_err());
}

struct ValidatedMmap(MmapCapture);

impl crate::ValidatedStream for ValidatedMmap {
    fn bind_control(&mut self, control: &crate::CaptureControl) {
        self.0.bind_control(control);
    }
    fn quiesce(&mut self) -> io::Result<()> {
        self.0.quiesce()
    }
    fn start_streaming(&mut self, deadline: Option<std::time::Instant>) -> io::Result<()> {
        self.0.start_streaming(deadline)
    }
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], crate::frame_provenance::DequeuedBufferFacts), crate::ValidatedDequeueError>
    {
        self.next_validated_with_timeout(None)
    }
    fn next_validated_with_timeout(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> Result<(&[u8], crate::frame_provenance::DequeuedBufferFacts), crate::ValidatedDequeueError>
    {
        let layout = crate::frame_provenance::PayloadLayout::new(*b"GREY", 4, 4, 4).unwrap();
        crate::dequeue_validated_typed_with_timeout(&mut self.0, layout, deadline, || Ok(()))
    }
}

fn tracked(
    fake: &Arc<Mutex<FakeIo>>,
    control: &crate::CaptureControl,
) -> crate::TrackedStream<ValidatedMmap> {
    let interval = crate::frame_interval::FrameInterval::new(1, 30).unwrap();
    crate::TrackedStream::new(
        ValidatedMmap(stream(fake)),
        crate::rate_gate::StreamRateConfig::new(
            crate::contracts::StreamRole::Ir,
            interval,
            interval,
        ),
    )
    .with_control(control)
}

#[test]
fn warmup_reaches_the_third_window_and_reports_each_completed_timeout() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(0), Ok(0), Ok(1)].into();
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }));
    let mut tracked = tracked(&fake, &control);
    let mut sleeps = 0;
    crate::warm_up_with(
        "fake",
        || tracked.next_discarded(),
        |_| sleeps += 1,
        &control.progress,
    )
    .unwrap();
    assert_eq!(heartbeats.load(Ordering::SeqCst), 2);
    assert_eq!(sleeps, 2);
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "poll"), 3);
    assert_eq!(calls(&fake, "DQBUF"), 1);
}

#[test]
fn silent_warmup_spends_the_bounded_budget_without_duplicate_queues() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(0); 8].into();
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }));
    let mut tracked = tracked(&fake, &control);
    let mut sleeps = 0;
    let result = crate::warm_up_with(
        "fake",
        || tracked.next_discarded(),
        |_| sleeps += 1,
        &control.progress,
    );
    assert!(
        matches!(result, Err(irlume_common::Error::StartupTimedOut(_))),
        "terminal zero-frame warmup timeout exhaustion must report StartupTimedOut: {result:?}"
    );
    assert_eq!(heartbeats.load(Ordering::SeqCst), 8);
    assert_eq!(sleeps, 7);
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "poll"), 8);
    assert_eq!(calls(&fake, "DQBUF"), 0);
}

#[test]
fn cancellation_after_a_timeout_precedes_another_kernel_operation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls.push_back(Ok(0));
    let cancelled = Arc::new(AtomicBool::new(false));
    let mark = cancelled.clone();
    let control = crate::CaptureControl::new(
        Arc::new(move || {
            mark.store(true, Ordering::SeqCst);
        }),
        Arc::new(move || cancelled.load(Ordering::SeqCst)),
    );
    let mut tracked = tracked(&fake, &control);
    let mut sleeps = 0usize;
    let result = crate::warm_up_with_control(
        "fake",
        || tracked.next_discarded(),
        |_| sleeps += 1,
        &control,
    );
    assert!(matches!(result, Err(irlume_common::Error::Preempted(_))));
    assert_eq!(calls(&fake, "poll"), 1);
    assert_eq!(sleeps, 0, "cancelled warmup must not incur a retry sleep");
    assert_eq!(calls(&fake, "QBUF"), 4);
    drop(tracked);
    assert_eq!(calls(&fake, "STREAMOFF"), 1);
    assert_eq!(fake.lock().unwrap().mapped, 0);
}

#[test]
fn deadline_after_a_timeout_is_not_another_retryable_driver_timeout() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls.push_back(Ok(0));
    let control = crate::CaptureControl::with_progress(crate::no_progress());
    let mut tracked = tracked(&fake, &control);
    assert_eq!(
        tracked.next_discarded().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    tracked.control = control
        .clone()
        .with_deadline(Some(std::time::Instant::now()));
    let mut sleeps = 0;
    let result = crate::warm_up_with(
        "fake",
        || tracked.next_discarded(),
        |_| sleeps += 1,
        &control.progress,
    );
    assert!(matches!(result, Err(irlume_common::Error::DeadlineExpired)));
    assert_eq!(sleeps, 0);
    assert_eq!(calls(&fake, "poll"), 1);
    assert_eq!(calls(&fake, "QBUF"), 4);
}

#[test]
fn an_unwinding_consumer_retains_resources_after_unconfirmed_stop() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);
    stream.dequeue().unwrap();
    let producer = stream.producer();
    fake.lock().unwrap().fail = Some("teardown");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _stream = stream;
        panic!("consumer unwound");
    }));
    assert!(result.is_err());
    assert_eq!(calls(&fake, "STREAMOFF"), 1);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 0);
    assert_eq!(fake.lock().unwrap().mapped, 4);
    assert!(producer.check().is_err());
}

#[test]
fn the_driver_granted_count_controls_the_ring_and_zero_is_refused() {
    for count in [0, 2, 5] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        fake.lock().unwrap().granted = count;
        let device = Device::with_path("/dev/null").unwrap();
        let mut stream = MmapCapture::test_new(device.handle(), 5000);
        stream.fake = Some(fake.clone());
        let allocated = stream.allocate(4);
        if count == 0 {
            assert!(allocated.is_err());
        } else {
            allocated.unwrap();
            stream.dequeue().unwrap();
            assert_eq!(calls(&fake, "QBUF"), count as usize);
        }
        drop(stream);
        assert_eq!(fake.lock().unwrap().mapped, 0);
        assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
    }
}

#[test]
fn coupled_owner_stops_metadata_before_releasing_image_queue_ownership() {
    for unwind in [false, true] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        let events = Arc::new(Mutex::new(Vec::new()));
        fake.lock().unwrap().shared_events = Some(events.clone());
        let mut raw = stream(&fake);
        raw.dequeue().unwrap();
        let producer = raw.producer();
        let interval = crate::frame_interval::FrameInterval::new(1, 30).unwrap();
        let owner = crate::IrCaptureResources {
            stream: crate::TrackedStream::new(
                ValidatedMmap(raw),
                crate::rate_gate::StreamRateConfig::new(
                    crate::contracts::StreamRole::Ir,
                    interval,
                    interval,
                ),
            ),
            meta: Some(
                crate::ir_metadata::IlluminationLog::test_sentinel(events.clone())
                    .with_producer(producer.clone()),
            ),
            _mode: crate::ir_emitter::StreamMode::test_sentinel(events.clone())
                .with_producer(producer),
        };
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _owner = owner;
                    panic!("consumer failure");
                }))
                .is_err()
            );
        } else {
            drop(owner);
        }
        let observed = events.lock().unwrap().clone();
        assert_eq!(
            observed,
            [
                "image-stop",
                "metadata-drop",
                "image-unmap",
                "image-unmap",
                "image-unmap",
                "image-unmap",
                "image-release",
                "emitter-restore"
            ]
        );
    }
}

#[test]
fn coupled_owner_keeps_metadata_and_emitter_when_image_stop_is_unconfirmed() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let events = Arc::new(Mutex::new(Vec::new()));
    fake.lock().unwrap().shared_events = Some(events.clone());
    let mut raw = stream(&fake);
    raw.dequeue().unwrap();
    let producer = raw.producer(); // Keep this isolated test retention domain alive.
    let interval = crate::frame_interval::FrameInterval::new(1, 30).unwrap();
    let owner = crate::IrCaptureResources {
        stream: crate::TrackedStream::new(
            ValidatedMmap(raw),
            crate::rate_gate::StreamRateConfig::new(
                crate::contracts::StreamRole::Ir,
                interval,
                interval,
            ),
        ),
        meta: Some(
            crate::ir_metadata::IlluminationLog::test_sentinel(events.clone())
                .with_producer(producer.clone()),
        ),
        _mode: crate::ir_emitter::StreamMode::test_sentinel(events.clone())
            .with_producer(producer.clone()),
    };
    fake.lock().unwrap().fail = Some("STREAMOFF");
    drop(owner);
    assert_eq!(events.lock().unwrap().clone(), ["image-stop"]);
    assert_eq!(fake.lock().unwrap().mapped, 4);
    assert!(producer.check().is_err());
}

#[test]
fn failed_stop_retains_all_owners_even_when_stderr_is_closed() {
    use std::io::{Read, Write};
    const CHILD: &str = "IRLUME_TEST_CLOSED_STDERR_SHUTDOWN";
    if std::env::var_os(CHILD).is_some() {
        std::panic::set_hook(Box::new(|_| {}));
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut raw = stream(&fake);
        raw.dequeue().unwrap();
        let producer = raw.producer();
        let handle = Arc::downgrade(&raw.handle);
        drop(
            crate::ir_metadata::IlluminationLog::test_sentinel(events.clone())
                .with_producer(producer.clone()),
        );
        drop(
            crate::ir_emitter::StreamMode::test_sentinel(events.clone())
                .with_producer(producer.clone()),
        );
        std::io::stdin().read_exact(&mut [0u8]).unwrap();
        fake.lock().unwrap().fail = Some("STREAMOFF");
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(raw)));
        assert!(
            stopped.is_ok(),
            "diagnostic output must not unwind containment"
        );
        assert!(events.lock().unwrap().clone().is_empty());
        assert!(producer.check().is_err());
        assert_eq!(fake.lock().unwrap().mapped, 4);
        assert_eq!(calls(&fake, "REQBUFS(0)"), 0);
        assert!(
            handle.upgrade().is_some(),
            "retained ring must keep the fd alive"
        );
        return;
    }
    let _env = crate::testenv::env_lock();
    for broken in [false, true] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "mmap_capture::tests::failed_stop_retains_all_owners_even_when_stderr_is_closed",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if broken {
            drop(child.stderr.take());
        }
        child.stdin.take().unwrap().write_all(&[1]).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "broken={broken}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn first_frame_watchdog_clips_mmap_poll_timeout_and_fails_promptly_with_heartbeat() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.polls = [Ok(0); 8].into();
        io.poll_delay = Some(Duration::from_millis(95));
    }
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_millis(60)));

    let mut tracked = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked, &control.progress);
    assert!(
        matches!(result, Err(irlume_common::Error::StartupTimedOut(_))),
        "expected StartupTimedOut after cumulative first-frame budget expired, got {result:?}"
    );
    assert_eq!(
        calls(&fake, "poll"),
        1,
        "expired first-frame watchdog must not burn remaining WARMUP_TRIES"
    );
    assert_eq!(
        heartbeats.load(Ordering::SeqCst),
        1,
        "terminal clipped silent window must emit one watchdog heartbeat"
    );
    let timeouts = fake.lock().unwrap().poll_timeouts.clone();
    assert_eq!(timeouts.len(), 1);
    assert!(
        (1..=60).contains(&timeouts[0]),
        "poll timeout must be dynamically clipped to remaining first-frame budget: {timeouts:?}"
    );
}

#[test]
fn first_frame_watchdog_waits_across_early_silent_windows_and_reports_every_heartbeat() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    // 1. Early silent window followed by a frame within the first-frame budget succeeds.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.polls = [Ok(0), Ok(1)].into();
        io.poll_delay = Some(Duration::from_millis(25));
    }
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_millis(500)));
    let mut tracked_ok = tracked(&fake, &control);
    crate::warm_up_stream("fake", &mut tracked_ok, &control.progress)
        .expect("frame arriving before first-frame deadline must succeed");
    assert_eq!(heartbeats.load(Ordering::SeqCst), 1);
    let timeouts = fake.lock().unwrap().poll_timeouts.clone();
    assert_eq!(timeouts.len(), 2);
    assert!(
        timeouts[0] <= 500 && timeouts[1] < timeouts[0],
        "subsequent polls must shrink with remaining budget: {timeouts:?}"
    );

    // 2. Deadline-governed warm-up keeps retrying past WARMUP_TRIES (8) on early
    // TimedOut returns until a frame arrives before first_frame_deadline.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.polls = std::iter::repeat_n(Ok(0), 10)
            .chain(std::iter::once(Ok(1)))
            .collect();
    }
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_secs(2)));
    let mut tracked_many = tracked(&fake, &control);
    let deadline = tracked_many.arm_first_frame_deadline();
    crate::warm_up_with_budget(
        "fake",
        deadline,
        || tracked_many.next_discarded(),
        |_| {},
        || (control.progress)(),
        || control.check_io(),
    )
    .expect("deadline-governed warmup must deliver on attempt 11 inside budget");
    assert_eq!(calls(&fake, "poll"), 11);
    assert_eq!(heartbeats.load(Ordering::SeqCst), 10);

    // 3. Sleep crossing first_frame_deadline after an already-reported TimedOut
    // exits with StartupTimedOut and ZERO duplicate heartbeat.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(0); 8].into();
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_millis(60)));
    let mut tracked_no_dup = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked_no_dup, &control.progress);
    assert!(
        matches!(result, Err(irlume_common::Error::StartupTimedOut(_))),
        "expected StartupTimedOut after clipped sleep crossed deadline, got {result:?}"
    );
    assert_eq!(
        calls(&fake, "poll"),
        1,
        "clipped sleep crossing deadline must not start a second poll"
    );
    assert_eq!(
        heartbeats.load(Ordering::SeqCst),
        1,
        "transitioning from a just-reported TimedOut into deadline expiry must not emit a duplicate heartbeat"
    );
}

#[test]
fn cancellation_during_qbuf_never_reaches_streamon() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let observed = fake.clone();
    let control = crate::CaptureControl::new(
        crate::no_progress(),
        Arc::new(move || calls(&observed, "QBUF") > 0),
    );
    let mut tracked = tracked(&fake, &control);
    assert!(matches!(
        crate::warm_up_stream("fake", &mut tracked, &control.progress),
        Err(irlume_common::Error::Preempted(_))
    ));
    assert_eq!(calls(&fake, "QBUF"), 1);
    assert_eq!(calls(&fake, "STREAMON"), 0);
}

#[test]
fn cancellation_during_streamon_or_requeue_prevents_the_next_poll() {
    for requeue in [false, true] {
        let fake = Arc::new(Mutex::new(FakeIo::default()));
        let mut stream = stream(&fake);
        if requeue {
            stream.dequeue().unwrap();
        }
        let before = calls(&fake, "poll");
        let queued = calls(&fake, "QBUF");
        let observed = fake.clone();
        stream.bind_control(&crate::CaptureControl::new(
            crate::no_progress(),
            Arc::new(move || {
                if requeue {
                    calls(&observed, "QBUF") > queued
                } else {
                    calls(&observed, "STREAMON") != 0
                }
            }),
        ));
        let err = stream.wait_ready_for(5000).unwrap_err();
        assert!(crate::capture_control::is_cancelled(&err));
        assert_eq!(calls(&fake, "poll"), before);
        drop(stream);
        assert_eq!(calls(&fake, "STREAMOFF"), 1);
    }
}

#[test]
fn cancelled_ready_poll_does_not_dequeue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);
    let observed = fake.clone();
    stream.bind_control(&crate::CaptureControl::new(
        crate::no_progress(),
        Arc::new(move || calls(&observed, "poll") != 0),
    ));
    assert!(crate::capture_control::is_cancelled(&dequeue_error(
        &mut stream
    )));
    assert_eq!(calls(&fake, "DQBUF"), 0);
}

#[test]
fn request_deadline_limits_poll_after_first_frame() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);
    stream.dequeue().unwrap();
    let end = std::time::Instant::now() + Duration::from_secs(1);
    stream.bind_control(
        &crate::CaptureControl::with_progress(crate::no_progress()).with_deadline(Some(end)),
    );
    stream.dequeue().unwrap();
    assert!((1..=1000).contains(&fake.lock().unwrap().poll_timeouts[1]));
}

#[test]
fn expired_during_qbuf_does_not_start_a_camera() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().qbuf_delay = Duration::from_millis(90);
    let mut stream = stream(&fake);
    let end = std::time::Instant::now() + Duration::from_millis(40);
    assert!(stream.dequeue_with_timeout(Some(end)).is_err());
    assert_eq!(calls(&fake, "QBUF"), 1);
    assert_eq!(calls(&fake, "STREAMON"), 0);
    assert_eq!(calls(&fake, "poll"), 0);
    drop(stream);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
}

#[test]
fn first_frame_watchdog_charges_streamon_before_polling() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().streamon_delay = Duration::from_millis(90);
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_first_frame_timeout(Some(Duration::from_millis(50)));
    let mut tracked = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked, &control.progress);
    assert!(matches!(
        result,
        Err(irlume_common::Error::StartupTimedOut(_))
    ));
    assert_eq!(calls(&fake, "poll"), 0);
    assert_eq!(calls(&fake, "DQBUF"), 0);
}

#[test]
fn first_frame_watchdog_rejects_a_late_success() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().poll_delay = Some(Duration::from_millis(90));
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_first_frame_timeout(Some(Duration::from_millis(50)));
    let mut tracked = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked, &control.progress);
    assert!(matches!(
        result,
        Err(irlume_common::Error::StartupTimedOut(_))
    ));
    assert!(tracked.awaiting_first_frame);
    assert_eq!(tracked.sound_observations, 0);
}

#[test]
fn first_frame_watchdog_preserves_auth_deadline_precedence_and_clipping() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    // 1. Tighter auth_deadline clips poll timeout and returns DeadlineExpired, not StartupTimedOut.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.polls = [Ok(0); 8].into();
        io.poll_delay = Some(Duration::from_millis(90));
    }
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_millis(50)))
    .with_first_frame_timeout(Some(crate::FIRST_FRAME_TIMEOUT));
    let mut tracked_tight = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked_tight, &control.progress);
    assert!(
        matches!(result, Err(irlume_common::Error::DeadlineExpired)),
        "auth_deadline must take precedence over first_frame_timeout, got {result:?}"
    );
    assert_eq!(calls(&fake, "poll"), 1);
    assert_eq!(heartbeats.load(Ordering::SeqCst), 1);
    let timeouts = fake.lock().unwrap().poll_timeouts.clone();
    assert!(
        (1..=50).contains(&timeouts[0]),
        "poll timeout must clip to tighter auth_deadline: {timeouts:?}"
    );

    // 2. Already-expired auth_deadline beats first_frame_timeout before any poll.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_deadline(Some(Instant::now() - Duration::from_millis(1)))
        .with_first_frame_timeout(Some(Duration::from_millis(10)));
    let mut tracked_expired = tracked(&fake, &control);
    let result = crate::warm_up_stream("fake", &mut tracked_expired, &control.progress);
    assert!(matches!(result, Err(irlume_common::Error::DeadlineExpired)));
    assert_eq!(calls(&fake, "poll"), 0);
}

#[test]
fn first_frame_watchdog_disarms_completely_once_first_frame_arrives() {
    use std::time::Instant;

    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().polls = [Ok(1), Ok(0)].into();
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
        .with_first_frame_timeout(Some(Duration::from_millis(40)));
    let mut tracked = tracked(&fake, &control);

    tracked
        .next_discarded()
        .expect("first frame must arrive and disarm the first-frame watchdog");
    assert_eq!(tracked.accounting().0, 1);

    // Wait well past the original 40 ms first-frame budget.
    std::thread::sleep(Duration::from_millis(80));

    let err = tracked
        .next_discarded()
        .expect_err("mid-stream timeout must surface as ordinary TimedOut");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        !crate::capture_control::is_first_frame_timed_out(&err),
        "mid-stream timeout after a usable frame must not trigger FirstFrameTimedOut"
    );
    assert!(
        matches!(
            crate::map_io("fake", err),
            irlume_common::Error::CameraUnavailable(_)
        ),
        "mid-stream timeout must remain CameraUnavailable, not StartupTimedOut"
    );
    let timeouts = fake.lock().unwrap().poll_timeouts.clone();
    assert_eq!(timeouts.len(), 2);
    assert!(
        (1..=40).contains(&timeouts[0]),
        "first poll must be clipped: {timeouts:?}"
    );
    assert_eq!(
        timeouts[1], 5000,
        "after a usable frame, poll timeout must revert to full base timeout: {timeouts:?}"
    );
}

#[test]
fn first_frame_watchdog_rearms_after_install_recovered_even_with_prior_observations() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let fake1 = Arc::new(Mutex::new(FakeIo::default()));
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_millis(55)));
    let mut tracked = tracked(&fake1, &control);

    // Establish an initial sound observation (observations == 1, awaiting_first_frame == false).
    tracked.next_discarded().expect("initial sound frame");
    assert_eq!(tracked.accounting().0, 1);
    assert!(!tracked.awaiting_first_frame);

    // Replace the stream via install_recovered: observations survive, watchdog re-arms.
    drop(tracked.take());
    let fake2 = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake2.lock().unwrap();
        io.polls = [Ok(0); 8].into();
        io.poll_delay = Some(Duration::from_millis(90));
    }
    tracked
        .install_recovered(&mut Some(ValidatedMmap(stream(&fake2))))
        .expect("install recovered stream");
    assert_eq!(tracked.accounting().0, 1, "prior observations stay intact");
    assert!(
        tracked.awaiting_first_frame,
        "install_recovered must re-arm awaiting_first_frame for the new stream epoch"
    );

    let result = crate::warm_up_stream("fake", &mut tracked, &control.progress);
    assert!(
        matches!(result, Err(irlume_common::Error::StartupTimedOut(_))),
        "recovered silent stream must trigger StartupTimedOut, got {result:?}"
    );
    assert_eq!(calls(&fake2, "poll"), 1);
    assert_eq!(heartbeats.load(Ordering::SeqCst), 1);
    let timeouts = fake2.lock().unwrap().poll_timeouts.clone();
    assert_eq!(timeouts.len(), 1);
    assert!(
        (1..=55).contains(&timeouts[0]),
        "recovered stream must clip poll timeout to first-frame watchdog: {timeouts:?}"
    );
}

#[test]
fn first_frame_watchdog_never_widens_base_mmap_poll_timeout() {
    use std::time::Instant;

    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let device = Device::with_path("/dev/null").unwrap();
    let mut raw = MmapCapture::test_new(device.handle(), 1500);
    raw.fake = Some(fake.clone());
    raw.allocate(4).unwrap();
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_deadline(Some(Instant::now() + Duration::from_secs(15)))
        .with_first_frame_timeout(Some(crate::FIRST_FRAME_TIMEOUT));
    let interval = crate::frame_interval::FrameInterval::new(1, 30).unwrap();
    let mut tracked = crate::TrackedStream::new(
        ValidatedMmap(raw),
        crate::rate_gate::StreamRateConfig::new(
            crate::contracts::StreamRole::Ir,
            interval,
            interval,
        ),
    )
    .with_control(&control);

    tracked.next_discarded().unwrap();
    assert_eq!(fake.lock().unwrap().poll_timeouts, vec![1500]);
}

#[test]
fn mmap_start_streaming_queues_and_starts_without_polling_or_reissuing_on_dequeue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let mut stream = stream(&fake);

    stream
        .start_streaming(None)
        .expect("start_streaming succeeds");
    assert!(stream.active);
    assert!(!stream.failed);
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "STREAMON"), 1);
    assert_eq!(calls(&fake, "poll"), 0);
    assert_eq!(calls(&fake, "DQBUF"), 0);

    // Calling start_streaming again while active with no held buffer is idempotent.
    stream
        .start_streaming(None)
        .expect("idempotent start_streaming");
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "STREAMON"), 1);

    // Subsequent dequeue reuses the already-started ring without re-queuing or re-starting.
    let (bytes, meta) = stream.dequeue().expect("first dequeue succeeds");
    assert_eq!(bytes, &[42; 16]);
    assert_eq!(meta.sequence, 1);
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "STREAMON"), 1);
    assert_eq!(calls(&fake, "poll"), 1);
    assert_eq!(calls(&fake, "DQBUF"), 1);
}

#[test]
fn mmap_start_streaming_streamon_eio_retires_ring_marks_producer_started_and_cleans_up() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.fail = Some("STREAMON");
        io.fail_errno = libc::EIO;
    }
    let mut stream = stream(&fake);
    let err = stream
        .start_streaming(None)
        .expect_err("STREAMON EIO must fail start_streaming");
    assert_eq!(source_io(&err).raw_os_error(), Some(libc::EIO));
    assert!(matches!(
        capture_error(&err).map(|e| e.operation),
        Some(Operation::Start)
    ));
    assert!(!stream.active);
    assert!(stream.failed);
    assert!(stream.producer.was_started());
    assert_eq!(calls(&fake, "QBUF"), 4);
    assert_eq!(calls(&fake, "STREAMON"), 1);
    assert_eq!(calls(&fake, "poll"), 0);

    // A retired stream must reject further start_streaming calls without retrying ioctls.
    let second = stream
        .start_streaming(None)
        .expect_err("retired stream must reject further start_streaming");
    assert!(matches!(
        capture_error(&second).map(|e| e.operation),
        Some(Operation::Retired)
    ));
    assert_eq!(calls(&fake, "STREAMON"), 1);

    // Drop must run STREAMOFF, unmap all 4 buffers, and release REQBUFS(0).
    drop(stream);
    assert_eq!(calls(&fake, "STREAMOFF"), 1);
    assert_eq!(calls(&fake, "unmap"), 4);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
}

#[test]
fn mmap_start_streaming_aborts_before_streamon_on_qbuf_deadline_or_cancel() {
    // 1. Deadline expiring during QBUF never calls STREAMON.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().qbuf_delay = Duration::from_millis(90);
    let mut s = stream(&fake);
    let end = std::time::Instant::now() + Duration::from_millis(40);
    let err = s
        .start_streaming(Some(end))
        .expect_err("deadline during QBUF must abort start_streaming");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(!s.active);
    assert!(s.failed);
    assert_eq!(calls(&fake, "QBUF"), 1);
    assert_eq!(calls(&fake, "STREAMON"), 0);
    assert_eq!(calls(&fake, "poll"), 0);
    drop(s);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 1);

    // 2. Cancellation during QBUF never calls STREAMON.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    let observed = fake.clone();
    let mut s = stream(&fake);
    s.bind_control(&crate::CaptureControl::new(
        crate::no_progress(),
        Arc::new(move || calls(&observed, "QBUF") > 0),
    ));
    let err = s
        .start_streaming(None)
        .expect_err("cancel during QBUF must abort start_streaming");
    assert!(crate::capture_control::is_cancelled(&err));
    assert!(!s.active);
    assert!(s.failed);
    assert_eq!(calls(&fake, "QBUF"), 1);
    assert_eq!(calls(&fake, "STREAMON"), 0);
    drop(s);
    assert_eq!(calls(&fake, "REQBUFS(0)"), 1);
}

#[test]
fn tracked_start_streaming_first_frame_timeout_emits_heartbeat_and_invalidates_amortization() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

    // 1. Timeout during STREAMON emits a progress heartbeat, invalidates amort_key, and maps to StartupTimedOut.
    let device = "/dev/video-tracked-start-ff-timeout";
    let key = crate::rate_amortization::Key::new(device, crate::contracts::StreamRole::Ir);
    crate::rate_amortization::record_completion(key.clone());
    assert!(crate::rate_amortization::amortizable(&key));

    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().streamon_delay = Duration::from_millis(90);
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = crate::CaptureControl::with_progress(Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_first_frame_timeout(Some(Duration::from_millis(45)));
    let mut tracked1 = tracked(&fake, &control).with_rate_amortization(device);

    let err = tracked1
        .start_streaming()
        .expect_err("slow STREAMON exceeding first_frame_timeout must time out");
    let still_amortizable = crate::rate_amortization::amortizable(&key);
    crate::rate_amortization::invalidate(&key);

    assert!(
        crate::capture_control::is_first_frame_timed_out(&err),
        "{err:?}"
    );
    assert!(matches!(
        crate::map_io(device, err),
        irlume_common::Error::StartupTimedOut(msg) if msg.contains(device)
    ));
    assert_eq!(heartbeats.load(Ordering::SeqCst), 1);
    assert!(
        !still_amortizable,
        "StartupTimedOut during start_streaming must invalidate amort_key"
    );
    assert_eq!(calls(&fake, "STREAMON"), 1);
    assert_eq!(calls(&fake, "poll"), 0);

    // 2. Pre-expired first_frame_deadline before start_streaming also invalidates amort_key without ioctls.
    let pre_device = "/dev/video-tracked-start-ff-preexpired";
    let pre_key = crate::rate_amortization::Key::new(pre_device, crate::contracts::StreamRole::Ir);
    crate::rate_amortization::record_completion(pre_key.clone());
    let fake2 = Arc::new(Mutex::new(FakeIo::default()));
    let heartbeats2 = Arc::new(AtomicUsize::new(0));
    let mark2 = heartbeats2.clone();
    let control2 = crate::CaptureControl::with_progress(Arc::new(move || {
        mark2.fetch_add(1, Ordering::SeqCst);
    }))
    .with_first_frame_timeout(Some(Duration::from_secs(5)));
    let mut tracked2 = tracked(&fake2, &control2).with_rate_amortization(pre_device);
    tracked2.first_frame_deadline = Some(std::time::Instant::now() - Duration::from_millis(10));

    let err2 = tracked2
        .start_streaming()
        .expect_err("pre-expired first_frame_deadline must fail before STREAMON");
    let still_amortizable2 = crate::rate_amortization::amortizable(&pre_key);
    crate::rate_amortization::invalidate(&pre_key);

    assert!(
        crate::capture_control::is_first_frame_timed_out(&err2),
        "{err2:?}"
    );
    assert_eq!(heartbeats2.load(Ordering::SeqCst), 1);
    assert!(!still_amortizable2);
    assert_eq!(calls(&fake2, "QBUF"), 0);
    assert_eq!(calls(&fake2, "STREAMON"), 0);
}

#[test]
fn tracked_start_streaming_auth_deadline_and_cancellation_beat_first_frame_watchdog() {
    use std::time::Instant;

    // 1. Tighter auth_deadline beats first_frame_timeout and maps to DeadlineExpired.
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    fake.lock().unwrap().streamon_delay = Duration::from_millis(90);
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_deadline(Some(Instant::now() + Duration::from_millis(45)))
        .with_first_frame_timeout(Some(crate::FIRST_FRAME_TIMEOUT));
    let mut t = tracked(&fake, &control);
    let err = t
        .start_streaming()
        .expect_err("tighter auth_deadline must expire");
    assert!(crate::capture_control::is_expired(&err), "{err:?}");
    assert!(matches!(
        crate::map_io("fake", err),
        irlume_common::Error::DeadlineExpired
    ));

    // 2. Cancellation before start_streaming beats watchdog without issuing QBUF/STREAMON.
    let fake_cancel = Arc::new(Mutex::new(FakeIo::default()));
    let control_cancel = crate::CaptureControl::new(crate::no_progress(), Arc::new(|| true))
        .with_first_frame_timeout(Some(Duration::from_millis(1)));
    let mut t_cancel = tracked(&fake_cancel, &control_cancel);
    let err = t_cancel
        .start_streaming()
        .expect_err("cancelled control must preempt start_streaming");
    assert!(crate::capture_control::is_cancelled(&err), "{err:?}");
    assert!(matches!(
        crate::map_io("fake", err),
        irlume_common::Error::Preempted(_)
    ));
    assert_eq!(calls(&fake_cancel, "QBUF"), 0);
    assert_eq!(calls(&fake_cancel, "STREAMON"), 0);
}

#[test]
fn tracked_start_streaming_anchors_first_frame_deadline_for_subsequent_dequeue() {
    let fake = Arc::new(Mutex::new(FakeIo::default()));
    {
        let mut io = fake.lock().unwrap();
        io.streamon_delay = Duration::from_millis(40);
        io.polls = [Ok(0); 8].into();
        io.poll_delay = Some(Duration::from_millis(95));
    }
    let control = crate::CaptureControl::with_progress(crate::no_progress())
        .with_first_frame_timeout(Some(Duration::from_millis(120)));
    let mut t = tracked(&fake, &control);

    t.start_streaming()
        .expect("start_streaming within first_frame_timeout succeeds");
    assert!(
        t.awaiting_first_frame,
        "start_streaming has not observed a sound frame yet"
    );
    let anchored = t
        .first_frame_deadline
        .expect("start_streaming must anchor first_frame_deadline");
    assert_eq!(calls(&fake, "STREAMON"), 1);
    assert_eq!(calls(&fake, "poll"), 0);

    // Subsequent silent dequeue must share the anchored budget instead of resetting it.
    let err = t
        .next_discarded()
        .expect_err("silent dequeue exceeding remaining anchored budget must time out");
    assert!(
        crate::capture_control::is_first_frame_timed_out(&err),
        "{err:?}"
    );
    assert_eq!(
        t.first_frame_deadline,
        Some(anchored),
        "first_frame_deadline must remain anchored to start_streaming"
    );
    let timeouts = fake.lock().unwrap().poll_timeouts.clone();
    assert_eq!(timeouts.len(), 1, "{timeouts:?}");
    assert!(
        (1..=90).contains(&timeouts[0]),
        "first poll after 40 ms STREAMON must be clipped to remaining <= 80 ms budget: {timeouts:?}"
    );
}
