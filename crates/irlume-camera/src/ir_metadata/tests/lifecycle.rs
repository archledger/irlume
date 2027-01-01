// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Fault injection at the ioctl/mmap boundary; startup, Drop and fd close are real.
use super::super::*;
use std::{
    io::Read,
    os::{fd::IntoRawFd, unix::net::UnixStream},
    sync::{Arc, Mutex},
};

pub(crate) struct FakeDevice {
    format: (u32, u32),
    events: Vec<String>,
    fail: Option<&'static str>,
    writes: Vec<(u32, u32)>,
    mapped: usize,
    closes: usize,
    negotiated: Option<(u32, u32)>,
    failed_set_applies: bool,
    count: u32,
    length: Option<u32>,
    map_failure_at: Option<u32>,
    error_frame: bool,
    dequeued: bool,
    /// Scripted DQBUF flags, consumed before the one-shot `error_frame` path.
    frame_flags: std::collections::VecDeque<u32>,
    delivered: u32,
    payload: Option<Vec<u8>>,
    /// Per-slot payloads indexed by `buffer_index % slot_payloads.len()`, when non-empty.
    slot_payloads: Vec<Vec<u8>>,
    timestamps: std::collections::VecDeque<i64>,
    /// Optional raw `(sec, usec)` timevals consumed before `timestamps`, for overflow testing.
    raw_timevals: std::collections::VecDeque<(i64, i64)>,
    shared_events: Option<Arc<Mutex<Vec<&'static str>>>>,
}

impl FakeDevice {
    fn new(format: (u32, u32)) -> Self {
        Self {
            format,
            events: Vec::new(),
            fail: None,
            writes: Vec::new(),
            mapped: 0,
            closes: 0,
            negotiated: None,
            failed_set_applies: false,
            count: 2,
            length: None,
            map_failure_at: None,
            error_frame: false,
            dequeued: false,
            frame_flags: std::collections::VecDeque::new(),
            delivered: 0,
            payload: None,
            slot_payloads: Vec::new(),
            timestamps: std::collections::VecDeque::new(),
            raw_timevals: std::collections::VecDeque::new(),
            shared_events: None,
        }
    }

    pub(crate) fn unmapped(&mut self) {
        assert!(self.mapped > 0, "unmap without a live metadata mapping");
        self.mapped -= 1;
        self.events.push("unmap".into());
        if let Some(events) = &self.shared_events {
            events.lock().unwrap().push("metadata-unmap");
        }
    }

    pub(crate) fn view_created(&mut self) {
        self.events.push("view".into());
    }

    pub(crate) fn closed(&mut self) {
        self.closes += 1;
        self.events.push("close".into());
        if let Some(events) = &self.shared_events {
            events.lock().unwrap().push("metadata-close");
        }
    }

    // SAFETY: the caller must pass the initialized, writable ABI type matching
    // request, just as required by the real ioctl boundary.
    pub(crate) unsafe fn ioctl(
        &mut self,
        request: vidioc::_IOC_TYPE,
        argp: *mut libc::c_void,
        what: &str,
    ) -> Result<(), String> {
        self.events.push(what.into());
        if let Some(events) = &self.shared_events {
            if what == "STREAMOFF" {
                events.lock().unwrap().push("metadata-stop");
            }
            if what == "REQBUFS(0)" {
                events.lock().unwrap().push("metadata-release");
            }
        }
        if self.fail == Some(what) && request != vidioc::VIDIOC_S_FMT {
            return Err(format!("injected {what} failure"));
        }
        if request == vidioc::VIDIOC_G_FMT || request == vidioc::VIDIOC_S_FMT {
            // SAFETY: the request identifies the `v4l2_format` provided by caller.
            let f = unsafe { &mut *argp.cast::<v4l2_format>() };
            assert_eq!(f.type_, META_CAPTURE);
            if request == vidioc::VIDIOC_S_FMT {
                // SAFETY: `f.type_` is `META_CAPTURE`, so `f.fmt.meta` is active.
                let meta = unsafe { f.fmt.meta };
                self.writes.push((meta.dataformat, meta.buffersize));
                if self.fail == Some(what) {
                    if self.failed_set_applies {
                        self.format = (meta.dataformat, meta.buffersize.max(10240));
                    }
                    return Err("injected S_FMT failure".into());
                }
                // Linux v7.2 uvc_meta_v4l2_try/set_format lower-bounds size.
                self.format = self
                    .negotiated
                    .take()
                    .unwrap_or((meta.dataformat, meta.buffersize.max(10240)));
            }
            f.fmt.meta.dataformat = self.format.0;
            f.fmt.meta.buffersize = self.format.1;
        } else if request == vidioc::VIDIOC_REQBUFS {
            // SAFETY: REQBUFS takes `v4l2_requestbuffers`.
            let req = unsafe { &mut *argp.cast::<v4l2_requestbuffers>() };
            if req.count == 0 {
                assert_eq!(self.mapped, 0, "release must follow every unmap");
            } else {
                req.count = self.count;
            }
        } else if request == vidioc::VIDIOC_QUERYBUF {
            // SAFETY: QUERYBUF takes `v4l2_buffer`.
            let buf = unsafe { &mut *argp.cast::<v4l2_buffer>() };
            buf.length = self.length.unwrap_or(self.format.1);
        } else if request == vidioc::VIDIOC_DQBUF {
            // SAFETY: DQBUF takes the initialized metadata `v4l2_buffer`.
            let buf = unsafe { &mut *argp.cast::<v4l2_buffer>() };
            if self.delivered > 0 || !self.frame_flags.is_empty() {
                let Some(flags) = self.frame_flags.pop_front() else {
                    return Err("no metadata ready".into());
                };
                buf.index = self.delivered % self.count;
                self.delivered += 1;
                buf.bytesused = if !self.slot_payloads.is_empty() {
                    self.slot_payloads[buf.index as usize % self.slot_payloads.len()].len() as u32
                } else {
                    self.payload
                        .as_ref()
                        .map_or(16, |payload| payload.len() as u32)
                };
                buf.flags = flags;
                if let Some((sec, usec)) = self.raw_timevals.pop_front() {
                    buf.timestamp.tv_sec = sec as libc::time_t;
                    buf.timestamp.tv_usec = usec as libc::suseconds_t;
                } else if let Some(timestamp) = self.timestamps.pop_front() {
                    buf.timestamp.tv_sec = (timestamp / 1_000_000) as libc::time_t;
                    buf.timestamp.tv_usec = (timestamp % 1_000_000) as libc::suseconds_t;
                }
                return Ok(());
            }
            if self.dequeued {
                return Err("no metadata ready".into());
            }
            self.dequeued = true;
            buf.index = 0;
            buf.bytesused = 16;
            buf.flags = if self.error_frame { 0x40 } else { 0 };
        } else {
            assert!(
                request == vidioc::VIDIOC_QBUF
                    || request == vidioc::VIDIOC_STREAMON
                    || request == vidioc::VIDIOC_STREAMOFF,
                "unexpected ioctl {what}"
            );
        }
        Ok(())
    }
}

pub(crate) fn map_buffer(
    device: &Arc<Mutex<FakeDevice>>,
    buf: &v4l2_buffer,
) -> Result<MappedBuffer, String> {
    let mut state = device.lock().unwrap();
    state.events.push("map".into());
    if state.fail == Some("map") || state.map_failure_at == Some(buf.index) {
        return Err("injected map failure".into());
    }
    if buf.length == 0 || buf.length > MAX_META_BUFFER_SIZE {
        return Err("fake refuses an unsafe test allocation".into());
    }
    // SAFETY: independent anonymous mapping with a positive fake-driver length;
    // MappedBuffer owns it and uses the real munmap in Drop.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            buf.length as usize,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED);
    let slot_payload = if !state.slot_payloads.is_empty() {
        Some(&state.slot_payloads[buf.index as usize % state.slot_payloads.len()])
    } else {
        state.payload.as_ref()
    };
    if let Some(payload) = slot_payload {
        assert!(payload.len() <= buf.length as usize);
        assert_eq!(
            // SAFETY: this positive-size anonymous mapping is exclusively owned by
            // the fixture; temporarily grant write access to initialize known bytes.
            unsafe { libc::mprotect(ptr, buf.length as usize, libc::PROT_READ | libc::PROT_WRITE) },
            0
        );
        // SAFETY: the checked payload fits the mapping and the nonoverlapping
        // Vec source remains live while the fixture copies its synthetic record.
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.cast::<u8>(), payload.len());
        }
        assert_eq!(
            // SAFETY: restore the original read-only mapping before any real log view.
            unsafe { libc::mprotect(ptr, buf.length as usize, libc::PROT_READ) },
            0
        );
    }
    state.mapped += 1;
    Ok(MappedBuffer {
        ptr,
        len: buf.length as usize,
        lifecycle: Some(device.clone()),
    })
}

fn log_for(device: &Arc<Mutex<FakeDevice>>) -> (IlluminationLog, UnixStream) {
    let (peer, owned) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut log = IlluminationLog::from_fd(owned.into_raw_fd(), "fake-metadata");
    log.lifecycle = Some(device.clone());
    (log, peer)
}

fn assert_closed(device: &Arc<Mutex<FakeDevice>>, mut peer: UnixStream) {
    assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "fd must be closed");
    let state = device.lock().unwrap();
    assert_eq!(state.closes, 1);
    assert_eq!(state.mapped, 0);
    assert_eq!(state.events.last().map(String::as_str), Some("close"));
}

#[test]
fn cancelled_metadata_start_restores_format_without_streaming() {
    let initial = (UVCH, 65536);
    let device = Arc::new(Mutex::new(FakeDevice::new(initial)));
    let (mut log, peer) = log_for(&device);
    let observed = device.clone();
    let control = crate::CaptureControl::new(
        crate::no_progress(),
        Arc::new(move || observed.lock().unwrap().events.iter().any(|e| e == "QBUF")),
    );
    assert!(log.start_with_control(Some(&control)).is_err());
    drop(log);
    assert_closed(&device, peer);
    let io = device.lock().unwrap();
    assert_eq!(io.format, initial);
    assert_eq!(io.events.iter().filter(|e| *e == "QBUF").count(), 1);
    assert_eq!(io.events.iter().filter(|e| *e == "QUERYBUF").count(), 1);
    assert!(!io.events.iter().any(|e| e == "STREAMON"));
}

#[test]
fn initial_get_failure_never_writes_a_guessed_restore() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCM, 65536))));
    device.lock().unwrap().fail = Some("G_FMT");
    let (mut log, peer) = log_for(&device);
    assert!(log.start().is_err());
    drop(log);
    assert_closed(&device, peer);
    let state = device.lock().unwrap();
    assert!(
        state.writes.is_empty(),
        "unexpected writes: {:?}",
        state.writes
    );
    assert_eq!(state.format, (UVCM, 65536));
    assert_eq!(state.events, ["G_FMT", "close"]);
}

#[test]
fn successful_capture_restores_fourcc_and_nondefault_buffer_size() {
    for initial in [(UVCH, 65536), (UVCM, 32768), (UVCH, u32::MAX)] {
        let device = Arc::new(Mutex::new(FakeDevice::new(initial)));
        let (mut log, peer) = log_for(&device);
        log.start().unwrap();
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(state.format, initial, "events: {:?}", state.events);
        let release = state.events.iter().position(|e| e == "REQBUFS(0)").unwrap();
        let restore = state.events.iter().rposition(|e| e == "S_FMT").unwrap();
        let stop = state.events.iter().position(|e| e == "STREAMOFF").unwrap();
        let unmap = state.events.iter().position(|e| e == "unmap").unwrap();
        assert!(stop < unmap && unmap < release);
        assert!(release < restore, "release before format restore");
    }
}

#[test]
fn startup_requests_capacity_for_multi_header_frames() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let negotiated = device.lock().unwrap().format;
    drop(log);
    assert_closed(&device, peer);
    // uvcvideo completes a metadata buffer only with an image frame, so the
    // first buffer collects every payload header sent during sensor start-up:
    // 54 KiB on a Logitech BRIO and up to 68 KiB measured on a NexiGo N930W.
    assert_eq!(
        negotiated,
        (UVCM, 1024 * 1024),
        "start-up and multi-header frames overflow smaller metadata buffers"
    );
    assert_eq!(device.lock().unwrap().format, (UVCH, 10240));
}

#[test]
fn later_startup_failures_restore_the_complete_observed_format() {
    for failure in ["REQBUFS", "QUERYBUF", "map", "QBUF", "STREAMON"] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        device.lock().unwrap().fail = Some(failure);
        let (mut log, peer) = log_for(&device);
        assert!(log.start().is_err(), "{failure}");
        drop(log);
        assert_closed(&device, peer);
        assert_eq!(device.lock().unwrap().format, (UVCH, 65536), "{failure}");
    }
}

#[test]
fn already_uvcm_still_restores_a_changed_buffer_size() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCM, 10240))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    assert_eq!(
        device.lock().unwrap().format,
        (UVCM, REQUESTED_META_BUFFER_SIZE)
    );
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCM, 10240));
}

#[test]
fn a_failed_format_write_never_acquires_restore_authority() {
    for applied in [false, true] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        {
            let mut state = device.lock().unwrap();
            state.fail = Some("S_FMT");
            state.failed_set_applies = applied;
        }
        let (mut log, peer) = log_for(&device);
        assert!(log.start().is_err());
        // The failed call might have changed the device. Even a matching current
        // format is not proof this fd owns it; never issue a speculative undo.
        device.lock().unwrap().fail = None;
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(state.writes.len(), 1, "applied={applied}");
        assert!(!state.events.iter().any(|e| e == "REQBUFS(0)"));
    }
}

#[test]
fn coerced_negotiation_restores_only_if_it_changed_state() {
    for size in [10240, 65536] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, size))));
        device.lock().unwrap().negotiated = Some((UVCH, 10240));
        let (mut log, peer) = log_for(&device);
        assert!(log.start().unwrap_err().contains("does not accept"));
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(state.format, (UVCH, size));
        assert_eq!(state.writes.len(), if size == 10240 { 1 } else { 2 });
        assert!(!state.events.iter().any(|e| e == "REQBUFS"));
    }
}

#[test]
fn negotiated_size_not_requested_size_is_the_owned_value() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
    device.lock().unwrap().negotiated = Some((UVCM, 32768));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCH, 65536));
}

#[test]
fn foreign_fourcc_or_buffer_size_is_never_overwritten() {
    for foreign in [(UVCH, 32768), (UVCM, 32768)] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        let (mut log, peer) = log_for(&device);
        log.start().unwrap();
        device.lock().unwrap().format = foreign;
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(state.format, foreign);
        assert_eq!(state.writes.len(), 1);
    }
}

#[test]
fn failed_restore_read_does_not_authorize_a_write() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    device.lock().unwrap().fail = Some("G_FMT");
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().writes.len(), 1);
}

#[test]
fn unchanged_negotiation_does_not_restore_someone_elses_later_format() {
    let device = Arc::new(Mutex::new(FakeDevice::new((
        UVCM,
        REQUESTED_META_BUFFER_SIZE,
    ))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    device.lock().unwrap().format = (UVCH, 10240);
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().writes.len(), 1);
    assert_eq!(device.lock().unwrap().format, (UVCH, 10240));
}

#[test]
fn partial_mapping_failure_unmaps_before_release_and_restore() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
    device.lock().unwrap().map_failure_at = Some(1);
    let (mut log, peer) = log_for(&device);
    assert!(log.start().is_err());
    drop(log);
    assert_closed(&device, peer);
    let state = device.lock().unwrap();
    assert_eq!(state.format, (UVCH, 65536));
    let unmap = state.events.iter().position(|e| e == "unmap").unwrap();
    let release = state.events.iter().position(|e| e == "REQBUFS(0)").unwrap();
    let restore = state.events.iter().rposition(|e| e == "S_FMT").unwrap();
    assert!(unmap < release && release < restore);
}

#[test]
fn teardown_errors_still_close_and_never_restore_before_release() {
    for failure in ["STREAMOFF", "REQBUFS(0)", "S_FMT"] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        let (mut log, peer) = log_for(&device);
        log.start().unwrap();
        device.lock().unwrap().fail = Some(failure);
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(
            state.writes.len(),
            if failure == "REQBUFS(0)" { 1 } else { 2 }
        );
        if failure == "STREAMOFF" {
            assert_eq!(state.format, (UVCH, 65536));
        }
    }
}

#[test]
fn unbounded_or_empty_negotiated_buffers_are_refused_before_allocation() {
    for size in [0, u32::MAX] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        device.lock().unwrap().negotiated = Some((UVCM, size));
        let (mut log, peer) = log_for(&device);
        let result = log.start();
        drop(log);
        assert_closed(&device, peer);
        assert!(result.is_err(), "size={size}");
        let state = device.lock().unwrap();
        assert!(!state.events.iter().any(|e| e == "REQBUFS"));
        assert_eq!(state.format, (UVCH, 65536));
    }
}

#[test]
fn buffer_count_and_mapping_lengths_are_bounded() {
    for (count, length) in [(0, 10240), (9, 10240), (2, 0), (2, u32::MAX)] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        {
            let mut state = device.lock().unwrap();
            state.count = count;
            state.length = Some(length);
        }
        let (mut log, peer) = log_for(&device);
        let result = log.start();
        drop(log);
        assert_closed(&device, peer);
        assert!(result.is_err(), "count={count}, length={length}");
        let state = device.lock().unwrap();
        assert!(!state.events.iter().any(|e| e == "map"));
        assert_eq!(state.format, (UVCH, 65536));
    }
}

#[test]
fn failed_or_adjusted_restore_is_not_retried() {
    for applied in [false, true] {
        let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
        let (mut log, peer) = log_for(&device);
        log.start().unwrap();
        {
            let mut state = device.lock().unwrap();
            state.fail = Some("S_FMT");
            state.failed_set_applies = applied;
        }
        drop(log);
        assert_closed(&device, peer);
        let state = device.lock().unwrap();
        assert_eq!(state.writes.len(), 2);
        assert_eq!(
            state.format,
            if applied {
                (UVCH, 65536)
            } else {
                (UVCM, REQUESTED_META_BUFFER_SIZE)
            }
        );
    }
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    device.lock().unwrap().negotiated = Some((UVCH, 32768));
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().writes.len(), 2);
    assert_eq!(device.lock().unwrap().format, (UVCH, 32768));
}

#[test]
fn fixed_size_kernel_snapshot_round_trips() {
    // Linux v6.12 reports 10240 irrespective of the requested buffer size.
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    device.lock().unwrap().negotiated = Some((UVCM, 10240));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    device.lock().unwrap().negotiated = Some((UVCH, 10240));
    drop(log);
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCH, 10240));
}

#[test]
fn unwind_releases_the_ring_and_restores_the_snapshot() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCM, 10240))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _owned = log;
        panic!("capture consumer unwound");
    }));
    assert!(result.is_err());
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCM, 10240));
}

#[test]
fn error_metadata_never_forms_a_view_or_requeues_the_buffer() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    device.lock().unwrap().error_frame = true;
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let queued = device
        .lock()
        .unwrap()
        .events
        .iter()
        .filter(|e| *e == "QBUF")
        .count();
    log.drain();
    log.drain();
    let events = device.lock().unwrap().events.clone();
    assert!(!events.iter().any(|e| e == "view"));
    assert_eq!(events.iter().filter(|e| *e == "QBUF").count(), queued);
    drop(log);
    assert_closed(&device, peer);
}

fn count(device: &Arc<Mutex<FakeDevice>>, event: &str) -> usize {
    device
        .lock()
        .unwrap()
        .events
        .iter()
        .filter(|e| *e == event)
        .count()
}

#[test]
fn startup_error_metadata_is_parked_and_later_records_still_drain() {
    // uvcvideo copies the paired image buffer's ERROR onto the metadata buffer,
    // so a camera whose first image frame is ERROR-marked also delivers its
    // first metadata buffer ERROR-marked; later buffers are sound.
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    device.lock().unwrap().frame_flags = [0x40, 0, 0].into();
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let queued = count(&device, "QBUF");
    log.drain();
    assert!(!log.retired);
    assert_eq!(
        count(&device, "view"),
        2,
        "the parked buffer is never viewed"
    );
    assert_eq!(
        count(&device, "QBUF"),
        queued + 2,
        "the parked buffer is never requeued"
    );
    drop(log);
    assert_closed(&device, peer);
}

pub(crate) fn composed_startup_log(
    events: Arc<Mutex<Vec<&'static str>>>,
) -> (IlluminationLog, impl Fn(i64), impl FnOnce()) {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let mut payload = vec![0u8; 28];
    payload[10] = 18;
    payload[11] = 0x82; // UVC EOH | EOF, then one complete illumination item
    payload[12..16].copy_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
    payload[16..20].copy_from_slice(&16u32.to_le_bytes());
    payload[20..24].copy_from_slice(&1u32.to_le_bytes());
    {
        let mut fake = device.lock().unwrap();
        fake.payload = Some(payload);
        fake.frame_flags = [0x40, 0].into();
        fake.timestamps = [1000, 0].into();
        fake.shared_events = Some(events);
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let update = device.clone();
    (
        log,
        move |timestamp| {
            update.lock().unwrap().timestamps = [1000, timestamp].into();
        },
        move || {
            assert_eq!(
                count(&device, "view"),
                1,
                "only the sound metadata is viewed"
            );
            assert_eq!(
                count(&device, "QBUF"),
                3,
                "two initial queues plus the one sound requeue"
            );
            assert_eq!(count(&device, "STREAMOFF"), 1);
            assert_eq!(count(&device, "REQBUFS(0)"), 1);
            assert_eq!(device.lock().unwrap().mapped, 0);
            assert_closed(&device, peer);
        },
    )
}

pub(crate) fn scripted_lit_log() -> (
    IlluminationLog,
    impl Fn(i64) + Send + Sync,
    std::os::unix::net::UnixStream,
) {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCM, 10240))));
    let mut payload = vec![0u8; 28];
    payload[10] = 18;
    payload[11] = 0x82; // UVC EOH | EOF, then one complete illumination item
    payload[12..16].copy_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
    payload[16..20].copy_from_slice(&16u32.to_le_bytes());
    payload[20..24].copy_from_slice(&1u32.to_le_bytes());
    {
        let mut fake = device.lock().unwrap();
        fake.payload = Some(payload);
        // Mark the one-shot fallback buffer already consumed so DQBUF returns
        // EAGAIN until the test pushes an explicit scripted frame.
        fake.dequeued = true;
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let update = device.clone();
    (
        log,
        move |timestamp| {
            let mut fake = update.lock().unwrap();
            fake.frame_flags.push_back(0);
            fake.timestamps.push_back(timestamp);
        },
        peer,
    )
}

#[test]
fn error_metadata_after_a_delivered_buffer_retires_the_ring() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    device.lock().unwrap().frame_flags = [0, 0x40, 0].into();
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let queued = count(&device, "QBUF");
    log.drain();
    assert!(log.retired);
    assert_eq!(count(&device, "view"), 1);
    assert_eq!(count(&device, "QBUF"), queued + 1);
    log.drain();
    assert_eq!(count(&device, "DQBUF"), 2, "a retired ring is not drained");
    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn startup_parking_is_bounded_for_metadata() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    {
        let mut state = device.lock().unwrap();
        state.count = 8;
        state.frame_flags = [0x40, 0x40, 0x40, 0].into();
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    log.drain();
    assert!(log.retired);
    assert_eq!(count(&device, "view"), 0);
    assert_eq!(count(&device, "DQBUF"), 3);
    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn startup_parking_never_starves_a_small_metadata_ring() {
    // Two buffers: parking one leaves the driver one, parking a second
    // would leave it none, so the ring retires on the second start-up ERROR.
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    {
        let mut state = device.lock().unwrap();
        state.count = 2;
        state.frame_flags = [0x40, 0x40, 0].into();
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let queued = count(&device, "QBUF");
    log.drain();
    assert!(log.retired);
    assert_eq!(count(&device, "view"), 0);
    assert_eq!(count(&device, "QBUF"), queued);
    assert_eq!(count(&device, "DQBUF"), 2);
    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn metadata_drop_waits_for_acknowledged_main_producer_stop() {
    let producer = crate::capture_shutdown::Producer::for_test();
    let events = Arc::new(Mutex::new(Vec::new()));
    producer.begin().unwrap();
    let log = IlluminationLog::test_sentinel(events.clone()).with_producer(producer.clone());
    drop(log);
    assert!(events.lock().unwrap().is_empty());
    producer.stopped();
    assert_eq!(*events.lock().unwrap(), ["metadata-drop"]);
}

#[test]
fn deferred_metadata_keeps_its_real_fd_mappings_and_original_format_snapshot() {
    let producer = crate::capture_shutdown::Producer::for_test();
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 65536))));
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    producer.begin().unwrap();
    drop(log.with_producer(producer.clone()));
    let state = device.lock().unwrap();
    assert_eq!(state.closes, 0);
    assert_eq!(state.mapped, 2);
    assert!(!state
        .events
        .iter()
        .any(|e| e == "STREAMOFF" || e == "REQBUFS(0)"));
    drop(state);
    producer.stopped();
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCH, 65536));
}

#[test]
fn metadata_log_records_capture_stats_per_timestamp_and_clears_on_begin_burst() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let mut items = vec![0u8; 80];
    items[0..4].copy_from_slice(&METADATA_ID_CAPTURE_STATS.to_le_bytes());
    items[4..8].copy_from_slice(&80u32.to_le_bytes());
    items[8..12].copy_from_slice(&0x0000_0405u32.to_le_bytes());
    items[16..24].copy_from_slice(&40_000u64.to_le_bytes());
    items[36..40].copy_from_slice(&400u32.to_le_bytes());
    items[72..80].copy_from_slice(&((30u64 << 32) | 1u64).to_le_bytes());
    items.extend_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
    items.extend_from_slice(&16u32.to_le_bytes());
    items.extend_from_slice(&1u32.to_le_bytes());
    items.extend_from_slice(&[0u8; 4]);

    let mut payload = vec![0u8; 10];
    payload.push((2 + items.len()) as u8);
    payload.push(0x82); // EOH | EOF, no PTS/SCR
    payload.extend_from_slice(&items);
    {
        let mut fake = device.lock().unwrap();
        fake.payload = Some(payload);
        fake.frame_flags = [0].into();
        fake.timestamps = [42_000].into();
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    log.drain();
    assert_eq!(log.illumination_at(42_000), Some(Illumination::Lit));
    assert_eq!(
        log.capture_stats_at(42_000),
        Some(FrameCaptureStats {
            exposure_time_100ns: Some(40_000),
            iso_speed: Some(400),
            sensor_framerate_num: Some(30),
            sensor_framerate_den: Some(1),
        })
    );
    assert_eq!(log.capture_stats_at(99_999), None);
    log.begin_burst();
    assert_eq!(log.illumination_at(42_000), None);
    assert_eq!(log.capture_stats_at(42_000), None);
    drop(log);
    assert_closed(&device, peer);
}

fn payload_with_stats_and_illum(
    lit: bool,
    exposure_time_100ns: u64,
    iso_speed: u32,
    fps_num: u32,
    fps_den: u32,
) -> Vec<u8> {
    let mut items = vec![0u8; 80];
    items[0..4].copy_from_slice(&METADATA_ID_CAPTURE_STATS.to_le_bytes());
    items[4..8].copy_from_slice(&80u32.to_le_bytes());
    items[8..12].copy_from_slice(&0x0000_0405u32.to_le_bytes());
    items[16..24].copy_from_slice(&exposure_time_100ns.to_le_bytes());
    items[36..40].copy_from_slice(&iso_speed.to_le_bytes());
    items[72..80].copy_from_slice(&((u64::from(fps_num) << 32) | u64::from(fps_den)).to_le_bytes());
    items.extend_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
    items.extend_from_slice(&16u32.to_le_bytes());
    items.extend_from_slice(&u32::from(lit).to_le_bytes());
    items.extend_from_slice(&[0u8; 4]);

    let mut payload = vec![0u8; 10];
    payload.push((2 + items.len()) as u8);
    payload.push(0x82); // EOH | EOF, no PTS/SCR
    payload.extend_from_slice(&items);
    payload
}

#[test]
fn drain_bounded_preserves_metadata_across_ring_wrap_and_evicts_oldest() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let lit_payload = payload_with_stats_and_illum(true, 40_000, 400, 30, 1);
    let dark_payload = payload_with_stats_and_illum(false, 20_000, 200, 30, 1);
    {
        let mut fake = device.lock().unwrap();
        fake.count = META_BUFFERS; // 8-buffer kernel metadata ring
        fake.slot_payloads = vec![lit_payload, dark_payload];
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    let initial_qbufs = count(&device, "QBUF");
    assert_eq!(initial_qbufs, META_BUFFERS as usize);

    // Feed 40 frames (5x kernel ring depth, > MAX_RETAINED_META = 32) in chunks.
    for chunk in 0..10 {
        {
            let mut fake = device.lock().unwrap();
            for offset in 0..4 {
                let idx = chunk * 4 + offset;
                fake.frame_flags.push_back(0);
                fake.timestamps.push_back((idx as i64 + 1) * 33_333);
            }
        }
        log.drain_bounded(MAX_RETAINED_META);
    }

    assert_eq!(
        count(&device, "QBUF"),
        initial_qbufs + 40,
        "every metadata buffer must be requeued so the 8-buffer kernel ring never overflows"
    );
    // Oldest 8 timestamps (indices 0..8) must be evicted; newest 32 (indices 8..40) survive.
    for idx in 0..8 {
        let ts = (idx as i64 + 1) * 33_333;
        assert_eq!(log.illumination_at(ts), None, "oldest ts {ts} evicted");
        assert_eq!(log.capture_stats_at(ts), None, "oldest ts {ts} evicted");
    }
    for idx in 8..40 {
        let ts = (idx as i64 + 1) * 33_333;
        let expected_lit = idx % 2 == 0;
        assert_eq!(
            log.illumination_at(ts),
            Some(if expected_lit {
                Illumination::Lit
            } else {
                Illumination::Dark
            }),
            "retained ts {ts} illumination"
        );
        assert_eq!(
            log.capture_stats_at(ts),
            Some(FrameCaptureStats {
                exposure_time_100ns: Some(if expected_lit { 40_000 } else { 20_000 }),
                iso_speed: Some(if expected_lit { 400 } else { 200 }),
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
            "retained ts {ts} capture_stats"
        );
    }

    // Zero cap still drains and requeues kernel buffers while keeping map empty.
    {
        let mut fake = device.lock().unwrap();
        fake.frame_flags.push_back(0);
        fake.timestamps.push_back(9_999_999);
    }
    log.drain_bounded(0);
    assert_eq!(count(&device, "QBUF"), initial_qbufs + 41);
    assert_eq!(log.illumination_at(9_999_999), None);
    assert_eq!(log.illumination_at(40 * 33_333), None);

    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn retain_timestamps_filters_to_retained_set_and_fails_closed() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let lit_payload = payload_with_stats_and_illum(true, 40_000, 400, 30, 1);
    let dark_payload = payload_with_stats_and_illum(false, 20_000, 200, 30, 1);
    {
        let mut fake = device.lock().unwrap();
        fake.count = META_BUFFERS;
        fake.slot_payloads = vec![lit_payload, dark_payload];
        for i in 1..=10 {
            fake.frame_flags.push_back(0);
            fake.timestamps.push_back(i * 10_000);
        }
    }
    let producer = crate::capture_shutdown::Producer::for_test();
    let (log, peer) = log_for(&device);
    let mut log = log.with_producer(producer.clone());
    log.start().unwrap();
    log.drain_bounded(MAX_RETAINED_META);

    log.retain_timestamps(&[50_000, 60_000, 80_000, 100_000]);
    for i in 1..=10 {
        let ts = i * 10_000;
        let keep = matches!(ts, 50_000 | 60_000 | 80_000 | 100_000);
        assert_eq!(log.illumination_at(ts).is_some(), keep, "ts={ts}");
        assert_eq!(log.capture_stats_at(ts).is_some(), keep, "ts={ts}");
    }

    // Empty slice clears all entries.
    log.retain_timestamps(&[]);
    assert_eq!(log.illumination_at(50_000), None);
    assert_eq!(log.capture_stats_at(100_000), None);

    // Repopulate and verify retired flag clears fail-closed.
    {
        let mut fake = device.lock().unwrap();
        fake.frame_flags.push_back(0);
        fake.timestamps.push_back(110_000);
    }
    log.drain_bounded(MAX_RETAINED_META);
    assert!(log.illumination_at(110_000).is_some());
    log.retired = true;
    log.retain_timestamps(&[110_000]);
    assert_eq!(log.illumination_at(110_000), None);

    // Faulted producer clears fail-closed on both drain_bounded and retain_timestamps.
    log.retired = false;
    {
        let mut fake = device.lock().unwrap();
        fake.frame_flags.push_back(0);
        fake.timestamps.push_back(120_000);
    }
    log.drain_bounded(MAX_RETAINED_META);
    assert!(log.illumination_at(120_000).is_some());
    producer.unconfirmed();
    log.retain_timestamps(&[120_000]);
    assert_eq!(log.illumination_at(120_000), None);

    // Drop on a faulted producer defers close into the test domain.
    drop(log);
    let _ = peer;
}

#[test]
fn begin_burst_preserving_retained_keeps_retained_entries_and_sentinel_contract() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let lit_payload = payload_with_stats_and_illum(true, 40_000, 400, 30, 1);
    let dark_payload = payload_with_stats_and_illum(false, 20_000, 200, 30, 1);
    {
        let mut fake = device.lock().unwrap();
        fake.count = META_BUFFERS;
        fake.slot_payloads = vec![lit_payload, dark_payload];
        for ts in [10_000, 20_000, 30_000] {
            fake.frame_flags.push_back(0);
            fake.timestamps.push_back(ts);
        }
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();
    log.drain_bounded(MAX_RETAINED_META);
    log.retain_timestamps(&[20_000, 30_000]);

    // Queue a newly arrived kernel metadata record right before burst start.
    {
        let mut fake = device.lock().unwrap();
        fake.frame_flags.push_back(0);
        fake.timestamps.push_back(40_000);
    }
    log.begin_burst_preserving_retained();
    assert_eq!(log.illumination_at(10_000), None);
    assert!(log.illumination_at(20_000).is_some());
    assert!(log.illumination_at(30_000).is_some());
    assert!(log.illumination_at(40_000).is_some());
    assert!(log.capture_stats_at(40_000).is_some());

    // Ordinary begin_burst still clears everything unchanged.
    log.begin_burst();
    assert_eq!(log.illumination_at(20_000), None);
    assert_eq!(log.illumination_at(30_000), None);
    assert_eq!(log.illumination_at(40_000), None);
    drop(log);
    assert_closed(&device, peer);

    // Sentinel event recording and fail-closed on retired / faulted producer.
    let events = Arc::new(Mutex::new(Vec::new()));
    let producer = crate::capture_shutdown::Producer::for_test();
    let mut sentinel =
        IlluminationLog::test_sentinel(events.clone()).with_producer(producer.clone());
    sentinel.by_timestamp.insert(
        55_000,
        ParsedFrameMetadata {
            illumination: Some(Illumination::Lit),
            capture_stats: None,
        },
    );
    sentinel.begin_burst_preserving_retained();
    assert_eq!(sentinel.illumination_at(55_000), Some(Illumination::Lit));
    assert_eq!(*events.lock().unwrap(), ["metadata-begin-burst"]);

    // Faulted producer clears even on begin_burst_preserving_retained.
    producer.unconfirmed();
    sentinel.begin_burst_preserving_retained();
    assert_eq!(sentinel.illumination_at(55_000), None);
    assert_eq!(
        *events.lock().unwrap(),
        ["metadata-begin-burst", "metadata-begin-burst"]
    );
}

fn uvch_only_payload(
    host_ns: u64,
    host_sof: u16,
    fid: u8,
    pts: u32,
    stc: u32,
    scr_sof: u16,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(22);
    b.extend_from_slice(&host_ns.to_le_bytes());
    b.extend_from_slice(&host_sof.to_le_bytes());
    b.push(12);
    b.push(0x8e | (fid & 1));
    b.extend_from_slice(&pts.to_le_bytes());
    b.extend_from_slice(&stc.to_le_bytes());
    b.extend_from_slice(&scr_sof.to_le_bytes());
    b
}

#[test]
fn illumination_log_observes_uvch_only_buffers_before_filter_and_checks_timestamp_overflow() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let frame0 = uvch_only_payload(1_000_000_000, 505, 0, 1_500_000, 1_800_000, 500);
    let frame1 = uvch_only_payload(1_033_000_000, 538, 1, 2_000_000, 2_300_000, 533);
    let mut overflow_lit = uvch_only_payload(1_066_000_000, 571, 0, 2_500_000, 2_800_000, 566);
    overflow_lit[10] = 28;
    overflow_lit.extend_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
    overflow_lit.extend_from_slice(&16u32.to_le_bytes());
    overflow_lit.extend_from_slice(&1u32.to_le_bytes());
    overflow_lit.extend_from_slice(&[0u8; 4]);
    {
        let mut fake = device.lock().unwrap();
        fake.count = 3;
        fake.slot_payloads = vec![frame0, frame1, overflow_lit];
        fake.frame_flags = [0, 0, 0].into();
        fake.raw_timevals = [(1, 0), (2, 0), (i64::MAX, 1)].into();
    }
    let (log, peer) = log_for(&device);
    let mut log = log.with_clock_frequency_hz(15_000_000);
    log.start().unwrap();
    let initial_qbufs = count(&device, "QBUF");

    log.drain();
    // All 3 buffers were drained and requeued cleanly, nothing empty or overflowing stored.
    assert_eq!(count(&device, "QBUF"), initial_qbufs + 3);
    assert!(log.by_timestamp.is_empty());

    let snap = log.clock_telemetry_snapshot();
    assert_eq!(snap.frames_observed, 3);
    assert_eq!(snap.fid_alternations, 2);
    assert_eq!(snap.fid_same_count, 0);
    assert_eq!(snap.device_delay_ns, Some(20_000_000));
    assert_eq!(snap.transport_delay_ms, Some(5));

    // Even drain_bounded(0) still observes clock telemetry while keeping map empty.
    {
        let mut fake = device.lock().unwrap();
        fake.frame_flags.push_back(0);
        fake.timestamps.push_back(3_000_000);
    }
    log.drain_bounded(0);
    assert_eq!(log.clock_telemetry_snapshot().frames_observed, 4);
    assert!(log.by_timestamp.is_empty());

    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn uvch_telemetry_log_respects_absent_exact_and_env_killswitch() {
    let _env = crate::testenv::env_lock();
    let _enabled = crate::testenv::EnvGuard::set("IRLUME_NO_ILLUM_META", "0");

    // Absent never discovers and never opens.
    let events = std::cell::RefCell::new(Vec::<String>::new());
    let absent = UvchTelemetryLog::open_selected_with(
        "/dev/video2",
        MetadataSelection::Absent,
        15_000_000,
        |_| {
            events.borrow_mut().push("discover".into());
            Some("/dev/video3".into())
        },
        |img, meta, clk| {
            events.borrow_mut().push(format!("open:{img}:{meta}:{clk}"));
            Ok(())
        },
    );
    assert!(absent.is_none());
    assert!(events.borrow().is_empty());

    // Exact opens only the specified node without calling discover.
    let exact = UvchTelemetryLog::open_selected_with(
        "/dev/video2",
        MetadataSelection::Exact("/dev/video3"),
        15_000_000,
        |_| {
            events.borrow_mut().push("discover".into());
            Some("/dev/video1".into())
        },
        |img, meta, clk| {
            events.borrow_mut().push(format!("open:{img}:{meta}:{clk}"));
            Ok(())
        },
    );
    assert_eq!(exact, Some(()));
    assert_eq!(*events.borrow(), ["open:/dev/video2:/dev/video3:15000000"]);

    // Open error on Exact or Discover stays best-effort None (never fails capture).
    let exact_err = UvchTelemetryLog::open_selected_with::<()>(
        "/dev/video2",
        MetadataSelection::Exact("/dev/video3"),
        15_000_000,
        |_| Some("/dev/video3".into()),
        |_, _, _| Err("STREAMON failed".into()),
    );
    assert!(exact_err.is_none());

    // IRLUME_NO_ILLUM_META=1 disables Discover and Exact cleanly without probing.
    let _disabled = crate::testenv::EnvGuard::set("IRLUME_NO_ILLUM_META", "1");
    events.borrow_mut().clear();
    for sel in [
        MetadataSelection::Discover,
        MetadataSelection::Exact("/dev/video3"),
        MetadataSelection::Absent,
    ] {
        let res = UvchTelemetryLog::open_selected_with(
            "/dev/video2",
            sel,
            15_000_000,
            |_| {
                events.borrow_mut().push("discover".into());
                Some("/dev/video3".into())
            },
            |_, _, _| {
                events.borrow_mut().push("open".into());
                Ok(())
            },
        );
        assert!(res.is_none());
    }
    assert!(events.borrow().is_empty());

    // hostfs boundary holds for offers_uvch too.
    let _fixture = crate::hostfs::test::empty_fixture();
    assert!(std::panic::catch_unwind(|| offers_uvch("/dev/video3")).is_err());
}

#[test]
fn uvch_drain_skips_vendor_bytes_stripped_by_uvcvideo() {
    // Two packets: SCR only, then PTS + SCR. The advertised lengths include
    // 16 vendor bytes per packet that uvcvideo omits from UVCH buffers.
    let frame =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/uvch-stripped-extension.bin");
    assert_eq!(parse_frame_metadata(frame), None);
    assert_eq!(parse_uvc_timing_sample(frame), None);
    let mut short = *frame;
    short[10] = 7;
    assert_eq!(parse_uvch_timing_sample(&short), None);
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    {
        let mut fake = device.lock().unwrap();
        fake.count = 2;
        fake.slot_payloads = vec![frame.to_vec(), frame[..frame.len() - 1].to_vec()];
        fake.frame_flags = [0, 0].into();
        fake.timestamps = [10_000, 43_000].into();
    }
    let (peer, owned) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut uvch = UvchTelemetryLog::from_fd(owned.into_raw_fd(), "fake-uvch", 15_000_000);
    uvch.inner.lifecycle = Some(device.clone());
    uvch.start().unwrap();
    let queued = count(&device, "QBUF");
    uvch.drain();
    let snap = uvch.snapshot();
    assert_eq!(count(&device, "QBUF"), queued + 2);
    assert_eq!(snap.frames_observed, 1);
    assert_eq!(snap.device_delay_ns, Some(20_000_000));
    assert_eq!(snap.transport_delay_ms, Some(5));
    assert!(uvch.inner.by_timestamp.is_empty());
    drop(uvch);
    assert_closed(&device, peer);
}

#[test]
fn uvch_drain_dequeues_at_most_one_buffer_per_slot_and_resumes_next_call() {
    // A queue that stays ready: five buffers ready on a two-slot ring.
    let frame0 = uvch_only_payload(1_000_000_000, 505, 0, 1_500_000, 1_800_000, 500);
    let frame1 = uvch_only_payload(1_033_000_000, 538, 1, 2_000_000, 2_300_000, 533);
    let ready = |format: (u32, u32)| {
        let device = Arc::new(Mutex::new(FakeDevice::new(format)));
        {
            let mut fake = device.lock().unwrap();
            fake.count = 2;
            fake.slot_payloads = vec![frame0.clone(), frame1.clone()];
            fake.frame_flags = [0; 5].into();
        }
        device
    };
    let started_uvch = |device: &Arc<Mutex<FakeDevice>>| {
        let (peer, owned) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut uvch = UvchTelemetryLog::from_fd(owned.into_raw_fd(), "fake-uvch", 15_000_000);
        uvch.inner.lifecycle = Some(device.clone());
        uvch.start().unwrap();
        (uvch, peer)
    };

    let device = ready((UVCM, 32768));
    let (mut uvch, peer) = started_uvch(&device);
    let queued = count(&device, "QBUF");
    uvch.drain();
    // Control returns after two dequeues with three buffers still ready.
    assert_eq!(count(&device, "DQBUF"), 2);
    assert_eq!(count(&device, "QBUF"), queued + 2);
    assert_eq!(device.lock().unwrap().frame_flags.len(), 3);
    assert_eq!(uvch.snapshot().frames_observed, 2);
    // The next drains pick up where the last one stopped.
    uvch.drain();
    assert_eq!(uvch.snapshot().frames_observed, 4);
    uvch.drain();
    assert_eq!(uvch.snapshot().frames_observed, 5);
    assert!(device.lock().unwrap().frame_flags.is_empty());
    assert_eq!(count(&device, "DQBUF"), 6, "the last drain ends at EAGAIN");
    assert_eq!(count(&device, "QBUF"), queued + 5);
    assert!(uvch.inner.by_timestamp.is_empty());
    drop(uvch);
    assert_closed(&device, peer);

    // A parked start-up ERROR buffer and a malformed buffer count toward the
    // cap; sound buffers are still recycled.
    let device = ready((UVCM, 32768));
    {
        let mut fake = device.lock().unwrap();
        fake.count = 4;
        fake.slot_payloads = vec![
            frame0.clone(),
            vec![0xff; 5],
            frame0.clone(),
            frame1.clone(),
        ];
        fake.frame_flags = [0x40, 0, 0, 0, 0, 0].into();
    }
    let (mut uvch, peer) = started_uvch(&device);
    let queued = count(&device, "QBUF");
    uvch.drain();
    assert!(!uvch.inner.retired);
    assert_eq!(uvch.inner.parked, 1);
    assert_eq!(count(&device, "DQBUF"), 4);
    assert_eq!(
        count(&device, "view"),
        3,
        "the parked buffer is never viewed"
    );
    assert_eq!(
        count(&device, "QBUF"),
        queued + 3,
        "the parked buffer is never requeued"
    );
    assert_eq!(device.lock().unwrap().frame_flags.len(), 2);
    assert_eq!(uvch.snapshot().frames_observed, 2);
    drop(uvch);
    assert_closed(&device, peer);

    // The UVCM illumination reader caps dequeues at 2 * buffers.len() per call
    // so a runaway queue cannot spin forever, and drains the remainder on the
    // next call.
    let device = ready((UVCH, 10240));
    let (log, peer) = log_for(&device);
    let mut log = log.with_clock_frequency_hz(15_000_000);
    log.start().unwrap();
    log.drain();
    assert_eq!(count(&device, "DQBUF"), 4);
    assert_eq!(device.lock().unwrap().frame_flags.len(), 1);
    assert_eq!(log.clock_telemetry_snapshot().frames_observed, 4);
    log.drain();
    assert_eq!(count(&device, "DQBUF"), 6);
    assert!(device.lock().unwrap().frame_flags.is_empty());
    assert_eq!(log.clock_telemetry_snapshot().frames_observed, 5);
    drop(log);
    assert_closed(&device, peer);
}

#[test]
fn uvch_telemetry_log_negotiates_uvch_restores_format_and_waits_for_producer() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCM, 32768))));
    let frame0 = uvch_only_payload(1_000_000_000, 505, 0, 1_500_000, 1_800_000, 500);
    let frame1 = uvch_only_payload(1_033_000_000, 538, 1, 2_000_000, 2_300_000, 533);
    {
        let mut fake = device.lock().unwrap();
        fake.count = 2;
        fake.slot_payloads = vec![frame0, frame1];
        fake.frame_flags = [0, 0].into();
        fake.timestamps = [10_000, 43_000].into();
    }
    let (peer, owned) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut uvch = UvchTelemetryLog::from_fd(owned.into_raw_fd(), "fake-uvch", 15_000_000);
    uvch.inner.lifecycle = Some(device.clone());
    uvch.start().unwrap();
    assert_eq!(
        device.lock().unwrap().format,
        (UVCH, REQUESTED_META_BUFFER_SIZE)
    );

    uvch.drain();
    let snap = uvch.snapshot();
    assert_eq!(snap.frames_observed, 2);
    assert_eq!(snap.fid_alternations, 1);
    assert_eq!(snap.device_delay_ns, Some(20_000_000));
    assert_eq!(snap.transport_delay_ms, Some(5));
    assert!(uvch.inner.by_timestamp.is_empty());

    // Producer-quiescence discipline on drop: defers teardown until stopped().
    let producer = crate::capture_shutdown::Producer::for_test();
    producer.begin().unwrap();
    drop(uvch.with_producer(producer.clone()));
    {
        let state = device.lock().unwrap();
        assert_eq!(state.closes, 0);
        assert_eq!(state.mapped, 2);
        assert!(!state
            .events
            .iter()
            .any(|e| e == "STREAMOFF" || e == "REQBUFS(0)"));
    }
    producer.stopped();
    assert_closed(&device, peer);
    assert_eq!(device.lock().unwrap().format, (UVCM, 32768));
}

#[test]
fn illumination_log_drain_and_drain_bounded_cap_dequeues_on_runaway_queue() {
    let device = Arc::new(Mutex::new(FakeDevice::new((UVCH, 10240))));
    let lit_payload = payload_with_stats_and_illum(true, 40_000, 400, 30, 1);
    {
        let mut fake = device.lock().unwrap();
        fake.count = 4;
        fake.payload = Some(lit_payload);
        for i in 1..=50 {
            fake.frame_flags.push_back(0);
            fake.timestamps.push_back(i * 10_000);
        }
    }
    let (mut log, peer) = log_for(&device);
    log.start().unwrap();

    // First drain() stops at buffers.len() * 2 = 8 dequeues.
    log.drain();
    assert_eq!(count(&device, "DQBUF"), 8);
    assert_eq!(device.lock().unwrap().frame_flags.len(), 42);

    // drain_bounded() also stops at buffers.len() * 2 = 8 dequeues.
    log.drain_bounded(MAX_RETAINED_META);
    assert_eq!(count(&device, "DQBUF"), 16);
    assert_eq!(device.lock().unwrap().frame_flags.len(), 34);

    drop(log);
    assert_closed(&device, peer);
}
