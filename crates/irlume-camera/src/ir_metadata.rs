// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The camera's own answer to "was the illuminator on for this frame?".
//!
//! irlume used to decide which IR frames were lit by averaging pixels and
//! comparing against a fixed threshold. A dark room, an empty chair, and a
//! camera with no working emitter all produce the same reading, and on the
//! development machine a lit frame measured 38.9 against a threshold of 40, so
//! the answer turned on a rounding error. Under #159 that guess was also
//! permission to write guessed values to camera firmware, which destroyed a
//! reporter's camera; 0.7.1 removed the writing, and this removes the guess.
//!
//! Microsoft's UVC 1.5 extensions define `MetadataId_FrameIllumination`, a
//! 16-byte record carried across a frame's payload headers, whose first
//! flag bit says whether the illuminator fired. In D1 (alternative frame
//! illumination), the mode `ir_emitter` selects, the camera is required to
//! strobe the illuminator and mark each frame. irlume already asks for that
//! mode. It simply never read the marks.
//!
//! # What was measured, on an ASUS IR module under kernel 7.1.5
//!
//! - `V4L2_META_FMT_UVC_MSXU_1_5` (`UVCM`) is offered on the metadata node
//!   paired with the IR streaming interface, and `VIDIOC_S_FMT` accepts it.
//!   `v4l2-ctl --set-fmt-meta=pixelformat=UVCM` does NOT work and reports no
//!   error, which is why this was previously believed unavailable.
//! - **The metadata queue must be streaming before the image queue starts.**
//!   Starting video first produced zero metadata bytes over 25 seconds.
//!   `open` therefore issues `STREAMON` itself, and the caller must call it
//!   before the first image dequeue.
//! - Every image buffer's `timestamp` equalled its metadata buffer's
//!   `timestamp` exactly, across 24 of 24 frames, and the sequence numbers
//!   matched 1:1. Timestamp is the key used here; dequeue order is not.
//! - The first frame after `STREAMON` carries no illumination record at all
//!   (a 12-byte header with nothing appended). Absence is per-frame and normal.
//! - The selected metadata format persists after close, so it is restored on
//!   drop rather than left changed for the next process on the device.
//!
//! # Three cameras, three answers
//!
//! - ASUS IR module and NexiGo HelloCam N930W: `UVCM` accepted, and every frame
//!   of a burst carries a record. These are the cameras the path exists for.
//! - Lenovo Integrated Camera (RGB only, no illuminator): `UVCM` accepted and
//!   metadata buffers delivered, correlated 12 of 12, carrying **no
//!   illumination record at all**. Offering the format is not a promise to
//!   report illumination, so an absent record means "the camera did not say",
//!   never "the illuminator was off". `parse_illumination` returns `None` here
//!   and the burst keeps its brightness rule.
//!
//! A camera with no metadata node at all (v4l2loopback, for one) is the fourth
//! case, and lands on the same fallback.
//!
//! # Failure policy
//!
//! Every step here is best-effort. A camera without a metadata node, without
//! `UVCM`, or that refuses any of these ioctls is not an error: `open` returns
//! `None` and the caller keeps its brightness heuristic. Authentication must
//! never fail because a camera declined to describe itself.

use libc::c_int;
use v4l::v4l2::vidioc;
use v4l::v4l_sys::{v4l2_buffer, v4l2_format, v4l2_requestbuffers};

/// `V4L2_BUF_TYPE_META_CAPTURE`.
const META_CAPTURE: u32 = v4l::v4l_sys::v4l2_buf_type_V4L2_BUF_TYPE_META_CAPTURE;
/// `V4L2_MEMORY_MMAP`.
const MEMORY_MMAP: u32 = v4l::v4l_sys::v4l2_memory_V4L2_MEMORY_MMAP;
/// `V4L2_META_FMT_UVC_MSXU_1_5`, four character code `UVCM`.
const UVCM: u32 = fourcc(b"UVCM");
/// `V4L2_META_FMT_UVC`, four character code `UVCH`. The kernel's default and
/// what a device falls back to when it does not recognise a requested format,
/// which makes it the value that proves a request was refused.
const UVCH: u32 = fourcc(b"UVCH");

/// `MetadataId_CaptureStats` from Microsoft's UVC 1.5 extensions (section 2.2.3.4.1).
const METADATA_ID_CAPTURE_STATS: u32 = 3;
/// Minimum byte length of `KSCAMERA_METADATA_CAPTURESTATS` (8-byte item header
/// plus 72-byte body ending with `SensorFramerate` at bytes 72..80).
const CAPTURE_STATS_MIN_SIZE: usize = 80;
/// `KSCAMERA_METADATA_CAPTURESTATS_FLAG_EXPOSURETIME`.
const CAPTURESTATS_FLAG_EXPOSURE_TIME: u32 = 0x0000_0001;
/// `KSCAMERA_METADATA_CAPTURESTATS_FLAG_ISOSPEED`.
const CAPTURESTATS_FLAG_ISO_SPEED: u32 = 0x0000_0004;
/// `KSCAMERA_METADATA_CAPTURESTATS_FLAG_SENSORFRAMERATE`.
const CAPTURESTATS_FLAG_SENSOR_FRAMERATE: u32 = 0x0000_0400;

/// `MetadataId_FrameIllumination` from Microsoft's UVC extensions.
const METADATA_ID_FRAME_ILLUMINATION: u32 = 6;

/// Ring size for metadata buffers.
///
/// Larger than the image ring because metadata is drained opportunistically
/// between image dequeues rather than in its own loop; a few frames of slack
/// costs 1MiB per buffer and avoids losing records to a slow burst iteration.
const META_BUFFERS: u32 = 8;
/// Upper bound on timestamp-keyed metadata entries kept during a paired rate
/// fill with probe-frame retention enabled. Exceeds both `META_BUFFERS` (8)
/// and `IR_BURST` (10) so per-frame draining keeps the kernel ring recycling
/// while preserving timestamps for the rolling retained ring.
pub(crate) const MAX_RETAINED_META: usize = 32;
/// uvcvideo records one block per payload header and completes a metadata
/// buffer only together with an image frame, so the first buffer collects
/// every header sent while the sensor starts: 54 KiB on a Logitech BRIO and up
/// to 68 KiB on a NexiGo N930W, against 4-10 KiB per steady-state frame. The
/// count is unbounded by the device, and no descriptor reports it reliably, so
/// ask for several seconds of start-up headroom. Linux before v7.1 ignores the
/// request and keeps its fixed 10 KiB; whatever is negotiated is what is used.
const REQUESTED_META_BUFFER_SIZE: u32 = 1024 * 1024;

// Application allocation ceiling, not a UVC wire limit. Startup requests
// REQUESTED_META_BUFFER_SIZE, but refuse unexpectedly large negotiated buffers
// before allocating a ring. A larger original snapshot can still be restored.
const MAX_META_BUFFER_SIZE: u32 = 1024 * 1024;

/// ERROR-marked metadata buffers that may be parked before the first sound
/// one; matches the image ring's start-up allowance.
const MAX_PARKED_STARTUP_ERRORS: u32 = 2;

const fn fourcc(c: &[u8; 4]) -> u32 {
    (c[0] as u32) | ((c[1] as u32) << 8) | ((c[2] as u32) << 16) | ((c[3] as u32) << 24)
}

// V4L2 ioctl request codes and kernel ABI types come directly from
// `v4l::v4l_sys` and `v4l::v4l2::vidioc` so struct layouts and ioctl bit
// encodings match the rest of the crate on every supported Linux target.

// ---------------------------------------------------------------------------
// Parsing. Pure; lifecycle fault injection is tested separately below.
// ---------------------------------------------------------------------------

/// One frame's worth of illumination, as the camera reported it.
///
/// Public for the fuzz harness only (#568); production consumers go through
/// the capture path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illumination {
    /// The illuminator fired for this frame.
    Lit,
    /// The illuminator did not fire; this frame is the ambient exposure.
    Dark,
}

/// Per-frame sensor capture statistics from `MetadataId_CaptureStats` (`id = 3`),
/// Microsoft Extensions to UVC 1.5 section 2.2.3.4.1 (`KSCAMERA_METADATA_CAPTURESTATS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FrameCaptureStats {
    /// Sensor exposure time in 100 ns units (`ExposureTime`), when flagged and nonzero.
    pub exposure_time_100ns: Option<u64>,
    /// Unitless sensor ISO speed (`IsoSpeed`), when flagged and nonzero.
    pub iso_speed: Option<u32>,
    /// Measured sensor readout rate numerator in Hz (`SensorFramerate >> 32`),
    /// when flagged with both numerator and denominator nonzero.
    pub sensor_framerate_num: Option<u32>,
    /// Measured sensor readout rate denominator (`SensorFramerate & 0xFFFF_FFFF`),
    /// when flagged with both numerator and denominator nonzero.
    pub sensor_framerate_den: Option<u32>,
}

/// Standard Microsoft UVC 1.5 metadata decoded from one frame buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ParsedFrameMetadata {
    /// Per-frame active illumination state (`MetadataId_FrameIllumination`, `id = 6`).
    pub illumination: Option<Illumination>,
    /// Per-frame capture statistics (`MetadataId_CaptureStats`, `id = 3`).
    pub capture_stats: Option<FrameCaptureStats>,
}

/// UVC payload header `bmHeaderInfo` bit flags (UVC 1.50 Table 2-6).
///
/// Bit 7 (`EOH`, `0x80`) is deliberately not enforced: Linux `uvcvideo`
/// (`uvc_video_decode_meta`) never checks `UVC_STREAM_EOH`, and shipping
/// Windows Hello cameras such as Logitech BRIO (`046d:085e`) emit `EOH=0`
/// (`0x0c`/`0x0d`, `0x1e`/`0x1f` on `EOF`) with standard 2-byte headers.
const UVC_HDR_FID: u8 = 1;
const UVC_HDR_EOF: u8 = 1 << 1;
const UVC_HDR_PTS: u8 = 1 << 2;
const UVC_HDR_SCR: u8 = 1 << 3;
const UVC_HDR_STI: u8 = 1 << 5;
const UVC_HDR_ERR: u8 = 1 << 6;

/// Mask for the 11-bit USB SOF counter in `uvc_meta_buf.sof` and `SCR[42:32]`.
const UVC_SOF_MASK: u16 = 0x07FF;
/// Mask for the 5 reserved bits `SCR[47:43]` (UVC 1.50 section 2.4.3.3).
const UVC_SCR_RESERVED_MASK: u16 = 0xF800;

/// Timing fields extracted from one UVC metadata buffer (`UVCH` or `UVCM`).
///
/// Public for the fuzz harness only (#568); production consumers observe
/// timing samples through the metadata stream telemetry path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcTimingSample {
    /// Frame ID bit (`bmHeaderInfo & 0x01`), verified constant across all
    /// packets in the frame.
    pub fid: u8,
    /// Presentation timestamp (`PTS`, 32-bit device ticks), when carried and
    /// consistent across packets in the frame, or `None` when absent or when
    /// intra-frame `PTS` values disagree.
    pub pts: Option<u32>,
    /// Host kernel timestamp (`uvc_meta_buf.ns`, nanoseconds) from the anchor
    /// packet (the first packet carrying a valid `SCR`, or else the first
    /// packet in the frame).
    pub host_ns: u64,
    /// Host 11-bit USB SOF counter (`uvc_meta_buf.sof & 0x07FF`) from the
    /// anchor packet.
    pub host_sof: u16,
    /// Source Clock Reference device clock (`SCR[31:0]`) from the first packet
    /// carrying a valid `SCR`, or `None` if no valid `SCR` was present or any
    /// packet had non-zero reserved bits `SCR[47:43]`.
    pub scr_stc: Option<u32>,
    /// Source Clock Reference 11-bit USB SOF token counter (`SCR[42:32]`) from
    /// the first packet carrying a valid `SCR`, or `None` if unavailable or
    /// invalidated by non-zero reserved bits `SCR[47:43]`.
    pub scr_sof: Option<u16>,
    /// `true` when any packet in the frame carried `SCR` with non-zero
    /// reserved bits `SCR[47:43]` (UVC 1.50 section 2.4.3.3).
    pub scr_reserved_nonzero: bool,
}

/// Extract UVC timing from a buffer of complete payload headers (`UVCM`).
///
/// Rejects empty buffers (`None`) and rejects malformed non-empty payload
/// framing identically to [`parse_frame_metadata`]: `length < 2`, `ERR`
/// (`0x40`), still-image `STI` (`0x20`), conflicting `FID` (`0x01`),
/// continuation after `EOF` (`0x02`), and truncated headers or bodies. `EOH=0`
/// is accepted to match Linux `uvcvideo` and shipping cameras such as Logitech
/// BRIO (`046d:085e`).
///
/// When intra-frame `PTS` changes across packets (observed on Logitech BRIO
/// IR firmware, which shifts `PTS` mid-frame while keeping `FID` and
/// `FrameIllumination` constant), only `pts` is invalidated (`None`) so
/// `UvcClockTelemetry` never computes device delay from an ambiguous `PTS`
/// while preserving `FID`/`SCR` telemetry and [`parse_frame_metadata`].
///
/// When `SCR[47:43]` reserved bits are non-zero (UVC 1.50 section 2.4.3.3),
/// only `scr_stc` and `scr_sof` are invalidated (`None`) and
/// `scr_reserved_nonzero` is set to `true`; [`parse_frame_metadata`] is
/// unaffected so `FrameIllumination` and `CaptureStats` remain intact on
/// quirky firmware.
///
/// Public for the fuzz harness only (#568).
pub fn parse_uvc_timing_sample(buf: &[u8]) -> Option<UvcTimingSample> {
    parse_timing_sample(buf, UVCM)
}

/// Extract timing from `UVCH`, where the driver strips vendor extensions.
/// Public for the fuzz harness only (#568).
pub fn parse_uvch_timing_sample(buf: &[u8]) -> Option<UvcTimingSample> {
    parse_timing_sample(buf, UVCH)
}

fn parse_timing_sample(buf: &[u8], format: u32) -> Option<UvcTimingSample> {
    let mut at = 0usize;
    let mut fid = None;
    let mut frame_pts = None;
    let mut pts_inconsistent = false;
    let mut ended = false;
    let mut first_host: Option<(u64, u16)> = None;
    let mut first_valid_scr: Option<(u64, u16, u32, u16)> = None;
    let mut scr_reserved_nonzero = false;

    while at < buf.len() {
        let body_start = at.checked_add(UVC_META_BUF_HEADER)?;
        if body_start > buf.len() {
            return None;
        }
        let host_ns = u64::from_le_bytes(buf[at..at + 8].try_into().ok()?);
        let host_sof = u16::from_le_bytes(buf[at + 8..at + 10].try_into().ok()?) & UVC_SOF_MASK;
        let length = usize::from(buf[at + 10]);
        let flags = buf[at + 11];
        if length < 2 || flags & UVC_HDR_ERR != 0 || flags & UVC_HDR_STI != 0 {
            return None;
        }
        if ended || fid.is_some_and(|first| first != flags & UVC_HDR_FID) {
            return None;
        }
        fid = Some(flags & UVC_HDR_FID);
        ended = flags & UVC_HDR_EOF != 0;
        if first_host.is_none() {
            first_host = Some((host_ns, host_sof));
        }

        let scr_offset = if flags & UVC_HDR_PTS != 0 { 4 } else { 0 };
        let standard = scr_offset + if flags & UVC_HDR_SCR != 0 { 6 } else { 0 };
        if length - 2 < standard {
            return None;
        }
        // uvc_video_decode_meta keeps the camera's bHeaderLength in UVCH
        // even when it copies only the standard fields into the buffer.
        let copied = if format == UVCH { standard } else { length - 2 };
        let body_end = body_start.checked_add(copied)?;
        let body = buf.get(body_start..body_end)?;
        if flags & UVC_HDR_PTS != 0 {
            let pts = u32::from_le_bytes(body.get(0..4)?.try_into().ok()?);
            if frame_pts.is_some_and(|first| first != pts) {
                pts_inconsistent = true;
            } else {
                frame_pts = Some(pts);
            }
        }
        if flags & UVC_HDR_SCR != 0 {
            let scr = body.get(scr_offset..scr_offset + 6)?;
            let stc = u32::from_le_bytes(scr[0..4].try_into().ok()?);
            let scr_hi = u16::from_le_bytes(scr[4..6].try_into().ok()?);
            if scr_hi & UVC_SCR_RESERVED_MASK != 0 {
                scr_reserved_nonzero = true;
            } else if first_valid_scr.is_none() {
                first_valid_scr = Some((host_ns, host_sof, stc, scr_hi & UVC_SOF_MASK));
            }
        }
        at = body_end;
    }

    let fid = fid?;
    let (first_host_ns, first_host_sof) = first_host?;
    let (host_ns, host_sof, scr_stc, scr_sof) = if scr_reserved_nonzero {
        (first_host_ns, first_host_sof, None, None)
    } else if let Some((h_ns, h_sof, stc, s_sof)) = first_valid_scr {
        (h_ns, h_sof, Some(stc), Some(s_sof))
    } else {
        (first_host_ns, first_host_sof, None, None)
    };
    Some(UvcTimingSample {
        fid,
        pts: if pts_inconsistent { None } else { frame_pts },
        host_ns,
        host_sof,
        scr_stc,
        scr_sof,
        scr_reserved_nonzero,
    })
}

/// Signed shortest wrap-safe difference `(new - old)` modulo `modulus`, in
/// `(-(modulus / 2)..=(modulus / 2))`, computed in `i128` without overflow.
///
/// Returns `None` unless `2 <= modulus <= 2^32`, `new < modulus`, and
/// `old < modulus`.
///
/// Public for the fuzz harness only (#568).
#[must_use]
pub fn wrap_delta(new: u32, old: u32, modulus: u64) -> Option<i64> {
    if !(2..=(1u64 << 32)).contains(&modulus)
        || u64::from(new) >= modulus
        || u64::from(old) >= modulus
    {
        return None;
    }
    let m = i128::from(modulus);
    let half = m / 2;
    let mut diff = i128::from(new) - i128::from(old);
    if diff > half {
        diff -= m;
    } else if diff < -half {
        diff += m;
    }
    i64::try_from(diff).ok()
}

/// Re-read a symmetric [`wrap_delta`] `SCR.STC` step around the advance the
/// nominal clock predicts for `d_sof_ms`, so a forward step longer than half
/// the modulus is not taken for a backward jump.
///
/// Under the FAQ 2.23 one-second modulus this reads rates from
/// `1 - 500 / d_sof_ms` up to, not including, `1 + 500 / d_sof_ms` times
/// nominal (0.0x to under 2.0x at the 500 ms anchor gap limit, so a frozen
/// STC still reads 0); faster clocks alias and cannot be told apart from a
/// wrap. The `2^32` modulus is unaffected in practice. The caller uses the
/// result only for `1..=500` ms steps.
fn stc_step_near_nominal(d_stc: i64, d_sof_ms: i64, clock_frequency_hz: u32, modulus: u64) -> i128 {
    let d_stc = i128::from(d_stc);
    let modulus = i128::from(modulus);
    let nominal = i128::from(d_sof_ms) * i128::from(clock_frequency_hz) / 1000;
    if (d_stc - nominal) * 2 < -modulus {
        d_stc + modulus
    } else {
        d_stc
    }
}

/// Accepted range for UVC device-side delay `(SCR.STC - PTS)` in nanoseconds.
const DEVICE_DELAY_MIN_NS: i128 = -50_000_000;
const DEVICE_DELAY_MAX_NS: i128 = 500_000_000;
/// Accepted range for USB transport delay `(host_sof - SCR.SOF)` in ms.
const TRANSPORT_DELAY_MIN_MS: i64 = -50;
const TRANSPORT_DELAY_MAX_MS: i64 = 500;
/// Maximum consecutive-frame `SCR.SOF` step accumulated into FAQ 2.12 ratio.
const SCR_ANCHOR_MAX_GAP_MS: i64 = 500;
/// Maximum host monotonic elapsed time (`uvc_meta_buf.ns`) between consecutive
/// `SCR` anchors before discarding wrapped 11-bit `SOF` (2048 ms cycle) deltas.
/// Strictly below half a `SOF` cycle (`1024 ms`) while absorbing USB IRQ jitter
/// around a legitimate `500 ms` frame gap.
const SCR_ANCHOR_MAX_HOST_GAP_NS: u64 = 750_000_000;
/// Minimum accumulated `SCR.SOF` window (ms) before evaluating FAQ 2.12 ratio.
const SLAVE_RATIO_MIN_SOF_MS: i128 = 2000;

/// Snapshot of diagnostic UVC `PTS`/`SCR`/`FID` clock telemetry over a stream.
///
/// Strictly diagnostic; never replaces kernel `CLOCK_MONOTONIC` timestamps or
/// fails closed on capture.
///
/// Public for the fuzz harness only (#568).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UvcClockTelemetrySnapshot {
    /// UVC `VC_HEADER.dwClockFrequency` in Hz (`0` when unknown).
    pub clock_frequency_hz: u32,
    /// Latched `PTS` wrap modulus (`Some(dwClockFrequency)` under FAQ 2.23,
    /// or `None` for standard `2^32`).
    pub pts_wrap: Option<u64>,
    /// Latched `SCR.STC` wrap modulus (`Some(dwClockFrequency)` under FAQ 2.23,
    /// or `None` for standard `2^32`).
    pub stc_wrap: Option<u64>,
    /// Device delay `(SCR.STC - PTS)` in nanoseconds from the most recent
    /// frame, when valid and strictly within `[-50_000_000, 500_000_000]`.
    pub device_delay_ns: Option<i64>,
    /// Transport delay `(host_sof - SCR.SOF)` in milliseconds from the most
    /// recent frame, when valid and strictly within `[-50, 500]`.
    pub transport_delay_ms: Option<i32>,
    /// Unwrapped `SCR.STC` ticks accumulated across consecutive valid `SCR` frames.
    pub accum_stc_ticks: i128,
    /// Unwrapped `SCR.SOF` milliseconds accumulated across consecutive valid `SCR` frames.
    pub accum_sof_ms: i128,
    /// FAQ 2.12 ratio of observed `SCR.STC` rate to `dwClockFrequency`,
    /// evaluated strictly when `accum_sof_ms >= 2000` and `clock_frequency_hz > 0`.
    pub clock_slave_ratio: Option<f64>,
    /// `true` when `clock_slave_ratio` is evaluated and outside `0.8..=1.2`.
    pub clock_slope_out_of_range: bool,
    /// Count of cross-frame `FID` bit toggles observed.
    pub fid_alternations: u64,
    /// Count of consecutive frames with unchanged `FID` bit (non-fatal telemetry).
    pub fid_same_count: u64,
    /// Total valid [`UvcTimingSample`] frames observed.
    pub frames_observed: u64,
    /// Frames with non-zero reserved bits `SCR[47:43]`.
    pub scr_reserved_nonzero_frames: u64,
}

/// Stateful, overflow-free (`i128`) UVC `PTS`/`SCR`/`FID` clock telemetry
/// tracker implementing FAQ 2.23 dual-wraparound latching and FAQ 2.12 slave
/// clock ratio monitoring.
///
/// Public for the fuzz harness only (#568).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UvcClockTelemetry {
    clock_frequency_hz: u32,
    pts_wrap: Option<u64>,
    stc_wrap: Option<u64>,
    last_pts: Option<u32>,
    last_stc: Option<u32>,
    last_scr_anchor: Option<(u32, u16, u64)>,
    device_delay_ns: Option<i64>,
    transport_delay_ms: Option<i32>,
    accum_stc_ticks: i128,
    accum_sof_ms: i128,
    last_fid: Option<u8>,
    fid_alternations: u64,
    fid_same_count: u64,
    frames_observed: u64,
    scr_reserved_nonzero_frames: u64,
}

impl UvcClockTelemetry {
    /// Create a fresh telemetry tracker for a stream whose VideoControl header
    /// advertises `clock_frequency_hz` (`0` when unknown).
    #[must_use]
    pub const fn new(clock_frequency_hz: u32) -> Self {
        Self {
            clock_frequency_hz,
            pts_wrap: None,
            stc_wrap: None,
            last_pts: None,
            last_stc: None,
            last_scr_anchor: None,
            device_delay_ns: None,
            transport_delay_ms: None,
            accum_stc_ticks: 0,
            accum_sof_ms: 0,
            last_fid: None,
            fid_alternations: 0,
            fid_same_count: 0,
            frames_observed: 0,
            scr_reserved_nonzero_frames: 0,
        }
    }

    fn update_counter_wrap(
        wrap: &mut Option<u64>,
        last: &mut Option<u32>,
        new: u32,
        clock_frequency_hz: u32,
    ) {
        if clock_frequency_hz >= 10 {
            let clk = u64::from(clock_frequency_hz);
            if u64::from(new) >= clk {
                *wrap = None;
            } else if let Some(old) = *last {
                let clk128 = u128::from(clk);
                if u128::from(old) * 10 >= clk128 * 9
                    && u64::from(old) < clk
                    && u128::from(new) * 10 < clk128
                {
                    *wrap = Some(clk);
                }
            }
        }
        *last = Some(new);
    }

    /// Observe one parsed UVC frame timing sample.
    pub fn observe(&mut self, sample: UvcTimingSample) {
        self.frames_observed = self.frames_observed.saturating_add(1);
        if sample.scr_reserved_nonzero {
            self.scr_reserved_nonzero_frames = self.scr_reserved_nonzero_frames.saturating_add(1);
        }
        if let Some(prev_fid) = self.last_fid {
            if prev_fid != sample.fid {
                self.fid_alternations = self.fid_alternations.saturating_add(1);
            } else {
                self.fid_same_count = self.fid_same_count.saturating_add(1);
            }
        }
        self.last_fid = Some(sample.fid);

        if let Some(pts) = sample.pts {
            Self::update_counter_wrap(
                &mut self.pts_wrap,
                &mut self.last_pts,
                pts,
                self.clock_frequency_hz,
            );
        } else {
            // Clear across missing PTS frames so a long absence cannot falsely
            // trigger FAQ 2.23 1-second wraparound latching on the next frame.
            self.last_pts = None;
        }
        if let Some(stc) = sample.scr_stc {
            Self::update_counter_wrap(
                &mut self.stc_wrap,
                &mut self.last_stc,
                stc,
                self.clock_frequency_hz,
            );
        } else {
            // Clear across missing/invalid SCR frames (including SCR[47:43] != 0)
            // so a gap cannot falsely latch `stc_wrap = Some(dwClockFrequency)`.
            self.last_stc = None;
        }

        self.device_delay_ns = if self.clock_frequency_hz > 0 {
            match (sample.pts, sample.scr_stc) {
                (Some(pts), Some(scr_stc)) => {
                    let clk = u64::from(self.clock_frequency_hz);
                    let modulus = if (self.pts_wrap.is_some() || self.stc_wrap.is_some())
                        && u64::from(pts) < clk
                        && u64::from(scr_stc) < clk
                    {
                        clk
                    } else {
                        1u64 << 32
                    };
                    wrap_delta(scr_stc, pts, modulus)
                        .map(|delta_ticks| {
                            (i128::from(delta_ticks) * 1_000_000_000i128)
                                / i128::from(self.clock_frequency_hz)
                        })
                        .filter(|ns| (DEVICE_DELAY_MIN_NS..=DEVICE_DELAY_MAX_NS).contains(ns))
                        .and_then(|ns| i64::try_from(ns).ok())
                }
                _ => None,
            }
        } else {
            None
        };

        self.transport_delay_ms = sample.scr_sof.and_then(|scr_sof| {
            wrap_delta(
                u32::from(sample.host_sof & UVC_SOF_MASK),
                u32::from(scr_sof & UVC_SOF_MASK),
                2048,
            )
            .filter(|ms| (TRANSPORT_DELAY_MIN_MS..=TRANSPORT_DELAY_MAX_MS).contains(ms))
            .and_then(|ms| i32::try_from(ms).ok())
        });

        match (sample.scr_stc, sample.scr_sof) {
            (Some(stc), Some(sof)) => {
                let sof_11 = sof & UVC_SOF_MASK;
                if let Some((prev_stc, prev_sof, prev_host_ns)) = self.last_scr_anchor {
                    let host_gap_ok = sample
                        .host_ns
                        .checked_sub(prev_host_ns)
                        .is_some_and(|dt_ns| dt_ns <= SCR_ANCHOR_MAX_HOST_GAP_NS);
                    if host_gap_ok {
                        let stc_modulus = self
                            .stc_wrap
                            .filter(|&m| u64::from(stc) < m && u64::from(prev_stc) < m)
                            .unwrap_or(1u64 << 32);
                        if let (Some(d_stc), Some(d_sof)) = (
                            wrap_delta(stc, prev_stc, stc_modulus),
                            wrap_delta(u32::from(sof_11), u32::from(prev_sof), 2048),
                        ) {
                            if d_sof == 0 && d_stc >= 0 {
                                // Two consecutive frames inside the same 1 ms USB SOF tick:
                                // retain the existing anchor so ticks from this interval are
                                // accounted when SOF advances instead of being dropped.
                                return;
                            }
                            let d_stc = stc_step_near_nominal(
                                d_stc,
                                d_sof,
                                self.clock_frequency_hz,
                                stc_modulus,
                            );
                            if d_stc >= 0 && (1..=SCR_ANCHOR_MAX_GAP_MS).contains(&d_sof) {
                                // Guard against single-frame STC jump glitches (> 10x nominal
                                // clock rate) poisoning the session-wide accumulator, while
                                // keeping 0.0x..=10.0x drift that the STC modulus can resolve
                                // (see `stc_step_near_nominal`).
                                let plausible_step = self.clock_frequency_hz == 0
                                    || d_stc * 1000
                                        <= i128::from(d_sof)
                                            * i128::from(self.clock_frequency_hz)
                                            * 10;
                                if plausible_step {
                                    self.accum_stc_ticks =
                                        self.accum_stc_ticks.saturating_add(d_stc);
                                    self.accum_sof_ms =
                                        self.accum_sof_ms.saturating_add(i128::from(d_sof));
                                }
                            }
                        }
                    }
                }
                self.last_scr_anchor = Some((stc, sof_11, sample.host_ns));
            }
            _ => {
                self.last_scr_anchor = None;
            }
        }
    }

    /// Return a summary snapshot of all accumulated UVC clock telemetry.
    #[must_use]
    pub fn snapshot(&self) -> UvcClockTelemetrySnapshot {
        let (clock_slave_ratio, clock_slope_out_of_range) =
            if self.accum_sof_ms >= SLAVE_RATIO_MIN_SOF_MS && self.clock_frequency_hz > 0 {
                let numerator = (self.accum_stc_ticks as f64) * 1000.0;
                let denominator = (self.accum_sof_ms as f64) * f64::from(self.clock_frequency_hz);
                let ratio = numerator / denominator;
                if ratio.is_finite() {
                    (Some(ratio), !(0.8..=1.2).contains(&ratio))
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            };
        UvcClockTelemetrySnapshot {
            clock_frequency_hz: self.clock_frequency_hz,
            pts_wrap: self.pts_wrap,
            stc_wrap: self.stc_wrap,
            device_delay_ns: self.device_delay_ns,
            transport_delay_ms: self.transport_delay_ms,
            accum_stc_ticks: self.accum_stc_ticks,
            accum_sof_ms: self.accum_sof_ms,
            clock_slave_ratio,
            clock_slope_out_of_range,
            fid_alternations: self.fid_alternations,
            fid_same_count: self.fid_same_count,
            frames_observed: self.frames_observed,
            scr_reserved_nonzero_frames: self.scr_reserved_nonzero_frames,
        }
    }
}

/// Read Microsoft UVC 1.5 metadata items out of one metadata buffer in a single pass.
///
/// uvcvideo hands each buffer as `struct uvc_meta_buf`, packed:
///
/// ```text
/// __u64 ns; __u16 sof; __u8 length; __u8 flags; __u8 buf[];
/// ```
///
/// where `length` is the payload header's `bHeaderLength` and `flags` its
/// `bmHeaderInfo`, so `buf` carries the remaining `length - 2` bytes. The
/// standard part of the header is 2 bytes plus 4 for a presentation timestamp
/// and 6 for a source clock reference, each present only if `bmHeaderInfo`
/// says so. Concatenate the extra bytes from all payload headers in this
/// frame before reading Microsoft's records, each an 8-byte little-endian
/// `{id, size}` followed by its body (Microsoft UVC extensions, section 2.2.3.2).
///
/// A record may cross any payload boundary. Unknown items are skipped by their
/// whole size, including opaque bytes that resemble a known item. Validate the
/// entire stream before returning evidence: malformed tails, UVC errors,
/// still-image `STI` packets, conflicting frame IDs, continuation after EOF,
/// truncated standard items, and contradictory duplicate items make the whole
/// frame `None`. `EOH=0` and intra-frame `PTS`/`SCR` changes (including
/// mid-frame shifts or reverts) are tolerated to match Linux `uvcvideo` and
/// shipping Windows Hello hardware (such as Logitech BRIO `046d:085e`, which
/// emits `EOH=0` and shifts `PTS` mid-frame while keeping `FID` and
/// `FrameIllumination` constant). EOF itself is optional. Assembly is local to
/// this call, never shared across V4L2 frame buffers.
///
/// Returns `Some(ParsedFrameMetadata { illumination: None, capture_stats: None })`
/// for a well-formed frame carrying no recognized standard items.
pub fn parse_frame_metadata(buf: &[u8]) -> Option<ParsedFrameMetadata> {
    // Allocation is bounded by supplied bytes, never by a device-declared item
    // size. Production passes at most one mapped metadata buffer.
    let mut extra = Vec::new();
    extra.try_reserve_exact(buf.len()).ok()?;
    let mut at = 0usize;
    let mut fid = None;
    let mut ended = false;
    while at < buf.len() {
        let body_start = at.checked_add(UVC_META_BUF_HEADER)?;
        if body_start > buf.len() {
            return None;
        }
        let length = usize::from(buf[at + 10]);
        let flags = buf[at + 11];
        // A header shorter than its own two mandatory bytes is not a header.
        // STI=1 marks still-image packets rather than streaming video frames.
        // EOH=0 is accepted to match Linux uvcvideo (`uvc_video_decode_meta`)
        // and shipping cameras such as Logitech BRIO (`046d:085e`).
        if length < 2 || flags & UVC_HDR_ERR != 0 || flags & UVC_HDR_STI != 0 {
            return None;
        }
        // An empty preceding image can leave different wire frames in one
        // kernel metadata buffer. The retained headers must agree themselves.
        if ended || fid.is_some_and(|first| first != flags & UVC_HDR_FID) {
            return None;
        }
        fid = Some(flags & UVC_HDR_FID);
        ended = flags & UVC_HDR_EOF != 0;
        let body_end = body_start.checked_add(length - 2)?;
        let body = buf.get(body_start..body_end)?;
        let standard = (if flags & UVC_HDR_PTS != 0 { 4 } else { 0 })
            + (if flags & UVC_HDR_SCR != 0 { 6 } else { 0 });
        extra.extend_from_slice(body.get(standard..)?);
        at = body_end;
    }
    metadata_in_frame(&extra)
}

/// Read the illumination flag out of one metadata buffer.
///
/// Delegates to [`parse_frame_metadata`] so both standard items share one
/// strict framing and TLV pass.
///
/// Returns `None` when the buffer is invalid or carries no illumination record,
/// which is normal for the first frame after `STREAMON` and must not be read as
/// "dark".
///
/// Public for the fuzz harness only (#568): uvcvideo permits partial first
/// metadata buffers (fixed only in the 6.12.97-era "Avoid partial metadata
/// buffers" series), and a camera is external hardware, so this parses
/// attacker-reachable bytes for a root daemon and must never panic.
pub fn parse_illumination(buf: &[u8]) -> Option<Illumination> {
    parse_frame_metadata(buf).and_then(|meta| meta.illumination)
}

/// Size of uvcvideo's own per-buffer header, before the UVC payload header's
/// third byte.
const UVC_META_BUF_HEADER: usize = 12;

/// Decode a `KSCAMERA_METADATA_CAPTURESTATS` item (`id = 3`).
///
/// Returns `None` if the item is shorter than [`CAPTURE_STATS_MIN_SIZE`] (80
/// bytes), failing closed for the enclosing TLV stream. Returns `Some(None)` if
/// the item is structurally valid but carries no supported nonzero fields.
fn parse_capture_stats_item(item: &[u8]) -> Option<Option<FrameCaptureStats>> {
    if item.len() < CAPTURE_STATS_MIN_SIZE {
        return None;
    }
    let flags = u32::from_le_bytes(item[8..12].try_into().ok()?);
    let exposure_time_100ns = if flags & CAPTURESTATS_FLAG_EXPOSURE_TIME != 0 {
        let raw = u64::from_le_bytes(item[16..24].try_into().ok()?);
        (raw > 0).then_some(raw)
    } else {
        None
    };
    let iso_speed = if flags & CAPTURESTATS_FLAG_ISO_SPEED != 0 {
        let raw = u32::from_le_bytes(item[36..40].try_into().ok()?);
        (raw > 0).then_some(raw)
    } else {
        None
    };
    let (sensor_framerate_num, sensor_framerate_den) =
        if flags & CAPTURESTATS_FLAG_SENSOR_FRAMERATE != 0 {
            let raw = u64::from_le_bytes(item[72..80].try_into().ok()?);
            let num = (raw >> 32) as u32;
            let den = (raw & 0xFFFF_FFFF) as u32;
            if num > 0 && den > 0 {
                (Some(num), Some(den))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
    let stats = FrameCaptureStats {
        exposure_time_100ns,
        iso_speed,
        sensor_framerate_num,
        sensor_framerate_den,
    };
    if stats.exposure_time_100ns.is_some()
        || stats.iso_speed.is_some()
        || stats.sensor_framerate_num.is_some()
    {
        Some(Some(stats))
    } else {
        Some(None)
    }
}

/// Walk the assembled Microsoft metadata item stream for one frame.
///
/// Require complete standard item structures (16 bytes for `FrameIllumination`,
/// 80 bytes for `CaptureStats`). Preserve compatibility with extensions and
/// unknown flag/reserved bits: only defined bits are interpreted.
fn metadata_in_frame(extra: &[u8]) -> Option<ParsedFrameMetadata> {
    let mut at = 0usize;
    let mut illumination = None;
    let mut capture_stats: Option<Option<FrameCaptureStats>> = None;
    while at < extra.len() {
        let header = extra.get(at..at.checked_add(8)?)?;
        let id = u32::from_le_bytes(header[..4].try_into().ok()?);
        let size = u32::from_le_bytes(header[4..].try_into().ok()?) as usize;
        // A record must at least contain its own header, and must fit. Either
        // failure means this is not a record stream, so stop rather than
        // resynchronise onto whatever the bytes happen to look like.
        // Microsoft's KSCAMERA_METADATA_ITEMHEADER (ksmedia.h) doc calls for
        // 8-byte alignment, but shipped Windows Hello firmware (for example
        // 3277:0033 on the ASUS Zenbook 14X) emits 12-byte custom items before
        // FrameIllumination, so alignment is deliberately not enforced here.
        if size < 8 {
            return None;
        }
        let end = at.checked_add(size)?;
        let item = extra.get(at..end)?;
        if id == METADATA_ID_FRAME_ILLUMINATION {
            if size < 16 {
                return None;
            }
            let raw = u32::from_le_bytes(item[8..12].try_into().ok()?);
            let parsed = if raw & 1 != 0 {
                Illumination::Lit
            } else {
                Illumination::Dark
            };
            if illumination.is_some_and(|previous| previous != parsed) {
                return None;
            }
            illumination = Some(parsed);
        } else if id == METADATA_ID_CAPTURE_STATS {
            let parsed = parse_capture_stats_item(item)?;
            if capture_stats.is_some_and(|previous| previous != parsed) {
                return None;
            }
            capture_stats = Some(parsed);
        }
        at = end;
    }
    Some(ParsedFrameMetadata {
        illumination,
        capture_stats: capture_stats.flatten(),
    })
}

fn metadata_in_dequeued_buffer(bytes: &[u8], flags: u32) -> Option<ParsedFrameMetadata> {
    const V4L2_BUF_FLAG_ERROR: u32 = 0x0040;
    if flags & V4L2_BUF_FLAG_ERROR != 0 {
        return None;
    }
    parse_frame_metadata(bytes)
}

fn timing_in_dequeued_buffer(bytes: &[u8], flags: u32, format: u32) -> Option<UvcTimingSample> {
    const V4L2_BUF_FLAG_ERROR: u32 = 0x0040;
    if flags & V4L2_BUF_FLAG_ERROR != 0 {
        return None;
    }
    parse_timing_sample(bytes, format)
}

#[cfg(test)]
fn illumination_in_dequeued_buffer(bytes: &[u8], flags: u32) -> Option<Illumination> {
    metadata_in_dequeued_buffer(bytes, flags).and_then(|meta| meta.illumination)
}

/// Minimum classified samples per class (`Lit` and `Dark`) before declaring
/// firmware illumination metadata inverted.
pub(crate) const INVERSION_MIN_SAMPLES_PER_CLASS: usize = 2;
/// Minimum median brightness inversion (`median(dark) - median(lit)`) required
/// to classify illumination flags as inverted; matches `ir_emitter::AUTOCONF_MIN_LIFT`.
pub(crate) const INVERSION_MIN_DELTA: f64 = 20.0;
/// Blown-out sensor threshold: if both `Lit` and `Dark` classes have median
/// clipped pixel fraction strictly above this cutoff, inversion is not claimed.
const INVERSION_SATURATED_MEDIAN_MAX: f64 = 0.50;

pub(crate) fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 0 {
        Some((values[mid - 1] + values[mid]) / 2.0)
    } else {
        Some(values[mid])
    }
}

/// Detect buggy camera firmware that emits inverted `MetadataId_FrameIllumination`
/// flags (marking bright emitter-on frames as `Dark` and dim emitter-off frames
/// as `Lit`).
///
/// Requires at least [`INVERSION_MIN_SAMPLES_PER_CLASS`] finite-mean frames in
/// each class, excludes blown-out bursts where both classes have median clipped
/// fraction above 50%, and fires only when `median(dark) - median(lit) >= 20.0`.
pub(crate) fn illumination_metadata_inverted(
    means: &[f64],
    flags: &[Option<Illumination>],
    clipped: Option<&[f64]>,
) -> bool {
    let mut lit_means = Vec::new();
    let mut dark_means = Vec::new();
    let mut lit_clipped = Vec::new();
    let mut dark_clipped = Vec::new();

    for (i, (&mean, flag)) in means.iter().zip(flags.iter()).enumerate() {
        if !mean.is_finite() {
            continue;
        }
        let clipped_val =
            clipped.map(|c| c.get(i).copied().filter(|v| v.is_finite()).unwrap_or(1.0));
        match flag {
            Some(Illumination::Lit) => {
                lit_means.push(mean);
                if let Some(c) = clipped_val {
                    lit_clipped.push(c);
                }
            }
            Some(Illumination::Dark) => {
                dark_means.push(mean);
                if let Some(c) = clipped_val {
                    dark_clipped.push(c);
                }
            }
            None => {}
        }
    }

    if lit_means.len() < INVERSION_MIN_SAMPLES_PER_CLASS
        || dark_means.len() < INVERSION_MIN_SAMPLES_PER_CLASS
    {
        return false;
    }

    if clipped.is_some() {
        let lit_clip_med = median_f64(&mut lit_clipped).unwrap_or(1.0);
        let dark_clip_med = median_f64(&mut dark_clipped).unwrap_or(1.0);
        if lit_clip_med > INVERSION_SATURATED_MEDIAN_MAX
            && dark_clip_med > INVERSION_SATURATED_MEDIAN_MAX
        {
            return false;
        }
    }

    let (Some(lit_med), Some(dark_med)) = (median_f64(&mut lit_means), median_f64(&mut dark_means))
    else {
        return false;
    };
    dark_med - lit_med >= INVERSION_MIN_DELTA
}

/// Pick the frame to hand downstream, given what the camera said about each.
///
/// The rule is the brightest frame **among those the camera flagged lit**.
/// Metadata decides eligibility; the existing brightest-of-burst rule chooses
/// within it. That ordering matters for compatibility: in the ordinary case
/// both agree on the same frame, so IR templates enrolled before this change
/// stay comparable, and the only behaviour that changes is that a frame the
/// camera says was dark can no longer win on brightness alone.
///
/// Falls back to the brightest frame overall when no frame was flagged lit,
/// which covers a camera that reports no illumination records at all.
///
/// Public for the fuzz harness only (#568).
pub fn brightest_lit(means: &[f64], flags: &[Option<Illumination>]) -> Option<usize> {
    let eligible = |i: usize| matches!(flags.get(i), Some(Some(Illumination::Lit)));
    let any_lit = (0..means.len()).any(eligible);
    // Strictly-greater keeps the FIRST frame holding the maximum, matching the
    // long-standing incremental scan; `max_by` would keep the last on a tie and
    // silently change which frame is chosen.
    let mut best: Option<(usize, f64)> = None;
    for (i, &m) in means.iter().enumerate() {
        if any_lit && !eligible(i) {
            continue;
        }
        if best.is_none_or(|(_, b)| m > b) {
            best = Some((i, m));
        }
    }
    best.map(|(i, _)| i)
}

/// A gate frame may clip at most this fraction of its pixels before selection
/// prefers a cleaner frame. 5% is the cutoff the ambient-subtract debug line
/// has always used for "blown exposure", and it sits under the smallest
/// clipping measured to move the centre/edge ratio (#221: captures at 0.9-13%
/// read 1.41-1.54, 20.5% read 1.39, 70%+ read 1.11-1.19 against a 1.03 floor).
pub(crate) const CLIPPED_FRAC_MAX: f64 = 0.05;

/// Pick the burst frame the liveness gate and matcher read.
///
/// The brightest frame of a warming burst is precisely the most likely to
/// clip: the first capture after a daemon restart at close range gated a frame
/// with 78.8% of its pixels at the ceiling, the IR detector found no facial
/// structure in it, and a real user was denied as a spoof; the same position
/// one capture later read 12.7% (#221). So among the frames the camera itself
/// flagged lit, take the brightest whose clipped fraction is at most
/// [`CLIPPED_FRAC_MAX`], and when every lit frame clips harder than that, the
/// least clipped one (brightest on a tie): the gate reads the best frame that
/// exists rather than the worst.
///
/// `clipped[i]` is the fraction of frame `i`'s pixels at the sensor ceiling,
/// `None` when the source format cannot say where its ceiling is
/// ([`super::clipping_white_level`]). A missing per-frame entry is treated as
/// fully clipped, never as clean: failure to observe must not authorize.
///
/// Both fallbacks keep the long-standing brightest scan unchanged: without
/// camera illumination flags a strobing burst's cleanest frames are the
/// emitter-OFF ones, so clip-aware selection there would trade a clipped face
/// for no face at all.
pub(crate) fn best_gate_frame(
    means: &[f64],
    flags: &[Option<Illumination>],
    clipped: Option<&[f64]>,
) -> Option<usize> {
    let lit = |i: usize| matches!(flags.get(i), Some(Some(Illumination::Lit)));
    let any_lit = (0..means.len()).any(lit);
    let Some(clipped) = clipped.filter(|_| any_lit) else {
        return brightest_lit(means, flags);
    };
    debug_assert_eq!(clipped.len(), means.len());
    // Strictly-greater keeps the FIRST frame on a mean tie, matching
    // `brightest_lit`'s long-standing scan.
    let mut clean: Option<(usize, f64)> = None;
    let mut least: Option<(usize, f64, f64)> = None; // (index, clipped, mean)
    for (i, &m) in means.iter().enumerate() {
        if !lit(i) {
            continue;
        }
        let c = clipped.get(i).copied().unwrap_or(1.0);
        if c <= CLIPPED_FRAC_MAX && clean.is_none_or(|(_, best)| m > best) {
            clean = Some((i, m));
        }
        if least.is_none_or(|(_, bc, bm)| c < bc || (c == bc && m > bm)) {
            least = Some((i, c, m));
        }
    }
    clean.map(|(i, _)| i).or(least.map(|(i, _, _)| i))
}

/// Relative brightness gain required for a later clean, camera-lit frame to
/// advance the IR burst plateau anchor instead of counting as steady-state
/// sensor noise or minor AE drift.
///
/// Measured on real hardware (`IRLUME_DEBUG_IR_FRAMES=1`, 2026-12-22):
/// - Logitech BRIO (30 fps): steady lit frames drift +0.1..+0.2 luma (~0.25%)
///   across 10 frames, stalling zero-epsilon `m > b` to 6-10 frames.
/// - ASUS FHD IR (15 fps): steady lit frames jitter 0.3..0.6 luma (~0.7%)
///   between consecutive lit frames, stalling zero-epsilon `m > b` to 10
///   frames whenever drift steps upward.
///
/// Anchoring the comparison against the frame that set the plateau ensures a
/// genuine multi-frame steady-on ramp still resets the anchor once its
/// cumulative rise across the post-anchor window exceeds
/// [`plateau_improvement_margin`] (on a 1:1 strobe, one subsequent lit frame
/// is checked before exit).
const PLATEAU_IMPROVEMENT_REL: f64 = 0.02;

/// Absolute floor (8-bit luma units) for [`plateau_improvement_margin`],
/// preserving sensitivity to real emitter turn-on ramps from low brightness.
const PLATEAU_IMPROVEMENT_ABS: f64 = 0.5;

fn plateau_improvement_margin(anchor_mean: f64) -> f64 {
    (anchor_mean.max(0.0) * PLATEAU_IMPROVEMENT_REL).max(PLATEAU_IMPROVEMENT_ABS)
}

fn has_adjacent_dark(idx: usize, flags: &[Option<Illumination>]) -> bool {
    [idx.checked_sub(1), idx.checked_add(1)]
        .into_iter()
        .flatten()
        .any(|neighbor| matches!(flags.get(neighbor), Some(Some(Illumination::Dark))))
}

fn has_adjacent_dark_or_unclassified(idx: usize, flags: &[Option<Illumination>]) -> bool {
    [idx.checked_sub(1), idx.checked_add(1)]
        .into_iter()
        .flatten()
        .any(|neighbor| matches!(flags.get(neighbor), Some(Some(Illumination::Dark) | None)))
}

/// The IR gate burst's early-exit rule: once the plateau-setting CLEAN,
/// camera-flagged-lit anchor is at least two frames behind the head and no
/// later clean lit (or lagging unclassified) frame improves on that anchor
/// beyond [`plateau_improvement_margin`], the emitter is on a steady plateau
/// (or the strobe's lit phase has already passed) - the remaining frames of
/// the burst cannot produce a materially better gate frame; they only delay
/// the attempt.
///
/// Two trailing frames follow the plateau anchor; if upward micro-drift moves
/// [`best_gate_frame`]'s strict-max clean-lit winner onto the final frame
/// without an adjacent `Dark` neighbor yet, and the anchor had an adjacent
/// `Dark` or unclassified (`None`) neighbor (a strobing burst or one with a
/// dropped dark flag beside the initial anchor), early exit waits at most one
/// extra frame so a trailing `Dark` partner can arrive for [`ambient_partner`]
/// and paired saturation checks.
///
/// Fires only when BOTH the camera's illumination flags and the format's
/// clip ceiling are measurable, and fails closed on non-finite metrics:
/// without them "clean" and "lit" are guesses, and the burst must complete
/// exactly as it always did.
pub(crate) fn burst_plateau_reached(
    means: &[f64],
    flags: &[Option<Illumination>],
    clipped: Option<&[f64]>,
) -> bool {
    let Some(clipped) = clipped else {
        return false;
    };
    if means.len() < 3 || flags.len() != means.len() || clipped.len() != means.len() {
        return false;
    }
    if means.iter().any(|m| !m.is_finite()) || clipped.iter().any(|c| !c.is_finite()) {
        return false;
    }
    let mut anchor: Option<(usize, f64)> = None;
    let mut best: Option<(usize, f64)> = None;
    for (i, &m) in means.iter().enumerate() {
        if !matches!(flags[i], Some(Illumination::Lit)) || clipped[i] > CLIPPED_FRAC_MAX {
            continue;
        }
        if best.is_none_or(|(_, best_mean)| m > best_mean) {
            best = Some((i, m));
        }
        if anchor.is_none_or(|(_, anchor_mean)| {
            m - anchor_mean > plateau_improvement_margin(anchor_mean)
        }) {
            anchor = Some((i, m));
        }
    }
    let (Some((anchor_i, anchor_mean)), Some((best_i, _))) = (anchor, best) else {
        return false;
    };
    // Two frames after the plateau anchor must exist.
    if means.len() < anchor_i + 3 {
        return false;
    }
    // Fail closed if a post-anchor unclassified (`None`, e.g. lagging metadata)
    // clean frame brightens past the anchor's improvement margin: wait for its
    // metadata rather than exiting early on a brightening ramp.
    let margin = plateau_improvement_margin(anchor_mean);
    let post_anchor_unclassified_rise = means[anchor_i + 1..]
        .iter()
        .zip(&flags[anchor_i + 1..])
        .zip(&clipped[anchor_i + 1..])
        .any(|((&m, flag), &c)| {
            flag.is_none() && c <= CLIPPED_FRAC_MAX && m - anchor_mean > margin
        });
    if post_anchor_unclassified_rise {
        return false;
    }
    // If the anchor had an adjacent Dark or unclassified (`None`) neighbor
    // (strobing burst, including a dropped Dark flag beside the initial
    // anchor) and micro-drift placed `best_gate_frame` on the newest frame
    // without an adjacent Dark neighbor yet, allow at most one extra frame for
    // its trailing Dark partner so monotonic upward drift cannot stall to the
    // burst cap while steady-on `[Lit, Lit, Lit]` exits at frame 3.
    if has_adjacent_dark_or_unclassified(anchor_i, flags)
        && !has_adjacent_dark(best_i, flags)
        && best_i + 1 == means.len()
        && means.len() < anchor_i + 4
    {
        return false;
    }
    true
}

/// Pick the ambient partner for `lit_i`: an adjacent frame the camera flagged
/// dark, else the darker of the two neighbours.
///
/// Adjacency is what keeps auto-exposure drift between the pair small, so it is
/// preserved; metadata only settles which neighbour is genuinely the
/// emitter-off exposure instead of inferring it from which one looks darker.
pub(crate) fn ambient_partner(
    lit_i: usize,
    means: &[f64],
    flags: &[Option<Illumination>],
) -> Option<usize> {
    let neighbours: Vec<usize> = [lit_i.checked_sub(1), lit_i.checked_add(1)]
        .into_iter()
        .flatten()
        .filter(|&i| i < means.len())
        .collect();
    let flagged_dark: Vec<usize> = neighbours
        .iter()
        .copied()
        .filter(|&i| matches!(flags.get(i), Some(Some(Illumination::Dark))))
        .collect();
    let pool = if flagged_dark.is_empty() {
        &neighbours
    } else {
        &flagged_dark
    };
    pool.iter()
        .copied()
        .min_by(|&a, &b| means[a].total_cmp(&means[b]))
}

// ---------------------------------------------------------------------------
// The metadata stream itself.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetadataFormat {
    dataformat: u32,
    buffersize: u32,
}

#[derive(Clone, Copy, Debug)]
enum FormatChange {
    Unchanged,
    // A failed S_FMT does not prove zero mutation, nor does a later G_FMT
    // establish who wrote that state. Keep the snapshot but never guess an undo.
    Uncertain,
    Applied(MetadataFormat),
}

/// A memory-mapped metadata buffer.
struct MappedBuffer {
    ptr: *mut libc::c_void,
    len: usize,
    #[cfg(test)]
    lifecycle: Option<std::sync::Arc<std::sync::Mutex<tests::lifecycle::FakeDevice>>>,
}

// SAFETY: the mapping belongs to this value alone. It is created in
// `request_and_map`, reachable only through the owning `IlluminationLog`, and
// unmapped exactly once in `Drop`. Moving that ownership to another thread
// transfers exclusive access rather than sharing it, which is what the capture
// path does: `IrSession` runs on a scoped thread. Deliberately not `Sync` —
// nothing here is safe to touch from two threads at once.
unsafe impl Send for MappedBuffer {}

impl Drop for MappedBuffer {
    fn drop(&mut self) {
        // SAFETY: ptr/len come from the mmap that created this value and are
        // unmapped exactly once, here.
        unsafe { libc::munmap(self.ptr, self.len) };
        #[cfg(test)]
        if let Some(device) = &self.lifecycle {
            device.lock().unwrap().unmapped();
        }
    }
}

/// A running metadata stream, recording each frame's illumination flag against
/// the buffer timestamp that identifies its image frame.
pub(crate) struct IlluminationLog {
    fd: c_int,
    /// The node's path as journal-safe device text (`camera_text`); it is
    /// only ever printed, never opened.
    device: String,
    /// Metadata fourcc negotiated on this queue (`UVCM` for illumination logs,
    /// `UVCH` when owned by [`UvchTelemetryLog`]).
    format_fourcc: u32,
    buffers: Vec<MappedBuffer>,
    /// Parsed standard metadata by image-buffer timestamp in microseconds.
    /// Timestamp rather than dequeue order or sequence: it was measured
    /// identical across both queues for every frame, and it survives a dropped
    /// metadata buffer. Ordered by timestamp so bounded draining evicts the
    /// oldest timestamps first.
    by_timestamp: std::collections::BTreeMap<i64, ParsedFrameMetadata>,
    /// Diagnostic UVC `PTS`/`SCR`/`FID` clock telemetry observed across every
    /// sound dequeued metadata buffer before TLV filtering.
    clock_telemetry: UvcClockTelemetry,
    /// What the metadata node was set to before we changed it, so it can be
    /// put back; the format persists across close and would otherwise be left
    /// changed for the next process to open this camera.
    restore_format: Option<MetadataFormat>,
    format_change: FormatChange,
    buffers_requested: bool,
    streaming: bool,
    timing: crate::capture_timing::Recorder,
    producer: Option<crate::capture_shutdown::Producer>,
    retired: bool,
    /// ERROR-marked start-up buffers left dequeued: never viewed or requeued.
    parked: u32,
    /// Parking ends with the first sound buffer; later ERROR retires the ring.
    delivered: bool,
    #[cfg(test)]
    sentinel_events: Option<std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>>,
    #[cfg(test)]
    lifecycle: Option<std::sync::Arc<std::sync::Mutex<tests::lifecycle::FakeDevice>>>,
}

#[cfg(test)]
pub(crate) fn composed_startup_test_log(
    events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
) -> (IlluminationLog, impl Fn(i64), impl FnOnce()) {
    tests::lifecycle::composed_startup_log(events)
}

#[cfg(test)]
pub(crate) fn scripted_lit_test_log() -> (
    IlluminationLog,
    impl Fn(i64) + Send + Sync,
    std::os::unix::net::UnixStream,
) {
    tests::lifecycle::scripted_lit_log()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MetadataSelection<'a> {
    Discover,
    Exact(&'a str),
    Absent,
}

/// Outcome of attempting to open a `UVCM` [`IlluminationLog`], distinguishing
/// "no `UVCM` sibling offered" from "`UVCM` offered and failed during `start()`"
/// so callers never reopen a node left in `FormatChange::Uncertain` for a
/// `UVCH` fallback.
pub(crate) enum IlluminationOpenOutcome {
    Opened(Box<IlluminationLog>),
    NotOffered,
    FailedAfterOffer,
}

impl IlluminationLog {
    pub(crate) fn with_producer(mut self, producer: crate::capture_shutdown::Producer) -> Self {
        self.producer = Some(producer);
        self
    }
    pub(crate) fn with_timing(mut self, timing: crate::capture_timing::Recorder) -> Self {
        self.timing = timing;
        self
    }
    pub(crate) fn with_clock_frequency_hz(mut self, clock_frequency_hz: u32) -> Self {
        self.clock_telemetry = UvcClockTelemetry::new(clock_frequency_hz);
        self
    }
    #[cfg(test)]
    pub(crate) fn clock_telemetry_snapshot(&self) -> UvcClockTelemetrySnapshot {
        self.clock_telemetry.snapshot()
    }

    /// Set up and start the metadata queue for the IR node at `ir_device`.
    ///
    /// Must be called before the image stream's first dequeue: uvcvideo
    /// produces no metadata at all if the image queue starts first.
    ///
    /// `None` means this camera cannot report illumination, which is a normal
    /// outcome and not an error.
    pub(crate) fn open(ir_device: &str) -> Option<Self> {
        Self::open_selected(ir_device, MetadataSelection::Discover)
            .ok()
            .flatten()
    }

    pub(crate) fn open_selected(
        ir_device: &str,
        selection: MetadataSelection<'_>,
    ) -> Result<Option<Self>, String> {
        Self::open_selected_with(ir_device, selection, metadata_node_for, Self::open_node)
    }

    /// Open `UVCM` metadata while distinguishing whether a `UVCM` sibling was
    /// offered and failed during `start()` (leaving `FormatChange::Uncertain`)
    /// versus not offered at all.
    pub(crate) fn open_selected_outcome(
        ir_device: &str,
        selection: MetadataSelection<'_>,
        control: &crate::CaptureControl,
    ) -> Result<IlluminationOpenOutcome, String> {
        match selection {
            MetadataSelection::Discover => {
                let Some(node) = metadata_node_for(ir_device) else {
                    return Ok(IlluminationOpenOutcome::NotOffered);
                };
                match Self::open_node_controlled(ir_device, &node, Some(control)) {
                    Ok(log) => Ok(IlluminationOpenOutcome::Opened(Box::new(log))),
                    Err(_) => Ok(IlluminationOpenOutcome::FailedAfterOffer),
                }
            }
            MetadataSelection::Absent => Ok(IlluminationOpenOutcome::NotOffered),
            MetadataSelection::Exact(node) => {
                if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
                    return Err("required illumination metadata is disabled".into());
                }
                Self::open_node_controlled(ir_device, node, Some(control))
                    .map(|log| IlluminationOpenOutcome::Opened(Box::new(log)))
            }
        }
    }

    fn open_selected_with<T>(
        ir_device: &str,
        selection: MetadataSelection<'_>,
        discover: impl FnOnce(&str) -> Option<String>,
        open: impl FnOnce(&str, &str) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        match selection {
            MetadataSelection::Discover => {
                let Some(node) = discover(ir_device) else {
                    return Ok(None);
                };
                Ok(open(ir_device, &node).ok())
            }
            MetadataSelection::Absent => Ok(None),
            MetadataSelection::Exact(node) => {
                if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
                    return Err("required illumination metadata is disabled".into());
                }
                open(ir_device, node).map(Some)
            }
        }
    }

    fn open_node(ir_device: &str, node: &str) -> Result<Self, String> {
        Self::open_node_controlled(ir_device, node, None)
    }

    fn open_node_controlled(
        ir_device: &str,
        node: &str,
        control: Option<&crate::CaptureControl>,
    ) -> Result<Self, String> {
        let fd = match open_metadata_node_fd(node) {
            Ok(fd) => fd,
            Err(err)
                if err.kind() == std::io::ErrorKind::InvalidInput
                    && err.raw_os_error().is_none() =>
            {
                return Err("metadata node path contains NUL".to_string());
            }
            Err(_) => {
                irlume_common::dlog!(
                    "{}: metadata node {} would not open; using brightness",
                    crate::camera_text(ir_device),
                    crate::camera_text(node)
                );
                return Err(format!("metadata node {node} would not open"));
            }
        };
        let mut log = Self::from_fd(fd, node);
        if let Err(why) = verify_metadata_node_fd(ir_device, node, fd) {
            irlume_common::dlog!(
                "{}: refusing metadata node {} ({why}); using brightness",
                crate::camera_text(ir_device),
                crate::camera_text(node)
            );
            return Err(why);
        }
        match log.start_with_control(control) {
            Ok(()) => Ok(log),
            Err(why) => {
                irlume_common::dlog!(
                    "{}: no illumination metadata from {} ({why}); using brightness",
                    crate::camera_text(ir_device),
                    crate::camera_text(node)
                );
                Err(why)
            }
        }
    }

    // Takes sole ownership of the already-open fd, including on startup error.
    fn from_fd(fd: c_int, node: &str) -> Self {
        Self::from_fd_with_format(fd, node, UVCM, 0)
    }

    fn from_fd_with_format(
        fd: c_int,
        node: &str,
        format_fourcc: u32,
        clock_frequency_hz: u32,
    ) -> Self {
        Self {
            fd,
            device: crate::camera_text(node),
            format_fourcc,
            buffers: Vec::new(),
            by_timestamp: std::collections::BTreeMap::new(),
            clock_telemetry: UvcClockTelemetry::new(clock_frequency_hz),
            restore_format: None,
            format_change: FormatChange::Unchanged,
            buffers_requested: false,
            streaming: false,
            timing: crate::capture_timing::Recorder::default(),
            producer: None,
            retired: false,
            parked: 0,
            delivered: false,
            #[cfg(test)]
            sentinel_events: None,
            #[cfg(test)]
            lifecycle: None,
        }
    }

    #[cfg(test)]
    fn start(&mut self) -> std::result::Result<(), String> {
        self.start_with_control(None)
    }

    fn start_with_control(
        &mut self,
        control: Option<&crate::CaptureControl>,
    ) -> Result<(), String> {
        let check = || control.map_or(Ok(()), |c| c.check().map_err(|e| e.to_string()));
        check()?;
        let original = self.get_format()?;
        check()?;
        self.restore_format = Some(original);
        self.format_change = FormatChange::Uncertain;
        let got = self.set_format(MetadataFormat {
            dataformat: self.format_fourcc,
            buffersize: REQUESTED_META_BUFFER_SIZE,
        })?;
        self.format_change = if got == original {
            FormatChange::Unchanged
        } else {
            FormatChange::Applied(got)
        };
        if got.dataformat != self.format_fourcc {
            // The driver coerces an unrecognised format to UVCH rather than
            // failing, so a successful ioctl proves nothing on its own.
            return Err(if self.format_fourcc == UVCM {
                "the device does not accept the UVCM metadata format".into()
            } else {
                "the device does not accept the UVCH metadata format".into()
            });
        }
        if got.buffersize == 0 || got.buffersize > MAX_META_BUFFER_SIZE {
            return Err("the device negotiated an unsupported metadata buffer size".into());
        }
        check()?;
        self.request_and_map(check)?;
        check()?;
        self.stream_on()?;
        self.streaming = true;
        Ok(())
    }

    fn get_format(&self) -> std::result::Result<MetadataFormat, String> {
        let mut f = zeroed_format();
        f.type_ = META_CAPTURE;
        self.ioctl(
            vidioc::VIDIOC_G_FMT,
            (&mut f as *mut v4l2_format).cast(),
            "G_FMT",
        )?;
        // SAFETY: `f.type_` is `V4L2_BUF_TYPE_META_CAPTURE`, so `f.fmt.meta`
        // is the active union member populated by `VIDIOC_G_FMT`.
        let meta = unsafe { f.fmt.meta };
        Ok(MetadataFormat {
            dataformat: meta.dataformat,
            buffersize: meta.buffersize,
        })
    }

    fn set_format(&self, want: MetadataFormat) -> std::result::Result<MetadataFormat, String> {
        let mut f = zeroed_format();
        f.type_ = META_CAPTURE;
        f.fmt.meta.dataformat = want.dataformat;
        f.fmt.meta.buffersize = want.buffersize;
        self.ioctl(
            vidioc::VIDIOC_S_FMT,
            (&mut f as *mut v4l2_format).cast(),
            "S_FMT",
        )?;
        // SAFETY: `f.type_` is `V4L2_BUF_TYPE_META_CAPTURE`, so `f.fmt.meta`
        // holds the negotiated metadata format returned by `VIDIOC_S_FMT`.
        let meta = unsafe { f.fmt.meta };
        Ok(MetadataFormat {
            dataformat: meta.dataformat,
            buffersize: meta.buffersize,
        })
    }

    fn request_and_map(&mut self, check: impl Fn() -> Result<(), String>) -> Result<(), String> {
        let mut req = request_buffers(META_BUFFERS);
        // Even an allocation error gets fd-scoped REQBUFS(0) cleanup: the
        // driver may have made partial progress before reporting failure.
        self.buffers_requested = true;
        self.ioctl(
            vidioc::VIDIOC_REQBUFS,
            (&mut req as *mut v4l2_requestbuffers).cast(),
            "REQBUFS",
        )?;
        if req.count == 0 {
            return Err("the device granted no metadata buffers".into());
        }
        if req.count > META_BUFFERS {
            return Err("the device granted too many metadata buffers".into());
        }
        for index in 0..req.count {
            check()?;
            let mut buf = zeroed_buffer(index);
            self.ioctl(
                vidioc::VIDIOC_QUERYBUF,
                (&mut buf as *mut v4l2_buffer).cast(),
                "QUERYBUF",
            )?;
            if buf.length == 0 || buf.length > MAX_META_BUFFER_SIZE {
                return Err(format!(
                    "unsupported metadata buffer length at index {index}"
                ));
            }
            check()?;
            self.buffers.push(self.map_buffer(&buf)?);
            check()?;
            let mut q = zeroed_buffer(index);
            self.ioctl(
                vidioc::VIDIOC_QBUF,
                (&mut q as *mut v4l2_buffer).cast(),
                "QBUF",
            )?;
        }
        Ok(())
    }

    fn map_buffer(&self, buf: &v4l2_buffer) -> Result<MappedBuffer, String> {
        #[cfg(test)]
        if let Some(device) = &self.lifecycle {
            return tests::lifecycle::map_buffer(device, buf);
        }
        // SAFETY: `buf.memory` is `V4L2_MEMORY_MMAP`, so `buf.m.offset` is the
        // active union member populated by `VIDIOC_QUERYBUF`.
        let offset = unsafe { buf.m.offset };
        // SAFETY: offset and length are the driver's answer for this index;
        // the mapping is owned by MappedBuffer from here.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                buf.length as usize,
                libc::PROT_READ,
                libc::MAP_SHARED,
                self.fd,
                offset.into(),
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("mapping metadata buffer {} failed", buf.index));
        }
        Ok(MappedBuffer {
            ptr,
            len: buf.length as usize,
            #[cfg(test)]
            lifecycle: None,
        })
    }

    fn stream_on(&self) -> std::result::Result<(), String> {
        let mut kind = META_CAPTURE as c_int;
        self.ioctl(
            vidioc::VIDIOC_STREAMON,
            (&mut kind as *mut c_int).cast(),
            "STREAMON",
        )
    }

    fn restore_owned_format(&self, buffers_released: bool) {
        let Some(original) = self.restore_format else {
            return;
        };
        let applied = match self.format_change {
            FormatChange::Unchanged => return,
            FormatChange::Uncertain => {
                irlume_common::dlog!(
                    "{}: metadata S_FMT outcome uncertain; original {original:?}; no speculative restore",
                    self.device
                );
                return;
            }
            FormatChange::Applied(applied) => applied,
        };
        let _timing = self
            .timing
            .stage(crate::capture_timing::Stage::MetadataFormat);
        if !buffers_released {
            irlume_common::dlog!(
                "{}: metadata buffers not released; skipping format restore",
                self.device
            );
            return;
        }
        match self.get_format() {
            Ok(current) if current == applied => {}
            Ok(current) => {
                irlume_common::dlog!(
                    "{}: metadata format changed since negotiation ({current:?}); leaving it alone",
                    self.device
                );
                return;
            }
            Err(error) => {
                irlume_common::dlog!("{}: metadata restore read failed: {error}", self.device);
                return;
            }
        }
        // V4L2 has no atomic compare-and-set. This is a best-effort ownership
        // check, not protection against an uncooperative writer racing these
        // ioctls (or replacing the state with identical values).
        match self.set_format(original) {
            Ok(restored) if restored == original => {}
            Ok(restored) => irlume_common::dlog!(
                "{}: metadata restore was adjusted: wanted {original:?}, got {restored:?}",
                self.device
            ),
            Err(error) => irlume_common::dlog!(
                "{}: metadata restore failed ({error}); outcome uncertain, no retry",
                self.device
            ),
        }
    }

    /// Drop the previous burst's records.
    ///
    /// Correlation only ever looks at the burst being captured, and a session
    /// is held across many captures in `irlume-auth`, so without this the map
    /// would grow for the life of the session. Called once before a burst
    /// rather than inside `drain`, which runs per frame.
    pub(crate) fn begin_burst(&mut self) {
        #[cfg(test)]
        if let Some(events) = &self.sentinel_events {
            events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push("metadata-begin-burst");
        }
        self.by_timestamp.clear();
    }

    /// Start a burst that reuses retained post-flush probe frames, preserving
    /// their retained timestamp records and draining any newly arrived kernel
    /// metadata instead of clearing `by_timestamp`.
    pub(crate) fn begin_burst_preserving_retained(&mut self) {
        #[cfg(test)]
        if let Some(events) = &self.sentinel_events {
            events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push("metadata-begin-burst");
        }
        if self.retired || self.producer.as_ref().is_some_and(|p| p.check().is_err()) {
            self.by_timestamp.clear();
            return;
        }
        #[cfg(test)]
        if self.sentinel_events.is_some() {
            return;
        }
        self.drain_bounded(MAX_RETAINED_META);
    }

    /// Keep only timestamp-keyed metadata entries present in `timestamps`.
    /// Passing an empty slice clears all stored records; a retired or faulted
    /// stream clears fail-closed.
    pub(crate) fn retain_timestamps(&mut self, timestamps: &[i64]) {
        if self.retired
            || self.producer.as_ref().is_some_and(|p| p.check().is_err())
            || timestamps.is_empty()
        {
            self.by_timestamp.clear();
            return;
        }
        if timestamps.len() <= 32 {
            self.by_timestamp.retain(|ts, _| timestamps.contains(ts));
        } else {
            let keep: std::collections::HashSet<i64> = timestamps.iter().copied().collect();
            self.by_timestamp.retain(|ts, _| keep.contains(ts));
        }
    }

    /// Maximum `DQBUF` iterations per drain call so a misbehaving driver or
    /// queue that never returns `EAGAIN` cannot spin forever and trip the
    /// daemon watchdog.
    fn max_drain_dequeues(&self) -> usize {
        self.buffers.len().max(1).saturating_mul(2)
    }

    /// Pull ready metadata buffers without blocking, keeping at most
    /// `max_entries` newest timestamps in `by_timestamp` and capping dequeues
    /// per call.
    pub(crate) fn drain_bounded(&mut self, max_entries: usize) {
        let max_dequeues = self.max_drain_dequeues();
        self.drain_with_limit(Some(max_entries), Some(max_dequeues));
    }

    fn prune_oldest(&mut self, max_entries: usize) {
        if max_entries == 0 {
            self.by_timestamp.clear();
            return;
        }
        while self.by_timestamp.len() > max_entries {
            self.by_timestamp.pop_first();
        }
    }

    /// Pull ready metadata buffers without blocking, capped per call.
    ///
    /// Called between image dequeues rather than from its own thread: the two
    /// queues advance together, so a bounded drain per image frame keeps up,
    /// and a missed record costs one frame's classification rather than a stall.
    pub(crate) fn drain(&mut self) {
        let max_dequeues = self.max_drain_dequeues();
        self.drain_with_limit(None, Some(max_dequeues));
    }

    /// `max_dequeues` caps the successful `DQBUF` calls of this one drain,
    /// counting parked ERROR and malformed buffers; `None` drains until EAGAIN.
    fn drain_with_limit(&mut self, max_entries: Option<usize>, max_dequeues: Option<usize>) {
        if self.retired || self.producer.as_ref().is_some_and(|p| p.check().is_err()) {
            self.by_timestamp.clear();
            return;
        }
        #[cfg(test)]
        if let Some(events) = &self.sentinel_events {
            events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(if self.format_fourcc == UVCH {
                    "uvch-drain"
                } else {
                    "metadata-drain"
                });
            if let Some(limit) = max_entries {
                self.prune_oldest(limit);
            }
            return;
        }
        if !self.streaming {
            if let Some(limit) = max_entries {
                self.prune_oldest(limit);
            }
            return;
        }
        let mut dequeued = 0usize;
        loop {
            if max_dequeues.is_some_and(|cap| dequeued >= cap) {
                // Buffers still ready wait for the next drain.
                if let Some(limit) = max_entries {
                    self.prune_oldest(limit);
                }
                return;
            }
            let mut buf = zeroed_buffer(0);
            if !self.dequeue_buffer(&mut buf) {
                // EAGAIN simply means nothing is ready yet, which is the
                // ordinary way this loop ends on a non-blocking fd.
                if let Some(limit) = max_entries {
                    self.prune_oldest(limit);
                }
                return;
            }
            dequeued += 1;
            if buf.flags & v4l::buffer::Flags::ERROR.bits() != 0 {
                // Inspect ioctl metadata before forming any mapped reference.
                // uvcvideo copies the paired image buffer's ERROR here, so a
                // camera whose start-up image frame is ERROR-marked (see the
                // image ring) also marks this buffer. Park it the same way:
                // dequeued, unviewed and unrequeued until teardown, leaving
                // the driver at least one buffer. Otherwise keep this retired
                // ring until its main producer is quiescent.
                let remaining = self.buffers.len().saturating_sub(self.parked as usize + 1);
                if self.delivered || self.parked >= MAX_PARKED_STARTUP_ERRORS || remaining == 0 {
                    // Said once, so "closed after 0 classified frames" can be
                    // told apart from a camera that sent no records (#1063).
                    let label = if self.format_fourcc == UVCH {
                        "UVCH telemetry"
                    } else {
                        "illumination metadata"
                    };
                    irlume_common::dlog!(
                        "{}: {label} retired after an ERROR-marked buffer ({} parked); later frames carry no records",
                        self.device,
                        self.parked
                    );
                    self.retired = true;
                    self.by_timestamp.clear();
                    return;
                }
                self.parked += 1;
                continue;
            }
            self.delivered = true;
            let index = buf.index as usize;
            if let Some(mapped) = self.buffers.get(index) {
                let used = (buf.bytesused as usize).min(mapped.len);
                #[cfg(test)]
                if let Some(device) = &self.lifecycle {
                    device.lock().unwrap().view_created();
                }
                // SAFETY: the driver has handed this buffer back to us and will
                // not touch it until it is re-queued below; `used` is within
                // the mapping.
                let bytes = unsafe { std::slice::from_raw_parts(mapped.ptr as *const u8, used) };
                if buf.bytesused as usize <= mapped.len {
                    if let Some(sample) =
                        timing_in_dequeued_buffer(bytes, buf.flags, self.format_fourcc)
                    {
                        self.clock_telemetry.observe(sample);
                    }
                    if self.format_fourcc == UVCM && max_entries != Some(0) {
                        if let Some(parsed) =
                            metadata_in_dequeued_buffer(bytes, buf.flags).filter(|meta| {
                                meta.illumination.is_some() || meta.capture_stats.is_some()
                            })
                        {
                            #[cfg_attr(
                                target_pointer_width = "64",
                                expect(
                                    clippy::useless_conversion,
                                    reason = "timeval fields are i64 on 64-bit targets and i32 on 32-bit targets"
                                )
                            )]
                            let (sec, usec) = (
                                i64::from(buf.timestamp.tv_sec),
                                i64::from(buf.timestamp.tv_usec),
                            );
                            if let Some(us) =
                                sec.checked_mul(1_000_000).and_then(|s| s.checked_add(usec))
                            {
                                self.by_timestamp.insert(us, parsed);
                                if let Some(limit) = max_entries {
                                    self.prune_oldest(limit);
                                }
                            }
                        }
                    }
                }
            }
            let mut again = zeroed_buffer(buf.index);
            if self
                .ioctl(
                    vidioc::VIDIOC_QBUF,
                    (&mut again as *mut v4l2_buffer).cast(),
                    "QBUF",
                )
                .is_err()
            {
                // A buffer we cannot return is a buffer the driver will never
                // refill; stop rather than spin on the remaining ones.
                if let Some(limit) = max_entries {
                    self.prune_oldest(limit);
                }
                return;
            }
        }
    }

    /// What the camera said about the image frame captured at `timestamp`.
    pub(crate) fn illumination_at(&self, timestamp_us: i64) -> Option<Illumination> {
        self.by_timestamp
            .get(&timestamp_us)
            .and_then(|meta| meta.illumination)
    }

    /// Capture statistics reported for the image frame captured at `timestamp_us`.
    pub(crate) fn capture_stats_at(&self, timestamp_us: i64) -> Option<FrameCaptureStats> {
        self.by_timestamp
            .get(&timestamp_us)
            .and_then(|meta| meta.capture_stats)
    }

    fn dequeue_buffer(&self, buf: &mut v4l2_buffer) -> bool {
        #[cfg(test)]
        if self.lifecycle.is_some() {
            return self
                .ioctl(
                    vidioc::VIDIOC_DQBUF,
                    (buf as *mut v4l2_buffer).cast(),
                    "DQBUF",
                )
                .is_ok();
        }
        // SAFETY: buf is a valid, correctly sized v4l2_buffer; fd is ours.
        unsafe {
            libc::ioctl(
                self.fd,
                vidioc::VIDIOC_DQBUF,
                (buf as *mut v4l2_buffer).cast::<libc::c_void>(),
            ) >= 0
        }
    }

    fn ioctl(
        &self,
        request: vidioc::_IOC_TYPE,
        argp: *mut libc::c_void,
        what: &str,
    ) -> std::result::Result<(), String> {
        #[cfg(test)]
        if let Some(device) = &self.lifecycle {
            // SAFETY: callers supply the same typed arguments as for libc::ioctl.
            return unsafe { device.lock().unwrap().ioctl(request, argp, what) };
        }
        // SAFETY: fd is a valid open metadata node owned by self, and argp
        // points at a correctly sized struct for `request`.
        let rc = unsafe { libc::ioctl(self.fd, request, argp) };
        if rc >= 0 {
            return Ok(());
        }
        Err(format!(
            "{what} failed: {}",
            std::io::Error::last_os_error()
        ))
    }

    #[cfg(test)]
    pub(crate) fn test_sentinel(
        events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> Self {
        Self {
            fd: -1,
            device: "test-metadata".into(),
            format_fourcc: UVCM,
            buffers: Vec::new(),
            by_timestamp: std::collections::BTreeMap::new(),
            clock_telemetry: UvcClockTelemetry::new(0),
            restore_format: None,
            format_change: FormatChange::Unchanged,
            buffers_requested: false,
            streaming: false,
            timing: crate::capture_timing::Recorder::default(),
            producer: None,
            retired: false,
            parked: 0,
            delivered: false,
            sentinel_events: Some(events),
            lifecycle: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_with_records(
        records: impl IntoIterator<Item = (i64, ParsedFrameMetadata)>,
    ) -> Self {
        let mut log = Self::from_fd(-1, "test-metadata-records");
        log.by_timestamp.extend(records);
        log
    }
}

impl Drop for IlluminationLog {
    fn drop(&mut self) {
        if let Some(producer) = self.producer.take() {
            if !producer.is_quiescent() {
                // The replacement is inert; the deferred owner has no Producer
                // link, so retention cannot make a reference cycle.
                let owner = std::mem::replace(self, Self::from_fd(-1, "deferred metadata"));
                producer.after_stop(owner);
                return;
            }
        }
        #[cfg(test)]
        if let Some(events) = &self.sentinel_events {
            events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(if self.format_fourcc == UVCH {
                    "uvch-drop"
                } else {
                    "metadata-drop"
                });
            return;
        }
        if self.streaming {
            let _timing = self
                .timing
                .stage(crate::capture_timing::Stage::MetadataStreamoff);
            let mut kind = META_CAPTURE as c_int;
            if let Err(error) = self.ioctl(
                vidioc::VIDIOC_STREAMOFF,
                (&mut kind as *mut c_int).cast(),
                "STREAMOFF",
            ) {
                irlume_common::dlog!("{}: metadata stop failed: {error}", self.device);
            }
        }
        // Unmap our views, then hand the buffers back to the driver. Both are
        // needed before the format can be changed: unmapping alone leaves the
        // queue allocated and V4L2 refuses S_FMT on an allocated queue, so
        // skipping this silently left the node on UVCM for the next process
        // (measured: the format survived every capture until REQBUFS(0) was
        // added here).
        let mut buffers_released = !self.buffers_requested;
        {
            let _timing = self
                .timing
                .stage(crate::capture_timing::Stage::MetadataBuffers);
            self.buffers.clear();
            let mut release = request_buffers(0);
            if self.buffers_requested {
                match self.ioctl(
                    vidioc::VIDIOC_REQBUFS,
                    (&mut release as *mut v4l2_requestbuffers).cast(),
                    "REQBUFS(0)",
                ) {
                    Ok(()) => buffers_released = true,
                    Err(error) => irlume_common::dlog!(
                        "{}: metadata buffer release failed: {error}",
                        self.device
                    ),
                }
            }
        }
        // The format outlives this process, so hand the node back as found.
        self.restore_owned_format(buffers_released);
        if self.fd >= 0 {
            let _timing = self
                .timing
                .stage(crate::capture_timing::Stage::MetadataClose);
            // SAFETY: fd was opened by this type and is closed exactly once.
            unsafe { libc::close(self.fd) };
            #[cfg(test)]
            if let Some(device) = &self.lifecycle {
                device.lock().unwrap().closed();
            }
        }
        if self.format_fourcc == UVCM {
            let classified = self
                .by_timestamp
                .values()
                .filter(|meta| meta.illumination.is_some())
                .count();
            irlume_common::dlog!(
                "{}: illumination metadata closed after {} classified frames",
                self.device,
                classified
            );
            log_clock_telemetry_summary(&self.device, "UVCM", self.clock_telemetry.snapshot());
        } else {
            log_clock_telemetry_summary(&self.device, "UVCH", self.clock_telemetry.snapshot());
        }
    }
}

fn log_clock_telemetry_summary(device: &str, format_label: &str, snap: UvcClockTelemetrySnapshot) {
    if snap.frames_observed == 0 {
        return;
    }
    let dev_delay = snap
        .device_delay_ns
        .map_or_else(|| "none".to_string(), |ns| format!("{ns}ns"));
    let xport_delay = snap
        .transport_delay_ms
        .map_or_else(|| "none".to_string(), |ms| format!("{ms}ms"));
    let ratio = snap
        .clock_slave_ratio
        .map_or_else(|| "none".to_string(), |r| format!("{r:.4}"));
    irlume_common::dlog!(
        "{device}: {format_label} clock telemetry frames={} clk_hz={} dev_delay={dev_delay} \
         xport_delay={xport_delay} ratio={ratio} slope_oor={} fid_alt={} fid_same={} \
         scr_res_nz={} pts_wrap={:?} stc_wrap={:?}",
        snap.frames_observed,
        snap.clock_frequency_hz,
        snap.clock_slope_out_of_range,
        snap.fid_alternations,
        snap.fid_same_count,
        snap.scr_reserved_nonzero_frames,
        snap.pts_wrap,
        snap.stc_wrap,
    );
}

/// Best-effort `V4L2_META_FMT_UVC` (`UVCH`) timing telemetry stream for active
/// sessions where [`IlluminationLog`] (`UVCM`) did not open.
///
/// Shares the exact same `FormatChange` restore and producer-quiescence `Drop`
/// discipline as [`IlluminationLog`], never populates illumination/capture
/// stats, never opens when [`IlluminationLog`] already owns the metadata node,
/// and never fails capture.
pub(crate) struct UvchTelemetryLog {
    inner: IlluminationLog,
}

impl UvchTelemetryLog {
    pub(crate) fn with_producer(mut self, producer: crate::capture_shutdown::Producer) -> Self {
        self.inner = self.inner.with_producer(producer);
        self
    }

    pub(crate) fn with_timing(mut self, timing: crate::capture_timing::Recorder) -> Self {
        self.inner = self.inner.with_timing(timing);
        self
    }

    /// Best-effort open of a `UVCH` metadata telemetry queue before image
    /// `STREAMON`. Respects [`MetadataSelection::Absent`] and
    /// `IRLUME_NO_ILLUM_META=1`, and never fails capture.
    pub(crate) fn open_selected(
        image_device: &str,
        selection: MetadataSelection<'_>,
        clock_frequency_hz: u32,
        control: &crate::CaptureControl,
    ) -> Option<Self> {
        Self::open_selected_with(
            image_device,
            selection,
            clock_frequency_hz,
            uvch_metadata_node_for,
            |image, node, hz| Self::open_node(image, node, hz, control),
        )
    }

    fn open_selected_with<T>(
        image_device: &str,
        selection: MetadataSelection<'_>,
        clock_frequency_hz: u32,
        discover: impl FnOnce(&str) -> Option<String>,
        open: impl FnOnce(&str, &str, u32) -> Result<T, String>,
    ) -> Option<T> {
        if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
            return None;
        }
        match selection {
            MetadataSelection::Discover => {
                let node = discover(image_device)?;
                open(image_device, &node, clock_frequency_hz).ok()
            }
            MetadataSelection::Absent => None,
            MetadataSelection::Exact(node) => open(image_device, node, clock_frequency_hz).ok(),
        }
    }

    fn open_node(
        image_device: &str,
        node: &str,
        clock_frequency_hz: u32,
        control: &crate::CaptureControl,
    ) -> Result<Self, String> {
        let fd = match open_metadata_node_fd(node) {
            Ok(fd) => fd,
            Err(err)
                if err.kind() == std::io::ErrorKind::InvalidInput
                    && err.raw_os_error().is_none() =>
            {
                return Err("metadata node path contains NUL".to_string());
            }
            Err(_) => {
                let safe_node = crate::camera_text(node);
                irlume_common::dlog!(
                    "{}: UVCH telemetry metadata node {safe_node} would not open",
                    crate::camera_text(image_device),
                );
                return Err(format!("metadata node {safe_node} would not open"));
            }
        };
        let mut log = Self::from_fd(fd, node, clock_frequency_hz);
        if let Err(why) = verify_metadata_node_fd(image_device, node, fd) {
            irlume_common::dlog!(
                "{}: refusing UVCH telemetry metadata node {} ({why})",
                crate::camera_text(image_device),
                crate::camera_text(node)
            );
            return Err(why);
        }
        match log.inner.start_with_control(Some(control)) {
            Ok(()) => Ok(log),
            Err(why) => {
                irlume_common::dlog!(
                    "{}: no UVCH telemetry metadata from {} ({why})",
                    crate::camera_text(image_device),
                    crate::camera_text(node)
                );
                Err(why)
            }
        }
    }

    fn from_fd(fd: c_int, node: &str, clock_frequency_hz: u32) -> Self {
        Self {
            inner: IlluminationLog::from_fd_with_format(fd, node, UVCH, clock_frequency_hz),
        }
    }

    #[cfg(test)]
    fn start(&mut self) -> std::result::Result<(), String> {
        self.inner.start()
    }

    /// Pull ready `UVCH` buffers without blocking, updating clock telemetry
    /// and recycling sound buffers back to the kernel ring.
    ///
    /// Takes at most one buffer per negotiated metadata buffer (at most
    /// `META_BUFFERS`) per call, counting parked ERROR and malformed buffers,
    /// and leaves the rest to the next drain. This optional telemetry then
    /// returns control to capture even if the queue never reports EAGAIN.
    pub(crate) fn drain(&mut self) {
        let max_dequeues = self.inner.buffers.len();
        self.inner.drain_with_limit(Some(0), Some(max_dequeues));
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> UvcClockTelemetrySnapshot {
        self.inner.clock_telemetry_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn test_sentinel(
        events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> Self {
        let mut inner = IlluminationLog::test_sentinel(events);
        inner.device = "test-uvch".into();
        inner.format_fourcc = UVCH;
        Self { inner }
    }
}

fn zeroed_format() -> v4l2_format {
    // SAFETY: `v4l2_format` is a plain C ABI struct/union of integers where
    // all-zero is valid; callers set `type_` before every ioctl.
    unsafe { std::mem::zeroed() }
}

fn request_buffers(count: u32) -> v4l2_requestbuffers {
    // SAFETY: `v4l2_requestbuffers` is a plain C ABI struct where all-zero is valid.
    let mut req: v4l2_requestbuffers = unsafe { std::mem::zeroed() };
    req.count = count;
    req.type_ = META_CAPTURE;
    req.memory = MEMORY_MMAP;
    req
}

fn zeroed_buffer(index: u32) -> v4l2_buffer {
    // SAFETY: `v4l2_buffer` is a plain C ABI struct/union where all-zero is valid.
    let mut buf: v4l2_buffer = unsafe { std::mem::zeroed() };
    buf.index = index;
    buf.type_ = META_CAPTURE;
    buf.memory = MEMORY_MMAP;
    buf
}

// ---------------------------------------------------------------------------
// Finding the metadata node.
// ---------------------------------------------------------------------------

/// The metadata node paired with an IR video node, if the kernel made one.
///
/// uvcvideo registers the metadata node against the same USB interface as its
/// image node, so the pairing is "same `device` link, different node". The
/// interface alone is NOT enough on a camera whose streams all share one
/// interface (Logitech Brio: video0 RGB, video1 its metadata, video2 IR,
/// video3 its metadata): the old lowest-number-first rule handed the IR
/// camera the RGB stream's metadata queue, whose timestamps can never match
/// IR frames, so the reader classified nothing forever (#310). Within a
/// stream the kernel registers the metadata node immediately AFTER its image
/// node (measured on the Brio's media topology: entity pairs 1/4 and 7/10),
/// so the right sibling is the lowest-numbered one ABOVE the image node.
pub(crate) fn metadata_node_for(ir_device: &str) -> Option<String> {
    // Diagnostic kill switch, added while working #187's hardware session.
    // Absence of the variable changes nothing.
    if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
        irlume_common::dlog!("{ir_device}: illumination metadata disabled (IRLUME_NO_ILLUM_META)");
        return None;
    }
    let dev = crate::hostfs::dev_root();
    let Some(canonical_image) = canonical_video_device_path(ir_device, &dev) else {
        irlume_common::dlog!(
            "{}: could not resolve video4linux class entry; illumination will come from brightness",
            crate::camera_text(ir_device)
        );
        return None;
    };
    let sysfs = crate::hostfs::video_class_root();
    let found = pick_metadata_sibling(
        &canonical_image,
        siblings_on_same_interface(&canonical_image, &sysfs, &dev),
        |candidate| offers_metadata_format_for_image(ir_device, candidate, UVCM),
    );
    if found.is_none() {
        irlume_common::dlog!(
            "{ir_device}: no sibling node offers UVCM metadata; illumination will come from brightness"
        );
    }
    found
}

/// How many burst frames the camera itself flagged lit (#568 diagnostics).
pub(crate) fn count_lit(flags: &[Option<Illumination>]) -> usize {
    flags
        .iter()
        .filter(|flag| matches!(flag, Some(Illumination::Lit)))
        .count()
}

/// Map a discovered metadata node onto qualification-record evidence (#568).
///
/// `Some(node)` from [`metadata_node_for`] means a same-interface sibling
/// above the image node accepted the UVCM probe; `None` covers every other
/// outcome (no node, format refused, kill switch). Presence, not the node
/// path: `/dev/videoN` numbering is not stable across reboots and a reshuffle
/// must never look like a hardware change.
pub(crate) fn presence_from_discovered(
    found: Option<String>,
) -> crate::capture_qualification::IlluminationMetadataPresence {
    if found.is_some() {
        crate::capture_qualification::IlluminationMetadataPresence::Present
    } else {
        crate::capture_qualification::IlluminationMetadataPresence::Absent
    }
}

/// The sibling that is this image node's OWN metadata node: the FIRST
/// same-interface candidate above the image node, and only when it offers
/// the format. `candidates` must be sorted lowest node number first (as
/// [`siblings_on_same_interface`] returns them).
///
/// A candidate below the image node is an earlier stream's queue (#310).
/// Scanning FORWARD past a non-metadata node would borrow a LATER stream's
/// queue: uvcvideo ignores a failed metadata registration and keeps
/// registering later streams (uvc_driver.c, uvc_meta_register's return
/// value discarded), so an image node can legitimately have no metadata
/// node while the next stream has both. Either way a wrong queue's
/// timestamps never match this stream's frames, so no pair means no
/// reader, and illumination falls back to brightness by design.
fn pick_metadata_sibling(
    image_device: &str,
    candidates: Vec<String>,
    offers: impl Fn(&str) -> bool,
) -> Option<String> {
    let image = node_number(image_device);
    candidates
        .into_iter()
        .find(|c| node_number(c) > image)
        .filter(|c| offers(c))
}

/// Every other v4l2 node registered against the same physical interface as
/// `video_device`, lowest node number first.
///
/// A node whose sysfs entry cannot be read is SKIPPED, not fatal. Virtual
/// devices (v4l2loopback, for one) have no `device` link at all, and treating
/// the first of those as the end of the search made this return nothing on any
/// machine with a loopback device present — measured on a box where a real
/// camera's metadata node existed and was never found because dummy nodes were
/// enumerated first.
fn resolve_video_node_name(
    video_device: &str,
    dev: &std::path::Path,
) -> Option<std::ffi::OsString> {
    let raw = std::path::Path::new(video_device);
    let resolved = if raw.is_absolute() {
        std::fs::canonicalize(raw).ok()
    } else {
        None
    };
    let target = resolved.as_deref().unwrap_or(raw);
    let rel = target
        .strip_prefix(dev)
        .ok()
        .or_else(|| {
            std::fs::canonicalize(dev)
                .ok()
                .and_then(|canon_dev| target.strip_prefix(&canon_dev).ok())
        })
        .or_else(|| target.strip_prefix("/dev").ok())?;
    let mut components = rel.components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(name)), None) => Some(name.to_os_string()),
        _ => None,
    }
}

fn canonical_video_device_path(video_device: &str, dev: &std::path::Path) -> Option<String> {
    let entry = crate::video_class_entry_for_device(video_device)?;
    let node_name = entry.file_name()?;
    Some(dev.join(node_name).to_string_lossy().into_owned())
}

fn siblings_on_same_interface(
    video_device: &str,
    sysfs: &std::path::Path,
    dev: &std::path::Path,
) -> Vec<String> {
    let Some(name) = resolve_video_node_name(video_device, dev) else {
        return Vec::new();
    };
    let Ok(want) = std::fs::canonicalize(sysfs.join(&name).join("device")) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(sysfs) else {
        return Vec::new();
    };

    let mut candidates: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        if entry.file_name() == name {
            continue;
        }
        let Ok(interface) = std::fs::canonicalize(entry.path().join("device")) else {
            continue;
        };
        if interface != want {
            continue;
        }
        if let Some(node) = entry
            .file_name()
            .to_str()
            .map(|n| dev.join(n).to_string_lossy().into_owned())
        {
            candidates.push(node);
        }
    }
    // Lowest node NUMBER first, so the pairing is deterministic on a device
    // that somehow exposes more than one metadata node per interface. Sorting
    // the strings would order /dev/video10 before /dev/video2, which is the
    // opposite of what the rule says and is reachable on any host with
    // double-digit node numbers.
    candidates.sort_by_key(|node| (node_number(node), node.clone()));
    candidates
}

/// The trailing integer of a `/dev/videoN` path, for ordering. A path with no
/// trailing digits sorts last and then by name, so an unexpected shape is
/// merely deprioritised rather than treated as node zero.
pub(crate) fn node_number(node: &str) -> u32 {
    let digits: String = node
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    digits.parse().unwrap_or(u32::MAX)
}

/// The `UVCH` metadata sibling paired with an active image node, if any.
fn uvch_metadata_node_for(image_device: &str) -> Option<String> {
    if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
        return None;
    }
    let dev = crate::hostfs::dev_root();
    let canonical_image = canonical_video_device_path(image_device, &dev)?;
    let sysfs = crate::hostfs::video_class_root();
    pick_metadata_sibling(
        &canonical_image,
        siblings_on_same_interface(&canonical_image, &sysfs, &dev),
        |candidate| offers_metadata_format_for_image(image_device, candidate, UVCH),
    )
}

/// Whether `node` is a metadata node that offers the requested fourcc.
///
/// Probing by attempting the format is deliberate. `VIDIOC_ENUM_FMT` would
/// also answer, but the set is what actually matters and the driver coerces a
/// format it does not support instead of refusing it, so the only reliable
/// question is whether the value sticks.
/// Open a resolved V4L2 metadata node without inheriting the descriptor
/// across exec (`O_CLOEXEC`) or following a leaf symlink (`O_NOFOLLOW`).
fn open_metadata_node_fd(node: &str) -> std::io::Result<c_int> {
    crate::hostfs::check_probe(node);
    let path = std::ffi::CString::new(node.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "metadata node path contains NUL",
        )
    })?;
    // SAFETY: `path` is a valid NUL-terminated C string built directly above.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

fn fd_interface_dir(fd: c_int) -> std::io::Result<std::path::PathBuf> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` provides writable storage for `fstat` and is assumed
    // initialized only when `fstat` returns 0.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` returned 0 and initialized `st`.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "metadata fd is not a character device",
        ));
    }
    let major = libc::major(st.st_rdev);
    let minor = libc::minor(st.st_rdev);
    let char_node =
        std::fs::canonicalize(crate::hostfs::sys_dev_char_root().join(format!("{major}:{minor}")))?;
    if char_node.parent().and_then(|parent| parent.file_name())
        != Some(std::ffi::OsStr::new("video4linux"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "metadata fd is not a video4linux device",
        ));
    }
    std::fs::canonicalize(char_node.join("device"))
}

fn verify_metadata_node_fd(image_device: &str, node: &str, fd: c_int) -> Result<(), String> {
    crate::verify_pinned_fd(node, fd).map_err(|error| error.to_string())?;
    let expected_iface = crate::uvc_descriptor::interface_dir(image_device).map_err(|error| {
        format!(
            "could not resolve USB interface for {}: {error}",
            crate::camera_text(image_device)
        )
    })?;
    let opened_iface = fd_interface_dir(fd).map_err(|error| {
        format!(
            "could not resolve USB interface for metadata node {}: {error}",
            crate::camera_text(node)
        )
    })?;
    if opened_iface != expected_iface {
        return Err(format!(
            "metadata node {} does not share a USB interface with {}",
            crate::camera_text(node),
            crate::camera_text(image_device)
        ));
    }
    Ok(())
}

fn try_metadata_format_on_fd(fd: c_int, dataformat: u32) -> bool {
    let mut f = zeroed_format();
    f.type_ = META_CAPTURE;
    f.fmt.meta.dataformat = dataformat;
    // SAFETY: fd is open and `f` is a correctly sized `v4l2_format`.
    let rc = unsafe {
        libc::ioctl(
            fd,
            vidioc::VIDIOC_TRY_FMT,
            (&mut f as *mut v4l2_format).cast::<libc::c_void>(),
        )
    };
    // SAFETY: `f.type_` is `V4L2_BUF_TYPE_META_CAPTURE`, so `f.fmt.meta` holds
    // the driver's response from `VIDIOC_TRY_FMT`.
    let got = unsafe { f.fmt.meta.dataformat };
    rc >= 0 && got == dataformat
}

fn offers_metadata_format_for_image(image_device: &str, node: &str, dataformat: u32) -> bool {
    let Ok(fd) = open_metadata_node_fd(node) else {
        return false;
    };
    let ok = verify_metadata_node_fd(image_device, node, fd).is_ok()
        && try_metadata_format_on_fd(fd, dataformat);
    // SAFETY: fd was opened above and is closed exactly once.
    unsafe { libc::close(fd) };
    ok
}

#[cfg(test)]
fn offers_metadata_format(node: &str, dataformat: u32) -> bool {
    let Ok(fd) = open_metadata_node_fd(node) else {
        return false;
    };
    let ok = crate::verify_pinned_fd(node, fd).is_ok() && try_metadata_format_on_fd(fd, dataformat);
    // SAFETY: fd was opened above and is closed exactly once.
    unsafe { libc::close(fd) };
    ok
}

/// Whether `node` is a metadata node that offers the Microsoft format (`UVCM`).
#[cfg(test)]
fn offers_uvcm(node: &str) -> bool {
    offers_metadata_format(node, UVCM)
}

/// Whether `node` is a metadata node that offers standard UVC headers (`UVCH`).
#[cfg(test)]
fn offers_uvch(node: &str) -> bool {
    offers_metadata_format(node, UVCH)
}

#[cfg(test)]
mod tests {
    pub(super) mod lifecycle;
    mod timing;

    /// The node's path is journal text in every metadata debug line, so it
    /// is stored through the camera-text sanitizer: a control character in a
    /// configured path cannot forge a line.
    #[test]
    fn the_metadata_node_is_journaled_as_camera_text() {
        let log = super::IlluminationLog::from_fd(-1, "/dev/video3\nirlumed: forged");
        assert_eq!(log.device, "/dev/video3 irlumed: forged");
        // No descriptor and nothing streaming: teardown touches nothing
        // (fd -1 skips close, no buffers were requested, no format was
        // replaced), and dropping the log keeps LeakSanitizer green. The
        // std::mem::forget this replaces leaked the stored device text and
        // failed the AddressSanitizer lane from #1134 on.
        drop(log);
    }
    #[cfg(feature = "capture-timing")]
    #[test]
    fn teardown_timing_keeps_close_after_metadata_ioctl_failures() {
        use std::{
            io::Read,
            os::{fd::IntoRawFd, unix::net::UnixStream},
        };
        let (mut peer, owned) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let timings = crate::CaptureTimings::default();
        let control = crate::CaptureControl::with_progress(crate::no_progress())
            .with_capture_timings(Some(timings.clone()));
        // A socket rejects V4L2 ioctls. Exercise the real error cleanup and fd
        // ownership without opening a camera or depending on fd-number reuse.
        let mut log = super::IlluminationLog::test_sentinel(Default::default());
        log.sentinel_events = None;
        log.fd = owned.into_raw_fd();
        log.streaming = true;
        log.restore_format = Some(super::MetadataFormat {
            dataformat: super::UVCH,
            buffersize: 65536,
        });
        log.format_change = super::FormatChange::Applied(super::MetadataFormat {
            dataformat: super::UVCM,
            buffersize: 10240,
        });
        log.buffers_requested = true;
        drop(log.with_timing(crate::capture_timing::Recorder::from_control(&control)));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
        let snapshot = timings.snapshot();
        for label in [
            "metadata_streamoff",
            "metadata_buffers",
            "metadata_format",
            "metadata_close",
        ] {
            assert!(snapshot[label].is_some(), "unrecorded {label}");
        }
        assert!(snapshot["image_stop"].is_none());
        assert!(snapshot["emitter_restore"].is_none());
    }
    use super::*;
    use crate::capture_qualification::IlluminationMetadataPresence;

    #[test]
    fn explicit_absence_and_exact_failure_never_fall_back_to_discovery() {
        let _env = crate::testenv::env_lock();
        let fixture = crate::hostfs::test::empty_fixture();
        let missing = fixture.dev().join("missing-metadata");
        assert!(IlluminationLog::open_selected(
            "/dev/a-configured-ir-node",
            MetadataSelection::Absent
        )
        .unwrap()
        .is_none());
        let error = IlluminationLog::open_selected(
            "/dev/a-configured-ir-node",
            MetadataSelection::Exact(missing.to_str().unwrap()),
        )
        .err()
        .expect("required exact metadata must fail");
        assert!(error.contains("would not open"), "{error}");
    }

    #[test]
    fn exact_metadata_selection_calls_only_the_permitted_open() {
        let events = std::cell::RefCell::new(Vec::new());
        let selected = IlluminationLog::open_selected_with(
            "/dev/video2",
            MetadataSelection::Exact("/dev/video3"),
            |_| {
                events.borrow_mut().push("discover".to_string());
                Some("/dev/video1".into())
            },
            |image, metadata| {
                events.borrow_mut().push(format!("open:{image}:{metadata}"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(selected, Some(()));
        assert_eq!(events.into_inner(), ["open:/dev/video2:/dev/video3"]);
    }

    #[test]
    fn a_discovered_node_maps_to_present_and_no_node_to_absent() {
        assert_eq!(
            presence_from_discovered(Some("/dev/video3".into())),
            IlluminationMetadataPresence::Present
        );
        assert_eq!(
            presence_from_discovered(None),
            IlluminationMetadataPresence::Absent
        );
    }

    #[test]
    fn counting_lit_flags_counts_only_the_frames_the_camera_called_lit() {
        use Illumination::{Dark, Lit};
        assert_eq!(
            count_lit(&[Some(Lit), None, Some(Dark), Some(Lit), None]),
            2
        );
        assert_eq!(count_lit(&[None, None]), 0);
        assert_eq!(count_lit(&[]), 0);
    }

    /// #310, the Brio layout: four nodes on ONE interface, so the IR node's
    /// same-interface candidates include the RGB stream's metadata queue at a
    /// LOWER number. The pair rule must skip it and take the next node above.
    #[test]
    fn single_interface_camera_pairs_ir_with_its_own_metadata_node() {
        let candidates = vec![
            "/dev/video0".to_string(), // RGB image
            "/dev/video1".to_string(), // RGB metadata: the wrong-pair trap
            "/dev/video3".to_string(), // IR metadata
        ];
        let offers = |c: &str| c.ends_with('1') || c.ends_with('3');
        assert_eq!(
            pick_metadata_sibling("/dev/video2", candidates, offers),
            Some("/dev/video3".to_string()),
            "the IR camera must arm ITS stream's metadata node, not RGB's"
        );
    }

    /// Split-interface cameras (NexiGo): the only sibling is the pair.
    #[test]
    fn split_interface_pairing_is_unchanged() {
        let offers = |_: &str| true;
        assert_eq!(
            pick_metadata_sibling("/dev/video0", vec!["/dev/video1".into()], offers),
            Some("/dev/video1".to_string())
        );
    }

    /// Only lower-numbered siblings offer the format: that is another
    /// stream's queue, and no reader beats a wrong reader (brightness is the
    /// designed fallback).
    #[test]
    fn a_lower_numbered_metadata_node_is_never_borrowed() {
        let offers = |_: &str| true;
        assert_eq!(
            pick_metadata_sibling("/dev/video2", vec!["/dev/video1".into()], offers),
            None
        );
    }

    /// Codex round: uvcvideo ignores a failed metadata registration and keeps
    /// going, so THIS stream can lack its metadata node while a later stream
    /// on the same interface has both. Scanning forward would borrow the
    /// later stream's queue; only the immediately next node can be the pair.
    #[test]
    fn a_later_streams_metadata_node_is_never_borrowed() {
        let candidates = vec![
            "/dev/video1".to_string(), // earlier stream's metadata
            "/dev/video3".to_string(), // later stream's image
            "/dev/video4".to_string(), // later stream's metadata
        ];
        let offers = |candidate: &str| candidate.ends_with('1') || candidate.ends_with('4');
        assert_eq!(
            pick_metadata_sibling("/dev/video2", candidates, offers),
            None,
            "missing metadata for this stream must fall back, not borrow a later stream"
        );
    }

    /// Double-digit nodes order numerically, not lexically: video10's
    /// metadata is video11, even with a video9 sibling in the list.
    #[test]
    fn pairing_orders_numerically_on_double_digit_nodes() {
        let candidates = vec!["/dev/video9".to_string(), "/dev/video11".to_string()];
        let offers = |_: &str| true;
        assert_eq!(
            pick_metadata_sibling("/dev/video10", candidates, offers),
            Some("/dev/video11".to_string())
        );
    }

    /// Bytes captured from an ASUS IR module, kernel 7.1.5: uvcvideo's 12-byte
    /// header, then a 28-byte payload header (2 standard + PTS + SCR + one
    /// 16-byte Microsoft record).
    fn real_buffer(illuminated: bool, header_flags: u8) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&924_485_039_416u64.to_le_bytes()); // ns
        b.extend_from_slice(&817u16.to_le_bytes()); // sof
        b.push(28); // bHeaderLength
        b.push(header_flags); // bmHeaderInfo
        b.extend_from_slice(&2_115_448u32.to_le_bytes()); // PTS
        b.extend_from_slice(&[0u8; 6]); // SCR
        b.extend_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&u32::from(illuminated).to_le_bytes());
        b.extend_from_slice(&[0u8; 4]); // Reserved
        b
    }

    /// 0x8d and 0x8c are the two values observed alternating on real hardware:
    /// end-of-header, SCR, PTS, and the frame id toggling.
    const LIT_FLAGS: u8 = 0x8d;
    const DARK_FLAGS: u8 = 0x8c;

    // Independent wire fixtures: Microsoft UVC extensions sections 2.2.3.2
    // (concatenated partial blobs) and 2.2.3.4.4 (four u32 fields).
    fn illumination_item(lit: bool) -> Vec<u8> {
        let mut item = vec![6, 0, 0, 0, 16, 0, 0, 0];
        item.extend_from_slice(&u32::from(lit).to_le_bytes());
        item.extend_from_slice(&[0; 4]);
        item
    }

    fn metadata_fragment(extra: &[u8], flags: u8) -> Vec<u8> {
        let standard = usize::from(flags & 4 != 0) * 4 + usize::from(flags & 8 != 0) * 6;
        let mut block = vec![0; 10]; // Linux host timestamp and SOF
        block.push(u8::try_from(2 + standard + extra.len()).unwrap());
        block.push(flags);
        block.resize(12 + standard, 0);
        block.extend_from_slice(extra);
        block
    }

    fn metadata_fragment_with_clocks(
        extra: &[u8],
        flags: u8,
        pts: Option<u32>,
        scr: Option<[u8; 6]>,
    ) -> Vec<u8> {
        let standard = usize::from(flags & 4 != 0) * 4 + usize::from(flags & 8 != 0) * 6;
        let mut block = vec![0; 10]; // Linux host timestamp and SOF
        block.push(u8::try_from(2 + standard + extra.len()).unwrap());
        block.push(flags);
        if flags & 4 != 0 {
            block.extend_from_slice(&pts.unwrap_or(0).to_le_bytes());
        }
        if flags & 8 != 0 {
            block.extend_from_slice(&scr.unwrap_or([0; 6]));
        }
        block.extend_from_slice(extra);
        block
    }

    #[test]
    fn metadata_accepts_brio_style_zero_eoh_headers() {
        // Shipping Logitech BRIO (046d:085e) firmware leaves EOH=0 (`0x0c`/`0x0d`
        // mid-frame, `0x1e`/`0x1f` on EOF) with standard 2-byte headers.
        let lit = metadata_fragment(&illumination_item(true), 0x0d);
        assert_eq!(
            parse_frame_metadata(&lit).and_then(|m| m.illumination),
            Some(Illumination::Lit)
        );
        let dark = metadata_fragment(&illumination_item(false), 0x1e);
        assert_eq!(
            parse_frame_metadata(&dark).and_then(|m| m.illumination),
            Some(Illumination::Dark)
        );
    }

    #[test]
    fn metadata_rejects_still_image_sti_bit() {
        let frame = real_buffer(true, LIT_FLAGS | (1 << 5));
        assert_eq!(parse_frame_metadata(&frame), None);
    }

    #[test]
    fn metadata_accepts_intra_frame_pts_shift_while_timing_invalidates_pts() {
        // Logitech BRIO shifts PTS mid-frame (and briefly reverts before EOF)
        // while keeping FID and MetadataId_FrameIllumination constant. Include
        // a leading no-PTS packet and end on the initial PTS (`None -> 100 ->
        // 200 -> 100`) so sticky `pts_inconsistent` cannot be cleared by a
        // later matching packet.
        let item = illumination_item(true);
        let mut frame = metadata_fragment_with_clocks(&[], 0x01, None, None);
        frame.extend(metadata_fragment_with_clocks(
            &item,
            0x0d,
            Some(100),
            Some([1, 0, 0, 0, 1, 0]),
        ));
        frame.extend(metadata_fragment_with_clocks(
            &item,
            0x0d,
            Some(200),
            Some([2, 0, 0, 0, 2, 0]),
        ));
        frame.extend(metadata_fragment_with_clocks(
            &item,
            0x1f,
            Some(100),
            Some([3, 0, 0, 0, 3, 0]),
        ));
        let parsed = parse_frame_metadata(&frame).expect("consistent FID and illumination");
        assert_eq!(parsed.illumination, Some(Illumination::Lit));
        let timing = parse_uvc_timing_sample(&frame).expect("timing preserves FID and SCR");
        assert_eq!(timing.fid, 1);
        assert_eq!(timing.pts, None);
        assert_eq!(timing.scr_stc, Some(1));
        assert_eq!(timing.scr_sof, Some(1));

        // Contradictory illumination records on an EOH=0 + PTS-shift frame must
        // still fail closed.
        let mut conflicting = metadata_fragment_with_clocks(
            &illumination_item(true),
            0x0d,
            Some(100),
            Some([1, 0, 0, 0, 1, 0]),
        );
        conflicting.extend(metadata_fragment_with_clocks(
            &illumination_item(false),
            0x1f,
            Some(200),
            Some([2, 0, 0, 0, 2, 0]),
        ));
        assert_eq!(parse_frame_metadata(&conflicting), None);
    }

    #[test]
    fn metadata_accepts_identical_pts_with_advancing_scr() {
        let item = illumination_item(true);
        let mut frame =
            metadata_fragment_with_clocks(&item[..8], 0x8c, Some(100), Some([1, 0, 0, 0, 0, 0]));
        frame.extend(metadata_fragment_with_clocks(
            &item[8..],
            0x8c | 0x02,
            Some(100),
            Some([2, 0, 0, 0, 1, 0]),
        ));
        let parsed = parse_frame_metadata(&frame).expect("identical PTS with advancing SCR");
        assert_eq!(parsed.illumination, Some(Illumination::Lit));
    }

    #[test]
    fn fuzz_seeds_cover_new_uvc_header_rejection_and_acceptance_paths() {
        let missing_eoh = include_bytes!("../../../fuzz/seeds/uvc_illumination/missing-eoh-lit");
        assert_eq!(
            parse_frame_metadata(missing_eoh).and_then(|m| m.illumination),
            Some(Illumination::Lit)
        );
        assert_eq!(
            parse_uvc_timing_sample(missing_eoh).and_then(|t| t.pts),
            Some(100)
        );

        let sti = include_bytes!("../../../fuzz/seeds/uvc_illumination/sti-still-image-lit");
        assert_eq!(parse_frame_metadata(sti), None);

        let conflicting_pts =
            include_bytes!("../../../fuzz/seeds/uvc_illumination/conflicting-pts-lit");
        assert_eq!(
            parse_frame_metadata(conflicting_pts).and_then(|m| m.illumination),
            Some(Illumination::Lit)
        );
        let timing = parse_uvc_timing_sample(conflicting_pts)
            .expect("conflicting PTS preserves timing frame with pts=None");
        assert_eq!(timing.pts, None);

        let matching_pts =
            include_bytes!("../../../fuzz/seeds/uvc_illumination/matching-pts-advancing-scr-lit");
        let parsed = parse_frame_metadata(matching_pts).expect("matching PTS with advancing SCR");
        assert_eq!(parsed.illumination, Some(Illumination::Lit));

        let brio_seed =
            include_bytes!("../../../fuzz/seeds/uvc_illumination/brio-no-eoh-pts-shift-lit.bin");
        // Verify every packet in the committed seed actually has EOH=0.
        assert_eq!(brio_seed.len(), 4 * 38);
        for (pkt_idx, pkt) in brio_seed.chunks_exact(38).enumerate() {
            assert_eq!(pkt[10], 28, "pkt {pkt_idx} header length");
            assert_eq!(pkt[11] & 0x80, 0, "pkt {pkt_idx} must keep EOH=0");
        }
        assert_eq!(
            parse_frame_metadata(brio_seed),
            Some(ParsedFrameMetadata {
                illumination: Some(Illumination::Lit),
                capture_stats: None,
            })
        );
        assert_eq!(
            parse_uvc_timing_sample(brio_seed),
            Some(UvcTimingSample {
                fid: 1,
                pts: None,
                host_ns: 1_000_000,
                host_sof: 100,
                scr_stc: Some(3_922_957_400),
                scr_sof: Some(100),
                scr_reserved_nonzero: false,
            })
        );
    }

    #[test]
    fn metadata_rejects_kernel_reachable_cross_fid_record_assembly() {
        // Linux can retain both headers when the FID=0 frame has no image
        // bytes. Neither frame supplies a complete illumination record.
        let mut frame = metadata_fragment(&[6, 0, 0, 0, 16, 0, 0, 0], 0x80);
        frame.extend(metadata_fragment(&[1, 0, 0, 0, 0, 0, 0, 0], 0x83));
        assert_eq!(parse_illumination(&frame), None);
    }

    #[test]
    fn metadata_rejects_fid_changes_even_in_standard_only_headers() {
        for fid in [0, 1] {
            let full = metadata_fragment(&illumination_item(true), 0x80 | fid);
            let other = metadata_fragment(&[], 0x8c | (fid ^ 1));
            assert_eq!(
                parse_illumination(&[full.clone(), other.clone()].concat()),
                None
            );
            assert_eq!(parse_illumination(&[other, full].concat()), None);
        }
    }

    #[test]
    fn metadata_refuses_any_header_after_observed_eof() {
        let item = illumination_item(true);
        for split in 1..=item.len() {
            let mut frame = metadata_fragment(&item[..split], 0x82);
            frame.extend(metadata_fragment(&item[split..], 0x80));
            assert_eq!(parse_illumination(&frame), None, "split {split}");
        }
    }

    #[test]
    fn metadata_preserves_same_fid_splits_with_optional_final_eof() {
        for fid in [0, 1] {
            for eof in [0, 2] {
                for lit in [false, true] {
                    let item = illumination_item(lit);
                    for split in 1..item.len() {
                        let mut frame = metadata_fragment(&item[..split], 0x84 | fid);
                        frame.extend(metadata_fragment(&item[split..], 0x88 | fid | eof));
                        assert_eq!(
                            parse_illumination(&frame),
                            Some(if lit {
                                Illumination::Lit
                            } else {
                                Illumination::Dark
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn metadata_record_survives_every_split_and_optional_timestamp_layout() {
        for lit in [false, true] {
            let item = illumination_item(lit);
            let expected = Some(if lit {
                Illumination::Lit
            } else {
                Illumination::Dark
            });
            for first_flags in [0x80, 0x84, 0x88, 0x8c] {
                for last_flags in [0x80, 0x84, 0x88, 0x8c] {
                    for split in 1..item.len() {
                        let mut frame = metadata_fragment(&item[..split], first_flags);
                        frame.extend(metadata_fragment(&[], 0x8c));
                        frame.extend(metadata_fragment(&item[split..], last_flags));
                        assert_eq!(
                            parse_illumination(&frame),
                            expected,
                            "split {split}, flags {first_flags:x}/{last_flags:x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn metadata_custom_continuation_is_never_illumination_evidence() {
        let mut items = vec![0, 0, 0, 0x80, 24, 0, 0, 0];
        items.extend(illumination_item(true)); // opaque custom payload
        items.extend(illumination_item(false)); // actual frame evidence
        assert_eq!(
            parse_illumination(&metadata_fragment(&items, 0x8c)),
            Some(Illumination::Dark)
        );
        for split in 1..items.len() {
            let mut frame = metadata_fragment(&items[..split], 0x8c);
            frame.extend(metadata_fragment(&items[split..], 0x8c));
            assert_eq!(
                parse_illumination(&frame),
                Some(Illumination::Dark),
                "split {split}"
            );
        }
        let frame: Vec<_> = items
            .chunks(1)
            .flat_map(|part| metadata_fragment(part, 0x80))
            .collect();
        assert_eq!(parse_illumination(&frame), Some(Illumination::Dark));
    }

    #[test]
    fn metadata_illumination_requires_the_complete_sixteen_byte_record() {
        let mut item = illumination_item(true);
        item[4..8].copy_from_slice(&12u32.to_le_bytes());
        item.truncate(12);
        assert_eq!(parse_illumination(&metadata_fragment(&item, 0x80)), None);
    }

    #[test]
    fn metadata_conflicting_duplicates_are_unknown_in_either_order() {
        for lit in [true, false] {
            let mut items = illumination_item(lit);
            items.extend(illumination_item(!lit));
            assert_eq!(parse_illumination(&metadata_fragment(&items, 0x80)), None);
        }
        let items = illumination_item(true).repeat(2);
        assert_eq!(
            parse_illumination(&metadata_fragment(&items, 0x80)),
            Some(Illumination::Lit)
        );
    }

    #[test]
    fn metadata_valid_prefix_does_not_hide_malformed_trailing_data() {
        let good = metadata_fragment(&illumination_item(true), 0x80);
        for tail in [vec![0], vec![0; 11], metadata_fragment(&[1], 0x80)] {
            let mut frame = good.clone();
            frame.extend(tail);
            assert_eq!(parse_illumination(&frame), None);
        }
        // One byte follows the trailing header, so 10 overruns by one.
        for size in [0u32, 4, 10, u32::MAX] {
            let mut items = illumination_item(true);
            items.extend_from_slice(&0x8000_0000u32.to_le_bytes());
            items.extend_from_slice(&size.to_le_bytes());
            items.push(0);
            assert_eq!(parse_illumination(&metadata_fragment(&items, 0x80)), None);
        }
    }

    #[test]
    fn metadata_error_header_invalidates_the_whole_frame() {
        let good = metadata_fragment(&illumination_item(true), 0x80);
        let bad = metadata_fragment(&[], 0xc0); // UVC ERR
        for frame in [[good.clone(), bad.clone()].concat(), [bad, good].concat()] {
            assert_eq!(parse_illumination(&frame), None);
        }
    }

    #[test]
    fn metadata_dequeue_error_discards_even_a_complete_lit_record() {
        let frame = metadata_fragment(&illumination_item(true), 0x80);
        assert_eq!(
            illumination_in_dequeued_buffer(&frame, 0x2000),
            Some(Illumination::Lit)
        );
        assert_eq!(illumination_in_dequeued_buffer(&frame, 0x2040), None);
    }

    #[test]
    fn metadata_complete_extensions_keep_the_defined_bit_semantics() {
        let mut item = illumination_item(true);
        item[4..8].copy_from_slice(&24u32.to_le_bytes());
        item[8..12].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        item[12..16].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        item.extend_from_slice(&[0xff; 8]);
        assert_eq!(
            parse_illumination(&metadata_fragment(&item, 0x80)),
            Some(Illumination::Lit)
        );
        item[8] = 0;
        assert_eq!(
            parse_illumination(&metadata_fragment(&item, 0x80)),
            Some(Illumination::Dark)
        );
    }

    #[test]
    fn metadata_large_custom_item_is_skipped_across_many_fragments() {
        let mut items = vec![0, 0, 0, 0x80, 0, 4, 0, 0]; // Size = 1024
        items.resize(1024, 0xff);
        items.extend(illumination_item(true));
        for chunk in [1, 7, 127, 243] {
            let frame: Vec<_> = items
                .chunks(chunk)
                .flat_map(|part| metadata_fragment(part, 0x8c))
                .collect();
            assert_eq!(parse_illumination(&frame), Some(Illumination::Lit));
        }
    }

    #[test]
    fn metadata_incomplete_optional_timestamp_is_not_a_new_record_start() {
        let good = metadata_fragment(&illumination_item(true), 0x80);
        for flags in [0x84, 0x88, 0x8c] {
            let mut broken = metadata_fragment(&[], flags);
            broken.pop();
            broken[10] -= 1;
            assert_eq!(parse_illumination(&[good.clone(), broken].concat()), None);
        }
    }

    #[test]
    fn metadata_incomplete_frames_are_not_joined_across_calls() {
        let item = illumination_item(true);
        for split in 1..item.len() {
            assert_eq!(
                parse_illumination(&metadata_fragment(&item[..split], 0x80)),
                None
            );
            assert_eq!(
                parse_illumination(&metadata_fragment(&item[split..], 0x80)),
                None
            );
        }
        assert_eq!(
            parse_illumination(&metadata_fragment(&item, 0x80)),
            Some(Illumination::Lit)
        );
    }

    #[test]
    fn reads_the_illumination_flag_from_a_real_buffer() {
        assert_eq!(
            parse_illumination(&real_buffer(true, LIT_FLAGS)),
            Some(Illumination::Lit)
        );
        assert_eq!(
            parse_illumination(&real_buffer(false, DARK_FLAGS)),
            Some(Illumination::Dark)
        );
    }

    /// A custom item is skipped by its declared size to reach the
    /// FrameIllumination item after it.
    #[test]
    fn metadata_custom_item_of_any_size_is_skipped() {
        let mut items = vec![4, 0, 0, 0x80, 12, 0, 0, 0, 0, 0, 0, 0];
        items.extend(illumination_item(true));
        assert_eq!(
            parse_illumination(&metadata_fragment(&items, 0x8c)),
            Some(Illumination::Lit)
        );
        for split in 1..items.len() {
            let mut frame = metadata_fragment(&items[..split], 0x8c);
            frame.extend(metadata_fragment(&items[split..], 0x8c));
            assert_eq!(
                parse_illumination(&frame),
                Some(Illumination::Lit),
                "split {split}"
            );
        }
    }

    #[test]
    fn a_header_with_no_appended_record_is_unknown_not_dark() {
        // The first frame after STREAMON, measured: bHeaderLength 12, nothing
        // appended. Reading this as "dark" would make the burst discard a frame
        // the camera never said anything about.
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&673u16.to_le_bytes());
        b.push(12);
        b.push(DARK_FLAGS);
        b.extend_from_slice(&0u32.to_le_bytes()); // PTS
        b.extend_from_slice(&[0u8; 6]); // SCR
        assert_eq!(parse_illumination(&b), None);
    }

    #[test]
    fn a_header_without_pts_or_scr_shifts_where_records_start() {
        // Same record, but the header declares neither PTS nor SCR, so the
        // standard part is 2 bytes and the record begins 10 bytes earlier.
        // Assuming a fixed 12-byte standard header would misread this.
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.push(18); // 2 standard + 16 record
        b.push(0x80); // end-of-header only: no PTS, no SCR
        b.extend_from_slice(&METADATA_ID_FRAME_ILLUMINATION.to_le_bytes());
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&[0u8; 4]);
        assert_eq!(parse_illumination(&b), Some(Illumination::Lit));
    }

    #[test]
    fn a_record_that_overruns_the_buffer_is_refused_not_guessed() {
        let mut b = real_buffer(true, LIT_FLAGS);
        // Claim a record far larger than the bytes present.
        let size_at = b.len() - 12;
        b[size_at..size_at + 4].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(parse_illumination(&b), None);
    }

    #[test]
    fn a_zero_sized_record_does_not_loop_forever() {
        let mut b = real_buffer(true, LIT_FLAGS);
        let size_at = b.len() - 12;
        b[size_at..size_at + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_illumination(&b), None);
    }

    #[test]
    fn a_truncated_buffer_is_refused() {
        let b = real_buffer(true, LIT_FLAGS);
        for cut in 0..b.len() {
            // No panic and no false reading for any prefix.
            let _ = parse_illumination(&b[..cut]);
        }
        assert_eq!(parse_illumination(&b[..20]), None);
    }

    #[test]
    fn several_entries_in_one_buffer_are_walked() {
        // A frame that arrived as two USB payloads: the first header carries no
        // record, the second does.
        let mut first = Vec::new();
        first.extend_from_slice(&1u64.to_le_bytes());
        first.extend_from_slice(&0u16.to_le_bytes());
        first.push(12);
        first.push(LIT_FLAGS); // Both payloads belong to the same wire frame.
        first.extend_from_slice(&2_115_448u32.to_le_bytes()); // Same PTS as real_buffer.
        first.extend_from_slice(&[0u8; 6]);
        let mut both = first;
        both.extend_from_slice(&real_buffer(true, LIT_FLAGS));
        assert_eq!(parse_illumination(&both), Some(Illumination::Lit));
        both[11] ^= 1; // The historical mixed-FID fixture must now be refused.
        assert_eq!(parse_illumination(&both), None);
    }

    #[test]
    fn brightest_lit_ignores_a_brighter_frame_the_camera_called_dark() {
        // The case the whole change exists for: a dark frame that happens to be
        // brightest must not be chosen as the lit one.
        let means = [90.0, 50.0, 40.0];
        let flags = [
            Some(Illumination::Dark),
            Some(Illumination::Lit),
            Some(Illumination::Lit),
        ];
        assert_eq!(brightest_lit(&means, &flags), Some(1));
    }

    #[test]
    fn brightest_lit_matches_the_old_rule_when_nothing_is_flagged() {
        let means = [10.0, 90.0, 90.0, 20.0];
        let flags = [None, None, None, None];
        // First frame holding the maximum, as the incremental scan always did.
        assert_eq!(brightest_lit(&means, &flags), Some(1));
    }

    #[test]
    fn no_metadata_selects_the_burst_maximum() {
        // The #268 invariant: with no metadata the clip demotion never
        // engages, so the chosen frame IS the burst maximum, and a dark
        // choice beside a brighter unclassified frame cannot reach the
        // diagnosis band at all.
        let means = [1.0, 34.0, 128.0, 2.0];
        let flags = [None, None, None, None];
        let clipped = [0.0, 0.0, 0.9, 0.0];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(2));
        assert_eq!(best_gate_frame(&means, &flags, None), Some(2));
    }

    /// #264, the caller boundary (Codex round on PR #332): a metadata-less
    /// strobing burst SELECTS its bright phase, because without illumination
    /// flags selection is the long-standing brightest scan. The chosen frame
    /// then clears the dark gate, so no dark diagnosis runs and no message
    /// can mis-advise; the strobe case self-resolves whenever a bright frame
    /// exists. The occurrences #264 records (chosen mean 28-34) are
    /// therefore bursts with NO bright frame at all, strobe warmup, which
    /// no diagnosis arm keyed on in-burst brightness can distinguish from a
    /// dead emitter; that residual is a capture-policy question, re-scoped
    /// on the issue.
    #[test]
    fn metadata_less_strobe_selects_the_bright_phase() {
        let means: Vec<f64> = [0.6, 128.0].repeat(5);
        let flags = vec![None; means.len()];
        let best_i =
            best_gate_frame(&means, &flags, None).expect("a non-empty burst has a gate frame");
        assert_eq!(means[best_i], 128.0);
        assert!(
            !(0.0..crate::ir_dark::DARK_MEAN_MAX).contains(&means[best_i])
                && means[best_i] < crate::ir_dark::SATURATED_MIN_MEAN,
            "the production caller must not route this burst to dark diagnosis"
        );
    }

    #[test]
    fn best_gate_frame_skips_a_clipped_brightest_lit_frame() {
        // The #221 case: the brightest lit frame is blown, a dimmer lit frame
        // is clean, and the gate must read the clean one.
        let means = [200.0, 150.0, 3.0];
        let flags = [
            Some(Illumination::Lit),
            Some(Illumination::Lit),
            Some(Illumination::Dark),
        ];
        let clipped = [0.30, 0.01, 0.0];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(1));
    }

    #[test]
    fn best_gate_frame_never_trades_a_clipped_face_for_an_emitter_off_frame() {
        // Every lit frame clips. The dark frame is the cleanest in the burst
        // and must still lose: least-clipped LIT wins.
        let means = [2.0, 220.0, 150.0];
        let flags = [
            Some(Illumination::Dark),
            Some(Illumination::Lit),
            Some(Illumination::Lit),
        ];
        let clipped = [0.0, 0.60, 0.30];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(2));
    }

    #[test]
    fn best_gate_frame_keeps_the_brightest_on_a_clean_burst() {
        // No frame clips, so selection matches brightest_lit exactly,
        // including first-on-tie.
        let means = [50.0, 90.0, 90.0];
        let flags = [Some(Illumination::Lit); 3];
        let clipped = [0.0, 0.0, 0.0];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(1));
    }

    #[test]
    fn burst_plateau_exits_a_steady_emitter_after_two_flat_frames() {
        let flags = [Some(Illumination::Lit); 10];
        let clipped = [0.0; 10];
        // Frame 0 is the best clean lit frame; two equal frames follow.
        let means = [150.0, 150.0, 150.0];
        assert!(
            burst_plateau_reached(&means, &flags[..3], Some(&clipped[..3])),
            "a steady plateau is decided after three frames"
        );
        // One frame after the best is not enough: the ambient pair still
        // wants the neighbour behind the best frame.
        assert!(!burst_plateau_reached(
            &means[..2],
            &flags[..2],
            Some(&clipped[..2])
        ));
        // A brightening burst keeps the loop going: something later could
        // still beat the current best.
        let rising = [100.0, 120.0, 145.0];
        assert!(!burst_plateau_reached(
            &rising,
            &flags[..3],
            Some(&clipped[..3])
        ));
        // Once two frames fail to improve a strong best, the answer flips.
        let settled = [100.0, 120.0, 145.0, 144.0, 100.0];
        assert!(burst_plateau_reached(
            &settled,
            &flags[..5],
            Some(&clipped[..5])
        ));
    }

    #[test]
    fn burst_plateau_never_fires_without_camera_flags_or_clip_ceilings() {
        let means = [150.0, 150.0, 150.0];
        let lit = [Some(Illumination::Lit); 3];
        let clipped = [0.0; 3];
        // No clip ceiling -> "clean" is not measurable.
        assert!(!burst_plateau_reached(&means, &lit, None));
        // No camera classification -> "lit" is not measurable.
        let unsaid = [None, None, None];
        assert!(!burst_plateau_reached(&means, &unsaid, Some(&clipped)));
        // Too few frames to have both a best and its trailing pair.
        assert!(!burst_plateau_reached(
            &[150.0, 150.0],
            &lit[..2],
            Some(&clipped[..2])
        ));
    }

    #[test]
    fn burst_plateau_ignores_clipped_and_unlit_frames_as_improvements() {
        // A brighter but CLIPPED lit frame cannot become the best, and does
        // not count as an improvement either.
        let means = [150.0, 220.0, 149.0, 148.0];
        let flags = [Some(Illumination::Lit); 4];
        let clipped = [0.0, 0.4, 0.0, 0.0];
        assert!(burst_plateau_reached(&means, &flags, Some(&clipped)));
        // A dark frame with a huge mean is not an improvement.
        let strobe_means = [180.0, 5.0, 178.0];
        let strobe_flags = [
            Some(Illumination::Lit),
            Some(Illumination::Dark),
            Some(Illumination::Lit),
        ];
        let clean = [0.0; 3];
        assert!(burst_plateau_reached(
            &strobe_means,
            &strobe_flags,
            Some(&clean)
        ));
    }

    #[test]
    fn burst_plateau_absorbs_steady_sensor_noise_and_micro_drift() {
        use Illumination::{Dark, Lit};
        let clean = [0.0; 10];

        // Logitech BRIO strobe with +0.1 luma (~0.12%) jitter between lit frames:
        // must decide at frame 4 instead of stalling to cap 10, while keeping
        // best_gate_frame on the brightest lit frame and its adjacent Dark partner.
        let brio_means = [0.5, 80.5, 0.5, 80.6];
        let brio_flags = [Some(Dark), Some(Lit), Some(Dark), Some(Lit)];
        assert!(burst_plateau_reached(
            &brio_means,
            &brio_flags,
            Some(&clean[..4])
        ));
        let chosen = best_gate_frame(&brio_means, &brio_flags, Some(&clean[..4])).unwrap();
        assert_eq!(chosen, 3);
        assert_eq!(ambient_partner(chosen, &brio_means, &brio_flags), Some(2));

        // Leading unclassified frame followed by steady alternating lit/dark with
        // +0.05 jitter exits at frame 5 (anchor at index 2 + two trailing frames).
        let lagged_means = [76.9, 1.8, 76.8, 1.8, 76.85];
        let lagged_flags = [None, Some(Dark), Some(Lit), Some(Dark), Some(Lit)];
        assert!(burst_plateau_reached(
            &lagged_means,
            &lagged_flags,
            Some(&clean[..5])
        ));

        // ASUS FHD strobe with +0.6 luma (~1.1%) upward jitter exits at frame 3.
        let asus_means = [54.0, 0.3, 54.6];
        let asus_flags = [Some(Lit), Some(Dark), Some(Lit)];
        assert!(burst_plateau_reached(
            &asus_means,
            &asus_flags,
            Some(&clean[..3])
        ));
        let chosen = best_gate_frame(&asus_means, &asus_flags, Some(&clean[..3])).unwrap();
        assert_eq!(chosen, 2);
        assert_eq!(ambient_partner(chosen, &asus_means, &asus_flags), Some(1));

        // Steady-on emitter with sub-margin cumulative drift (+0.9 < 1.08 at 54.0)
        // exits at frame 3.
        let steady_drift = [54.0, 54.4, 54.9];
        let all_lit = [Some(Lit); 3];
        assert!(burst_plateau_reached(
            &steady_drift,
            &all_lit,
            Some(&clean[..3])
        ));
    }

    #[test]
    fn burst_plateau_anchors_against_cumulative_slow_ramps_and_dark_turnon() {
        use Illumination::{Dark, Lit};
        let all_lit = [Some(Lit); 10];
        let clean = [0.0; 10];

        // Dark emitter turn-on ramps must keep collecting once cumulative rise
        // exceeds the 0.5-luma floor, even if each per-frame step is < 0.5.
        assert!(!burst_plateau_reached(
            &[0.0, 0.3, 0.6],
            &all_lit[..3],
            Some(&clean[..3])
        ));
        assert!(!burst_plateau_reached(
            &[1.0, 1.4, 1.8],
            &all_lit[..3],
            Some(&clean[..3])
        ));

        // Moderate AE ramp (+0.6/frame, cumulative +1.2 > 1.0 at mean 50.0)
        // advances the anchor at index 2 and keeps collecting.
        assert!(!burst_plateau_reached(
            &[50.0, 50.6, 51.2],
            &all_lit[..3],
            Some(&clean[..3])
        ));

        // Once the ramp settles within the margin of the new anchor (51.2,
        // margin ~1.024), two trailing frames decide the burst at frame 5.
        assert!(burst_plateau_reached(
            &[50.0, 50.6, 51.2, 51.5, 51.8],
            &all_lit[..5],
            Some(&clean[..5])
        ));

        // Strobe ramp exceeding the 2% relative margin (+2.0 > 1.0 at mean 50.0)
        // resets the anchor and refuses early exit.
        let strobe_ramp_means = [0.3, 50.0, 0.3, 52.0];
        let strobe_ramp_flags = [Some(Dark), Some(Lit), Some(Dark), Some(Lit)];
        assert!(!burst_plateau_reached(
            &strobe_ramp_means,
            &strobe_ramp_flags,
            Some(&clean[..4])
        ));
    }

    #[test]
    fn burst_plateau_fails_closed_on_non_finite_metrics() {
        use Illumination::Lit;
        let all_lit = [Some(Lit); 3];
        let clean = [0.0; 3];

        assert!(!burst_plateau_reached(
            &[f64::NAN, 80.0, 80.0],
            &all_lit,
            Some(&clean)
        ));
        assert!(!burst_plateau_reached(
            &[80.0, f64::INFINITY, 80.0],
            &all_lit,
            Some(&clean)
        ));
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, f64::NEG_INFINITY],
            &all_lit,
            Some(&clean)
        ));
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, 80.0],
            &all_lit,
            Some(&[0.0, f64::NAN, 0.0])
        ));
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, 80.0],
            &all_lit,
            Some(&[0.0, f64::INFINITY, 0.0])
        ));
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, 80.0],
            &all_lit,
            Some(&[0.0, f64::NEG_INFINITY, 0.0])
        ));
        // Mismatched slice lengths fail closed.
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, 80.0],
            &all_lit[..2],
            Some(&clean)
        ));
        assert!(!burst_plateau_reached(
            &[80.0, 80.0, 80.0],
            &all_lit,
            Some(&clean[..2])
        ));
    }

    #[test]
    fn burst_plateau_preserves_dark_partner_and_lagged_rise_and_exact_margins() {
        use Illumination::{Dark, Lit};
        let all_lit = [Some(Lit); 5];
        let clean = [0.0; 5];

        // Dropped dark flag before a micro-drifted final lit frame: anchor (1)
        // had an adjacent Dark neighbor (0), but strict-max winner (3) lacks
        // an adjacent Dark neighbor at len 4, so exit waits one frame for the
        // trailing Dark frame (4) to arrive.
        let dropped_dark_means = [0.5, 80.5, 0.5, 80.6, 0.5];
        let dropped_dark_flags = [Some(Dark), Some(Lit), None, Some(Lit), Some(Dark)];
        assert!(!burst_plateau_reached(
            &dropped_dark_means[..4],
            &dropped_dark_flags[..4],
            Some(&clean[..4])
        ));
        assert!(burst_plateau_reached(
            &dropped_dark_means,
            &dropped_dark_flags,
            Some(&clean)
        ));
        let chosen = best_gate_frame(&dropped_dark_means, &dropped_dark_flags, Some(&clean))
            .expect("winner exists");
        assert_eq!(chosen, 3);
        assert_eq!(
            ambient_partner(chosen, &dropped_dark_means, &dropped_dark_flags),
            Some(4)
        );

        // Missing Dark flag beside the initial anchor (`[Lit, None, Lit, Dark, Lit]`):
        // frame 3 waits one extra frame so frame 4's Dark partner is captured for
        // `ambient_partner` and paired saturation evidence, while steady-on
        // bursts with a single dropped flag stay bounded to +1 frame.
        let initial_dropped_flags = [Some(Lit), None, Some(Lit), Some(Dark), Some(Lit)];
        let initial_dropped_means = [80.0, 0.5, 80.1, 0.5, 80.2];
        assert!(!burst_plateau_reached(
            &initial_dropped_means[..3],
            &initial_dropped_flags[..3],
            Some(&clean[..3])
        ));
        assert!(burst_plateau_reached(
            &initial_dropped_means[..4],
            &initial_dropped_flags[..4],
            Some(&clean[..4])
        ));
        let chosen_at_4 = best_gate_frame(
            &initial_dropped_means[..4],
            &initial_dropped_flags[..4],
            Some(&clean[..4]),
        )
        .expect("winner at len 4 exists");
        assert_eq!(chosen_at_4, 2);
        assert_eq!(
            ambient_partner(
                chosen_at_4,
                &initial_dropped_means[..4],
                &initial_dropped_flags[..4]
            ),
            Some(3)
        );
        assert!(burst_plateau_reached(
            &initial_dropped_means,
            &initial_dropped_flags,
            Some(&clean)
        ));
        let chosen_at_5 =
            best_gate_frame(&initial_dropped_means, &initial_dropped_flags, Some(&clean))
                .expect("winner at len 5 exists");
        assert_eq!(chosen_at_5, 4);
        assert_eq!(
            ambient_partner(chosen_at_5, &initial_dropped_means, &initial_dropped_flags),
            Some(3)
        );
        // Steady-on emitter with a dropped flag still exits at len 4 (bounded +1),
        // and clean steady-on `[Lit, Lit, Lit]` exits immediately at len 3.
        let steady_dropped_flags = [Some(Lit), None, Some(Lit), Some(Lit)];
        let steady_dropped_means = [80.0, 80.0, 80.1, 80.2];
        assert!(!burst_plateau_reached(
            &steady_dropped_means[..3],
            &steady_dropped_flags[..3],
            Some(&clean[..3])
        ));
        assert!(burst_plateau_reached(
            &steady_dropped_means,
            &steady_dropped_flags,
            Some(&clean[..4])
        ));
        assert!(burst_plateau_reached(
            &[80.0, 80.1, 80.2],
            &all_lit[..3],
            Some(&clean[..3])
        ));

        // If the extra trailing frame is Lit instead of Dark (steady-on emitter
        // after one leading dark frame), wait at most one extra frame even
        // under monotonic upward micro-drift so exit still completes at len 5
        // without stalling to cap 10.
        let trailing_lit_flags = [Some(Dark), Some(Lit), Some(Lit), Some(Lit), Some(Lit)];
        assert!(burst_plateau_reached(
            &[0.5, 80.5, 80.5, 80.6, 80.5],
            &trailing_lit_flags,
            Some(&clean)
        ));
        let monotonic_drift_means = [0.5, 80.5, 80.6, 80.7, 80.8];
        assert!(!burst_plateau_reached(
            &monotonic_drift_means[..4],
            &trailing_lit_flags[..4],
            Some(&clean[..4])
        ));
        assert!(burst_plateau_reached(
            &monotonic_drift_means,
            &trailing_lit_flags,
            Some(&clean)
        ));

        // Post-anchor lagging `None` frame brightening past the margin refuses
        // early exit; sub-margin jitter on a lagging `None` frame still exits.
        assert!(!burst_plateau_reached(
            &[50.0, 0.3, 65.0],
            &[Some(Lit), Some(Dark), None],
            Some(&clean[..3])
        ));
        assert!(burst_plateau_reached(
            &[80.5, 0.5, 80.6],
            &[Some(Lit), Some(Dark), None],
            Some(&clean[..3])
        ));

        // Exact margin equality stays on plateau; strictly exceeding resets anchor.
        assert!(burst_plateau_reached(
            &[50.0, 50.0, 51.0],
            &all_lit[..3],
            Some(&clean[..3])
        ));
        assert!(!burst_plateau_reached(
            &[50.0, 50.0, 51.01],
            &all_lit[..3],
            Some(&clean[..3])
        ));
        assert!(burst_plateau_reached(
            &[0.0, 0.0, 0.5],
            &all_lit[..3],
            Some(&clean[..3])
        ));
        assert!(!burst_plateau_reached(
            &[0.0, 0.0, 0.51],
            &all_lit[..3],
            Some(&clean[..3])
        ));

        // Negative synthetic anchor clamps onto the 0.5 absolute floor.
        assert!(burst_plateau_reached(
            &[-1.0, -1.0, -0.5],
            &all_lit[..3],
            Some(&clean[..3])
        ));
        assert!(!burst_plateau_reached(
            &[-1.0, -1.0, -0.49],
            &all_lit[..3],
            Some(&clean[..3])
        ));

        // CLIPPED_FRAC_MAX boundary: 0.05 is clean (resets anchor on rise),
        // 0.051 is clipped (ignored as an improvement).
        assert!(!burst_plateau_reached(
            &[50.0, 50.0, 80.0],
            &all_lit[..3],
            Some(&[0.0, 0.0, CLIPPED_FRAC_MAX])
        ));
        assert!(burst_plateau_reached(
            &[50.0, 50.0, 80.0],
            &all_lit[..3],
            Some(&[0.0, 0.0, CLIPPED_FRAC_MAX + 0.001])
        ));
    }

    #[test]
    fn best_gate_frame_without_clip_data_matches_brightest_lit() {
        // A format with no known ceiling reports no clipping; the scan is the
        // long-standing brightest-lit one.
        let means = [90.0, 50.0];
        let flags = [Some(Illumination::Lit), Some(Illumination::Lit)];
        assert_eq!(best_gate_frame(&means, &flags, None), Some(0));
    }

    #[test]
    fn best_gate_frame_without_camera_flags_keeps_the_brightest_scan() {
        // Unclassified burst: the cleanest frames of a strobing burst are the
        // emitter-off ones, so clip-aware selection must not run at all, even
        // when the brightest frame is heavily clipped.
        let means = [3.0, 220.0, 40.0];
        let flags = [None, None, None];
        let clipped = [0.0, 0.80, 0.0];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(1));
    }

    #[test]
    fn best_gate_frame_counts_the_threshold_itself_as_clean() {
        // The boundary belongs to the clean side; a frame at exactly
        // CLIPPED_FRAC_MAX outranks a dimmer spotless one.
        let means = [200.0, 150.0];
        let flags = [Some(Illumination::Lit), Some(Illumination::Lit)];
        let clipped = [CLIPPED_FRAC_MAX, 0.0];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(0));
    }

    #[test]
    fn best_gate_frame_breaks_a_clipping_tie_toward_the_brighter_frame() {
        // All-clipped fallback with equal clipping: brightness decides.
        let means = [90.0, 180.0];
        let flags = [Some(Illumination::Lit), Some(Illumination::Lit)];
        let clipped = [0.30, 0.30];
        assert_eq!(best_gate_frame(&means, &flags, Some(&clipped)), Some(1));
    }

    #[test]
    fn brightest_lit_falls_back_when_every_frame_is_flagged_dark() {
        // A camera in D0, or one whose emitter never fired: metadata says no
        // frame was lit, so refusing to pick one would fail the capture. Pick
        // the brightest and let the ambient gates downstream judge it.
        let means = [10.0, 90.0, 20.0];
        let flags = [Some(Illumination::Dark); 3];
        assert_eq!(brightest_lit(&means, &flags), Some(1));
    }

    #[test]
    fn brightest_lit_on_an_empty_burst_is_none() {
        assert_eq!(brightest_lit(&[], &[]), None);
    }

    #[test]
    fn ambient_partner_prefers_the_neighbour_the_camera_flagged_dark() {
        // The brighter neighbour is the flagged-dark one. Brightness alone
        // would pick the other; the camera's answer wins.
        let means = [30.0, 100.0, 5.0];
        let flags = [
            Some(Illumination::Dark),
            Some(Illumination::Lit),
            Some(Illumination::Lit),
        ];
        assert_eq!(ambient_partner(1, &means, &flags), Some(0));
    }

    #[test]
    fn ambient_partner_falls_back_to_the_darker_neighbour() {
        let means = [30.0, 100.0, 5.0];
        let flags = [None, None, None];
        assert_eq!(ambient_partner(1, &means, &flags), Some(2));
    }

    #[test]
    fn ambient_partner_at_the_burst_edges_stays_in_range() {
        let means = [100.0, 5.0];
        let flags = [None, None];
        assert_eq!(ambient_partner(0, &means, &flags), Some(1));
        assert_eq!(ambient_partner(1, &means, &flags), Some(0));
        assert_eq!(ambient_partner(0, &[42.0], &[None]), None);
    }

    /// Build a throwaway `/sys/class/video4linux` lookalike. `nodes` is a list
    /// of (node name, interface it belongs to); an interface of `None` means
    /// the node has no `device` link, like a v4l2loopback dummy.
    fn fake_sysfs(tag: &str, nodes: &[(&str, Option<&str>)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("irlume-sysfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let devices = root.join("devices");
        std::fs::create_dir_all(&devices).expect("fake sysfs");
        for (node, interface) in nodes {
            let dir = root.join("class").join(node);
            std::fs::create_dir_all(&dir).expect("node dir");
            if let Some(interface) = interface {
                let target = devices.join(interface);
                std::fs::create_dir_all(&target).expect("interface dir");
                std::os::unix::fs::symlink(&target, dir.join("device")).expect("device link");
            }
        }
        root
    }

    #[test]
    fn a_node_with_no_device_link_does_not_end_the_search() {
        // The layout measured on a machine with both a real camera and three
        // v4l2loopback dummies: read_dir yields the dummies, which have no
        // `device` link at all. Aborting on the first of those made a real
        // camera's metadata node unreachable, and the capture path silently
        // fell back to brightness on hardware that could have answered.
        let root = fake_sysfs(
            "loopback",
            &[
                ("video2", Some("3-2.1:1.2")),
                ("video3", Some("3-2.1:1.2")),
                ("video8", None),
                ("video9", None),
                ("video10", None),
            ],
        );
        let found =
            siblings_on_same_interface("/dev/video2", &root.join("class"), &root.join("dev"));
        assert_eq!(
            found,
            vec![root.join("dev/video3").to_string_lossy().into_owned()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn siblings_are_ordered_by_node_number_not_by_name() {
        // Sorting the strings puts /dev/video10 before /dev/video2, which is
        // the opposite of the documented rule and reachable on any host that
        // has reached double-digit node numbers.
        let root = fake_sysfs(
            "ordering",
            &[
                ("video4", Some("1-1:1.0")),
                ("video10", Some("1-1:1.0")),
                ("video2", Some("1-1:1.0")),
                ("video9", Some("1-1:1.0")),
            ],
        );
        let found =
            siblings_on_same_interface("/dev/video4", &root.join("class"), &root.join("dev"));
        assert_eq!(
            found,
            vec![
                root.join("dev/video2").to_string_lossy().into_owned(),
                root.join("dev/video9").to_string_lossy().into_owned(),
                root.join("dev/video10").to_string_lossy().into_owned(),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_node_name_with_no_number_sorts_last_rather_than_first() {
        assert_eq!(node_number("/dev/video10"), 10);
        assert_eq!(node_number("/dev/video2"), 2);
        // Not "node zero": an unexpected shape must not outrank a real node.
        assert_eq!(node_number("/dev/videoX"), u32::MAX);
        assert_eq!(node_number(""), u32::MAX);
    }

    #[test]
    fn a_second_camera_on_another_interface_is_not_a_sibling() {
        // Node numbering interleaves across cameras, so pairing by "the next
        // node number" would cross between two cameras here.
        let root = fake_sysfs(
            "twocams",
            &[
                ("video0", Some("3-5:1.0")),
                ("video1", Some("3-5:1.0")),
                ("video2", Some("3-5:1.2")),
                ("video3", Some("3-5:1.2")),
            ],
        );
        let found =
            siblings_on_same_interface("/dev/video2", &root.join("class"), &root.join("dev"));
        assert_eq!(
            found,
            vec![root.join("dev/video3").to_string_lossy().into_owned()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_device_that_is_not_in_sysfs_yields_no_siblings() {
        let root = fake_sysfs("missing", &[("video0", Some("3-5:1.0"))]);
        assert!(
            siblings_on_same_interface("/dev/video99", &root.join("class"), &root.join("dev"))
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn metadata_candidates_and_opens_stay_inside_the_installed_fixture() {
        let _env = crate::testenv::env_lock();
        let _enabled = crate::testenv::EnvGuard::set("IRLUME_NO_ILLUM_META", "0");
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let interface = sys.join("devices/fixture-interface");
            std::fs::create_dir_all(&interface).unwrap();
            for name in ["video2", "video3"] {
                let class = sys.join("class/video4linux").join(name);
                std::fs::create_dir_all(&class).unwrap();
                std::os::unix::fs::symlink(&interface, class.join("device")).unwrap();
                std::fs::write(dev.join(name), b"").unwrap();
            }
        });
        let image = fixture.dev().join("video2").to_string_lossy().into_owned();
        let metadata = fixture.dev().join("video3").to_string_lossy().into_owned();
        assert_eq!(
            siblings_on_same_interface(
                &image,
                &crate::hostfs::video_class_root(),
                &crate::hostfs::dev_root()
            ),
            [metadata]
        );
        // The fixture regular file cannot answer UVCM, but the real open path
        // reaches it without falling back to a host video node.
        assert_eq!(metadata_node_for(&image), None);
        assert!(std::panic::catch_unwind(|| offers_uvcm("/dev/video3")).is_err());
        assert!(
            std::panic::catch_unwind(|| IlluminationLog::open_node(&image, "/dev/video3")).is_err()
        );
    }

    #[test]
    fn the_two_metadata_fourccs_are_what_the_kernel_uses() {
        // v4l2 spells these 'UVCH' and 'UVCM' little-endian; a byte-order slip
        // here would silently request a format no driver has.
        assert_eq!(UVCH, u32::from_le_bytes(*b"UVCH"));
        assert_eq!(UVCM, u32::from_le_bytes(*b"UVCM"));
    }

    /// Build a Microsoft UVC 1.5 `KSCAMERA_METADATA_CAPTURESTATS` item
    /// (`MetadataId_CaptureStats = 3`, 80 bytes, section 2.2.3.4.1).
    fn capture_stats_item(
        size: u32,
        flags: u32,
        exposure_time_100ns: u64,
        iso_speed: u32,
        sensor_framerate: u64,
    ) -> Vec<u8> {
        let mut item = vec![0u8; 80];
        item[0..4].copy_from_slice(&3u32.to_le_bytes());
        item[4..8].copy_from_slice(&size.to_le_bytes());
        item[8..12].copy_from_slice(&flags.to_le_bytes());
        item[16..24].copy_from_slice(&exposure_time_100ns.to_le_bytes());
        item[36..40].copy_from_slice(&iso_speed.to_le_bytes());
        item[72..80].copy_from_slice(&sensor_framerate.to_le_bytes());
        item.truncate(size as usize);
        item
    }

    #[test]
    fn parse_frame_metadata_decodes_capture_stats_and_illumination_across_payload_split() {
        // Flags: EXPOSURETIME (0x1) | ISOSPEED (0x4) | SENSORFRAMERATE (0x400) = 0x405.
        let mut items = capture_stats_item(
            80,
            0x0000_0405,
            40_000, // 4.0 ms in 100 ns units
            400,
            (30u64 << 32) | 1u64,
        );
        items.extend(illumination_item(true));

        let expected = ParsedFrameMetadata {
            illumination: Some(Illumination::Lit),
            capture_stats: Some(FrameCaptureStats {
                exposure_time_100ns: Some(40_000),
                iso_speed: Some(400),
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
        };

        // Single fragment and split across two uvc_meta_buf packets at multiple
        // boundaries inside the 80-byte CaptureStats body and across the item seam.
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&items, 0x8c)),
            Some(expected)
        );
        for split in [1, 7, 19, 39, 75, 80, 84] {
            let mut split_buf = metadata_fragment(&items[..split], 0x8c);
            split_buf.extend(metadata_fragment(&items[split..], 0x8e));
            assert_eq!(
                parse_frame_metadata(&split_buf),
                Some(expected),
                "split {split}"
            );
            assert_eq!(
                parse_illumination(&split_buf),
                Some(Illumination::Lit),
                "split {split}"
            );
        }
    }

    #[test]
    fn parse_frame_metadata_rejects_truncated_capture_stats_and_ignores_unset_or_zero_fields() {
        // Truncated 79-byte CaptureStats record fails closed to None even when a
        // valid FrameIllumination follows or precedes it.
        let mut truncated = capture_stats_item(79, 0x0000_0405, 40_000, 400, (30u64 << 32) | 1);
        truncated.extend(illumination_item(true));
        let truncated_buf = metadata_fragment(&truncated, 0x8c);
        assert_eq!(parse_frame_metadata(&truncated_buf), None);
        assert_eq!(parse_illumination(&truncated_buf), None);

        // Flags = 0 with non-zero body bytes leaves capture_stats None while
        // preserving valid FrameIllumination.
        let mut unset_flags = capture_stats_item(80, 0, 40_000, 400, (30u64 << 32) | 1);
        unset_flags.extend(illumination_item(true));
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&unset_flags, 0x8c)),
            Some(ParsedFrameMetadata {
                illumination: Some(Illumination::Lit),
                capture_stats: None,
            })
        );

        // All flagged values zero (or SensorFramerate denominator zero) yields
        // capture_stats None while keeping valid Illumination.
        let mut zero_fields = capture_stats_item(80, 0x0000_0405, 0, 0, 30u64 << 32);
        zero_fields.extend(illumination_item(false));
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&zero_fields, 0x8c)),
            Some(ParsedFrameMetadata {
                illumination: Some(Illumination::Dark),
                capture_stats: None,
            })
        );

        // SensorFramerate numerator zero is ignored while valid ISO survives.
        let mut zero_num = capture_stats_item(80, 0x0000_0404, 0, 200, 1u64);
        zero_num.extend(illumination_item(true));
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&zero_num, 0x8c)),
            Some(ParsedFrameMetadata {
                illumination: Some(Illumination::Lit),
                capture_stats: Some(FrameCaptureStats {
                    exposure_time_100ns: None,
                    iso_speed: Some(200),
                    sensor_framerate_num: None,
                    sensor_framerate_den: None,
                }),
            })
        );

        // Conflicting duplicate CaptureStats items in one frame fail closed.
        let mut conflicting = capture_stats_item(80, 0x0000_0001, 40_000, 0, 0);
        conflicting.extend(capture_stats_item(80, 0x0000_0001, 50_000, 0, 0));
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&conflicting, 0x8c)),
            None
        );

        // Identical duplicate CaptureStats items agree cleanly.
        let identical = capture_stats_item(80, 0x0000_0001, 40_000, 0, 0).repeat(2);
        assert_eq!(
            parse_frame_metadata(&metadata_fragment(&identical, 0x8c)),
            Some(ParsedFrameMetadata {
                illumination: None,
                capture_stats: Some(FrameCaptureStats {
                    exposure_time_100ns: Some(40_000),
                    iso_speed: None,
                    sensor_framerate_num: None,
                    sensor_framerate_den: None,
                }),
            })
        );
    }

    #[test]
    fn illumination_metadata_inverted_requires_two_per_class_20_delta_and_unsaturated() {
        use Illumination::{Dark, Lit};

        // Classic inverted strobe: 2 Lit dim (20, 22), 2 Dark bright (75, 78).
        assert!(illumination_metadata_inverted(
            &[20.0, 22.0, 75.0, 78.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));

        // Exact 20.0 delta boundary counts as inverted.
        assert!(illumination_metadata_inverted(
            &[20.0, 20.0, 40.0, 40.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            Some(&[0.0, 0.0, 0.0, 0.0]),
        ));

        // Normal strobe (Lit brighter than Dark) is not inverted.
        assert!(!illumination_metadata_inverted(
            &[80.0, 82.0, 15.0, 18.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));

        // Fewer than 2 samples in either class is insufficient.
        assert!(!illumination_metadata_inverted(
            &[20.0, 75.0, 78.0],
            &[Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));
        assert!(!illumination_metadata_inverted(
            &[20.0, 22.0, 78.0],
            &[Some(Lit), Some(Lit), Some(Dark)],
            None,
        ));

        // Delta below 20.0 does not trigger inversion.
        assert!(!illumination_metadata_inverted(
            &[20.0, 20.0, 39.9, 39.9],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));

        // Non-finite means do not trigger inversion or panic.
        assert!(!illumination_metadata_inverted(
            &[f64::NAN, 22.0, 75.0, 78.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));
        assert!(!illumination_metadata_inverted(
            &[20.0, 22.0, f64::INFINITY, 78.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            None,
        ));

        // Blown-out sensor (both classes have median clipped > 0.50) returns false.
        assert!(!illumination_metadata_inverted(
            &[20.0, 22.0, 75.0, 78.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            Some(&[0.60, 0.70, 0.55, 0.80]),
        ));

        // Only the misflagged bright (Dark) class clipped while dark (Lit) is
        // unclipped is still a real strobe inversion.
        assert!(illumination_metadata_inverted(
            &[20.0, 22.0, 240.0, 245.0],
            &[Some(Lit), Some(Lit), Some(Dark), Some(Dark)],
            Some(&[0.0, 0.0, 0.80, 0.90]),
        ));
    }

    #[test]
    fn metadata_node_open_sets_cloexec_and_refuses_symlinks() {
        let fixture = crate::hostfs::test::fixture_with(|dev, _| {
            std::fs::write(dev.join("video3"), b"").expect("create fixture node");
            std::os::unix::fs::symlink(dev.join("video3"), dev.join("video3-link"))
                .expect("create fixture symlink");
        });
        let node = fixture.dev().join("video3");
        let fd = super::open_metadata_node_fd(node.to_str().unwrap())
            .expect("resolved metadata fixture node must open");
        // SAFETY: `fd` is owned by this test until closed below.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        // SAFETY: `fd` is closed exactly once.
        unsafe { libc::close(fd) };
        assert!(flags >= 0);
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "metadata node open must set FD_CLOEXEC"
        );

        let link = fixture.dev().join("video3-link");
        let err = super::open_metadata_node_fd(link.to_str().unwrap())
            .expect_err("O_NOFOLLOW must refuse symlink metadata node");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn by_id_and_by_path_aliases_resolve_siblings_and_node_number_for_single_interface_camera() {
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let iface = sys.join("devices/pci0000:00/0000:00:14.0/usb3/3-5/3-5:1.0");
            std::fs::create_dir_all(&iface).unwrap();
            for name in ["video0", "video1", "video2", "video3"] {
                let class = sys.join("class/video4linux").join(name);
                std::fs::create_dir_all(&class).unwrap();
                std::os::unix::fs::symlink(&iface, class.join("device")).unwrap();
                std::fs::write(dev.join(name), b"").unwrap();
            }
            std::fs::create_dir_all(dev.join("v4l/by-id")).unwrap();
            std::fs::create_dir_all(dev.join("v4l/by-path")).unwrap();
            // Symlink names end in `index0`, NOT `video2`, so raw `node_number`
            // on the alias would return 0 and wrongly borrow RGB metadata `video1`.
            std::os::unix::fs::symlink(
                "../../video2",
                dev.join("v4l/by-id/usb-Logitech_BRIO-video-index0"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "../../video2",
                dev.join("v4l/by-path/pci-0000:00:14.0-usb-0:5:1.0-video-index0"),
            )
            .unwrap();
        });

        let sysfs = crate::hostfs::video_class_root();
        let dev = crate::hostfs::dev_root();
        for alias in [
            fixture
                .dev()
                .join("v4l/by-id/usb-Logitech_BRIO-video-index0"),
            fixture
                .dev()
                .join("v4l/by-path/pci-0000:00:14.0-usb-0:5:1.0-video-index0"),
        ] {
            let alias_str = alias.to_str().unwrap();
            let siblings = siblings_on_same_interface(alias_str, &sysfs, &dev);
            assert_eq!(
                siblings,
                vec![
                    dev.join("video0").to_string_lossy().into_owned(),
                    dev.join("video1").to_string_lossy().into_owned(),
                    dev.join("video3").to_string_lossy().into_owned(),
                ],
                "siblings must resolve symlink target video2 and exclude video2 itself"
            );
            let canonical = canonical_video_device_path(alias_str, &dev)
                .expect("canonical video device path for alias");
            let chosen = pick_metadata_sibling(&canonical, siblings, |c| {
                c.ends_with("video1") || c.ends_with("video3")
            });
            assert_eq!(
                chosen,
                Some(dev.join("video3").to_string_lossy().into_owned()),
                "must pair video2 with video3, never borrow earlier RGB metadata video1"
            );
        }
    }

    #[test]
    fn verify_metadata_node_fd_enforces_pinning_and_matching_usb_interface() {
        use std::os::fd::AsRawFd as _;

        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let usb_dev = sys.join("devices/pci0000:00/0000:00:14.0/usb3/3-5");
            let iface_ir = usb_dev.join("3-5:1.2");
            let iface_rgb = usb_dev.join("3-5:1.0");
            std::fs::create_dir_all(&iface_ir).unwrap();
            std::fs::create_dir_all(&iface_rgb).unwrap();
            std::fs::write(usb_dev.join("idVendor"), "3277\n").unwrap();
            std::fs::write(usb_dev.join("idProduct"), "0059\n").unwrap();
            std::fs::write(usb_dev.join("removable"), "fixed\n").unwrap();

            for (name, iface) in [("video2", &iface_ir), ("video0", &iface_rgb)] {
                let class = sys.join("class/video4linux").join(name);
                std::fs::create_dir_all(&class).unwrap();
                std::os::unix::fs::symlink(iface, class.join("device")).unwrap();
                std::fs::write(dev.join(name), b"").unwrap();
            }
            std::fs::create_dir_all(dev.join("v4l/by-id")).unwrap();
            std::os::unix::fs::symlink(
                "../../video2",
                dev.join("v4l/by-id/usb-ASUS_IR-video-index0"),
            )
            .unwrap();
            let v3 = iface_ir.join("video4linux/video3");
            std::fs::create_dir_all(&v3).unwrap();
            std::os::unix::fs::symlink(&iface_ir, v3.join("device")).unwrap();
        });

        // A regular file fd must be refused by verify_pinned_fd (not a char device).
        let regular_path = fixture.dev().join("video3-regular");
        let regular = std::fs::File::create(&regular_path).unwrap();
        let err = verify_metadata_node_fd(
            fixture.dev().join("video2").to_str().unwrap(),
            regular_path.to_str().unwrap(),
            regular.as_raw_fd(),
        )
        .expect_err("regular file fd must be rejected");
        assert!(err.contains("not a character device"), "{err}");

        // Real char device (/dev/null, 1:3) mapped in fixture sys/dev/char to
        // video3 on interface 3-5:1.2.
        let null_dev = std::fs::File::open("/dev/null").unwrap();
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `null_dev` is an open fd and `st` is valid writable storage for `libc::stat`.
        let fstat_rc = unsafe { libc::fstat(null_dev.as_raw_fd(), st.as_mut_ptr()) };
        assert_eq!(fstat_rc, 0);
        // SAFETY: fstat returned 0 and initialized `st`.
        let st = unsafe { st.assume_init() };
        let major = libc::major(st.st_rdev);
        let minor = libc::minor(st.st_rdev);
        let dev_char = fixture.sys().join("dev/char");
        std::fs::create_dir_all(&dev_char).unwrap();
        let v3 = fixture
            .sys()
            .join("devices/pci0000:00/0000:00:14.0/usb3/3-5/3-5:1.2/video4linux/video3");
        std::os::unix::fs::symlink(&v3, dev_char.join(format!("{major}:{minor}"))).unwrap();

        // Same USB interface (including through a by-id symlink!) succeeds.
        verify_metadata_node_fd(
            fixture
                .dev()
                .join("v4l/by-id/usb-ASUS_IR-video-index0")
                .to_str()
                .unwrap(),
            "/dev/null",
            null_dev.as_raw_fd(),
        )
        .expect("matching USB interface must pass");

        // Different USB interface (video0 is on 3-5:1.0 while fd is on 3-5:1.2) fails closed.
        let mismatch = verify_metadata_node_fd(
            fixture.dev().join("video0").to_str().unwrap(),
            "/dev/null",
            null_dev.as_raw_fd(),
        )
        .expect_err("swapped metadata node on another USB interface must fail closed");
        assert!(
            mismatch.contains("does not share a USB interface"),
            "{mismatch}"
        );
    }
}
