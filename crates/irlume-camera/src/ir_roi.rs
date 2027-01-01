// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Washout-only native-IR UVC 1.50 Face-AE Region-of-Interest (ROI) engine
//! (ADR-0048).
//!
//! Linux `>= 6.15` surfaces UVC 1.50 `CT_REGION_OF_INTEREST_CONTROL` (`CS = 0x14`)
//! through two V4L2 extended controls:
//! `V4L2_CID_UVC_REGION_OF_INTEREST_RECT` (`0x0098_1ae1`) and
//! `V4L2_CID_UVC_REGION_OF_INTEREST_AUTO` (`0x0098_1ae2`). All UAPI constants
//! and the 16-byte `#[repr(C)]` [`RoiRect`] layout are defined here explicitly
//! so builds against `< 6.15` kernel headers compile identically.

use crate::emitter_journal::{filing_key, synchronization_key};
use crate::uvc_descriptor::CameraIdentity;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// `V4L2_CID_UVC_REGION_OF_INTEREST_RECT` (`V4L2_CID_USER_UVC_BASE + 1`).
pub const V4L2_CID_UVC_REGION_OF_INTEREST_RECT: u32 = 0x0098_1ae1;
/// `V4L2_CID_UVC_REGION_OF_INTEREST_AUTO` (`V4L2_CID_USER_UVC_BASE + 2`).
pub const V4L2_CID_UVC_REGION_OF_INTEREST_AUTO: u32 = 0x0098_1ae2;
/// `V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE` (`1 << 0`).
pub const V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE: u32 = 1 << 0;

/// Linux `V4L2_CTRL_TYPE_RECT` (`0x0107`), 16-byte `struct v4l2_rect`.
const V4L2_CTRL_TYPE_RECT: u32 = 0x0107;
/// Linux `V4L2_CTRL_TYPE_BITMASK` (`8`).
const V4L2_CTRL_TYPE_BITMASK: u32 = 8;
/// `V4L2_CTRL_WHICH_CUR_VAL` (`0`).
const V4L2_CTRL_WHICH_CUR_VAL: u32 = 0;
/// `V4L2_CTRL_WHICH_DEF_VAL` (`0x0f00_0000`).
const V4L2_CTRL_WHICH_DEF_VAL: u32 = 0x0f00_0000;
/// `V4L2_CTRL_WHICH_MAX_VAL` (`0x0f03_0000`).
///
/// `V4L2_CTRL_WHICH_MIN_VAL` (`0x0f02_0000`) is intentionally NEVER queried or
/// gated on: shipping cameras such as ASUS `3277:0059` advertise `MIN == MAX`
/// on `ROI_RECT` (ADR-0048 §3).
const V4L2_CTRL_WHICH_MAX_VAL: u32 = 0x0f03_0000;

const MIN_MAX_RECT_SIDE: u32 = 32;
const SCHEMA_VERSION: u32 = 1;
/// Maximum failed or unreflected crash-recovery restore attempts before
/// treating the on-disk record as spent and stopping ROI writes on that camera.
pub(crate) const MAX_RESTORE_ATTEMPTS: u32 = 3;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// ABI-compatible Linux `struct v4l2_rect` (`left`, `top`, `width`, `height`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoiRect {
    /// Horizontal offset in sensor coordinates.
    pub left: i32,
    /// Vertical offset in sensor coordinates.
    pub top: i32,
    /// Width in sensor pixels.
    pub width: u32,
    /// Height in sensor pixels.
    pub height: u32,
}

const _: () = assert!(std::mem::size_of::<RoiRect>() == 16);
const _: () = assert!(std::mem::align_of::<RoiRect>() == 4);

/// Share-safe, non-PII outcome of one IR Face-AE ROI application attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoiApplyOutcome {
    /// ROI rect and auto-exposure mask were committed and confirmed by readback.
    Applied,
    /// Disabled via `IRLUME_IR_FACE_ROI=0`.
    Disabled,
    /// Camera, kernel (`< 6.15`), or USB descriptor topology does not support
    /// isolated single-stream IR Face-AE ROI.
    Unsupported,
    /// Request was declined without tripping a permanent breaker (for example
    /// invalid geometry, pre-write gate refusal, or camera already at target).
    Rejected,
    /// Another live `irlume` process holds this camera's ROI lock.
    Contended,
    /// Session circuit breaker tripped with a coarse share-safe label.
    CircuitBroken(&'static str),
}

/// Rollback valve: `IRLUME_IR_FACE_ROI=0` (or `ir_face_roi=0` in `settings.conf`)
/// disables native-IR Face-AE ROI (both proactive and reactive washout) without
/// affecting normal capture or PAD.
#[must_use]
pub fn ir_face_roi_enabled() -> bool {
    irlume_common::settings::ir_face_roi_enabled()
}

/// Rollback valve: `IRLUME_RGB_ROI_RESET=0` leaves UVC 1.50
/// `CT_REGION_OF_INTEREST_CONTROL` untouched on RGB sessions.
#[must_use]
pub(crate) fn rgb_roi_reset_enabled() -> bool {
    !matches!(std::env::var("IRLUME_RGB_ROI_RESET"), Ok(v) if v.trim() == "0")
}

fn roi_rect_wire_safe(rect: RoiRect) -> bool {
    if rect.left < 0 || rect.top < 0 || rect.width == 0 || rect.height == 0 {
        return false;
    }
    let right = i64::from(rect.left) + i64::from(rect.width);
    let bottom = i64::from(rect.top) + i64::from(rect.height);
    right - 1 <= i64::from(u16::MAX) && bottom - 1 <= i64::from(u16::MAX)
}

fn max_rect_is_valid(max_rect: RoiRect) -> bool {
    if max_rect.left < 0
        || max_rect.top < 0
        || max_rect.width < MIN_MAX_RECT_SIDE
        || max_rect.height < MIN_MAX_RECT_SIDE
    {
        return false;
    }
    let right = i64::from(max_rect.left) + i64::from(max_rect.width);
    let bottom = i64::from(max_rect.top) + i64::from(max_rect.height);
    right - 1 <= i64::from(u16::MAX) && bottom - 1 <= i64::from(u16::MAX)
}

/// Whether `rect` fits strictly inside `max_rect` and stays within UVC 1.50
/// unsigned 16-bit inclusive wire coordinates (`left >= max_rect.left`,
/// `top >= max_rect.top`, `width >= 1`, `height >= 1`,
/// `left + width <= max_rect.left + max_rect.width`,
/// `top + height <= max_rect.top + max_rect.height`, inclusive right/bottom
/// `<= 0xffff`).
#[must_use]
pub fn roi_rect_fits_bounds(rect: RoiRect, max_rect: RoiRect) -> bool {
    if max_rect.left < 0
        || max_rect.top < 0
        || max_rect.width == 0
        || max_rect.height == 0
        || rect.left < max_rect.left
        || rect.top < max_rect.top
        || rect.width == 0
        || rect.height == 0
    {
        return false;
    }
    let r_right = i64::from(rect.left) + i64::from(rect.width);
    let r_bottom = i64::from(rect.top) + i64::from(rect.height);
    let m_right = i64::from(max_rect.left) + i64::from(max_rect.width);
    let m_bottom = i64::from(max_rect.top) + i64::from(max_rect.height);
    r_right <= m_right
        && r_bottom <= m_bottom
        && r_right - 1 <= i64::from(u16::MAX)
        && r_bottom - 1 <= i64::from(u16::MAX)
}

fn clamp_even_axis(raw_pos: i64, raw_len: u32, min_pos: i64, max_len: u32) -> Option<(i32, u32)> {
    let max_end = min_pos.checked_add(i64::from(max_len))?;
    let mut len = raw_len.max(1);
    if len < max_len && len % 2 != 0 {
        len = len.saturating_add(1).min(max_len);
    }
    len = len.min(max_len).max(1);

    let mut pos = raw_pos & !1;
    if pos + i64::from(len) > max_end {
        pos = max_end - i64::from(len);
        let even = pos & !1;
        if even >= min_pos {
            pos = even;
        }
    }
    if pos < min_pos {
        // Prefer the smallest even origin >= min_pos when it still fits `len`
        // inside [min_pos, max_end]; fall back to `min_pos` only when no even
        // origin can fit `len` (for example min_pos=1, max_len=32, len=32).
        let min_even = if min_pos & 1 == 0 {
            min_pos
        } else {
            min_pos.saturating_add(1)
        };
        if min_even + i64::from(len) <= max_end {
            pos = min_even;
        } else {
            pos = min_pos;
        }
    }
    if pos + i64::from(len) > max_end {
        len = u32::try_from((max_end - pos).max(1)).ok()?;
    }
    let pos_i32 = i32::try_from(pos).ok()?;
    Some((pos_i32, len))
}

/// Map a normalized `[x0, y0, x1, y1]` IR face bounding box onto an even-aligned
/// inner-face skin ROI inside the camera's live post-`STREAMON` `max_rect`
/// (ADR-0048 §4).
#[must_use]
pub fn compute_inner_face_roi(norm_bbox: [f32; 4], max_rect: RoiRect) -> Option<RoiRect> {
    if !max_rect_is_valid(max_rect) {
        return None;
    }
    let [x0, y0, x1, y1] = norm_bbox;
    if !norm_bbox.iter().all(|v| v.is_finite())
        || x0 < 0.0
        || y0 < 0.0
        || x1 > 1.0
        || y1 > 1.0
        || x0 >= x1
        || y0 >= y1
    {
        return None;
    }

    // Inset 12.5% horizontally and 10% vertically to isolate the central
    // 75% x 80% forehead/cheeks skin core from dark NIR background corners.
    let dx = (x1 - x0) * 0.125;
    let dy = (y1 - y0) * 0.10;
    let ix0 = f64::from(x0 + dx);
    let ix1 = f64::from(x1 - dx);
    let iy0 = f64::from(y0 + dy);
    let iy1 = f64::from(y1 - dy);

    let ml = f64::from(max_rect.left);
    let mt = f64::from(max_rect.top);
    let mw = f64::from(max_rect.width);
    let mh = f64::from(max_rect.height);

    let raw_left = (ml + ix0 * mw).floor() as i64;
    let raw_top = (mt + iy0 * mh).floor() as i64;
    let raw_right = (ml + ix1 * mw).ceil() as i64;
    let raw_bottom = (mt + iy1 * mh).ceil() as i64;

    let mut width = u32::try_from((raw_right - raw_left).max(1)).ok()?;
    let mut height = u32::try_from((raw_bottom - raw_top).max(1)).ok()?;
    let cx = raw_left + (raw_right - raw_left) / 2;
    let cy = raw_top + (raw_bottom - raw_top) / 2;

    let min_w = MIN_MAX_RECT_SIDE
        .max(max_rect.width.saturating_mul(8) / 100)
        .min(max_rect.width);
    let min_h = MIN_MAX_RECT_SIDE
        .max(max_rect.height.saturating_mul(8) / 100)
        .min(max_rect.height);

    let left_start = if width < min_w {
        width = min_w;
        cx - i64::from(width / 2)
    } else {
        raw_left
    };
    let top_start = if height < min_h {
        height = min_h;
        cy - i64::from(height / 2)
    } else {
        raw_top
    };

    let (left, width) =
        clamp_even_axis(left_start, width, i64::from(max_rect.left), max_rect.width)?;
    let (top, height) =
        clamp_even_axis(top_start, height, i64::from(max_rect.top), max_rect.height)?;
    let rect = RoiRect {
        left,
        top,
        width,
        height,
    };
    roi_rect_fits_bounds(rect, max_rect).then_some(rect)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoiPair {
    rect: RoiRect,
    auto: u32,
}

impl RoiPair {
    fn matches_masked(self, other: Self, max_auto: u32) -> bool {
        self.rect == other.rect && (self.auto & max_auto) == (other.auto & max_auto)
    }
}

trait RoiTransport {
    fn query_ext_ctrl(&self, id: u32) -> std::io::Result<v4l::v4l_sys::v4l2_query_ext_ctrl>;
    fn get_ext_pair(&self, which: u32) -> std::io::Result<RoiPair>;
    fn set_ext_pair(&self, pair: RoiPair) -> std::io::Result<()>;
}

struct FdRoiTransport {
    fd: std::os::fd::RawFd,
}

impl RoiTransport for FdRoiTransport {
    fn query_ext_ctrl(&self, id: u32) -> std::io::Result<v4l::v4l_sys::v4l2_query_ext_ctrl> {
        // SAFETY: `v4l2_query_ext_ctrl` contains only integer scalars/arrays
        // and Linux V4L2 requires reserved fields to be zeroed.
        let mut query: v4l::v4l_sys::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
        query.id = id;
        // SAFETY: `self.fd` stays open for the lifetime of `IrSession` and
        // `query` points to the exact initialized struct filled by the ioctl.
        unsafe {
            v4l::v4l2::ioctl(
                self.fd,
                v4l::v4l2::vidioc::VIDIOC_QUERY_EXT_CTRL,
                std::ptr::from_mut(&mut query).cast(),
            )?;
        }
        Ok(query)
    }

    fn get_ext_pair(&self, which: u32) -> std::io::Result<RoiPair> {
        let mut rect = RoiRect {
            left: 0,
            top: 0,
            width: 0,
            height: 0,
        };
        // SAFETY: `v4l2_ext_control` and `v4l2_ext_controls` are C POD structs
        // whose reserved fields must be zeroed per the V4L2 ioctl contract.
        let mut ctrls: [v4l::v4l_sys::v4l2_ext_control; 2] = unsafe { std::mem::zeroed() };
        ctrls[0].id = V4L2_CID_UVC_REGION_OF_INTEREST_RECT;
        ctrls[0].size = std::mem::size_of::<RoiRect>() as u32;
        ctrls[0].__bindgen_anon_1.ptr = std::ptr::from_mut(&mut rect).cast();
        ctrls[1].id = V4L2_CID_UVC_REGION_OF_INTEREST_AUTO;
        ctrls[1].size = 0;

        // SAFETY: see above; all fields initialized before passing to ioctl.
        let mut ext: v4l::v4l_sys::v4l2_ext_controls = unsafe { std::mem::zeroed() };
        ext.__bindgen_anon_1.which = which;
        ext.count = 2;
        ext.controls = ctrls.as_mut_ptr();

        // SAFETY: `self.fd` is live for this call, `ctrls` has length 2, and
        // `rect` lives across the ioctl so `ctrls[0].ptr` remains valid.
        unsafe {
            v4l::v4l2::ioctl(
                self.fd,
                v4l::v4l2::vidioc::VIDIOC_G_EXT_CTRLS,
                std::ptr::from_mut(&mut ext).cast(),
            )?;
            // Copy `value` by value from the packed union without forming a ref.
            let auto = ctrls[1].__bindgen_anon_1.value as u32;
            Ok(RoiPair { rect, auto })
        }
    }

    fn set_ext_pair(&self, pair: RoiPair) -> std::io::Result<()> {
        let mut rect = pair.rect;
        // SAFETY: C POD structs zeroed per the V4L2 ioctl contract.
        let mut ctrls: [v4l::v4l_sys::v4l2_ext_control; 2] = unsafe { std::mem::zeroed() };
        ctrls[0].id = V4L2_CID_UVC_REGION_OF_INTEREST_RECT;
        ctrls[0].size = std::mem::size_of::<RoiRect>() as u32;
        ctrls[0].__bindgen_anon_1.ptr = std::ptr::from_mut(&mut rect).cast();
        ctrls[1].id = V4L2_CID_UVC_REGION_OF_INTEREST_AUTO;
        ctrls[1].size = 0;
        ctrls[1].__bindgen_anon_1.value = pair.auto as i32;

        // SAFETY: see above.
        let mut ext: v4l::v4l_sys::v4l2_ext_controls = unsafe { std::mem::zeroed() };
        ext.__bindgen_anon_1.which = V4L2_CTRL_WHICH_CUR_VAL;
        ext.count = 2;
        ext.controls = ctrls.as_mut_ptr();

        // SAFETY: `self.fd` is live for this call, `ctrls` has length 2, and
        // `rect` stays pinned on the stack across `VIDIOC_S_EXT_CTRLS`.
        unsafe {
            v4l::v4l2::ioctl(
                self.fd,
                v4l::v4l2::vidioc::VIDIOC_S_EXT_CTRLS,
                std::ptr::from_mut(&mut ext).cast(),
            )
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RoiWriteState {
    Prepared,
    Applied,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RoiWriteRecord {
    schema_version: u32,
    descriptor_sha256: String,
    usb_id: String,
    interface_number: u8,
    state: RoiWriteState,
    applied_rect: RoiRect,
    applied_auto: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_applied_rect: Option<RoiRect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_applied_auto: Option<u32>,
    displaced_rect: RoiRect,
    displaced_auto: u32,
    #[serde(default)]
    restore_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serial: Option<String>,
    usb_devpath: String,
}

impl RoiWriteRecord {
    fn previous_applied(&self) -> Option<RoiPair> {
        match (self.previous_applied_rect, self.previous_applied_auto) {
            (Some(rect), Some(auto)) => Some(RoiPair { rect, auto }),
            _ => None,
        }
    }

    /// Return the camera-held ROI pair attributable to this record when `cur`
    /// still reflects an un-restored write from this operation (either a
    /// confirmed `Applied` write, an interrupted `Prepared` write whose SET
    /// reached the camera before `Applied` was published, or Write #1's
    /// confirmed pair when Write #2 crashed before its SET ran).
    ///
    /// Returns `None` when `cur` already equals `displaced` (for example a
    /// Write #1 `Prepared` record whose SET never ran) or when the camera
    /// reset / another tool moved ROI.
    fn attributable_pair(&self, cur: RoiPair, max_auto: u32) -> Option<RoiPair> {
        let displaced = RoiPair {
            rect: self.displaced_rect,
            auto: self.displaced_auto,
        };
        if cur.matches_masked(displaced, max_auto) {
            return None;
        }
        let applied = RoiPair {
            rect: self.applied_rect,
            auto: self.applied_auto,
        };
        if cur.matches_masked(applied, max_auto) {
            return Some(applied);
        }
        if self.state == RoiWriteState::Prepared {
            if let Some(prev) = self.previous_applied() {
                if cur.matches_masked(prev, max_auto) {
                    return Some(prev);
                }
            }
        }
        None
    }
}

enum LockAcquire {
    Acquired(RoiStoreSlot),
    Contended,
    Unavailable,
}

struct RoiStoreSlot {
    _lock: std::fs::File,
    record_path: PathBuf,
    descriptor_sha256: String,
    usb_id: String,
    interface_number: u8,
    serial: Option<String>,
    usb_devpath: String,
    restore_attempts: u32,
}

impl RoiStoreSlot {
    fn acquire(store_dir: &Path, id: &CameraIdentity) -> LockAcquire {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::io::AsRawFd as _;

        if std::fs::create_dir_all(store_dir).is_err() {
            return LockAcquire::Unavailable;
        }
        let _ = irlume_common::restrict(store_dir, 0o700);

        let lock_key = synchronization_key(id);
        let record_key = filing_key(id);
        let lock_path = store_dir.join(format!("{lock_key}.lock"));
        let record_path = store_dir.join(format!("{record_key}.json"));

        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(_) => return LockAcquire::Unavailable,
        };
        // SAFETY: `file` owns this open fd and stays alive inside `RoiStoreSlot`.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                LockAcquire::Contended
            } else {
                LockAcquire::Unavailable
            };
        }
        LockAcquire::Acquired(Self {
            _lock: file,
            record_path,
            descriptor_sha256: id.descriptor_fingerprint(),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
            restore_attempts: 0,
        })
    }

    fn read_existing(&self) -> Result<Option<RoiWriteRecord>, &'static str> {
        let body = match std::fs::read_to_string(&self.record_path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("store_unreadable"),
        };
        let rec: RoiWriteRecord = serde_json::from_str(&body).map_err(|_| "store_corrupt")?;
        if rec.previous_applied_rect.is_some() != rec.previous_applied_auto.is_some() {
            return Err("store_corrupt");
        }
        let displaced = RoiPair {
            rect: rec.displaced_rect,
            auto: rec.displaced_auto,
        };
        let applied = RoiPair {
            rect: rec.applied_rect,
            auto: rec.applied_auto,
        };
        let prev_equals_displaced = rec.previous_applied().is_some_and(|prev| prev == displaced);
        // Write #2 is allowed to target the original displaced pair while Write #1
        // is still armed (`previous_applied.is_some()`). Reject `applied == displaced`
        // only when no earlier distinct applied pair is being transitioned away from.
        let invalid_applied_equals_displaced = applied == displaced
            && !(rec.state == RoiWriteState::Prepared && rec.previous_applied().is_some());
        if rec.schema_version != SCHEMA_VERSION
            || rec.descriptor_sha256 != self.descriptor_sha256
            || rec.usb_id != self.usb_id
            || rec.interface_number != self.interface_number
            || rec.serial != self.serial
            || rec.usb_devpath != self.usb_devpath
            || invalid_applied_equals_displaced
            || prev_equals_displaced
        {
            return Err("store_conflict");
        }
        Ok(Some(rec))
    }

    fn publish(
        &self,
        state: RoiWriteState,
        applied: RoiPair,
        displaced: RoiPair,
        previous_applied: Option<RoiPair>,
    ) -> bool {
        let record = RoiWriteRecord {
            schema_version: SCHEMA_VERSION,
            descriptor_sha256: self.descriptor_sha256.clone(),
            usb_id: self.usb_id.clone(),
            interface_number: self.interface_number,
            state,
            applied_rect: applied.rect,
            applied_auto: applied.auto,
            previous_applied_rect: previous_applied.map(|p| p.rect),
            previous_applied_auto: previous_applied.map(|p| p.auto),
            displaced_rect: displaced.rect,
            displaced_auto: displaced.auto,
            restore_attempts: self.restore_attempts,
            serial: self.serial.clone(),
            usb_devpath: self.usb_devpath.clone(),
        };
        let Ok(payload) = serde_json::to_vec(&record) else {
            return false;
        };
        let Some(parent) = self.record_path.parent() else {
            return false;
        };
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".ir-roi-tmp-{}-{seq}.json", std::process::id()));
        Self::write_and_rename_temp(&tmp, &self.record_path, &payload)
    }

    fn write_and_rename_temp(tmp: &Path, record_path: &Path, payload: &[u8]) -> bool {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let open_tmp = || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(tmp)
        };
        let mut file = match open_tmp() {
            // A crashed prior process with the same recycled PID and sequence
            // number can leave an unrenamed temp file behind; remove and retry.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::fs::remove_file(tmp).is_err() {
                    return false;
                }
                match open_tmp() {
                    Ok(f) => f,
                    Err(_) => return false,
                }
            }
            Ok(f) => f,
            Err(_) => return false,
        };
        if file.write_all(payload).is_err() {
            let _ = std::fs::remove_file(tmp);
            return false;
        }
        drop(file);
        if std::fs::rename(tmp, record_path).is_err() {
            let _ = std::fs::remove_file(tmp);
            return false;
        }
        true
    }

    fn remove_record(&self) {
        let _ = std::fs::remove_file(&self.record_path);
    }
}

fn auto_query_accepts_ae(query: &v4l::v4l_sys::v4l2_query_ext_ctrl) -> bool {
    use v4l::v4l_sys as raw;

    let bad_flags = raw::V4L2_CTRL_FLAG_DISABLED
        | raw::V4L2_CTRL_FLAG_READ_ONLY
        | raw::V4L2_CTRL_FLAG_INACTIVE
        | raw::V4L2_CTRL_FLAG_GRABBED;
    query.id == V4L2_CID_UVC_REGION_OF_INTEREST_AUTO
        && query.type_ == V4L2_CTRL_TYPE_BITMASK
        && (query.flags & bad_flags) == 0
        && ((query.maximum as u64) & u64::from(V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE)) != 0
}

fn auto_query_accepts_rgb_roi(query: &v4l::v4l_sys::v4l2_query_ext_ctrl) -> bool {
    use v4l::v4l_sys as raw;

    let bad_flags = raw::V4L2_CTRL_FLAG_DISABLED
        | raw::V4L2_CTRL_FLAG_READ_ONLY
        | raw::V4L2_CTRL_FLAG_INACTIVE
        | raw::V4L2_CTRL_FLAG_GRABBED;
    query.id == V4L2_CID_UVC_REGION_OF_INTEREST_AUTO
        && query.type_ == V4L2_CTRL_TYPE_BITMASK
        && (query.flags & bad_flags) == 0
        && ((query.maximum as u64) & 0xFFFF) != 0
}

fn rect_query_accepts_payload(query: &v4l::v4l_sys::v4l2_query_ext_ctrl) -> bool {
    use v4l::v4l_sys as raw;

    let bad_flags = raw::V4L2_CTRL_FLAG_DISABLED
        | raw::V4L2_CTRL_FLAG_READ_ONLY
        | raw::V4L2_CTRL_FLAG_INACTIVE
        | raw::V4L2_CTRL_FLAG_GRABBED;
    query.id == V4L2_CID_UVC_REGION_OF_INTEREST_RECT
        && query.type_ == V4L2_CTRL_TYPE_RECT
        && (query.flags & raw::V4L2_CTRL_FLAG_HAS_PAYLOAD) != 0
        && (query.flags & bad_flags) == 0
        && query.elem_size == std::mem::size_of::<RoiRect>() as u32
        && query.elems == 1
}

#[derive(Clone, Copy, Debug)]
struct ProbedCaps {
    max_rect: RoiRect,
    query_max_auto: u32,
    max_auto: u32,
    def: RoiPair,
    displaced: RoiPair,
}

/// Write a restore target back to the camera without ever sending a
/// wire-unsafe (`width == 0`, `height == 0`, or out-of-`u16`) ROI rectangle.
///
/// Falls back to a wire-safe live `DEF_VAL` (masked with `max_auto`) when
/// `displaced.rect` is wire-unsafe or when writing `displaced` returns
/// `-ERANGE` or `-EINVAL`. Never issues `set_ext_pair(def_pair)` when
/// `!roi_rect_wire_safe(def_pair.rect)`.
fn write_restore_pair(
    transport: &dyn RoiTransport,
    displaced: RoiPair,
    cached_def: RoiPair,
    max_auto: u32,
) -> std::io::Result<RoiPair> {
    let try_def_fallback = || -> std::io::Result<RoiPair> {
        let raw_def = transport
            .get_ext_pair(V4L2_CTRL_WHICH_DEF_VAL)
            .unwrap_or(cached_def);
        let def_pair = RoiPair {
            rect: raw_def.rect,
            auto: raw_def.auto & max_auto,
        };
        if !roi_rect_wire_safe(def_pair.rect) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        transport.set_ext_pair(def_pair)?;
        Ok(def_pair)
    };

    let displaced = RoiPair {
        rect: displaced.rect,
        auto: displaced.auto & max_auto,
    };
    if !roi_rect_wire_safe(displaced.rect) {
        return try_def_fallback();
    }
    match transport.set_ext_pair(displaced) {
        Ok(()) => Ok(displaced),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ERANGE) | Some(libc::EINVAL)) => {
            try_def_fallback()
        }
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy, Debug)]
struct ArmedRoi {
    applied: RoiPair,
    displaced: RoiPair,
    max_auto: u32,
    def: RoiPair,
    /// `true` when armed by reclaiming an on-disk post-crash record rather than
    /// by a write issued during this live session.
    reclaimed: bool,
}

enum ProbeState {
    Unprobed,
    Ready(ProbedCaps),
    Unsupported,
    Broken(&'static str),
}

struct RoiSessionCore {
    endpoint: String,
    probe: ProbeState,
    store: Option<RoiStoreSlot>,
    armed: Option<ArmedRoi>,
    producer: Option<crate::capture_shutdown::Producer>,
}

impl RoiSessionCore {
    fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            probe: ProbeState::Unprobed,
            store: None,
            armed: None,
            producer: None,
        }
    }

    fn set_producer(&mut self, producer: crate::capture_shutdown::Producer) {
        self.producer = Some(producer);
    }

    fn ensure_probed(
        &mut self,
        transport: &dyn RoiTransport,
        store_dir: &Path,
        identity: Option<&CameraIdentity>,
        single_stream_override: Option<bool>,
    ) -> Result<ProbedCaps, RoiApplyOutcome> {
        match self.probe {
            ProbeState::Ready(caps) => return Ok(caps),
            ProbeState::Unsupported => return Err(RoiApplyOutcome::Unsupported),
            ProbeState::Broken(reason) => return Err(RoiApplyOutcome::CircuitBroken(reason)),
            ProbeState::Unprobed => {}
        }

        // Terminal-sharing guard (ADR-0048 §2): require single streaming
        // interface on this VideoControl function.
        let single_vs = single_stream_override.unwrap_or_else(|| {
            identity.is_some_and(CameraIdentity::has_single_streaming_interface)
        });
        if !single_vs {
            self.probe = ProbeState::Unsupported;
            return Err(RoiApplyOutcome::Unsupported);
        }

        // Probe ROI_AUTO FIRST (NexiGo RGB marks ROI_AUTO DISABLED and returns
        // -EIO on ROI_RECT GET_CUR).
        let auto_q = match transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_AUTO) {
            Ok(q) => q,
            Err(_) => {
                self.probe = ProbeState::Unsupported;
                return Err(RoiApplyOutcome::Unsupported);
            }
        };
        if !auto_query_accepts_ae(&auto_q) {
            self.probe = ProbeState::Unsupported;
            return Err(RoiApplyOutcome::Unsupported);
        }

        let rect_q = match transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_RECT) {
            Ok(q) => q,
            Err(_) => {
                self.probe = ProbeState::Unsupported;
                return Err(RoiApplyOutcome::Unsupported);
            }
        };
        if !rect_query_accepts_payload(&rect_q) {
            self.probe = ProbeState::Unsupported;
            return Err(RoiApplyOutcome::Unsupported);
        }

        // Acquire per-camera non-blocking flock BEFORE reading MAX/DEF/CUR so
        // we never observe mid-transition state while another process owns ROI.
        // Require a crash-recovery store slot whenever a camera identity is
        // present so we never mutate camera ROI without crash-recovery state.
        let mut acquired_slot: Option<RoiStoreSlot> = None;
        if let Some(id) = identity {
            match RoiStoreSlot::acquire(store_dir, id) {
                LockAcquire::Contended => {
                    return Err(RoiApplyOutcome::Contended);
                }
                LockAcquire::Unavailable => {
                    self.probe = ProbeState::Broken("store_unavailable");
                    irlume_common::dlog!(
                        "{}: roi_circuit_breaker=store_unavailable (skipping ROI without crash recovery lock)",
                        self.endpoint
                    );
                    return Err(RoiApplyOutcome::CircuitBroken("store_unavailable"));
                }
                LockAcquire::Acquired(slot) => {
                    acquired_slot = Some(slot);
                }
            }
        }

        // Query MAX_VAL, DEF_VAL, CUR_VAL via atomic count=2 transactions.
        // Explicitly NEVER query V4L2_CTRL_WHICH_MIN_VAL.
        let max_pair = match transport.get_ext_pair(V4L2_CTRL_WHICH_MAX_VAL) {
            Ok(p) => p,
            Err(_) => {
                self.probe = ProbeState::Broken("eio");
                return Err(RoiApplyOutcome::CircuitBroken("eio"));
            }
        };
        let query_max_auto = ((auto_q.maximum as u64) & 0xFFFF) as u32;
        let max_auto = (max_pair.auto & 0xFFFF) & query_max_auto;
        if (max_auto & V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE) == 0
            || !max_rect_is_valid(max_pair.rect)
        {
            self.probe = ProbeState::Unsupported;
            return Err(RoiApplyOutcome::Unsupported);
        }
        let def_pair = match transport.get_ext_pair(V4L2_CTRL_WHICH_DEF_VAL) {
            Ok(p) => RoiPair {
                rect: p.rect,
                auto: p.auto & max_auto,
            },
            Err(_) => {
                self.probe = ProbeState::Broken("eio");
                return Err(RoiApplyOutcome::CircuitBroken("eio"));
            }
        };
        let cur_pair = match transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL) {
            Ok(p) => p,
            Err(_) => {
                self.probe = ProbeState::Broken("eio");
                return Err(RoiApplyOutcome::CircuitBroken("eio"));
            }
        };

        // Inspect any post-crash record (both `Applied` and interrupted
        // `Prepared`) under the held lock before choosing `displaced`.
        let mut displaced = RoiPair {
            rect: cur_pair.rect,
            auto: cur_pair.auto & max_auto,
        };
        if let Some(mut slot) = acquired_slot {
            match slot.read_existing() {
                Ok(Some(rec)) => {
                    if rec.restore_attempts >= MAX_RESTORE_ATTEMPTS {
                        irlume_common::dlog!(
                            "{}: roi_circuit_breaker=spent_record (restore_attempts={})",
                            self.endpoint,
                            rec.restore_attempts
                        );
                        self.store = Some(slot);
                        self.probe = ProbeState::Broken("spent_record");
                        return Err(RoiApplyOutcome::CircuitBroken("spent_record"));
                    }
                    if let Some(matched_applied) = rec.attributable_pair(cur_pair, max_auto) {
                        // Reclaim crash leftover: keep original pre-crash
                        // displaced value and arm restore immediately.
                        let rec_displaced = RoiPair {
                            rect: rec.displaced_rect,
                            auto: rec.displaced_auto & max_auto,
                        };
                        slot.restore_attempts = rec.restore_attempts;
                        displaced = rec_displaced;
                        self.armed = Some(ArmedRoi {
                            applied: matched_applied,
                            displaced: rec_displaced,
                            max_auto,
                            def: def_pair,
                            reclaimed: true,
                        });
                    } else {
                        // Interrupted Write #1 Prepared whose SET never ran,
                        // camera reset on reboot/replug, or another tool moved
                        // ROI: clean up stale record with zero writes.
                        slot.remove_record();
                    }
                    self.store = Some(slot);
                }
                Ok(None) => {
                    self.store = Some(slot);
                }
                Err(reason) => {
                    irlume_common::dlog!("{}: roi_circuit_breaker={reason}", self.endpoint);
                    self.store = Some(slot);
                    self.probe = ProbeState::Broken(reason);
                    return Err(RoiApplyOutcome::CircuitBroken(reason));
                }
            }
        }

        let caps = ProbedCaps {
            max_rect: max_pair.rect,
            query_max_auto,
            max_auto,
            def: def_pair,
            displaced,
        };
        self.probe = ProbeState::Ready(caps);
        Ok(caps)
    }

    fn revert_prepared_record(&self) {
        if let Some(slot) = self.store.as_ref() {
            if let Some(armed) = self.armed {
                if !slot.publish(RoiWriteState::Applied, armed.applied, armed.displaced, None) {
                    irlume_common::dlog!(
                        "{}: failed to restore prior Applied crash record after aborted ROI write",
                        self.endpoint
                    );
                }
            } else {
                slot.remove_record();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_with(
        &mut self,
        norm_bbox: [f32; 4],
        transport: &dyn RoiTransport,
        store_dir: &Path,
        identity: Option<&CameraIdentity>,
        single_stream_override: Option<bool>,
        mut write_gate: impl FnMut() -> bool,
        restore_fd_ok: impl FnOnce() -> bool,
    ) -> RoiApplyOutcome {
        if !ir_face_roi_enabled() {
            return RoiApplyOutcome::Disabled;
        }
        if !write_gate() {
            return RoiApplyOutcome::Rejected;
        }
        let mut caps =
            match self.ensure_probed(transport, store_dir, identity, single_stream_override) {
                Ok(caps) => caps,
                Err(outcome) => return outcome,
            };

        let Some(mut target_rect) = compute_inner_face_roi(norm_bbox, caps.max_rect) else {
            return RoiApplyOutcome::Rejected;
        };
        if !roi_rect_fits_bounds(target_rect, caps.max_rect) {
            return RoiApplyOutcome::Rejected;
        }
        let mut target_pair = RoiPair {
            rect: target_rect,
            auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
        };

        // Never adopt another writer's already-matching ROI state (#426).
        if self.armed.is_none() && caps.displaced.matches_masked(target_pair, caps.max_auto) {
            return RoiApplyOutcome::Rejected;
        }

        // Two-phase record: write `Prepared` before `VIDIOC_S_EXT_CTRLS`,
        // preserving any prior confirmed Write #1 pair so a crash before
        // Write #2's SET can still reclaim Write #1 cleanly.
        let prior_applied = self.armed.map(|armed| armed.applied);
        if let Some(slot) = self.store.as_ref() {
            if !slot.publish(
                RoiWriteState::Prepared,
                target_pair,
                caps.displaced,
                prior_applied,
            ) {
                self.probe = ProbeState::Broken("store_write_failed");
                irlume_common::dlog!("{}: roi_circuit_breaker=store_write_failed", self.endpoint);
                return RoiApplyOutcome::CircuitBroken("store_write_failed");
            }
        }

        if !write_gate() {
            self.revert_prepared_record();
            return RoiApplyOutcome::Rejected;
        }

        let mut set_res = transport.set_ext_pair(target_pair);
        if let Err(ref err) = set_res {
            if err.raw_os_error() == Some(libc::ERANGE) {
                // One live MAX_VAL refresh and retry on -ERANGE.
                match transport.get_ext_pair(V4L2_CTRL_WHICH_MAX_VAL) {
                    Ok(refreshed)
                        if (((refreshed.auto & 0xFFFF) & caps.query_max_auto)
                            & V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE)
                            != 0
                            && max_rect_is_valid(refreshed.rect) =>
                    {
                        let refreshed_max_auto = (refreshed.auto & 0xFFFF) & caps.query_max_auto;
                        caps.max_rect = refreshed.rect;
                        caps.max_auto = refreshed_max_auto;
                        caps.displaced.auto &= refreshed_max_auto;
                        caps.def.auto &= refreshed_max_auto;
                        if let Some(armed) = self.armed.as_mut() {
                            armed.max_auto = refreshed_max_auto;
                            armed.displaced.auto &= refreshed_max_auto;
                            armed.def.auto &= refreshed_max_auto;
                        }
                        self.probe = ProbeState::Ready(caps);
                        if let Some(recomputed) = compute_inner_face_roi(norm_bbox, caps.max_rect) {
                            if roi_rect_fits_bounds(recomputed, caps.max_rect) {
                                target_rect = recomputed;
                                target_pair = RoiPair {
                                    rect: target_rect,
                                    auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
                                };
                                // Re-check #426 non-adoption against the refreshed target.
                                if self.armed.is_none()
                                    && caps.displaced.matches_masked(target_pair, caps.max_auto)
                                {
                                    self.revert_prepared_record();
                                    return RoiApplyOutcome::Rejected;
                                }
                                if let Some(slot) = self.store.as_ref() {
                                    if !slot.publish(
                                        RoiWriteState::Prepared,
                                        target_pair,
                                        caps.displaced,
                                        prior_applied,
                                    ) {
                                        self.revert_prepared_record();
                                        self.probe = ProbeState::Broken("store_write_failed");
                                        irlume_common::dlog!(
                                            "{}: roi_circuit_breaker=store_write_failed",
                                            self.endpoint
                                        );
                                        return RoiApplyOutcome::CircuitBroken(
                                            "store_write_failed",
                                        );
                                    }
                                }
                                if !write_gate() {
                                    self.revert_prepared_record();
                                    return RoiApplyOutcome::Rejected;
                                }
                                set_res = transport.set_ext_pair(target_pair);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Err(err) = set_res {
            let label = if err.raw_os_error() == Some(libc::ERANGE) {
                "erange"
            } else {
                "eio"
            };
            self.revert_prepared_record();
            self.probe = ProbeState::Broken(label);
            irlume_common::dlog!("{}: roi_circuit_breaker={label}", self.endpoint);
            return RoiApplyOutcome::CircuitBroken(label);
        }

        // Immediate readback confirmation; mismatch or unreadable CUR triggers
        // best-effort undo and keeps an accurate record if undo is unconfirmed.
        let readback = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL);
        let readback_cur = readback.ok();
        let confirmed =
            readback_cur.is_some_and(|cur| cur.matches_masked(target_pair, caps.max_auto));
        if confirmed {
            if target_pair.matches_masked(caps.displaced, caps.max_auto) {
                // Write #2 moved hardware back to the original displaced ROI:
                // nothing remains to restore on Drop or crash recovery.
                self.armed = None;
                if let Some(slot) = self.store.as_ref() {
                    slot.remove_record();
                }
                irlume_common::dlog!("{}: roi_applied (returned to displaced)", self.endpoint);
                return RoiApplyOutcome::Applied;
            }
            self.armed = Some(ArmedRoi {
                applied: target_pair,
                displaced: caps.displaced,
                max_auto: caps.max_auto,
                def: caps.def,
                reclaimed: false,
            });
            if let Some(slot) = self.store.as_ref() {
                if !slot.publish(RoiWriteState::Applied, target_pair, caps.displaced, None) {
                    // Keep `self.armed` so in-memory Drop still restores this
                    // write, but trip the breaker so Write #2 will not run.
                    self.probe = ProbeState::Broken("store_write_failed");
                    irlume_common::dlog!(
                        "{}: roi_circuit_breaker=store_write_failed (applied write kept in memory for RAII restore)",
                        self.endpoint
                    );
                }
            }
            irlume_common::dlog!("{}: roi_applied", self.endpoint);
            RoiApplyOutcome::Applied
        } else {
            // If readback already stayed at `caps.displaced` (for example a
            // firmware-ignored write on zero-initialized `CUR`), do not issue a
            // redundant undo write that could mutate hardware by falling back
            // to `DEF`. Otherwise undo best-effort to displaced (wire-safe DEF
            // fallback when displaced is wire-unsafe or rejected with
            // -ERANGE/-EINVAL) and require post-undo readback to match the
            // actual undo target.
            let mut undone =
                readback_cur.is_some_and(|cur| cur.matches_masked(caps.displaced, caps.max_auto));
            let mut post_undo_cur: Option<RoiPair> = None;
            if !undone && restore_fd_ok() {
                if let Ok(undo_target) =
                    write_restore_pair(transport, caps.displaced, caps.def, caps.max_auto)
                {
                    post_undo_cur = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL).ok();
                    if post_undo_cur
                        .is_some_and(|post| post.matches_masked(undo_target, caps.max_auto))
                    {
                        undone = true;
                    }
                }
            }
            if undone {
                self.armed = None;
                if let Some(slot) = self.store.as_ref() {
                    slot.remove_record();
                }
            } else {
                // `set_ext_pair(target_pair)` returned Ok(()) and undo did not
                // confirm returning to `undo_target`. Track whatever state the
                // camera actually holds (post-undo CUR, else readback CUR, else
                // target_pair) so Drop / crash recovery restores `caps.displaced`
                // cleanly instead of deleting the record or reverting to stale P1.
                let stuck = post_undo_cur.or(readback_cur).unwrap_or(target_pair);
                if stuck.matches_masked(caps.displaced, caps.max_auto) {
                    self.armed = None;
                    if let Some(slot) = self.store.as_ref() {
                        slot.remove_record();
                    }
                } else {
                    self.armed = Some(ArmedRoi {
                        applied: stuck,
                        displaced: caps.displaced,
                        max_auto: caps.max_auto,
                        def: caps.def,
                        reclaimed: false,
                    });
                    if let Some(slot) = self.store.as_ref() {
                        if !slot.publish(RoiWriteState::Applied, stuck, caps.displaced, None) {
                            irlume_common::dlog!(
                                "{}: failed to persist stuck ROI crash record after unconfirmed undo",
                                self.endpoint
                            );
                        }
                    }
                }
            }
            self.probe = ProbeState::Broken("readback_mismatch");
            irlume_common::dlog!("{}: roi_circuit_breaker=readback_mismatch", self.endpoint);
            RoiApplyOutcome::CircuitBroken("readback_mismatch")
        }
    }

    fn has_any_json_record(store_dir: &Path) -> bool {
        let Ok(entries) = std::fs::read_dir(store_dir) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            !name.starts_with('.') && name.ends_with(".json")
        })
    }

    /// Opportunistically reclaim an orphaned crash record before `STREAMON`
    /// so even a subsequent non-washout session (or a rollback session with
    /// `IRLUME_IR_FACE_ROI=0`) recovers from `SIGKILL`.
    ///
    /// On the healthy path (no `*.json` files in `store_dir`), this returns
    /// after a single directory scan with zero USB descriptor reads, zero
    /// V4L2 ioctls, and zero `flock` calls.
    #[allow(clippy::too_many_arguments)]
    fn reclaim_orphaned_on_open_with(
        &mut self,
        transport: &dyn RoiTransport,
        store_dir: &Path,
        identity: Option<&CameraIdentity>,
        single_stream_override: Option<bool>,
        mut write_gate: impl FnMut() -> bool,
        restore_fd_ok: impl FnOnce() -> bool,
    ) -> bool {
        if !Self::has_any_json_record(store_dir) {
            return false;
        }
        let Some(id) = identity else {
            return false;
        };
        let key = filing_key(id);
        if !store_dir.join(format!("{key}.json")).exists() {
            return false;
        }
        let single_vs =
            single_stream_override.unwrap_or_else(|| id.has_single_streaming_interface());
        if !single_vs || !write_gate() {
            return false;
        }
        let LockAcquire::Acquired(mut slot) = RoiStoreSlot::acquire(store_dir, id) else {
            return false;
        };
        let rec = match slot.read_existing() {
            Ok(Some(rec)) => rec,
            Ok(None) => return false,
            Err(reason) => {
                irlume_common::dlog!("{}: roi_circuit_breaker={reason}", self.endpoint);
                self.probe = ProbeState::Broken(reason);
                return false;
            }
        };
        if rec.restore_attempts >= MAX_RESTORE_ATTEMPTS {
            irlume_common::dlog!(
                "{}: roi_circuit_breaker=spent_record (restore_attempts={})",
                self.endpoint,
                rec.restore_attempts
            );
            self.probe = ProbeState::Broken("spent_record");
            return false;
        }
        let Ok(auto_q) = transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_AUTO) else {
            return false;
        };
        if !auto_query_accepts_ae(&auto_q) {
            return false;
        }
        let Ok(rect_q) = transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_RECT) else {
            return false;
        };
        if !rect_query_accepts_payload(&rect_q) {
            return false;
        }
        let Ok(max_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_MAX_VAL) else {
            return false;
        };
        let query_max_auto = ((auto_q.maximum as u64) & 0xFFFF) as u32;
        let max_auto = (max_pair.auto & 0xFFFF) & query_max_auto;
        if (max_auto & V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE) == 0
            || !max_rect_is_valid(max_pair.rect)
        {
            return false;
        }
        let Ok(raw_def_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_DEF_VAL) else {
            return false;
        };
        let def_pair = RoiPair {
            rect: raw_def_pair.rect,
            auto: raw_def_pair.auto & max_auto,
        };
        let Ok(cur_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL) else {
            return false;
        };
        let Some(matched_applied) = rec.attributable_pair(cur_pair, max_auto) else {
            // Interrupted Write #1 Prepared whose SET never ran, camera reset
            // on reboot/replug, or another tool moved ROI: unlink with zero writes.
            slot.remove_record();
            return false;
        };
        let rec_displaced = RoiPair {
            rect: rec.displaced_rect,
            auto: rec.displaced_auto & max_auto,
        };
        slot.restore_attempts = rec.restore_attempts;
        self.store = Some(slot);
        self.armed = Some(ArmedRoi {
            applied: matched_applied,
            displaced: rec_displaced,
            max_auto,
            def: def_pair,
            reclaimed: true,
        });
        let restored = self.restore_now(transport, restore_fd_ok);
        // Release the per-camera lock immediately so normal capture
        // sessions that never trigger washout hold no lock file.
        self.store = None;
        restored
    }

    fn restore_now(
        &mut self,
        transport: &dyn RoiTransport,
        restore_fd_ok: impl FnOnce() -> bool,
    ) -> bool {
        let Some(armed) = self.armed.take() else {
            return false;
        };
        if self.producer.as_ref().is_some_and(|p| !p.is_quiescent()) {
            irlume_common::jout_err!(
                "irlume: {}: withholding IR ROI restore: capture producer is not quiescent",
                crate::camera_text(&self.endpoint)
            );
            return false;
        }
        if !restore_fd_ok() {
            irlume_common::dlog!(
                "{}: skipped IR ROI restore after lease invalidation",
                self.endpoint
            );
            return false;
        }

        let cur = match transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL) {
            Ok(cur) => cur,
            Err(_) => {
                irlume_common::dlog!(
                    "{}: skipped IR ROI restore: current value unreadable",
                    self.endpoint
                );
                return false;
            }
        };

        // #426 non-clobbering: another writer moved ROI -> drop our record cleanly.
        if !cur.matches_masked(armed.applied, armed.max_auto) {
            if let Some(slot) = self.store.as_ref() {
                slot.remove_record();
            }
            return false;
        }

        // Persist incremented restore_attempts before attempting restore so
        // crashes or firmware silently ignoring SET_CUR stop after 3 attempts.
        // For a crash-reclaimed record, failing to persist the attempt budget
        // aborts restore to prevent unbounded retries on a read-only store; a
        // live session's own Drop still attempts best-effort in-memory restore.
        if let Some(slot) = self.store.as_mut() {
            slot.restore_attempts = slot.restore_attempts.saturating_add(1);
            if !slot.publish(RoiWriteState::Applied, armed.applied, armed.displaced, None) {
                irlume_common::dlog!(
                    "{}: roi_circuit_breaker=store_write_failed (could not persist restore_attempts)",
                    self.endpoint
                );
                if armed.reclaimed {
                    self.probe = ProbeState::Broken("store_write_failed");
                    return false;
                }
            }
        }

        if let Ok(restore_target) =
            write_restore_pair(transport, armed.displaced, armed.def, armed.max_auto)
        {
            let confirmed = transport
                .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
                .is_ok_and(|post| post.matches_masked(restore_target, armed.max_auto));
            if confirmed {
                if let Some(slot) = self.store.as_ref() {
                    slot.remove_record();
                }
                irlume_common::dlog!("{}: roi_restored", self.endpoint);
                return true;
            }
            irlume_common::dlog!(
                "{}: IR ROI restore readback did not confirm target; keeping crash record",
                self.endpoint
            );
            return false;
        }

        irlume_common::dlog!(
            "{}: IR ROI restore failed; keeping crash record",
            self.endpoint
        );
        false
    }
}

/// Session-scoped IR Face-AE ROI manager owned by [`crate::IrSession`].
///
/// Declared after `stream` and before `_session_slot` inside `IrSession` so
/// `Drop` always runs after `STREAMOFF` confirms producer quiescence (ADR-0027
/// and ADR-0048 §5).
pub(crate) struct IrRoiSessionState<'a> {
    cam: &'a crate::IrCamera,
    core: RoiSessionCore,
}

impl<'a> IrRoiSessionState<'a> {
    pub(crate) fn new(cam: &'a crate::IrCamera) -> Self {
        Self {
            cam,
            core: RoiSessionCore::new(cam.device.clone()),
        }
    }

    pub(crate) fn set_producer(&mut self, producer: crate::capture_shutdown::Producer) {
        self.core.set_producer(producer);
    }

    /// Opportunistically recover an orphaned crash record before `STREAMON` so
    /// even a subsequent non-washout session (or an operator rollback with
    /// `IRLUME_IR_FACE_ROI=0`) starts with a clean sensor ROI.
    /// Zero ioctls or descriptor reads when no `*.json` record exists on disk.
    pub(crate) fn reclaim_orphaned_on_open(&mut self, mut privacy_released: impl FnMut() -> bool) {
        let store_dir = irlume_common::state_dir().join("ir-roi");
        if !RoiSessionCore::has_any_json_record(&store_dir) {
            return;
        }
        let fd = self.cam.dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let identity = crate::uvc_descriptor::identity_from_fd(fd).ok();
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        let _ = self.core.reclaim_orphaned_on_open_with(
            &transport,
            &store_dir,
            identity.as_ref(),
            None,
            || {
                lease.require_endpoint(device).is_ok()
                    && crate::capture_shutdown::check_capture().is_ok()
                    && privacy_released()
            },
            || lease.require_restore_fd(device, fd).is_ok(),
        );
    }

    pub(crate) fn apply_face_roi(
        &mut self,
        norm_bbox: [f32; 4],
        mut privacy_released: impl FnMut() -> bool,
    ) -> RoiApplyOutcome {
        let fd = self.cam.dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let store_dir = irlume_common::state_dir().join("ir-roi");
        let identity = crate::uvc_descriptor::identity_from_fd(fd).ok();
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        self.core.apply_with(
            norm_bbox,
            &transport,
            &store_dir,
            identity.as_ref(),
            None,
            || {
                lease.require_endpoint(device).is_ok()
                    && crate::capture_shutdown::check_capture().is_ok()
                    && privacy_released()
            },
            || lease.require_restore_fd(device, fd).is_ok(),
        )
    }

    /// Best-effort restore invoked from `IrSession::stop_after_privacy_refusal`
    /// AFTER `teardown_ir_after_privacy_refusal` confirms producer quiescence.
    /// Clears the armed state so `Drop` does not double-run.
    pub(crate) fn restore_after_privacy_refusal(&mut self) {
        let fd = self.cam.dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        let _ = self
            .core
            .restore_now(&transport, || lease.require_restore_fd(device, fd).is_ok());
    }
}

impl Drop for IrRoiSessionState<'_> {
    fn drop(&mut self) {
        let fd = self.cam.dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        let _ = self
            .core
            .restore_now(&transport, || lease.require_restore_fd(device, fd).is_ok());
    }
}

/// Share-safe, non-PII outcome of the one-shot post-`STREAMON` RGB stale-ROI
/// reset check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RgbRoiResetOutcome {
    /// Stale RGB ROI differed from `DEF`, was reset to `DEF` via an atomic
    /// `count = 2` commit, and was confirmed by immediate readback; RAII
    /// restore of the displaced `CUR` is armed (when wire-safe).
    Reset,
    /// Camera was already at `DEF` (zero writes issued).
    AlreadyDefault,
    /// Disabled via `IRLUME_RGB_ROI_RESET=0` (zero descriptor or V4L2 ioctls).
    Disabled,
    /// Camera, kernel (`< 6.15`), or USB descriptor topology does not support
    /// isolated single-streaming-interface RGB ROI reset.
    Unsupported,
    /// Check was skipped or failed safely without changing hardware ROI (for
    /// example already checked in this stream epoch, gate refusal, ioctl error,
    /// out-of-bounds `DEF`, or an ignored write whose readback stayed at
    /// `displaced`).
    Skipped(&'static str),
    /// `SET_EXT_CTRLS` moved (or may have moved) hardware ROI and best-effort
    /// undo confirmed returning to `displaced`, so RAII restore is NOT armed,
    /// but callers must still invalidate retained probe frames and AE warm-up.
    SkippedMoved(&'static str),
    /// `SET_EXT_CTRLS` returned `Ok(())`, readback did not confirm `DEF`, and
    /// best-effort undo did not confirm returning to `displaced`, so hardware
    /// ROI may have moved and RAII restore is armed on the observed state.
    /// Callers must still invalidate retained probe frames and AE warm-up.
    SkippedArmed(&'static str),
}

impl RgbRoiResetOutcome {
    /// Whether this check moved (or may have moved) hardware ROI, requiring
    /// retained probe frames to be cleared and AE warm-up discards reset.
    #[must_use]
    pub(crate) const fn invalidates_warmup(self) -> bool {
        matches!(
            self,
            Self::Reset | Self::SkippedMoved(_) | Self::SkippedArmed(_)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArmedRgbRoi {
    applied: RoiPair,
    displaced: RoiPair,
    max_auto: u32,
}

struct RgbRoiCore {
    endpoint: String,
    checked_in_epoch: bool,
    armed: Option<ArmedRgbRoi>,
    producer: Option<crate::capture_shutdown::Producer>,
}

impl RgbRoiCore {
    fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            checked_in_epoch: false,
            armed: None,
            producer: None,
        }
    }

    fn set_producer(&mut self, producer: crate::capture_shutdown::Producer) {
        self.producer = Some(producer);
    }

    /// Refresh the quiescence producer across `RgbSession::recover`.
    /// Preserves any already-armed pre-session displaced ROI; if no reset was
    /// armed in the previous epoch, allows one fresh check after the recovered
    /// stream's first dequeue.
    fn on_recover(&mut self, producer: crate::capture_shutdown::Producer) {
        self.producer = Some(producer);
        if self.armed.is_none() {
            self.checked_in_epoch = false;
        }
    }

    /// One-shot post-`STREAMON` check that resets a stale non-default RGB ROI
    /// to live `DEF` via an atomic `count = 2` transaction and arms pure-RAII
    /// `#426` non-clobbering restore of the displaced `CUR`.
    fn check_and_reset_once_with(
        &mut self,
        transport: &dyn RoiTransport,
        single_streaming_interface: bool,
        mut write_gate: impl FnMut() -> bool,
        restore_fd_ok: impl FnOnce() -> bool,
    ) -> RgbRoiResetOutcome {
        if self.checked_in_epoch {
            return RgbRoiResetOutcome::Skipped("already_checked");
        }
        self.checked_in_epoch = true;

        if !rgb_roi_reset_enabled() {
            return RgbRoiResetOutcome::Disabled;
        }
        if !single_streaming_interface {
            return RgbRoiResetOutcome::Unsupported;
        }
        if !write_gate() {
            return RgbRoiResetOutcome::Skipped("gate_refused");
        }

        // Probe ROI_AUTO FIRST (NexiGo RGB marks ROI_AUTO DISABLED and returns
        // -EIO on ROI_RECT GET_CUR).
        let Ok(auto_q) = transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_AUTO) else {
            return RgbRoiResetOutcome::Unsupported;
        };
        if !auto_query_accepts_rgb_roi(&auto_q) {
            return RgbRoiResetOutcome::Unsupported;
        }

        let Ok(rect_q) = transport.query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_RECT) else {
            return RgbRoiResetOutcome::Unsupported;
        };
        if !rect_query_accepts_payload(&rect_q) {
            return RgbRoiResetOutcome::Unsupported;
        }

        // Query post-STREAMON MAX_VAL, DEF_VAL, CUR_VAL via atomic count=2
        // transactions. Explicitly NEVER query V4L2_CTRL_WHICH_MIN_VAL.
        let Ok(max_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_MAX_VAL) else {
            return RgbRoiResetOutcome::Skipped("eio");
        };
        let query_max_auto = ((auto_q.maximum as u64) & 0xFFFF) as u32;
        let max_auto = (max_pair.auto & 0xFFFF) & query_max_auto;
        if max_auto == 0 || !max_rect_is_valid(max_pair.rect) {
            return RgbRoiResetOutcome::Unsupported;
        }

        let Ok(def_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_DEF_VAL) else {
            return RgbRoiResetOutcome::Skipped("eio");
        };
        if !roi_rect_fits_bounds(def_pair.rect, max_pair.rect) {
            irlume_common::dlog!(
                "{}: rgb_roi_reset_skipped=invalid_def_bounds",
                self.endpoint
            );
            return RgbRoiResetOutcome::Skipped("invalid_def_bounds");
        }

        let Ok(cur_pair) = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL) else {
            return RgbRoiResetOutcome::Skipped("eio");
        };

        let target_def = RoiPair {
            rect: def_pair.rect,
            auto: def_pair.auto & max_auto,
        };
        if cur_pair.matches_masked(target_def, max_auto) {
            return RgbRoiResetOutcome::AlreadyDefault;
        }

        if !write_gate() {
            return RgbRoiResetOutcome::Skipped("gate_refused");
        }

        if let Err(err) = transport.set_ext_pair(target_def) {
            let label = if err.raw_os_error() == Some(libc::ERANGE) {
                "erange"
            } else {
                "eio"
            };
            irlume_common::dlog!("{}: rgb_roi_reset_skipped={label}", self.endpoint);
            return RgbRoiResetOutcome::Skipped(label);
        }

        let displaced = RoiPair {
            rect: cur_pair.rect,
            auto: cur_pair.auto & max_auto,
        };
        let readback_cur = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL).ok();
        if readback_cur.is_some_and(|post| post.matches_masked(target_def, max_auto)) {
            if roi_rect_wire_safe(displaced.rect) {
                self.armed = Some(ArmedRgbRoi {
                    applied: target_def,
                    displaced,
                    max_auto,
                });
            }
            irlume_common::dlog!("{}: rgb_roi_reset", self.endpoint);
            return RgbRoiResetOutcome::Reset;
        }

        // Readback did not confirm `target_def`. If the camera stayed at
        // `displaced`, nothing moved; otherwise try best-effort undo back to
        // `displaced` and keep any stuck non-displaced value armed for Drop.
        if readback_cur.is_some_and(|post| post.matches_masked(displaced, max_auto)) {
            irlume_common::dlog!("{}: rgb_roi_reset_skipped=readback_mismatch", self.endpoint);
            return RgbRoiResetOutcome::Skipped("readback_mismatch");
        }

        let mut undone = false;
        let mut post_undo_cur: Option<RoiPair> = None;
        if restore_fd_ok()
            && roi_rect_wire_safe(displaced.rect)
            && transport.set_ext_pair(displaced).is_ok()
        {
            post_undo_cur = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL).ok();
            if post_undo_cur.is_some_and(|post| post.matches_masked(displaced, max_auto)) {
                undone = true;
            }
        }
        if !undone {
            let stuck = post_undo_cur.or(readback_cur).unwrap_or(target_def);
            if !stuck.matches_masked(displaced, max_auto) {
                if roi_rect_wire_safe(displaced.rect) {
                    self.armed = Some(ArmedRgbRoi {
                        applied: stuck,
                        displaced,
                        max_auto,
                    });
                }
                irlume_common::dlog!(
                    "{}: rgb_roi_reset_skipped=readback_mismatch (roi_moved)",
                    self.endpoint
                );
                return RgbRoiResetOutcome::SkippedArmed("readback_mismatch");
            }
        }
        irlume_common::dlog!(
            "{}: rgb_roi_reset_skipped=readback_mismatch (roi_moved_undone)",
            self.endpoint
        );
        RgbRoiResetOutcome::SkippedMoved("readback_mismatch")
    }

    fn restore_now(
        &mut self,
        transport: &dyn RoiTransport,
        restore_fd_ok: impl FnOnce() -> bool,
    ) -> bool {
        let Some(armed) = self.armed.take() else {
            return false;
        };
        if self.producer.as_ref().is_some_and(|p| !p.is_quiescent()) {
            irlume_common::jout_err!(
                "irlume: {}: withholding RGB ROI restore: capture producer is not quiescent",
                crate::camera_text(&self.endpoint)
            );
            return false;
        }
        if !restore_fd_ok() {
            irlume_common::dlog!(
                "{}: skipped RGB ROI restore after lease invalidation",
                self.endpoint
            );
            return false;
        }
        let Ok(cur) = transport.get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL) else {
            irlume_common::dlog!(
                "{}: skipped RGB ROI restore: current value unreadable",
                self.endpoint
            );
            return false;
        };
        // #426 non-clobbering: another writer moved ROI -> leave it untouched.
        if !cur.matches_masked(armed.applied, armed.max_auto) {
            return false;
        }
        if !roi_rect_wire_safe(armed.displaced.rect) {
            irlume_common::dlog!(
                "{}: skipped RGB ROI restore: displaced rect is not wire-safe",
                self.endpoint
            );
            return false;
        }
        if transport.set_ext_pair(armed.displaced).is_err() {
            irlume_common::dlog!("{}: RGB ROI restore write failed", self.endpoint);
            return false;
        }
        let confirmed = transport
            .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
            .is_ok_and(|post| post.matches_masked(armed.displaced, armed.max_auto));
        if confirmed {
            irlume_common::dlog!("{}: rgb_roi_restored", self.endpoint);
            true
        } else {
            irlume_common::dlog!(
                "{}: RGB ROI restore readback did not confirm displaced ROI",
                self.endpoint
            );
            false
        }
    }
}

/// Pure-RAII session-scoped RGB stale-ROI reset state owned by
/// [`crate::RgbSession`].
///
/// Declared after `stream` and before `_session_slot` inside `RgbSession` so
/// `Drop` always runs after `STREAMOFF` confirms producer quiescence
/// (ADR-0027). Unlike native-IR [`IrRoiSessionState`], this uses pure RAII
/// without a `/var/lib/irlume` crash lock or AppArmor `rwk` rule (the same
/// trade-off as `ZoomRestore` and `BlcRestore`): an uncatchable `SIGKILL`
/// leaves the camera at factory `DEF` rather than a prior caller's custom ROI.
pub(crate) struct RgbRoiSessionState<'a> {
    cam: &'a crate::RgbCamera,
    core: RgbRoiCore,
}

impl<'a> RgbRoiSessionState<'a> {
    pub(crate) fn new(cam: &'a crate::RgbCamera) -> Self {
        Self {
            cam,
            core: RgbRoiCore::new(cam.device.clone()),
        }
    }

    pub(crate) fn set_producer(&mut self, producer: crate::capture_shutdown::Producer) {
        self.core.set_producer(producer);
    }

    pub(crate) fn on_recover(&mut self, producer: crate::capture_shutdown::Producer) {
        self.core.on_recover(producer);
    }

    /// Run the one-shot post-`STREAMON` stale RGB ROI check. Safe to invoke on
    /// every dequeue: after the first call in an epoch, subsequent calls return
    /// immediately with zero descriptor reads and zero V4L2 ioctls.
    pub(crate) fn reset_stale_once(&mut self) -> RgbRoiResetOutcome {
        if self.core.checked_in_epoch {
            return RgbRoiResetOutcome::Skipped("already_checked");
        }
        if !rgb_roi_reset_enabled() {
            self.core.checked_in_epoch = true;
            return RgbRoiResetOutcome::Disabled;
        }
        let fd = self.cam.dev.handle().fd();
        let single_streaming_interface = match self.cam.usb_endpoint.as_ref() {
            Some(info) => info.vc_streaming_interface_count == 1,
            None => crate::uvc_descriptor::identity_from_fd(fd)
                .ok()
                .is_some_and(|id| id.has_single_streaming_interface()),
        };
        let transport = FdRoiTransport { fd };
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        self.core.check_and_reset_once_with(
            &transport,
            single_streaming_interface,
            || {
                lease.require_endpoint(device).is_ok()
                    && crate::capture_shutdown::check_capture().is_ok()
            },
            || lease.require_restore_fd(device, fd).is_ok(),
        )
    }
}

impl Drop for RgbRoiSessionState<'_> {
    fn drop(&mut self) {
        let fd = self.cam.dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let device = self.cam.device.as_str();
        let lease = &self.cam.lease;
        let _ = self
            .core
            .restore_now(&transport, || lease.require_restore_fd(device, fd).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv::{env_lock, EnvGuard};
    use std::cell::{Cell, RefCell};

    fn test_identity() -> CameraIdentity {
        CameraIdentity {
            descriptors: vec![0x12, 0x01, 0x00, 0x02],
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: Some("test-ir-roi".into()),
            usb_devpath: "/devices/pci0000:00/usb1/1-2".into(),
        }
    }

    fn make_auto_query(flags: u32, max_mask: i64) -> v4l::v4l_sys::v4l2_query_ext_ctrl {
        // SAFETY: C POD struct with scalar/array fields.
        let mut q: v4l::v4l_sys::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
        q.id = V4L2_CID_UVC_REGION_OF_INTEREST_AUTO;
        q.type_ = V4L2_CTRL_TYPE_BITMASK;
        q.flags = flags;
        q.maximum = max_mask;
        q
    }

    fn make_rect_query(flags: u32) -> v4l::v4l_sys::v4l2_query_ext_ctrl {
        use v4l::v4l_sys as raw;
        // SAFETY: C POD struct with scalar/array fields.
        let mut q: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
        q.id = V4L2_CID_UVC_REGION_OF_INTEREST_RECT;
        q.type_ = V4L2_CTRL_TYPE_RECT;
        q.flags = raw::V4L2_CTRL_FLAG_HAS_PAYLOAD | flags;
        q.elem_size = 16;
        q.elems = 1;
        q
    }

    struct MockRoiTransport {
        auto_q: RefCell<std::io::Result<v4l::v4l_sys::v4l2_query_ext_ctrl>>,
        rect_q: RefCell<std::io::Result<v4l::v4l_sys::v4l2_query_ext_ctrl>>,
        max_pair: Cell<RoiPair>,
        def_pair: Cell<RoiPair>,
        cur_pair: Cell<RoiPair>,
        queried_ids: RefCell<Vec<u32>>,
        get_which: RefCell<Vec<u32>>,
        writes: RefCell<Vec<RoiPair>>,
        next_set_err: RefCell<std::collections::VecDeque<Option<i32>>>,
        refresh_max_on_second_query: Cell<Option<RoiPair>>,
        ignore_writes: Cell<bool>,
        post_write_cur_override: Cell<Option<RoiPair>>,
    }

    impl MockRoiTransport {
        fn asus_default() -> Self {
            let full = RoiPair {
                rect: RoiRect {
                    left: 0,
                    top: 0,
                    width: 640,
                    height: 400,
                },
                auto: 1,
            };
            Self {
                auto_q: RefCell::new(Ok(make_auto_query(0, 1))),
                rect_q: RefCell::new(Ok(make_rect_query(0))),
                max_pair: Cell::new(full),
                def_pair: Cell::new(full),
                cur_pair: Cell::new(full),
                queried_ids: RefCell::new(Vec::new()),
                get_which: RefCell::new(Vec::new()),
                writes: RefCell::new(Vec::new()),
                next_set_err: RefCell::new(std::collections::VecDeque::new()),
                refresh_max_on_second_query: Cell::new(None),
                ignore_writes: Cell::new(false),
                post_write_cur_override: Cell::new(None),
            }
        }
    }

    impl RoiTransport for MockRoiTransport {
        fn query_ext_ctrl(&self, id: u32) -> std::io::Result<v4l::v4l_sys::v4l2_query_ext_ctrl> {
            self.queried_ids.borrow_mut().push(id);
            match id {
                V4L2_CID_UVC_REGION_OF_INTEREST_AUTO => match &*self.auto_q.borrow() {
                    Ok(q) => Ok(*q),
                    Err(e) => Err(std::io::Error::from_raw_os_error(
                        e.raw_os_error().unwrap_or(libc::EINVAL),
                    )),
                },
                V4L2_CID_UVC_REGION_OF_INTEREST_RECT => match &*self.rect_q.borrow() {
                    Ok(q) => Ok(*q),
                    Err(e) => Err(std::io::Error::from_raw_os_error(
                        e.raw_os_error().unwrap_or(libc::EINVAL),
                    )),
                },
                _ => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            }
        }

        fn get_ext_pair(&self, which: u32) -> std::io::Result<RoiPair> {
            assert_ne!(
                which, 0x0f02_0000,
                "V4L2_CTRL_WHICH_MIN_VAL must NEVER be queried"
            );
            self.get_which.borrow_mut().push(which);
            match which {
                V4L2_CTRL_WHICH_MAX_VAL => {
                    let count = self
                        .get_which
                        .borrow()
                        .iter()
                        .filter(|&&w| w == V4L2_CTRL_WHICH_MAX_VAL)
                        .count();
                    if count >= 2 {
                        if let Some(refreshed) = self.refresh_max_on_second_query.get() {
                            self.max_pair.set(refreshed);
                        }
                    }
                    Ok(self.max_pair.get())
                }
                V4L2_CTRL_WHICH_DEF_VAL => Ok(self.def_pair.get()),
                V4L2_CTRL_WHICH_CUR_VAL => Ok(self.cur_pair.get()),
                _ => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            }
        }

        fn set_ext_pair(&self, pair: RoiPair) -> std::io::Result<()> {
            self.writes.borrow_mut().push(pair);
            if let Some(Some(errno)) = self.next_set_err.borrow_mut().pop_front() {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            if let Some(ov) = self.post_write_cur_override.take() {
                self.cur_pair.set(ov);
            } else if !self.ignore_writes.get() {
                self.cur_pair.set(pair);
            }
            Ok(())
        }
    }

    fn temp_store(label: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "irlume-ir-roi-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Copy a persisted crash record into a brand-new temp directory whose
    /// `.lock` inode has never been opened by this test process, simulating a
    /// clean post-`SIGKILL` process start without racing unrelated concurrent
    /// test threads that `fork()` between `drop()` and re-open.
    fn copy_record_to_fresh_store(src_dir: &Path, id: &CameraIdentity, label: &str) -> PathBuf {
        let dst_dir = temp_store(label);
        let file_name = format!("{}.json", filing_key(id));
        std::fs::copy(src_dir.join(&file_name), dst_dir.join(&file_name))
            .expect("copy persisted crash record");
        dst_dir
    }

    #[test]
    fn compute_inner_face_roi_insets_12_5pct_h_10pct_v_on_asus_640x400() {
        let max_rect = RoiRect {
            left: 0,
            top: 0,
            width: 640,
            height: 400,
        };
        let rect = compute_inner_face_roi([0.25, 0.25, 0.75, 0.75], max_rect)
            .expect("valid centered face");
        assert_eq!(
            rect,
            RoiRect {
                left: 200,
                top: 120,
                width: 240,
                height: 160,
            }
        );
        assert!(roi_rect_fits_bounds(rect, max_rect));
    }

    #[test]
    fn compute_inner_face_roi_honors_chicony_nonzero_left_240_offset() {
        let max_rect = RoiRect {
            left: 240,
            top: 0,
            width: 1440,
            height: 1080,
        };
        let rect = compute_inner_face_roi([0.25, 0.25, 0.75, 0.75], max_rect)
            .expect("valid face with nonzero left offset");
        assert_eq!(rect.left, 240 + 450);
        assert_eq!(rect.width, 540);
        assert_eq!(rect.top, 324);
        assert_eq!(rect.height, 432);
        assert!(rect.left >= 240);
        assert!(rect.left + rect.width as i32 <= 1680);
        assert!(roi_rect_fits_bounds(rect, max_rect));
    }

    #[test]
    fn compute_inner_face_roi_enforces_min_floor_and_shift_before_shrink_at_edges() {
        let max_rect = RoiRect {
            left: 240,
            top: 0,
            width: 1440,
            height: 1080,
        };
        let rect = compute_inner_face_roi([0.96, 0.96, 1.0, 1.0], max_rect)
            .expect("corner face expands and shifts inside max_rect");
        assert!(rect.width >= 115, "width {} below 8% floor", rect.width);
        assert!(rect.height >= 86, "height {} below 8% floor", rect.height);
        assert!(rect.left >= max_rect.left);
        assert!(rect.top >= max_rect.top);
        assert!(i64::from(rect.left) + i64::from(rect.width) <= 1680);
        assert!(i64::from(rect.top) + i64::from(rect.height) <= 1080);
        assert_eq!(rect.left % 2, 0);
        assert_eq!(rect.top % 2, 0);
        assert_eq!(rect.width % 2, 0);
        assert_eq!(rect.height % 2, 0);
        assert!(roi_rect_fits_bounds(rect, max_rect));
    }

    #[test]
    fn compute_inner_face_roi_rejects_nonfinite_inverted_or_out_of_unit_box() {
        let max_rect = RoiRect {
            left: 0,
            top: 0,
            width: 640,
            height: 400,
        };
        for bad in [
            [f32::NAN, 0.1, 0.5, 0.5],
            [0.1, f32::INFINITY, 0.5, 0.5],
            [0.5, 0.1, 0.5, 0.5],
            [0.6, 0.1, 0.4, 0.5],
            [0.1, 0.6, 0.5, 0.4],
            [-0.1, 0.1, 0.5, 0.5],
            [0.1, 0.1, 1.1, 0.5],
        ] {
            assert_eq!(compute_inner_face_roi(bad, max_rect), None, "bad={bad:?}");
        }
        assert_eq!(
            compute_inner_face_roi(
                [0.2, 0.2, 0.8, 0.8],
                RoiRect {
                    left: -1,
                    top: 0,
                    width: 640,
                    height: 400,
                }
            ),
            None
        );
        assert_eq!(
            compute_inner_face_roi(
                [0.2, 0.2, 0.8, 0.8],
                RoiRect {
                    left: 0,
                    top: 0,
                    width: 16,
                    height: 16,
                }
            ),
            None
        );
        assert_eq!(
            compute_inner_face_roi(
                [0.2, 0.2, 0.8, 0.8],
                RoiRect {
                    left: 10,
                    top: 0,
                    width: 65536,
                    height: 400,
                }
            ),
            None
        );
    }

    #[test]
    fn ir_face_roi_env_switch_honors_zero_rollback() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        assert!(ir_face_roi_enabled());
        let _off = EnvGuard::set("IRLUME_IR_FACE_ROI", "0");
        assert!(!ir_face_roi_enabled());
        let _off_ws = EnvGuard::set("IRLUME_IR_FACE_ROI", " 0 ");
        assert!(!ir_face_roi_enabled());
        let _on = EnvGuard::set("IRLUME_IR_FACE_ROI", "1");
        assert!(ir_face_roi_enabled());
    }

    #[test]
    fn ir_face_roi_reads_settings_conf_live_with_env_precedence() {
        let _lock = env_lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-ir-roi-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cfg = EnvGuard::set("IRLUME_CONFIG_DIR", dir.to_str().unwrap());
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");

        std::fs::write(dir.join("settings.conf"), "ir_face_roi=0\n").unwrap();
        assert!(!ir_face_roi_enabled());

        let _on = EnvGuard::set("IRLUME_IR_FACE_ROI", "1");
        assert!(ir_face_roi_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_probe_checks_auto_first_and_skips_disabled_eio_endpoint() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("disabled-auto");
        let id = test_identity();
        let mock = MockRoiTransport::asus_default();
        *mock.auto_q.borrow_mut() = Ok(make_auto_query(v4l::v4l_sys::V4L2_CTRL_FLAG_DISABLED, 1));
        *mock.rect_q.borrow_mut() = Err(std::io::Error::from_raw_os_error(libc::EIO));

        let mut core = RoiSessionCore::new("/dev/video2".into());
        let out = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out, RoiApplyOutcome::Unsupported);
        assert_eq!(
            *mock.queried_ids.borrow(),
            vec![V4L2_CID_UVC_REGION_OF_INTEREST_AUTO],
            "must stop immediately when ROI_AUTO is DISABLED without touching ROI_RECT"
        );
        assert!(mock.writes.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_probe_accepts_asus_min_eq_max_without_querying_min() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("asus-no-min");
        let id = test_identity();
        let mock = MockRoiTransport::asus_default();

        let mut core = RoiSessionCore::new("/dev/video2".into());
        let out = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out, RoiApplyOutcome::Applied);
        assert!(
            !mock.get_which.borrow().contains(&0x0f02_0000),
            "MIN_VAL must never be queried"
        );
        assert!(core.restore_now(&mock, || true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_commit_atomic_pair_handles_nexigo_stale_auto_0x10_and_confirms_masked() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("nexigo-auto-0x10");
        let id = test_identity();
        let mock = MockRoiTransport::asus_default();
        // Measured NexiGo 3443:c803 IR shape: MAX=(0,0)/640x360 auto=0x1,
        // DEF=(0,0)/1x1 auto=0x0, boot CUR=(0,0)/1x1 with stale auto=0x10.
        mock.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 360,
            },
            auto: 1,
        });
        mock.def_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 1,
                height: 1,
            },
            auto: 0,
        });
        let nexigo_boot = RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 1,
                height: 1,
            },
            auto: 0x10,
        };
        mock.cur_pair.set(nexigo_boot);
        // Simulate firmware keeping upper reserved bit 0x10 set on readback (0x11).
        mock.post_write_cur_override.set(Some(RoiPair {
            rect: RoiRect {
                left: 200,
                top: 108,
                width: 240,
                height: 144,
            },
            auto: 0x11,
        }));

        let mut core = RoiSessionCore::new("/dev/video2".into());
        let out = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out, RoiApplyOutcome::Applied);
        assert_eq!(mock.writes.borrow().len(), 1);
        assert_eq!(mock.writes.borrow()[0].auto, 0x1);
        assert!(core.restore_now(&mock, || true));
        // Restore must mask displaced.auto with max_auto (0x1) so stale
        // firmware reserved bit 0x10 is never written back to V4L2 bitmask
        // validation (which rejects bits outside max_auto with -ERANGE).
        assert_eq!(
            mock.cur_pair.get(),
            RoiPair {
                rect: nexigo_boot.rect,
                auto: nexigo_boot.auto & 0x1,
            }
        );
        assert!(mock.cur_pair.get().matches_masked(nexigo_boot, 0x1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_commit_erange_refreshes_max_once_and_trips_breaker_on_second_erange() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("erange-refresh");
        let id = test_identity();

        // First -ERANGE refreshes MAX_VAL from 1920x1080 -> 640x400 and succeeds.
        let mock = MockRoiTransport::asus_default();
        mock.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
            auto: 1,
        });
        mock.refresh_max_on_second_query.set(Some(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 400,
            },
            auto: 1,
        }));
        mock.next_set_err.borrow_mut().push_back(Some(libc::ERANGE));
        mock.next_set_err.borrow_mut().push_back(None);

        let mut core = RoiSessionCore::new("/dev/video2".into());
        let out = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out, RoiApplyOutcome::Applied);
        assert_eq!(mock.writes.borrow().len(), 2);
        assert_eq!(
            mock.writes.borrow()[1].rect,
            RoiRect {
                left: 200,
                top: 120,
                width: 240,
                height: 160,
            }
        );
        assert!(core.restore_now(&mock, || true));
        drop(core);

        // Second -ERANGE trips circuit breaker cleanly.
        let mock2 = MockRoiTransport::asus_default();
        mock2
            .next_set_err
            .borrow_mut()
            .push_back(Some(libc::ERANGE));
        mock2
            .next_set_err
            .borrow_mut()
            .push_back(Some(libc::ERANGE));
        let mut core2 = RoiSessionCore::new("/dev/video2".into());
        let out2 = core2.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock2,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out2, RoiApplyOutcome::CircuitBroken("erange"));
        // Subsequent call immediately returns cached breaker with zero writes.
        let before = mock2.writes.borrow().len();
        let out3 = core2.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock2,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out3, RoiApplyOutcome::CircuitBroken("erange"));
        assert_eq!(mock2.writes.borrow().len(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_restore_falls_back_to_def_on_erange_and_respects_426_non_clobber() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("restore-def-426");
        let id = test_identity();

        // 1. #426 non-clobber: another writer moves ROI -> restore skips write.
        let mock = MockRoiTransport::asus_default();
        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        let foreign = RoiPair {
            rect: RoiRect {
                left: 100,
                top: 50,
                width: 300,
                height: 200,
            },
            auto: 1,
        };
        mock.cur_pair.set(foreign);
        let writes_before = mock.writes.borrow().len();
        assert!(!core.restore_now(&mock, || true));
        assert_eq!(mock.writes.borrow().len(), writes_before);
        assert_eq!(mock.cur_pair.get(), foreign);
        drop(core);

        // 2. Overscan displaced CUR hits -ERANGE on restore -> falls back to live DEF.
        let dir2 = temp_store("restore-def-erange");
        let mock2 = MockRoiTransport::asus_default();
        let overscan_cur = RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
            auto: 1,
        };
        let def_pair = RoiPair {
            rect: RoiRect {
                left: 240,
                top: 0,
                width: 1440,
                height: 1080,
            },
            auto: 1,
        };
        mock2.max_pair.set(def_pair);
        mock2.def_pair.set(def_pair);
        mock2.cur_pair.set(overscan_cur);
        let mut core2 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core2.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock2,
                &dir2,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        // Reject restoring overscan_cur with -ERANGE, accept live DEF fallback.
        mock2
            .next_set_err
            .borrow_mut()
            .push_back(Some(libc::ERANGE));
        mock2.next_set_err.borrow_mut().push_back(None);
        assert!(core2.restore_now(&mock2, || true));
        assert_eq!(mock2.cur_pair.get(), def_pair);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn roi_readback_mismatch_immediately_undoes_and_trips_breaker() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("readback-mismatch");
        let id = test_identity();
        let mock = MockRoiTransport::asus_default();
        let orig = mock.cur_pair.get();
        // Firmware silently clamps rect on readback.
        mock.post_write_cur_override.set(Some(RoiPair {
            rect: RoiRect {
                left: 10,
                top: 10,
                width: 100,
                height: 100,
            },
            auto: 1,
        }));

        let mut core = RoiSessionCore::new("/dev/video2".into());
        let out = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        );
        assert_eq!(out, RoiApplyOutcome::CircuitBroken("readback_mismatch"));
        assert_eq!(mock.writes.borrow().len(), 2, "apply + immediate undo");
        assert_eq!(mock.cur_pair.get(), orig);
        let rec_path = dir.join(format!("{}.json", filing_key(&id)));
        assert!(!rec_path.exists(), "undone mismatch leaves no crash record");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_crash_record_reclaims_displaced_after_sigkill_and_stops_at_max_restore_attempts_3() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("crash-reclaim-max3");
        let id = test_identity();
        let rec_path = dir.join(format!("{}.json", filing_key(&id)));

        let orig = RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 400,
            },
            auto: 1,
        };
        let mock = MockRoiTransport::asus_default();
        mock.cur_pair.set(orig);

        // Session 1 applies ROI, then simulate SIGKILL (drop without restore).
        let mut s1 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            s1.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        assert!(rec_path.exists(), "Applied crash record must exist on disk");

        // While s1 still holds the flock, a second concurrent process gets Contended.
        let mut contender = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            contender.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Contended
        );
        assert!(
            rec_path.exists(),
            "contender must not remove or corrupt live owner's record"
        );
        drop(contender);
        // Simulate SIGKILL: drop s1 without calling restore_now (releases flock,
        // leaves Applied record on disk and camera holding applied ROI).
        drop(s1);

        // Session 2..4 start on a buggy camera whose SET_CUR silently fails to move
        // GET_CUR off applied (3 consecutive restore attempts -> spent record).
        mock.ignore_writes.set(true);
        let mut cur_dir = dir;
        for attempt in 1..=MAX_RESTORE_ATTEMPTS {
            let next_dir =
                copy_record_to_fresh_store(&cur_dir, &id, &format!("crash-reclaim-att-{attempt}"));
            let _ = std::fs::remove_dir_all(&cur_dir);
            cur_dir = next_dir;
            let mut s = RoiSessionCore::new("/dev/video2".into());
            let _ = s.ensure_probed(&mock, &cur_dir, Some(&id), Some(true));
            assert!(
                s.armed.is_some(),
                "attempt {attempt}: crash reclaim must arm restore immediately"
            );
            assert_eq!(s.armed.unwrap().displaced, orig);
            assert!(!s.restore_now(&mock, || true));
            drop(s);
        }

        // Session after MAX_RESTORE_ATTEMPTS (3): spent record blocks further writes!
        let spent_dir = copy_record_to_fresh_store(&cur_dir, &id, "crash-reclaim-spent");
        let _ = std::fs::remove_dir_all(&cur_dir);
        let spent_rec = spent_dir.join(format!("{}.json", filing_key(&id)));
        let writes_before_spent = mock.writes.borrow().len();
        let mut s_spent = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            s_spent.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &spent_dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::CircuitBroken("spent_record")
        );
        assert_eq!(
            mock.writes.borrow().len(),
            writes_before_spent,
            "spent record must never issue another ROI write"
        );
        assert!(spent_rec.exists(), "spent record remains on disk");
        drop(s_spent);

        // Separate test: stale post-reboot record (camera reset to orig != applied)
        // unlinks cleanly with zero writes.
        let dir2 = temp_store("reboot-stale");
        let mock_reboot = MockRoiTransport::asus_default();
        let mut s_pre = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            s_pre.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock_reboot,
                &dir2,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        drop(s_pre);
        let dir2_post = copy_record_to_fresh_store(&dir2, &id, "reboot-stale-post");
        let rec2 = dir2_post.join(format!("{}.json", filing_key(&id)));
        // Simulate hardware power cycle resetting CUR back to full-frame DEF.
        mock_reboot.cur_pair.set(orig);
        let mut s_post = RoiSessionCore::new("/dev/video2".into());
        assert!(s_post
            .ensure_probed(&mock_reboot, &dir2_post, Some(&id), Some(true))
            .is_ok());
        assert!(s_post.armed.is_none(), "stale record must not arm reclaim");
        assert!(!rec2.exists(), "stale post-reboot record must be unlinked");
        let _ = std::fs::remove_dir_all(&spent_dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir2_post);
    }

    #[test]
    fn roi_restore_withheld_when_producer_not_quiescent_or_lease_invalidated() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("quiesce-lease");
        let id = test_identity();
        let rec_path = dir.join(format!("{}.json", filing_key(&id)));
        let mock = MockRoiTransport::asus_default();

        // 1. Non-quiescent producer withholds restore and preserves crash record.
        let mut core = RoiSessionCore::new("/dev/video2".into());
        let producer = crate::capture_shutdown::Producer::for_test();
        producer.begin().unwrap();
        core.set_producer(producer.clone());
        assert_eq!(
            core.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        let writes_before = mock.writes.borrow().len();
        assert!(!core.restore_now(&mock, || true));
        assert_eq!(mock.writes.borrow().len(), writes_before);
        assert!(rec_path.exists());
        drop(core);

        // 2. Lease invalidation withholds restore and preserves crash record.
        let dir2 = copy_record_to_fresh_store(&dir, &id, "quiesce-lease-part2");
        let rec_path2 = dir2.join(format!("{}.json", filing_key(&id)));
        producer.stopped();
        let mut core2 = RoiSessionCore::new("/dev/video2".into());
        core2.set_producer(producer);
        assert!(core2
            .ensure_probed(&mock, &dir2, Some(&id), Some(true))
            .is_ok());
        let writes_before2 = mock.writes.borrow().len();
        assert!(!core2.restore_now(&mock, || false));
        assert_eq!(mock.writes.borrow().len(), writes_before2);
        assert!(rec_path2.exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn roi_skips_multi_streaming_interface_camera_and_disabled_env() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let dir = temp_store("multi-vs-and-env");
        let id = test_identity();
        let mock = MockRoiTransport::asus_default();

        // Multi-VS function -> Unsupported with zero ioctls.
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(false),
                || true,
                || true,
            ),
            RoiApplyOutcome::Unsupported
        );
        assert!(mock.queried_ids.borrow().is_empty());

        // IRLUME_IR_FACE_ROI=0 -> Disabled with zero ioctls.
        let _off = EnvGuard::set("IRLUME_IR_FACE_ROI", "0");
        let mut core2 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core2.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Disabled
        );
        assert!(mock.queried_ids.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_reclaim_orphaned_on_open_restores_without_washout_and_skips_when_dir_empty() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let dir = temp_store("reclaim-on-open");
        let id = test_identity();
        let rec_path = dir.join(format!("{}.json", filing_key(&id)));
        let mock = MockRoiTransport::asus_default();
        let orig = mock.cur_pair.get();

        // Healthy open with empty store dir: zero ioctls.
        let mut clean = RoiSessionCore::new("/dev/video2".into());
        assert!(!clean.reclaim_orphaned_on_open_with(
            &mock,
            &dir,
            Some(&id),
            Some(true),
            || true,
            || true,
        ));
        assert!(mock.queried_ids.borrow().is_empty());
        assert!(mock.writes.borrow().is_empty());

        // Simulate SIGKILL after applying ROI.
        let mut crashed = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            crashed.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        assert_ne!(mock.cur_pair.get(), orig);
        assert!(rec_path.exists());
        drop(crashed);

        // Next session opens WITHOUT ever hitting washout: reclaims and restores
        // pre-crash ROI before STREAMON, unlinks record, and releases lock.
        let dir_next = copy_record_to_fresh_store(&dir, &id, "reclaim-on-open-next");
        let rec_next = dir_next.join(format!("{}.json", filing_key(&id)));
        let mut next = RoiSessionCore::new("/dev/video2".into());
        assert!(next.reclaim_orphaned_on_open_with(
            &mock,
            &dir_next,
            Some(&id),
            Some(true),
            || true,
            || true,
        ));
        assert_eq!(mock.cur_pair.get(), orig);
        assert!(!rec_next.exists());
        assert!(next.store.is_none());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_next);
    }

    #[test]
    fn roi_readback_mismatch_with_ignored_undo_keeps_stuck_crash_record_for_write1_and_write2() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();

        // Case 1 (Write #1): firmware silently clamps write to `clamped` AND
        // ignores the immediate undo write (so CUR remains `clamped != orig`).
        // Must NOT falsely treat undo as confirmed or delete the crash record.
        let dir1 = temp_store("mismatch-ignored-undo-w1");
        let rec1 = dir1.join(format!("{}.json", filing_key(&id)));
        let mock1 = MockRoiTransport::asus_default();
        let orig = mock1.cur_pair.get();
        let clamped = RoiPair {
            rect: RoiRect {
                left: 10,
                top: 10,
                width: 100,
                height: 100,
            },
            auto: 1,
        };
        mock1.post_write_cur_override.set(Some(clamped));
        // Second SET_EXT_CTRLS (undo) fails with EIO, leaving CUR at `clamped`.
        mock1.next_set_err.borrow_mut().push_back(None);
        mock1.next_set_err.borrow_mut().push_back(Some(libc::EIO));

        let mut core1 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core1.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock1,
                &dir1,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::CircuitBroken("readback_mismatch")
        );
        assert!(
            core1.armed.is_some(),
            "stuck clamped ROI must stay armed for Drop restore"
        );
        assert_eq!(core1.armed.unwrap().applied, clamped);
        assert!(
            rec1.exists(),
            "crash record must stay on disk when undo failed"
        );
        let parsed: RoiWriteRecord =
            serde_json::from_str(&std::fs::read_to_string(&rec1).unwrap()).unwrap();
        assert_eq!(parsed.state, RoiWriteState::Applied);
        assert_eq!(parsed.applied_rect, clamped.rect);
        assert_eq!(parsed.displaced_rect, orig.rect);
        // Once Drop runs restore on an operational link, it restores `orig` and unlinks.
        assert!(core1.restore_now(&mock1, || true));
        assert_eq!(mock1.cur_pair.get(), orig);
        assert!(!rec1.exists());
        drop(core1);

        // Case 2 (Write #2): Write #1 succeeded (P1), Write #2 returns Ok(())
        // but firmware clamps to P2_clamped AND undo is denied by lease gate
        // (`restore_fd_ok = false`). Must update armed + crash record to
        // `P2_clamped` (NOT revert to stale P1!).
        let dir2 = temp_store("mismatch-failed-undo-w2");
        let rec2 = dir2.join(format!("{}.json", filing_key(&id)));
        let mock2 = MockRoiTransport::asus_default();
        let mut core2 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core2.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock2,
                &dir2,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        let p2_clamped = RoiPair {
            rect: RoiRect {
                left: 60,
                top: 40,
                width: 180,
                height: 140,
            },
            auto: 1,
        };
        mock2.post_write_cur_override.set(Some(p2_clamped));
        assert_eq!(
            core2.apply_with(
                [0.10, 0.10, 0.50, 0.50],
                &mock2,
                &dir2,
                Some(&id),
                Some(true),
                || true,
                || false,
            ),
            RoiApplyOutcome::CircuitBroken("readback_mismatch")
        );
        assert_eq!(core2.armed.unwrap().applied, p2_clamped);
        let parsed2: RoiWriteRecord =
            serde_json::from_str(&std::fs::read_to_string(&rec2).unwrap()).unwrap();
        assert_eq!(parsed2.applied_rect, p2_clamped.rect);
        assert_eq!(parsed2.displaced_rect, orig.rect);
        // Drop restore matches live CUR == p2_clamped and restores `orig`.
        assert!(core2.restore_now(&mock2, || true));
        assert_eq!(mock2.cur_pair.get(), orig);
        assert!(!rec2.exists());

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn roi_publish_failure_aborts_before_write_and_prevents_unbounded_reclaim_loops() {
        use std::os::unix::fs::PermissionsExt as _;

        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();

        // 1. If the store dir becomes read-only after lock acquisition, `publish(Prepared)`
        // fails and aborts BEFORE calling `VIDIOC_S_EXT_CTRLS`.
        let dir = temp_store("publish-fail-prepared");
        let mock = MockRoiTransport::asus_default();
        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert!(core
            .ensure_probed(&mock, &dir, Some(&id), Some(true))
            .is_ok());
        // Make directory read-only so creating `.ir-roi-tmp-*.json` fails (skipped if running as root).
        // SAFETY: `geteuid(2)` has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let writes_before = mock.writes.borrow().len();
            assert_eq!(
                core.apply_with(
                    [0.25, 0.25, 0.75, 0.75],
                    &mock,
                    &dir,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::CircuitBroken("store_write_failed")
            );
            assert_eq!(
                mock.writes.borrow().len(),
                writes_before,
                "failed Prepared publish must abort before any ROI ioctl"
            );
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        drop(core);

        // 2. Crash-reclaimed restore aborts BEFORE SET_EXT_CTRLS when `restore_attempts`
        // cannot be persisted on a read-only store directory.
        let dir2 = temp_store("publish-fail-reclaim");
        let mock2 = MockRoiTransport::asus_default();
        let mut crashed = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            crashed.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock2,
                &dir2,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        drop(crashed);
        let dir2_next = copy_record_to_fresh_store(&dir2, &id, "publish-fail-reclaim-next");
        if !is_root {
            let mut next = RoiSessionCore::new("/dev/video2".into());
            assert!(next
                .ensure_probed(&mock2, &dir2_next, Some(&id), Some(true))
                .is_ok());
            assert!(
                next.armed.is_some_and(|a| a.reclaimed),
                "reclaimed crash record must be marked reclaimed"
            );
            std::fs::set_permissions(&dir2_next, std::fs::Permissions::from_mode(0o500)).unwrap();
            let writes_before = mock2.writes.borrow().len();
            assert!(!next.restore_now(&mock2, || true));
            assert_eq!(
                mock2.writes.borrow().len(),
                writes_before,
                "unpersistable reclaim attempt budget must abort before SET_EXT_CTRLS"
            );
            std::fs::set_permissions(&dir2_next, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir2_next);
    }

    #[test]
    fn compute_inner_face_roi_prefers_even_origin_at_odd_lower_bound_and_falls_back_when_none_fits()
    {
        // Odd min_pos=1, max_len=33: width=32 can fit at even origin left=2
        // ([2..34] inside [1..34]) instead of leaving left=1 odd.
        let max_rect = RoiRect {
            left: 1,
            top: 0,
            width: 33,
            height: 64,
        };
        let roi = compute_inner_face_roi([0.0, 0.25, 0.01, 0.75], max_rect).expect("valid ROI");
        assert_eq!(roi.left, 2);
        assert_eq!(roi.width, 32);
        assert!(roi_rect_fits_bounds(roi, max_rect));

        // When no even origin can fit width=32 (min_pos=1, max_len=32), fall
        // back to min_pos=1 cleanly while preserving width=32 and bounds.
        let tight = RoiRect {
            left: 1,
            top: 0,
            width: 32,
            height: 64,
        };
        let fallback = compute_inner_face_roi([0.0, 0.25, 0.01, 0.75], tight).expect("valid ROI");
        assert_eq!(fallback.left, 1);
        assert_eq!(fallback.width, 32);
        assert!(roi_rect_fits_bounds(fallback, tight));
    }

    #[test]
    fn roi_skips_application_when_recovery_store_lock_is_unavailable() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();
        let dir = temp_store("unavailable-store");
        // Put a regular file at the store_dir path so create_dir_all / lock
        // open fails deterministically regardless of uid.
        let blocking_file = dir.join("not-a-dir");
        std::fs::write(&blocking_file, b"x").unwrap();
        let mock = MockRoiTransport::asus_default();
        let orig = mock.cur_pair.get();
        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &blocking_file,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::CircuitBroken("store_unavailable")
        );
        assert!(
            mock.writes.borrow().is_empty(),
            "unavailable recovery store must not issue any SET_EXT_CTRLS"
        );
        assert_eq!(mock.cur_pair.get(), orig);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_recovers_interrupted_prepared_records_for_write1_and_write2_and_skips_unreached_set() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();
        let mock_ref = MockRoiTransport::asus_default();
        let orig = mock_ref.cur_pair.get();
        let p1 = RoiPair {
            rect: compute_inner_face_roi([0.20, 0.20, 0.60, 0.60], mock_ref.max_pair.get().rect)
                .unwrap(),
            auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
        };
        let p2 = RoiPair {
            rect: compute_inner_face_roi([0.35, 0.30, 0.80, 0.80], mock_ref.max_pair.get().rect)
                .unwrap(),
            auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
        };
        assert_ne!(p1, orig);
        assert_ne!(p2, p1);

        let write_prepared = |dir: &Path, applied: RoiPair, prev: Option<RoiPair>| {
            let LockAcquire::Acquired(slot) = RoiStoreSlot::acquire(dir, &id) else {
                panic!("acquire slot");
            };
            assert!(slot.publish(RoiWriteState::Prepared, applied, orig, prev));
        };

        // Case 1: Write #1 Prepared crashed BEFORE SET (CUR == orig): unlink with zero writes.
        let d1 = temp_store("prepared-before-set");
        write_prepared(&d1, p1, None);
        let mock1 = MockRoiTransport::asus_default();
        let mut c1 = RoiSessionCore::new("/dev/video2".into());
        assert!(!c1.reclaim_orphaned_on_open_with(
            &mock1,
            &d1,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert!(mock1.writes.borrow().is_empty());
        assert!(!d1.join(format!("{}.json", filing_key(&id))).exists());

        // Case 2a: Write #1 Prepared crashed AFTER SET (CUR == p1): reclaim_orphaned_on_open restores orig.
        let d2a = temp_store("prepared-after-set-open");
        write_prepared(&d2a, p1, None);
        let mock2a = MockRoiTransport::asus_default();
        mock2a.cur_pair.set(p1);
        let mut c2a = RoiSessionCore::new("/dev/video2".into());
        assert!(c2a.reclaim_orphaned_on_open_with(
            &mock2a,
            &d2a,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert_eq!(mock2a.cur_pair.get(), orig);
        assert!(!d2a.join(format!("{}.json", filing_key(&id))).exists());

        // Case 2b: Write #1 Prepared crashed AFTER SET (CUR == p1): ensure_probed also reclaims orig.
        let d2b = temp_store("prepared-after-set-probe");
        write_prepared(&d2b, p1, None);
        let mock2b = MockRoiTransport::asus_default();
        mock2b.cur_pair.set(p1);
        let mut c2b = RoiSessionCore::new("/dev/video2".into());
        let caps = c2b
            .ensure_probed(&mock2b, &d2b, Some(&id), Some(true))
            .expect("probe reclaims prepared");
        assert_eq!(caps.displaced, orig);
        assert!(c2b.restore_now(&mock2b, || true));
        assert_eq!(mock2b.cur_pair.get(), orig);

        // Case 3: Write #2 Prepared crashed BEFORE Write #2 SET (CUR == p1 == previous_applied):
        // reclaims Write #1 and restores original displaced `orig`.
        let d3 = temp_store("prepared-write2-before-set");
        write_prepared(&d3, p2, Some(p1));
        let mock3 = MockRoiTransport::asus_default();
        mock3.cur_pair.set(p1);
        let mut c3 = RoiSessionCore::new("/dev/video2".into());
        assert!(c3.reclaim_orphaned_on_open_with(
            &mock3,
            &d3,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert_eq!(mock3.cur_pair.get(), orig);
        assert!(!d3.join(format!("{}.json", filing_key(&id))).exists());

        // Case 4: Write #2 Prepared crashed AFTER Write #2 SET (CUR == p2):
        // reclaims Write #2 and restores original displaced `orig`.
        let d4 = temp_store("prepared-write2-after-set");
        write_prepared(&d4, p2, Some(p1));
        let mock4 = MockRoiTransport::asus_default();
        mock4.cur_pair.set(p2);
        let mut c4 = RoiSessionCore::new("/dev/video2".into());
        assert!(c4.reclaim_orphaned_on_open_with(
            &mock4,
            &d4,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert_eq!(mock4.cur_pair.get(), orig);
        assert!(!d4.join(format!("{}.json", filing_key(&id))).exists());

        // Case 5a: Write #2 targeting `orig` (displaced) crashed BEFORE Write #2 SET
        // (CUR == p1 == previous_applied): reclaim_orphaned_on_open_with restores `orig`.
        let d5a = temp_store("prepared-write2-to-displaced-before-set-open");
        write_prepared(&d5a, orig, Some(p1));
        let mock5a = MockRoiTransport::asus_default();
        mock5a.cur_pair.set(p1);
        let mut c5a = RoiSessionCore::new("/dev/video2".into());
        assert!(c5a.reclaim_orphaned_on_open_with(
            &mock5a,
            &d5a,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert_eq!(mock5a.cur_pair.get(), orig);
        assert!(!d5a.join(format!("{}.json", filing_key(&id))).exists());

        // Case 5b: Write #2 targeting `orig` crashed BEFORE Write #2 SET: ensure_probed
        // also accepts the record, preserves `orig`, and restores on Drop/restore_now.
        let d5b = temp_store("prepared-write2-to-displaced-before-set-probe");
        write_prepared(&d5b, orig, Some(p1));
        let mock5b = MockRoiTransport::asus_default();
        mock5b.cur_pair.set(p1);
        let mut c5b = RoiSessionCore::new("/dev/video2".into());
        let caps5b = c5b
            .ensure_probed(&mock5b, &d5b, Some(&id), Some(true))
            .expect("probe accepts write2-to-displaced prepared record");
        assert_eq!(caps5b.displaced, orig);
        assert!(c5b.restore_now(&mock5b, || true));
        assert_eq!(mock5b.cur_pair.get(), orig);
        assert!(!d5b.join(format!("{}.json", filing_key(&id))).exists());

        // Case 6a & 6b: Write #2 targeting `orig` crashed AFTER Write #2 SET
        // (CUR == orig already): both reclaim_orphaned_on_open_with and ensure_probed
        // unlink cleanly with ZERO SET ioctls.
        let d6a = temp_store("prepared-write2-to-displaced-after-set-open");
        write_prepared(&d6a, orig, Some(p1));
        let mock6a = MockRoiTransport::asus_default();
        mock6a.cur_pair.set(orig);
        let mut c6a = RoiSessionCore::new("/dev/video2".into());
        assert!(!c6a.reclaim_orphaned_on_open_with(
            &mock6a,
            &d6a,
            Some(&id),
            Some(true),
            || true,
            || true
        ));
        assert!(mock6a.writes.borrow().is_empty());
        assert!(!d6a.join(format!("{}.json", filing_key(&id))).exists());

        let d6b = temp_store("prepared-write2-to-displaced-after-set-probe");
        write_prepared(&d6b, orig, Some(p1));
        let mock6b = MockRoiTransport::asus_default();
        mock6b.cur_pair.set(orig);
        let mut c6b = RoiSessionCore::new("/dev/video2".into());
        let caps6b = c6b
            .ensure_probed(&mock6b, &d6b, Some(&id), Some(true))
            .expect("probe accepts already-at-displaced prepared record");
        assert_eq!(caps6b.displaced, orig);
        assert!(mock6b.writes.borrow().is_empty());
        assert!(c6b.armed.is_none());
        assert!(!d6b.join(format!("{}.json", filing_key(&id))).exists());

        // Case 7: Live Write #2 moving hardware back to `orig` disarms and unlinks cleanly.
        let d7 = temp_store("live-write2-returns-to-displaced");
        let mock7 = MockRoiTransport::asus_default();
        let initial_target =
            compute_inner_face_roi([0.25, 0.25, 0.75, 0.75], mock7.max_pair.get().rect).unwrap();
        let displaced_for_w2 = RoiPair {
            rect: initial_target,
            auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
        };
        mock7.cur_pair.set(displaced_for_w2);
        let mut c7 = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            c7.apply_with(
                [0.10, 0.10, 0.50, 0.50],
                &mock7,
                &d7,
                Some(&id),
                Some(true),
                || true,
                || true
            ),
            RoiApplyOutcome::Applied
        );
        assert!(c7.armed.is_some());
        assert_eq!(
            c7.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock7,
                &d7,
                Some(&id),
                Some(true),
                || true,
                || true
            ),
            RoiApplyOutcome::Applied
        );
        assert!(c7.armed.is_none());
        assert!(!d7.join(format!("{}.json", filing_key(&id))).exists());

        for d in [d1, d2a, d2b, d3, d4, d5a, d5b, d6a, d6b, d7] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn roi_restore_rejects_clamped_third_value_and_retains_crash_record() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();
        let dir = temp_store("restore-clamped-third");
        let rec_path = dir.join(format!("{}.json", filing_key(&id)));
        let mock = MockRoiTransport::asus_default();
        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        // Simulate firmware clamping the restore ioctl to an unexpected 3rd
        // value (neither `applied` nor `displaced`).
        let third = RoiPair {
            rect: RoiRect {
                left: 20,
                top: 20,
                width: 300,
                height: 200,
            },
            auto: V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE,
        };
        mock.post_write_cur_override.set(Some(third));
        assert!(
            !core.restore_now(&mock, || true),
            "restore clamped to a third value must not report confirmed success"
        );
        assert!(
            rec_path.exists(),
            "unconfirmed clamped restore must retain the crash record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roi_reclaim_orphaned_on_open_still_runs_when_env_disables_new_roi_writes() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();
        let dir = temp_store("reclaim-under-rollback-env");
        let mock = MockRoiTransport::asus_default();
        let orig = mock.cur_pair.get();
        let mut crashed = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            crashed.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        drop(crashed);
        assert_ne!(mock.cur_pair.get(), orig);

        // Operator enables the rollback switch IRLUME_IR_FACE_ROI=0:
        // orphaned crash record MUST still recover, while new applies stay Disabled.
        let _off = EnvGuard::set("IRLUME_IR_FACE_ROI", "0");
        let dir_next = copy_record_to_fresh_store(&dir, &id, "reclaim-under-rollback-env-next");
        let mut next = RoiSessionCore::new("/dev/video2".into());
        assert!(next.reclaim_orphaned_on_open_with(
            &mock,
            &dir_next,
            Some(&id),
            Some(true),
            || true,
            || true,
        ));
        assert_eq!(mock.cur_pair.get(), orig);
        assert_eq!(
            next.apply_with(
                [0.25, 0.25, 0.75, 0.75],
                &mock,
                &dir_next,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Disabled
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_next);
    }

    #[test]
    #[ignore = "requires a physical Linux >= 6.15 UVC 1.50 IR camera with Face-AE ROI"]
    fn live_hardware_ir_roi_probe_and_restore_smoke() {
        crate::hostfs::test::host();
        let dev_path = std::env::var("IRLUME_TEST_IR_DEV").unwrap_or_else(|_| "/dev/video2".into());
        let dev = v4l::Device::with_path(&dev_path).expect("open physical IR V4L2 node");
        let transport = FdRoiTransport {
            fd: dev.handle().fd(),
        };
        let identity = crate::uvc_descriptor::identity_from_fd(dev.handle().fd()).ok();
        let dir = temp_store("live-hw-smoke");
        let mut core = RoiSessionCore::new(dev_path);
        let outcome = core.apply_with(
            [0.25, 0.25, 0.75, 0.75],
            &transport,
            &dir,
            identity.as_ref(),
            None,
            || true,
            || true,
        );
        eprintln!("live_hardware_ir_roi_probe_and_restore_smoke: outcome={outcome:?}");
        let mut can_remove_dir = true;
        if core.armed.is_some() {
            let restored = core.restore_now(&transport, || true);
            if outcome == RoiApplyOutcome::Applied {
                assert!(restored);
            }
            can_remove_dir = restored;
        }
        if can_remove_dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn rgb_roi_reset_disabled_valve_issues_zero_ioctls() {
        let _lock = env_lock();
        let _off = EnvGuard::set("IRLUME_RGB_ROI_RESET", "0");
        let mock = MockRoiTransport::asus_default();
        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Disabled
        );
        assert!(mock.queried_ids.borrow().is_empty());
        assert!(mock.get_which.borrow().is_empty());
        assert!(mock.writes.borrow().is_empty());

        let _off_ws = EnvGuard::set("IRLUME_RGB_ROI_RESET", " 0 ");
        assert!(!rgb_roi_reset_enabled());
        let _on = EnvGuard::set("IRLUME_RGB_ROI_RESET", "1");
        assert!(rgb_roi_reset_enabled());
    }

    #[test]
    fn rgb_roi_reset_skips_multi_streaming_interface_with_zero_ioctls() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");
        let mock = MockRoiTransport::asus_default();
        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, false, || true, || true),
            RgbRoiResetOutcome::Unsupported
        );
        assert!(mock.queried_ids.borrow().is_empty());
        assert!(mock.get_which.borrow().is_empty());
        assert!(mock.writes.borrow().is_empty());
    }

    #[test]
    fn rgb_roi_reset_probes_auto_first_and_skips_disabled_nexigo_rgb() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");
        let mock = MockRoiTransport::asus_default();
        *mock.auto_q.borrow_mut() = Ok(make_auto_query(v4l::v4l_sys::V4L2_CTRL_FLAG_DISABLED, 1));
        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Unsupported
        );
        assert_eq!(
            *mock.queried_ids.borrow(),
            vec![V4L2_CID_UVC_REGION_OF_INTEREST_AUTO],
            "must stop after DISABLED ROI_AUTO without touching ROI_RECT"
        );
        assert!(mock.get_which.borrow().is_empty());
        assert!(mock.writes.borrow().is_empty());
    }

    #[test]
    fn rgb_roi_reset_never_queries_min_val_and_noops_when_already_default() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");
        let mock = MockRoiTransport::asus_default();
        // Extra out-of-mask reserved bit (0x10) on CUR while masked bits match DEF (0x01).
        let mut cur = mock.def_pair.get();
        cur.auto = 0x11;
        mock.cur_pair.set(cur);
        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::AlreadyDefault
        );
        const V4L2_CTRL_WHICH_MIN_VAL: u32 = 0x0f02_0000;
        assert!(
            !mock.get_which.borrow().contains(&V4L2_CTRL_WHICH_MIN_VAL),
            "must never query V4L2_CTRL_WHICH_MIN_VAL"
        );
        assert_eq!(
            *mock.get_which.borrow(),
            vec![
                V4L2_CTRL_WHICH_MAX_VAL,
                V4L2_CTRL_WHICH_DEF_VAL,
                V4L2_CTRL_WHICH_CUR_VAL,
            ]
        );
        assert!(mock.writes.borrow().is_empty());
        assert!(core.armed.is_none());
    }

    #[test]
    fn rgb_roi_reset_rejects_def_outside_post_streamon_max_bounds() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");
        let mock = MockRoiTransport::asus_default();
        mock.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 1,
        });
        mock.def_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
            auto: 1,
        });
        mock.cur_pair.set(RoiPair {
            rect: RoiRect {
                left: 80,
                top: 60,
                width: 240,
                height: 200,
            },
            auto: 1,
        });
        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Skipped("invalid_def_bounds")
        );
        assert!(mock.writes.borrow().is_empty());
        assert!(core.armed.is_none());
    }

    #[test]
    fn rgb_roi_reset_commits_def_arms_raii_and_restores_on_quiescent_drop() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");
        let mock = MockRoiTransport::asus_default();
        let max_pair = RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x05,
        };
        let def_pair = RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x15, // reserved bit 0x10 must be masked out on write
        };
        let stale_cur = RoiPair {
            rect: RoiRect {
                left: 120,
                top: 80,
                width: 200,
                height: 160,
            },
            auto: 0x11, // reserved bit 0x10 must be masked out on restore
        };
        mock.max_pair.set(max_pair);
        mock.def_pair.set(def_pair);
        mock.cur_pair.set(stale_cur);
        *mock.auto_q.borrow_mut() = Ok(make_auto_query(0, 0x05));

        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        let expected_def = RoiPair {
            rect: def_pair.rect,
            auto: 0x05,
        };
        assert_eq!(*mock.writes.borrow(), vec![expected_def]);
        assert_eq!(mock.cur_pair.get(), expected_def);

        // One-shot per epoch: subsequent call must be a no-op with zero new writes.
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Skipped("already_checked")
        );
        assert_eq!(mock.writes.borrow().len(), 1);

        // Quiescent restore puts back masked displaced CUR.
        let producer = crate::capture_shutdown::Producer::for_test();
        core.set_producer(producer.clone());
        assert!(core.restore_now(&mock, || true));
        let expected_displaced = RoiPair {
            rect: stale_cur.rect,
            auto: 0x01,
        };
        assert_eq!(mock.cur_pair.get(), expected_displaced);
        assert_eq!(mock.writes.borrow().len(), 2);
        // Second restore is a no-op (armed was taken).
        assert!(!core.restore_now(&mock, || true));
    }

    #[test]
    fn rgb_roi_reset_restore_respects_non_clobbering_quiescence_lease_and_wire_safety() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");

        let setup_reset = || {
            let mock = MockRoiTransport::asus_default();
            mock.cur_pair.set(RoiPair {
                rect: RoiRect {
                    left: 100,
                    top: 60,
                    width: 240,
                    height: 200,
                },
                auto: 1,
            });
            let mut core = RgbRoiCore::new("/dev/video0".into());
            assert_eq!(
                core.check_and_reset_once_with(&mock, true, || true, || true),
                RgbRoiResetOutcome::Reset
            );
            (mock, core)
        };

        // 1. Non-clobbering (#426): another writer moved CUR during our session.
        let (mock1, mut core1) = setup_reset();
        let other = RoiPair {
            rect: RoiRect {
                left: 10,
                top: 20,
                width: 300,
                height: 220,
            },
            auto: 1,
        };
        mock1.cur_pair.set(other);
        assert!(!core1.restore_now(&mock1, || true));
        assert_eq!(mock1.writes.borrow().len(), 1);
        assert_eq!(mock1.cur_pair.get(), other);

        // 2. Non-quiescent producer withholds restore.
        let (mock2, mut core2) = setup_reset();
        let producer = crate::capture_shutdown::Producer::for_test();
        producer.begin().unwrap();
        core2.set_producer(producer);
        assert!(!core2.restore_now(&mock2, || true));
        assert_eq!(mock2.writes.borrow().len(), 1);

        // 3. Lease/fd invalidation skips restore with zero extra ioctls.
        let (mock3, mut core3) = setup_reset();
        let gets_before = mock3.get_which.borrow().len();
        assert!(!core3.restore_now(&mock3, || false));
        assert_eq!(mock3.get_which.borrow().len(), gets_before);
        assert_eq!(mock3.writes.borrow().len(), 1);

        // 4. Wire-unsafe displaced CUR (width == 0) must not arm restore or write back on Drop.
        let mock4 = MockRoiTransport::asus_default();
        mock4.cur_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 0,
                height: 0,
            },
            auto: 0,
        });
        let mut core4 = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core4.check_and_reset_once_with(&mock4, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        assert!(core4.armed.is_none());
        let gets_before_drop = mock4.get_which.borrow().len();
        assert!(!core4.restore_now(&mock4, || true));
        assert_eq!(mock4.get_which.borrow().len(), gets_before_drop);
        assert_eq!(mock4.writes.borrow().len(), 1);
    }

    #[test]
    fn rgb_roi_reset_readback_mismatch_handles_ignored_and_clamped_writes() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");

        // Case A: firmware silently ignores SET_CUR (stays at displaced).
        let mock_ign = MockRoiTransport::asus_default();
        let stale = RoiPair {
            rect: RoiRect {
                left: 64,
                top: 48,
                width: 200,
                height: 160,
            },
            auto: 1,
        };
        mock_ign.cur_pair.set(stale);
        mock_ign.ignore_writes.set(true);
        let mut core_ign = RgbRoiCore::new("/dev/video0".into());
        let ign_out = core_ign.check_and_reset_once_with(&mock_ign, true, || true, || true);
        assert_eq!(ign_out, RgbRoiResetOutcome::Skipped("readback_mismatch"));
        assert!(!ign_out.invalidates_warmup());
        assert_eq!(mock_ign.writes.borrow().len(), 1);
        assert!(core_ign.armed.is_none());

        // Case B: firmware clamps SET_CUR to a third rect; undo puts back displaced cleanly.
        // Hardware ROI moved before restoration, so callers must invalidate warm-up while
        // keeping RAII restoration unarmed.
        let mock_clamp = MockRoiTransport::asus_default();
        mock_clamp.cur_pair.set(stale);
        mock_clamp.post_write_cur_override.set(Some(RoiPair {
            rect: RoiRect {
                left: 32,
                top: 32,
                width: 320,
                height: 240,
            },
            auto: 1,
        }));
        let mut core_clamp = RgbRoiCore::new("/dev/video0".into());
        let clamp_out = core_clamp.check_and_reset_once_with(&mock_clamp, true, || true, || true);
        assert_eq!(
            clamp_out,
            RgbRoiResetOutcome::SkippedMoved("readback_mismatch")
        );
        assert!(
            clamp_out.invalidates_warmup(),
            "clamped write that moved ROI before undo must invalidate warm-up: {clamp_out:?}"
        );
        assert_eq!(mock_clamp.writes.borrow().len(), 2);
        assert_eq!(mock_clamp.cur_pair.get(), stale);
        assert!(core_clamp.armed.is_none());
    }

    #[test]
    fn rgb_roi_reset_accepts_non_ae_auto_bits_and_handles_on_recover() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");

        // Auto-Focus-only RGB camera (bit 3 = 0x08, no AE bit 0).
        let mock = MockRoiTransport::asus_default();
        *mock.auto_q.borrow_mut() = Ok(make_auto_query(0, 0x08));
        mock.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x08,
        });
        mock.def_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x08,
        });
        let stale = RoiPair {
            rect: RoiRect {
                left: 160,
                top: 120,
                width: 160,
                height: 120,
            },
            auto: 0x08,
        };
        mock.cur_pair.set(stale);

        let mut core = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        // Recovery while armed preserves original displaced pair and stays checked.
        let producer = crate::capture_shutdown::Producer::for_test();
        core.on_recover(producer);
        assert_eq!(
            core.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Skipped("already_checked")
        );
        assert!(core.restore_now(&mock, || true));
        assert_eq!(mock.cur_pair.get(), stale);

        // Recovery while unarmed re-enables one check on the next epoch.
        let mut core2 = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core2.check_and_reset_once_with(&mock, true, || false, || true),
            RgbRoiResetOutcome::Skipped("gate_refused")
        );
        core2.on_recover(crate::capture_shutdown::Producer::for_test());
        assert_eq!(
            core2.check_and_reset_once_with(&mock, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
    }

    #[test]
    fn rgb_roi_reset_handles_stuck_mismatch_ioctl_errors_wire_bounds_and_query_flags() {
        let _lock = env_lock();
        let _unset = EnvGuard::unset("IRLUME_RGB_ROI_RESET");

        // 1. Clamped write where undo fails (restore_fd_ok == false): arms stuck ROI
        // and returns SkippedArmed so warmup/retention invalidation still fires.
        let mock_stuck = MockRoiTransport::asus_default();
        let stale = RoiPair {
            rect: RoiRect {
                left: 64,
                top: 48,
                width: 200,
                height: 160,
            },
            auto: 1,
        };
        let clamped = RoiPair {
            rect: RoiRect {
                left: 16,
                top: 16,
                width: 320,
                height: 240,
            },
            auto: 1,
        };
        mock_stuck.cur_pair.set(stale);
        mock_stuck.post_write_cur_override.set(Some(clamped));
        let mut core_stuck = RgbRoiCore::new("/dev/video0".into());
        let outcome = core_stuck.check_and_reset_once_with(&mock_stuck, true, || true, || false);
        assert_eq!(
            outcome,
            RgbRoiResetOutcome::SkippedArmed("readback_mismatch")
        );
        assert!(outcome.invalidates_warmup());
        assert!(core_stuck.armed.is_some());
        assert!(core_stuck.restore_now(&mock_stuck, || true));
        assert_eq!(mock_stuck.cur_pair.get(), stale);

        // 2. set_ext_pair ERANGE and EIO return Skipped without arming or invalidating warmup.
        for (errno, expected) in [(libc::ERANGE, "erange"), (libc::EIO, "eio")] {
            let mock_err = MockRoiTransport::asus_default();
            mock_err.cur_pair.set(stale);
            mock_err.next_set_err.borrow_mut().push_back(Some(errno));
            let mut core_err = RgbRoiCore::new("/dev/video0".into());
            let out = core_err.check_and_reset_once_with(&mock_err, true, || true, || true);
            assert_eq!(out, RgbRoiResetOutcome::Skipped(expected));
            assert!(!out.invalidates_warmup());
            assert!(core_err.armed.is_none());
        }

        // 3. max_auto intersects auto_q.maximum with GET_MAX so out-of-query bits are masked out.
        let mock_mask = MockRoiTransport::asus_default();
        *mock_mask.auto_q.borrow_mut() = Ok(make_auto_query(0, 0x01));
        mock_mask.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x03, // wider than auto_q.maximum (0x01)
        });
        mock_mask.def_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 480,
            },
            auto: 0x03,
        });
        mock_mask.cur_pair.set(stale);
        let mut core_mask = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core_mask.check_and_reset_once_with(&mock_mask, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        assert_eq!(mock_mask.writes.borrow()[0].auto, 0x01);

        // 4. Negative auto_query flags and zero maximum reject as Unsupported.
        for (flags, max_mask) in [
            (v4l::v4l_sys::V4L2_CTRL_FLAG_READ_ONLY, 1),
            (v4l::v4l_sys::V4L2_CTRL_FLAG_INACTIVE, 1),
            (v4l::v4l_sys::V4L2_CTRL_FLAG_GRABBED, 1),
            (0, 0),
        ] {
            let mock_q = MockRoiTransport::asus_default();
            *mock_q.auto_q.borrow_mut() = Ok(make_auto_query(flags, max_mask));
            let mut core_q = RgbRoiCore::new("/dev/video0".into());
            assert_eq!(
                core_q.check_and_reset_once_with(&mock_q, true, || true, || true),
                RgbRoiResetOutcome::Unsupported
            );
            assert_eq!(
                *mock_q.queried_ids.borrow(),
                vec![V4L2_CID_UVC_REGION_OF_INTEREST_AUTO]
            );
        }

        // 5. roi_rect_wire_safe exact u16 inclusive boundaries.
        assert!(!roi_rect_wire_safe(RoiRect {
            left: -1,
            top: 0,
            width: 10,
            height: 10,
        }));
        assert!(!roi_rect_wire_safe(RoiRect {
            left: 0,
            top: -1,
            width: 10,
            height: 10,
        }));
        assert!(!roi_rect_wire_safe(RoiRect {
            left: 0,
            top: 0,
            width: 10,
            height: 0,
        }));
        assert!(roi_rect_wire_safe(RoiRect {
            left: 0,
            top: 0,
            width: 65_536,
            height: 65_536,
        }));
        assert!(!roi_rect_wire_safe(RoiRect {
            left: 1,
            top: 0,
            width: 65_536,
            height: 10,
        }));

        // 6. restore_now handles write error and readback mismatch cleanly without panic.
        let mock_rerr = MockRoiTransport::asus_default();
        mock_rerr.cur_pair.set(stale);
        let mut core_rerr = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core_rerr.check_and_reset_once_with(&mock_rerr, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        mock_rerr
            .next_set_err
            .borrow_mut()
            .push_back(Some(libc::ERANGE));
        assert!(!core_rerr.restore_now(&mock_rerr, || true));

        let mock_rmis = MockRoiTransport::asus_default();
        mock_rmis.cur_pair.set(stale);
        let mut core_rmis = RgbRoiCore::new("/dev/video0".into());
        assert_eq!(
            core_rmis.check_and_reset_once_with(&mock_rmis, true, || true, || true),
            RgbRoiResetOutcome::Reset
        );
        mock_rmis.ignore_writes.set(true);
        assert!(!core_rmis.restore_now(&mock_rmis, || true));
    }

    #[test]
    #[ignore = "requires a physical Linux >= 6.15 UVC 1.50 single-VS RGB camera with CT_REGION_OF_INTEREST_CONTROL"]
    fn live_hardware_rgb_roi_stale_reset_smoke() {
        use v4l::io::traits::CaptureStream;

        crate::hostfs::test::host();
        let dev_path =
            std::env::var("IRLUME_TEST_RGB_DEV").unwrap_or_else(|_| "/dev/video0".into());
        let dev = v4l::Device::with_path(&dev_path).expect("open physical RGB V4L2 node");
        let fd = dev.handle().fd();
        let transport = FdRoiTransport { fd };
        let single_vs = crate::uvc_descriptor::identity_from_fd(fd)
            .ok()
            .is_some_and(|id| id.has_single_streaming_interface());
        assert!(
            single_vs,
            "{dev_path} must be a single-streaming-interface UVC RGB camera"
        );

        // Restore the pre-test ROI after STREAMOFF (declared after `dev` so the
        // fd stays open, and before `stream` so `stream` drops first on panic).
        struct OriginalRoiGuard {
            fd: std::os::fd::RawFd,
            original: RoiPair,
        }
        impl Drop for OriginalRoiGuard {
            fn drop(&mut self) {
                if roi_rect_wire_safe(self.original.rect) {
                    let _ = FdRoiTransport { fd: self.fd }.set_ext_pair(self.original);
                }
            }
        }
        let mut _restore_original: Option<OriginalRoiGuard> = None;

        // Start and prime a real V4L2 capture stream so post-STREAMON ROI
        // bounds (for example ASUS 3277:0059) are live before probing/resetting.
        let mut stream =
            v4l::io::mmap::Stream::with_buffers(&dev, v4l::buffer::Type::VideoCapture, 4)
                .expect("start physical RGB V4L2 stream");
        let _ = stream
            .next()
            .expect("dequeue first post-STREAMON RGB frame");

        let auto_q = transport
            .query_ext_ctrl(V4L2_CID_UVC_REGION_OF_INTEREST_AUTO)
            .expect("query RGB ROI_AUTO post-STREAMON");
        assert!(
            auto_q.flags
                & (v4l::v4l_sys::V4L2_CTRL_FLAG_DISABLED | v4l::v4l_sys::V4L2_CTRL_FLAG_READ_ONLY)
                == 0,
            "RGB ROI_AUTO control must be active and writable post-STREAMON"
        );
        let max_pair = transport
            .get_ext_pair(V4L2_CTRL_WHICH_MAX_VAL)
            .expect("read post-STREAMON ROI MAX");
        let def_pair = transport
            .get_ext_pair(V4L2_CTRL_WHICH_DEF_VAL)
            .expect("read post-STREAMON ROI DEF");
        let max_auto = max_pair.auto & (auto_q.maximum.max(0) as u32);
        assert_ne!(max_auto, 0, "RGB ROI_AUTO mask must be non-zero");
        let target_def = RoiPair {
            rect: def_pair.rect,
            auto: def_pair.auto & max_auto,
        };
        let original_cur = transport
            .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
            .expect("read post-STREAMON ROI CUR");
        _restore_original = Some(OriginalRoiGuard {
            fd,
            original: RoiPair {
                rect: original_cur.rect,
                auto: original_cur.auto & max_auto,
            },
        });

        // Arrange a genuinely stale post-STREAMON ROI distinct from target_def.
        let displaced = if !original_cur.matches_masked(target_def, max_auto) {
            RoiPair {
                rect: original_cur.rect,
                auto: original_cur.auto & max_auto,
            }
        } else {
            let max_r = max_pair.rect;
            let half_w = ((max_r.width / 2) & !1).max(1);
            let half_h = ((max_r.height / 2) & !1).max(1);
            let dx = i32::try_from((max_r.width - half_w) / 2).expect("ROI offset fits i32");
            let dy = i32::try_from((max_r.height - half_h) / 2).expect("ROI offset fits i32");
            let inset_rect = RoiRect {
                left: max_r.left.saturating_add(dx).max(max_r.left),
                top: max_r.top.saturating_add(dy).max(max_r.top),
                width: half_w,
                height: half_h,
            };
            let stale_rect = if inset_rect != target_def.rect {
                inset_rect
            } else {
                max_r
            };
            assert_ne!(
                stale_rect, target_def.rect,
                "cannot construct a distinct in-bounds stale ROI within {max_r:?}"
            );
            let stale = RoiPair {
                rect: stale_rect,
                auto: target_def.auto,
            };
            transport
                .set_ext_pair(stale)
                .expect("arrange stale post-STREAMON RGB ROI");
            let arranged = transport
                .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
                .expect("read back arranged stale RGB ROI");
            assert!(
                !arranged.matches_masked(target_def, max_auto),
                "arranged stale ROI must differ from DEF ({target_def:?}), got {arranged:?}"
            );
            RoiPair {
                rect: arranged.rect,
                auto: arranged.auto & max_auto,
            }
        };

        let mut core = RgbRoiCore::new(dev_path);
        let outcome = core.check_and_reset_once_with(&transport, single_vs, || true, || true);
        eprintln!("live_hardware_rgb_roi_stale_reset_smoke: outcome={outcome:?}");
        assert_eq!(
            outcome,
            RgbRoiResetOutcome::Reset,
            "expected post-STREAMON stale RGB ROI reset, got {outcome:?}"
        );
        assert!(core.armed.is_some(), "reset must arm RAII restore");
        let after_reset = transport
            .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
            .expect("read back reset RGB ROI");
        assert!(
            after_reset.matches_masked(target_def, max_auto),
            "post-reset ROI must match DEF ({target_def:?}), got {after_reset:?}"
        );

        // Stop the stream (STREAMOFF) before restoring, matching production drop order.
        drop(stream);
        assert!(
            core.restore_now(&transport, || true),
            "post-STREAMOFF restore must reinstate displaced ROI"
        );
        let after_restore = transport
            .get_ext_pair(V4L2_CTRL_WHICH_CUR_VAL)
            .expect("read back restored RGB ROI");
        assert!(
            after_restore.matches_masked(displaced, max_auto),
            "post-restore ROI must match displaced ({displaced:?}), got {after_restore:?}"
        );
    }

    #[test]
    fn ir_roi_intersects_query_max_auto_and_masks_displaced_and_def_auto() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let store = temp_store("ir-roi-max-auto-mask");
        let id = test_identity();

        let mock = MockRoiTransport::asus_default();
        // query_ext_ctrl advertises only bit 0 (AE = 0x01), while MAX_VAL
        // reports extra unsupported bits (0x0003_00FF), and CUR/DEF carry
        // stray upper bits (0x0000_000F).
        let _ = mock.auto_q.replace(Ok(make_auto_query(0, 0x01)));
        mock.max_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 400,
            },
            auto: 0x0003_00FF,
        });
        mock.def_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 400,
            },
            auto: 0x0F,
        });
        mock.cur_pair.set(RoiPair {
            rect: RoiRect {
                left: 0,
                top: 0,
                width: 640,
                height: 400,
            },
            auto: 0x0F,
        });

        let mut core = RoiSessionCore::new("/dev/video2".into());
        assert_eq!(
            core.apply_with(
                [0.25, 0.20, 0.75, 0.80],
                &mock,
                &store,
                Some(&id),
                Some(true),
                || true,
                || true,
            ),
            RoiApplyOutcome::Applied
        );
        let armed = core.armed.expect("applied write must arm restore");
        assert_eq!(
            armed.max_auto, 0x01,
            "max_auto must intersect query maximum"
        );
        assert_eq!(
            armed.displaced.auto, 0x01,
            "displaced.auto must be masked with intersected max_auto"
        );
        assert_eq!(
            armed.def.auto, 0x01,
            "def.auto must be masked with intersected max_auto"
        );

        // Copy record to a fresh store to test reclaim_orphaned_on_open_with too.
        let crash_store = copy_record_to_fresh_store(&store, &id, "ir-roi-reclaim-mask");
        let mut reclaim_core = RoiSessionCore::new("/dev/video2".into());
        assert!(reclaim_core.reclaim_orphaned_on_open_with(
            &mock,
            &crash_store,
            Some(&id),
            Some(true),
            || true,
            || true,
        ));
        let last_write = *mock.writes.borrow().last().expect("restore write");
        assert_eq!(
            last_write.auto, 0x01,
            "reclaim restore must mask displaced.auto with intersected max_auto"
        );

        let _ = std::fs::remove_dir_all(&store);
        let _ = std::fs::remove_dir_all(&crash_store);
    }

    #[test]
    fn ir_roi_zero_initialized_cur_falls_back_to_wire_safe_def_and_never_writes_wire_unsafe_rect() {
        let _lock = env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = EnvGuard::unset("IRLUME_IR_FACE_ROI");
        let id = test_identity();

        let zero_rect = RoiRect {
            left: 0,
            top: 0,
            width: 0,
            height: 0,
        };
        let full_rect = RoiRect {
            left: 0,
            top: 0,
            width: 640,
            height: 400,
        };

        // Case 1: Zero-initialized CUR {0,0,0,0}, wire-safe DEF {0,0,640,400}.
        // restore_now must NEVER write {0,0,0,0}; it falls back directly to DEF.
        {
            let store = temp_store("ir-roi-zero-cur-restore");
            let mock = MockRoiTransport::asus_default();
            mock.cur_pair.set(RoiPair {
                rect: zero_rect,
                auto: 0,
            });
            let mut core = RoiSessionCore::new("/dev/video2".into());
            assert_eq!(
                core.apply_with(
                    [0.25, 0.20, 0.75, 0.80],
                    &mock,
                    &store,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::Applied
            );
            assert!(core.restore_now(&mock, || true));
            let writes = mock.writes.borrow();
            assert_eq!(writes.len(), 2, "apply + DEF fallback restore: {writes:?}");
            assert!(
                writes.iter().all(|p| roi_rect_wire_safe(p.rect)),
                "must never write wire-unsafe {{0,0,0,0}} rect: {writes:?}"
            );
            assert_eq!(writes[1].rect, full_rect);
            let _ = std::fs::remove_dir_all(&store);
        }

        // Case 2: Wire-safe displaced returns -EINVAL -> falls back to wire-safe DEF.
        {
            let store = temp_store("ir-roi-einval-fallback");
            let mock = MockRoiTransport::asus_default();
            let mut core = RoiSessionCore::new("/dev/video2".into());
            assert_eq!(
                core.apply_with(
                    [0.25, 0.20, 0.75, 0.80],
                    &mock,
                    &store,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::Applied
            );
            mock.next_set_err.borrow_mut().push_back(Some(libc::EINVAL));
            assert!(
                core.restore_now(&mock, || true),
                "-EINVAL on displaced restore must fall back to wire-safe DEF"
            );
            assert_eq!(mock.writes.borrow().len(), 3);
            let _ = std::fs::remove_dir_all(&store);
        }

        // Case 3: Both displaced CUR and DEF are wire-unsafe {0,0,0,0} ->
        // restore_now must issue ZERO restore writes and return false.
        {
            let store = temp_store("ir-roi-both-unsafe");
            let mock = MockRoiTransport::asus_default();
            mock.cur_pair.set(RoiPair {
                rect: zero_rect,
                auto: 0,
            });
            mock.def_pair.set(RoiPair {
                rect: zero_rect,
                auto: 0,
            });
            let mut core = RoiSessionCore::new("/dev/video2".into());
            assert_eq!(
                core.apply_with(
                    [0.25, 0.20, 0.75, 0.80],
                    &mock,
                    &store,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::Applied
            );
            assert_eq!(mock.writes.borrow().len(), 1);
            assert!(!core.restore_now(&mock, || true));
            assert_eq!(
                mock.writes.borrow().len(),
                1,
                "must never call set_ext_pair(def_pair) when def_pair.rect is wire-unsafe"
            );
            let _ = std::fs::remove_dir_all(&store);
        }

        // Case 4: apply_with readback mismatch undo with zero-initialized CUR
        // falls back to wire-safe DEF without writing {0,0,0,0}.
        {
            let store = temp_store("ir-roi-undo-zero-cur");
            let mock = MockRoiTransport::asus_default();
            mock.cur_pair.set(RoiPair {
                rect: zero_rect,
                auto: 0,
            });
            // Force readback mismatch on apply_with (firmware clamped rect).
            mock.post_write_cur_override.set(Some(RoiPair {
                rect: RoiRect {
                    left: 10,
                    top: 10,
                    width: 100,
                    height: 100,
                },
                auto: 1,
            }));
            let mut core = RoiSessionCore::new("/dev/video2".into());
            assert_eq!(
                core.apply_with(
                    [0.25, 0.20, 0.75, 0.80],
                    &mock,
                    &store,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::CircuitBroken("readback_mismatch")
            );
            let writes = mock.writes.borrow();
            assert_eq!(writes.len(), 2, "apply + DEF fallback undo: {writes:?}");
            assert!(
                writes.iter().all(|p| roi_rect_wire_safe(p.rect)),
                "apply_with undo must never write wire-unsafe rect: {writes:?}"
            );
            assert_eq!(writes[1].rect, full_rect);
            assert!(
                core.armed.is_none(),
                "confirmed DEF fallback undo must disarm and clean up"
            );
            let _ = std::fs::remove_dir_all(&store);
        }

        // Case 5: Firmware-ignored write on zero-initialized CUR leaves CUR at
        // displaced; apply_with must NOT issue an undo write that mutates
        // hardware to DEF.
        {
            let store = temp_store("ir-roi-ignored-zero-cur");
            let mock = MockRoiTransport::asus_default();
            mock.cur_pair.set(RoiPair {
                rect: zero_rect,
                auto: 0,
            });
            mock.ignore_writes.set(true);
            let mut core = RoiSessionCore::new("/dev/video2".into());
            assert_eq!(
                core.apply_with(
                    [0.25, 0.20, 0.75, 0.80],
                    &mock,
                    &store,
                    Some(&id),
                    Some(true),
                    || true,
                    || true,
                ),
                RoiApplyOutcome::CircuitBroken("readback_mismatch")
            );
            assert_eq!(
                mock.writes.borrow().len(),
                1,
                "firmware-ignored write staying at displaced must not issue an undo write: {:?}",
                mock.writes.borrow()
            );
            assert!(core.armed.is_none());
            let _ = std::fs::remove_dir_all(&store);
        }
    }

    #[test]
    fn roi_store_slot_lock_excludes_when_transient_serial_read_differs() {
        let store = temp_store("lock-serial-stable");
        let id_with_serial = test_identity();
        assert!(id_with_serial.serial.is_some());
        let mut id_without_serial = test_identity();
        id_without_serial.serial = None;

        let LockAcquire::Acquired(slot) = RoiStoreSlot::acquire(&store, &id_with_serial) else {
            panic!("first acquire with serial must succeed");
        };
        assert_eq!(
            slot.record_path,
            store.join(format!("{}.json", filing_key(&id_with_serial))),
            "record path remains keyed by filing_key"
        );
        assert!(
            matches!(
                RoiStoreSlot::acquire(&store, &id_without_serial),
                LockAcquire::Contended
            ),
            "second acquire without transient serial must contend on the same synchronization_key lock"
        );
        drop(slot);

        assert!(
            matches!(
                RoiStoreSlot::acquire(&store, &id_without_serial),
                LockAcquire::Acquired(_)
            ),
            "lock must be acquirable once released"
        );
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn roi_store_slot_publish_clears_stale_temp_file_on_eexist() {
        let store = temp_store("publish-stale-tmp");
        std::fs::create_dir_all(&store).expect("create temp store");
        let tmp = store.join(".ir-roi-tmp-stale.json");
        let record_path = store.join("record.json");
        std::fs::write(&tmp, b"stale partial write from crashed pid").expect("plant stale temp");

        assert!(
            RoiStoreSlot::write_and_rename_temp(&tmp, &record_path, b"{\"ok\":true}"),
            "publish helper must clear stale EEXIST temp file and rename record"
        );
        assert!(!tmp.exists(), "temp file must be renamed away");
        assert_eq!(
            std::fs::read(&record_path).expect("read published record"),
            b"{\"ok\":true}"
        );
        let _ = std::fs::remove_dir_all(&store);
    }
}
