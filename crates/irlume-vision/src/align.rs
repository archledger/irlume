// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Face alignment to the canonical ArcFace 112x112 template, plus the
//! preprocessing and similarity scoring around it.
//!
//! AuraFace inherits InsightFace's expected geometry, so we fit a 2-D similarity
//! transform (scale + rotation + translation, no shear/reflection) from the
//! detected 5 landmarks onto the standard ArcFace reference points, then sample a
//! 112x112 chip. Getting this EXACTLY right is the Phase-1 make-or-break: a wrong
//! template, channel order, or normalization silently wrecks the embeddings
//! (the "identical images score 0.6" symptom). The `selftest align` gate exists
//! to catch exactly that.

use subtle::{Choice, ConditionallySelectable, ConstantTimeGreater};

use crate::Landmarks5;

/// Canonical ArcFace 5-point reference landmarks for a 112x112 chip
/// (left eye, right eye, nose tip, left mouth corner, right mouth corner).
/// These are the InsightFace `arcface_src` constants; do not "tidy" them.
pub const ARCFACE_REF_112: Landmarks5 = [
    (38.2946, 51.6963),
    (73.5318, 51.5014),
    (56.0252, 71.7366),
    (41.5493, 92.3655),
    (70.7299, 92.2041),
];

/// Output chip side length.
pub const OUT_SIZE: u32 = 112;

/// Channel order fed to the recognition net. InsightFace ArcFace recognition
/// models were exported with `blobFromImage(..., swapRB=true)`, i.e. **RGB**.
/// If the Phase-1 self-test or a two-photo match test shows collapsed genuine
/// scores, flip this and re-test; it is the most common alignment-stage bug.
pub const INPUT_IS_RGB: bool = true;

/// A 2x3 affine transform, row-major: maps (x,y) -> (m0·x+m1·y+m2, m3·x+m4·y+m5).
#[derive(Clone, Copy, Debug)]
pub struct Affine2 {
    pub m: [f32; 6],
}

impl Affine2 {
    #[inline]
    pub fn apply(&self, x: f32, y: f32) -> (f32, f32) {
        let m = &self.m;
        (m[0] * x + m[1] * y + m[2], m[3] * x + m[4] * y + m[5])
    }

    /// Invert the affine. Returns `None` if the linear part is singular.
    pub fn invert(&self) -> Option<Affine2> {
        let m = &self.m;
        let det = m[0] * m[4] - m[1] * m[3];
        if det.abs() < 1e-12 {
            return None;
        }
        let inv_det = 1.0 / det;
        let (i00, i01) = (m[4] * inv_det, -m[1] * inv_det);
        let (i10, i11) = (-m[3] * inv_det, m[0] * inv_det);
        Some(Affine2 {
            m: [
                i00,
                i01,
                -(i00 * m[2] + i01 * m[5]),
                i10,
                i11,
                -(i10 * m[2] + i11 * m[5]),
            ],
        })
    }
}

/// Least-squares 2-D similarity transform mapping `src` onto `dst`.
///
/// Model (no reflection): X = a·x − b·y + tx,  Y = b·x + a·y + ty.
/// Each correspondence gives two linear rows in the unknowns θ = `[a, b, tx, ty]`;
/// we solve the 4x4 normal equations directly (no SVD needed for a non-reflective
/// similarity; equivalent to the Umeyama/`skimage.SimilarityTransform` result).
///
/// # Panics
///
/// Panics if `src` and `dst` have different lengths. Each source point must be
/// paired with exactly one destination point for the correspondence rows to be
/// well formed.
pub fn estimate_similarity(src: &[(f32, f32)], dst: &[(f32, f32)]) -> Option<Affine2> {
    assert_eq!(src.len(), dst.len());
    let mut n = [[0.0f64; 4]; 4]; // AᵀA
    let mut rhs = [0.0f64; 4]; // Aᵀc
    for (&(x, y), &(bx, by)) in src.iter().zip(dst) {
        let (x, y, bx, by) = (x as f64, y as f64, bx as f64, by as f64);
        let rows = [([x, -y, 1.0, 0.0], bx), ([y, x, 0.0, 1.0], by)];
        for (r, t) in rows {
            for i in 0..4 {
                for j in 0..4 {
                    n[i][j] += r[i] * r[j];
                }
                rhs[i] += r[i] * t;
            }
        }
    }
    let theta = solve4(n, rhs)?;
    let (a, b, tx, ty) = (
        theta[0] as f32,
        theta[1] as f32,
        theta[2] as f32,
        theta[3] as f32,
    );
    Some(Affine2 {
        m: [a, -b, tx, b, a, ty],
    })
}

/// Solve a 4x4 system via Gaussian elimination with partial pivoting.
fn solve4(mut a: [[f64; 4]; 4], mut b: [f64; 4]) -> Option<[f64; 4]> {
    for col in 0..4 {
        let mut piv = col;
        for r in (col + 1)..4 {
            if a[r][col].abs() > a[piv][col].abs() {
                piv = r;
            }
        }
        if a[piv][col].abs() < 1e-15 {
            return None;
        }
        a.swap(col, piv);
        b.swap(col, piv);
        for r in 0..4 {
            if r == col {
                continue;
            }
            let f = a[r][col] / a[col][col];
            let pivot = a[col];
            for (c, arc) in a[r].iter_mut().enumerate().skip(col) {
                *arc -= f * pivot[c];
            }
            b[r] -= f * b[col];
        }
    }
    Some([
        b[0] / a[0][0],
        b[1] / a[1][1],
        b[2] / a[2][2],
        b[3] / a[3][3],
    ])
}

/// An interleaved RGB8 image view (the RGB capture frame).
pub struct RgbView<'a> {
    pub data: &'a [u8], // width*height*3, R,G,B
    pub width: u32,
    pub height: u32,
}

impl RgbView<'_> {
    #[inline]
    fn pixel(&self, x: i32, y: i32) -> [f32; 3] {
        // A degenerate frame (0 width/height, or a data buffer shorter than
        // width*height*3, from a misbehaving V4L2 driver) would otherwise panic
        // here: clamp(0, -1) inverts its bounds, and the index runs past the
        // slice. Both guard to black, so a bad frame degrades to "no face" (the
        // password fallback) instead of crashing the root daemon.
        if self.width == 0 || self.height == 0 {
            return [0.0; 3];
        }
        let x = x.clamp(0, i32::try_from(self.width).map_or(i32::MAX, |v| v - 1)) as usize;
        let y = y.clamp(0, i32::try_from(self.height).map_or(i32::MAX, |v| v - 1)) as usize;
        let i = (y * self.width as usize + x) * 3;
        match self.data.get(i..i + 3) {
            Some(px) => [px[0] as f32, px[1] as f32, px[2] as f32],
            None => [0.0; 3],
        }
    }

    /// Bilinear-sample the RGB image at fractional (x, y), edge-clamped.
    #[inline]
    pub fn sample_bilinear(&self, x: f32, y: f32) -> [f32; 3] {
        let (x0, y0) = (x.floor() as i32, y.floor() as i32);
        let (dx, dy) = (x - x0 as f32, y - y0 as f32);
        let p00 = self.pixel(x0, y0);
        let p10 = self.pixel(x0.saturating_add(1), y0);
        let p01 = self.pixel(x0, y0.saturating_add(1));
        let p11 = self.pixel(x0.saturating_add(1), y0.saturating_add(1));
        let mut out = [0.0f32; 3];
        for c in 0..3 {
            let top = p00[c] * (1.0 - dx) + p10[c] * dx;
            let bot = p01[c] * (1.0 - dx) + p11[c] * dx;
            out[c] = top * (1.0 - dy) + bot * dy;
        }
        out
    }
}

/// A grey 8-bit frame view (the IR capture shape: width*height bytes, no
/// RGB expansion). `sample_bilinear` returns luma replicated to RGB —
/// arithmetically identical to sampling a `grey_to_rgb`-expanded `RgbView`,
/// at one-third the memory traffic and no full-frame copy.
pub struct Grey8View<'a> {
    pub data: &'a [u8], // width*height
    pub width: u32,
    pub height: u32,
}

impl Grey8View<'_> {
    #[inline]
    fn luma(&self, x: i32, y: i32) -> f32 {
        if self.width == 0 || self.height == 0 {
            return 0.0;
        }
        let x = x.clamp(0, i32::try_from(self.width).map_or(i32::MAX, |v| v - 1)) as usize;
        let y = y.clamp(0, i32::try_from(self.height).map_or(i32::MAX, |v| v - 1)) as usize;
        let i = y * self.width as usize + x;
        self.data.get(i).map(|&p| p as f32).unwrap_or(0.0)
    }

    /// Bilinear luma at fractional (x, y), edge-clamped.
    #[inline]
    pub fn sample_bilinear_grey(&self, x: f32, y: f32) -> f32 {
        let (x0, y0) = (x.floor() as i32, y.floor() as i32);
        let (dx, dy) = (x - x0 as f32, y - y0 as f32);
        let p00 = self.luma(x0, y0);
        let p10 = self.luma(x0.saturating_add(1), y0);
        let p01 = self.luma(x0, y0.saturating_add(1));
        let p11 = self.luma(x0.saturating_add(1), y0.saturating_add(1));
        let top = p00 * (1.0 - dx) + p10 * dx;
        let bot = p01 * (1.0 - dx) + p11 * dx;
        top * (1.0 - dy) + bot * dy
    }

    /// Equivalent of [`RgbView::sample_bilinear`] for grey input: luma in all
    /// three channels, identical arithmetic to sampling a tripled-grey RgbView.
    #[inline]
    pub fn sample_bilinear(&self, x: f32, y: f32) -> [f32; 3] {
        let g = self.sample_bilinear_grey(x, y);
        [g, g, g]
    }
}

/// Either frame layout, for consumers that run on both RGB and IR frames
/// (the detector is the main one). `sample_bilinear` dispatches to the
/// concrete view; for grey frames this avoids the `grey_to_rgb` full-frame
/// expansion entirely.
pub enum FrameView<'a> {
    Rgb(RgbView<'a>),
    Grey(Grey8View<'a>),
}

impl FrameView<'_> {
    #[inline]
    pub fn width(&self) -> u32 {
        match self {
            FrameView::Rgb(v) => v.width,
            FrameView::Grey(v) => v.width,
        }
    }

    #[inline]
    pub fn height(&self) -> u32 {
        match self {
            FrameView::Rgb(v) => v.height,
            FrameView::Grey(v) => v.height,
        }
    }

    /// Same contract and arithmetic as the concrete views' method.
    #[inline]
    pub fn sample_bilinear(&self, x: f32, y: f32) -> [f32; 3] {
        match self {
            FrameView::Rgb(v) => v.sample_bilinear(x, y),
            FrameView::Grey(v) => v.sample_bilinear(x, y),
        }
    }

    /// Borrow the RGB view when the frame is genuinely RGB.
    pub fn as_rgb(&self) -> Option<&RgbView<'_>> {
        match self {
            FrameView::Rgb(v) => Some(v),
            FrameView::Grey(_) => None,
        }
    }
}

impl<'a> From<RgbView<'a>> for FrameView<'a> {
    fn from(v: RgbView<'a>) -> Self {
        FrameView::Rgb(v)
    }
}

impl<'a> From<Grey8View<'a>> for FrameView<'a> {
    fn from(v: Grey8View<'a>) -> Self {
        FrameView::Grey(v)
    }
}

/// Align `frame` to the ArcFace template using `src` landmarks; return a
/// 112x112x3 interleaved chip in **RGB** order (u8). Deterministic for fixed
/// inputs (the property the Phase-1 identity gate relies on).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn align_to_arcface(frame: &RgbView, src: &Landmarks5) -> irlume_common::Result<Vec<u8>> {
    // A NaN landmark slides through the least-squares fit as a NaN transform
    // that the pivoted solve does not always reject, and the sampler then
    // returns an all-black chip as Ok (measured with the historical
    // `landmark_failure_probe` example in `irlume-auth`, retired in `b10d1933`
    // / pre-removal tree `2a195b87`, archived in
    // `docs/pad-results/2026-08-05-landmark-failure-modes.md`). An alignment
    // from coordinates that do not exist is the same refusal as a degenerate one.
    if !src.iter().all(|&(x, y)| x.is_finite() && y.is_finite()) {
        return Err(irlume_common::Error::Protocol(
            "degenerate landmark geometry".into(),
        ));
    }
    let inv = estimate_similarity(src, &ARCFACE_REF_112)
        .and_then(|t| t.invert())
        .ok_or_else(|| irlume_common::Error::Protocol("degenerate landmark geometry".into()))?;
    let n = OUT_SIZE as usize;
    let mut chip = vec![0u8; n * n * 3];
    for v in 0..n {
        for u in 0..n {
            let (sx, sy) = inv.apply(u as f32, v as f32);
            let p = frame.sample_bilinear(sx, sy);
            let o = (v * n + u) * 3;
            for c in 0..3 {
                chip[o + c] = p[c].round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    Ok(chip)
}

/// Preprocess an aligned 112x112 RGB chip into the NCHW f32 tensor the net wants:
/// planar `[1,3,112,112]`, `(px − 127.5) / 128.0`, channel order per [`INPUT_IS_RGB`].
/// The divisor is deliberately /128.0 (not the InsightFace reference's /127.5
/// for unbaked graphs); see the `embed` doc for the measured-acceptance record.
/// FROZEN with the match thresholds and stored templates — do not change.
pub fn preprocess_arcface(chip_rgb: &[u8]) -> Vec<f32> {
    let n = (OUT_SIZE * OUT_SIZE) as usize;
    debug_assert_eq!(chip_rgb.len(), n * 3);
    let mut t = vec![0.0f32; 3 * n];
    // Destination channel planes: RGB if INPUT_IS_RGB else BGR.
    let plane_src = if INPUT_IS_RGB {
        [0usize, 1, 2]
    } else {
        [2, 1, 0]
    };
    for (plane, &src_c) in plane_src.iter().enumerate() {
        let base = plane * n;
        for px in 0..n {
            t[base + px] = (chip_rgb[px * 3 + src_c] as f32 - 127.5) / 128.0;
        }
    }
    t
}

/// Horizontally mirror a 112×112×3 RGB chip (for test-time-augmentation: embed
/// a face and its mirror, then average the two embeddings, a standard ArcFace
/// inference trick that cuts false rejects for free, no retraining).
pub fn flip_h(chip: &[u8]) -> Vec<u8> {
    let n = OUT_SIZE as usize;
    let mut out = vec![0u8; chip.len()];
    for y in 0..n {
        for x in 0..n {
            let src = (y * n + x) * 3;
            let dst = (y * n + (n - 1 - x)) * 3;
            if src + 2 < chip.len() && dst + 2 < chip.len() {
                out[dst] = chip[src];
                out[dst + 1] = chip[src + 1];
                out[dst + 2] = chip[src + 2];
            }
        }
    }
    out
}

/// Normalize a finite, nonzero embedding without overflowing its norm.
/// Returns `None` for empty, zero, or non-finite vectors. Dimensions and
/// embedding-space compatibility remain the caller's responsibility.
pub fn normalize_embedding(values: &[f32]) -> Option<Vec<f32>> {
    let mut squared_norm = 0.0f64;
    for &value in values {
        if !value.is_finite() {
            return None;
        }
        squared_norm += f64::from(value) * f64::from(value);
    }
    if squared_norm == 0.0 {
        return None;
    }
    let norm = squared_norm.sqrt();
    Some(
        values
            .iter()
            .map(|&v| (f64::from(v) / norm) as f32)
            .collect(),
    )
}

/// Cosine similarity of two L2-normalized embeddings = dot product, clamped.
/// Mismatched lengths return -1.0 (a definitive non-match) rather than
/// panicking; see the guard below.
///
/// Written as an 8-lane unrolled fold so LLVM auto-vectorizes it to SSE/AVX
/// under `target-cpu` / `target-feature=+avx2` (see `.cargo/config.toml`). For
/// a 512-D vector this is already negligible vs ONNX inference; the real
/// acceleration is the ONNX Runtime execution provider, not this loop.
pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    // Embeddings of different lengths are never a real match: it means a
    // swapped recognizer model (a different output dimension, which the daemon
    // allows with a warning) or a truncated stored template. Return a
    // definitive non-match (the cosine minimum, below any positive threshold)
    // instead of indexing past the shorter slice and panicking the root daemon
    // into a crash loop. The IR path already filters by dimension upstream
    // (`Enrollment::ir_scans_for`); this guards the RGB and identify paths too.
    if a.len() != b.len() {
        return -1.0;
    }
    let mut acc = [0.0f32; 8];
    let chunks = a.len() / 8;
    for k in 0..chunks {
        let base = k * 8;
        for l in 0..8 {
            acc[l] += a[base + l] * b[base + l];
        }
    }
    let mut dot: f32 = acc.iter().sum();
    for i in (chunks * 8)..a.len() {
        dot += a[i] * b[i];
    }
    dot.clamp(-1.0, 1.0)
}

/// Fixed-point Q15 scale factor (`i16::MAX`).
pub const Q15_SCALE: i64 = 32_767;
/// Fixed-point Q30 scale factor (`Q15_SCALE * Q15_SCALE`).
pub const Q30_SCALE: i64 = Q15_SCALE * Q15_SCALE;
/// Minimum clamped Q30 dot product (`-Q30_SCALE`).
pub const Q30_MIN: i64 = -Q30_SCALE;
/// Maximum supported embedding dimension for Q15 dot products (`|D| <= 4096 * 2^30 << i64::MAX`).
pub const Q15_MAX_DIM: usize = 4096;

/// In-memory Q15 (`i16`) quantized representation of a unit-norm embedding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Q15Embedding(pub Vec<i16>);

/// Quantize a finite unit-norm embedding into symmetric Q15 (`[-32767, 32767]`) coordinates.
///
/// Returns `None` if `unit` is empty or contains any non-finite (`NaN`/`Inf`) entry.
/// Finite coordinates outside `[-1.0, 1.0]` are clamped before scaling.
pub fn quantize_q15(unit: &[f32]) -> Option<Q15Embedding> {
    if unit.is_empty() || unit.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let scale = Q15_SCALE as f64;
    let coords = unit
        .iter()
        .map(|&v| {
            let clamped = f64::from(v.clamp(-1.0, 1.0));
            (clamped * scale).round() as i16
        })
        .collect();
    Some(Q15Embedding(coords))
}

#[inline]
fn ordered_u64(x: i64) -> u64 {
    (x as u64) ^ (1u64 << 63)
}

/// Constant-time signed `a > b` comparison over `i64`.
#[inline]
pub fn ct_gt_i64(a: i64, b: i64) -> Choice {
    ordered_u64(a).ct_gt(&ordered_u64(b))
}

/// Constant-time signed `a >= b` comparison over `i64`.
#[inline]
pub fn ct_ge_i64(a: i64, b: i64) -> Choice {
    !ct_gt_i64(b, a)
}

/// Pure-integer Q30 dot product of two Q15 vectors, branchlessly clamped to `[Q30_MIN, Q30_SCALE]`.
///
/// Returns `Q30_MIN` on length mismatch or when `a.len() > Q15_MAX_DIM`.
pub fn dot_q30(a: &[i16], b: &[i16]) -> i64 {
    if a.len() != b.len() || a.len() > Q15_MAX_DIM {
        return Q30_MIN;
    }
    let mut acc: i64 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc += i64::from(x) * i64::from(y);
    }
    let too_high = ct_gt_i64(acc, Q30_SCALE);
    acc.conditional_assign(&Q30_SCALE, too_high);
    let too_low = ct_gt_i64(Q30_MIN, acc);
    acc.conditional_assign(&Q30_MIN, too_low);
    acc
}

/// Convert the Q30 integer dot product of two Q15 embeddings to `f32` cosine similarity.
pub fn cosine_q15(a: &[i16], b: &[i16]) -> f32 {
    (dot_q30(a, b) as f64 / Q30_SCALE as f64) as f32
}

/// Map a floating-point cosine threshold `tau` to Q30, rounding up (`ceil`) so
/// discretization never relaxes a threshold.
///
/// Non-finite inputs return unreachable `Q30_SCALE + 1` so matching fails closed.
pub fn threshold_q30(tau: f32) -> i64 {
    if !tau.is_finite() {
        return Q30_SCALE + 1;
    }
    let scaled = (f64::from(tau) * (Q30_SCALE as f64)).ceil();
    scaled.clamp((Q30_MIN - 1) as f64, (Q30_SCALE + 1) as f64) as i64
}

/// Scan every `(owner_idx, template)` without early exit and select the highest-scoring
/// entry in constant time, preserving the first template on exact ties (`strict >`).
///
/// Returns `(best_score, best_owner_idx, has_winner)` where `has_winner` is `Choice(0)`
/// when `templates` is empty.
pub fn ct_select_best_q30(probe: &[i16], templates: &[(usize, &[i16])]) -> (i64, usize, Choice) {
    let mut best_score: i64 = i64::MIN;
    let mut best_owner: u64 = 0;
    let mut has_winner = Choice::from(0u8);
    let one = Choice::from(1u8);

    for &(owner_idx, tmpl) in templates {
        let score = dot_q30(probe, tmpl);
        let is_better = ct_gt_i64(score, best_score);
        best_score.conditional_assign(&score, is_better);
        let owner_u64 = u64::try_from(owner_idx).unwrap_or(u64::MAX);
        best_owner.conditional_assign(&owner_u64, is_better);
        has_winner.conditional_assign(&one, is_better);
    }

    (
        best_score,
        usize::try_from(best_owner).unwrap_or(0),
        has_winner,
    )
}

/// Fixed-slot Q15 gallery representation kept strictly in memory
/// (`SLOTS * 1024` bytes; 12 KiB at 12 slots), wiped deterministically on drop
/// via [`irlume_common::zeroize_i16_slice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Q15PsdaSlotBank<const SLOTS: usize> {
    /// Quantized unit directions in symmetric Q15 (`[-32767, 32767]`).
    /// Inactive slots are zero-filled.
    pub dirs_q15: [[i16; 512]; SLOTS],
}

impl<const SLOTS: usize> Q15PsdaSlotBank<SLOTS> {
    /// Constructs a bank with every slot zeroed (inactive).
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            dirs_q15: [[0i16; 512]; SLOTS],
        }
    }

    /// Quantizes active 512-D unit-direction slots into symmetric Q15
    /// (`[-32767, 32767]`) and zeroes every inactive slot.
    ///
    /// Returns `None` if any coordinate in an active slot is non-finite
    /// (`NaN`/`Inf`). Coordinates in inactive slots are ignored and zeroed.
    #[must_use]
    pub fn from_unit_slots(slots: &[[f32; 512]; SLOTS], active: &[bool; SLOTS]) -> Option<Self> {
        let mut bank = Self::new_zeroed();
        let scale = Q15_SCALE as f64;
        for ((dst_slot, src_slot), &is_active) in bank
            .dirs_q15
            .iter_mut()
            .zip(slots.iter())
            .zip(active.iter())
        {
            if !is_active {
                continue;
            }
            for (dst, &v) in dst_slot.iter_mut().zip(src_slot.iter()) {
                if !v.is_finite() {
                    return None;
                }
                let clamped = f64::from(v.clamp(-1.0, 1.0));
                *dst = (clamped * scale).round() as i16;
            }
        }
        Some(bank)
    }
}

impl<const SLOTS: usize> Default for Q15PsdaSlotBank<SLOTS> {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl<const SLOTS: usize> Drop for Q15PsdaSlotBank<SLOTS> {
    fn drop(&mut self) {
        for slot in &mut self.dirs_q15 {
            irlume_common::zeroize_i16_slice(slot);
        }
    }
}

/// Constant-time full-loop Q15 inner products across all `SLOTS` entries.
///
/// Scans every slot `0..SLOTS` and every coordinate `0..512` unconditionally
/// with pure-integer `i64` multiply-accumulates and branchless `subtle`
/// clamping to `[Q30_MIN, Q30_SCALE]` (zero early exit, zero secret-dependent
/// branches, zero heap allocation, and zero floating-point/XMM instructions
/// inside the loop, audited under `ADR-0049`).
#[inline(never)]
#[must_use]
pub fn ct_psda_dots_q30<const SLOTS: usize>(
    bank: &Q15PsdaSlotBank<SLOTS>,
    probe_q15: &[i16; 512],
) -> [i64; SLOTS] {
    std::array::from_fn(|s| {
        let slot_dir = &bank.dirs_q15[s];
        let mut acc: i64 = 0;
        for (&a, &b) in slot_dir.iter().zip(probe_q15.iter()) {
            acc += i64::from(a) * i64::from(b);
        }
        let too_high = ct_gt_i64(acc, Q30_SCALE);
        acc.conditional_assign(&Q30_SCALE, too_high);
        let too_low = ct_gt_i64(Q30_MIN, acc);
        acc.conditional_assign(&Q30_MIN, too_low);
        acc
    })
}

/// Minimum paired 2D normalized landmark correspondences required to fit an
/// IR-to-RGB registration (at least 2 paired 5-landmark scans).
pub const MIN_REGISTRATION_POINTS: usize = 10;
/// Maximum normalized RMS reprojection residual accepted from the registration
/// fitter.
pub const MAX_REGISTRATION_RMS: f32 = 0.06;
const MAX_REGISTRATION_INLIER_ERR: f32 = 0.08;
const MIN_REGISTRATION_SCALE: f32 = 0.35;
const MAX_REGISTRATION_SCALE: f32 = 2.85;
const MAX_REGISTRATION_ROT_RAD: f32 = 15.0 * std::f32::consts::PI / 180.0;
const MAX_REGISTRATION_TRANS: f32 = 0.65;

const MIN_MOTION_COMP_SCALE: f32 = 0.90;
const MAX_MOTION_COMP_SCALE: f32 = 1.11;
const MAX_MOTION_COMP_ROT_DEG: f32 = 10.0;
const MAX_MOTION_COMP_SHIFT_FRAC: f32 = 0.12;
const MIN_MOTION_COMP_FACE_SPAN_PX: f32 = 4.0;
const MAX_MOTION_COMP_REPROJ_RMS_FRAC: f32 = 0.05;
const MAX_MOTION_COMP_REPROJ_MAX_FRAC: f32 = 0.08;

/// Maximum number of enrollment scans evaluated by pairwise consensus before
/// falling back cleanly to the global L2 registration fitter (avoiding O(N^2)
/// growth without silent truncation).
pub const MAX_CONSENSUS_SCANS: usize = 64;

/// One paired enrollment scan's normalized IR and RGB 5-point landmarks and
/// normalized bounding boxes `[x1, y1, x2, y2]` (`0..=1`), used for
/// cross-scan consensus registration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScanRegistrationPair {
    pub ir_landmarks: [(f32, f32); 5],
    pub rgb_landmarks: [(f32, f32); 5],
    pub ir_bbox: [f32; 4],
    pub rgb_bbox: [f32; 4],
}

/// Fitted 2D similarity mapping normalized IR coordinates `(0..=1)` into
/// normalized RGB coordinates `(0..=1)`, stored in row-major 2x3 affine form.
#[derive(Debug, Clone, PartialEq)]
pub struct FittedRegistration {
    /// Row-major 2x3 affine `[a, -b, tx, b, a, ty]`.
    pub matrix: [f32; 6],
    /// Number of paired inlier correspondences used in the final fit.
    pub point_pairs: u32,
    /// Normalized RMS reprojection residual over those inlier pairs.
    pub rms_error: f32,
}

fn registration_coord_valid(&(x, y): &(f32, f32)) -> bool {
    x.is_finite() && y.is_finite() && (-0.1..=1.1).contains(&x) && (-0.1..=1.1).contains(&y)
}

fn registration_bbox_valid(b: [f32; 4]) -> bool {
    let [x1, y1, x2, y2] = b;
    // Allow slightly clipped real YuNet/BlazeFace bboxes outside [0, 1]
    // (consistent with mesh_box_valid) while rejecting degenerate or absurd boxes.
    let coord_ok = |v: f32| v.is_finite() && (-1.0..=2.0).contains(&v);
    let area = (f64::from(x2) - f64::from(x1)) * (f64::from(y2) - f64::from(y1));
    coord_ok(x1)
        && coord_ok(y1)
        && coord_ok(x2)
        && coord_ok(y2)
        && x1 < x2
        && y1 < y2
        && area.is_finite()
        && area > 0.0
}

fn registration_transform_within_bounds(m: &[f32; 6]) -> bool {
    if !m.iter().all(|v| v.is_finite()) {
        return false;
    }
    let [a, _neg_b, tx, b, _a2, ty] = *m;
    let scale = f64::from(a).hypot(f64::from(b)) as f32;
    let rot = f64::from(b).atan2(f64::from(a)).abs() as f32;
    scale.is_finite()
        && (MIN_REGISTRATION_SCALE..=MAX_REGISTRATION_SCALE).contains(&scale)
        && rot.is_finite()
        && rot <= MAX_REGISTRATION_ROT_RAD
        && tx.abs() <= MAX_REGISTRATION_TRANS
        && ty.abs() <= MAX_REGISTRATION_TRANS
}

fn projected_bbox_iou(m: &Affine2, ir_bbox: [f32; 4], rgb_bbox: [f32; 4]) -> Option<f64> {
    let corners = [
        (ir_bbox[0], ir_bbox[1]),
        (ir_bbox[2], ir_bbox[1]),
        (ir_bbox[2], ir_bbox[3]),
        (ir_bbox[0], ir_bbox[3]),
    ];
    let (mut px1, mut py1, mut px2, mut py2) = (
        f64::INFINITY,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NEG_INFINITY,
    );
    for (cx, cy) in corners {
        let (px, py) = m.apply(cx, cy);
        if !px.is_finite() || !py.is_finite() {
            return None;
        }
        let (px, py) = (f64::from(px), f64::from(py));
        px1 = px1.min(px);
        py1 = py1.min(py);
        px2 = px2.max(px);
        py2 = py2.max(py);
    }
    let area_proj = (px2 - px1) * (py2 - py1);
    let rx1 = f64::from(rgb_bbox[0]);
    let ry1 = f64::from(rgb_bbox[1]);
    let rx2 = f64::from(rgb_bbox[2]);
    let ry2 = f64::from(rgb_bbox[3]);
    let area_rgb = (rx2 - rx1) * (ry2 - ry1);
    if !area_proj.is_finite() || !area_rgb.is_finite() || area_proj <= 0.0 || area_rgb <= 0.0 {
        return None;
    }
    let ix = (px2.min(rx2) - px1.max(rx1)).max(0.0);
    let iy = (py2.min(ry2) - py1.max(ry1)).max(0.0);
    let inter = ix * iy;
    let union = area_proj + area_rgb - inter;
    if !union.is_finite() || union <= 0.0 {
        return None;
    }
    let iou = inter / union;
    iou.is_finite().then_some(iou)
}

fn finalize_registration_fit(
    fit: Affine2,
    ir_norm_pts: &[(f32, f32)],
    rgb_norm_pts: &[(f32, f32)],
) -> Option<FittedRegistration> {
    if !registration_transform_within_bounds(&fit.m) {
        return None;
    }
    let mut inlier_count = 0usize;
    let mut sum_sq = 0.0f64;
    for (&(ix, iy), &(rx, ry)) in ir_norm_pts.iter().zip(rgb_norm_pts) {
        let (px, py) = fit.apply(ix, iy);
        let err = (px - rx).hypot(py - ry);
        if err.is_finite() && err <= MAX_REGISTRATION_INLIER_ERR {
            inlier_count += 1;
            let dx = f64::from(px) - f64::from(rx);
            let dy = f64::from(py) - f64::from(ry);
            sum_sq += dx * dx + dy * dy;
        }
    }
    if inlier_count < MIN_REGISTRATION_POINTS {
        return None;
    }
    let rms_error = (sum_sq / inlier_count as f64).sqrt() as f32;
    if !rms_error.is_finite() || rms_error > MAX_REGISTRATION_RMS {
        return None;
    }
    let point_pairs = u32::try_from(inlier_count).ok()?;
    Some(FittedRegistration {
        matrix: fit.m,
        point_pairs,
        rms_error,
    })
}

/// Fit a non-reflective 2D similarity mapping normalized IR landmarks to
/// normalized RGB landmarks, with one-step outlier trimming and geometric
/// sanity bounds. Returns `None` if fewer than [`MIN_REGISTRATION_POINTS`]
/// valid pairs are supplied, if the transform is degenerate, or if scale,
/// rotation, translation, or residual exceed bounds.
#[must_use]
pub fn fit_ir_to_rgb_registration(
    ir_norm_pts: &[(f32, f32)],
    rgb_norm_pts: &[(f32, f32)],
) -> Option<FittedRegistration> {
    if ir_norm_pts.len() != rgb_norm_pts.len() || ir_norm_pts.len() < MIN_REGISTRATION_POINTS {
        return None;
    }
    if !ir_norm_pts.iter().all(registration_coord_valid)
        || !rgb_norm_pts.iter().all(registration_coord_valid)
    {
        return None;
    }

    let initial = estimate_similarity(ir_norm_pts, rgb_norm_pts)?;
    if !initial.m.iter().all(|v| v.is_finite()) {
        return None;
    }

    type Point2 = (f32, f32);

    let residuals = |transform: &Affine2| -> Vec<f32> {
        ir_norm_pts
            .iter()
            .zip(rgb_norm_pts)
            .map(|(&(ix, iy), &(rx, ry))| {
                let (px, py) = transform.apply(ix, iy);
                (px - rx).hypot(py - ry)
            })
            .collect()
    };
    let filter_by_threshold = |errs: &[f32], thresh: f32| -> (Vec<Point2>, Vec<Point2>) {
        let mut kept_ir = Vec::with_capacity(ir_norm_pts.len());
        let mut kept_rgb = Vec::with_capacity(rgb_norm_pts.len());
        for ((&ir_pt, &rgb_pt), &err) in ir_norm_pts.iter().zip(rgb_norm_pts).zip(errs) {
            if err.is_finite() && err <= thresh {
                kept_ir.push(ir_pt);
                kept_rgb.push(rgb_pt);
            }
        }
        (kept_ir, kept_rgb)
    };

    let init_errs = residuals(&initial);
    let (mut inlier_ir, mut inlier_rgb) =
        filter_by_threshold(&init_errs, MAX_REGISTRATION_INLIER_ERR);
    if inlier_ir.len() < MIN_REGISTRATION_POINTS {
        // A large minority outlier can pull the initial L2 fit past the fixed
        // inlier threshold; if residuals separate cleanly above 2x median,
        // refit on the lower-residual majority and re-evaluate against the
        // fixed threshold.
        let mut sorted = init_errs.clone();
        sorted.sort_by(f32::total_cmp);
        let median = sorted[sorted.len() / 2];
        if median.is_finite() && median > 0.0 {
            let (seed_ir, seed_rgb) = filter_by_threshold(&init_errs, 2.0 * median);
            if seed_ir.len() >= MIN_REGISTRATION_POINTS && seed_ir.len() < ir_norm_pts.len() {
                if let Some(seed_fit) = estimate_similarity(&seed_ir, &seed_rgb) {
                    if seed_fit.m.iter().all(|v| v.is_finite()) {
                        let seed_errs = residuals(&seed_fit);
                        let (refined_ir, refined_rgb) =
                            filter_by_threshold(&seed_errs, MAX_REGISTRATION_INLIER_ERR);
                        inlier_ir = refined_ir;
                        inlier_rgb = refined_rgb;
                    }
                }
            }
        }
    }

    if inlier_ir.len() < MIN_REGISTRATION_POINTS {
        return None;
    }

    let fit = if inlier_ir.len() < ir_norm_pts.len() {
        estimate_similarity(&inlier_ir, &inlier_rgb)?
    } else {
        initial
    };
    finalize_registration_fit(fit, ir_norm_pts, rgb_norm_pts)
}

/// Multi-pair consensus IR-to-RGB registration fitter.
///
/// Fits one bounded 4-DOF similarity hypothesis per enrollment scan, scores
/// each hypothesis across all scans by projected bounding-box IoU
/// (`inter / union`, preventing inflated-scale outliers from swallowing smaller
/// clean boxes), tie-breaks on lower median landmark error, seeds inlier
/// filtering at `MAX_REGISTRATION_INLIER_ERR`, and refits the final bounded
/// 4-DOF similarity over all inliers.
///
/// Above [`MAX_CONSENSUS_SCANS`] scans, falls back cleanly to
/// [`fit_ir_to_rgb_registration`] without silent truncation. When single-scan
/// seeds cannot gather [`MIN_REGISTRATION_POINTS`] inliers (for example two
/// scans shifted symmetrically around a valid aggregate transform), preserves
/// a valid [`fit_ir_to_rgb_registration`] result only if it also achieves
/// strictly positive cross-pair projected bounding-box IoU. Returns `None` on
/// invalid/non-positive boxes, fewer than [`MIN_REGISTRATION_POINTS`] valid
/// correspondences, or zero cross-pair overlap.
#[must_use]
pub fn fit_ir_to_rgb_registration_consensus(
    pairs: &[ScanRegistrationPair],
) -> Option<FittedRegistration> {
    let total_pts = pairs.len().checked_mul(5)?;
    if total_pts < MIN_REGISTRATION_POINTS {
        return None;
    }
    let mut ir_pts = Vec::with_capacity(total_pts);
    let mut rgb_pts = Vec::with_capacity(total_pts);
    for pair in pairs {
        if !pair.ir_landmarks.iter().all(registration_coord_valid)
            || !pair.rgb_landmarks.iter().all(registration_coord_valid)
            || !registration_bbox_valid(pair.ir_bbox)
            || !registration_bbox_valid(pair.rgb_bbox)
        {
            return None;
        }
        ir_pts.extend(pair.ir_landmarks);
        rgb_pts.extend(pair.rgb_landmarks);
    }
    if pairs.len() > MAX_CONSENSUS_SCANS {
        return fit_ir_to_rgb_registration(&ir_pts, &rgb_pts);
    }

    const OVERLAP_TIE_EPS: f64 = 1e-6;
    let mut best: Option<(Affine2, f64, f64)> = None;
    let mut errs_buf = Vec::with_capacity(total_pts);

    for pair_i in pairs {
        let Some(candidate) = estimate_similarity(&pair_i.ir_landmarks, &pair_i.rgb_landmarks)
        else {
            continue;
        };
        if !registration_transform_within_bounds(&candidate.m) {
            continue;
        }
        let mut overlap_sum = 0.0f64;
        let mut valid_overlaps = true;
        for pair_j in pairs {
            let Some(ov) = projected_bbox_iou(&candidate, pair_j.ir_bbox, pair_j.rgb_bbox) else {
                valid_overlaps = false;
                break;
            };
            overlap_sum += ov;
        }
        if !valid_overlaps || !overlap_sum.is_finite() || overlap_sum <= 0.0 {
            continue;
        }

        errs_buf.clear();
        let mut all_finite = true;
        for (&(ix, iy), &(rx, ry)) in ir_pts.iter().zip(&rgb_pts) {
            let (px, py) = candidate.apply(ix, iy);
            let err = (px - rx).hypot(py - ry);
            if !err.is_finite() {
                all_finite = false;
                break;
            }
            errs_buf.push(err);
        }
        if !all_finite {
            continue;
        }
        errs_buf.sort_by(f32::total_cmp);
        let median_err = f64::from(errs_buf[errs_buf.len() / 2]);

        let better = match best {
            None => true,
            Some((_, best_ov, best_med)) => {
                if overlap_sum > best_ov + OVERLAP_TIE_EPS {
                    true
                } else if (overlap_sum - best_ov).abs() <= OVERLAP_TIE_EPS {
                    median_err < best_med
                } else {
                    false
                }
            }
        };
        if better {
            best = Some((candidate, overlap_sum, median_err));
        }
    }

    let has_positive_overlap = |matrix: [f32; 6]| -> bool {
        let affine = Affine2 { m: matrix };
        let mut overlap_sum = 0.0f64;
        for pair in pairs {
            let Some(ov) = projected_bbox_iou(&affine, pair.ir_bbox, pair.rgb_bbox) else {
                return false;
            };
            overlap_sum += ov;
        }
        overlap_sum.is_finite() && overlap_sum > 0.0
    };

    if let Some((best_seed, _, _)) = best {
        let mut inlier_ir = Vec::with_capacity(total_pts);
        let mut inlier_rgb = Vec::with_capacity(total_pts);
        for (&(ix, iy), &(rx, ry)) in ir_pts.iter().zip(&rgb_pts) {
            let (px, py) = best_seed.apply(ix, iy);
            let err = (px - rx).hypot(py - ry);
            if err.is_finite() && err <= MAX_REGISTRATION_INLIER_ERR {
                inlier_ir.push((ix, iy));
                inlier_rgb.push((rx, ry));
            }
        }
        if inlier_ir.len() >= MIN_REGISTRATION_POINTS {
            if let Some(refined) = estimate_similarity(&inlier_ir, &inlier_rgb) {
                if let Some(fit) = finalize_registration_fit(refined, &ir_pts, &rgb_pts) {
                    if has_positive_overlap(fit.matrix) {
                        return Some(fit);
                    }
                }
            }
        }
    }

    // Single-scan seeds can miss a valid aggregate fit when paired scans sit
    // symmetrically around the true transform (for example -0.045 and +0.045
    // normalized units: each single-scan seed sees a 0.09 > 0.08 residual on
    // the other scan, while the aggregate fit has 0.045 RMS <= 0.06). Fall back
    // to the global fitter only when the resulting transform also has strictly
    // positive cross-pair projected bounding-box IoU.
    let fallback = fit_ir_to_rgb_registration(&ir_pts, &rgb_pts)?;
    if !has_positive_overlap(fallback.matrix) {
        return None;
    }
    Some(fallback)
}

fn warp_grey_affine_with_support(
    src: &[u8],
    w: u32,
    h: u32,
    dst_to_src: &Affine2,
) -> Option<(Vec<u8>, Vec<bool>)> {
    if w == 0 || h == 0 || !dst_to_src.m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let w_us = usize::try_from(w).ok()?;
    let h_us = usize::try_from(h).ok()?;
    let len = w_us.checked_mul(h_us)?;
    if src.len() != len {
        return None;
    }

    let wf = w as f32;
    let hf = h as f32;
    let max_sx = (w - 1) as f32;
    let max_sy = (h - 1) as f32;
    let wi = i64::from(w);
    let hi = i64::from(h);
    let sample = |ix: i64, iy: i64| -> f32 {
        if ix < 0 || iy < 0 || ix >= wi || iy >= hi {
            0.0
        } else {
            src[iy as usize * w_us + ix as usize] as f32
        }
    };

    let mut out = vec![0u8; len];
    let mut supported = vec![false; len];
    for y in 0..h_us {
        let yf = y as f32;
        let row = y * w_us;
        for x in 0..w_us {
            let (sx, sy) = dst_to_src.apply(x as f32, yf);
            if !(sx > -1.0 && sx < wf && sy > -1.0 && sy < hf) {
                continue;
            }
            if sx >= 0.0 && sx <= max_sx && sy >= 0.0 && sy <= max_sy {
                supported[row + x] = true;
            }
            let x0 = sx.floor() as i64;
            let y0 = sy.floor() as i64;
            let fx = sx - x0 as f32;
            let fy = sy - y0 as f32;
            let p00 = sample(x0, y0);
            let p10 = sample(x0 + 1, y0);
            let p01 = sample(x0, y0 + 1);
            let p11 = sample(x0 + 1, y0 + 1);
            let top = p00 * (1.0 - fx) + p10 * fx;
            let bot = p01 * (1.0 - fx) + p11 * fx;
            let val = top * (1.0 - fy) + bot * fy;
            out[row + x] = val.round().clamp(0.0, 255.0) as u8;
        }
    }
    Some((out, supported))
}

/// Bilinearly warp an 8-bit greyscale image of size `w x h` using `dst_to_src`
/// (mapping destination pixel coordinates to source pixel coordinates), with
/// zero-padding outside source bounds. Returns `None` on invalid dimensions,
/// mismatched buffer length, or non-finite transform entries.
#[must_use]
pub fn warp_grey_affine(src: &[u8], w: u32, h: u32, dst_to_src: &Affine2) -> Option<Vec<u8>> {
    warp_grey_affine_with_support(src, w, h, dst_to_src).map(|(out, _)| out)
}

/// Output of landmark-aligned ambient IR subtraction (`lit - warp(ambient)`).
#[derive(Debug, Clone, PartialEq)]
pub struct MotionCompensatedSubtraction {
    /// Resulting 8-bit greyscale subtracted frame (`w * h` bytes).
    pub frame: Vec<u8>,
    /// Full-frame mean brightness of `frame` (0..=255).
    pub mean: f32,
    /// Inter-frame landmark centroid translation magnitude in pixels.
    pub shift_px: f32,
    /// Inter-frame in-plane rotation in degrees (`ambient -> lit`).
    pub rotation_deg: f32,
}

/// Three facial centroids `[left_eye, right_eye, mouth_center]` derived from
/// 5-point landmarks (`lm[0]`, `lm[1]`, midpoint of `lm[3]` and `lm[4]`), used
/// for bounded 4-DOF lookahead ambient-frame motion compensation.
pub type FaceCentroids3 = [(f32, f32); 3];

/// Derive `[left_eye, right_eye, mouth_center]` from finite 5-point landmarks.
/// Returns `None` if any input coordinate is non-finite.
#[must_use]
pub fn face_centroids_3(lm: &Landmarks5) -> Option<FaceCentroids3> {
    if !lm.iter().all(|&(x, y)| x.is_finite() && y.is_finite()) {
        return None;
    }
    let mouth_x = ((f64::from(lm[3].0) + f64::from(lm[4].0)) * 0.5) as f32;
    let mouth_y = ((f64::from(lm[3].1) + f64::from(lm[4].1)) * 0.5) as f32;
    if !mouth_x.is_finite() || !mouth_y.is_finite() {
        return None;
    }
    Some([lm[0], lm[1], (mouth_x, mouth_y)])
}

/// Linearly interpolate `[left_eye, right_eye, mouth_center]` between two
/// bracketing lit frames (`lm_a` at `alpha = 0.0`, `lm_b` at `alpha = 1.0`).
/// Returns `None` if `alpha` is outside `[0.0, 1.0]` or non-finite, or if any
/// landmark coordinate is non-finite.
#[must_use]
pub fn interpolate_bracketed_centroids(
    lm_a: &Landmarks5,
    lm_b: &Landmarks5,
    alpha: f32,
) -> Option<FaceCentroids3> {
    if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
        return None;
    }
    let ca = face_centroids_3(lm_a)?;
    let cb = face_centroids_3(lm_b)?;
    let a = f64::from(alpha);
    let one_minus_a = 1.0 - a;
    let mut out = [(0.0f32, 0.0f32); 3];
    for i in 0..3 {
        let x = (one_minus_a * f64::from(ca[i].0) + a * f64::from(cb[i].0)) as f32;
        let y = (one_minus_a * f64::from(ca[i].1) + a * f64::from(cb[i].1)) as f32;
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        out[i] = (x, y);
    }
    Some(out)
}

fn motion_compensated_ambient_subtract_points(
    lit: &[u8],
    ambient: &[u8],
    w: u32,
    h: u32,
    lit_points: &[(f32, f32)],
    ambient_points: &[(f32, f32)],
    min_result_mean: f32,
) -> Option<MotionCompensatedSubtraction> {
    if lit_points.len() < 3
        || lit_points.len() != ambient_points.len()
        || w == 0
        || h == 0
        || !min_result_mean.is_finite()
        || min_result_mean < 0.0
    {
        return None;
    }
    let len = usize::try_from(w)
        .ok()?
        .checked_mul(usize::try_from(h).ok()?)?;
    if lit.len() != len || ambient.len() != len {
        return None;
    }
    if !lit_points
        .iter()
        .chain(ambient_points.iter())
        .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return None;
    }

    let amb_to_lit = estimate_similarity(ambient_points, lit_points)?;
    if !amb_to_lit.m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let [a, _neg_b, _tx, b, _a2, _ty] = amb_to_lit.m;
    let scale = f64::from(a).hypot(f64::from(b)) as f32;
    let rotation_deg = f64::from(b).atan2(f64::from(a)).to_degrees() as f32;
    if !scale.is_finite()
        || !(MIN_MOTION_COMP_SCALE..=MAX_MOTION_COMP_SCALE).contains(&scale)
        || !rotation_deg.is_finite()
        || rotation_deg.abs() > MAX_MOTION_COMP_ROT_DEG
    {
        return None;
    }

    let (min_x, max_x, min_y, max_y) = lit_points.iter().fold(
        (
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ),
        |(mnx, mxx, mny, mxy), &(x, y)| {
            let (xf, yf) = (f64::from(x), f64::from(y));
            (mnx.min(xf), mxx.max(xf), mny.min(yf), mxy.max(yf))
        },
    );
    let face_span = (max_x - min_x).hypot(max_y - min_y) as f32;
    if !face_span.is_finite() || face_span < MIN_MOTION_COMP_FACE_SPAN_PX {
        return None;
    }
    let mut reproj_sq_sum = 0.0f64;
    let mut reproj_max = 0.0f64;
    for (&(ax, ay), &(lx, ly)) in ambient_points.iter().zip(lit_points.iter()) {
        let (px, py) = amb_to_lit.apply(ax, ay);
        let dx = f64::from(px) - f64::from(lx);
        let dy = f64::from(py) - f64::from(ly);
        let err = dx.hypot(dy);
        if !err.is_finite() {
            return None;
        }
        reproj_sq_sum += err * err;
        if err > reproj_max {
            reproj_max = err;
        }
    }
    let reproj_rms = (reproj_sq_sum / lit_points.len() as f64).sqrt() as f32;
    if !reproj_rms.is_finite()
        || reproj_rms > MAX_MOTION_COMP_REPROJ_RMS_FRAC * face_span
        || (reproj_max as f32) > MAX_MOTION_COMP_REPROJ_MAX_FRAC * face_span
    {
        return None;
    }

    let centroid = |pts: &[(f32, f32)]| -> (f64, f64) {
        let (sx, sy) = pts.iter().fold((0.0f64, 0.0f64), |(ax, ay), &(x, y)| {
            (ax + f64::from(x), ay + f64::from(y))
        });
        (sx / pts.len() as f64, sy / pts.len() as f64)
    };
    let (lcx, lcy) = centroid(lit_points);
    let (acx, acy) = centroid(ambient_points);
    let shift_px = (lcx - acx).hypot(lcy - acy) as f32;
    let max_shift = MAX_MOTION_COMP_SHIFT_FRAC * w.max(h) as f32;
    if !shift_px.is_finite() || shift_px > max_shift {
        return None;
    }

    let dst_to_src = amb_to_lit.invert()?;
    let (warped, supported) = warp_grey_affine_with_support(ambient, w, h, &dst_to_src)?;
    let mut frame = Vec::with_capacity(len);
    let mut full_sum = 0u64;
    let mut matched_sum = 0u64;
    let mut matched_count = 0u64;
    for ((&l, &a), &is_supported) in lit.iter().zip(&warped).zip(&supported) {
        let sub = l.saturating_sub(a);
        frame.push(sub);
        let sub_u64 = u64::from(sub);
        full_sum += sub_u64;
        if is_supported {
            matched_sum += sub_u64;
            matched_count += 1;
        }
    }
    if matched_count == 0 {
        return None;
    }
    let matched_mean = (matched_sum as f64 / matched_count as f64) as f32;
    let mean = (full_sum as f64 / frame.len() as f64) as f32;
    if !matched_mean.is_finite() || matched_mean < min_result_mean || !mean.is_finite() {
        return None;
    }
    Some(MotionCompensatedSubtraction {
        frame,
        mean,
        shift_px,
        rotation_deg,
    })
}

/// Align `ambient` onto `lit` via a bounded 4-DOF 2D similarity fitted from
/// their detected 5-point landmarks, then compute saturating subtraction
/// `lit.saturating_sub(warped_ambient)`. Returns `None` if inputs are
/// malformed, inter-frame motion exceeds physical bounds (scale outside
/// `[0.90, 1.11]`, rotation > 10 deg, centroid shift > 12% of max dimension),
/// landmark reprojection error exceeds bounds relative to face size, or the
/// mean brightness over pixels with valid ambient support falls below
/// `min_result_mean`.
#[must_use]
pub fn motion_compensated_ambient_subtract(
    lit: &[u8],
    ambient: &[u8],
    w: u32,
    h: u32,
    lit_landmarks: &Landmarks5,
    ambient_landmarks: &Landmarks5,
    min_result_mean: f32,
) -> Option<MotionCompensatedSubtraction> {
    motion_compensated_ambient_subtract_points(
        lit,
        ambient,
        w,
        h,
        lit_landmarks,
        ambient_landmarks,
        min_result_mean,
    )
}

/// Align `ambient` onto `lit` via the same bounded 4-DOF 2D similarity fitted
/// from 3 facial centroids (`[left_eye, right_eye, mouth_center]`, e.g. from
/// [`interpolate_bracketed_centroids`]), preserving all scale (`[0.90, 1.11]`),
/// rotation (`<= 10 deg`), centroid shift (`<= 12%`), reprojection, and
/// supported-pixel brightness bounds (never an unbounded 3-point affine).
#[must_use]
pub fn motion_compensated_ambient_subtract_from_centroids(
    lit: &[u8],
    ambient: &[u8],
    w: u32,
    h: u32,
    lit_centroids: &FaceCentroids3,
    ambient_centroids: &FaceCentroids3,
    min_result_mean: f32,
) -> Option<MotionCompensatedSubtraction> {
    motion_compensated_ambient_subtract_points(
        lit,
        ambient,
        w,
        h,
        lit_centroids,
        ambient_centroids,
        min_result_mean,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_embedding_preserves_direction_at_extreme_scales() {
        for scale in [f32::MAX, f32::from_bits(1), 1.0] {
            let normalized = normalize_embedding(&[scale, scale]).unwrap();
            for value in &normalized {
                assert!((value - std::f32::consts::FRAC_1_SQRT_2).abs() < 1e-6);
            }
            assert!((cosine(&normalized, &normalized) - 1.0).abs() < 1e-6);
        }
    }

    #[test]
    fn normalize_embedding_rejects_invalid_vectors() {
        for values in [
            vec![],
            vec![0.0, -0.0],
            vec![1.0, f32::NAN],
            vec![1.0, f32::INFINITY],
            vec![1.0, f32::NEG_INFINITY],
        ] {
            assert!(normalize_embedding(&values).is_none());
        }
    }

    #[test]
    fn cosine_identity_is_one() {
        let mut v = [0.0f32; crate::EMBED_DIM];
        v[0] = 0.6;
        v[7] = 0.8; // |v| = 1
        assert!((cosine(&v, &v) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn cosine_matches_naive() {
        let a: Vec<f32> = (0..crate::EMBED_DIM).map(|i| (i as f32).sin()).collect();
        let b: Vec<f32> = (0..crate::EMBED_DIM).map(|i| (i as f32).cos()).collect();
        let naive: f32 = a
            .iter()
            .zip(&b)
            .map(|(x, y)| x * y)
            .sum::<f32>()
            .clamp(-1.0, 1.0);
        assert!((cosine(&a, &b) - naive).abs() < 1e-4);
    }

    #[test]
    fn cosine_length_mismatch_is_a_nonmatch_not_a_panic() {
        // A stored template of the wrong dimension (swapped recognizer model or
        // a truncated file) must score a definitive non-match, never index out
        // of bounds and panic the daemon. Try both orderings and a zero-length.
        let a = vec![0.5f32; 512];
        let b = vec![0.5f32; 256];
        assert_eq!(cosine(&a, &b), -1.0);
        assert_eq!(cosine(&b, &a), -1.0);
        assert_eq!(cosine(&a, &[]), -1.0);
    }

    #[test]
    fn nan_landmarks_are_refused_not_aligned_into_a_black_chip() {
        // Before the finite guard, NaN geometry slid through the similarity
        // fit into a NaN transform and the sampler returned an all-black chip
        // as Ok (measured with the historical `landmark_failure_probe` example
        // in `irlume-auth`, retired in `b10d1933` / pre-removal tree
        // `2a195b87`, archived in
        // `docs/pad-results/2026-08-05-landmark-failure-modes.md`); the
        // embedder then embeds a chip that came from no face at all.
        let data = vec![90u8; 64 * 48 * 3];
        let view = RgbView {
            data: &data,
            width: 64,
            height: 48,
        };
        let nan: Landmarks5 = [(f32::NAN, f32::NAN); 5];
        assert!(align_to_arcface(&view, &nan).is_err());
        let mut one = [
            (20.0, 20.0),
            (44.0, 20.0),
            (32.0, 32.0),
            (24.0, 42.0),
            (40.0, 42.0),
        ];
        one[3] = (24.0, f32::NAN);
        assert!(align_to_arcface(&view, &one).is_err());
        // The same five points finite: aligns fine.
        one[3] = (24.0, 42.0);
        assert!(align_to_arcface(&view, &one).is_ok());
    }

    #[test]
    fn rgbview_sampling_survives_a_degenerate_frame() {
        // A V4L2 driver echoing back a 0-dimension or short-buffered frame must
        // not panic the root daemon: clamp(0, -1) would invert its bounds and the
        // index would run past the slice. Sampling reads black instead, so the
        // detector finds no face and PAM falls back to the password.
        let zero = RgbView {
            data: &[],
            width: 0,
            height: 0,
        };
        assert_eq!(zero.sample_bilinear(5.0, 5.0), [0.0; 3]);
        // Non-zero dims but a data buffer far too short for width*height*3.
        let short = RgbView {
            data: &[10, 20, 30],
            width: 64,
            height: 48,
        };
        assert_eq!(short.sample_bilinear(40.0, 30.0), [0.0; 3]);
    }

    #[test]
    fn sampling_past_i32_does_not_overflow_either_view() {
        // #1452: floor() saturates at i32::MAX and the right-hand neighbour
        // `x0 + 1` overflowed (a debug-build panic).
        let rgb = RgbView {
            data: &[7; 2 * 2 * 3],
            width: 2,
            height: 2,
        };
        let grey = Grey8View {
            data: &[7; 2 * 2],
            width: 2,
            height: 2,
        };
        let far = 1.0e10f32;
        for (x, y) in [(far, 0.5), (0.5, far), (far, far)] {
            let _ = rgb.sample_bilinear(x, y);
            let _ = grey.sample_bilinear(x, y);
        }
    }

    #[test]
    fn sampling_a_frame_wider_than_i32_reads_black() {
        // #1452: `width as i32 - 1` overflowed at 2^31 and gave an inverted
        // clamp bound above it.
        for (width, height) in [
            (1u32 << 31, 1u32),
            (u32::MAX, 1),
            (1, 1 << 31),
            (1, u32::MAX),
        ] {
            let rgb = RgbView {
                data: &[],
                width,
                height,
            };
            let grey = Grey8View {
                data: &[],
                width,
                height,
            };
            assert_eq!(rgb.sample_bilinear(3.0, 0.0), [0.0; 3]);
            assert_eq!(grey.sample_bilinear(3.0, 0.0), [0.0; 3]);
        }
    }

    #[test]
    fn similarity_recovers_known_transform() {
        // Apply a known scale/rot/translate to the reference points, then fit.
        let (a, b, tx, ty) = (0.8f32, 0.3f32, 12.0f32, -5.0f32);
        let src: Vec<(f32, f32)> = ARCFACE_REF_112.to_vec();
        let dst: Vec<(f32, f32)> = src
            .iter()
            .map(|&(x, y)| (a * x - b * y + tx, b * x + a * y + ty))
            .collect();
        let est = estimate_similarity(&src, &dst).unwrap();
        for (&(x, y), &(gx, gy)) in src.iter().zip(&dst) {
            let (px, py) = est.apply(x, y);
            assert!((px - gx).abs() < 1e-2 && (py - gy).abs() < 1e-2);
        }
    }

    #[test]
    fn identity_transform_when_src_equals_template() {
        let est = estimate_similarity(&ARCFACE_REF_112, &ARCFACE_REF_112).unwrap();
        assert!((est.m[0] - 1.0).abs() < 1e-3); // a≈1
        assert!(est.m[1].abs() < 1e-3); // -b≈0
        assert!(est.m[2].abs() < 1e-2 && est.m[5].abs() < 1e-2); // t≈0
    }

    #[test]
    fn align_is_deterministic() {
        // 64x64 RGB gradient; align twice with the same landmarks -> identical bytes.
        let (w, h) = (64u32, 64u32);
        let mut data = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 3) as usize;
                data[i] = (x * 4) as u8;
                data[i + 1] = (y * 4) as u8;
                data[i + 2] = 128;
            }
        }
        let view = RgbView {
            data: &data,
            width: w,
            height: h,
        };
        let lm: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (32.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        let c1 = align_to_arcface(&view, &lm).unwrap();
        let c2 = align_to_arcface(&view, &lm).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), (OUT_SIZE * OUT_SIZE * 3) as usize);
    }

    #[test]
    fn preprocess_shape_and_normalization() {
        let chip = vec![127u8; (OUT_SIZE * OUT_SIZE * 3) as usize];
        let t = preprocess_arcface(&chip);
        assert_eq!(t.len(), 3 * (OUT_SIZE * OUT_SIZE) as usize);
        // (127 - 127.5)/128 = -0.00390625
        assert!((t[0] - (-0.00390625)).abs() < 1e-6);
    }

    fn normalized_scan_points(cx: f32, cy: f32, s: f32) -> [(f32, f32); 5] {
        [
            (cx - 0.08 * s, cy - 0.06 * s),
            (cx + 0.08 * s, cy - 0.06 * s),
            (cx, cy),
            (cx - 0.06 * s, cy + 0.08 * s),
            (cx + 0.06 * s, cy + 0.08 * s),
        ]
    }

    #[test]
    fn fit_ir_to_rgb_registration_recovers_transform_and_trims_outlier_scan() {
        let scale = 1.12f32;
        let theta = 6.0f32.to_radians();
        let (a, b, tx, ty) = (scale * theta.cos(), scale * theta.sin(), 0.08f32, -0.04f32);
        let apply = |(x, y): (f32, f32)| (a * x - b * y + tx, b * x + a * y + ty);

        let mut ir_pts = Vec::new();
        for (cx, cy, s) in [(0.35, 0.40, 1.0), (0.50, 0.45, 1.1), (0.60, 0.55, 0.9)] {
            ir_pts.extend(normalized_scan_points(cx, cy, s));
        }
        let rgb_pts: Vec<(f32, f32)> = ir_pts.iter().copied().map(apply).collect();

        let fit = fit_ir_to_rgb_registration(&ir_pts, &rgb_pts).expect("clean fit");
        assert_eq!(fit.point_pairs, 15);
        assert!(fit.rms_error < 1e-4, "rms={}", fit.rms_error);
        assert!((fit.matrix[0] - a).abs() < 1e-4);
        assert!((fit.matrix[1] - (-b)).abs() < 1e-4);
        assert!((fit.matrix[2] - tx).abs() < 1e-4);
        assert!((fit.matrix[3] - b).abs() < 1e-4);
        assert!((fit.matrix[4] - a).abs() < 1e-4);
        assert!((fit.matrix[5] - ty).abs() < 1e-4);

        // Append 1 corrupted scan (5 outlier points): 1-step trimming must recover
        // the exact clean transform from the 15 inliers.
        let mut ir_with_outlier = ir_pts.clone();
        let mut rgb_with_outlier = rgb_pts.clone();
        let outlier_ir = normalized_scan_points(0.45, 0.50, 1.0);
        ir_with_outlier.extend(outlier_ir);
        rgb_with_outlier.extend(outlier_ir.into_iter().map(|p| {
            let (rx, ry) = apply(p);
            (rx + 0.25, ry - 0.20)
        }));

        let trimmed =
            fit_ir_to_rgb_registration(&ir_with_outlier, &rgb_with_outlier).expect("trimmed fit");
        assert_eq!(trimmed.point_pairs, 15);
        assert!(
            trimmed.rms_error < 1e-4,
            "trimmed rms={}",
            trimmed.rms_error
        );
        assert!((trimmed.matrix[0] - a).abs() < 1e-4);
        assert!((trimmed.matrix[2] - tx).abs() < 1e-4);
        assert!((trimmed.matrix[5] - ty).abs() < 1e-4);
    }

    #[test]
    fn fit_ir_to_rgb_registration_rejects_invalid_and_out_of_bounds_inputs() {
        let mut ir_pts = Vec::new();
        for (cx, cy, s) in [(0.40, 0.45, 1.0), (0.55, 0.50, 1.0)] {
            ir_pts.extend(normalized_scan_points(cx, cy, s));
        }

        // Fewer than MIN_REGISTRATION_POINTS (10) or mismatched lengths.
        assert!(fit_ir_to_rgb_registration(&ir_pts[..9], &ir_pts[..9]).is_none());
        assert!(fit_ir_to_rgb_registration(&ir_pts, &ir_pts[..9]).is_none());

        // Non-finite or out-of-range [-0.1, 1.1] coordinates.
        let mut bad_coord = ir_pts.clone();
        bad_coord[0] = (f32::NAN, 0.5);
        assert!(fit_ir_to_rgb_registration(&bad_coord, &ir_pts).is_none());
        bad_coord[0] = (1.15, 0.5);
        assert!(fit_ir_to_rgb_registration(&bad_coord, &ir_pts).is_none());
        bad_coord[0] = (-0.15, 0.5);
        assert!(fit_ir_to_rgb_registration(&bad_coord, &ir_pts).is_none());

        // Extreme scale (< 0.35 or > 2.85).
        let tiny_rgb: Vec<(f32, f32)> = ir_pts
            .iter()
            .map(|&(x, y)| (0.25 * x + 0.3, 0.25 * y + 0.3))
            .collect();
        assert!(fit_ir_to_rgb_registration(&ir_pts, &tiny_rgb).is_none());

        let huge_ir: Vec<(f32, f32)> = ir_pts
            .iter()
            .map(|&(x, y)| (0.20 + (x - 0.45) * 0.2, 0.20 + (y - 0.45) * 0.2))
            .collect();
        let huge_rgb: Vec<(f32, f32)> = huge_ir
            .iter()
            .map(|&(x, y)| (3.2 * (x - 0.20) + 0.5, 3.2 * (y - 0.20) + 0.5))
            .collect();
        assert!(fit_ir_to_rgb_registration(&huge_ir, &huge_rgb).is_none());

        // Rotation > 15 deg (22 deg).
        let rot = 22.0f32.to_radians();
        let rot_rgb: Vec<(f32, f32)> = ir_pts
            .iter()
            .map(|&(x, y)| {
                let (dx, dy) = (x - 0.5, y - 0.5);
                (
                    0.5 + dx * rot.cos() - dy * rot.sin(),
                    0.5 + dx * rot.sin() + dy * rot.cos(),
                )
            })
            .collect();
        assert!(fit_ir_to_rgb_registration(&ir_pts, &rot_rgb).is_none());

        // Translation > 0.65.
        let shifted_ir: Vec<(f32, f32)> =
            ir_pts.iter().map(|&(x, y)| (x - 0.35, y - 0.2)).collect();
        let shifted_rgb: Vec<(f32, f32)> = shifted_ir.iter().map(|&(x, y)| (x + 0.70, y)).collect();
        assert!(fit_ir_to_rgb_registration(&shifted_ir, &shifted_rgb).is_none());

        // High RMS (> 0.06) across all points.
        let noisy_rgb: Vec<(f32, f32)> = ir_pts
            .iter()
            .enumerate()
            .map(|(i, &(x, y))| {
                let sign = if i % 2 == 0 { 1.0 } else { -1.0 };
                (x + sign * 0.09, y - sign * 0.09)
            })
            .collect();
        assert!(fit_ir_to_rgb_registration(&ir_pts, &noisy_rgb).is_none());
    }

    #[test]
    fn warp_grey_affine_identity_translation_zero_padding_and_bounds() {
        let (w, h) = (16u32, 12u32);
        let mut src = vec![0u8; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                src[(y * w + x) as usize] = ((x * 11 + y * 13 + 7) % 250) as u8;
            }
        }

        // Identity preserves every pixel byte-for-byte.
        let id = Affine2 {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
        };
        assert_eq!(warp_grey_affine(&src, w, h, &id).unwrap(), src);

        // Shift image right by 3 and down by 2: dst(x, y) reads src(x - 3, y - 2).
        let dst_to_src = Affine2 {
            m: [1.0, 0.0, -3.0, 0.0, 1.0, -2.0],
        };
        let shifted = warp_grey_affine(&src, w, h, &dst_to_src).unwrap();
        for y in 0..h {
            for x in 0..w {
                let got = shifted[(y * w + x) as usize];
                if x < 3 || y < 2 {
                    assert_eq!(got, 0, "out-of-bounds ({x},{y}) must zero-pad");
                } else {
                    assert_eq!(got, src[((y - 2) * w + (x - 3)) as usize]);
                }
            }
        }

        // Reject degenerate dims, overflow, mismatched buffer length, and NaN affine.
        assert!(warp_grey_affine(&[], 0, 10, &id).is_none());
        assert!(warp_grey_affine(&[], 10, 0, &id).is_none());
        assert!(warp_grey_affine(&src[..10], w, h, &id).is_none());
        assert!(warp_grey_affine(&[], u32::MAX, u32::MAX, &id).is_none());
        let bad_affine = Affine2 {
            m: [1.0, 0.0, f32::NAN, 0.0, 1.0, 0.0],
        };
        assert!(warp_grey_affine(&src, w, h, &bad_affine).is_none());
    }

    #[test]
    fn motion_compensated_ambient_subtract_cancels_shifted_rotated_pedestal() {
        let (w, h) = (96u32, 96u32);
        let amb_lm: Landmarks5 = [
            (36.0, 36.0),
            (60.0, 36.0),
            (48.0, 48.0),
            (40.0, 62.0),
            (56.0, 62.0),
        ];

        // True inter-frame motion from ambient -> lit: 4 deg rotation around (48, 48)
        // plus (+3.0, -2.0) pixel translation.
        let rot = 4.0f32.to_radians();
        let (dx, dy) = (3.0f32, -2.0f32);
        let amb_to_lit = |x: f32, y: f32| {
            let rx = x - 48.0;
            let ry = y - 48.0;
            (
                48.0 + rx * rot.cos() - ry * rot.sin() + dx,
                48.0 + rx * rot.sin() + ry * rot.cos() + dy,
            )
        };
        let mut lit_lm = [(0.0f32, 0.0f32); 5];
        for (i, &(x, y)) in amb_lm.iter().enumerate() {
            lit_lm[i] = amb_to_lit(x, y);
        }

        // Smooth ambient background (bright textured pedestal) evaluated in ambient coords.
        let ambient_pattern = |x: f32, y: f32| -> u8 {
            let stripe =
                ((x * 0.20).sin() * 35.0 + (y * 0.15).cos() * 35.0 + 90.0).clamp(20.0, 160.0);
            stripe.round() as u8
        };
        let mut ambient = vec![0u8; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                ambient[(y * w + x) as usize] = ambient_pattern(x as f32, y as f32);
            }
        }

        // Build lit frame = warped ambient + emitter-lit face glow (+90 in center face region).
        let exact_aff = estimate_similarity(&amb_lm, &lit_lm).unwrap();
        let exact_inv = exact_aff.invert().unwrap();
        let warped_true = warp_grey_affine(&ambient, w, h, &exact_inv).unwrap();
        let mut lit = warped_true.clone();
        for y in 24..72 {
            for x in 24..72 {
                let idx = (y * w + x) as usize;
                lit[idx] = lit[idx].saturating_add(90);
            }
        }

        let res = motion_compensated_ambient_subtract(&lit, &ambient, w, h, &lit_lm, &amb_lm, 12.0)
            .expect("valid motion-compensated subtraction");
        assert!(res.mean >= 12.0, "mean={}", res.mean);
        assert!(
            (res.rotation_deg - 4.0).abs() < 0.2,
            "rot={}",
            res.rotation_deg
        );
        assert!(
            (res.shift_px - dx.hypot(dy)).abs() < 0.2,
            "shift={}",
            res.shift_px
        );

        // Background interior (away from warp border) cancels close to zero while
        // the emitter-lit face stays near 90.
        let mut bg_sum = 0u64;
        let mut bg_n = 0u64;
        let mut face_sum = 0u64;
        let mut face_n = 0u64;
        for y in 10..(h - 10) {
            for x in 10..(w - 10) {
                let p = u64::from(res.frame[(y * w + x) as usize]);
                if (28..68).contains(&x) && (28..68).contains(&y) {
                    face_sum += p;
                    face_n += 1;
                } else if !(20..76).contains(&x) || !(20..76).contains(&y) {
                    bg_sum += p;
                    bg_n += 1;
                }
            }
        }
        let bg_mean = bg_sum as f64 / bg_n as f64;
        let face_mean = face_sum as f64 / face_n as f64;
        assert!(
            bg_mean < 3.0,
            "ambient background should cancel, got {bg_mean}"
        );
        assert!(
            face_mean > 80.0,
            "emitter-lit face should survive, got {face_mean}"
        );

        // Reject excessive rotation (> 10 deg).
        let big_rot = 14.0f32.to_radians();
        let mut big_rot_lm = amb_lm;
        for (i, &(x, y)) in amb_lm.iter().enumerate() {
            let (rx, ry) = (x - 48.0, y - 48.0);
            big_rot_lm[i] = (
                48.0 + rx * big_rot.cos() - ry * big_rot.sin(),
                48.0 + rx * big_rot.sin() + ry * big_rot.cos(),
            );
        }
        assert!(motion_compensated_ambient_subtract(
            &lit,
            &ambient,
            w,
            h,
            &big_rot_lm,
            &amb_lm,
            12.0
        )
        .is_none());

        // Reject excessive scale (< 0.90 or > 1.11).
        let mut big_scale_lm = amb_lm;
        for (i, &(x, y)) in amb_lm.iter().enumerate() {
            big_scale_lm[i] = (48.0 + (x - 48.0) * 1.20, 48.0 + (y - 48.0) * 1.20);
        }
        assert!(motion_compensated_ambient_subtract(
            &lit,
            &ambient,
            w,
            h,
            &big_scale_lm,
            &amb_lm,
            12.0
        )
        .is_none());

        // Reject excessive shift (> 0.12 * max(w, h) = 11.52 px).
        let mut big_shift_lm = amb_lm;
        for (i, &(x, y)) in amb_lm.iter().enumerate() {
            big_shift_lm[i] = (x + 15.0, y);
        }
        assert!(motion_compensated_ambient_subtract(
            &lit,
            &ambient,
            w,
            h,
            &big_shift_lm,
            &amb_lm,
            12.0
        )
        .is_none());

        // Reject collapsed result (mean < min_result_mean).
        assert!(motion_compensated_ambient_subtract(
            &warped_true,
            &ambient,
            w,
            h,
            &lit_lm,
            &amb_lm,
            12.0
        )
        .is_none());
    }

    #[test]
    fn fit_ir_to_rgb_registration_rejects_when_trimming_leaves_fewer_than_ten_inliers() {
        let ir_pts = [
            (0.20f32, 0.20f32),
            (0.40, 0.20),
            (0.60, 0.20),
            (0.80, 0.20),
            (0.30, 0.50),
            (0.50, 0.50),
            (0.70, 0.50),
            (0.25, 0.80),
            (0.50, 0.80),
            (0.75, 0.80),
        ];
        // Clean 10-point fit still passes with point_pairs == 10.
        let clean_rgb: Vec<(f32, f32)> = ir_pts
            .iter()
            .map(|&(x, y)| (1.02 * x + 0.02, 1.02 * y - 0.01))
            .collect();
        let clean = fit_ir_to_rgb_registration(&ir_pts, &clean_rgb)
            .expect("clean 10-point registration must pass");
        assert_eq!(clean.point_pairs, 10);
        assert!(clean.rms_error < 1e-4);

        // One outlier with residual > 0.08 leaves only 9 inliers; must be rejected
        // instead of restoring the outlier back into a 10-point fit.
        let mut with_one_outlier = clean_rgb;
        with_one_outlier[9] = (with_one_outlier[9].0 + 0.11, with_one_outlier[9].1);
        assert!(
            fit_ir_to_rgb_registration(&ir_pts, &with_one_outlier).is_none(),
            "10 correspondences with 1 outlier (>0.08) leaves 9 inliers and must return None"
        );
    }

    #[test]
    fn fit_ir_to_rgb_registration_consensus_recovers_transform_under_40pct_gross_outliers() {
        let theta = 4.0f32.to_radians();
        let scale = 1.08f32;
        let a = scale * theta.cos();
        let b = scale * theta.sin();
        let tx = 0.05f32;
        let ty = -0.03f32;
        let apply_true = |(x, y): (f32, f32)| (a * x - b * y + tx, b * x + a * y + ty);

        let make_scan = |cx: f32, cy: f32, shift_x: f32, shift_y: f32| -> ScanRegistrationPair {
            let ir_lm = [
                (cx - 0.06, cy - 0.05),
                (cx + 0.06, cy - 0.05),
                (cx, cy),
                (cx - 0.05, cy + 0.06),
                (cx + 0.05, cy + 0.06),
            ];
            let mut rgb_lm = [(0.0, 0.0); 5];
            for i in 0..5 {
                let (rx, ry) = apply_true(ir_lm[i]);
                rgb_lm[i] = (rx + shift_x, ry + shift_y);
            }
            let ir_bbox = [cx - 0.10, cy - 0.11, cx + 0.10, cy + 0.11];
            let corners = [
                (ir_bbox[0], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[3]),
                (ir_bbox[0], ir_bbox[3]),
            ];
            let (mut x1, mut y1, mut x2, mut y2) = (
                f32::INFINITY,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::NEG_INFINITY,
            );
            for c in corners {
                let (rx, ry) = apply_true(c);
                let (rx, ry) = (rx + shift_x, ry + shift_y);
                x1 = x1.min(rx);
                y1 = y1.min(ry);
                x2 = x2.max(rx);
                y2 = y2.max(ry);
            }
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: rgb_lm,
                ir_bbox,
                rgb_bbox: [x1, y1, x2, y2],
            }
        };

        // 3 clean scans + 2 gross outliers (40% contamination, shifted +0.35 in x and -0.25 in y).
        let pairs = vec![
            make_scan(0.35, 0.45, 0.0, 0.0),
            make_scan(0.50, 0.50, 0.0, 0.0),
            make_scan(0.62, 0.55, 0.0, 0.0),
            make_scan(0.42, 0.48, 0.35, -0.25),
            make_scan(0.55, 0.42, 0.35, -0.25),
        ];

        let fit = fit_ir_to_rgb_registration_consensus(&pairs)
            .expect("consensus must recover the 3-scan clean transform despite 40% gross outliers");
        assert_eq!(fit.point_pairs, 15);
        assert!(fit.rms_error < 1e-4, "rms={}", fit.rms_error);
        assert!((fit.matrix[0] - a).abs() < 1e-3);
        assert!((fit.matrix[3] - b).abs() < 1e-3);
        assert!((fit.matrix[2] - tx).abs() < 1e-3);
        assert!((fit.matrix[5] - ty).abs() < 1e-3);
    }

    #[test]
    fn fit_ir_to_rgb_registration_consensus_rejects_bad_boxes_zero_overlap_and_handles_over_64() {
        let make_clean = |cx: f32, cy: f32| -> ScanRegistrationPair {
            let ir_lm = [
                (cx - 0.05, cy - 0.04),
                (cx + 0.05, cy - 0.04),
                (cx, cy),
                (cx - 0.04, cy + 0.05),
                (cx + 0.04, cy + 0.05),
            ];
            let rgb_lm = ir_lm.map(|(x, y)| (x + 0.03, y - 0.02));
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: rgb_lm,
                ir_bbox: [cx - 0.08, cy - 0.08, cx + 0.08, cy + 0.08],
                rgb_bbox: [cx - 0.05, cy - 0.10, cx + 0.11, cy + 0.06],
            }
        };

        // 1. Fewer than 2 scans (10 points) -> None.
        assert!(fit_ir_to_rgb_registration_consensus(&[make_clean(0.5, 0.5)]).is_none());

        // 2. Non-finite or zero/negative-area bbox -> None.
        let mut bad_area = vec![make_clean(0.4, 0.5), make_clean(0.6, 0.5)];
        bad_area[0].ir_bbox = [0.5, 0.4, 0.5, 0.6];
        assert!(fit_ir_to_rgb_registration_consensus(&bad_area).is_none());
        bad_area[0].ir_bbox = [f32::NAN, 0.4, 0.6, 0.6];
        assert!(fit_ir_to_rgb_registration_consensus(&bad_area).is_none());

        // 3. Disjoint boxes with zero cross-pair overlap -> None (never defaults to index 0).
        let mut zero_overlap = vec![make_clean(0.3, 0.3), make_clean(0.7, 0.7)];
        zero_overlap[0].rgb_bbox = [0.80, 0.80, 0.95, 0.95];
        zero_overlap[1].rgb_bbox = [0.05, 0.05, 0.15, 0.15];
        assert!(fit_ir_to_rgb_registration_consensus(&zero_overlap).is_none());

        // 4. Out-of-bounds single-scan candidates (>15 deg rotation) -> None.
        let rot45 = 45.0f32.to_radians();
        let mut oob = vec![make_clean(0.4, 0.5), make_clean(0.6, 0.5)];
        for p in &mut oob {
            p.rgb_landmarks = p.ir_landmarks.map(|(x, y)| {
                let dx = x - 0.5;
                let dy = y - 0.5;
                (
                    0.5 + rot45.cos() * dx - rot45.sin() * dy,
                    0.5 + rot45.sin() * dx + rot45.cos() * dy,
                )
            });
        }
        assert!(fit_ir_to_rgb_registration_consensus(&oob).is_none());

        // 5. > MAX_CONSENSUS_SCANS (65 scans) falls back cleanly without silent truncation.
        let many: Vec<ScanRegistrationPair> = (0..65)
            .map(|i| {
                let cx = 0.25 + (i % 10) as f32 * 0.05;
                let cy = 0.25 + (i / 10) as f32 * 0.06;
                make_clean(cx, cy)
            })
            .collect();
        let fit = fit_ir_to_rgb_registration_consensus(&many)
            .expect(">64 scans must fall back to full fitter without silent truncation");
        assert_eq!(fit.point_pairs, 65 * 5);
        assert!(fit.rms_error < 1e-4);

        // 6. Inflated-scale outlier (scale=2.3, tx=ty=-0.65) cannot beat clean identity scans
        //    because IoU penalizes inflated projected areas instead of letting them swallow clean boxes.
        let make_identity = |cx: f32, cy: f32| -> ScanRegistrationPair {
            let ir_lm = [
                (cx - 0.04, cy - 0.04),
                (cx + 0.04, cy - 0.04),
                (cx, cy),
                (cx - 0.03, cy + 0.04),
                (cx + 0.03, cy + 0.04),
            ];
            let bbox = [cx - 0.09, cy - 0.09, cx + 0.09, cy + 0.09];
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: ir_lm,
                ir_bbox: bbox,
                rgb_bbox: bbox,
            }
        };
        let outlier_ir_lm = [
            (0.35, 0.35),
            (0.41, 0.35),
            (0.38, 0.38),
            (0.36, 0.41),
            (0.40, 0.41),
        ];
        let inflated_outlier = ScanRegistrationPair {
            ir_landmarks: outlier_ir_lm,
            rgb_landmarks: outlier_ir_lm.map(|(x, y)| (2.3 * x - 0.65, 2.3 * y - 0.65)),
            ir_bbox: [0.32, 0.32, 0.44, 0.44],
            rgb_bbox: [0.086, 0.086, 0.362, 0.362],
        };
        let inflated_fit = fit_ir_to_rgb_registration_consensus(&[
            make_identity(0.45, 0.45),
            make_identity(0.50, 0.50),
            make_identity(0.52, 0.48),
            make_identity(0.55, 0.55),
            inflated_outlier,
        ])
        .expect("IoU consensus must beat inflated-scale outlier");
        assert_eq!(inflated_fit.point_pairs, 20);
        assert!((inflated_fit.matrix[0] - 1.0).abs() < 1e-3);
        assert!(inflated_fit.matrix[2].abs() < 1e-3);

        // 7. Clipped YuNet bboxes extending slightly past [0, 1] (e.g. -0.15, 1.15) are accepted.
        let mut clipped = vec![make_clean(0.4, 0.5), make_clean(0.6, 0.5)];
        clipped[0].ir_bbox = [-0.15, -0.12, 0.65, 0.72];
        clipped[0].rgb_bbox = [-0.12, -0.14, 0.68, 0.70];
        let clipped_fit = fit_ir_to_rgb_registration_consensus(&clipped)
            .expect("clipped positive-area YuNet bbox must not break calibration");
        assert_eq!(clipped_fit.point_pairs, 10);

        // 8. Genuine equal-IoU tie-break: cluster A (scans 0,1, tx=+0.02) and cluster B
        //    (scans 2,3, tx=-0.10) both achieve exact IoU sum == 2.0, while scan 4 has a
        //    disjoint box (IoU 0) whose landmarks follow cluster B, giving cluster B a
        //    strictly lower median landmark error across all 25 correspondences.
        let cluster_a_lm = [
            (0.30, 0.30),
            (0.40, 0.30),
            (0.35, 0.35),
            (0.31, 0.40),
            (0.39, 0.40),
        ];
        let cluster_b_lm = [
            (0.60, 0.60),
            (0.70, 0.60),
            (0.65, 0.65),
            (0.61, 0.70),
            (0.69, 0.70),
        ];
        let a0 = ScanRegistrationPair {
            ir_landmarks: cluster_a_lm,
            rgb_landmarks: cluster_a_lm.map(|(x, y)| (x + 0.02, y)),
            ir_bbox: [0.25, 0.25, 0.45, 0.45],
            rgb_bbox: [0.27, 0.25, 0.47, 0.45],
        };
        let a1 = a0;
        let b0 = ScanRegistrationPair {
            ir_landmarks: cluster_b_lm,
            rgb_landmarks: cluster_b_lm.map(|(x, y)| (x - 0.10, y)),
            ir_bbox: [0.55, 0.55, 0.75, 0.75],
            rgb_bbox: [0.45, 0.55, 0.65, 0.75],
        };
        let b1 = b0;
        let b2_tiebreak = ScanRegistrationPair {
            ir_landmarks: cluster_b_lm,
            rgb_landmarks: cluster_b_lm.map(|(x, y)| (x - 0.10, y)),
            ir_bbox: [0.02, 0.02, 0.06, 0.06],
            rgb_bbox: [0.90, 0.90, 0.94, 0.94],
        };
        let tie_fit = fit_ir_to_rgb_registration_consensus(&[a0, a1, b0, b1, b2_tiebreak])
            .expect("equal-IoU tie-break must pick cluster B via lower median error");
        assert_eq!(tie_fit.point_pairs, 15);
        assert!(
            (tie_fit.matrix[2] + 0.10).abs() < 1e-3,
            "expected cluster B tx=-0.10, got {}",
            tie_fit.matrix[2]
        );
    }

    #[test]
    fn fit_ir_to_rgb_registration_consensus_preserves_valid_symmetric_global_fit() {
        // Two scans shifted symmetrically by -0.045 and +0.045 around identity:
        // each single-scan seed sees a 0.09 residual (> 0.08 inlier threshold)
        // on the other scan and gathers only 5 inliers (< 10), yet the aggregate
        // similarity is identity with RMS 0.045 (<= 0.06) and strong box IoU.
        let make_shifted = |cx: f32, cy: f32, dx: f32| -> ScanRegistrationPair {
            let ir_lm = [
                (cx - 0.05, cy - 0.04),
                (cx + 0.05, cy - 0.04),
                (cx, cy),
                (cx - 0.04, cy + 0.05),
                (cx + 0.04, cy + 0.05),
            ];
            let rgb_lm = ir_lm.map(|(x, y)| (x + dx, y));
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: rgb_lm,
                ir_bbox: [cx - 0.09, cy - 0.09, cx + 0.09, cy + 0.09],
                rgb_bbox: [cx - 0.09 + dx, cy - 0.09, cx + 0.09 + dx, cy + 0.09],
            }
        };
        let pairs = [
            make_shifted(0.50, 0.50, -0.045),
            make_shifted(0.50, 0.50, 0.045),
        ];
        let fit = fit_ir_to_rgb_registration_consensus(&pairs)
            .expect("valid symmetric aggregate fit must not be dropped by single-scan seeds");
        assert_eq!(fit.point_pairs, 10);
        assert!((fit.matrix[0] - 1.0).abs() < 1e-3);
        assert!(fit.matrix[2].abs() < 1e-3);
        assert!(
            (fit.rms_error - 0.045).abs() < 1e-3,
            "expected ~0.045 RMS, got {}",
            fit.rms_error
        );

        // Even with valid symmetric landmarks, completely disjoint boxes with zero
        // projected IoU under the aggregate transform must still fail closed.
        let mut disjoint_pairs = pairs;
        disjoint_pairs[0].rgb_bbox = [0.85, 0.85, 0.95, 0.95];
        disjoint_pairs[1].rgb_bbox = [0.05, 0.05, 0.15, 0.15];
        assert!(fit_ir_to_rgb_registration_consensus(&disjoint_pairs).is_none());

        // Identity seed has positive projected overlap (0.375 < 0.390625) and retains
        // all 10 inliers, but refitting shifts x by +0.03125 so the projected IR box
        // starts at 0.40625 > 0.390625 (zero overlap); refined fit must be rejected.
        let ir_lm = [
            (0.4375, 0.4375),
            (0.5625, 0.4375),
            (0.5, 0.5),
            (0.4375, 0.5625),
            (0.5625, 0.5625),
        ];
        let shifted_away = [
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: ir_lm,
                ir_bbox: [0.375, 0.375, 0.625, 0.625],
                rgb_bbox: [0.125, 0.375, 0.390625, 0.625],
            },
            ScanRegistrationPair {
                ir_landmarks: ir_lm,
                rgb_landmarks: ir_lm.map(|(x, y)| (x + 0.0625, y)),
                ir_bbox: [0.375, 0.375, 0.625, 0.625],
                rgb_bbox: [0.125, 0.375, 0.390625, 0.625],
            },
        ];
        assert!(
            fit_ir_to_rgb_registration_consensus(&shifted_away).is_none(),
            "refined fit with zero post-refit projected box overlap must fail closed"
        );
    }

    #[test]
    fn motion_compensated_ambient_subtract_rejects_poor_landmark_fit_with_identity_similarity() {
        let (w, h) = (100u32, 100u32);
        // Symmetric opposite-sign distortion: eyes widen by 16 px (+8/-8) while
        // an equally wide mouth narrows by 16 px (-8/+8), so best similarity is
        // exact identity (scale=1.0, rot=0, shift=0) even though 4 landmarks are
        // 8 px off.
        let amb_lm: Landmarks5 = [
            (35.0, 35.0),
            (65.0, 35.0),
            (50.0, 50.0),
            (35.0, 65.0),
            (65.0, 65.0),
        ];
        let lit_lm: Landmarks5 = [
            (27.0, 35.0),
            (73.0, 35.0),
            (50.0, 50.0),
            (43.0, 65.0),
            (57.0, 65.0),
        ];
        let ambient = vec![50u8; (w * h) as usize];
        let lit = vec![120u8; (w * h) as usize];
        assert!(
            motion_compensated_ambient_subtract(&lit, &ambient, w, h, &lit_lm, &amb_lm, 12.0)
                .is_none(),
            "poor non-rigid landmark fit must be rejected even when best similarity is identity"
        );
    }

    #[test]
    fn motion_compensated_ambient_subtract_excludes_unsupported_warp_pixels_from_floor() {
        let (w, h) = (100u32, 100u32);
        // Pure +10 px right shift (within 12% shift cap = 12 px).
        let amb_lm: Landmarks5 = [
            (32.0, 36.0),
            (56.0, 36.0),
            (44.0, 48.0),
            (36.0, 62.0),
            (52.0, 62.0),
        ];
        let lit_lm: Landmarks5 = [
            (42.0, 36.0),
            (66.0, 36.0),
            (54.0, 48.0),
            (46.0, 62.0),
            (62.0, 62.0),
        ];
        let ambient = vec![100u8; (w * h) as usize];
        let mut lit = vec![100u8; (w * h) as usize];
        // Columns 0..10 have no ambient support after +10 px shift (dst_to_src maps
        // x in 0..10 to sx in -10..-1); setting them to 200 yields full-frame mean
        // 20.0 >= 12.0 even though all matched pixels (columns 10..100) subtract to 0.
        for y in 0..h {
            for x in 0..10 {
                lit[(y * w + x) as usize] = 200;
            }
        }
        assert!(
            motion_compensated_ambient_subtract(&lit, &ambient, w, h, &lit_lm, &amb_lm, 12.0)
                .is_none(),
            "unsupported zero-padded warp columns must not satisfy min_result_mean"
        );
    }

    #[test]
    fn warp_grey_affine_bilinear_fractional_matches_hand_calculated_values() {
        // 3x3 greyscale source with distinct pixel values so bilinear interpolation
        // differs sharply from nearest-neighbor.
        let src: [u8; 9] = [0, 100, 200, 40, 120, 220, 80, 160, 240];
        // dst_to_src(x, y) = (x + 0.25, y + 0.50)
        let dst_to_src = Affine2 {
            m: [1.0, 0.0, 0.25, 0.0, 1.0, 0.50],
        };
        let out = warp_grey_affine(&src, 3, 3, &dst_to_src).expect("valid 3x3 fractional warp");
        // Hand-calculated bilinear values for fx=0.25, fy=0.50:
        // (0,0) -> (0.25, 0.50): 0.75*0.5*0 + 0.25*0.5*100 + 0.75*0.5*40 + 0.25*0.5*120 = 42.5 -> 43
        // (1,0) -> (1.25, 0.50): 0.75*0.5*100 + 0.25*0.5*200 + 0.75*0.5*120 + 0.25*0.5*220 = 135.0 -> 135
        // (2,0) -> (2.25, 0.50): 0.75*0.5*200 + 0.25*0.5*0 + 0.75*0.5*220 + 0.25*0.5*0 = 157.5 -> 158
        // (0,1) -> (0.25, 1.50): 0.75*0.5*40 + 0.25*0.5*120 + 0.75*0.5*80 + 0.25*0.5*160 = 80.0 -> 80
        // (1,1) -> (1.25, 1.50): 0.75*0.5*120 + 0.25*0.5*220 + 0.75*0.5*160 + 0.25*0.5*240 = 162.5 -> 163
        // (2,1) -> (2.25, 1.50): 0.75*0.5*220 + 0.25*0.5*0 + 0.75*0.5*240 + 0.25*0.5*0 = 172.5 -> 173
        // (0,2) -> (0.25, 2.50): 0.75*0.5*80 + 0.25*0.5*160 + 0 + 0 = 50.0 -> 50
        // (1,2) -> (1.25, 2.50): 0.75*0.5*160 + 0.25*0.5*240 + 0 + 0 = 90.0 -> 90
        // (2,2) -> (2.25, 2.50): 0.75*0.5*240 + 0 + 0 + 0 = 90.0 -> 90
        let expected: [u8; 9] = [43, 135, 158, 80, 163, 173, 50, 90, 90];
        assert_eq!(out, expected);
    }

    #[test]
    fn interpolate_bracketed_centroids_and_bounded_similarity_subtraction() {
        let lm_a: Landmarks5 = [
            (36.0, 36.0),
            (60.0, 36.0),
            (48.0, 48.0),
            (40.0, 62.0),
            (56.0, 62.0),
        ];
        // Constant velocity motion: +8 px right, -4 px up over the full bracket span.
        let lm_b: Landmarks5 = [
            (44.0, 32.0),
            (68.0, 32.0),
            (56.0, 44.0),
            (48.0, 58.0),
            (64.0, 58.0),
        ];

        let ca = face_centroids_3(&lm_a).expect("valid centroids");
        assert_eq!(ca, [(36.0, 36.0), (60.0, 36.0), (48.0, 62.0)]);

        let mid = interpolate_bracketed_centroids(&lm_a, &lm_b, 0.5).expect("midpoint");
        assert_eq!(mid, [(40.0, 34.0), (64.0, 34.0), (52.0, 60.0)]);

        let q = interpolate_bracketed_centroids(&lm_a, &lm_b, 0.25).expect("quarter");
        assert_eq!(q, [(38.0, 35.0), (62.0, 35.0), (50.0, 61.0)]);

        // Invalid alpha or non-finite landmarks return None.
        assert!(interpolate_bracketed_centroids(&lm_a, &lm_b, -0.01).is_none());
        assert!(interpolate_bracketed_centroids(&lm_a, &lm_b, 1.01).is_none());
        assert!(interpolate_bracketed_centroids(&lm_a, &lm_b, f32::NAN).is_none());
        let mut bad = lm_a;
        bad[3].0 = f32::INFINITY;
        assert!(face_centroids_3(&bad).is_none());
        assert!(interpolate_bracketed_centroids(&bad, &lm_b, 0.5).is_none());

        // Synthetic shifted ambient frame at midpoint (t_amb = 0.5):
        // warping ambient from `mid` onto `ca` cancels the shifted pedestal cleanly.
        let (w, h) = (96u32, 96u32);
        let mut ambient = vec![0u8; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                let v = ((x as f32 * 0.20).sin() * 30.0 + (y as f32 * 0.15).cos() * 30.0 + 80.0)
                    .clamp(20.0, 140.0);
                ambient[(y * w + x) as usize] = v.round() as u8;
            }
        }
        let inv = estimate_similarity(&mid, &ca)
            .expect("similarity")
            .invert()
            .expect("invert");
        let mut lit = warp_grey_affine(&ambient, w, h, &inv).expect("warp");
        for y in 24..72 {
            for x in 24..72 {
                let idx = (y * w + x) as usize;
                lit[idx] = lit[idx].saturating_add(95);
            }
        }
        let res = motion_compensated_ambient_subtract_from_centroids(
            &lit, &ambient, w, h, &ca, &mid, 12.0,
        )
        .expect("centroid subtraction should succeed");
        assert!((res.shift_px - (4.0f32.hypot(2.0))).abs() < 0.05);
        assert!(res.rotation_deg.abs() < 0.05);
        assert!(res.mean > 20.0);

        // Bounded 4-DOF similarity rejects shear/distortion (never unbounded 3-point affine).
        let sheared = [(40.0, 34.0), (64.0, 34.0), (68.0, 60.0)];
        assert!(
            motion_compensated_ambient_subtract_from_centroids(
                &lit, &ambient, w, h, &ca, &sheared, 12.0
            )
            .is_none(),
            "3-centroid subtraction must reject strong shear via bounded 4-DOF similarity"
        );
    }

    #[test]
    fn q15_dot_product_matches_f32_cosine_within_analytical_bound() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_f32 = || -> f32 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            // Map top 24 bits deterministically to [-1.0, 1.0].
            let unit = ((z >> 40) as f32) / ((1u32 << 24) as f32);
            unit * 2.0 - 1.0
        };

        let mut sq_err_sum = 0.0f64;
        let n_pairs = 1_000usize;
        for pair_idx in 0..n_pairs {
            let raw_a: Vec<f32> = (0..crate::EMBED_DIM).map(|_| next_f32()).collect();
            let raw_b: Vec<f32> = (0..crate::EMBED_DIM).map(|_| next_f32()).collect();
            let a = normalize_embedding(&raw_a).expect("non-zero unit vector a");
            let b = normalize_embedding(&raw_b).expect("non-zero unit vector b");
            let qa: Q15Embedding = quantize_q15(&a).expect("quantize a");
            let qb: Q15Embedding = quantize_q15(&b).expect("quantize b");
            assert_eq!(qa.0.len(), crate::EMBED_DIM);
            assert_eq!(qb.0.len(), crate::EMBED_DIM);

            let cos_f32 = cosine(&a, &b);
            let cos_q15 = cosine_q15(&qa.0, &qb.0);
            let abs_err = (f64::from(cos_q15) - f64::from(cos_f32)).abs();
            assert!(
                abs_err < 1.38e-3,
                "pair {pair_idx}: |{cos_q15} - {cos_f32}| = {abs_err} >= 1.38e-3"
            );
            sq_err_sum += abs_err * abs_err;
        }
        let rms = (sq_err_sum / n_pairs as f64).sqrt();
        assert!(rms < 3.5e-4, "RMS error {rms} >= 3.5e-4");
    }

    #[test]
    fn q15_primitives_fail_closed_on_non_finite_length_mismatch_and_extreme_values() {
        // 1. Non-finite or empty slices fail closed to None.
        assert_eq!(quantize_q15(&[f32::NAN; 512]), None);
        assert_eq!(quantize_q15(&[f32::INFINITY; 512]), None);
        assert_eq!(quantize_q15(&[f32::NEG_INFINITY; 512]), None);
        assert_eq!(quantize_q15(&[]), None);
        let mut one_nan = vec![0.1f32; 512];
        one_nan[255] = f32::NAN;
        assert_eq!(quantize_q15(&one_nan), None);

        // 2. Finite out-of-range coordinates clamp to [-32767, 32767].
        let clamped = quantize_q15(&[2.5, -2.5, 1.0, -1.0, 0.0, -0.0]).expect("finite slice");
        assert_eq!(clamped.0, vec![32_767, -32_767, 32_767, -32_767, 0, 0]);

        // 3. dot_q30 length mismatch or > Q15_MAX_DIM fails closed to Q30_MIN,
        //    and extreme in-range sums clamp cleanly to [Q30_MIN, Q30_SCALE].
        let v512 = vec![100i16; 512];
        let v256 = vec![100i16; 256];
        assert_eq!(dot_q30(&v512, &v256), Q30_MIN);
        assert_eq!(dot_q30(&v256, &v512), Q30_MIN);
        assert_eq!(dot_q30(&v512, &[]), Q30_MIN);
        let over_max = vec![1i16; Q15_MAX_DIM + 1];
        assert_eq!(dot_q30(&over_max, &over_max), Q30_MIN);

        let max_pos = vec![32_767i16; 512];
        let max_neg = vec![-32_767i16; 512];
        assert_eq!(dot_q30(&max_pos, &max_pos), Q30_SCALE);
        assert_eq!(dot_q30(&max_pos, &max_neg), Q30_MIN);

        let exact_max_dim = vec![1i16; Q15_MAX_DIM];
        assert_eq!(dot_q30(&exact_max_dim, &exact_max_dim), Q15_MAX_DIM as i64);

        // 4. threshold_q30 fails closed on non-finite values and never rounds down.
        assert_eq!(threshold_q30(f32::NAN), Q30_SCALE + 1);
        assert_eq!(threshold_q30(f32::INFINITY), Q30_SCALE + 1);
        assert_eq!(threshold_q30(f32::NEG_INFINITY), Q30_SCALE + 1);
        for tau in [-1.0f32, 0.0, 0.55, 0.635, 1.0] {
            let t_q30 = threshold_q30(tau);
            assert!(
                (t_q30 as f64) / (Q30_SCALE as f64) >= f64::from(tau),
                "tau={tau}: {t_q30} / {Q30_SCALE} < {tau}"
            );
        }

        // 5. ct_gt_i64 and ct_ge_i64 exact across boundary values.
        let vals = [i64::MIN, Q30_MIN, -1, 0, 1, Q30_SCALE, i64::MAX];
        for &a in &vals {
            for &b in &vals {
                assert_eq!(bool::from(ct_gt_i64(a, b)), a > b, "gt({a}, {b})");
                assert_eq!(bool::from(ct_ge_i64(a, b)), a >= b, "ge({a}, {b})");
            }
        }
    }

    #[test]
    fn ct_select_best_q30_preserves_first_winner_on_ties_and_handles_empty() {
        let probe = vec![8_192i16; 4];

        // Empty slice -> (_, 0, Choice(0)).
        let (_, empty_owner, empty_has_winner) = ct_select_best_q30(&probe, &[]);
        assert_eq!(empty_owner, 0);
        assert!(!bool::from(empty_has_winner));

        // Multiple profiles with identical winning score -> selects FIRST owner index.
        let tie_tmpl = vec![8_192i16; 4];
        let low_tmpl = vec![1_000i16; 4];
        let (tie_score, tie_owner, tie_has_winner) = ct_select_best_q30(
            &probe,
            &[
                (2, &low_tmpl),
                (5, &tie_tmpl),
                (9, &tie_tmpl),
                (1, &low_tmpl),
            ],
        );
        assert_eq!(tie_score, dot_q30(&probe, &tie_tmpl));
        assert_eq!(tie_owner, 5);
        assert!(bool::from(tie_has_winner));

        // Higher later profile -> selects later owner index with Choice(1).
        let high_tmpl = vec![16_384i16; 4];
        let (high_score, high_owner, high_has_winner) =
            ct_select_best_q30(&probe, &[(5, &tie_tmpl), (2, &low_tmpl), (7, &high_tmpl)]);
        assert_eq!(high_score, dot_q30(&probe, &high_tmpl));
        assert_eq!(high_owner, 7);
        assert!(bool::from(high_has_winner));

        // Single profile hitting exact Q30_MIN still wins with Choice(1).
        let min_probe = vec![32_767i16; 1];
        let min_tmpl = vec![-32_767i16; 1];
        let (min_score, min_owner, min_has_winner) =
            ct_select_best_q30(&min_probe, &[(4, &min_tmpl), (8, &min_tmpl)]);
        assert_eq!(min_score, Q30_MIN);
        assert_eq!(min_owner, 4);
        assert!(bool::from(min_has_winner));
    }

    #[test]
    fn q15_psda_slot_bank_zeroizes_on_drop_and_ct_dots_match_dot_q30() {
        let mut state: u64 = 0x51a7_e215_90b4_c3d1;
        let mut next_unit = || -> [f32; 512] {
            let mut raw = [0.0f32; 512];
            for slot in &mut raw {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let unit = ((z >> 40) as f32) / ((1u32 << 24) as f32);
                *slot = unit * 2.0 - 1.0;
            }
            let norm = normalize_embedding(&raw).expect("non-zero synthetic vector");
            let mut out = [0.0f32; 512];
            out.copy_from_slice(&norm);
            out
        };

        let probe_unit = next_unit();
        let probe_q15_vec = quantize_q15(&probe_unit).expect("quantize probe").0;
        let mut probe_q15 = [0i16; 512];
        probe_q15.copy_from_slice(&probe_q15_vec);

        let mut slots = [[0.0f32; 512]; 12];
        let mut active = [false; 12];
        slots[0] = next_unit();
        slots[1] = probe_unit;
        slots[2] = probe_unit.map(|v| -v);
        slots[3] = next_unit();
        for flag in &mut active[..4] {
            *flag = true;
        }
        // Populate inactive slots with non-zero and non-finite garbage to verify
        // from_unit_slots ignores inactive slots and zeroes them.
        slots[4] = [0.5f32; 512];
        slots[5][0] = f32::NAN;
        slots[6][17] = f32::INFINITY;
        slots[7][511] = f32::NEG_INFINITY;
        slots[11] = [-0.75f32; 512];

        let mut bank = Q15PsdaSlotBank::<12>::from_unit_slots(&slots, &active)
            .expect("valid active slots with inactive garbage must succeed");

        for s in 4..12 {
            assert_eq!(
                bank.dirs_q15[s], [0i16; 512],
                "inactive slot {s} must be zeroed"
            );
        }

        let dots = ct_psda_dots_q30(
            std::hint::black_box(&bank),
            std::hint::black_box(&probe_q15),
        );
        for s in 0..12 {
            assert_eq!(
                dots[s],
                dot_q30(&bank.dirs_q15[s], &probe_q15),
                "slot {s} must match dot_q30 bit-for-bit"
            );
            assert!(
                (Q30_MIN..=Q30_SCALE).contains(&dots[s]),
                "slot {s} dot {} out of [Q30_MIN, Q30_SCALE]",
                dots[s]
            );
            if !active[s] {
                assert_eq!(dots[s], 0, "inactive slot {s} must yield exact 0");
            }
        }
        assert!(
            (dots[1] as f64) / (Q30_SCALE as f64) > 0.9999,
            "identical slot dot {} too low",
            dots[1]
        );
        assert!(
            (dots[2] as f64) / (Q30_SCALE as f64) < -0.9999,
            "antipodal slot dot {} too high",
            dots[2]
        );

        // Zeroed bank yields exact zero dots.
        let zeroed = Q15PsdaSlotBank::<12>::new_zeroed();
        assert_eq!(ct_psda_dots_q30(&zeroed, &probe_q15), [0i64; 12]);

        // Exact saturation bounds on axis unit vectors and extreme unnormalized Q15 inputs.
        let mut sat_bank = Q15PsdaSlotBank::<4>::new_zeroed();
        sat_bank.dirs_q15[0][0] = 32_767;
        sat_bank.dirs_q15[1][0] = -32_767;
        sat_bank.dirs_q15[2] = [32_767i16; 512];
        sat_bank.dirs_q15[3] = [-32_767i16; 512];
        let mut axis_probe = [0i16; 512];
        axis_probe[0] = 32_767;
        let axis_dots = ct_psda_dots_q30(&sat_bank, &axis_probe);
        assert_eq!(axis_dots[0], Q30_SCALE);
        assert_eq!(axis_dots[1], Q30_MIN);
        let max_probe = [32_767i16; 512];
        let max_dots = ct_psda_dots_q30(&sat_bank, &max_probe);
        assert_eq!(max_dots[2], Q30_SCALE);
        assert_eq!(max_dots[3], Q30_MIN);

        // Q15 cosine RMS error vs f64 dot product over 256 deterministic unit pairs on S^511.
        let mut sq_err_sum = 0.0f64;
        let mut checked = 0usize;
        while checked < 256 {
            let p_unit = next_unit();
            let p_q15_vec = quantize_q15(&p_unit).expect("quantize loop probe").0;
            let mut p_q15 = [0i16; 512];
            p_q15.copy_from_slice(&p_q15_vec);

            let mut batch_slots = [[0.0f32; 512]; 12];
            for slot in &mut batch_slots {
                *slot = next_unit();
            }
            let batch_active = [true; 12];
            let batch_bank = Q15PsdaSlotBank::<12>::from_unit_slots(&batch_slots, &batch_active)
                .expect("valid unit batch");
            let batch_dots = ct_psda_dots_q30(
                std::hint::black_box(&batch_bank),
                std::hint::black_box(&p_q15),
            );
            for s in 0..12 {
                if checked >= 256 {
                    break;
                }
                assert_eq!(batch_dots[s], dot_q30(&batch_bank.dirs_q15[s], &p_q15));
                let cos_f64: f64 = batch_slots[s]
                    .iter()
                    .zip(p_unit.iter())
                    .map(|(&a, &b)| f64::from(a) * f64::from(b))
                    .sum();
                let cos_q15 = (batch_dots[s] as f64) / (Q30_SCALE as f64);
                let err = cos_q15 - cos_f64;
                sq_err_sum += err * err;
                checked += 1;
            }
        }
        let rms = (sq_err_sum / 256.0).sqrt();
        assert!(rms <= 2e-5, "Q15 PSDA RMS error {rms} exceeded 2e-5");

        // Non-finite coordinates on any active slot fail closed with None.
        for bad_val in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_slots = slots;
            bad_slots[2][123] = bad_val;
            assert!(
                Q15PsdaSlotBank::<12>::from_unit_slots(&bad_slots, &active).is_none(),
                "active slot with {bad_val} must be rejected"
            );
        }

        // Verify Drop is implemented and zeroize_i16_slice wipes slot contents.
        assert!(
            std::mem::needs_drop::<Q15PsdaSlotBank<12>>(),
            "Q15PsdaSlotBank must implement Drop for zeroization"
        );
        assert!(bank.dirs_q15[0].iter().any(|&v| v != 0));
        irlume_common::zeroize_i16_slice(&mut bank.dirs_q15[0]);
        assert_eq!(bank.dirs_q15[0], [0i16; 512]);
        drop(bank);
    }
}
