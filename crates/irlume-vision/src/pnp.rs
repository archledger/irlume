// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Zero-dependency 33-vertex `oDLT+LOST` 3D head pose solver (Henry & Christian,
//! `arXiv:2410.14164`) using Google MediaPipe's canonical face model basis.
//!
//! # Canonical 3D Model Provenance
//!
//! [`RIGID_SKULL_BASIS`] embeds the 33 rigid skull landmarks from Google
//! MediaPipe (`google-ai-edge/mediapipe`):
//! - `mediapipe/modules/face_geometry/data/geometry_pipeline_metadata_landmarks.pbtxt`
//!   (`procrustes_landmark_basis` IDs and weights)
//! - `mediapipe/modules/face_geometry/data/canonical_face_model.obj`
//!   (3D vertex positions in centimeters, also embedded in the `.pbtxt`
//!   `canonical_mesh.vertex_buffer`)
//!
//! Copyright 2020 The MediaPipe Authors.
//! Licensed under the Apache License, Version 2.0 (the "License"); you may
//! obtain a copy of the License at <http://www.apache.org/licenses/LICENSE-2.0>.
//!
//! # Coordinate Frame & Rotation Convention
//!
//! MediaPipe's metric face space is right-handed with `+X` right (from viewer's
//! perspective facing the face), `+Y` up, and `+Z` out of the face toward the
//! camera (1 unit = 1 cm). [`RIGID_SKULL_BASIS`] applies the proper 180-degree
//! X-axis rotation `(X_w, Y_w, Z_w) = (X_mp, -Y_mp, -Z_mp)` so both the head
//! model frame and the OpenCV pinhole camera frame share:
//! - `+X`: image right
//! - `+Y`: image down
//! - `+Z`: forward into the scene (away from the camera; nose tip is at
//!   `Z_w = -7.586580` cm, ears near `Z_w = +2.0` cm)
//!
//! A 3D skull point `p_w` transforms into camera coordinates via
//! `p_c = R * p_w + t` and projects to pixels via
//! `u = fx * (p_c.x / p_c.z) + cx`, `v = fy * (p_c.y / p_c.z) + cy`.
//!
//! Rotation `R` in `SO(3)` uses intrinsic ZYX (extrinsic XYZ) Tait-Bryan
//! angles `R = R_z(roll) * R_y(yaw) * R_x(pitch)`:
//! - `yaw_deg > 0`: nose turns toward image-left (viewer's left)
//! - `pitch_deg > 0`: nose tilts down toward `+Y` (looking down)
//! - `roll_deg > 0`: image-right side rotates down toward `+Y` (clockwise tilt)

/// Number of canonical rigid skull vertices in [`RIGID_SKULL_BASIS`].
const BASIS_LEN: usize = 33;
/// Minimum landmark count accepted by [`solve_odlt_lost`]. Matches `MESH_N`
/// under the `onnx` feature while keeping this module independent of `onnx`.
const MESH_MIN_LANDMARKS: usize = 468;
/// Left-eye outer/inner and right-eye inner/outer corner indices (MediaPipe).
const LEFT_EYE_OUTER: usize = 33;
const LEFT_EYE_INNER: usize = 133;
const RIGHT_EYE_INNER: usize = 362;
const RIGHT_EYE_OUTER: usize = 263;

const MIN_IOD_PX: f64 = 1e-3;
const NORM_DIST_FLOOR: f64 = 1e-6;
const DEPTH_DENOM_FLOOR: f64 = 1e-6;
const DEPTH_MEAN_FLOOR: f64 = 1e-12;
const MIN_TZ_CM: f64 = 10.0;
const MAX_TZ_CM: f64 = 300.0;
const MAX_REPROJ_IOD_RATIO: f64 = 0.25;
const JACOBI_TOL: f64 = 1e-14;
const MAX_JACOBI_SWEEPS: usize = 40;
const MAX_RODRIGUES_STEP_RAD: f64 = 0.5;
const LINEAR_PIVOT_REL_FLOOR: f64 = 1e-12;
const GIMBAL_COS_FLOOR: f64 = 1e-6;
const ARCFACE_YAW_LIMIT_DEG: f64 = 35.0;
const ARCFACE_PITCH_LIMIT_DEG: f64 = 22.0;

/// 33 canonical rigid skull vertices from Google MediaPipe (Apache-2.0).
///
/// Each tuple is `(landmark_id, [X_w, Y_w, Z_w], weight)` where coordinates
/// are in centimeters after `(X_w, Y_w, Z_w) = (X_mp, -Y_mp, -Z_mp)`.
pub const RIGID_SKULL_BASIS: [(u16, [f64; 3], f64); BASIS_LEN] = [
    (4, [0.000000, 0.463170, -7.586580], 0.070909940),
    (6, [0.000000, -2.473255, -5.788627], 0.032100145),
    (10, [0.000000, -8.261778, -4.481535], 0.008446551),
    (33, [-4.445859, -2.663991, -3.173422], 0.058724169),
    (54, [-6.279331, -6.615427, -1.425850], 0.007667080),
    (67, [-3.523964, -8.005976, -3.729163], 0.009078059),
    (117, [-5.258659, -0.945811, -2.974312], 0.009791938),
    (119, [-3.300681, -0.861641, -3.872784], 0.014565368),
    (121, [-1.820731, -1.467954, -4.224124], 0.018591361),
    (127, [-7.743095, -2.364999, 2.005167], 0.005197994),
    (129, [-1.785794, 0.978284, -4.850470], 0.120625205),
    (132, [-7.270895, 2.890917, 2.252455], 0.005560019),
    (133, [-1.856432, -2.585245, -3.757904], 0.053286184),
    (136, [-5.085276, 7.178590, -0.714711], 0.066890456),
    (143, [-6.407571, -2.236021, -1.560843], 0.014816548),
    (147, [-6.234883, 1.944430, -1.663542], 0.014262834),
    (198, [-1.246815, -0.230297, -5.681036], 0.025462192),
    (205, [-3.832928, 1.537326, -4.137731], 0.047252279),
    (263, [4.445859, -2.663991, -3.173422], 0.058724169),
    (284, [6.279331, -6.615427, -1.425850], 0.007667080),
    (297, [3.523964, -8.005976, -3.729163], 0.009078059),
    (346, [5.258659, -0.945811, -2.974312], 0.009791938),
    (348, [3.300681, -0.861641, -3.872784], 0.014565368),
    (350, [1.820731, -1.467954, -4.224124], 0.018591361),
    (356, [7.743095, -2.364999, 2.005167], 0.005197994),
    (358, [1.785794, 0.978284, -4.850470], 0.120625205),
    (361, [7.270895, 2.890917, 2.252455], 0.005560019),
    (362, [1.856432, -2.585245, -3.757904], 0.053286184),
    (365, [5.085276, 7.178590, -0.714711], 0.066890456),
    (372, [6.407571, -2.236021, -1.560843], 0.014816548),
    (376, [6.234883, 1.944430, -1.663542], 0.014262834),
    (420, [1.246815, -0.230297, -5.681036], 0.025462192),
    (425, [3.832928, 1.537326, -4.137731], 0.047252279),
];

/// Pinhole camera intrinsic parameters (pixels).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CameraIntrinsics {
    pub fx: f64,
    pub fy: f64,
    pub cx: f64,
    pub cy: f64,
}

impl CameraIntrinsics {
    /// Default uncalibrated webcam intrinsics for a `width x height` frame:
    /// `fx = fy = 0.9 * max(width, height)`, `cx = width / 2.0`,
    /// `cy = height / 2.0`. Returns `None` if either dimension is zero.
    #[must_use]
    pub fn default_for_frame(width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        let f = 0.9 * f64::from(width.max(height));
        Some(Self {
            fx: f,
            fy: f,
            cx: f64::from(width) / 2.0,
            cy: f64::from(height) / 2.0,
        })
    }

    fn is_valid(self) -> bool {
        self.fx.is_finite()
            && self.fy.is_finite()
            && self.cx.is_finite()
            && self.cy.is_finite()
            && self.fx > 0.0
            && self.fy > 0.0
    }
}

/// ISO/IEC 29794-5 (BSI OFIQ) per-axis head pose quality scores (`0..=100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfiqHeadPoseQuality {
    pub yaw_q: u8,
    pub pitch_q: u8,
    pub roll_q: u8,
}

/// Solved 3D head pose and associated quality covariates.
///
/// Angles follow `R = R_z(roll) * R_y(yaw) * R_x(pitch)` in the OpenCV camera
/// frame (`+X` right, `+Y` down, `+Z` forward into the scene).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pose3D {
    pub yaw_deg: f32,
    pub pitch_deg: f32,
    pub roll_deg: f32,
    pub translation_cm: [f32; 3],
    pub reproj_rms_px: f32,
    pub ofiq_pose_q: OfiqHeadPoseQuality,
    pub arcface_pose_utility: f32,
}

impl Pose3D {
    fn fields_are_finite(&self) -> bool {
        self.yaw_deg.is_finite()
            && self.pitch_deg.is_finite()
            && self.roll_deg.is_finite()
            && self.translation_cm.iter().all(|v| v.is_finite())
            && self.reproj_rms_px.is_finite()
            && self.arcface_pose_utility.is_finite()
    }

    /// Return the `3 x 3` proper rotation matrix `R = R_z(roll) * R_y(yaw) * R_x(pitch)`
    /// matching `rotation_to_euler_zyx_deg`, or `None` if any `Pose3D` field or
    /// resulting entry is non-finite.
    #[must_use]
    pub fn rotation_matrix(&self) -> Option<[[f64; 3]; 3]> {
        if !self.fields_are_finite() {
            return None;
        }
        let (sy, cy) = f64::from(self.yaw_deg).to_radians().sin_cos();
        let (sp, cp) = f64::from(self.pitch_deg).to_radians().sin_cos();
        let (sr, cr) = f64::from(self.roll_deg).to_radians().sin_cos();
        let r = [
            [cy * cr, sp * sy * cr - cp * sr, cp * sy * cr + sp * sr],
            [cy * sr, sp * sy * sr + cp * cr, cp * sy * sr - sp * cr],
            [-sy, sp * cy, cp * cy],
        ];
        r.iter()
            .flat_map(|row| row.iter())
            .all(|v| v.is_finite())
            .then_some(r)
    }

    /// Transform a 3D canonical head point `p_w` (cm) into the OpenCV camera frame
    /// (`X_c = R * p_w + t`), or return `None` if any field, input coordinate, or
    /// output coordinate is non-finite.
    #[must_use]
    pub fn transform_point_cm(&self, p_w: [f64; 3]) -> Option<[f64; 3]> {
        if !p_w.iter().all(|v| v.is_finite()) {
            return None;
        }
        let r = self.rotation_matrix()?;
        let rp = mul_3x3_vec3(&r, p_w);
        let out = [
            rp[0] + f64::from(self.translation_cm[0]),
            rp[1] + f64::from(self.translation_cm[1]),
            rp[2] + f64::from(self.translation_cm[2]),
        ];
        out.iter().all(|v| v.is_finite()).then_some(out)
    }

    /// Rotate a 3D surface normal `n_w` into the OpenCV camera frame (`n_c = R * n_w`),
    /// preserving vector norm. Returns `None` if any field, input coordinate, or
    /// output coordinate is non-finite.
    #[must_use]
    pub fn rotate_normal(&self, n_w: [f64; 3]) -> Option<[f64; 3]> {
        if !n_w.iter().all(|v| v.is_finite()) {
            return None;
        }
        let r = self.rotation_matrix()?;
        let out = mul_3x3_vec3(&r, n_w);
        out.iter().all(|v| v.is_finite()).then_some(out)
    }
}

/// BSI OFIQ head-pose transfer score: `round(100 * max(0, cos(angle_deg))^2)`.
///
/// Returns `0` for non-finite inputs or angles at or beyond `+-90` degrees.
#[must_use]
pub fn ofiq_pose_score(angle_deg: f32) -> u8 {
    if !angle_deg.is_finite() || angle_deg.abs() >= 90.0 {
        return 0;
    }
    let c = f64::from(angle_deg).to_radians().cos().max(0.0);
    (100.0 * c * c).round().clamp(0.0, 100.0) as u8
}

/// Euclidean distance in pixels between the left-eye corner midpoint
/// `(lm[33] + lm[133]) / 2` and right-eye corner midpoint
/// `(lm[362] + lm[263]) / 2`.
fn compute_iod_px(landmarks: &[(f32, f32)]) -> Option<f64> {
    let lx =
        0.5 * (f64::from(landmarks[LEFT_EYE_OUTER].0) + f64::from(landmarks[LEFT_EYE_INNER].0));
    let ly =
        0.5 * (f64::from(landmarks[LEFT_EYE_OUTER].1) + f64::from(landmarks[LEFT_EYE_INNER].1));
    let rx =
        0.5 * (f64::from(landmarks[RIGHT_EYE_INNER].0) + f64::from(landmarks[RIGHT_EYE_OUTER].0));
    let ry =
        0.5 * (f64::from(landmarks[RIGHT_EYE_INNER].1) + f64::from(landmarks[RIGHT_EYE_OUTER].1));
    let iod = (rx - lx).hypot(ry - ly);
    (iod.is_finite() && iod > MIN_IOD_PX).then_some(iod)
}

/// Hartley isotropic 2D normalization (mean at origin, mean radius `sqrt(2)`).
fn normalize_2d(pts: &[[f64; 2]; BASIS_LEN]) -> Option<(f64, [f64; 2], [[f64; 2]; BASIS_LEN])> {
    let n = BASIS_LEN as f64;
    let mut mx = 0.0;
    let mut my = 0.0;
    for p in pts {
        mx += p[0];
        my += p[1];
    }
    mx /= n;
    my /= n;
    if !mx.is_finite() || !my.is_finite() {
        return None;
    }

    let mut mean_dist = 0.0;
    for p in pts {
        mean_dist += (p[0] - mx).hypot(p[1] - my);
    }
    mean_dist /= n;
    if !mean_dist.is_finite() || mean_dist <= NORM_DIST_FLOOR {
        return None;
    }

    let scale = std::f64::consts::SQRT_2 / mean_dist;
    if !scale.is_finite() {
        return None;
    }

    let mut out = [[0.0; 2]; BASIS_LEN];
    for i in 0..BASIS_LEN {
        out[i] = [(pts[i][0] - mx) * scale, (pts[i][1] - my) * scale];
    }
    Some((scale, [mx, my], out))
}

/// Hartley isotropic 3D normalization (mean at origin, mean radius `sqrt(3)`).
fn normalize_3d(pts: &[[f64; 3]; BASIS_LEN]) -> Option<(f64, [f64; 3], [[f64; 3]; BASIS_LEN])> {
    let n = BASIS_LEN as f64;
    let mut mean = [0.0; 3];
    for p in pts {
        mean[0] += p[0];
        mean[1] += p[1];
        mean[2] += p[2];
    }
    mean[0] /= n;
    mean[1] /= n;
    mean[2] /= n;
    if !mean.iter().all(|v| v.is_finite()) {
        return None;
    }

    let mut mean_dist = 0.0;
    for p in pts {
        let dx = p[0] - mean[0];
        let dy = p[1] - mean[1];
        let dz = p[2] - mean[2];
        mean_dist += (dx * dx + dy * dy + dz * dz).sqrt();
    }
    mean_dist /= n;
    if !mean_dist.is_finite() || mean_dist <= NORM_DIST_FLOOR {
        return None;
    }

    let scale = 3.0_f64.sqrt() / mean_dist;
    if !scale.is_finite() {
        return None;
    }

    let mut out = [[0.0; 3]; BASIS_LEN];
    for i in 0..BASIS_LEN {
        out[i] = [
            (pts[i][0] - mean[0]) * scale,
            (pts[i][1] - mean[1]) * scale,
            (pts[i][2] - mean[2]) * scale,
        ];
    }
    Some((scale, mean, out))
}

/// Build the symmetric `12 x 12` normal matrix `A_w^T A_w` for the column-major
/// `vec(P)` DLT system (Henry & Christian Eqs. 4-5, 22, 25).
fn build_dlt_normal_matrix(
    u_tilde: &[[f64; 2]; BASIS_LEN],
    p_tilde: &[[f64; 3]; BASIS_LEN],
    row_weights: &[f64; BASIS_LEN],
) -> [[f64; 12]; 12] {
    let mut normal = [[0.0; 12]; 12];
    for i in 0..BASIS_LEN {
        let [u, v] = u_tilde[i];
        let p = [p_tilde[i][0], p_tilde[i][1], p_tilde[i][2], 1.0];
        let qw = row_weights[i];

        // S * [u_bar x] = [[0, -1, v], [1, 0, -u]], stacked via p_bar^T kron (S [u_bar x]).
        let mut r0 = [0.0; 12];
        let mut r1 = [0.0; 12];
        for col in 0..4 {
            let wp = qw * p[col];
            r0[col * 3 + 1] = -wp;
            r0[col * 3 + 2] = wp * v;
            r1[col * 3] = wp;
            r1[col * 3 + 2] = -wp * u;
        }
        for a in 0..12 {
            for b in a..12 {
                normal[a][b] += r0[a] * r0[b] + r1[a] * r1[b];
            }
        }
    }
    for a in 0..12 {
        for b in 0..a {
            normal[a][b] = normal[b][a];
        }
    }
    normal
}

/// Result of [`jacobi_svd`]: `mat = U * diag(sigmas) * V^T` stored column-major,
/// with `w_cols[k] = sigmas[k] * U[:, k]` and singular values sorted descending.
pub(crate) struct JacobiSvd<const N: usize> {
    pub(crate) w_cols: [[f64; N]; N],
    pub(crate) sigmas: [f64; N],
    pub(crate) v_cols: [[f64; N]; N],
}

/// One-Sided Jacobi SVD on an `N x N` matrix stored column-major
/// (`cols[col][row]`).
pub(crate) fn jacobi_svd<const N: usize>(cols: &[[f64; N]; N]) -> Option<JacobiSvd<N>> {
    let mut w = *cols;
    let mut v = [[0.0; N]; N];
    for (i, col) in v.iter_mut().enumerate() {
        col[i] = 1.0;
    }

    for _ in 0..MAX_JACOBI_SWEEPS {
        let mut rotated = false;
        for p in 0..N {
            for q in (p + 1)..N {
                let mut alpha = 0.0;
                let mut beta = 0.0;
                let mut gamma = 0.0;
                for r in 0..N {
                    alpha += w[p][r] * w[p][r];
                    beta += w[q][r] * w[q][r];
                    gamma += w[p][r] * w[q][r];
                }
                if !alpha.is_finite() || !beta.is_finite() || !gamma.is_finite() {
                    return None;
                }
                let threshold = JACOBI_TOL * (alpha * beta).sqrt();
                if gamma.abs() <= threshold {
                    continue;
                }
                rotated = true;
                let tau = (beta - alpha) / (2.0 * gamma);
                let hyp = tau.hypot(1.0);
                let t = if tau >= 0.0 {
                    1.0 / (tau + hyp)
                } else {
                    -1.0 / (-tau + hyp)
                };
                let c = 1.0 / t.hypot(1.0);
                let s = c * t;
                if !c.is_finite() || !s.is_finite() {
                    return None;
                }
                for r in 0..N {
                    let wp = w[p][r];
                    let wq = w[q][r];
                    w[p][r] = c * wp - s * wq;
                    w[q][r] = s * wp + c * wq;
                    let vp = v[p][r];
                    let vq = v[q][r];
                    v[p][r] = c * vp - s * vq;
                    v[q][r] = s * vp + c * vq;
                }
            }
        }
        if !rotated {
            break;
        }
    }

    let mut sigmas = [0.0; N];
    for c in 0..N {
        let mut sum2 = 0.0;
        for r in 0..N {
            sum2 += w[c][r] * w[c][r];
        }
        let s = sum2.sqrt();
        if !s.is_finite() {
            return None;
        }
        sigmas[c] = s;
    }

    let mut order: [usize; N] = std::array::from_fn(|i| i);
    order.sort_by(|&a, &b| sigmas[b].total_cmp(&sigmas[a]));

    let mut w_sorted = [[0.0; N]; N];
    let mut s_sorted = [0.0; N];
    let mut v_sorted = [[0.0; N]; N];
    for (dst, &src) in order.iter().enumerate() {
        w_sorted[dst] = w[src];
        s_sorted[dst] = sigmas[src];
        v_sorted[dst] = v[src];
    }
    Some(JacobiSvd {
        w_cols: w_sorted,
        sigmas: s_sorted,
        v_cols: v_sorted,
    })
}

/// Convert a row-major `12 x 12` normal matrix into column-major format and
/// return the unit right singular vector corresponding to its smallest singular
/// value.
fn smallest_singular_vec_12(normal: &[[f64; 12]; 12]) -> Option<[f64; 12]> {
    let cols: [[f64; 12]; 12] = std::array::from_fn(|c| std::array::from_fn(|r| normal[r][c]));
    let svd = jacobi_svd::<12>(&cols)?;
    Some(svd.v_cols[11])
}

fn vec_to_mat3x4(v: &[f64; 12]) -> [[f64; 4]; 3] {
    let mut m = [[0.0; 4]; 3];
    for col in 0..4 {
        for row in 0..3 {
            m[row][col] = v[col * 3 + row];
        }
    }
    m
}

fn mul_3x3_3x3(a: &[[f64; 3]; 3], b: &[[f64; 3]; 3]) -> [[f64; 3]; 3] {
    let mut out = [[0.0; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            out[r][c] = a[r][0] * b[0][c] + a[r][1] * b[1][c] + a[r][2] * b[2][c];
        }
    }
    out
}

fn mul_3x3_3x4(a: &[[f64; 3]; 3], b: &[[f64; 4]; 3]) -> [[f64; 4]; 3] {
    let mut out = [[0.0; 4]; 3];
    for r in 0..3 {
        for c in 0..4 {
            out[r][c] = a[r][0] * b[0][c] + a[r][1] * b[1][c] + a[r][2] * b[2][c];
        }
    }
    out
}

fn mul_3x4_4x4(a: &[[f64; 4]; 3], b: &[[f64; 4]; 4]) -> [[f64; 4]; 3] {
    let mut out = [[0.0; 4]; 3];
    for r in 0..3 {
        for c in 0..4 {
            out[r][c] =
                a[r][0] * b[0][c] + a[r][1] * b[1][c] + a[r][2] * b[2][c] + a[r][3] * b[3][c];
        }
    }
    out
}

fn mul_3x3_vec3(a: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
    [
        a[0][0] * v[0] + a[0][1] * v[1] + a[0][2] * v[2],
        a[1][0] * v[0] + a[1][1] * v[1] + a[1][2] * v[2],
        a[2][0] * v[0] + a[2][1] * v[1] + a[2][2] * v[2],
    ]
}

fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn cross3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

fn norm3(a: [f64; 3]) -> f64 {
    dot3(a, a).sqrt()
}

fn det3_cols(cols: &[[f64; 3]; 3]) -> f64 {
    dot3(cols[0], cross3(cols[1], cols[2]))
}

/// Compute mean projective depth `mean(row2(P) . [p_i, 1])`.
fn mean_projective_depth(p: &[[f64; 4]; 3], pts_3d: &[[f64; 3]; BASIS_LEN]) -> f64 {
    let mut sum = 0.0;
    for pt in pts_3d {
        sum += p[2][0] * pt[0] + p[2][1] * pt[1] + p[2][2] * pt[2] + p[2][3];
    }
    sum / (BASIS_LEN as f64)
}

fn negate_3x4(p: &mut [[f64; 4]; 3]) {
    for row in p {
        for v in row {
            *v = -*v;
        }
    }
}

/// Solve a `3 x 3` linear system `a * x = b` via Gaussian elimination with
/// partial pivoting.
fn solve_3x3(a: &[[f64; 3]; 3], b: &[f64; 3]) -> Option<[f64; 3]> {
    let mut max_abs = 0.0_f64;
    for row in a {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
            max_abs = max_abs.max(v.abs());
        }
    }
    if !b.iter().all(|v| v.is_finite()) || max_abs <= DEPTH_MEAN_FLOOR {
        return None;
    }
    let pivot_floor = LINEAR_PIVOT_REL_FLOOR * max_abs;

    let mut aug = [
        [a[0][0], a[0][1], a[0][2], b[0]],
        [a[1][0], a[1][1], a[1][2], b[1]],
        [a[2][0], a[2][1], a[2][2], b[2]],
    ];

    for col in 0..3 {
        let mut pivot_row = col;
        let mut pivot_abs = aug[col][col].abs();
        for (row, r_vals) in aug.iter().enumerate().skip(col + 1) {
            let cand = r_vals[col].abs();
            if cand > pivot_abs {
                pivot_abs = cand;
                pivot_row = row;
            }
        }
        if !pivot_abs.is_finite() || pivot_abs <= pivot_floor {
            return None;
        }
        if pivot_row != col {
            aug.swap(col, pivot_row);
        }
        let piv = aug[col][col];
        for row in (col + 1)..3 {
            let factor = aug[row][col] / piv;
            aug[row][col] = 0.0;
            for k in (col + 1)..4 {
                aug[row][k] -= factor * aug[col][k];
            }
        }
    }

    let mut x = [0.0; 3];
    for row in (0..3).rev() {
        let mut rhs = aug[row][3];
        for (coeff, &xk) in aug[row].iter().zip(x.iter()).skip(row + 1) {
            rhs -= coeff * xk;
        }
        let val = rhs / aug[row][row];
        if !val.is_finite() {
            return None;
        }
        x[row] = val;
    }
    Some(x)
}

/// Diagonal entries of `Sigma_{vec(R)}^{-1}` mapped from normalized projection
/// space via `M = T_p^T kron (K^{-1} T_u^{-1})` (correcting the transpose of
/// `T_p` so `vec(A X B) = (B^T kron A) vec(X)` holds for column-major `vec`),
/// giving `M^{-1} = T_p^{-T} kron (T_u K)`.
fn rotation_weights_from_info(
    sigma_inv_tilde: &[[f64; 12]; 12],
    t_u_k: &[[f64; 3]; 3],
    t_p_inv: &[[f64; 4]; 4],
) -> [[f64; 3]; 3] {
    let mut weights = [[0.0; 3]; 3];
    let mut sum_sq = 0.0;
    for (col_block, tp_inv_row) in t_p_inv.iter().enumerate().take(3) {
        for (r, weight_row) in weights.iter_mut().enumerate() {
            let mut m_inv_col = [0.0; 12];
            for (row_block, &tp_t) in tp_inv_row.iter().enumerate() {
                for (rr, tuk_row) in t_u_k.iter().enumerate() {
                    m_inv_col[row_block * 3 + rr] = tp_t * tuk_row[r];
                }
            }
            let mut qform = 0.0;
            for (&ma, info_row) in m_inv_col.iter().zip(sigma_inv_tilde.iter()) {
                let inner: f64 = info_row
                    .iter()
                    .zip(m_inv_col.iter())
                    .map(|(&s, &mb)| s * mb)
                    .sum();
                qform += ma * inner;
            }
            if qform.is_finite() && qform > 0.0 {
                weight_row[col_block] = qform.sqrt();
                sum_sq += qform;
            }
        }
    }
    if !sum_sq.is_finite() || sum_sq <= 1e-30 {
        return [[1.0; 3]; 3];
    }
    weights
}

/// Project `r_acute` (`s * R`, `s > 0`) onto the nearest proper rotation
/// `R_0 in SO(3)` and return `(R_0, s)` where `s = tr(R_0^T r_acute) / 3`.
fn nearest_so3_and_scale(r_acute: &[[f64; 3]; 3]) -> Option<([[f64; 3]; 3], f64)> {
    let cols: [[f64; 3]; 3] = std::array::from_fn(|c| std::array::from_fn(|r| r_acute[r][c]));
    let JacobiSvd {
        w_cols,
        sigmas,
        v_cols,
    } = jacobi_svd::<3>(&cols)?;
    if sigmas[0] <= DEPTH_MEAN_FLOOR || sigmas[1] <= DEPTH_MEAN_FLOOR {
        return None;
    }

    let u0 = [
        w_cols[0][0] / sigmas[0],
        w_cols[0][1] / sigmas[0],
        w_cols[0][2] / sigmas[0],
    ];
    let proj = dot3(u0, w_cols[1]);
    let u1_raw = [
        w_cols[1][0] - proj * u0[0],
        w_cols[1][1] - proj * u0[1],
        w_cols[1][2] - proj * u0[2],
    ];
    let u1_norm = norm3(u1_raw);
    if !u1_norm.is_finite() || u1_norm <= DEPTH_MEAN_FLOOR {
        return None;
    }
    let u1 = [
        u1_raw[0] / u1_norm,
        u1_raw[1] / u1_norm,
        u1_raw[2] / u1_norm,
    ];
    let det_v = det3_cols(&v_cols);
    let u2_sign = if det_v < 0.0 { -1.0 } else { 1.0 };
    let u2_raw = cross3(u0, u1);
    let u2 = [
        u2_sign * u2_raw[0],
        u2_sign * u2_raw[1],
        u2_sign * u2_raw[2],
    ];

    let mut r0 = [[0.0; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            r0[r][c] = u0[r] * v_cols[0][c] + u1[r] * v_cols[1][c] + u2[r] * v_cols[2][c];
        }
    }

    let mut trace = 0.0;
    for r in 0..3 {
        for c in 0..3 {
            trace += r0[r][c] * r_acute[r][c];
        }
    }
    let scale = trace / 3.0;
    if !scale.is_finite() || scale <= DEPTH_MEAN_FLOOR {
        return None;
    }
    Some((r0, scale))
}

fn rodrigues_exp(dphi: [f64; 3]) -> [[f64; 3]; 3] {
    let theta = norm3(dphi);
    if theta < 1e-12 {
        return [
            [1.0, -dphi[2], dphi[1]],
            [dphi[2], 1.0, -dphi[0]],
            [-dphi[1], dphi[0], 1.0],
        ];
    }
    let kx = dphi[0] / theta;
    let ky = dphi[1] / theta;
    let kz = dphi[2] / theta;
    let (s, c) = theta.sin_cos();
    let omc = 1.0 - c;
    [
        [
            c + kx * kx * omc,
            kx * ky * omc - kz * s,
            kx * kz * omc + ky * s,
        ],
        [
            ky * kx * omc + kz * s,
            c + ky * ky * omc,
            ky * kz * omc - kx * s,
        ],
        [
            kz * kx * omc - ky * s,
            kz * ky * omc + kx * s,
            c + kz * kz * omc,
        ],
    ]
}

fn weighted_frobenius_sq(r: &[[f64; 3]; 3], target: &[[f64; 3]; 3], w: &[[f64; 3]; 3]) -> f64 {
    let mut sum = 0.0;
    for i in 0..3 {
        for j in 0..3 {
            let e = w[i][j] * (r[i][j] - target[i][j]);
            sum += e * e;
        }
    }
    sum
}

/// Apply one linearized Rodrigues perturbation step `R = exp([dphi x]) R_0`
/// minimizing `||(R - R_acute_scaled) odom W||_F` (Henry & Christian Eq. 29).
fn refine_rotation_weighted_procrustes(
    r0: [[f64; 3]; 3],
    r_acute_scaled: &[[f64; 3]; 3],
    weights: &[[f64; 3]; 3],
) -> [[f64; 3]; 3] {
    let mut jt_j = [[0.0; 3]; 3];
    let mut jt_b = [0.0; 3];

    for j in 0..3 {
        let rj = [r0[0][j], r0[1][j], r0[2][j]];
        // Rows of [dphi x] rj = -[rj x] dphi.
        let jac_rows = [
            [0.0, rj[2], -rj[1]],
            [-rj[2], 0.0, rj[0]],
            [rj[1], -rj[0], 0.0],
        ];
        for i in 0..3 {
            let wij = weights[i][j];
            let rhs = wij * (r_acute_scaled[i][j] - r0[i][j]);
            let jr = [
                wij * jac_rows[i][0],
                wij * jac_rows[i][1],
                wij * jac_rows[i][2],
            ];
            for a in 0..3 {
                jt_b[a] += jr[a] * rhs;
                for b in 0..3 {
                    jt_j[a][b] += jr[a] * jr[b];
                }
            }
        }
    }

    let Some(dphi) = solve_3x3(&jt_j, &jt_b) else {
        return r0;
    };
    let step = norm3(dphi);
    if !step.is_finite() || step == 0.0 || step > MAX_RODRIGUES_STEP_RAD {
        return r0;
    }

    let r_cand = mul_3x3_3x3(&rodrigues_exp(dphi), &r0);
    if weighted_frobenius_sq(&r_cand, r_acute_scaled, weights)
        <= weighted_frobenius_sq(&r0, r_acute_scaled, weights)
    {
        r_cand
    } else {
        r0
    }
}

/// LOST optimal translation linear solve (Henry & Christian Eq. 30) in pixel
/// coordinates so anisotropic `fx != fy` minimizes isotropic pixel error.
fn solve_lost_translation(
    pts_2d: &[[f64; 2]; BASIS_LEN],
    pts_3d: &[[f64; 3]; BASIS_LEN],
    q_weights: &[f64; BASIS_LEN],
    r: &[[f64; 3]; 3],
    k: CameraIntrinsics,
) -> Option<[f64; 3]> {
    let mut g = [[0.0; 3]; 3];
    let mut h = [0.0; 3];

    for i in 0..BASIS_LEN {
        let [u, v] = pts_2d[i];
        let rp = mul_3x3_vec3(r, pts_3d[i]);
        let q = q_weights[i];
        let du = u - k.cx;
        let dv = v - k.cy;

        // fx * tx - du * tz = du * rz - fx * rx
        let ju = [q * k.fx, 0.0, -q * du];
        let bu = q * (du * rp[2] - k.fx * rp[0]);
        // fy * ty - dv * tz = dv * rz - fy * ry
        let jv = [0.0, q * k.fy, -q * dv];
        let bv = q * (dv * rp[2] - k.fy * rp[1]);

        for a in 0..3 {
            h[a] += ju[a] * bu + jv[a] * bv;
            for b in 0..3 {
                g[a][b] += ju[a] * ju[b] + jv[a] * jv[b];
            }
        }
    }

    solve_3x3(&g, &h)
}

/// Extract intrinsic ZYX Tait-Bryan angles `(yaw_deg, pitch_deg, roll_deg)`
/// from `R = R_z(roll) * R_y(yaw) * R_x(pitch)`.
fn rotation_to_euler_zyx_deg(r: &[[f64; 3]; 3]) -> (f64, f64, f64) {
    let sy = (-r[2][0]).clamp(-1.0, 1.0);
    let yaw = sy.asin();
    if yaw.cos().abs() > GIMBAL_COS_FLOOR {
        let pitch = r[2][1].atan2(r[2][2]);
        let roll = r[1][0].atan2(r[0][0]);
        (yaw.to_degrees(), pitch.to_degrees(), roll.to_degrees())
    } else {
        let pitch = (-r[1][2]).atan2(r[1][1]);
        (yaw.to_degrees(), pitch.to_degrees(), 0.0)
    }
}

/// Solve 3D head pose from MediaPipe 468/478-point 2D pixel landmarks via
/// 7-step weighted `oDLT+LOST` (Henry & Christian, `arXiv:2410.14164`).
///
/// Fails closed to `None` if fewer than 468 landmarks are provided, frame
/// dimensions or intrinsics are invalid, any landmark coordinate in the mesh
/// is non-finite, point geometry or eye-midpoint IOD (`<= 1e-3` px) is
/// degenerate, any projective depth denominator is `<= 1e-6`, `t_z` falls
/// outside `(10.0, 300.0)` cm, any skull vertex projects at `Z_c <= 1e-6` cm,
/// or `reproj_rms_px > 0.25 * iod_px`.
#[must_use]
pub fn solve_odlt_lost(
    landmarks: &[(f32, f32)],
    frame_w: u32,
    frame_h: u32,
    intrinsics: Option<CameraIntrinsics>,
) -> Option<Pose3D> {
    if landmarks.len() < MESH_MIN_LANDMARKS || frame_w == 0 || frame_h == 0 {
        return None;
    }
    let k = match intrinsics {
        Some(k) => k,
        None => CameraIntrinsics::default_for_frame(frame_w, frame_h)?,
    };
    if !k.is_valid() {
        return None;
    }
    if !landmarks[..MESH_MIN_LANDMARKS]
        .iter()
        .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return None;
    }

    let iod_px = compute_iod_px(landmarks)?;

    let mut pts_2d = [[0.0; 2]; BASIS_LEN];
    let mut pts_3d = [[0.0; 3]; BASIS_LEN];
    let mut sqrt_w = [0.0; BASIS_LEN];
    for (i, &(id, p_w, w)) in RIGID_SKULL_BASIS.iter().enumerate() {
        let (u, v) = landmarks[usize::from(id)];
        pts_2d[i] = [f64::from(u), f64::from(v)];
        pts_3d[i] = p_w;
        sqrt_w[i] = w.sqrt();
    }

    // Step 1: Hartley isotropic normalization T_u (radius sqrt(2)) and T_p (radius sqrt(3)).
    let (s_u, mu_u, u_tilde) = normalize_2d(&pts_2d)?;
    let (s_p, mu_p, p_tilde) = normalize_3d(&pts_3d)?;

    let t_u = [
        [s_u, 0.0, -s_u * mu_u[0]],
        [0.0, s_u, -s_u * mu_u[1]],
        [0.0, 0.0, 1.0],
    ];
    let t_u_inv = [
        [1.0 / s_u, 0.0, mu_u[0]],
        [0.0, 1.0 / s_u, mu_u[1]],
        [0.0, 0.0, 1.0],
    ];
    let t_p = [
        [s_p, 0.0, 0.0, -s_p * mu_p[0]],
        [0.0, s_p, 0.0, -s_p * mu_p[1]],
        [0.0, 0.0, s_p, -s_p * mu_p[2]],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let t_p_inv = [
        [1.0 / s_p, 0.0, 0.0, mu_p[0]],
        [0.0, 1.0 / s_p, 0.0, mu_p[1]],
        [0.0, 0.0, 1.0 / s_p, mu_p[2]],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let k_mat = [[k.fx, 0.0, k.cx], [0.0, k.fy, k.cy], [0.0, 0.0, 1.0]];
    let k_inv = [
        [1.0 / k.fx, 0.0, -k.cx / k.fx],
        [0.0, 1.0 / k.fy, -k.cy / k.fy],
        [0.0, 0.0, 1.0],
    ];

    // Step 2: Shot 1 weighted normalized DLT + cheirality sign check.
    let n1 = build_dlt_normal_matrix(&u_tilde, &p_tilde, &sqrt_w);
    let p0_tilde_vec = smallest_singular_vec_12(&n1)?;
    let p0_tilde = vec_to_mat3x4(&p0_tilde_vec);
    let mut p0 = mul_3x4_4x4(&mul_3x3_3x4(&t_u_inv, &p0_tilde), &t_p);
    let depth_mean_0 = mean_projective_depth(&p0, &pts_3d);
    if !depth_mean_0.is_finite() || depth_mean_0.abs() <= DEPTH_MEAN_FLOOR {
        return None;
    }
    if depth_mean_0 < 0.0 {
        negate_3x4(&mut p0);
    }

    // Step 3: Optimal inverse-depth weights q_i = sqrt(w_i) / (k^T P_0 p_bar_i).
    let mut q_weights = [0.0; BASIS_LEN];
    for i in 0..BASIS_LEN {
        let p = pts_3d[i];
        let denom = p0[2][0] * p[0] + p0[2][1] * p[1] + p0[2][2] * p[2] + p0[2][3];
        if !denom.is_finite() || denom <= DEPTH_DENOM_FLOOR {
            return None;
        }
        let q = sqrt_w[i] / denom;
        if !q.is_finite() {
            return None;
        }
        q_weights[i] = q;
    }

    // Step 4: Shot 2 weighted solve yielding P_tilde and Sigma_{vec(P_tilde)}^{-1} = A_w^T A_w.
    let n2 = build_dlt_normal_matrix(&u_tilde, &p_tilde, &q_weights);
    let p_tilde_vec = smallest_singular_vec_12(&n2)?;
    let p_tilde = vec_to_mat3x4(&p_tilde_vec);

    // Step 5: De-clamp K and run weighted SO(3) Procrustes with one Rodrigues step.
    let k_inv_t_u_inv = mul_3x3_3x3(&k_inv, &t_u_inv);
    let mut rt_acute = mul_3x4_4x4(&mul_3x3_3x4(&k_inv_t_u_inv, &p_tilde), &t_p);
    let depth_mean_2 = mean_projective_depth(&rt_acute, &pts_3d);
    if !depth_mean_2.is_finite() || depth_mean_2.abs() <= DEPTH_MEAN_FLOOR {
        return None;
    }
    if depth_mean_2 < 0.0 {
        negate_3x4(&mut rt_acute);
    }
    let r_acute = [
        [rt_acute[0][0], rt_acute[0][1], rt_acute[0][2]],
        [rt_acute[1][0], rt_acute[1][1], rt_acute[1][2]],
        [rt_acute[2][0], rt_acute[2][1], rt_acute[2][2]],
    ];
    let (r0, scale) = nearest_so3_and_scale(&r_acute)?;
    let r_acute_scaled = [
        [
            r_acute[0][0] / scale,
            r_acute[0][1] / scale,
            r_acute[0][2] / scale,
        ],
        [
            r_acute[1][0] / scale,
            r_acute[1][1] / scale,
            r_acute[1][2] / scale,
        ],
        [
            r_acute[2][0] / scale,
            r_acute[2][1] / scale,
            r_acute[2][2] / scale,
        ],
    ];
    let t_u_k = mul_3x3_3x3(&t_u, &k_mat);
    let rot_weights = rotation_weights_from_info(&n2, &t_u_k, &t_p_inv);
    let r = refine_rotation_weighted_procrustes(r0, &r_acute_scaled, &rot_weights);

    // Step 6: LOST optimal translation solve.
    let t = solve_lost_translation(&pts_2d, &pts_3d, &q_weights, &r, k)?;
    if !t.iter().all(|v| v.is_finite()) || t[2] <= MIN_TZ_CM || t[2] >= MAX_TZ_CM {
        return None;
    }

    // Step 7: ZYX Euler extraction, RMS pixel reprojection guard, and quality scores.
    let mut err_sq_sum = 0.0;
    for i in 0..BASIS_LEN {
        let rp = mul_3x3_vec3(&r, pts_3d[i]);
        let xc = rp[0] + t[0];
        let yc = rp[1] + t[1];
        let zc = rp[2] + t[2];
        if !xc.is_finite() || !yc.is_finite() || !zc.is_finite() || zc <= DEPTH_DENOM_FLOOR {
            return None;
        }
        let u_hat = k.fx * (xc / zc) + k.cx;
        let v_hat = k.fy * (yc / zc) + k.cy;
        let du = u_hat - pts_2d[i][0];
        let dv = v_hat - pts_2d[i][1];
        err_sq_sum += du * du + dv * dv;
    }
    let reproj_rms_px = (err_sq_sum / (BASIS_LEN as f64)).sqrt();
    if !reproj_rms_px.is_finite() || reproj_rms_px > MAX_REPROJ_IOD_RATIO * iod_px {
        return None;
    }

    let (yaw_deg_f64, pitch_deg_f64, roll_deg_f64) = rotation_to_euler_zyx_deg(&r);
    if !(yaw_deg_f64.is_finite() && pitch_deg_f64.is_finite() && roll_deg_f64.is_finite()) {
        return None;
    }

    let yaw_deg = yaw_deg_f64 as f32;
    let pitch_deg = pitch_deg_f64 as f32;
    let roll_deg = roll_deg_f64 as f32;
    let arcface_pose_utility = (1.0
        - (yaw_deg_f64 / ARCFACE_YAW_LIMIT_DEG).powi(2)
        - (pitch_deg_f64 / ARCFACE_PITCH_LIMIT_DEG).powi(2))
    .clamp(0.0, 1.0) as f32;

    Some(Pose3D {
        yaw_deg,
        pitch_deg,
        roll_deg,
        translation_cm: [t[0] as f32, t[1] as f32, t[2] as f32],
        reproj_rms_px: reproj_rms_px as f32,
        ofiq_pose_q: OfiqHeadPoseQuality {
            yaw_q: ofiq_pose_score(yaw_deg),
            pitch_q: ofiq_pose_score(pitch_deg),
            roll_q: ofiq_pose_score(roll_deg),
        },
        arcface_pose_utility,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rotation_zyx(yaw_deg: f64, pitch_deg: f64, roll_deg: f64) -> [[f64; 3]; 3] {
        let (sy, cy) = yaw_deg.to_radians().sin_cos();
        let (sp, cp) = pitch_deg.to_radians().sin_cos();
        let (sr, cr) = roll_deg.to_radians().sin_cos();
        [
            [cy * cr, sp * sy * cr - cp * sr, cp * sy * cr + sp * sr],
            [cy * sr, sp * sy * sr + cp * cr, cp * sy * sr - sp * cr],
            [-sy, sp * cy, cp * cy],
        ]
    }

    fn project_point(
        p: [f64; 3],
        r: &[[f64; 3]; 3],
        t: [f64; 3],
        k: CameraIntrinsics,
    ) -> (f64, f64) {
        let x = r[0][0] * p[0] + r[0][1] * p[1] + r[0][2] * p[2] + t[0];
        let y = r[1][0] * p[0] + r[1][1] * p[1] + r[1][2] * p[2] + t[1];
        let z = r[2][0] * p[0] + r[2][1] * p[1] + r[2][2] * p[2] + t[2];
        (k.fx * (x / z) + k.cx, k.fy * (y / z) + k.cy)
    }

    fn synth_landmarks(
        count: usize,
        yaw_deg: f64,
        pitch_deg: f64,
        roll_deg: f64,
        t: [f64; 3],
        k: CameraIntrinsics,
    ) -> Vec<(f32, f32)> {
        let r = rotation_zyx(yaw_deg, pitch_deg, roll_deg);
        let mut lm = vec![(k.cx as f32, k.cy as f32); count];
        for &(id, p_w, _) in &RIGID_SKULL_BASIS {
            let (u, v) = project_point(p_w, &r, t, k);
            lm[usize::from(id)] = (u as f32, v as f32);
        }
        lm
    }

    #[test]
    fn odlt_lost_recovers_exact_pose_from_synthetic_pinhole_projections() {
        let k = CameraIntrinsics::default_for_frame(640, 480).expect("valid frame");
        let cases = [
            (0.0_f64, 0.0_f64, 0.0_f64, [0.0, 0.0, 50.0]),
            (20.0, -15.0, 10.0, [3.0, -2.0, 45.0]),
            (-25.0, 22.0, -8.0, [-4.0, 2.0, 60.0]),
            (45.0, -20.0, 15.0, [5.0, 3.0, 55.0]),
        ];

        for (yaw, pitch, roll, t) in cases {
            let lm = synth_landmarks(MESH_MIN_LANDMARKS, yaw, pitch, roll, t, k);
            let pose = solve_odlt_lost(&lm, 640, 480, Some(k))
                .unwrap_or_else(|| panic!("expected pose for ({yaw}, {pitch}, {roll}, {t:?})"));

            assert!(
                (f64::from(pose.yaw_deg) - yaw).abs() < 0.25,
                "yaw mismatch: got {}, expected {yaw}",
                pose.yaw_deg
            );
            assert!(
                (f64::from(pose.pitch_deg) - pitch).abs() < 0.25,
                "pitch mismatch: got {}, expected {pitch}",
                pose.pitch_deg
            );
            assert!(
                (f64::from(pose.roll_deg) - roll).abs() < 0.25,
                "roll mismatch: got {}, expected {roll}",
                pose.roll_deg
            );
            assert!(
                (f64::from(pose.translation_cm[0]) - t[0]).abs() < 0.5,
                "tx mismatch: got {}, expected {}",
                pose.translation_cm[0],
                t[0]
            );
            assert!(
                (f64::from(pose.translation_cm[1]) - t[1]).abs() < 0.5,
                "ty mismatch: got {}, expected {}",
                pose.translation_cm[1],
                t[1]
            );
            assert!(
                (f64::from(pose.translation_cm[2]) - t[2]).abs() < 0.5,
                "tz mismatch: got {}, expected {}",
                pose.translation_cm[2],
                t[2]
            );
            assert!(
                pose.reproj_rms_px < 0.1,
                "reproj_rms_px too high: {}",
                pose.reproj_rms_px
            );

            if yaw == 0.0 && pitch == 0.0 && roll == 0.0 {
                assert_eq!(
                    pose.ofiq_pose_q,
                    OfiqHeadPoseQuality {
                        yaw_q: 100,
                        pitch_q: 100,
                        roll_q: 100,
                    }
                );
                assert!(
                    pose.arcface_pose_utility > 0.99,
                    "expected frontal utility > 0.99, got {}",
                    pose.arcface_pose_utility
                );
            }
        }

        // Default intrinsics (None) and 478-point iris mesh produce the same solution.
        let lm478 = synth_landmarks(478, 12.0, -8.0, 5.0, [1.5, -1.0, 52.0], k);
        let p_default = solve_odlt_lost(&lm478, 640, 480, None).expect("478 default K pose");
        assert!((p_default.yaw_deg - 12.0).abs() < 0.25);
        assert!((p_default.pitch_deg + 8.0).abs() < 0.25);
        assert!((p_default.roll_deg - 5.0).abs() < 0.25);
        assert!((p_default.translation_cm[2] - 52.0).abs() < 0.5);

        // Anisotropic intrinsics (fx != fy) also recover exact pose.
        let k_aniso = CameraIntrinsics {
            fx: 600.0,
            fy: 520.0,
            cx: 310.0,
            cy: 250.0,
        };
        let lm_aniso = synth_landmarks(
            MESH_MIN_LANDMARKS,
            -18.0,
            14.0,
            -6.0,
            [2.0, -1.5, 48.0],
            k_aniso,
        );
        let p_aniso =
            solve_odlt_lost(&lm_aniso, 640, 480, Some(k_aniso)).expect("anisotropic K pose");
        assert!((p_aniso.yaw_deg + 18.0).abs() < 0.25);
        assert!((p_aniso.pitch_deg - 14.0).abs() < 0.25);
        assert!((p_aniso.roll_deg + 6.0).abs() < 0.25);
        assert!((p_aniso.translation_cm[2] - 48.0).abs() < 0.5);
        assert!(p_aniso.reproj_rms_px < 0.1);

        // Verify physical sign conventions on the nose tip (landmark 4).
        let base_nose = synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 0.0, 0.0, [0.0, 0.0, 50.0], k)[4];
        let yaw_pos_nose =
            synth_landmarks(MESH_MIN_LANDMARKS, 20.0, 0.0, 0.0, [0.0, 0.0, 50.0], k)[4];
        let pitch_pos_nose =
            synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 20.0, 0.0, [0.0, 0.0, 50.0], k)[4];
        assert!(
            yaw_pos_nose.0 < base_nose.0,
            "positive yaw shifts nose left"
        );
        assert!(
            pitch_pos_nose.1 > base_nose.1,
            "positive pitch shifts nose down"
        );
    }

    #[test]
    fn odlt_lost_recovers_accurate_angles_under_1px_landmark_noise_and_15pct_focal_mismatch() {
        let k_true = CameraIntrinsics::default_for_frame(640, 480).expect("valid frame");
        let k_solve = CameraIntrinsics {
            fx: k_true.fx * 1.15,
            fy: k_true.fy * 1.15,
            cx: k_true.cx,
            cy: k_true.cy,
        };
        let cases = [
            (0.0_f64, 0.0_f64, 0.0_f64, [0.0, 0.0, 50.0]),
            (20.0, -15.0, 10.0, [3.0, -2.0, 45.0]),
            (-25.0, 22.0, -8.0, [-4.0, 2.0, 60.0]),
        ];

        for (case_idx, (yaw, pitch, roll, t)) in cases.into_iter().enumerate() {
            let mut lm = synth_landmarks(MESH_MIN_LANDMARKS, yaw, pitch, roll, t, k_true);
            let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (case_idx as u64 + 1);
            for &(id, _, _) in &RIGID_SKULL_BASIS {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let dx = (((state >> 32) as f64) / f64::from(u32::MAX)) * 2.0 - 1.0;
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let dy = (((state >> 32) as f64) / f64::from(u32::MAX)) * 2.0 - 1.0;
                let idx = usize::from(id);
                lm[idx] = (lm[idx].0 + dx as f32, lm[idx].1 + dy as f32);
            }

            let pose = solve_odlt_lost(&lm, 640, 480, Some(k_solve))
                .unwrap_or_else(|| panic!("expected noisy pose for case {case_idx}"));

            assert!(
                (f64::from(pose.yaw_deg) - yaw).abs() < 2.5,
                "case {case_idx}: yaw err too large (got {}, expected {yaw})",
                pose.yaw_deg
            );
            assert!(
                (f64::from(pose.pitch_deg) - pitch).abs() < 2.5,
                "case {case_idx}: pitch err too large (got {}, expected {pitch})",
                pose.pitch_deg
            );
            assert!(
                (f64::from(pose.roll_deg) - roll).abs() < 1.5,
                "case {case_idx}: roll err too large (got {}, expected {roll})",
                pose.roll_deg
            );
        }
    }

    #[test]
    fn odlt_lost_fails_closed_on_degenerate_behind_camera_and_high_reproj_inputs() {
        let k = CameraIntrinsics::default_for_frame(640, 480).expect("valid frame");
        let good = synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 0.0, 0.0, [0.0, 0.0, 50.0], k);

        // 1. Short slices, zero dimensions, invalid intrinsics, non-finite landmarks.
        assert_eq!(solve_odlt_lost(&[], 640, 480, Some(k)), None);
        assert_eq!(solve_odlt_lost(&good[..467], 640, 480, Some(k)), None);
        assert_eq!(solve_odlt_lost(&good, 0, 480, None), None);
        assert_eq!(solve_odlt_lost(&good, 640, 0, None), None);
        assert_eq!(solve_odlt_lost(&good, 0, 480, Some(k)), None);
        assert_eq!(solve_odlt_lost(&good, 640, 0, Some(k)), None);

        for bad_k in [
            CameraIntrinsics {
                fx: 0.0,
                fy: 576.0,
                cx: 320.0,
                cy: 240.0,
            },
            CameraIntrinsics {
                fx: 576.0,
                fy: -1.0,
                cx: 320.0,
                cy: 240.0,
            },
            CameraIntrinsics {
                fx: f64::NAN,
                fy: 576.0,
                cx: 320.0,
                cy: 240.0,
            },
            CameraIntrinsics {
                fx: 576.0,
                fy: 576.0,
                cx: f64::INFINITY,
                cy: 240.0,
            },
        ] {
            assert_eq!(solve_odlt_lost(&good, 640, 480, Some(bad_k)), None);
        }

        let mut bad_basis_lm = good.clone();
        bad_basis_lm[4] = (f32::NAN, 240.0);
        assert_eq!(solve_odlt_lost(&bad_basis_lm, 640, 480, Some(k)), None);

        let mut bad_other_lm = good.clone();
        bad_other_lm[0] = (320.0, f32::INFINITY);
        assert_eq!(solve_odlt_lost(&bad_other_lm, 640, 480, Some(k)), None);

        // 2. All 33 basis points collapsed to one pixel.
        let collapsed = vec![(320.0_f32, 240.0_f32); MESH_MIN_LANDMARKS];
        assert_eq!(solve_odlt_lost(&collapsed, 640, 480, Some(k)), None);

        // Eye midpoints collapsed (zero IOD).
        let mut zero_iod = good.clone();
        for eye_id in [33usize, 133, 362, 263] {
            zero_iod[eye_id] = (320.0, 240.0);
        }
        assert_eq!(solve_odlt_lost(&zero_iod, 640, 480, Some(k)), None);

        // 3. Too close (tz = 5 cm behind nose, tz = 9 cm all positive depth), too far (tz = 350 cm), behind camera (-50 cm).
        for bad_tz in [5.0_f64, 9.0, 350.0, -50.0] {
            let lm = synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 0.0, 0.0, [0.0, 0.0, bad_tz], k);
            assert_eq!(
                solve_odlt_lost(&lm, 640, 480, Some(k)),
                None,
                "expected None for tz={bad_tz}"
            );
        }

        // 4. Corrupted outlier landmarks forcing reproj_rms_px > 0.25 * iod_px.
        let mut outliers = good.clone();
        for &(id, _, _) in RIGID_SKULL_BASIS.iter().step_by(3) {
            let idx = usize::from(id);
            if matches!(idx, 33 | 133 | 362 | 263) {
                continue;
            }
            outliers[idx] = (outliers[idx].0 + 180.0, outliers[idx].1 - 140.0);
        }
        assert_eq!(solve_odlt_lost(&outliers, 640, 480, Some(k)), None);
    }

    #[test]
    fn ofiq_pose_score_and_intrinsics_cover_boundaries() {
        assert_eq!(CameraIntrinsics::default_for_frame(0, 480), None);
        assert_eq!(CameraIntrinsics::default_for_frame(640, 0), None);
        assert_eq!(
            CameraIntrinsics::default_for_frame(640, 480),
            Some(CameraIntrinsics {
                fx: 576.0,
                fy: 576.0,
                cx: 320.0,
                cy: 240.0,
            })
        );
        assert_eq!(
            CameraIntrinsics::default_for_frame(480, 640),
            Some(CameraIntrinsics {
                fx: 576.0,
                fy: 576.0,
                cx: 240.0,
                cy: 320.0,
            })
        );

        assert_eq!(ofiq_pose_score(0.0), 100);
        assert_eq!(ofiq_pose_score(45.0), 50);
        assert_eq!(ofiq_pose_score(-45.0), 50);
        assert_eq!(ofiq_pose_score(60.0), 25);
        assert_eq!(ofiq_pose_score(90.0), 0);
        assert_eq!(ofiq_pose_score(-90.0), 0);
        assert_eq!(ofiq_pose_score(120.0), 0);
        assert_eq!(ofiq_pose_score(360.0), 0);
        assert_eq!(ofiq_pose_score(f32::NAN), 0);
        assert_eq!(ofiq_pose_score(f32::INFINITY), 0);
        assert_eq!(ofiq_pose_score(f32::NEG_INFINITY), 0);

        let mut seen = std::collections::BTreeSet::new();
        let mut weight_sum = 0.0_f64;
        for &(id, p_w, w) in &RIGID_SKULL_BASIS {
            assert!(usize::from(id) < MESH_MIN_LANDMARKS);
            assert!(seen.insert(id), "duplicate landmark id {id}");
            assert!(p_w.iter().all(|v| v.is_finite()));
            assert!(w.is_finite() && w > 0.0);
            weight_sum += w;
        }
        assert_eq!(seen.len(), 33);
        // Verbatim Google MediaPipe procrustes_landmark_basis weights sum to ~1.055000004.
        assert!(
            (weight_sum - 1.055).abs() < 1e-4,
            "unexpected weight sum {weight_sum}"
        );
    }

    #[test]
    fn euler_zyx_roundtrips_regular_and_gimbal_lock_rotations() {
        for (yaw, pitch, roll) in [
            (0.0_f64, 0.0_f64, 0.0_f64),
            (30.0, -20.0, 15.0),
            (-45.0, 35.0, -25.0),
            (90.0, 25.0, 0.0),
            (-90.0, -18.0, 0.0),
        ] {
            let r = rotation_zyx(yaw, pitch, roll);
            let (y_out, p_out, r_out) = rotation_to_euler_zyx_deg(&r);
            assert!((y_out - yaw).abs() < 1e-6, "yaw: {y_out} vs {yaw}");
            assert!((p_out - pitch).abs() < 1e-6, "pitch: {p_out} vs {pitch}");
            assert!((r_out - roll).abs() < 1e-6, "roll: {r_out} vs {roll}");
        }
    }

    #[test]
    fn arcface_pose_utility_matches_asymmetric_quadratic_decay() {
        let k = CameraIntrinsics::default_for_frame(640, 480).expect("valid frame");
        let lm_yaw = synth_landmarks(MESH_MIN_LANDMARKS, 20.0, 0.0, 0.0, [0.0, 0.0, 50.0], k);
        let lm_pitch = synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 20.0, 0.0, [0.0, 0.0, 50.0], k);
        let lm_beyond = synth_landmarks(MESH_MIN_LANDMARKS, 0.0, 25.0, 0.0, [0.0, 0.0, 50.0], k);

        let p_yaw = solve_odlt_lost(&lm_yaw, 640, 480, Some(k)).expect("yaw pose");
        let p_pitch = solve_odlt_lost(&lm_pitch, 640, 480, Some(k)).expect("pitch pose");
        let p_beyond = solve_odlt_lost(&lm_beyond, 640, 480, Some(k)).expect("beyond pose");

        assert!(p_yaw.arcface_pose_utility > p_pitch.arcface_pose_utility);
        assert!(p_pitch.arcface_pose_utility > 0.0);
        assert_eq!(p_beyond.arcface_pose_utility, 0.0);
    }

    #[test]
    fn pose3d_rotation_matrix_round_trips_and_rejects_non_finite() {
        let k = CameraIntrinsics::default_for_frame(640, 480).expect("valid frame");
        let cases = [
            (0.0_f64, 0.0_f64, 0.0_f64, [0.0, 0.0, 50.0]),
            (22.0, -14.0, 9.0, [3.5, -2.0, 46.0]),
            (-28.0, 19.0, -11.0, [-4.0, 1.8, 58.0]),
        ];

        for (yaw, pitch, roll, t) in cases {
            let lm = synth_landmarks(MESH_MIN_LANDMARKS, yaw, pitch, roll, t, k);
            let pose = solve_odlt_lost(&lm, 640, 480, Some(k)).expect("valid pose");
            let r = pose.rotation_matrix().expect("finite rotation matrix");

            // Check R^T R == I within 1e-5.
            for i in 0..3 {
                for j in 0..3 {
                    let dot = r[0][i] * r[0][j] + r[1][i] * r[1][j] + r[2][i] * r[2][j];
                    let expected = if i == j { 1.0 } else { 0.0 };
                    assert!(
                        (dot - expected).abs() < 1e-5,
                        "R^T R [{i}][{j}] = {dot}, expected {expected}"
                    );
                }
            }

            // Check det(R) == +1 within 1e-5.
            let det = r[0][0] * (r[1][1] * r[2][2] - r[1][2] * r[2][1])
                - r[0][1] * (r[1][0] * r[2][2] - r[1][2] * r[2][0])
                + r[0][2] * (r[1][0] * r[2][1] - r[1][1] * r[2][0]);
            assert!((det - 1.0).abs() < 1e-5, "det(R) = {det}");

            // Reprojection of RIGID_SKULL_BASIS points matches synthetic landmarks < 0.5 px.
            for &(id, p_w, _) in &RIGID_SKULL_BASIS {
                let p_c = pose.transform_point_cm(p_w).expect("transformed point");
                assert!(p_c[2] > 0.0);
                let u_hat = k.fx * (p_c[0] / p_c[2]) + k.cx;
                let v_hat = k.fy * (p_c[1] / p_c[2]) + k.cy;
                let (u, v) = lm[usize::from(id)];
                let err = (u_hat - f64::from(u)).hypot(v_hat - f64::from(v));
                assert!(err < 0.5, "id {id} reprojection err {err} >= 0.5 px");
            }

            // rotate_normal preserves unit norm.
            let n_w = [0.6_f64, -0.48, -0.64];
            let n_norm_in = (n_w[0] * n_w[0] + n_w[1] * n_w[1] + n_w[2] * n_w[2]).sqrt();
            let n_c = pose.rotate_normal(n_w).expect("rotated normal");
            let n_norm_out = (n_c[0] * n_c[0] + n_c[1] * n_c[1] + n_c[2] * n_c[2]).sqrt();
            assert!((n_norm_out - n_norm_in).abs() < 1e-6);

            // Non-finite input vectors return None.
            assert_eq!(pose.transform_point_cm([f64::NAN, 0.0, 0.0]), None);
            assert_eq!(pose.rotate_normal([0.0, f64::INFINITY, 0.0]), None);
        }

        // Non-finite value in any Pose3D float field returns None.
        let base_lm = synth_landmarks(MESH_MIN_LANDMARKS, 5.0, -5.0, 3.0, [0.0, 0.0, 50.0], k);
        let base = solve_odlt_lost(&base_lm, 640, 480, Some(k)).expect("base pose");
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut cases_bad = [base; 8];
            cases_bad[0].yaw_deg = bad;
            cases_bad[1].pitch_deg = bad;
            cases_bad[2].roll_deg = bad;
            cases_bad[3].translation_cm[0] = bad;
            cases_bad[4].translation_cm[1] = bad;
            cases_bad[5].translation_cm[2] = bad;
            cases_bad[6].reproj_rms_px = bad;
            cases_bad[7].arcface_pose_utility = bad;
            for p in cases_bad {
                assert_eq!(p.rotation_matrix(), None);
                assert_eq!(p.transform_point_cm([0.0, 0.0, 0.0]), None);
                assert_eq!(p.rotate_normal([0.0, 0.0, -1.0]), None);
            }
        }
    }
}
