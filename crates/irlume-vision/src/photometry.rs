// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Near-field co-planar bezel 3D-mesh NIR photometric stereo and supporting
//! cross-spectral material consistency diagnostics.
//!
//! # Canonical 3D Model Provenance
//!
//! [`PHOTOMETRY_SKIN_MESH`] embeds 82 upper/mid facial skin vertices (`0..468`,
//! excluding iris tail `468..478`) and area-weighted outward unit normals
//! derived from Google MediaPipe (`google-ai-edge/mediapipe`):
//! - `mediapipe/modules/face_geometry/data/canonical_face_model.obj`
//!   (`sha256: 8bac80443397e113f41a8b565ea72c59390bc031d9defab289dba7bc0c54e618`)
//!
//! Copyright 2020 The MediaPipe Authors.
//! Licensed under the Apache License, Version 2.0 (the "License"); you may
//! obtain a copy of the License at <http://www.apache.org/licenses/LICENSE-2.0>.
//!
//! # Coordinate Frame
//!
//! Coordinates match [`crate::pnp::Pose3D`]: `(X_w, Y_w, Z_w) = (X_mp, -Y_mp, -Z_mp)`
//! in centimeters (`+X` image-right, `+Y` image-down, `+Z` forward into the
//! scene; nose tip `v[4]` sits at `Z_w = -7.586580` cm with outward unit normal
//! `n_z = -0.988059891 < 0`).
//!
//! All algorithms are pure CPU-only `f64`/`f32` arithmetic (zero `unsafe`, zero
//! ONNX calls, zero RNG, zero new crates).

use crate::pnp::Pose3D;
use crate::radiometry::{InverseCrfLut, LinearLockInResult, PhotometryAbstainReason};

/// Minimum median ambient radiance required to compute albedo-canceling `I3D`
/// correlation (`i3d_corr`).
pub const I3D_MIN_AMBIENT: f32 = 0.02;

/// Number of curated upper/mid facial skin vertices in [`PHOTOMETRY_SKIN_MESH`].
pub const PHOTOMETRY_SKIN_VERTEX_COUNT: usize = 82;

/// Anatomical zone of a vertex in [`PHOTOMETRY_SKIN_MESH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkinZone {
    /// Upper forehead strictly above eyebrows (`Y_w < -5.20` cm).
    Forehead,
    /// Glabella, dorsal bridge, and pronasale nose tip.
    NoseBridgeAndTip,
    /// Left and right lateral nasal sidewalls.
    NasalSidewalls,
    /// Left and right upper malar cheekbones strictly above upper-lip/beard
    /// (`Y_w <= 2.0` cm) and below the canonical eye-union box.
    UpperMalarCheeks,
}

/// One canonical rigid/semi-rigid upper-mid facial skin vertex and its
/// precomputed area-weighted outward unit normal in centimeters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CanonicalSkinVertex {
    pub id: u16,
    pub zone: SkinZone,
    pub pos_w: [f64; 3],
    pub n_w: [f64; 3],
}

/// Curated 82-vertex upper/mid facial skin manifold from Google MediaPipe
/// `canonical_face_model.obj` (Apache-2.0):
/// - `Forehead`: 14 vertices (`Y_w < -5.20` cm, strictly above eyebrows)
/// - `NoseBridgeAndTip`: 30 vertices (8 midline, 11 left, 11 right)
/// - `NasalSidewalls`: 18 vertices (9 left, 9 right)
/// - `UpperMalarCheeks`: 20 vertices (10 left, 10 right)
///
/// Zero chin, jawline, beard, lip, nostril, eyebrow, eye, iris, or silhouette
/// vertices are included.
pub const PHOTOMETRY_SKIN_MESH: [CanonicalSkinVertex; PHOTOMETRY_SKIN_VERTEX_COUNT] = [
    // Forehead (14)
    CanonicalSkinVertex {
        id: 10,
        zone: SkinZone::Forehead,
        pos_w: [0.000000, -8.261778, -4.481535],
        n_w: [0.000000000, -0.329018049, -0.944323633],
    },
    CanonicalSkinVertex {
        id: 151,
        zone: SkinZone::Forehead,
        pos_w: [0.000000, -6.545390, -5.027311],
        n_w: [0.000000000, -0.252720728, -0.967539267],
    },
    CanonicalSkinVertex {
        id: 109,
        zone: SkinZone::Forehead,
        pos_w: [-1.891399, -8.236377, -4.274997],
        n_w: [-0.227603752, -0.349320866, -0.908939748],
    },
    CanonicalSkinVertex {
        id: 67,
        zone: SkinZone::Forehead,
        pos_w: [-3.523964, -8.005976, -3.729163],
        n_w: [-0.488004355, -0.334966838, -0.806008044],
    },
    CanonicalSkinVertex {
        id: 103,
        zone: SkinZone::Forehead,
        pos_w: [-5.133204, -7.485602, -2.660442],
        n_w: [-0.702805292, -0.265612405, -0.659935430],
    },
    CanonicalSkinVertex {
        id: 108,
        zone: SkinZone::Forehead,
        pos_w: [-1.619500, -6.599217, -4.921106],
        n_w: [-0.147294435, -0.285430886, -0.947012966],
    },
    CanonicalSkinVertex {
        id: 69,
        zone: SkinZone::Forehead,
        pos_w: [-3.063932, -6.566144, -4.529981],
        n_w: [-0.383293634, -0.296428016, -0.874766495],
    },
    CanonicalSkinVertex {
        id: 104,
        zone: SkinZone::Forehead,
        pos_w: [-4.538641, -6.319907, -3.683424],
        n_w: [-0.610644406, -0.271784512, -0.743805478],
    },
    CanonicalSkinVertex {
        id: 338,
        zone: SkinZone::Forehead,
        pos_w: [1.891399, -8.236377, -4.274997],
        n_w: [0.227603752, -0.349320866, -0.908939748],
    },
    CanonicalSkinVertex {
        id: 297,
        zone: SkinZone::Forehead,
        pos_w: [3.523964, -8.005976, -3.729163],
        n_w: [0.488004355, -0.334966838, -0.806008044],
    },
    CanonicalSkinVertex {
        id: 332,
        zone: SkinZone::Forehead,
        pos_w: [5.133204, -7.485602, -2.660442],
        n_w: [0.702805292, -0.265612405, -0.659935430],
    },
    CanonicalSkinVertex {
        id: 337,
        zone: SkinZone::Forehead,
        pos_w: [1.619500, -6.599217, -4.921106],
        n_w: [0.147294435, -0.285430886, -0.947012966],
    },
    CanonicalSkinVertex {
        id: 299,
        zone: SkinZone::Forehead,
        pos_w: [3.063932, -6.566144, -4.529981],
        n_w: [0.383293634, -0.296428016, -0.874766495],
    },
    CanonicalSkinVertex {
        id: 333,
        zone: SkinZone::Forehead,
        pos_w: [4.538641, -6.319907, -3.683424],
        n_w: [0.610644406, -0.271784512, -0.743805478],
    },
    // NoseBridgeAndTip (30)
    CanonicalSkinVertex {
        id: 8,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -4.019042, -5.284764],
        n_w: [0.000000000, 0.192790527, -0.981239936],
    },
    CanonicalSkinVertex {
        id: 168,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -3.271027, -5.236015],
        n_w: [0.000000000, -0.396236756, -0.918148372],
    },
    CanonicalSkinVertex {
        id: 6,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -2.473255, -5.788627],
        n_w: [0.000000000, -0.584945037, -0.811072934],
    },
    CanonicalSkinVertex {
        id: 197,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -1.728369, -6.316750],
        n_w: [0.000000000, -0.577677599, -0.816265026],
    },
    CanonicalSkinVertex {
        id: 195,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -1.059413, -6.774605],
        n_w: [0.000000000, -0.569137258, -0.822242532],
    },
    CanonicalSkinVertex {
        id: 5,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, -0.365669, -7.242870],
        n_w: [0.000000000, -0.449773861, -0.893142471],
    },
    CanonicalSkinVertex {
        id: 4,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, 0.463170, -7.586580],
        n_w: [0.000000000, -0.154070280, -0.988059891],
    },
    CanonicalSkinVertex {
        id: 1,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.000000, 1.126865, -7.475604],
        n_w: [0.000000000, 0.318474585, -0.947931400],
    },
    CanonicalSkinVertex {
        id: 193,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.766444, -3.182131, -4.861453],
        n_w: [-0.571624319, 0.114504629, -0.812486509],
    },
    CanonicalSkinVertex {
        id: 122,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.563221, -2.307693, -5.566789],
        n_w: [-0.661746789, -0.413638688, -0.625295309],
    },
    CanonicalSkinVertex {
        id: 196,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.516573, -1.583572, -6.148363],
        n_w: [-0.657987663, -0.440604995, -0.610671330],
    },
    CanonicalSkinVertex {
        id: 3,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.463928, -0.955357, -6.633583],
        n_w: [-0.565107789, -0.475664356, -0.674089465],
    },
    CanonicalSkinVertex {
        id: 51,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.478306, -0.295766, -7.101013],
        n_w: [-0.577616130, -0.436044690, -0.690090309],
    },
    CanonicalSkinVertex {
        id: 45,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.496396, 0.475659, -7.440358],
        n_w: [-0.517525251, -0.177595954, -0.837034821],
    },
    CanonicalSkinVertex {
        id: 44,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.427049, 1.094134, -7.360529],
        n_w: [-0.523726809, 0.406702399, -0.748534159],
    },
    CanonicalSkinVertex {
        id: 245,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-1.031362, -2.382663, -4.615849],
        n_w: [-0.839341775, -0.213925713, -0.499741107],
    },
    CanonicalSkinVertex {
        id: 188,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.946709, -1.907628, -5.196779],
        n_w: [-0.829547183, -0.336976917, -0.445306668],
    },
    CanonicalSkinVertex {
        id: 174,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.901447, -1.236992, -5.754256],
        n_w: [-0.849078119, -0.302857270, -0.432832326],
    },
    CanonicalSkinVertex {
        id: 236,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [-0.884838, -0.658740, -6.233232],
        n_w: [-0.815546149, -0.354319990, -0.457538877],
    },
    CanonicalSkinVertex {
        id: 417,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.766444, -3.182131, -4.861453],
        n_w: [0.571624319, 0.114504629, -0.812486509],
    },
    CanonicalSkinVertex {
        id: 351,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.563221, -2.307693, -5.566789],
        n_w: [0.661746789, -0.413638688, -0.625295309],
    },
    CanonicalSkinVertex {
        id: 419,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.516573, -1.583572, -6.148363],
        n_w: [0.657987663, -0.440604995, -0.610671330],
    },
    CanonicalSkinVertex {
        id: 248,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.463928, -0.955357, -6.633583],
        n_w: [0.565107789, -0.475664356, -0.674089465],
    },
    CanonicalSkinVertex {
        id: 281,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.478306, -0.295766, -7.101013],
        n_w: [0.577616130, -0.436044690, -0.690090309],
    },
    CanonicalSkinVertex {
        id: 275,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.496396, 0.475659, -7.440358],
        n_w: [0.517525251, -0.177595954, -0.837034821],
    },
    CanonicalSkinVertex {
        id: 274,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.427049, 1.094134, -7.360529],
        n_w: [0.523726809, 0.406702399, -0.748534159],
    },
    CanonicalSkinVertex {
        id: 465,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [1.031362, -2.382663, -4.615849],
        n_w: [0.839341775, -0.213925713, -0.499741107],
    },
    CanonicalSkinVertex {
        id: 412,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.946709, -1.907628, -5.196779],
        n_w: [0.829547183, -0.336976917, -0.445306668],
    },
    CanonicalSkinVertex {
        id: 399,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.901447, -1.236992, -5.754256],
        n_w: [0.849078119, -0.302857270, -0.432832326],
    },
    CanonicalSkinVertex {
        id: 456,
        zone: SkinZone::NoseBridgeAndTip,
        pos_w: [0.884838, -0.658740, -6.233232],
        n_w: [0.815546149, -0.354319990, -0.457538877],
    },
    // NasalSidewalls (18)
    CanonicalSkinVertex {
        id: 217,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.255543, -0.802341, -5.307551],
        n_w: [-0.836951758, -0.264761229, -0.478971029],
    },
    CanonicalSkinVertex {
        id: 126,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.611251, -0.339326, -4.895421],
        n_w: [-0.743322959, -0.215714499, -0.633196836],
    },
    CanonicalSkinVertex {
        id: 198,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.246815, -0.230297, -5.681036],
        n_w: [-0.877899070, -0.314011583, -0.361510648],
    },
    CanonicalSkinVertex {
        id: 134,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-0.923388, -0.073076, -6.671944],
        n_w: [-0.805540466, -0.343971662, -0.482481144],
    },
    CanonicalSkinVertex {
        id: 209,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.542374, 0.136843, -5.201008],
        n_w: [-0.876521134, -0.189288279, -0.442584059],
    },
    CanonicalSkinVertex {
        id: 131,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.333970, 0.283761, -6.097047],
        n_w: [-0.868004759, -0.310980761, -0.387115881],
    },
    CanonicalSkinVertex {
        id: 220,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-0.923043, 0.529042, -7.003423],
        n_w: [-0.801926520, -0.081609288, -0.591822424],
    },
    CanonicalSkinVertex {
        id: 115,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.305757, 0.672779, -6.415959],
        n_w: [-0.868059101, 0.016069817, -0.496200724],
    },
    CanonicalSkinVertex {
        id: 129,
        zone: SkinZone::NasalSidewalls,
        pos_w: [-1.785794, 0.978284, -4.850470],
        n_w: [-0.693057690, -0.031755576, -0.720182353],
    },
    CanonicalSkinVertex {
        id: 437,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.255543, -0.802341, -5.307551],
        n_w: [0.836951758, -0.264761229, -0.478971029],
    },
    CanonicalSkinVertex {
        id: 355,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.611251, -0.339326, -4.895421],
        n_w: [0.743322959, -0.215714499, -0.633196836],
    },
    CanonicalSkinVertex {
        id: 420,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.246815, -0.230297, -5.681036],
        n_w: [0.877899070, -0.314011583, -0.361510648],
    },
    CanonicalSkinVertex {
        id: 363,
        zone: SkinZone::NasalSidewalls,
        pos_w: [0.923388, -0.073076, -6.671944],
        n_w: [0.805540466, -0.343971662, -0.482481144],
    },
    CanonicalSkinVertex {
        id: 429,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.542374, 0.136843, -5.201008],
        n_w: [0.876521134, -0.189288279, -0.442584059],
    },
    CanonicalSkinVertex {
        id: 360,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.333970, 0.283761, -6.097047],
        n_w: [0.868004759, -0.310980761, -0.387115881],
    },
    CanonicalSkinVertex {
        id: 440,
        zone: SkinZone::NasalSidewalls,
        pos_w: [0.923043, 0.529042, -7.003423],
        n_w: [0.801926520, -0.081609288, -0.591822424],
    },
    CanonicalSkinVertex {
        id: 344,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.305757, 0.672779, -6.415959],
        n_w: [0.868059101, 0.016069817, -0.496200724],
    },
    CanonicalSkinVertex {
        id: 358,
        zone: SkinZone::NasalSidewalls,
        pos_w: [1.785794, 0.978284, -4.850470],
        n_w: [0.693057690, -0.031755576, -0.720182353],
    },
    // UpperMalarCheeks (20)
    CanonicalSkinVertex {
        id: 117,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-5.258659, -0.945811, -2.974312],
        n_w: [-0.668483835, -0.085469051, -0.738799298],
    },
    CanonicalSkinVertex {
        id: 119,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-3.300681, -0.861641, -3.872784],
        n_w: [-0.298185991, -0.271142449, -0.915186805],
    },
    CanonicalSkinVertex {
        id: 118,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-4.432338, -0.722096, -3.522615],
        n_w: [-0.427883825, -0.181330945, -0.885457238],
    },
    CanonicalSkinVertex {
        id: 100,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-2.342340, -0.572222, -4.294303],
        n_w: [-0.392084430, -0.252908689, -0.884481201],
    },
    CanonicalSkinVertex {
        id: 101,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-3.327324, -0.104863, -4.113860],
        n_w: [-0.378900550, -0.175583225, -0.908628034],
    },
    CanonicalSkinVertex {
        id: 142,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-2.103655, 0.163946, -4.566119],
        n_w: [-0.536880352, -0.148638216, -0.830461419],
    },
    CanonicalSkinVertex {
        id: 50,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-4.765501, 0.701554, -3.534632],
        n_w: [-0.619397091, -0.017638479, -0.784879690],
    },
    CanonicalSkinVertex {
        id: 36,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-2.844939, 0.720868, -4.433130],
        n_w: [-0.321501024, -0.102925968, -0.941298750],
    },
    CanonicalSkinVertex {
        id: 205,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-3.832928, 1.537326, -4.137731],
        n_w: [-0.498653771, 0.004282914, -0.866790674],
    },
    CanonicalSkinVertex {
        id: 203,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [-2.311631, 1.566237, -4.590085],
        n_w: [-0.451279744, -0.125097544, -0.883570708],
    },
    CanonicalSkinVertex {
        id: 346,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [5.258659, -0.945811, -2.974312],
        n_w: [0.668483835, -0.085469051, -0.738799298],
    },
    CanonicalSkinVertex {
        id: 348,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [3.300681, -0.861641, -3.872784],
        n_w: [0.298185991, -0.271142449, -0.915186805],
    },
    CanonicalSkinVertex {
        id: 347,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [4.432338, -0.722096, -3.522615],
        n_w: [0.427883825, -0.181330945, -0.885457238],
    },
    CanonicalSkinVertex {
        id: 329,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [2.342340, -0.572222, -4.294303],
        n_w: [0.392084430, -0.252908689, -0.884481201],
    },
    CanonicalSkinVertex {
        id: 330,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [3.327324, -0.104863, -4.113860],
        n_w: [0.378900550, -0.175583225, -0.908628034],
    },
    CanonicalSkinVertex {
        id: 371,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [2.103655, 0.163946, -4.566119],
        n_w: [0.536880352, -0.148638216, -0.830461419],
    },
    CanonicalSkinVertex {
        id: 280,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [4.765501, 0.701554, -3.534632],
        n_w: [0.619397091, -0.017638479, -0.784879690],
    },
    CanonicalSkinVertex {
        id: 266,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [2.844939, 0.720868, -4.433130],
        n_w: [0.321501024, -0.102925968, -0.941298750],
    },
    CanonicalSkinVertex {
        id: 425,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [3.832928, 1.537326, -4.137731],
        n_w: [0.498653771, 0.004282914, -0.866790674],
    },
    CanonicalSkinVertex {
        id: 423,
        zone: SkinZone::UpperMalarCheeks,
        pos_w: [2.311631, 1.566237, -4.590085],
        n_w: [0.451279744, -0.125097544, -0.883570708],
    },
];

/// Source of IR pixel coordinates for sampling [`PHOTOMETRY_SKIN_MESH`].
///
/// Fixed-depth 4-DOF registration is prohibited for nasal-sidewall sampling;
/// [`Self::UncompensatedCoplanarOnly`] excludes nasal zones and marks
/// `nasal_parallax_uncompensated = true`.
#[derive(Clone, Copy, Debug)]
pub enum IrSamplingSource<'a> {
    /// IR-native 468/478-point `FaceMesh` landmarks in IR pixel coordinates.
    IrNativeMesh(&'a [(f32, f32)]),
    /// Per-vertex NGF-refined IR pixel coordinates `(vertex_id, ir_xy)`.
    NgfRefinedVertices(&'a [(u16, (f32, f32))]),
    /// Per-frame RGB-to-IR homography `H_t` (row-major `3x3`) plus calibrated
    /// epipolar protrusion offset `beta_relief * iod_ir_px^2 * delta_z_cm * u_epi`.
    HomographyPlusParallax {
        rgb_mesh: &'a [(f32, f32)],
        homography_rgb_to_ir: [[f64; 3]; 3],
        beta_relief: f64,
        iod_ir_px: f64,
        epipole_unit_ir: [f64; 2],
    },
    /// Uncompensated coplanar registration only (e.g. fixed 4-DOF similarity
    /// without IR mesh). Only `Forehead` and `UpperMalarCheeks` are sampled.
    UncompensatedCoplanarOnly(&'a [(f32, f32)]),
}

/// Configuration for [`evaluate_mesh_photometry`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeshPhotometryConfig {
    /// Minimum total valid vertices across all zones (default `40`).
    pub min_total_vertices: usize,
    /// Minimum valid vertices per required region (`Forehead`,
    /// `NoseBridgeAndTip`, left/right `NasalSidewalls`, left/right
    /// `UpperMalarCheeks`; default `4`).
    pub min_zone_vertices: usize,
    /// Minimum `ambient_median` required to evaluate `i3d_corr`
    /// (default [`I3D_MIN_AMBIENT`]).
    pub i3d_min_ambient: f32,
    /// Optional explicit IR eye-union box `[x0, y0, x1, y1]` matching
    /// `flat_cross` (`1.5 * eye_w x 0.75 * eye_w`). When `None`, derived from
    /// landmarks `[33, 133, 362, 263]` whenever present in `ir_sampling`.
    pub eye_union_box_ir: Option<[f32; 4]>,
}

impl Default for MeshPhotometryConfig {
    fn default() -> Self {
        Self {
            min_total_vertices: 40,
            min_zone_vertices: 4,
            i3d_min_ambient: I3D_MIN_AMBIENT,
            eye_union_box_ir: None,
        }
    }
}

/// Reason why [`evaluate_mesh_photometry`] abstained from fitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshPhotometryAbstainReason {
    /// Input radiometry abstained upstream.
    RadiometryAbstained(PhotometryAbstainReason),
    /// Invalid frame dimensions, buffer lengths, or config/sampling parameters.
    InvalidInput,
    /// Non-finite or unphysical head pose (`Pose3D`).
    InvalidPose,
    /// Fewer than required valid vertices overall or within a required zone.
    InsufficientValidSupport,
    /// Fitted radiant flux coefficient `phi <= 0` violated physical cheirality.
    UnphysicalFlux,
    /// Normal-equation solve failed or produced non-finite output.
    SolverFailed,
    /// Active radiance variance `SST <= eps` across valid skin vertices.
    FlatActiveField,
}

/// Minimum `forehead_median / midface_median` active radiance ratio to retain
/// the Forehead zone in 4-zone regression; below this ratio, an in-frame
/// forehead is treated as hair/bangs/headwear-occluded and dropped in favor of
/// 3-zone mid-face weighting (ADR-0050).
pub const FOREHEAD_OCCLUSION_MIN_RATIO: f64 = 0.70;

/// Minimum total valid mid-face skin vertices when the in-frame Forehead
/// occlusion guard falls back from 4-zone to 3-zone mid-face regression
/// (ADR-0050).
pub const MIN_MIDFACE_TOTAL_VERTICES: usize = 24;

/// Deny-only `delta_r2_quad` upper threshold (must also satisfy
/// [`TRACK22_DENY_MAX_HUBER_RATIO`]; ADR-0050).
pub const TRACK22_DENY_MAX_DELTA_R2_QUAD: f32 = -0.45;

/// Deny-only shared-scale `huber_loss_ratio_quad_over_3d` upper threshold
/// (must also satisfy [`TRACK22_DENY_MAX_DELTA_R2_QUAD`]; ADR-0050).
pub const TRACK22_DENY_MAX_HUBER_RATIO: f32 = 0.42;

/// Output metrics from near-field 3D-mesh NIR photometric stereo.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeshPhotometryMetrics {
    /// Retained skin vertices used in the weighted regression (equals the sum
    /// of active non-pruned zone vertices; raw in-frame counts remain in the
    /// per-zone fields below).
    pub valid_vertices: usize,
    pub forehead_count: usize,
    pub nose_bridge_count: usize,
    pub nasal_left_count: usize,
    pub nasal_right_count: usize,
    pub cheek_left_count: usize,
    pub cheek_right_count: usize,
    pub nasal_parallax_uncompensated: bool,
    pub flat_active_field: bool,
    /// `true` when an in-frame forehead (`forehead_count >= min_zone_vertices`)
    /// had median active radiance below `FOREHEAD_OCCLUSION_MIN_RATIO * midface`
    /// and was dropped to 3-zone mid-face weighting (bangs/hair/headwear guard).
    pub forehead_occluded_dropped: bool,
    /// Recovered co-planar bezel LED position `[L_x, L_y]` in cm (`L_z = 0`),
    /// clamped to `[-15.0, +15.0]` cm. `L_x > 0` is image-right of lens;
    /// `L_y < 0` is above lens. Model predictions use the unclamped final valid
    /// pass (Pass 2, falling back to Pass 1 if Pass 2 is ill-conditioned or
    /// violates `phi > 0`).
    pub led_pos_cm: Option<[f32; 2]>,
    /// Recovered active radiant flux coefficient `phi > 0`.
    pub flux_phi: Option<f32>,
    /// Diagnostic 4-parameter ambient-leak pedestal fraction `|c_0| / med(y)`.
    pub pedestal_frac: Option<f32>,
    /// Centered weighted `R^2` of exact 3-param near-field 3D model (clamped at `-10.0`).
    pub r2_3d: Option<f32>,
    /// Centered weighted `R^2` of 3-param 2D planar linear model (clamped at `-10.0`).
    pub r2_2d_lin: Option<f32>,
    /// Centered weighted `R^2` of 6-param 2D curved quadratic model (clamped at `-10.0`).
    pub r2_2d_quad: Option<f32>,
    /// `r2_3d - r2_2d_lin`.
    pub delta_r2_lin: Option<f32>,
    /// `r2_3d - r2_2d_quad`.
    pub delta_r2_quad: Option<f32>,
    /// Shared-scale Huber loss ratio `L_Huber(2D_quad; delta_3d) / L_Huber(3D_nf; delta_3d)`.
    /// Uses a scale-invariant `1e-4 * med(y)` floor on the denominator to prevent
    /// `0/0` on exact noise-free synthetic renders.
    pub huber_loss_ratio_quad_over_3d: Option<f32>,
    /// Shared residual scale `delta_3d = max(1.345 * MAD_3d, sigma_delta_l, 1e-4 * med(y))`.
    pub shared_huber_delta: Option<f32>,
    /// Nasal-ridge RMS residual ratio `RMS_nasal(2D_quad) / RMS_nasal(3D_nf)`,
    /// with a scale-invariant `1e-4 * med(y)` denominator floor.
    /// Strictly `None` when `nasal_parallax_uncompensated` is `true`.
    pub nasal_err_ratio_2d_over_3d: Option<f32>,
    /// Albedo-canceling `I3D` correlation (`Delta L_act / L_amb` vs `y_hat_nf`),
    /// strictly `None` when `ambient_median < config.i3d_min_ambient`.
    pub i3d_corr: Option<f32>,
    pub abstain_reason: Option<MeshPhotometryAbstainReason>,
}

impl MeshPhotometryMetrics {
    /// Builds an abstained [`MeshPhotometryMetrics`] summary with `reason`.
    #[must_use]
    pub fn abstained(
        reason: MeshPhotometryAbstainReason,
        nasal_parallax_uncompensated: bool,
    ) -> Self {
        Self {
            valid_vertices: 0,
            forehead_count: 0,
            nose_bridge_count: 0,
            nasal_left_count: 0,
            nasal_right_count: 0,
            cheek_left_count: 0,
            cheek_right_count: 0,
            nasal_parallax_uncompensated,
            flat_active_field: reason == MeshPhotometryAbstainReason::FlatActiveField,
            forehead_occluded_dropped: false,
            led_pos_cm: None,
            flux_phi: None,
            pedestal_frac: None,
            r2_3d: None,
            r2_2d_lin: None,
            r2_2d_quad: None,
            delta_r2_lin: None,
            delta_r2_quad: None,
            huber_loss_ratio_quad_over_3d: None,
            shared_huber_delta: None,
            nasal_err_ratio_2d_over_3d: None,
            i3d_corr: None,
            abstain_reason: Some(reason),
        }
    }
}

/// Strictly deny-only Track 2.2 verdict helper (ADR-0050).
///
/// Returns `true` only when photometry did not abstain AND both L2
/// (`delta_r2_quad < -0.45`) and robust Huber
/// (`huber_loss_ratio_quad_over_3d < 0.42`) independently agree that a 2D
/// smooth quadratic surface outperforms the 3D near-field facial model.
/// Any abstention or non-finite value fails safe (`false`).
#[must_use]
pub fn is_photometry_flat_spoof(metrics: &MeshPhotometryMetrics) -> bool {
    if metrics.abstain_reason.is_some() {
        return false;
    }
    matches!(
        (metrics.delta_r2_quad, metrics.huber_loss_ratio_quad_over_3d),
        (Some(dq), Some(hr))
            if dq.is_finite()
                && hr.is_finite()
                && dq < TRACK22_DENY_MAX_DELTA_R2_QUAD
                && hr < TRACK22_DENY_MAX_HUBER_RATIO
    )
}

/// Supporting diagnostic cross-spectral material consistency metrics (`rho_rel`).
///
/// Diagnostic only: never a standalone hard deny gate because visible ambient
/// lighting geometry differs from coaxial NIR LED geometry and light-colored
/// eyebrows exhibit `rho_rel` near `1.0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CrossSpectralMaterialMetrics {
    /// Interquartile range (`p75 - p25`) of `rho_rel` across valid skin pixels.
    pub rho_rel_skin_iqr: Option<f32>,
    /// Median `rho_rel` over valid eyebrow vertices minus `1.0`.
    pub rho_rel_brow_contrast: Option<f32>,
    pub valid_skin_samples: usize,
    pub valid_brow_samples: usize,
}

const MESH_MIN_LANDMARKS: usize = 468;
const LEFT_EYE_OUTER: usize = 33;
const LEFT_EYE_INNER: usize = 133;
const RIGHT_EYE_INNER: usize = 362;
const RIGHT_EYE_OUTER: usize = 263;
const BROW_IDS: [u16; 20] = [
    46, 52, 53, 55, 63, 65, 66, 70, 105, 107, 276, 282, 283, 285, 293, 295, 296, 300, 334, 336,
];

const MIN_VIEW_COS: f64 = 0.20;
const MIN_DEPTH_CM: f64 = 1.0;
const MIN_IOD_PX: f64 = 1e-3;
const SPECULAR_MED_MULT: f64 = 2.5;
const LED_CLAMP_CM: f64 = 15.0;
const TIKHONOV_REL: f64 = 1e-10;
const PIVOT_REL_FLOOR: f64 = 1e-12;
const COL_NORM_FLOOR: f64 = 1e-18;
const SST_REL_EPS: f64 = 1e-10;
const HUBER_MAD_MULT: f64 = 1.345;
const REL_FLOOR_FRAC: f64 = 1e-4;
const R2_LOG_FLOOR: f64 = -10.0;
const MIN_HOMOGRAPHY_DENOM: f64 = 1e-9;
const MIN_CROSS_SPEC_SKIN: usize = 8;
const MIN_CROSS_SPEC_BROW: usize = 4;
const MIN_CROSS_SPEC_VAL: f64 = 1e-4;
const MIN_I3D_VAR: f64 = 1e-24;
const MIN_MED_RADIANCE: f64 = 1e-12;

fn validate_radiometry_buffers(rad: &LinearLockInResult) -> Option<(usize, usize)> {
    if rad.width < 5 || rad.height < 5 {
        return None;
    }
    let w = usize::try_from(rad.width).ok()?;
    let h = usize::try_from(rad.height).ok()?;
    let len = w.checked_mul(h)?;
    if rad.lit_ref_linear.len() != len
        || rad.active_delta_l.len() != len
        || rad.ambient_l.len() != len
        || rad.valid_mask.len() != len
    {
        return None;
    }
    Some((w, h))
}

fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let len = vals.len();
    let mid = len / 2;
    let (_, upper_mid, _) = vals.select_nth_unstable_by(mid, f64::total_cmp);
    if len % 2 == 1 {
        Some(*upper_mid)
    } else {
        let hi = *upper_mid;
        let lo = vals[..mid].iter().copied().max_by(f64::total_cmp)?;
        Some(0.5 * (lo + hi))
    }
}

fn quantile_sorted_f64(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() || !p.is_finite() {
        return None;
    }
    let pos = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = pos - lo as f64;
    Some(sorted[lo] * (1.0 - frac) + sorted[hi] * frac)
}

fn project_homography(h: &[[f64; 3]; 3], pt: (f32, f32)) -> Option<(f64, f64)> {
    if !(pt.0.is_finite() && pt.1.is_finite()) {
        return None;
    }
    if !h.iter().flat_map(|r| r.iter()).all(|v| v.is_finite()) {
        return None;
    }
    let x = f64::from(pt.0);
    let y = f64::from(pt.1);
    let w = h[2][0] * x + h[2][1] * y + h[2][2];
    if !w.is_finite() || w.abs() <= MIN_HOMOGRAPHY_DENOM {
        return None;
    }
    let u = (h[0][0] * x + h[0][1] * y + h[0][2]) / w;
    let v = (h[1][0] * x + h[1][1] * y + h[1][2]) / w;
    (u.is_finite() && v.is_finite()).then_some((u, v))
}

fn eye_union_box_from_corners(
    p33: (f64, f64),
    p133: (f64, f64),
    p362: (f64, f64),
    p263: (f64, f64),
) -> Option<[f64; 4]> {
    let lx = 0.5 * (p33.0 + p133.0);
    let ly = 0.5 * (p33.1 + p133.1);
    let rx = 0.5 * (p362.0 + p263.0);
    let ry = 0.5 * (p362.1 + p263.1);
    let iod = (rx - lx).hypot(ry - ly);
    if !iod.is_finite() || iod <= MIN_IOD_PX {
        return None;
    }
    let eye_w = 0.35 * iod;
    let box_xy = [
        lx.min(rx) - 1.5 * eye_w,
        ly.min(ry) - 0.75 * eye_w,
        lx.max(rx) + 1.5 * eye_w,
        ly.max(ry) + 0.75 * eye_w,
    ];
    box_xy.iter().all(|v| v.is_finite()).then_some(box_xy)
}

fn lookup_ngf_vertex(pairs: &[(u16, (f32, f32))], id: u16) -> Option<(f64, f64)> {
    let &(_, (x, y)) = pairs.iter().find(|&&(vid, _)| vid == id)?;
    (x.is_finite() && y.is_finite()).then_some((f64::from(x), f64::from(y)))
}

fn is_uncompensated_source(ir_sampling: IrSamplingSource<'_>) -> bool {
    match ir_sampling {
        IrSamplingSource::UncompensatedCoplanarOnly(_) => true,
        IrSamplingSource::HomographyPlusParallax { beta_relief, .. } => beta_relief == 0.0,
        IrSamplingSource::IrNativeMesh(_) | IrSamplingSource::NgfRefinedVertices(_) => false,
    }
}

fn resolve_eye_box(
    ir_sampling: IrSamplingSource<'_>,
    explicit_box: Option<[f32; 4]>,
) -> Result<[f64; 4], MeshPhotometryAbstainReason> {
    if let Some(b) = explicit_box {
        if !b.iter().all(|v| v.is_finite()) || b[0] >= b[2] || b[1] >= b[3] {
            return Err(MeshPhotometryAbstainReason::InvalidInput);
        }
        return Ok([
            f64::from(b[0]),
            f64::from(b[1]),
            f64::from(b[2]),
            f64::from(b[3]),
        ]);
    }
    let corner_pair = |lm: &[(f32, f32)], idx: usize| -> Option<(f64, f64)> {
        let &(x, y) = lm.get(idx)?;
        (x.is_finite() && y.is_finite()).then_some((f64::from(x), f64::from(y)))
    };
    let (p33, p133, p362, p263) = match ir_sampling {
        IrSamplingSource::IrNativeMesh(lm) | IrSamplingSource::UncompensatedCoplanarOnly(lm) => {
            if lm.len() < MESH_MIN_LANDMARKS {
                return Err(MeshPhotometryAbstainReason::InvalidInput);
            }
            (
                corner_pair(lm, LEFT_EYE_OUTER),
                corner_pair(lm, LEFT_EYE_INNER),
                corner_pair(lm, RIGHT_EYE_INNER),
                corner_pair(lm, RIGHT_EYE_OUTER),
            )
        }
        IrSamplingSource::HomographyPlusParallax {
            rgb_mesh,
            homography_rgb_to_ir,
            ..
        } => {
            if rgb_mesh.len() < MESH_MIN_LANDMARKS {
                return Err(MeshPhotometryAbstainReason::InvalidInput);
            }
            (
                project_homography(&homography_rgb_to_ir, rgb_mesh[LEFT_EYE_OUTER]),
                project_homography(&homography_rgb_to_ir, rgb_mesh[LEFT_EYE_INNER]),
                project_homography(&homography_rgb_to_ir, rgb_mesh[RIGHT_EYE_INNER]),
                project_homography(&homography_rgb_to_ir, rgb_mesh[RIGHT_EYE_OUTER]),
            )
        }
        IrSamplingSource::NgfRefinedVertices(pairs) => (
            lookup_ngf_vertex(pairs, LEFT_EYE_OUTER as u16),
            lookup_ngf_vertex(pairs, LEFT_EYE_INNER as u16),
            lookup_ngf_vertex(pairs, RIGHT_EYE_INNER as u16),
            lookup_ngf_vertex(pairs, RIGHT_EYE_OUTER as u16),
        ),
    };
    match (p33, p133, p362, p263) {
        (Some(c33), Some(c133), Some(c362), Some(c263)) => {
            eye_union_box_from_corners(c33, c133, c362, c263)
                .ok_or(MeshPhotometryAbstainReason::InvalidInput)
        }
        _ => Err(MeshPhotometryAbstainReason::InvalidInput),
    }
}

fn is_coplanar_zone(zone: SkinZone) -> bool {
    matches!(zone, SkinZone::Forehead | SkinZone::UpperMalarCheeks)
}

type SkinIrCoords = [Option<(f64, f64)>; PHOTOMETRY_SKIN_VERTEX_COUNT];

fn resolve_skin_ir_coords(
    ir_sampling: IrSamplingSource<'_>,
    pose: &Pose3D,
) -> Result<(SkinIrCoords, bool), MeshPhotometryAbstainReason> {
    let mut coords = [None; PHOTOMETRY_SKIN_VERTEX_COUNT];
    match ir_sampling {
        IrSamplingSource::IrNativeMesh(lm) => {
            if lm.len() < MESH_MIN_LANDMARKS {
                return Err(MeshPhotometryAbstainReason::InvalidInput);
            }
            for (dst, v) in coords.iter_mut().zip(PHOTOMETRY_SKIN_MESH.iter()) {
                let (x, y) = lm[usize::from(v.id)];
                if x.is_finite() && y.is_finite() {
                    *dst = Some((f64::from(x), f64::from(y)));
                }
            }
            Ok((coords, false))
        }
        IrSamplingSource::NgfRefinedVertices(pairs) => {
            for (dst, v) in coords.iter_mut().zip(PHOTOMETRY_SKIN_MESH.iter()) {
                *dst = lookup_ngf_vertex(pairs, v.id);
            }
            Ok((coords, false))
        }
        IrSamplingSource::HomographyPlusParallax {
            rgb_mesh,
            homography_rgb_to_ir,
            beta_relief,
            iod_ir_px,
            epipole_unit_ir,
        } => {
            if rgb_mesh.len() < MESH_MIN_LANDMARKS
                || !homography_rgb_to_ir
                    .iter()
                    .flat_map(|r| r.iter())
                    .all(|v| v.is_finite())
                || !beta_relief.is_finite()
                || beta_relief < 0.0
            {
                return Err(MeshPhotometryAbstainReason::InvalidInput);
            }
            let uncompensated = beta_relief == 0.0;
            let (scale, ux, uy, mean_plane_z) = if uncompensated {
                (0.0, 0.0, 0.0, 0.0)
            } else {
                if !iod_ir_px.is_finite()
                    || iod_ir_px <= 0.0
                    || !epipole_unit_ir.iter().all(|v| v.is_finite())
                {
                    return Err(MeshPhotometryAbstainReason::InvalidInput);
                }
                let epi_norm = epipole_unit_ir[0].hypot(epipole_unit_ir[1]);
                if !epi_norm.is_finite() || epi_norm <= MIN_HOMOGRAPHY_DENOM {
                    return Err(MeshPhotometryAbstainReason::InvalidInput);
                }
                let mut z_sum = 0.0_f64;
                let mut z_cnt = 0usize;
                for v in &PHOTOMETRY_SKIN_MESH {
                    if !is_coplanar_zone(v.zone) {
                        continue;
                    }
                    let xc = pose
                        .transform_point_cm(v.pos_w)
                        .ok_or(MeshPhotometryAbstainReason::InvalidPose)?;
                    z_sum += xc[2];
                    z_cnt += 1;
                }
                if z_cnt == 0 {
                    return Err(MeshPhotometryAbstainReason::InvalidPose);
                }
                // Match stereo::evaluate_plane_plus_parallax yaw-foreshortening
                // normalization (`iod_ir_3d = iod_ir_px / cos(yaw).max(0.70)`)
                // so beta_relief * iod_ir_3d^2 reconstructs the exact slope.
                const YAW_COS_FLOOR: f64 = 0.70;
                let yaw_cos = f64::from(pose.yaw_deg)
                    .to_radians()
                    .cos()
                    .max(YAW_COS_FLOOR);
                let iod_ir_3d = iod_ir_px / yaw_cos;
                (
                    beta_relief * iod_ir_3d * iod_ir_3d,
                    epipole_unit_ir[0] / epi_norm,
                    epipole_unit_ir[1] / epi_norm,
                    z_sum / z_cnt as f64,
                )
            };

            for (dst, v) in coords.iter_mut().zip(PHOTOMETRY_SKIN_MESH.iter()) {
                if uncompensated && !is_coplanar_zone(v.zone) {
                    continue;
                }
                let Some((u0, v0)) =
                    project_homography(&homography_rgb_to_ir, rgb_mesh[usize::from(v.id)])
                else {
                    continue;
                };
                if uncompensated {
                    *dst = Some((u0, v0));
                    continue;
                }
                let xc = pose
                    .transform_point_cm(v.pos_w)
                    .ok_or(MeshPhotometryAbstainReason::InvalidPose)?;
                let delta_z = -(xc[2] - mean_plane_z);
                let u = u0 + scale * delta_z * ux;
                let py = v0 + scale * delta_z * uy;
                if u.is_finite() && py.is_finite() {
                    *dst = Some((u, py));
                }
            }
            Ok((coords, uncompensated))
        }
        IrSamplingSource::UncompensatedCoplanarOnly(lm) => {
            if lm.len() < MESH_MIN_LANDMARKS {
                return Err(MeshPhotometryAbstainReason::InvalidInput);
            }
            for (dst, v) in coords.iter_mut().zip(PHOTOMETRY_SKIN_MESH.iter()) {
                if !is_coplanar_zone(v.zone) {
                    continue;
                }
                let (x, y) = lm[usize::from(v.id)];
                if x.is_finite() && y.is_finite() {
                    *dst = Some((f64::from(x), f64::from(y)));
                }
            }
            Ok((coords, true))
        }
    }
}

fn is_strict_interior(u: f64, v: f64, w: usize, h: usize) -> Option<(usize, usize)> {
    if w < 5 || h < 5 || !u.is_finite() || !v.is_finite() {
        return None;
    }
    let max_u = (w - 3) as f64;
    let max_v = (h - 3) as f64;
    if u < 2.0 || u > max_u || v < 2.0 || v > max_v {
        return None;
    }
    let ui = u.round() as usize;
    let vi = v.round() as usize;
    if ui < 2 || ui > w - 3 || vi < 2 || vi > h - 3 {
        return None;
    }
    Some((ui, vi))
}

fn sample_lit_median_3x3(
    rad: &LinearLockInResult,
    w: usize,
    h: usize,
    u: f64,
    v: f64,
) -> Option<f64> {
    let (ui, vi) = is_strict_interior(u, v, w, h)?;
    let mut vals = [0.0_f64; 9];
    let mut k = 0usize;
    for dy in 0..3usize {
        let yy = vi + dy - 1;
        let row = yy * w;
        for dx in 0..3usize {
            let idx = row + (ui + dx - 1);
            if rad.valid_mask[idx] == 0 {
                return None;
            }
            let lit = f64::from(rad.lit_ref_linear[idx]);
            let act = f64::from(rad.active_delta_l[idx]);
            let amb = f64::from(rad.ambient_l[idx]);
            if !(lit.is_finite() && act.is_finite() && amb.is_finite()) {
                return None;
            }
            vals[k] = lit;
            k += 1;
        }
    }
    median_f64(&mut vals)
}

fn sample_patch_means_3x3(
    rad: &LinearLockInResult,
    w: usize,
    h: usize,
    u: f64,
    v: f64,
    spec_thresh: f64,
) -> Option<(f64, f64)> {
    let (ui, vi) = is_strict_interior(u, v, w, h)?;
    let mut act_sum = 0.0_f64;
    let mut amb_sum = 0.0_f64;
    for dy in 0..3usize {
        let yy = vi + dy - 1;
        let row = yy * w;
        for dx in 0..3usize {
            let idx = row + (ui + dx - 1);
            if rad.valid_mask[idx] == 0 {
                return None;
            }
            let lit = f64::from(rad.lit_ref_linear[idx]);
            let act = f64::from(rad.active_delta_l[idx]);
            let amb = f64::from(rad.ambient_l[idx]);
            if !(lit.is_finite() && act.is_finite() && amb.is_finite()) || lit > spec_thresh {
                return None;
            }
            act_sum += act;
            amb_sum += amb;
        }
    }
    let act_mean = act_sum / 9.0;
    let amb_mean = amb_sum / 9.0;
    (act_mean.is_finite() && amb_mean.is_finite() && act_mean > 0.0).then_some((act_mean, amb_mean))
}

fn solve_nxn<const N: usize>(a: &[[f64; N]; N], b: &[f64; N]) -> Option<[f64; N]> {
    let mut max_abs = 0.0_f64;
    for row in a {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
            max_abs = max_abs.max(v.abs());
        }
    }
    if !b.iter().all(|v| v.is_finite()) || max_abs <= COL_NORM_FLOOR {
        return None;
    }
    let pivot_floor = PIVOT_REL_FLOOR * max_abs;
    let mut aug = *a;
    let mut rhs = *b;

    for col in 0..N {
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
            rhs.swap(col, pivot_row);
        }
        let piv = aug[col][col];
        for row in (col + 1)..N {
            let factor = aug[row][col] / piv;
            aug[row][col] = 0.0;
            for k in (col + 1)..N {
                aug[row][k] -= factor * aug[col][k];
            }
            rhs[row] -= factor * rhs[col];
        }
    }

    let mut x = [0.0_f64; N];
    for row in (0..N).rev() {
        let mut acc = rhs[row];
        for (&coeff, &xk) in aug[row].iter().zip(x.iter()).skip(row + 1) {
            acc -= coeff * xk;
        }
        let val = acc / aug[row][row];
        if !val.is_finite() {
            return None;
        }
        x[row] = val;
    }
    Some(x)
}

fn fit_equilibrated_ls<const N: usize>(
    rows: &[[f64; N]],
    y: &[f64],
    w: &[f64],
    tikhonov_rel: f64,
) -> Option<[f64; N]> {
    if rows.len() < N || rows.len() != y.len() || rows.len() != w.len() {
        return None;
    }
    let mut gram = [[0.0_f64; N]; N];
    let mut rhs = [0.0_f64; N];
    for ((row, &yk), &wk) in rows.iter().zip(y.iter()).zip(w.iter()) {
        for i in 0..N {
            let wri = wk * row[i];
            rhs[i] += wri * yk;
            for (g_ij, &rj) in gram[i].iter_mut().zip(row.iter()).skip(i) {
                *g_ij += wri * rj;
            }
        }
    }
    for i in 0..N {
        for j in 0..i {
            gram[i][j] = gram[j][i];
        }
    }

    let mut col_scale = [0.0_f64; N];
    for (j, slot) in col_scale.iter_mut().enumerate() {
        let diag = gram[j][j];
        if !diag.is_finite() || diag <= COL_NORM_FLOOR * COL_NORM_FLOOR {
            return None;
        }
        *slot = diag.sqrt();
    }
    let mut scaled_g = [[0.0_f64; N]; N];
    let mut scaled_r = [0.0_f64; N];
    for i in 0..N {
        scaled_r[i] = rhs[i] / col_scale[i];
        for j in 0..N {
            scaled_g[i][j] = gram[i][j] / (col_scale[i] * col_scale[j]);
        }
        scaled_g[i][i] += tikhonov_rel;
    }
    let z = solve_nxn(&scaled_g, &scaled_r)?;
    let mut out = [0.0_f64; N];
    for i in 0..N {
        let val = z[i] / col_scale[i];
        if !val.is_finite() {
            return None;
        }
        out[i] = val;
    }
    Some(out)
}

#[derive(Clone, Copy)]
struct SampledVertex {
    zone: SkinZone,
    is_left: bool,
    xc: [f64; 3],
    nc: [f64; 3],
    u: f64,
    v: f64,
    y: f64,
    amb: f64,
}

fn huber_loss(r: f64, delta: f64) -> f64 {
    let a = r.abs();
    if a <= delta {
        0.5 * a * a
    } else {
        delta * (a - 0.5 * delta)
    }
}

fn weighted_r2(y: &[f64], yhat: &[f64], w: &[f64], sst: f64) -> f64 {
    let sse: f64 = y
        .iter()
        .zip(yhat.iter())
        .zip(w.iter())
        .map(|((&yk, &yh), &wk)| {
            let e = yk - yh;
            wk * e * e
        })
        .sum();
    (1.0 - sse / sst).max(R2_LOG_FLOOR)
}

fn build_nf_rows(samples: &[SampledVertex], led_xy: [f64; 2]) -> Option<Vec<[f64; 3]>> {
    let mut rows = Vec::with_capacity(samples.len());
    for s in samples {
        let lx = led_xy[0] - s.xc[0];
        let ly = led_xy[1] - s.xc[1];
        let lz = -s.xc[2];
        let d2 = lx * lx + ly * ly + lz * lz;
        if !d2.is_finite() || d2 <= 1e-6 {
            return None;
        }
        let inv_d3 = 1.0 / (d2 * d2.sqrt());
        let dot_neg_x = -(s.nc[0] * s.xc[0] + s.nc[1] * s.xc[1] + s.nc[2] * s.xc[2]);
        let r = [dot_neg_x * inv_d3, s.nc[0] * inv_d3, s.nc[1] * inv_d3];
        if !r.iter().all(|v| v.is_finite()) {
            return None;
        }
        rows.push(r);
    }
    Some(rows)
}

fn eval_model_preds<const N: usize>(rows: &[[f64; N]], theta: &[f64; N]) -> Vec<f64> {
    rows.iter()
        .map(|r| {
            let mut acc = 0.0_f64;
            for j in 0..N {
                acc += r[j] * theta[j];
            }
            acc
        })
        .collect()
}

fn compute_i3d_corr(
    samples: &[SampledVertex],
    yhat_3d: &[f64],
    w: &[f64],
    ambient_median: f32,
    i3d_min_ambient: f32,
    min_total: usize,
) -> Option<f32> {
    if !i3d_min_ambient.is_finite()
        || !ambient_median.is_finite()
        || ambient_median < i3d_min_ambient
    {
        return None;
    }
    let a_floor = 0.25 * f64::from(i3d_min_ambient.max(1e-4));
    let mut xs = Vec::with_capacity(samples.len());
    let mut ys = Vec::with_capacity(samples.len());
    let mut ws = Vec::with_capacity(samples.len());
    let mut w_sum = 0.0_f64;
    for ((s, &yh), &wk) in samples.iter().zip(yhat_3d.iter()).zip(w.iter()) {
        if s.amb > a_floor {
            let ratio = s.y / s.amb;
            if ratio.is_finite() && yh.is_finite() {
                xs.push(ratio);
                ys.push(yh);
                ws.push(wk);
                w_sum += wk;
            }
        }
    }
    if xs.len() < min_total || w_sum <= 0.0 {
        return None;
    }
    let mx: f64 = xs
        .iter()
        .zip(ws.iter())
        .map(|(&x, &wk)| wk * x)
        .sum::<f64>()
        / w_sum;
    let my: f64 = ys
        .iter()
        .zip(ws.iter())
        .map(|(&y, &wk)| wk * y)
        .sum::<f64>()
        / w_sum;
    let mut vx = 0.0_f64;
    let mut vy = 0.0_f64;
    let mut cov = 0.0_f64;
    for ((&x, &y), &wk) in xs.iter().zip(ys.iter()).zip(ws.iter()) {
        let dx = x - mx;
        let dy = y - my;
        vx += wk * dx * dx;
        vy += wk * dy * dy;
        cov += wk * dx * dy;
    }
    if !vx.is_finite()
        || !vy.is_finite()
        || !cov.is_finite()
        || vx <= MIN_I3D_VAR
        || vy <= MIN_I3D_VAR
    {
        return None;
    }
    let corr = (cov / (vx.sqrt() * vy.sqrt())).clamp(-1.0, 1.0);
    corr.is_finite().then_some(corr as f32)
}

/// Evaluate near-field co-planar bezel 3D-mesh NIR photometric stereo against
/// competing 2D planar linear and 2D curved quadratic models using shared
/// zone-balanced weights and a shared 3D-derived Huber loss scale.
#[must_use]
pub fn evaluate_mesh_photometry(
    radiometry: &LinearLockInResult,
    pose: &Pose3D,
    ir_sampling: IrSamplingSource<'_>,
    config: &MeshPhotometryConfig,
) -> MeshPhotometryMetrics {
    let uncomp_hint = is_uncompensated_source(ir_sampling);
    if let Some(reason) = radiometry.quality.abstain_reason {
        return MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::RadiometryAbstained(reason),
            uncomp_hint,
        );
    }
    let Some((w, h)) = validate_radiometry_buffers(radiometry) else {
        return MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::InvalidInput,
            uncomp_hint,
        );
    };
    if !radiometry.quality.noise_sigma_delta_l.is_finite()
        || radiometry.quality.noise_sigma_delta_l < 0.0
        || !config.i3d_min_ambient.is_finite()
        || config.i3d_min_ambient < 0.0
        || config.min_total_vertices == 0
        || config.min_zone_vertices == 0
    {
        return MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::InvalidInput,
            uncomp_hint,
        );
    }
    if pose.rotation_matrix().is_none() {
        return MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::InvalidPose,
            uncomp_hint,
        );
    }
    let eye_box = match resolve_eye_box(ir_sampling, config.eye_union_box_ir) {
        Ok(b) => b,
        Err(reason) => return MeshPhotometryMetrics::abstained(reason, uncomp_hint),
    };
    let (ir_coords, nasal_uncompensated) = match resolve_skin_ir_coords(ir_sampling, pose) {
        Ok(res) => res,
        Err(reason) => return MeshPhotometryMetrics::abstained(reason, uncomp_hint),
    };

    let in_eye_box = |u: f64, v: f64| -> bool {
        u >= eye_box[0] && u <= eye_box[2] && v >= eye_box[1] && v <= eye_box[3]
    };

    // Pass 1: collect candidate front-facing, in-bounds, eye-masked vertices
    // and compute the skin median lit intensity for specular glare rejection.
    struct Candidate {
        zone: SkinZone,
        is_left: bool,
        xc: [f64; 3],
        nc: [f64; 3],
        u: f64,
        v: f64,
    }
    let mut candidates = Vec::with_capacity(PHOTOMETRY_SKIN_VERTEX_COUNT);
    let mut lit_meds = Vec::with_capacity(PHOTOMETRY_SKIN_VERTEX_COUNT);
    for (v, opt_xy) in PHOTOMETRY_SKIN_MESH.iter().zip(ir_coords.iter()) {
        let Some((u, py)) = *opt_xy else {
            continue;
        };
        if nasal_uncompensated && !is_coplanar_zone(v.zone) {
            continue;
        }
        if in_eye_box(u, py) {
            continue;
        }
        let Some(xc) = pose.transform_point_cm(v.pos_w) else {
            return MeshPhotometryMetrics::abstained(
                MeshPhotometryAbstainReason::InvalidPose,
                nasal_uncompensated,
            );
        };
        let Some(nc) = pose.rotate_normal(v.n_w) else {
            return MeshPhotometryMetrics::abstained(
                MeshPhotometryAbstainReason::InvalidPose,
                nasal_uncompensated,
            );
        };
        if xc[2] <= MIN_DEPTH_CM {
            continue;
        }
        let dist = (xc[0] * xc[0] + xc[1] * xc[1] + xc[2] * xc[2]).sqrt();
        if !dist.is_finite() || dist <= MIN_DEPTH_CM {
            continue;
        }
        let view_cos = -(nc[0] * xc[0] + nc[1] * xc[1] + nc[2] * xc[2]) / dist;
        if !view_cos.is_finite() || view_cos < MIN_VIEW_COS {
            continue;
        }
        let Some(lit_med) = sample_lit_median_3x3(radiometry, w, h, u, py) else {
            continue;
        };
        candidates.push(Candidate {
            zone: v.zone,
            is_left: v.pos_w[0] < 0.0,
            xc,
            nc,
            u,
            v: py,
        });
        lit_meds.push(lit_med);
    }

    let Some(med_skin_lit) = median_f64(&mut lit_meds).filter(|&m| m > 0.0) else {
        return MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::InsufficientValidSupport,
            nasal_uncompensated,
        );
    };
    let spec_thresh = SPECULAR_MED_MULT * med_skin_lit;

    // Pass 2: sample 3x3 mean active/ambient radiance, rejecting specular
    // hotspots (> 2.5 * med_skin_lit) and dead-zero occluders (y_k <= 0.0).
    let mut samples = Vec::with_capacity(candidates.len());
    let mut fh = 0usize;
    let mut nb = 0usize;
    let mut ns_l = 0usize;
    let mut ns_r = 0usize;
    let mut ch_l = 0usize;
    let mut ch_r = 0usize;

    for c in candidates {
        let Some((act_mean, amb_mean)) =
            sample_patch_means_3x3(radiometry, w, h, c.u, c.v, spec_thresh)
        else {
            continue;
        };
        match c.zone {
            SkinZone::Forehead => fh += 1,
            SkinZone::NoseBridgeAndTip => nb += 1,
            SkinZone::NasalSidewalls => {
                if c.is_left {
                    ns_l += 1;
                } else {
                    ns_r += 1;
                }
            }
            SkinZone::UpperMalarCheeks => {
                if c.is_left {
                    ch_l += 1;
                } else {
                    ch_r += 1;
                }
            }
        }
        samples.push(SampledVertex {
            zone: c.zone,
            is_left: c.is_left,
            xc: c.xc,
            nc: c.nc,
            u: c.u,
            v: c.v,
            y: act_mean,
            amb: amb_mean,
        });
    }

    let valid_vertices = samples.len();
    let mut metrics = MeshPhotometryMetrics {
        valid_vertices,
        forehead_count: fh,
        nose_bridge_count: nb,
        nasal_left_count: ns_l,
        nasal_right_count: ns_r,
        cheek_left_count: ch_l,
        cheek_right_count: ch_r,
        nasal_parallax_uncompensated: nasal_uncompensated,
        flat_active_field: false,
        forehead_occluded_dropped: false,
        led_pos_cm: None,
        flux_phi: None,
        pedestal_frac: None,
        r2_3d: None,
        r2_2d_lin: None,
        r2_2d_quad: None,
        delta_r2_lin: None,
        delta_r2_quad: None,
        huber_loss_ratio_quad_over_3d: None,
        shared_huber_delta: None,
        nasal_err_ratio_2d_over_3d: None,
        i3d_corr: None,
        abstain_reason: None,
    };

    // Step 1: require in-frame forehead, nose bridge, and at least one visible
    // side on each bilateral zone (preserves border-cut-off forehead abstention
    // while recovering natural yaw and side-lit faces; ADR-0050).
    let min_z = config.min_zone_vertices;
    let ns_l_ok = ns_l >= min_z;
    let ns_r_ok = ns_r >= min_z;
    let ch_l_ok = ch_l >= min_z;
    let ch_r_ok = ch_r >= min_z;
    if fh < min_z || nb < min_z || !(ns_l_ok || ns_r_ok) || !(ch_l_ok || ch_r_ok) {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::InsufficientValidSupport);
        return metrics;
    }

    // Step 2: in-frame forehead hair/bangs/headwear occlusion guard. Only drop
    // Forehead when mid-face radiance is positive and forehead median falls
    // below FOREHEAD_OCCLUSION_MIN_RATIO * midface_median.
    let mut fh_vals: Vec<f64> = samples
        .iter()
        .filter(|s| s.zone == SkinZone::Forehead)
        .map(|s| s.y)
        .collect();
    let mut mf_vals: Vec<f64> = samples
        .iter()
        .filter(|s| {
            matches!(
                s.zone,
                SkinZone::NoseBridgeAndTip | SkinZone::UpperMalarCheeks
            )
        })
        .map(|s| s.y)
        .collect();
    let fh_med = median_f64(&mut fh_vals);
    let mf_med = median_f64(&mut mf_vals);
    let forehead_occluded = matches!(
        (fh_med, mf_med),
        (Some(f), Some(m)) if m > MIN_MED_RADIANCE && f < FOREHEAD_OCCLUSION_MIN_RATIO * m
    );
    let use_forehead = !forehead_occluded;
    metrics.forehead_occluded_dropped = forehead_occluded;

    // Step 3: drop grazing vertices from any occluded bilateral half (< min_z)
    // and drop dark-occluded forehead vertices before checking total support.
    samples.retain(|s| match s.zone {
        SkinZone::Forehead => use_forehead,
        SkinZone::NoseBridgeAndTip => true,
        SkinZone::NasalSidewalls => {
            if s.is_left {
                ns_l_ok
            } else {
                ns_r_ok
            }
        }
        SkinZone::UpperMalarCheeks => {
            if s.is_left {
                ch_l_ok
            } else {
                ch_r_ok
            }
        }
    });
    let valid_vertices = samples.len();
    metrics.valid_vertices = valid_vertices;
    let effective_min_total = if use_forehead {
        config.min_total_vertices
    } else {
        MIN_MIDFACE_TOTAL_VERTICES.min(config.min_total_vertices)
    };
    if valid_vertices < effective_min_total {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::InsufficientValidSupport);
        return metrics;
    }

    // Zone-balanced weights summing strictly to 1.0 across active zones (4 zones
    // normally, or 3 mid-face zones when an in-frame forehead is dark-occluded;
    // bilateral zones split evenly when both sides are visible, or assign the
    // full zone share to the visible side under yaw).
    let zone_w = if use_forehead { 0.25 } else { 1.0 / 3.0 };
    let ns_share = if ns_l_ok && ns_r_ok {
        zone_w * 0.5
    } else {
        zone_w
    };
    let ch_share = if ch_l_ok && ch_r_ok {
        zone_w * 0.5
    } else {
        zone_w
    };
    let mut weights = Vec::with_capacity(valid_vertices);
    let mut ys = Vec::with_capacity(valid_vertices);
    for s in &samples {
        let wk = match s.zone {
            SkinZone::Forehead => zone_w / fh as f64,
            SkinZone::NoseBridgeAndTip => zone_w / nb as f64,
            SkinZone::NasalSidewalls => {
                if s.is_left {
                    ns_share / ns_l as f64
                } else {
                    ns_share / ns_r as f64
                }
            }
            SkinZone::UpperMalarCheeks => {
                if s.is_left {
                    ch_share / ch_l as f64
                } else {
                    ch_share / ch_r as f64
                }
            }
        };
        weights.push(wk);
        ys.push(s.y);
    }

    let mut ys_med = ys.clone();
    let Some(med_y) = median_f64(&mut ys_med).filter(|&m| m > MIN_MED_RADIANCE) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::InsufficientValidSupport);
        return metrics;
    };

    let y_bar: f64 = ys.iter().zip(weights.iter()).map(|(&y, &w)| w * y).sum();
    let sst: f64 = ys
        .iter()
        .zip(weights.iter())
        .map(|(&y, &w)| {
            let d = y - y_bar;
            w * d * d
        })
        .sum();
    let sst_eps = SST_REL_EPS * (med_y * med_y).max(1e-12);
    if !sst.is_finite() || sst <= sst_eps {
        metrics.flat_active_field = true;
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::FlatActiveField);
        return metrics;
    }

    // 3-pass exact co-planar bezel near-field 3-parameter solver (Pass 0 at
    // lens origin, then Pass 1 and Pass 2 updating d_k = ||P_LED - X_c|| with
    // clamped [Lx, Ly]). If Pass 2 is ill-conditioned or violates phi > 0,
    // abort Pass 2 cleanly and keep Pass 1.
    let Some(rows_p0) = build_nf_rows(&samples, [0.0, 0.0]) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    let Some(theta_p0) = fit_equilibrated_ls(&rows_p0, &ys, &weights, TIKHONOV_REL) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    if theta_p0[0] <= 0.0 {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::UnphysicalFlux);
        return metrics;
    }
    let lx0 = (theta_p0[1] / theta_p0[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);
    let ly0 = (theta_p0[2] / theta_p0[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);

    let Some(rows_p1) = build_nf_rows(&samples, [lx0, ly0]) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    let Some(theta_p1) = fit_equilibrated_ls(&rows_p1, &ys, &weights, TIKHONOV_REL) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    if theta_p1[0] <= 0.0 {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::UnphysicalFlux);
        return metrics;
    }
    let lx1 = (theta_p1[1] / theta_p1[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);
    let ly1 = (theta_p1[2] / theta_p1[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);

    let (rows_final, theta_final, lx_final, ly_final) = match build_nf_rows(&samples, [lx1, ly1])
        .and_then(|rows_p2| {
            let theta_p2 = fit_equilibrated_ls(&rows_p2, &ys, &weights, TIKHONOV_REL)?;
            if !theta_p2.iter().all(|v| v.is_finite()) || theta_p2[0] <= 0.0 {
                return None;
            }
            let lx2 = (theta_p2[1] / theta_p2[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);
            let ly2 = (theta_p2[2] / theta_p2[0]).clamp(-LED_CLAMP_CM, LED_CLAMP_CM);
            (lx2.is_finite() && ly2.is_finite()).then_some((rows_p2, theta_p2, lx2, ly2))
        }) {
        Some(p2) => p2,
        None => (rows_p1, theta_p1, lx1, ly1),
    };
    let yhat_3d = eval_model_preds(&rows_final, &theta_final);

    // Optional 4-parameter ambient-leak pedestal diagnostic.
    let rows_ped: Vec<[f64; 4]> = rows_final.iter().map(|r| [r[0], r[1], r[2], 1.0]).collect();
    let pedestal_frac = fit_equilibrated_ls(&rows_ped, &ys, &weights, TIKHONOV_REL)
        .map(|t| (t[3].abs() / med_y) as f32)
        .filter(|v| v.is_finite());

    // Competing 2D planar linear (3-param) and curved quadratic (6-param) models
    // fitted on identical valid skin vertices and identical fixed weights.
    let u_bar: f64 = samples
        .iter()
        .zip(weights.iter())
        .map(|(s, &wk)| wk * s.u)
        .sum();
    let v_bar: f64 = samples
        .iter()
        .zip(weights.iter())
        .map(|(s, &wk)| wk * s.v)
        .sum();
    let s_uv = samples
        .iter()
        .zip(weights.iter())
        .map(|(s, &wk)| {
            let du = s.u - u_bar;
            let dv = s.v - v_bar;
            wk * (du * du + dv * dv)
        })
        .sum::<f64>()
        .sqrt()
        .max(1e-6);

    let mut rows_lin = Vec::with_capacity(valid_vertices);
    let mut rows_quad = Vec::with_capacity(valid_vertices);
    for s in &samples {
        let ut = (s.u - u_bar) / s_uv;
        let vt = (s.v - v_bar) / s_uv;
        rows_lin.push([1.0, ut, vt]);
        rows_quad.push([1.0, ut, vt, ut * ut, ut * vt, vt * vt]);
    }
    let Some(theta_lin) = fit_equilibrated_ls(&rows_lin, &ys, &weights, TIKHONOV_REL) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    let Some(theta_quad) = fit_equilibrated_ls(&rows_quad, &ys, &weights, TIKHONOV_REL) else {
        metrics.abstain_reason = Some(MeshPhotometryAbstainReason::SolverFailed);
        return metrics;
    };
    let yhat_lin = eval_model_preds(&rows_lin, &theta_lin);
    let yhat_quad = eval_model_preds(&rows_quad, &theta_quad);

    let r2_3d = weighted_r2(&ys, &yhat_3d, &weights, sst);
    let r2_lin = weighted_r2(&ys, &yhat_lin, &weights, sst);
    let r2_quad = weighted_r2(&ys, &yhat_quad, &weights, sst);

    // Shared-scale Huber loss ratio evaluated with delta_3d from the 3D model.
    let mut res_3d: Vec<f64> = ys
        .iter()
        .zip(yhat_3d.iter())
        .map(|(&y, &yh)| y - yh)
        .collect();
    let mut res_3d_copy = res_3d.clone();
    let med_res_3d = median_f64(&mut res_3d_copy).unwrap_or(0.0);
    for r in &mut res_3d {
        *r = (*r - med_res_3d).abs();
    }
    let mad_3d = median_f64(&mut res_3d).unwrap_or(0.0);
    let sigma_dl = f64::from(radiometry.quality.noise_sigma_delta_l.max(0.0));
    let rel_floor = REL_FLOOR_FRAC * med_y;
    let delta_3d = (HUBER_MAD_MULT * mad_3d).max(sigma_dl).max(rel_floor);

    let loss_3d: f64 = ys
        .iter()
        .zip(yhat_3d.iter())
        .zip(weights.iter())
        .map(|((&y, &yh), &wk)| wk * huber_loss(y - yh, delta_3d))
        .sum::<f64>()
        .max(0.5 * rel_floor * rel_floor);
    let loss_quad: f64 = ys
        .iter()
        .zip(yhat_quad.iter())
        .zip(weights.iter())
        .map(|((&y, &yh), &wk)| wk * huber_loss(y - yh, delta_3d))
        .sum();
    let huber_ratio = loss_quad / loss_3d;

    // Nasal-ridge RMS residual ratio (omitted when parallax is uncompensated).
    let nasal_err_ratio = if nasal_uncompensated {
        None
    } else {
        let mut w_nasal = 0.0_f64;
        let mut sse_n_3d = 0.0_f64;
        let mut sse_n_quad = 0.0_f64;
        for (((s, &y3), &yq), &wk) in samples
            .iter()
            .zip(yhat_3d.iter())
            .zip(yhat_quad.iter())
            .zip(weights.iter())
        {
            if matches!(
                s.zone,
                SkinZone::NoseBridgeAndTip | SkinZone::NasalSidewalls
            ) {
                let e3 = s.y - y3;
                let eq = s.y - yq;
                sse_n_3d += wk * e3 * e3;
                sse_n_quad += wk * eq * eq;
                w_nasal += wk;
            }
        }
        if w_nasal > 0.0 {
            let rms_3d = (sse_n_3d / w_nasal).sqrt().max(rel_floor);
            let rms_quad = (sse_n_quad / w_nasal).sqrt();
            Some((rms_quad / rms_3d) as f32)
        } else {
            None
        }
    };

    let i3d_corr = compute_i3d_corr(
        &samples,
        &yhat_3d,
        &weights,
        radiometry.quality.ambient_median,
        config.i3d_min_ambient,
        effective_min_total,
    );

    metrics.led_pos_cm = Some([lx_final as f32, ly_final as f32]);
    metrics.flux_phi = Some(theta_final[0] as f32);
    metrics.pedestal_frac = pedestal_frac;
    metrics.r2_3d = Some(r2_3d as f32);
    metrics.r2_2d_lin = Some(r2_lin as f32);
    metrics.r2_2d_quad = Some(r2_quad as f32);
    metrics.delta_r2_lin = Some((r2_3d - r2_lin) as f32);
    metrics.delta_r2_quad = Some((r2_3d - r2_quad) as f32);
    metrics.huber_loss_ratio_quad_over_3d = huber_ratio.is_finite().then_some(huber_ratio as f32);
    metrics.shared_huber_delta = delta_3d.is_finite().then_some(delta_3d as f32);
    metrics.nasal_err_ratio_2d_over_3d = nasal_err_ratio;
    metrics.i3d_corr = i3d_corr;
    metrics
}

fn sample_rgb_red_mean_3x3(
    rgb: &[u8],
    w: usize,
    h: usize,
    lut: &InverseCrfLut,
    u: f64,
    v: f64,
) -> Option<f64> {
    let (ui, vi) = is_strict_interior(u, v, w, h)?;
    let mut sum = 0.0_f64;
    for dy in 0..3usize {
        let yy = vi + dy - 1;
        let row = yy * w;
        for dx in 0..3usize {
            let idx = (row + (ui + dx - 1)) * 3;
            sum += f64::from(lut.lookup(rgb[idx]));
        }
    }
    let mean = sum / 9.0;
    (mean.is_finite() && mean > MIN_CROSS_SPEC_VAL).then_some(mean)
}

fn sample_active_mean_3x3(
    rad: &LinearLockInResult,
    w: usize,
    h: usize,
    u: f64,
    v: f64,
) -> Option<f64> {
    let (ui, vi) = is_strict_interior(u, v, w, h)?;
    let mut sum = 0.0_f64;
    for dy in 0..3usize {
        let yy = vi + dy - 1;
        let row = yy * w;
        for dx in 0..3usize {
            let idx = row + (ui + dx - 1);
            if rad.valid_mask[idx] == 0 {
                return None;
            }
            let val = f64::from(rad.active_delta_l[idx]);
            if !val.is_finite() {
                return None;
            }
            sum += val;
        }
    }
    let mean = sum / 9.0;
    (mean.is_finite() && mean > MIN_CROSS_SPEC_VAL).then_some(mean)
}

fn resolve_single_vertex_ir(ir_sampling: IrSamplingSource<'_>, vid: u16) -> Option<(f64, f64)> {
    match ir_sampling {
        IrSamplingSource::IrNativeMesh(lm) | IrSamplingSource::UncompensatedCoplanarOnly(lm) => {
            let &(x, y) = lm.get(usize::from(vid))?;
            (x.is_finite() && y.is_finite()).then_some((f64::from(x), f64::from(y)))
        }
        IrSamplingSource::NgfRefinedVertices(pairs) => lookup_ngf_vertex(pairs, vid),
        IrSamplingSource::HomographyPlusParallax {
            rgb_mesh,
            homography_rgb_to_ir,
            ..
        } => project_homography(&homography_rgb_to_ir, *rgb_mesh.get(usize::from(vid))?),
    }
}

/// Evaluate supporting cross-spectral material consistency (`rho_rel`) comparing
/// linearized active NIR (`Delta L_act`) against linearized visible red (`R_lin`)
/// across upper/mid skin and eyebrow landmarks.
///
/// Shares `resolve_skin_ir_coords`, `resolve_eye_box`, and IR specular
/// hotspot rejection with [`evaluate_mesh_photometry`] so `HomographyPlusParallax`
/// compensation, `beta_relief == 0.0` nasal skipping, and eye-union-box masking
/// stay consistent.
#[must_use]
pub fn evaluate_cross_spectral_material(
    radiometry: &LinearLockInResult,
    pose: &Pose3D,
    rgb: &crate::align::RgbView<'_>,
    rgb_lut: &InverseCrfLut,
    rgb_mesh: &[(f32, f32)],
    ir_sampling: IrSamplingSource<'_>,
    eye_union_box_ir: Option<[f32; 4]>,
) -> Option<CrossSpectralMaterialMetrics> {
    if radiometry.quality.abstain_reason.is_some()
        || rgb_mesh.len() < MESH_MIN_LANDMARKS
        || pose.rotation_matrix().is_none()
    {
        return None;
    }
    let (ir_w, ir_h) = validate_radiometry_buffers(radiometry)?;
    if rgb.width < 5 || rgb.height < 5 {
        return None;
    }
    let rw = usize::try_from(rgb.width).ok()?;
    let rh = usize::try_from(rgb.height).ok()?;
    let rgb_len = rw.checked_mul(rh)?.checked_mul(3)?;
    if rgb.data.len() != rgb_len {
        return None;
    }

    let eye_box = resolve_eye_box(ir_sampling, eye_union_box_ir).ok()?;
    let (skin_ir_coords, skip_nasal) = resolve_skin_ir_coords(ir_sampling, pose).ok()?;
    let in_eye_box = |u: f64, v: f64| -> bool {
        u >= eye_box[0] && u <= eye_box[2] && v >= eye_box[1] && v <= eye_box[3]
    };

    // Pass 1: collect eye-masked, strictly interior skin candidates and IR
    // median lit intensity for specular glare rejection.
    let mut skin_candidates = Vec::with_capacity(PHOTOMETRY_SKIN_VERTEX_COUNT);
    let mut lit_meds = Vec::with_capacity(PHOTOMETRY_SKIN_VERTEX_COUNT);
    for (v, opt_ir) in PHOTOMETRY_SKIN_MESH.iter().zip(skin_ir_coords.iter()) {
        if skip_nasal && !is_coplanar_zone(v.zone) {
            continue;
        }
        let Some((ix, iy)) = *opt_ir else {
            continue;
        };
        if in_eye_box(ix, iy) {
            continue;
        }
        let (rx, ry) = rgb_mesh[usize::from(v.id)];
        let Some(r_val) =
            sample_rgb_red_mean_3x3(rgb.data, rw, rh, rgb_lut, f64::from(rx), f64::from(ry))
        else {
            continue;
        };
        let Some(lit_med) = sample_lit_median_3x3(radiometry, ir_w, ir_h, ix, iy) else {
            continue;
        };
        skin_candidates.push((ix, iy, r_val));
        lit_meds.push(lit_med);
    }
    let med_skin_lit = median_f64(&mut lit_meds).filter(|&m| m > 0.0)?;
    let spec_thresh = SPECULAR_MED_MULT * med_skin_lit;

    let mut skin_nir = Vec::with_capacity(skin_candidates.len());
    let mut skin_r = Vec::with_capacity(skin_candidates.len());
    for (ix, iy, r_val) in skin_candidates {
        let Some((n_val, _)) = sample_patch_means_3x3(radiometry, ir_w, ir_h, ix, iy, spec_thresh)
        else {
            continue;
        };
        if n_val <= MIN_CROSS_SPEC_VAL {
            continue;
        }
        skin_nir.push(n_val);
        skin_r.push(r_val);
    }
    if skin_nir.len() < MIN_CROSS_SPEC_SKIN {
        return None;
    }
    let mut nir_med_buf = skin_nir.clone();
    let mut r_med_buf = skin_r.clone();
    let med_nir = median_f64(&mut nir_med_buf).filter(|&m| m > MIN_CROSS_SPEC_VAL)?;
    let med_r = median_f64(&mut r_med_buf).filter(|&m| m > MIN_CROSS_SPEC_VAL)?;

    let mut skin_rho: Vec<f64> = skin_nir
        .iter()
        .zip(skin_r.iter())
        .map(|(&n, &r)| (n / med_nir) / (r / med_r))
        .filter(|v| v.is_finite())
        .collect();
    if skin_rho.len() < MIN_CROSS_SPEC_SKIN {
        return None;
    }
    skin_rho.sort_by(f64::total_cmp);
    let p25 = quantile_sorted_f64(&skin_rho, 0.25)?;
    let p75 = quantile_sorted_f64(&skin_rho, 0.75)?;
    let rho_rel_skin_iqr = (p75 - p25).max(0.0) as f32;

    let mut brow_rho = Vec::with_capacity(BROW_IDS.len());
    for &bid in &BROW_IDS {
        let (rx, ry) = rgb_mesh[usize::from(bid)];
        let Some((ix, iy)) = resolve_single_vertex_ir(ir_sampling, bid) else {
            continue;
        };
        let Some(r_val) =
            sample_rgb_red_mean_3x3(rgb.data, rw, rh, rgb_lut, f64::from(rx), f64::from(ry))
        else {
            continue;
        };
        let Some(n_val) = sample_active_mean_3x3(radiometry, ir_w, ir_h, ix, iy) else {
            continue;
        };
        let rho = (n_val / med_nir) / (r_val / med_r);
        if rho.is_finite() {
            brow_rho.push(rho);
        }
    }
    let rho_rel_brow_contrast = if brow_rho.len() >= MIN_CROSS_SPEC_BROW {
        median_f64(&mut brow_rho).map(|m| (m - 1.0) as f32)
    } else {
        None
    };

    Some(CrossSpectralMaterialMetrics {
        rho_rel_skin_iqr: Some(rho_rel_skin_iqr),
        rho_rel_brow_contrast,
        valid_skin_samples: skin_rho.len(),
        valid_brow_samples: brow_rho.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pnp::{CameraIntrinsics, OfiqHeadPoseQuality};
    use crate::radiometry::{CodeRange, ExposureNormSource, InverseCrfModel, RadiometricQuality};

    const OFIQ_LEFT_EYE: [u16; 16] = [
        33, 7, 163, 144, 145, 153, 154, 155, 133, 173, 157, 158, 159, 160, 161, 246,
    ];
    const OFIQ_RIGHT_EYE: [u16; 16] = [
        362, 382, 381, 380, 374, 373, 390, 249, 263, 466, 388, 387, 386, 385, 384, 398,
    ];
    const OFIQ_INNER_LIP: [u16; 20] = [
        78, 95, 88, 178, 87, 14, 317, 402, 318, 324, 308, 415, 310, 311, 312, 13, 82, 81, 80, 191,
    ];

    const W: u32 = 640;
    const H: u32 = 480;

    fn test_intrinsics() -> CameraIntrinsics {
        CameraIntrinsics {
            fx: 576.0,
            fy: 576.0,
            cx: 320.0,
            cy: 240.0,
        }
    }

    fn make_pose(yaw_deg: f32, pitch_deg: f32, roll_deg: f32, t: [f32; 3]) -> Pose3D {
        Pose3D {
            yaw_deg,
            pitch_deg,
            roll_deg,
            translation_cm: t,
            reproj_rms_px: 0.2,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 95,
                pitch_q: 95,
                roll_q: 95,
            },
            arcface_pose_utility: 0.95,
        }
    }

    fn project_cm(intr: &CameraIntrinsics, xc: [f64; 3]) -> (f32, f32) {
        let u = intr.fx * (xc[0] / xc[2]) + intr.cx;
        let v = intr.fy * (xc[1] / xc[2]) + intr.cy;
        (u as f32, v as f32)
    }

    fn build_mesh_and_radiometry(
        pose: &Pose3D,
        ambient_val: f32,
        noise_sigma_delta_l: f32,
        pixel_fn: impl Fn(&CanonicalSkinVertex, [f64; 3], [f64; 3], (f32, f32)) -> f64,
    ) -> (Vec<(f32, f32)>, LinearLockInResult) {
        let intr = test_intrinsics();
        let len = (W as usize) * (H as usize);
        let mut lit = vec![0.0_f32; len];
        let mut active = vec![0.0_f32; len];
        let mut ambient = vec![ambient_val; len];
        let mut valid = vec![0u8; len];
        let mut mesh = vec![(320.0_f32, 240.0_f32); 468];

        // Canonical eye corners for dynamic eye-union box computation.
        let eye_pts: [(usize, [f64; 3]); 4] = [
            (33, [-4.445859, -2.663991, -3.173422]),
            (133, [-1.856432, -2.585245, -3.757904]),
            (362, [1.856432, -2.585245, -3.757904]),
            (263, [4.445859, -2.663991, -3.173422]),
        ];
        for (id, pw) in eye_pts {
            let xc = pose.transform_point_cm(pw).expect("valid eye point");
            mesh[id] = project_cm(&intr, xc);
        }

        // Pass 1: paint exact center pixel for every vertex so close nasal
        // vertices never overwrite one another's center radiance.
        for v in &PHOTOMETRY_SKIN_MESH {
            let xc = pose.transform_point_cm(v.pos_w).expect("valid point");
            let nc = pose.rotate_normal(v.n_w).expect("valid normal");
            let (u, py) = project_cm(&intr, xc);
            mesh[usize::from(v.id)] = (u, py);
            let y = pixel_fn(v, xc, nc, (u, py));
            let ui = u.round() as i32;
            let vi = py.round() as i32;
            if ui >= 0 && vi >= 0 && ui < W as i32 && vi < H as i32 {
                let idx = (vi as usize) * (W as usize) + (ui as usize);
                active[idx] = y as f32;
                ambient[idx] = ambient_val;
                lit[idx] = (y as f32 + ambient_val).max(0.0);
                valid[idx] = 1;
            }
        }
        // Pass 2: fill unset 3x3 ring pixels with each vertex's own radiance.
        for v in &PHOTOMETRY_SKIN_MESH {
            let xc = pose.transform_point_cm(v.pos_w).expect("valid point");
            let nc = pose.rotate_normal(v.n_w).expect("valid normal");
            let (u, py) = mesh[usize::from(v.id)];
            let y = pixel_fn(v, xc, nc, (u, py));
            let ui = u.round() as i32;
            let vi = py.round() as i32;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let xx = ui + dx;
                    let yy = vi + dy;
                    if xx >= 0 && yy >= 0 && xx < W as i32 && yy < H as i32 {
                        let idx = (yy as usize) * (W as usize) + (xx as usize);
                        if valid[idx] == 0 {
                            active[idx] = y as f32;
                            ambient[idx] = ambient_val;
                            lit[idx] = (y as f32 + ambient_val).max(0.0);
                            valid[idx] = 1;
                        }
                    }
                }
            }
        }

        let rad = LinearLockInResult {
            width: W,
            height: H,
            lit_ref_linear: lit,
            active_delta_l: active,
            ambient_l: ambient,
            valid_mask: valid,
            anchor_idx: Some(0),
            quality: RadiometricQuality {
                kernel: None,
                exposure_norm_source: ExposureNormSource::Uncompensated,
                n_lit: 2,
                n_dark: 1,
                valid_face_frac: 1.0,
                skin_saturated_frac: 0.0,
                grey16_zero_shift_clamp: false,
                active_median: 0.25,
                ambient_median: ambient_val,
                active_to_ambient_eta: if ambient_val > 0.0 {
                    0.25 / ambient_val
                } else {
                    10.0
                },
                noise_sigma_delta_l,
                noise_sigma_frame: noise_sigma_delta_l / std::f32::consts::SQRT_2,
                emva_snr_est: 50.0,
                strobe_cov_slope: 0.9,
                negative_active_frac: 0.0,
                emissive_display_anomaly: false,
                abstain_reason: None,
            },
        };
        (mesh, rad)
    }

    fn luces_radiance(phi: f64, led_xy: [f64; 2], xc: [f64; 3], nc: [f64; 3]) -> f64 {
        let lx = led_xy[0] - xc[0];
        let ly = led_xy[1] - xc[1];
        let lz = -xc[2];
        let d2 = lx * lx + ly * ly + lz * lz;
        let d = d2.sqrt();
        let dot = nc[0] * lx + nc[1] * ly + nc[2] * lz;
        (phi * dot / (d2 * d)).max(0.0)
    }

    fn next_gaussian(state: &mut u64) -> f64 {
        // Deterministic Box-Muller over xorshift64 (no external RNG crate).
        let mut next_u = || {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            ((x >> 11) as f64 + 0.5) / ((1u64 << 53) as f64)
        };
        let u1 = next_u().max(1e-12);
        let u2 = next_u();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    #[test]
    fn skin_manifold_invariants_exclude_chin_beard_eyes_and_brows() {
        assert_eq!(PHOTOMETRY_SKIN_MESH.len(), 82);

        let mut ids = std::collections::BTreeSet::new();
        let mut fh = 0usize;
        let mut nb = 0usize;
        let mut ns_l = 0usize;
        let mut ns_r = 0usize;
        let mut ch_l = 0usize;
        let mut ch_r = 0usize;

        for v in &PHOTOMETRY_SKIN_MESH {
            assert!(v.id < 468, "vertex {} out of 0..468", v.id);
            assert!(ids.insert(v.id), "duplicate vertex id {}", v.id);
            assert!(
                !OFIQ_LEFT_EYE.contains(&v.id)
                    && !OFIQ_RIGHT_EYE.contains(&v.id)
                    && !OFIQ_INNER_LIP.contains(&v.id)
                    && !BROW_IDS.contains(&v.id),
                "vertex {} overlaps excluded eye/lip/brow set",
                v.id
            );
            let n_norm = (v.n_w[0] * v.n_w[0] + v.n_w[1] * v.n_w[1] + v.n_w[2] * v.n_w[2]).sqrt();
            assert!((n_norm - 1.0).abs() < 1e-6, "non-unit normal on {}", v.id);
            assert!(v.n_w[2] <= -0.25, "silhouette normal on {}", v.id);
            assert!(v.pos_w[1] <= 2.0, "lower-face/chin vertex {}", v.id);

            match v.zone {
                SkinZone::Forehead => {
                    assert!(v.pos_w[1] < -5.20, "forehead vertex {} too low", v.id);
                    fh += 1;
                }
                SkinZone::NoseBridgeAndTip => nb += 1,
                SkinZone::NasalSidewalls => {
                    if v.pos_w[0] < 0.0 {
                        assert!(v.n_w[0] < 0.0);
                        ns_l += 1;
                    } else {
                        assert!(v.n_w[0] > 0.0);
                        ns_r += 1;
                    }
                }
                SkinZone::UpperMalarCheeks => {
                    if v.pos_w[0] < 0.0 {
                        assert!(v.n_w[0] < 0.0);
                        ch_l += 1;
                    } else {
                        assert!(v.n_w[0] > 0.0);
                        ch_r += 1;
                    }
                }
            }

            if v.pos_w[0].abs() >= 1e-6 {
                assert!(
                    PHOTOMETRY_SKIN_MESH.iter().any(|m| {
                        m.zone == v.zone
                            && (m.pos_w[0] + v.pos_w[0]).abs() < 1e-5
                            && (m.pos_w[1] - v.pos_w[1]).abs() < 1e-5
                            && (m.pos_w[2] - v.pos_w[2]).abs() < 1e-5
                            && (m.n_w[0] + v.n_w[0]).abs() < 1e-5
                            && (m.n_w[1] - v.n_w[1]).abs() < 1e-5
                            && (m.n_w[2] - v.n_w[2]).abs() < 1e-5
                    }),
                    "missing bilateral mirror for vertex {}",
                    v.id
                );
            }
        }

        assert_eq!(fh, 14);
        assert_eq!(nb, 30);
        assert_eq!(ns_l, 9);
        assert_eq!(ns_r, 9);
        assert_eq!(ch_l, 10);
        assert_eq!(ch_r, 10);
    }

    #[test]
    fn near_field_coplanar_bezel_solver_is_translation_invariant_with_exact_signs() {
        let led_xy = [3.0_f64, -2.0_f64];
        let phi = 1200.0_f64;
        let poses = [
            make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
            make_pose(0.0, 0.0, 0.0, [-12.0, -6.0, 50.0]),
            make_pose(0.0, 0.0, 0.0, [12.0, 6.0, 50.0]),
            make_pose(0.0, 0.0, 0.0, [-12.0, 6.0, 65.0]),
            make_pose(0.0, 0.0, 0.0, [12.0, -6.0, 65.0]),
            make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 35.0]),
            make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 65.0]),
            make_pose(-15.0, 12.0, 4.0, [0.0, 0.0, 50.0]),
            make_pose(15.0, 12.0, -4.0, [0.0, 0.0, 50.0]),
            make_pose(0.0, -15.0, 0.0, [0.0, 0.0, 50.0]),
        ];
        // Place unmasked vertices on isolated 3x3 tiles outside the real
        // canonical eye-union box while keeping eye-masked vertices inside
        // that box so the default `eye_union_box_ir: None` runtime path runs.
        let intr = test_intrinsics();
        let eye_pts: [(usize, [f64; 3]); 4] = [
            (33, [-4.445859, -2.663991, -3.173422]),
            (133, [-1.856432, -2.585245, -3.757904]),
            (362, [1.856432, -2.585245, -3.757904]),
            (263, [4.445859, -2.663991, -3.173422]),
        ];
        let build_isolated = |pose: &Pose3D,
                              pixel_fn: &dyn Fn([f64; 3], [f64; 3]) -> f64|
         -> (Vec<(f32, f32)>, LinearLockInResult) {
            let len = (W as usize) * (H as usize);
            let mut lit = vec![0.0_f32; len];
            let mut active = vec![0.0_f32; len];
            let ambient = vec![0.1_f32; len];
            let mut valid = vec![0u8; len];
            let mut mesh = vec![(10.0_f32, 10.0_f32); 468];
            let c33 = project_cm(&intr, pose.transform_point_cm(eye_pts[0].1).expect("e33"));
            let c133 = project_cm(&intr, pose.transform_point_cm(eye_pts[1].1).expect("e133"));
            let c362 = project_cm(&intr, pose.transform_point_cm(eye_pts[2].1).expect("e362"));
            let c263 = project_cm(&intr, pose.transform_point_cm(eye_pts[3].1).expect("e263"));
            mesh[33] = c33;
            mesh[133] = c133;
            mesh[362] = c362;
            mesh[263] = c263;
            let eye_box = eye_union_box_from_corners(
                (f64::from(c33.0), f64::from(c33.1)),
                (f64::from(c133.0), f64::from(c133.1)),
                (f64::from(c362.0), f64::from(c362.1)),
                (f64::from(c263.0), f64::from(c263.1)),
            )
            .expect("eye_box");
            let mut tile_idx = 0usize;
            for v in &PHOTOMETRY_SKIN_MESH {
                let xc = pose.transform_point_cm(v.pos_w).expect("valid point");
                let nc = pose.rotate_normal(v.n_w).expect("valid normal");
                let (pu, pv) = project_cm(&intr, xc);
                let in_box = f64::from(pu) >= eye_box[0]
                    && f64::from(pu) <= eye_box[2]
                    && f64::from(pv) >= eye_box[1]
                    && f64::from(pv) <= eye_box[3];
                if in_box {
                    mesh[usize::from(v.id)] = (pu, pv);
                    continue;
                }
                let y = pixel_fn(xc, nc);
                let cx = 20 + (tile_idx % 20) * 16;
                let row_group = tile_idx / 20;
                let cy = if row_group < 2 {
                    20 + row_group * 16
                } else {
                    400 + (row_group - 2) * 16
                };
                tile_idx += 1;
                mesh[usize::from(v.id)] = (cx as f32, cy as f32);
                for dy in -1..=1i32 {
                    for dx in -1..=1i32 {
                        let idx =
                            ((cy as i32 + dy) as usize) * (W as usize) + (cx as i32 + dx) as usize;
                        active[idx] = y as f32;
                        lit[idx] = (y as f32 + 0.1).max(0.0);
                        valid[idx] = 1;
                    }
                }
            }
            let rad = LinearLockInResult {
                width: W,
                height: H,
                lit_ref_linear: lit,
                active_delta_l: active,
                ambient_l: ambient,
                valid_mask: valid,
                anchor_idx: Some(0),
                quality: RadiometricQuality {
                    kernel: None,
                    exposure_norm_source: ExposureNormSource::Uncompensated,
                    n_lit: 2,
                    n_dark: 1,
                    valid_face_frac: 1.0,
                    skin_saturated_frac: 0.0,
                    grey16_zero_shift_clamp: false,
                    active_median: 0.25,
                    ambient_median: 0.1,
                    active_to_ambient_eta: 2.5,
                    noise_sigma_delta_l: 0.0,
                    noise_sigma_frame: 0.0,
                    emva_snr_est: 50.0,
                    strobe_cov_slope: 0.9,
                    negative_active_frac: 0.0,
                    emissive_display_anomaly: false,
                    abstain_reason: None,
                },
            };
            (mesh, rad)
        };
        let cfg = MeshPhotometryConfig::default();

        for (i, pose) in poses.iter().enumerate() {
            let (mesh, rad) = build_isolated(pose, &|xc, nc| luces_radiance(phi, led_xy, xc, nc));
            let out =
                evaluate_mesh_photometry(&rad, pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
            assert_eq!(out.abstain_reason, None, "pose {i} abstained: {out:?}");
            let r2 = out.r2_3d.expect("r2_3d");
            let led = out.led_pos_cm.expect("led_pos_cm");
            assert!(r2 >= 0.999, "pose {i} r2_3d={r2}");
            assert!(led[0] > 0.0, "pose {i} L_x={} must be > 0", led[0]);
            assert!(led[1] < 0.0, "pose {i} L_y={} must be < 0", led[1]);
            let err = f64::from(led[0] - 3.0).hypot(f64::from(led[1] + 2.0));
            assert!(err < 0.35, "pose {i} led={led:?} err={err}");
        }

        // Symmetric dual-LED superposition recovers centroid (0, 0).
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let (mesh, rad) = build_isolated(&pose, &|xc, nc| {
            0.5 * luces_radiance(phi, [-2.5, 0.0], xc, nc)
                + 0.5 * luces_radiance(phi, [2.5, 0.0], xc, nc)
        });
        let out =
            evaluate_mesh_photometry(&rad, &pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
        assert_eq!(out.abstain_reason, None, "dual-led abstained: {out:?}");
        let r2 = out.r2_3d.expect("dual-led r2_3d");
        let led = out.led_pos_cm.expect("dual-led led_pos_cm");
        assert!(r2 > 0.995, "dual-led r2_3d={r2}");
        let err = f64::from(led[0]).hypot(f64::from(led[1]));
        assert!(err < 0.2, "dual-led centroid led={led:?} err={err}");

        // Off-axis close-range (35 cm) and compound yaw=-15/pitch=-15 poses
        // self-occlude one nasal sidewall below min_zone_vertices=4 while
        // keeping the opposite nasal sidewall visible; one-sided bilateral yaw
        // support (ADR-0050) solves all three accurately (< 0.50 cm LED error).
        for unilateral in [
            make_pose(-15.0, -15.0, 0.0, [0.0, 0.0, 50.0]),
            make_pose(0.0, 0.0, 0.0, [-12.0, -6.0, 35.0]),
            make_pose(0.0, 0.0, 0.0, [12.0, 6.0, 35.0]),
        ] {
            let (mesh_ex, rad_ex) =
                build_isolated(&unilateral, &|xc, nc| luces_radiance(phi, led_xy, xc, nc));
            let out_ex = evaluate_mesh_photometry(
                &rad_ex,
                &unilateral,
                IrSamplingSource::IrNativeMesh(&mesh_ex),
                &cfg,
            );
            assert_eq!(
                out_ex.abstain_reason, None,
                "unilateral yaw pose should solve cleanly for {unilateral:?}: {out_ex:?}"
            );
            let led_u = out_ex.led_pos_cm.expect("unilateral led_pos_cm");
            let err_u = (f64::from(led_u[0]) - led_xy[0]).hypot(f64::from(led_u[1]) - led_xy[1]);
            assert!(
                err_u < 0.50,
                "unilateral pose LED error {err_u:.4} >= 0.50 cm for {unilateral:?}"
            );
            assert!(
                out_ex.delta_r2_quad.unwrap_or(-1.0) > 0.25,
                "unilateral pose delta_r2_quad too low: {out_ex:?}"
            );
        }

        // 3-pass refinement keeps worst-case LED localization error < 0.50 cm
        // across the full Gate 2.2 off-axis envelope (led=[4, -3] cm).
        let env_led = [4.0_f64, -3.0_f64];
        let env_phi = 1100.0_f64;
        let mut env_valid = 0usize;
        let mut env_max_err = 0.0_f64;
        for &tx in &[-12.0_f32, 0.0, 12.0] {
            for &ty in &[-6.0_f32, 0.0, 6.0] {
                for &tz in &[35.0_f32, 50.0, 65.0] {
                    for &yaw in &[-15.0_f32, 0.0, 15.0] {
                        for &pitch in &[-15.0_f32, 15.0] {
                            let p = make_pose(yaw, pitch, 0.0, [tx, ty, tz]);
                            let (mesh_e, rad_e) = build_isolated(&p, &|xc, nc| {
                                luces_radiance(env_phi, env_led, xc, nc)
                            });
                            let out_e = evaluate_mesh_photometry(
                                &rad_e,
                                &p,
                                IrSamplingSource::IrNativeMesh(&mesh_e),
                                &cfg,
                            );
                            if out_e.abstain_reason.is_none() {
                                env_valid += 1;
                                let led_e = out_e.led_pos_cm.expect("env led_pos_cm");
                                let err_e = (f64::from(led_e[0]) - env_led[0])
                                    .hypot(f64::from(led_e[1]) - env_led[1]);
                                env_max_err = env_max_err.max(err_e);
                                assert!(
                                    err_e < 0.50,
                                    "t=({tx},{ty},{tz}) ypr=({yaw},{pitch},0) led={led_e:?} err={err_e:.4}"
                                );
                            } else {
                                assert_eq!(
                                    out_e.abstain_reason,
                                    Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
                                );
                            }
                        }
                    }
                }
            }
        }
        assert!(env_valid > 0, "expected valid poses in Gate 2.2 envelope");
        assert!(
            env_max_err < 0.50,
            "3-pass envelope max LED err {env_max_err:.4} cm >= 0.50 cm"
        );
    }

    #[test]
    fn shared_weight_comparison_defeats_tilted_and_curved_glossy_prints() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();

        // Live 3D head.
        let (mesh_live, rad_live) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, xc, nc, _| {
            luces_radiance(1200.0, [3.0, -2.0], xc, nc)
        });
        let live = evaluate_mesh_photometry(
            &rad_live,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_live),
            &cfg,
        );
        assert_eq!(live.abstain_reason, None);
        assert!(live.delta_r2_quad.expect("live delta") > 0.15);
        assert!(live.huber_loss_ratio_quad_over_3d.expect("live huber") > 2.5);
        assert!(live.nasal_err_ratio_2d_over_3d.expect("live nasal") > 2.0);

        // (a) Flat tilted glossy vinyl print (smooth planar linear shading).
        let (mesh_flat, rad_flat) =
            build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, _, _, (u, v)| {
                let un = (f64::from(u) - 320.0) / 100.0;
                let vn = (f64::from(v) - 240.0) / 100.0;
                (0.45 + 0.18 * un - 0.12 * vn).max(0.05)
            });
        let flat = evaluate_mesh_photometry(
            &rad_flat,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_flat),
            &cfg,
        );
        assert_eq!(flat.abstain_reason, None);
        assert!(flat.delta_r2_quad.expect("flat delta") <= 0.02);
        assert!(flat.huber_loss_ratio_quad_over_3d.expect("flat huber") < 1.0);
        assert!(flat.nasal_err_ratio_2d_over_3d.expect("flat nasal") < 1.0);

        // (b) Cylindrically curved glossy print (smooth quadratic shading).
        let (mesh_cyl, rad_cyl) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, _, _, (u, v)| {
            let un = (f64::from(u) - 320.0) / 100.0;
            let vn = (f64::from(v) - 240.0) / 100.0;
            (0.55 - 0.22 * un * un + 0.08 * un - 0.05 * vn * vn).max(0.05)
        });
        let cyl = evaluate_mesh_photometry(
            &rad_cyl,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_cyl),
            &cfg,
        );
        assert_eq!(cyl.abstain_reason, None);
        assert!(cyl.delta_r2_quad.expect("cyl delta") <= 0.02);
        assert!(cyl.huber_loss_ratio_quad_over_3d.expect("cyl huber") < 1.0);
        assert!(cyl.nasal_err_ratio_2d_over_3d.expect("cyl nasal") < 1.0);
    }

    #[test]
    fn chin_cotton_occluder_produces_exact_zero_delta() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();
        let (mesh, mut rad) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, xc, nc, _| {
            luces_radiance(1200.0, [3.0, -2.0], xc, nc)
        });
        let before =
            evaluate_mesh_photometry(&rad, &pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
        assert_eq!(before.abstain_reason, None);

        let le_mid_x = 0.5 * (mesh[33].0 + mesh[133].0);
        let le_mid_y = 0.5 * (mesh[33].1 + mesh[133].1);
        let re_mid_x = 0.5 * (mesh[362].0 + mesh[263].0);
        let re_mid_y = 0.5 * (mesh[362].1 + mesh[263].1);
        let iod = (re_mid_x - le_mid_x).hypot(re_mid_y - le_mid_y);
        let y_cut = (mesh[4].1 + 0.35 * iod).floor() as usize;

        for y in y_cut..(H as usize) {
            let row = y * (W as usize);
            for x in 0..(W as usize) {
                rad.active_delta_l[row + x] = 0.0;
                rad.lit_ref_linear[row + x] = 0.0;
                rad.ambient_l[row + x] = 0.0;
                rad.valid_mask[row + x] = 0;
            }
        }

        let after =
            evaluate_mesh_photometry(&rad, &pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
        assert_eq!(after, before);
    }

    #[test]
    fn fitzpatrick_albedo_scaling_is_algebraically_invariant_and_noise_robust() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();
        let albedos = [0.25_f64, 0.50, 0.75, 1.00];
        let mut baseline: Option<MeshPhotometryMetrics> = None;

        for &a in &albedos {
            let (mesh, rad) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, xc, nc, _| {
                a * luces_radiance(1200.0, [3.0, -2.0], xc, nc)
            });
            let out =
                evaluate_mesh_photometry(&rad, &pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
            assert_eq!(out.abstain_reason, None);
            if let Some(b) = baseline {
                assert!((out.r2_3d.expect("r2") - b.r2_3d.expect("b")).abs() < 1e-5);
                assert!(
                    (out.delta_r2_quad.expect("d") - b.delta_r2_quad.expect("bd")).abs() < 1e-5
                );
                let l0 = out.led_pos_cm.expect("l");
                let bl0 = b.led_pos_cm.expect("bl");
                assert!((l0[0] - bl0[0]).abs() < 1e-5 && (l0[1] - bl0[1]).abs() < 1e-5);
                let h = out.huber_loss_ratio_quad_over_3d.expect("h");
                let bh = b.huber_loss_ratio_quad_over_3d.expect("bh");
                // 3-pass refinement drives the 3D residual down to ~1e-4 * med_y,
                // so f32 mantissa rounding on non-power-of-two albedos (0.75)
                // shifts huber_ratio (~425) by ~2.8e-5 relative (< 1e-4).
                assert!(
                    (h - bh).abs() / bh.abs().max(1.0) < 1e-4,
                    "albedo={a} huber={h} baseline={bh}"
                );
                let n = out.nasal_err_ratio_2d_over_3d.expect("n");
                let bn = b.nasal_err_ratio_2d_over_3d.expect("bn");
                assert!(
                    (n - bn).abs() / bn.abs().max(1.0) < 1e-5,
                    "albedo={a} nasal={n} baseline={bn}"
                );
            } else {
                baseline = Some(out);
            }
        }

        // Realistic shot+read noise across peak=50..200 counts, sigma_read=1.5 counts,
        // comparing live 3D head against tilted flat and curved glossy prints.
        let intr = test_intrinsics();
        let peaks = [50.0_f64, 100.0, 150.0, 200.0];
        let sigma_read = 1.5_f64;
        let render_noisy = |peak_counts: f64,
                            seed: u64,
                            mu_fn: &dyn Fn([f64; 3], [f64; 3], (f32, f32)) -> f64|
         -> (Vec<(f32, f32)>, LinearLockInResult) {
            let mut rng = seed;
            let noise_sigma = (peak_counts + sigma_read * sigma_read).sqrt() / 255.0;
            let len = (W as usize) * (H as usize);
            let mut lit = vec![0.0_f32; len];
            let mut active = vec![0.0_f32; len];
            let ambient = vec![0.05_f32; len];
            let mut valid = vec![0u8; len];
            let mut mesh = vec![(320.0_f32, 240.0_f32); 468];
            for (id, pw) in [
                (33usize, [-4.445859, -2.663991, -3.173422]),
                (133, [-1.856432, -2.585245, -3.757904]),
                (362, [1.856432, -2.585245, -3.757904]),
                (263, [4.445859, -2.663991, -3.173422]),
            ] {
                mesh[id] = project_cm(&intr, pose.transform_point_cm(pw).expect("eye"));
            }
            for v in &PHOTOMETRY_SKIN_MESH {
                let xc = pose.transform_point_cm(v.pos_w).expect("xc");
                let nc = pose.rotate_normal(v.n_w).expect("nc");
                let (u, py) = project_cm(&intr, xc);
                mesh[usize::from(v.id)] = (u, py);
                let mu_counts = mu_fn(xc, nc, (u, py));
                let ui = u.round() as i32;
                let vi = py.round() as i32;
                for dy in -1..=1 {
                    for dx in -1..=1 {
                        let idx = ((vi + dy) as usize) * (W as usize) + ((ui + dx) as usize);
                        let sigma_c = (mu_counts.max(0.0) + sigma_read * sigma_read).sqrt();
                        let noisy = ((mu_counts + sigma_c * next_gaussian(&mut rng)) / 255.0)
                            .clamp(0.0, 1.0);
                        active[idx] = noisy as f32;
                        lit[idx] = (noisy as f32 + 0.05).min(1.0);
                        valid[idx] = 1;
                    }
                }
            }
            let rad = LinearLockInResult {
                width: W,
                height: H,
                lit_ref_linear: lit,
                active_delta_l: active,
                ambient_l: ambient,
                valid_mask: valid,
                anchor_idx: Some(0),
                quality: RadiometricQuality {
                    kernel: None,
                    exposure_norm_source: ExposureNormSource::Uncompensated,
                    n_lit: 2,
                    n_dark: 1,
                    valid_face_frac: 1.0,
                    skin_saturated_frac: 0.0,
                    grey16_zero_shift_clamp: false,
                    active_median: (peak_counts * 0.6 / 255.0) as f32,
                    ambient_median: 0.05,
                    active_to_ambient_eta: 2.0,
                    // Matches the exact per-pixel injected shot+read sigma.
                    noise_sigma_delta_l: noise_sigma as f32,
                    noise_sigma_frame: (noise_sigma / std::f64::consts::SQRT_2) as f32,
                    emva_snr_est: 20.0,
                    strobe_cov_slope: 0.9,
                    negative_active_frac: 0.0,
                    emissive_display_anomaly: false,
                    abstain_reason: None,
                },
            };
            (mesh, rad)
        };

        let max_raw = PHOTOMETRY_SKIN_MESH
            .iter()
            .map(|v| {
                let xc = pose.transform_point_cm(v.pos_w).expect("xc");
                let nc = pose.rotate_normal(v.n_w).expect("nc");
                luces_radiance(1.0, [3.0, -2.0], xc, nc)
            })
            .fold(0.0_f64, f64::max);
        for (p_idx, &peak_counts) in peaks.iter().enumerate() {
            let phi_scaled = (peak_counts / 255.0) / max_raw;
            let scale_f = peak_counts / 200.0;
            let base_seed = 0x9E37_79B9_7F4A_7C15_u64 ^ (p_idx as u64 + 1);

            let (mesh_live, rad_live) = render_noisy(peak_counts, base_seed, &|xc, nc, _| {
                luces_radiance(phi_scaled, [3.0, -2.0], xc, nc) * 255.0
            });
            let live = evaluate_mesh_photometry(
                &rad_live,
                &pose,
                IrSamplingSource::IrNativeMesh(&mesh_live),
                &cfg,
            );
            assert_eq!(live.abstain_reason, None, "peak={peak_counts}: {live:?}");
            assert!(
                live.delta_r2_quad.expect("delta") > 0.15,
                "peak={peak_counts} delta={:?}",
                live.delta_r2_quad
            );
            assert!(
                live.huber_loss_ratio_quad_over_3d.expect("huber") > 1.8,
                "peak={peak_counts} huber={:?}",
                live.huber_loss_ratio_quad_over_3d
            );

            let (mesh_flat, rad_flat) =
                render_noisy(peak_counts, base_seed ^ 0xA5A5, &|_, _, (u, v)| {
                    let un = (f64::from(u) - 320.0) / 100.0;
                    let vn = (f64::from(v) - 240.0) / 100.0;
                    (scale_f * (0.45 + 0.18 * un - 0.12 * vn) * 255.0).max(5.0)
                });
            let flat = evaluate_mesh_photometry(
                &rad_flat,
                &pose,
                IrSamplingSource::IrNativeMesh(&mesh_flat),
                &cfg,
            );
            assert_eq!(flat.abstain_reason, None, "flat peak={peak_counts}");
            assert!(
                flat.delta_r2_quad.expect("flat delta") <= 0.02,
                "flat peak={peak_counts} delta={:?}",
                flat.delta_r2_quad
            );
            assert!(
                flat.huber_loss_ratio_quad_over_3d.expect("flat huber") < 1.0,
                "flat peak={peak_counts} huber={:?}",
                flat.huber_loss_ratio_quad_over_3d
            );

            let (mesh_cyl, rad_cyl) =
                render_noisy(peak_counts, base_seed ^ 0x5A5A, &|_, _, (u, v)| {
                    let un = (f64::from(u) - 320.0) / 100.0;
                    let vn = (f64::from(v) - 240.0) / 100.0;
                    (scale_f * (0.55 - 0.22 * un * un + 0.08 * un - 0.05 * vn * vn) * 255.0)
                        .max(5.0)
                });
            let cyl = evaluate_mesh_photometry(
                &rad_cyl,
                &pose,
                IrSamplingSource::IrNativeMesh(&mesh_cyl),
                &cfg,
            );
            assert_eq!(cyl.abstain_reason, None, "cyl peak={peak_counts}");
            assert!(
                cyl.delta_r2_quad.expect("cyl delta") <= 0.02,
                "cyl peak={peak_counts} delta={:?}",
                cyl.delta_r2_quad
            );
            assert!(
                cyl.huber_loss_ratio_quad_over_3d.expect("cyl huber") < 1.0,
                "cyl peak={peak_counts} huber={:?}",
                cyl.huber_loss_ratio_quad_over_3d
            );
        }
    }

    #[test]
    fn parallax_uncompensated_sampling_abstains_on_nasal_ratio() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();
        let (mesh, rad) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, xc, nc, _| {
            luces_radiance(1200.0, [3.0, -2.0], xc, nc)
        });

        // Uncompensated coplanar sampling skips nasal zones and abstains on nasal ratio.
        let uncomp = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::UncompensatedCoplanarOnly(&mesh),
            &cfg,
        );
        assert!(uncomp.nasal_parallax_uncompensated);
        assert_eq!(uncomp.nasal_err_ratio_2d_over_3d, None);
        assert_eq!(uncomp.nose_bridge_count, 0);
        assert_eq!(uncomp.nasal_left_count, 0);
        assert_eq!(uncomp.nasal_right_count, 0);
        assert_eq!(
            uncomp.abstain_reason,
            Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
        );

        // Border landmarks outside [2..w-2, 2..h-2] must be rejected, never clamped.
        let mut border_mesh = mesh.clone();
        for v in &PHOTOMETRY_SKIN_MESH {
            if v.zone == SkinZone::Forehead {
                border_mesh[usize::from(v.id)] = (320.0, 1.5);
            }
        }
        let border = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&border_mesh),
            &cfg,
        );
        assert_eq!(border.forehead_count, 0);
        assert_eq!(
            border.abstain_reason,
            Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
        );

        // Flat active field sets flat_active_field=true and r2_3d=None.
        let (flat_mesh, flat_rad) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, _, _, _| 0.25);
        let flat = evaluate_mesh_photometry(
            &flat_rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&flat_mesh),
            &cfg,
        );
        assert!(flat.flat_active_field);
        assert_eq!(flat.r2_3d, None);
        assert_eq!(
            flat.abstain_reason,
            Some(MeshPhotometryAbstainReason::FlatActiveField)
        );

        // I3D abstains when ambient_median < I3D_MIN_AMBIENT, and succeeds otherwise.
        let (low_mesh, low_rad) =
            build_mesh_and_radiometry(&pose, I3D_MIN_AMBIENT * 0.5, 0.0, |_, xc, nc, _| {
                luces_radiance(1200.0, [3.0, -2.0], xc, nc)
            });
        let low = evaluate_mesh_photometry(
            &low_rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&low_mesh),
            &cfg,
        );
        assert_eq!(low.abstain_reason, None);
        assert_eq!(low.i3d_corr, None);

        let high =
            evaluate_mesh_photometry(&rad, &pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg);
        assert!(high.i3d_corr.expect("i3d_corr") > 0.99);

        // Specular hotspot (> 2.5 * med_skin_lit) drops the affected vertex.
        let mut spec_rad = rad.clone();
        let tip = mesh[4];
        spec_rad.lit_ref_linear[(tip.1.round() as usize) * (W as usize) + tip.0.round() as usize] =
            5.0;
        let spec = evaluate_mesh_photometry(
            &spec_rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh),
            &cfg,
        );
        assert_eq!(spec.nose_bridge_count, high.nose_bridge_count - 1);

        // HomographyPlusParallax tier compensates nasal protrusion cleanly.
        let eye_mid_l = 0.5 * (mesh[33].0 + mesh[133].0);
        let eye_mid_r = 0.5 * (mesh[362].0 + mesh[263].0);
        let iod = f64::from(eye_mid_r - eye_mid_l);
        let beta = 0.0005_f64;
        let mean_plane_z = PHOTOMETRY_SKIN_MESH
            .iter()
            .filter(|v| matches!(v.zone, SkinZone::Forehead | SkinZone::UpperMalarCheeks))
            .map(|v| pose.transform_point_cm(v.pos_w).expect("xc")[2])
            .sum::<f64>()
            / 34.0;
        let mut shifted_rgb = mesh.clone();
        for v in &PHOTOMETRY_SKIN_MESH {
            let dz = -(pose.transform_point_cm(v.pos_w).expect("xc")[2] - mean_plane_z);
            shifted_rgb[usize::from(v.id)].0 -= (beta * iod * iod * dz) as f32;
        }
        let hp = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &shifted_rgb,
                homography_rgb_to_ir: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
                beta_relief: beta,
                iod_ir_px: iod,
                epipole_unit_ir: [1.0, 0.0],
            },
            &cfg,
        );
        assert_eq!(hp.abstain_reason, None);
        assert!(!hp.nasal_parallax_uncompensated);
        assert!(hp.r2_3d.expect("hp r2") >= 0.999);

        // HomographyPlusParallax with beta_relief == 0.0 acts as uncompensated
        // even without a calibrated epipole or IOD, skipping nasal zones.
        let hp_zero = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &mesh,
                homography_rgb_to_ir: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
                beta_relief: 0.0,
                iod_ir_px: 0.0,
                epipole_unit_ir: [0.0, 0.0],
            },
            &cfg,
        );
        assert!(hp_zero.nasal_parallax_uncompensated);
        assert_eq!(hp_zero.nasal_err_ratio_2d_over_3d, None);
        assert_eq!(hp_zero.nose_bridge_count, 0);
        assert_eq!(hp_zero.nasal_left_count, 0);
        assert_eq!(hp_zero.nasal_right_count, 0);
        assert_eq!(
            hp_zero.abstain_reason,
            Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
        );

        // NgfRefinedVertices succeeds with an explicit eye-union box and fails
        // closed when eye corners and eye_union_box_ir are both absent.
        let ngf_skin_only: Vec<(u16, (f32, f32))> = PHOTOMETRY_SKIN_MESH
            .iter()
            .map(|v| (v.id, mesh[usize::from(v.id)]))
            .collect();
        assert_eq!(
            evaluate_mesh_photometry(
                &rad,
                &pose,
                IrSamplingSource::NgfRefinedVertices(&ngf_skin_only),
                &cfg,
            )
            .abstain_reason,
            Some(MeshPhotometryAbstainReason::InvalidInput)
        );
        let eye_box = eye_union_box_from_corners(
            (f64::from(mesh[33].0), f64::from(mesh[33].1)),
            (f64::from(mesh[133].0), f64::from(mesh[133].1)),
            (f64::from(mesh[362].0), f64::from(mesh[362].1)),
            (f64::from(mesh[263].0), f64::from(mesh[263].1)),
        )
        .expect("eye_box");
        let cfg_box = MeshPhotometryConfig {
            eye_union_box_ir: Some([
                eye_box[0] as f32,
                eye_box[1] as f32,
                eye_box[2] as f32,
                eye_box[3] as f32,
            ]),
            ..cfg
        };
        let ngf_ok = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::NgfRefinedVertices(&ngf_skin_only),
            &cfg_box,
        );
        assert_eq!(ngf_ok.abstain_reason, None);
        assert!(ngf_ok.r2_3d.expect("ngf r2") >= 0.999);

        // Non-finite eye corner with eye_union_box_ir: None fails closed instead
        // of silently disabling eye masking.
        let mut nan_eye_mesh = mesh.clone();
        nan_eye_mesh[33] = (f32::NAN, 200.0);
        assert_eq!(
            evaluate_mesh_photometry(
                &rad,
                &pose,
                IrSamplingSource::IrNativeMesh(&nan_eye_mesh),
                &cfg,
            )
            .abstain_reason,
            Some(MeshPhotometryAbstainReason::InvalidInput)
        );

        // Invalid config values fail closed while preserving uncompensated hint.
        let bad_cfg = MeshPhotometryConfig {
            min_zone_vertices: 0,
            ..cfg
        };
        let bad_out = evaluate_mesh_photometry(
            &rad,
            &pose,
            IrSamplingSource::UncompensatedCoplanarOnly(&mesh),
            &bad_cfg,
        );
        assert!(bad_out.nasal_parallax_uncompensated);
        assert_eq!(
            bad_out.abstain_reason,
            Some(MeshPhotometryAbstainReason::InvalidInput)
        );

        // Baked-in-flash print under ambient NIR: active shading mimics 3D,
        // while ambient cancels the printed albedo so I3D drops sharply below live.
        let len = (W as usize) * (H as usize);
        let mut b_lit = vec![0.0_f32; len];
        let mut b_act = vec![0.0_f32; len];
        let mut b_amb = vec![0.0_f32; len];
        let mut b_val = vec![0u8; len];
        let mut b_mesh = vec![(320.0_f32, 240.0_f32); 468];
        let intr = test_intrinsics();
        for id in [33usize, 133, 362, 263] {
            b_mesh[id] = mesh[id];
        }
        for v in &PHOTOMETRY_SKIN_MESH {
            let xc = pose.transform_point_cm(v.pos_w).expect("xc");
            let nc = pose.rotate_normal(v.n_w).expect("nc");
            let (u, py) = project_cm(&intr, xc);
            b_mesh[usize::from(v.id)] = (u, py);
            let baked_albedo = luces_radiance(1200.0, [3.0, -2.0], xc, nc);
            let flat_active_gain = 1.0 + 0.05 * ((f64::from(u) - 320.0) / 100.0);
            let act_v = (baked_albedo * flat_active_gain) as f32;
            let amb_v = (baked_albedo * 0.5) as f32;
            let ui = u.round() as i32;
            let vi = py.round() as i32;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let idx = ((vi + dy) as usize) * (W as usize) + ((ui + dx) as usize);
                    b_act[idx] = act_v;
                    b_amb[idx] = amb_v;
                    b_lit[idx] = act_v + amb_v;
                    b_val[idx] = 1;
                }
            }
        }
        let mut b_rad = rad.clone();
        b_rad.active_delta_l = b_act;
        b_rad.ambient_l = b_amb;
        b_rad.lit_ref_linear = b_lit;
        b_rad.valid_mask = b_val;
        b_rad.quality.ambient_median = 0.15;
        let baked =
            evaluate_mesh_photometry(&b_rad, &pose, IrSamplingSource::IrNativeMesh(&b_mesh), &cfg);
        assert_eq!(baked.abstain_reason, None);
        assert!(
            baked.i3d_corr.expect("baked i3d").abs() < 0.35,
            "baked i3d_corr={:?}",
            baked.i3d_corr
        );

        // NaN pose and upstream radiometry abstention fail closed.
        let nan_pose = make_pose(f32::NAN, 0.0, 0.0, [0.0, 0.0, 50.0]);
        assert_eq!(
            evaluate_mesh_photometry(&rad, &nan_pose, IrSamplingSource::IrNativeMesh(&mesh), &cfg)
                .abstain_reason,
            Some(MeshPhotometryAbstainReason::InvalidPose)
        );
        let mut abst_rad = rad.clone();
        abst_rad.quality.abstain_reason = Some(PhotometryAbstainReason::ExcessSaturation);
        assert_eq!(
            evaluate_mesh_photometry(
                &abst_rad,
                &pose,
                IrSamplingSource::IrNativeMesh(&mesh),
                &cfg
            )
            .abstain_reason,
            Some(MeshPhotometryAbstainReason::RadiometryAbstained(
                PhotometryAbstainReason::ExcessSaturation
            ))
        );
    }

    #[test]
    fn cross_spectral_rho_rel_cancels_uniform_melanin_and_flags_inkjet_brows() {
        let intr = test_intrinsics();
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let rgb_lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);

        let build_scene = |nir_skin: f32, rgb_skin: f32, nir_brow_mult: f32, rgb_brow_mult: f32| {
            let len = (W as usize) * (H as usize);
            let mut active = vec![0.0_f32; len];
            let mut lit = vec![0.0_f32; len];
            let ambient = vec![0.1_f32; len];
            let mut valid = vec![0u8; len];
            let mut rgb = vec![0u8; len * 3];
            let mut mesh = vec![(320.0_f32, 240.0_f32); 468];
            for (id, pw) in [
                (33usize, [-4.445859, -2.663991, -3.173422]),
                (133, [-1.856432, -2.585245, -3.757904]),
                (362, [1.856432, -2.585245, -3.757904]),
                (263, [4.445859, -2.663991, -3.173422]),
            ] {
                mesh[id] = project_cm(&intr, pose.transform_point_cm(pw).expect("eye"));
            }

            let paint = |active: &mut [f32],
                         lit: &mut [f32],
                         valid: &mut [u8],
                         rgb: &mut [u8],
                         u: f32,
                         v: f32,
                         nir_val: f32,
                         r_u8: u8| {
                let ui = u.round() as i32;
                let vi = v.round() as i32;
                for dy in -1..=1 {
                    for dx in -1..=1 {
                        let idx = ((vi + dy) as usize) * (W as usize) + ((ui + dx) as usize);
                        active[idx] = nir_val;
                        lit[idx] = nir_val + 0.1;
                        valid[idx] = 1;
                        rgb[idx * 3] = r_u8;
                        rgb[idx * 3 + 1] = r_u8;
                        rgb[idx * 3 + 2] = r_u8;
                    }
                }
            };

            for v in &PHOTOMETRY_SKIN_MESH {
                let xc = pose.transform_point_cm(v.pos_w).expect("xc");
                let (u, py) = project_cm(&intr, xc);
                mesh[usize::from(v.id)] = (u, py);
                let r_u8 = (rgb_skin * 255.0).round().clamp(1.0, 255.0) as u8;
                paint(
                    &mut active,
                    &mut lit,
                    &mut valid,
                    &mut rgb,
                    u,
                    py,
                    nir_skin,
                    r_u8,
                );
            }

            // Place eyebrow points strictly separate from skin points.
            for (k, &bid) in BROW_IDS.iter().enumerate() {
                let side = if k < 10 { -1.0_f32 } else { 1.0_f32 };
                let col = (k % 10) as f32;
                let u = 320.0 + side * (22.0 + col * 5.0);
                let py = 185.0;
                mesh[usize::from(bid)] = (u, py);
                let r_u8 = (rgb_skin * rgb_brow_mult * 255.0).round().clamp(1.0, 255.0) as u8;
                paint(
                    &mut active,
                    &mut lit,
                    &mut valid,
                    &mut rgb,
                    u,
                    py,
                    nir_skin * nir_brow_mult,
                    r_u8,
                );
            }

            let rad = LinearLockInResult {
                width: W,
                height: H,
                lit_ref_linear: lit,
                active_delta_l: active,
                ambient_l: ambient,
                valid_mask: valid,
                anchor_idx: Some(0),
                quality: RadiometricQuality {
                    kernel: None,
                    exposure_norm_source: ExposureNormSource::Uncompensated,
                    n_lit: 2,
                    n_dark: 1,
                    valid_face_frac: 1.0,
                    skin_saturated_frac: 0.0,
                    grey16_zero_shift_clamp: false,
                    active_median: nir_skin,
                    ambient_median: 0.1,
                    active_to_ambient_eta: nir_skin / 0.1,
                    noise_sigma_delta_l: 0.0,
                    noise_sigma_frame: 0.0,
                    emva_snr_est: 50.0,
                    strobe_cov_slope: 0.9,
                    negative_active_frac: 0.0,
                    emissive_display_anomaly: false,
                    abstain_reason: None,
                },
            };
            (rad, rgb, mesh)
        };

        // Uniform albedo scaling keeps rho_rel skin IQR and brow contrast invariant.
        let (r_light, rgb_light, m_light) = build_scene(0.80, 0.80, 0.30, 0.30);
        let (r_dark, rgb_dark, m_dark) = build_scene(0.20, 0.40, 0.30, 0.30);
        let view_light = crate::align::RgbView {
            data: &rgb_light,
            width: W,
            height: H,
        };
        let view_dark = crate::align::RgbView {
            data: &rgb_dark,
            width: W,
            height: H,
        };
        let light = evaluate_cross_spectral_material(
            &r_light,
            &pose,
            &view_light,
            &rgb_lut,
            &m_light,
            IrSamplingSource::IrNativeMesh(&m_light),
            None,
        )
        .expect("light");
        let dark = evaluate_cross_spectral_material(
            &r_dark,
            &pose,
            &view_dark,
            &rgb_lut,
            &m_dark,
            IrSamplingSource::IrNativeMesh(&m_dark),
            None,
        )
        .expect("dark");
        assert!(light.rho_rel_skin_iqr.expect("iqr") < 1e-4);
        assert!(
            (light.rho_rel_brow_contrast.expect("b") - dark.rho_rel_brow_contrast.expect("db"))
                .abs()
                < 0.05
        );
        assert!(light.rho_rel_brow_contrast.expect("real brow") < 0.25);

        // HomographyPlusParallax applies epipolar offset and honors beta_relief == 0.0.
        let eye_mid_l = 0.5 * (m_light[33].0 + m_light[133].0);
        let eye_mid_r = 0.5 * (m_light[362].0 + m_light[263].0);
        let iod = f64::from(eye_mid_r - eye_mid_l);
        let beta = 0.0005_f64;
        let mean_plane_z = PHOTOMETRY_SKIN_MESH
            .iter()
            .filter(|v| is_coplanar_zone(v.zone))
            .map(|v| pose.transform_point_cm(v.pos_w).expect("xc")[2])
            .sum::<f64>()
            / 34.0;
        let mut shifted_rgb = m_light.clone();
        for v in &PHOTOMETRY_SKIN_MESH {
            let dz = -(pose.transform_point_cm(v.pos_w).expect("xc")[2] - mean_plane_z);
            shifted_rgb[usize::from(v.id)].0 -= (beta * iod * iod * dz) as f32;
        }
        // Build an RGB buffer aligned with shifted_rgb while IR stays at m_light.
        let mut shifted_rgb_buf = vec![0u8; (W as usize) * (H as usize) * 3];
        let skin_u8 = (0.80_f32 * 255.0).round() as u8;
        for v in &PHOTOMETRY_SKIN_MESH {
            let (u, py) = shifted_rgb[usize::from(v.id)];
            let ui = u.round() as i32;
            let vi = py.round() as i32;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let idx = (((vi + dy) as usize) * (W as usize) + ((ui + dx) as usize)) * 3;
                    shifted_rgb_buf[idx] = skin_u8;
                    shifted_rgb_buf[idx + 1] = skin_u8;
                    shifted_rgb_buf[idx + 2] = skin_u8;
                }
            }
        }
        for &bid in &BROW_IDS {
            let (u, py) = shifted_rgb[usize::from(bid)];
            let ui = u.round() as i32;
            let vi = py.round() as i32;
            let brow_u8 = (0.80_f32 * 0.30 * 255.0).round() as u8;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let idx = (((vi + dy) as usize) * (W as usize) + ((ui + dx) as usize)) * 3;
                    shifted_rgb_buf[idx] = brow_u8;
                    shifted_rgb_buf[idx + 1] = brow_u8;
                    shifted_rgb_buf[idx + 2] = brow_u8;
                }
            }
        }
        let shifted_view = crate::align::RgbView {
            data: &shifted_rgb_buf,
            width: W,
            height: H,
        };
        let hp_cs = evaluate_cross_spectral_material(
            &r_light,
            &pose,
            &shifted_view,
            &rgb_lut,
            &shifted_rgb,
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &shifted_rgb,
                homography_rgb_to_ir: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
                beta_relief: beta,
                iod_ir_px: iod,
                epipole_unit_ir: [1.0, 0.0],
            },
            None,
        )
        .expect("hp cross-spectral");
        assert_eq!(hp_cs.valid_skin_samples, light.valid_skin_samples);
        assert!(hp_cs.rho_rel_skin_iqr.expect("iqr") < 1e-4);

        let hp_zero_cs = evaluate_cross_spectral_material(
            &r_light,
            &pose,
            &view_light,
            &rgb_lut,
            &m_light,
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &m_light,
                homography_rgb_to_ir: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
                beta_relief: 0.0,
                iod_ir_px: 0.0,
                epipole_unit_ir: [0.0, 0.0],
            },
            None,
        )
        .expect("hp zero cross-spectral");
        assert_eq!(hp_zero_cs.valid_skin_samples, 34);

        // Missing eye corners without explicit eye_union_box_ir fails closed.
        let ngf_skin: Vec<(u16, (f32, f32))> = PHOTOMETRY_SKIN_MESH
            .iter()
            .map(|v| (v.id, m_light[usize::from(v.id)]))
            .collect();
        assert_eq!(
            evaluate_cross_spectral_material(
                &r_light,
                &pose,
                &view_light,
                &rgb_lut,
                &m_light,
                IrSamplingSource::NgfRefinedVertices(&ngf_skin),
                None,
            ),
            None
        );

        // NIR-transparent inkjet-printed brows: dark in visible R, bright in 850 nm NIR.
        let (r_ink, rgb_ink, m_ink) = build_scene(0.50, 0.70, 0.95, 0.20);
        let view_ink = crate::align::RgbView {
            data: &rgb_ink,
            width: W,
            height: H,
        };
        let inkjet = evaluate_cross_spectral_material(
            &r_ink,
            &pose,
            &view_ink,
            &rgb_lut,
            &m_ink,
            IrSamplingSource::IrNativeMesh(&m_ink),
            None,
        )
        .expect("inkjet");
        assert!(
            inkjet.rho_rel_brow_contrast.expect("inkjet brow") > 2.5,
            "inkjet={inkjet:?}"
        );
    }

    #[test]
    fn homography_plus_parallax_restores_yaw_corrected_iod_slope() {
        let mut pose = make_pose(30.0, 0.0, 0.0, [0.0, 0.0, 48.0]);
        let iod_ir_px = 60.0_f64;
        let yaw_cos = 30.0_f64.to_radians().cos().max(0.70);
        let iod_ir_3d = iod_ir_px / yaw_cos;
        let target_beta_raw = 0.8_f64; // px per cm of protrusion
        let beta_relief = target_beta_raw / (iod_ir_3d * iod_ir_3d);

        let mut rgb_mesh = vec![(0.0_f32, 0.0_f32); MESH_MIN_LANDMARKS];
        for v in &PHOTOMETRY_SKIN_MESH {
            rgb_mesh[usize::from(v.id)] = (200.0, 200.0);
        }
        let id_h = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
        let (coords, uncomp) = resolve_skin_ir_coords(
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &rgb_mesh,
                homography_rgb_to_ir: id_h,
                beta_relief,
                iod_ir_px,
                epipole_unit_ir: [1.0, 0.0],
            },
            &pose,
        )
        .expect("resolved yawed HomographyPlusParallax");
        assert!(!uncomp);

        let mut z_sum = 0.0_f64;
        let mut z_cnt = 0usize;
        for v in &PHOTOMETRY_SKIN_MESH {
            if is_coplanar_zone(v.zone) {
                z_sum += pose.transform_point_cm(v.pos_w).expect("pt")[2];
                z_cnt += 1;
            }
        }
        let mean_plane_z = z_sum / z_cnt as f64;
        let mut checked = 0usize;
        for (c, v) in coords.iter().zip(PHOTOMETRY_SKIN_MESH.iter()) {
            let (u, _) = c.expect("vertex coord");
            let dz = -(pose.transform_point_cm(v.pos_w).expect("pt")[2] - mean_plane_z);
            if dz.abs() > 0.5 {
                let recovered_slope = (u - 200.0) / dz;
                assert!(
                    (recovered_slope - target_beta_raw).abs() < 1e-9,
                    "yaw=30deg parallax slope mismatch: got {recovered_slope}, expected {target_beta_raw}"
                );
                checked += 1;
            }
        }
        assert!(checked > 0);

        // Sanity-check frontal pose (yaw = 0) recovers the exact same slope too.
        pose.yaw_deg = 0.0;
        let beta_relief_0 = target_beta_raw / (iod_ir_px * iod_ir_px);
        let (coords0, _) = resolve_skin_ir_coords(
            IrSamplingSource::HomographyPlusParallax {
                rgb_mesh: &rgb_mesh,
                homography_rgb_to_ir: id_h,
                beta_relief: beta_relief_0,
                iod_ir_px,
                epipole_unit_ir: [1.0, 0.0],
            },
            &pose,
        )
        .expect("resolved frontal HomographyPlusParallax");
        let (u0, _) = coords0[PHOTOMETRY_SKIN_MESH
            .iter()
            .position(|v| !is_coplanar_zone(v.zone))
            .expect("nasal vertex")]
        .expect("nasal coord");
        assert!((u0 - 200.0).abs() > 0.1);
    }

    #[test]
    fn bilateral_both_sides_occluded_still_fails_closed() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();
        let (mesh, rad) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |_, xc, nc, _| {
            luces_radiance(1200.0, [3.0, -2.0], xc, nc)
        });
        // Zero out BOTH nasal sidewalls via valid_mask = 0 -> must fail closed.
        let mut no_nasal_rad = rad.clone();
        for v in &PHOTOMETRY_SKIN_MESH {
            if v.zone == SkinZone::NasalSidewalls {
                let (u, py) = mesh[usize::from(v.id)];
                let cx = u.round() as usize;
                let cy = py.round() as usize;
                for dy in 0..3usize {
                    for dx in 0..3usize {
                        let idx = (cy + dy - 1) * (rad.width as usize) + (cx + dx - 1);
                        no_nasal_rad.valid_mask[idx] = 0;
                    }
                }
            }
        }
        let out_n = evaluate_mesh_photometry(
            &no_nasal_rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh),
            &cfg,
        );
        assert_eq!(
            out_n.abstain_reason,
            Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
        );

        // Zero out BOTH cheek halves -> must fail closed.
        let mut no_cheek_rad = rad;
        for v in &PHOTOMETRY_SKIN_MESH {
            if v.zone == SkinZone::UpperMalarCheeks {
                let (u, py) = mesh[usize::from(v.id)];
                let cx = u.round() as usize;
                let cy = py.round() as usize;
                for dy in 0..3usize {
                    for dx in 0..3usize {
                        let idx = (cy + dy - 1) * (no_cheek_rad.width as usize) + (cx + dx - 1);
                        no_cheek_rad.valid_mask[idx] = 0;
                    }
                }
            }
        }
        let out_c = evaluate_mesh_photometry(
            &no_cheek_rad,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh),
            &cfg,
        );
        assert_eq!(
            out_c.abstain_reason,
            Some(MeshPhotometryAbstainReason::InsufficientValidSupport)
        );
    }

    #[test]
    fn forehead_bangs_guard_recovers_live_keeps_flat_spoof_denied_and_runs_i3d_corr() {
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
        let cfg = MeshPhotometryConfig::default();

        // 1. Live 3D face with dark hair bangs covering in-frame forehead (0.35x albedo)
        //    and non-zero ambient so compute_i3d_corr is exercised on the 3-zone solve.
        let (mesh_live, rad_live) = build_mesh_and_radiometry(&pose, 0.25, 0.0, |v, xc, nc, _| {
            let base = luces_radiance(1200.0, [3.0, -2.0], xc, nc);
            if v.zone == SkinZone::Forehead {
                0.35 * base
            } else {
                base
            }
        });
        let out_live = evaluate_mesh_photometry(
            &rad_live,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_live),
            &cfg,
        );
        assert_eq!(out_live.abstain_reason, None);
        assert!(out_live.forehead_occluded_dropped);
        assert_eq!(out_live.forehead_count, 14);
        assert!(out_live.valid_vertices >= MIN_MIDFACE_TOTAL_VERTICES);
        assert!(out_live.r2_3d.unwrap_or(0.0) > 0.99);
        assert!(!is_photometry_flat_spoof(&out_live));
        assert!(
            out_live.i3d_corr.is_some(),
            "compute_i3d_corr must evaluate on valid 3-zone mid-face solve"
        );

        // 1b. Exercise the strict 24..40 retained-vertex 3-zone mid-face regime
        //     where effective_min_total (24) is below config.min_total_vertices (40),
        //     confirming both the support gate and compute_i3d_corr accept it.
        //     Keep all Forehead (dark, dropped by guard), NoseBridgeAndTip, and
        //     only the left-side NasalSidewalls + 12 UpperMalarCheeks (masking out
        //     the right-side mid-face cleanly with no 3x3 splash onto kept vertices)
        //     so retained mid-face vertices stay strictly in 24..40.
        let mut rad_sparse = rad_live.clone();
        let mut kept_ch_l = 0usize;
        let mut kept_final: Vec<(i32, i32)> = Vec::new();
        for v in &PHOTOMETRY_SKIN_MESH {
            let keep = match v.zone {
                SkinZone::Forehead | SkinZone::NoseBridgeAndTip => true,
                SkinZone::NasalSidewalls => v.pos_w[0] < 0.0,
                SkinZone::UpperMalarCheeks => {
                    if v.pos_w[0] < 0.0 {
                        kept_ch_l += 1;
                        kept_ch_l <= 12
                    } else {
                        false
                    }
                }
            };
            if keep {
                let (ux, uy) = mesh_live[usize::from(v.id)];
                kept_final.push((ux.round() as i32, uy.round() as i32));
            }
        }
        rad_sparse.valid_mask.fill(0);
        for (ui, vi) in kept_final {
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let xx = ui + dx;
                    let yy = vi + dy;
                    if xx >= 0
                        && yy >= 0
                        && (xx as u32) < rad_sparse.width
                        && (yy as u32) < rad_sparse.height
                    {
                        let idx = yy as usize * rad_sparse.width as usize + xx as usize;
                        rad_sparse.valid_mask[idx] = rad_live.valid_mask[idx];
                    }
                }
            }
        }
        let out_sparse = evaluate_mesh_photometry(
            &rad_sparse,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_live),
            &cfg,
        );
        assert_eq!(out_sparse.abstain_reason, None);
        assert!(out_sparse.forehead_occluded_dropped);
        assert!(
            out_sparse.valid_vertices >= MIN_MIDFACE_TOTAL_VERTICES
                && out_sparse.valid_vertices < cfg.min_total_vertices,
            "expected retained mid-face support in 24..40, got {}",
            out_sparse.valid_vertices
        );
        assert!(out_sparse.r2_3d.unwrap_or(0.0) > 0.99);
        assert!(!is_photometry_flat_spoof(&out_sparse));
        assert!(
            out_sparse.i3d_corr.is_some(),
            "compute_i3d_corr must evaluate in the 24..39 retained-vertex 3-zone regime"
        );

        // 2. Flat 2D print with a dark printed forehead (triggers forehead guard
        //    to 3-zone mid-face) must STILL be strongly rejected as flat spoof.
        let (mesh_spoof, rad_spoof) = build_mesh_and_radiometry(&pose, 0.1, 0.0, |v, _, _, _| {
            let plane_pt = [v.pos_w[0], v.pos_w[1], 50.0];
            let base = luces_radiance(1200.0, [3.0, -2.0], plane_pt, [0.0, 0.0, -1.0]);
            if v.zone == SkinZone::Forehead {
                0.35 * base
            } else {
                base
            }
        });
        let out_spoof = evaluate_mesh_photometry(
            &rad_spoof,
            &pose,
            IrSamplingSource::IrNativeMesh(&mesh_spoof),
            &cfg,
        );
        assert_eq!(out_spoof.abstain_reason, None);
        assert!(out_spoof.forehead_occluded_dropped);
        assert!(
            is_photometry_flat_spoof(&out_spoof),
            "dark-forehead flat print must still trigger Track 2.2 deny: {out_spoof:?}"
        );
    }

    #[test]
    fn is_photometry_flat_spoof_requires_joint_agreement_and_fails_safe() {
        let mut m = MeshPhotometryMetrics::abstained(
            MeshPhotometryAbstainReason::InsufficientValidSupport,
            false,
        );
        m.delta_r2_quad = Some(-1.0);
        m.huber_loss_ratio_quad_over_3d = Some(0.1);
        assert!(
            !is_photometry_flat_spoof(&m),
            "abstained metrics must never deny"
        );

        m.abstain_reason = None;
        assert!(is_photometry_flat_spoof(&m), "joint breach must deny");

        // Single-metric breaches must NOT deny (Huber protects bangs/glare live faces).
        m.huber_loss_ratio_quad_over_3d = Some(0.45);
        assert!(!is_photometry_flat_spoof(&m));

        m.delta_r2_quad = Some(-0.40);
        m.huber_loss_ratio_quad_over_3d = Some(0.20);
        assert!(!is_photometry_flat_spoof(&m));

        // Exact threshold boundaries do not trigger strict `<`.
        m.delta_r2_quad = Some(TRACK22_DENY_MAX_DELTA_R2_QUAD);
        m.huber_loss_ratio_quad_over_3d = Some(0.20);
        assert!(!is_photometry_flat_spoof(&m));

        m.delta_r2_quad = Some(-0.80);
        m.huber_loss_ratio_quad_over_3d = Some(TRACK22_DENY_MAX_HUBER_RATIO);
        assert!(!is_photometry_flat_spoof(&m));

        // Non-finite inputs fail safe (false).
        m.delta_r2_quad = Some(f32::NAN);
        m.huber_loss_ratio_quad_over_3d = Some(0.10);
        assert!(!is_photometry_flat_spoof(&m));
        m.delta_r2_quad = Some(-1.0);
        m.huber_loss_ratio_quad_over_3d = Some(f32::NEG_INFINITY);
        assert!(!is_photometry_flat_spoof(&m));
    }
}
