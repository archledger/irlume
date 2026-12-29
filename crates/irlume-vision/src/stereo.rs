// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! RGB+IR small-baseline projective stereo, scale/roll-equalized NGF epipolar
//! matching, and co-planar `T_z = 0` self-calibration.
//!
//! # Canonical 3D Model Provenance
//!
//! [`RIGID_STEREO_VERTICES`] embeds 246 rigid interior facial vertices
//! (`0..468`, excluding iris tail `468..478`, eyelids, lips/jaw/chin `Y_w > 2.2`,
//! hairline `Y_w < -8.6`, and outer silhouette `|X_w| > 6.4` or `n_z > -0.22`):
//! 173 reference-plane vertices (`Z_w >= -5.5` cm) and 73 protruding nasal
//! vertices (`Z_w < -5.5` cm), derived from Google MediaPipe
//! (`google-ai-edge/mediapipe`):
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
//! scene; nose tip `v[4]` sits at `Z_w = -7.586580` cm). Stereo extrinsics use
//! `X_IR = R * X_RGB + t`.
//!
//! All algorithms are pure CPU-only `f64`/`f32` arithmetic (zero `unsafe`, zero
//! RNG, zero new crates).

use crate::align::Affine2;
use crate::pnp::{CameraIntrinsics, Pose3D};

/// Number of curated rigid interior vertices in [`RIGID_STEREO_VERTICES`].
pub const RIGID_STEREO_VERTEX_COUNT: usize = 246;

/// One canonical rigid interior vertex for RGB+IR projective stereo.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RigidStereoVertex {
    /// MediaPipe landmark index strictly in `0..468`.
    pub id: u16,
    /// 3D canonical position `[X_w, Y_w, Z_w]` in centimeters.
    pub pos_w_cm: [f64; 3],
    /// `true` for the 173 reference-plane vertices (`Z_w >= -5.5` cm);
    /// `false` for the 73 protruding nasal vertices (`Z_w < -5.5` cm).
    pub is_reference_plane: bool,
}

/// Curated 246-vertex rigid interior facial manifold from Google MediaPipe
/// `canonical_face_model.obj` (Apache-2.0): 173 reference-plane vertices and
/// 73 protruding nasal vertices.
pub const RIGID_STEREO_VERTICES: [RigidStereoVertex; RIGID_STEREO_VERTEX_COUNT] = [
    RigidStereoVertex {
        id: 1,
        pos_w_cm: [0.000000, 1.126865, -7.475604],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 2,
        pos_w_cm: [0.000000, 2.089024, -6.058267],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 3,
        pos_w_cm: [-0.463928, -0.955357, -6.633583],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 4,
        pos_w_cm: [0.000000, 0.463170, -7.586580],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 5,
        pos_w_cm: [0.000000, -0.365669, -7.242870],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 6,
        pos_w_cm: [0.000000, -2.473255, -5.788627],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 8,
        pos_w_cm: [0.000000, -4.019042, -5.284764],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 9,
        pos_w_cm: [0.000000, -4.885979, -5.385258],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 10,
        pos_w_cm: [0.000000, -8.261778, -4.481535],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 19,
        pos_w_cm: [0.000000, 1.501095, -7.112196],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 20,
        pos_w_cm: [-0.416106, 1.466449, -6.447657],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 22,
        pos_w_cm: [-2.628639, -2.035898, -3.848121],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 23,
        pos_w_cm: [-3.198363, -1.985815, -3.796952],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 24,
        pos_w_cm: [-3.775151, -2.039402, -3.646194],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 25,
        pos_w_cm: [-4.465819, -2.422950, -3.155168],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 26,
        pos_w_cm: [-2.164289, -2.189867, -3.851822],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 27,
        pos_w_cm: [-3.208229, -3.223926, -4.115822],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 28,
        pos_w_cm: [-2.673803, -3.205337, -4.092203],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 29,
        pos_w_cm: [-3.745193, -3.165286, -3.972409],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 30,
        pos_w_cm: [-4.161018, -3.059069, -3.719554],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 31,
        pos_w_cm: [-5.062006, -1.934418, -2.776093],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 33,
        pos_w_cm: [-4.445859, -2.663991, -3.173422],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 35,
        pos_w_cm: [-5.799793, -2.349546, -2.204059],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 36,
        pos_w_cm: [-2.844939, 0.720868, -4.433130],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 44,
        pos_w_cm: [-0.427049, 1.094134, -7.360529],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 45,
        pos_w_cm: [-0.496396, 0.475659, -7.440358],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 46,
        pos_w_cm: [-5.253307, -3.881582, -3.363159],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 47,
        pos_w_cm: [-1.718698, -0.974609, -4.558359],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 48,
        pos_w_cm: [-1.608635, 0.942516, -5.814193],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 49,
        pos_w_cm: [-1.651267, 0.610868, -5.581319],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 50,
        pos_w_cm: [-4.765501, 0.701554, -3.534632],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 51,
        pos_w_cm: [-0.478306, -0.295766, -7.101013],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 52,
        pos_w_cm: [-3.734964, -4.508230, -4.550454],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 53,
        pos_w_cm: [-4.588603, -4.302037, -4.048484],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 54,
        pos_w_cm: [-6.279331, -6.615427, -1.425850],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 55,
        pos_w_cm: [-1.220941, -4.142165, -5.106035],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 56,
        pos_w_cm: [-2.193489, -3.100317, -4.000575],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 59,
        pos_w_cm: [-1.193824, 1.306795, -5.737747],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 60,
        pos_w_cm: [-0.729766, 1.593712, -5.833208],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 63,
        pos_w_cm: [-4.985894, -4.802461, -3.751977],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 64,
        pos_w_cm: [-1.592294, 1.257709, -5.456949],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 65,
        pos_w_cm: [-2.644548, -4.524654, -4.921559],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 66,
        pos_w_cm: [-2.760292, -5.100971, -5.015990],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 67,
        pos_w_cm: [-3.523964, -8.005976, -3.729163],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 68,
        pos_w_cm: [-5.599763, -5.715470, -2.724259],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 69,
        pos_w_cm: [-3.063932, -6.566144, -4.529981],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 70,
        pos_w_cm: [-5.720968, -4.254584, -2.830852],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 71,
        pos_w_cm: [-6.374393, -4.785590, -1.591691],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 75,
        pos_w_cm: [-1.043625, 1.464973, -5.662455],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 79,
        pos_w_cm: [-0.946874, 1.035249, -6.512274],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 94,
        pos_w_cm: [0.000000, 1.724003, -6.601390],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 97,
        pos_w_cm: [-0.597442, 2.013686, -5.866456],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 98,
        pos_w_cm: [-1.405627, 1.714196, -5.241087],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 99,
        pos_w_cm: [-0.662449, 1.819321, -5.863759],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 100,
        pos_w_cm: [-2.342340, -0.572222, -4.294303],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 101,
        pos_w_cm: [-3.327324, -0.104863, -4.113860],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 103,
        pos_w_cm: [-5.133204, -7.485602, -2.660442],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 104,
        pos_w_cm: [-4.538641, -6.319907, -3.683424],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 105,
        pos_w_cm: [-3.986562, -5.109487, -4.466315],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 107,
        pos_w_cm: [-1.395634, -5.011963, -5.316032],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 108,
        pos_w_cm: [-1.619500, -6.599217, -4.921106],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 109,
        pos_w_cm: [-1.891399, -8.236377, -4.274997],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 110,
        pos_w_cm: [-4.195832, -2.235205, -3.375099],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 111,
        pos_w_cm: [-5.733342, -1.411738, -2.431726],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 112,
        pos_w_cm: [-1.859887, -2.355757, -3.843181],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 113,
        pos_w_cm: [-4.988612, -3.074654, -3.083858],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 114,
        pos_w_cm: [-1.303263, -1.416453, -4.831091],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 115,
        pos_w_cm: [-1.305757, 0.672779, -6.415959],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 117,
        pos_w_cm: [-5.258659, -0.945811, -2.974312],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 118,
        pos_w_cm: [-4.432338, -0.722096, -3.522615],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 119,
        pos_w_cm: [-3.300681, -0.861641, -3.872784],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 120,
        pos_w_cm: [-2.430178, -1.131492, -4.039035],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 121,
        pos_w_cm: [-1.820731, -1.467954, -4.224124],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 122,
        pos_w_cm: [-0.563221, -2.307693, -5.566789],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 123,
        pos_w_cm: [-6.338145, 0.529279, -1.881175],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 124,
        pos_w_cm: [-5.587698, -3.208071, -2.687839],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 125,
        pos_w_cm: [-0.242624, 1.462857, -7.071491],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 126,
        pos_w_cm: [-1.611251, -0.339326, -4.895421],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 128,
        pos_w_cm: [-1.391142, -1.851048, -4.448999],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 129,
        pos_w_cm: [-1.785794, 0.978284, -4.850470],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 130,
        pos_w_cm: [-4.670959, -2.664461, -3.084075],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 131,
        pos_w_cm: [-1.333970, 0.283761, -6.097047],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 133,
        pos_w_cm: [-1.856432, -2.585245, -3.757904],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 134,
        pos_w_cm: [-0.923388, -0.073076, -6.671944],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 141,
        pos_w_cm: [-0.179909, 1.689864, -6.573301],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 142,
        pos_w_cm: [-2.103655, 0.163946, -4.566119],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 147,
        pos_w_cm: [-6.234883, 1.944430, -1.663542],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 151,
        pos_w_cm: [0.000000, -6.545390, -5.027311],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 156,
        pos_w_cm: [-6.130040, -3.399261, -2.038516],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 166,
        pos_w_cm: [-1.222237, 1.182444, -5.952465],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 168,
        pos_w_cm: [0.000000, -3.271027, -5.236015],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 174,
        pos_w_cm: [-0.901447, -1.236992, -5.754256],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 188,
        pos_w_cm: [-0.946709, -1.907628, -5.196779],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 189,
        pos_w_cm: [-1.314173, -3.104912, -4.231404],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 190,
        pos_w_cm: [-1.780000, -2.860000, -3.881555],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 193,
        pos_w_cm: [-0.766444, -3.182131, -4.861453],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 195,
        pos_w_cm: [0.000000, -1.059413, -6.774605],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 196,
        pos_w_cm: [-0.516573, -1.583572, -6.148363],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 197,
        pos_w_cm: [0.000000, -1.728369, -6.316750],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 198,
        pos_w_cm: [-1.246815, -0.230297, -5.681036],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 203,
        pos_w_cm: [-2.311631, 1.566237, -4.590085],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 205,
        pos_w_cm: [-3.832928, 1.537326, -4.137731],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 209,
        pos_w_cm: [-1.542374, 0.136843, -5.201008],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 217,
        pos_w_cm: [-1.255543, -0.802341, -5.307551],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 218,
        pos_w_cm: [-1.126122, 0.933602, -6.538785],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 219,
        pos_w_cm: [-1.443109, 1.142774, -5.905127],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 220,
        pos_w_cm: [-0.923043, 0.529042, -7.003423],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 221,
        pos_w_cm: [-1.755386, -3.529117, -4.327696],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 222,
        pos_w_cm: [-2.632589, -3.713828, -4.364629],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 223,
        pos_w_cm: [-3.388062, -3.721976, -4.309028],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 224,
        pos_w_cm: [-4.075766, -3.675413, -4.076063],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 225,
        pos_w_cm: [-4.622910, -3.474691, -3.646321],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 226,
        pos_w_cm: [-5.171755, -2.535753, -2.670867],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 228,
        pos_w_cm: [-4.706828, -1.651000, -3.109532],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 229,
        pos_w_cm: [-4.071712, -1.476821, -3.476944],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 230,
        pos_w_cm: [-3.269817, -1.470659, -3.731945],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 231,
        pos_w_cm: [-2.527572, -1.617311, -3.865444],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 232,
        pos_w_cm: [-1.970894, -1.858505, -3.961782],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 233,
        pos_w_cm: [-1.579543, -2.097941, -4.084996],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 235,
        pos_w_cm: [-1.397041, 1.340139, -5.630378],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 236,
        pos_w_cm: [-0.884838, -0.658740, -6.233232],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 237,
        pos_w_cm: [-0.767097, 0.968035, -7.077932],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 239,
        pos_w_cm: [-0.748618, 1.067994, -6.798303],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 240,
        pos_w_cm: [-1.236408, 1.585568, -5.480490],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 241,
        pos_w_cm: [-0.387306, 1.409990, -6.957705],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 242,
        pos_w_cm: [-0.319925, 1.607931, -6.508676],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 243,
        pos_w_cm: [-1.639633, -2.556298, -3.863736],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 244,
        pos_w_cm: [-1.255645, -2.467144, -4.203800],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 245,
        pos_w_cm: [-1.031362, -2.382663, -4.615849],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 247,
        pos_w_cm: [-4.530000, -2.910000, -3.339685],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 248,
        pos_w_cm: [0.463928, -0.955357, -6.633583],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 250,
        pos_w_cm: [0.416106, 1.466449, -6.447657],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 252,
        pos_w_cm: [2.628639, -2.035898, -3.848121],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 253,
        pos_w_cm: [3.198363, -1.985815, -3.796952],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 254,
        pos_w_cm: [3.775151, -2.039402, -3.646194],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 255,
        pos_w_cm: [4.465819, -2.422950, -3.155168],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 256,
        pos_w_cm: [2.164289, -2.189867, -3.851822],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 257,
        pos_w_cm: [3.208229, -3.223926, -4.115822],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 258,
        pos_w_cm: [2.673803, -3.205337, -4.092203],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 259,
        pos_w_cm: [3.745193, -3.165286, -3.972409],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 260,
        pos_w_cm: [4.161018, -3.059069, -3.719554],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 261,
        pos_w_cm: [5.062006, -1.934418, -2.776093],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 263,
        pos_w_cm: [4.445859, -2.663991, -3.173422],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 265,
        pos_w_cm: [5.799793, -2.349546, -2.204059],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 266,
        pos_w_cm: [2.844939, 0.720868, -4.433130],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 274,
        pos_w_cm: [0.427049, 1.094134, -7.360529],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 275,
        pos_w_cm: [0.496396, 0.475659, -7.440358],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 276,
        pos_w_cm: [5.253307, -3.881582, -3.363159],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 277,
        pos_w_cm: [1.718698, -0.974609, -4.558359],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 278,
        pos_w_cm: [1.608635, 0.942516, -5.814193],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 279,
        pos_w_cm: [1.651267, 0.610868, -5.581319],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 280,
        pos_w_cm: [4.765501, 0.701554, -3.534632],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 281,
        pos_w_cm: [0.478306, -0.295766, -7.101013],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 282,
        pos_w_cm: [3.734964, -4.508230, -4.550454],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 283,
        pos_w_cm: [4.588603, -4.302037, -4.048484],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 284,
        pos_w_cm: [6.279331, -6.615427, -1.425850],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 285,
        pos_w_cm: [1.220941, -4.142165, -5.106035],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 286,
        pos_w_cm: [2.193489, -3.100317, -4.000575],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 289,
        pos_w_cm: [1.193824, 1.306795, -5.737747],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 290,
        pos_w_cm: [0.729766, 1.593712, -5.833208],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 293,
        pos_w_cm: [4.985894, -4.802461, -3.751977],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 294,
        pos_w_cm: [1.592294, 1.257709, -5.456949],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 295,
        pos_w_cm: [2.644548, -4.524654, -4.921559],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 296,
        pos_w_cm: [2.760292, -5.100971, -5.015990],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 297,
        pos_w_cm: [3.523964, -8.005976, -3.729163],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 298,
        pos_w_cm: [5.599763, -5.715470, -2.724259],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 299,
        pos_w_cm: [3.063932, -6.566144, -4.529981],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 300,
        pos_w_cm: [5.720968, -4.254584, -2.830852],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 301,
        pos_w_cm: [6.374393, -4.785590, -1.591691],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 305,
        pos_w_cm: [1.043625, 1.464973, -5.662455],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 309,
        pos_w_cm: [0.946874, 1.035249, -6.512274],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 326,
        pos_w_cm: [0.597442, 2.013686, -5.866456],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 327,
        pos_w_cm: [1.405627, 1.714196, -5.241087],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 328,
        pos_w_cm: [0.662449, 1.819321, -5.863759],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 329,
        pos_w_cm: [2.342340, -0.572222, -4.294303],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 330,
        pos_w_cm: [3.327324, -0.104863, -4.113860],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 332,
        pos_w_cm: [5.133204, -7.485602, -2.660442],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 333,
        pos_w_cm: [4.538641, -6.319907, -3.683424],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 334,
        pos_w_cm: [3.986562, -5.109487, -4.466315],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 336,
        pos_w_cm: [1.395634, -5.011963, -5.316032],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 337,
        pos_w_cm: [1.619500, -6.599217, -4.921106],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 338,
        pos_w_cm: [1.891399, -8.236377, -4.274997],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 339,
        pos_w_cm: [4.195832, -2.235205, -3.375099],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 340,
        pos_w_cm: [5.733342, -1.411738, -2.431726],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 341,
        pos_w_cm: [1.859887, -2.355757, -3.843181],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 342,
        pos_w_cm: [4.988612, -3.074654, -3.083858],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 343,
        pos_w_cm: [1.303263, -1.416453, -4.831091],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 344,
        pos_w_cm: [1.305757, 0.672779, -6.415959],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 346,
        pos_w_cm: [5.258659, -0.945811, -2.974312],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 347,
        pos_w_cm: [4.432338, -0.722096, -3.522615],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 348,
        pos_w_cm: [3.300681, -0.861641, -3.872784],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 349,
        pos_w_cm: [2.430178, -1.131492, -4.039035],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 350,
        pos_w_cm: [1.820731, -1.467954, -4.224124],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 351,
        pos_w_cm: [0.563221, -2.307693, -5.566789],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 352,
        pos_w_cm: [6.338145, 0.529279, -1.881175],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 353,
        pos_w_cm: [5.587698, -3.208071, -2.687839],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 354,
        pos_w_cm: [0.242624, 1.462857, -7.071491],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 355,
        pos_w_cm: [1.611251, -0.339326, -4.895421],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 357,
        pos_w_cm: [1.391142, -1.851048, -4.448999],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 358,
        pos_w_cm: [1.785794, 0.978284, -4.850470],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 359,
        pos_w_cm: [4.670959, -2.664461, -3.084075],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 360,
        pos_w_cm: [1.333970, 0.283761, -6.097047],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 362,
        pos_w_cm: [1.856432, -2.585245, -3.757904],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 363,
        pos_w_cm: [0.923388, -0.073076, -6.671944],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 370,
        pos_w_cm: [0.179909, 1.689864, -6.573301],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 371,
        pos_w_cm: [2.103655, 0.163946, -4.566119],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 376,
        pos_w_cm: [6.234883, 1.944430, -1.663542],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 383,
        pos_w_cm: [6.130040, -3.399261, -2.038516],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 392,
        pos_w_cm: [1.222237, 1.182444, -5.952465],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 399,
        pos_w_cm: [0.901447, -1.236992, -5.754256],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 412,
        pos_w_cm: [0.946709, -1.907628, -5.196779],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 413,
        pos_w_cm: [1.314173, -3.104912, -4.231404],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 414,
        pos_w_cm: [1.780000, -2.860000, -3.881555],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 417,
        pos_w_cm: [0.766444, -3.182131, -4.861453],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 419,
        pos_w_cm: [0.516573, -1.583572, -6.148363],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 420,
        pos_w_cm: [1.246815, -0.230297, -5.681036],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 423,
        pos_w_cm: [2.311631, 1.566237, -4.590085],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 425,
        pos_w_cm: [3.832928, 1.537326, -4.137731],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 429,
        pos_w_cm: [1.542374, 0.136843, -5.201008],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 437,
        pos_w_cm: [1.255543, -0.802341, -5.307551],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 438,
        pos_w_cm: [1.126122, 0.933602, -6.538785],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 439,
        pos_w_cm: [1.443109, 1.142774, -5.905127],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 440,
        pos_w_cm: [0.923043, 0.529042, -7.003423],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 441,
        pos_w_cm: [1.755386, -3.529117, -4.327696],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 442,
        pos_w_cm: [2.632589, -3.713828, -4.364629],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 443,
        pos_w_cm: [3.388062, -3.721976, -4.309028],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 444,
        pos_w_cm: [4.075766, -3.675413, -4.076063],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 445,
        pos_w_cm: [4.622910, -3.474691, -3.646321],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 446,
        pos_w_cm: [5.171755, -2.535753, -2.670867],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 448,
        pos_w_cm: [4.706828, -1.651000, -3.109532],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 449,
        pos_w_cm: [4.071712, -1.476821, -3.476944],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 450,
        pos_w_cm: [3.269817, -1.470659, -3.731945],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 451,
        pos_w_cm: [2.527572, -1.617311, -3.865444],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 452,
        pos_w_cm: [1.970894, -1.858505, -3.961782],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 453,
        pos_w_cm: [1.579543, -2.097941, -4.084996],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 455,
        pos_w_cm: [1.397041, 1.340139, -5.630378],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 456,
        pos_w_cm: [0.884838, -0.658740, -6.233232],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 457,
        pos_w_cm: [0.767097, 0.968035, -7.077932],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 459,
        pos_w_cm: [0.748618, 1.067994, -6.798303],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 460,
        pos_w_cm: [1.236408, 1.585568, -5.480490],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 461,
        pos_w_cm: [0.387306, 1.409990, -6.957705],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 462,
        pos_w_cm: [0.319925, 1.607931, -6.508676],
        is_reference_plane: false,
    },
    RigidStereoVertex {
        id: 463,
        pos_w_cm: [1.639633, -2.556298, -3.863736],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 464,
        pos_w_cm: [1.255645, -2.467144, -4.203800],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 465,
        pos_w_cm: [1.031362, -2.382663, -4.615849],
        is_reference_plane: true,
    },
    RigidStereoVertex {
        id: 467,
        pos_w_cm: [4.530000, -2.910000, -3.339685],
        is_reference_plane: true,
    },
];

/// One RGB-to-IR stereo correspondence over the rigid interior manifold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StereoMatch {
    /// MediaPipe vertex index strictly in `0..468`, or `None` if anonymous.
    pub vertex_id: Option<u16>,
    /// RGB pixel coordinate `[u, v]`.
    pub rgb_xy: [f64; 2],
    /// IR pixel coordinate `[u', v']`.
    pub ir_xy: [f64; 2],
    /// Canonical protrusion elevation in cm (positive for protruding nose).
    pub canon_relief_cm: f64,
    /// Positive correspondence weight.
    pub weight: f64,
}

/// Oriented epipolar direction specification in IR pixel space.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EpipoleDirection {
    /// Oriented homogeneous IR epipole `[e'_x, e'_y, e'_z]`.
    Homogeneous([f64; 3]),
    /// Constant unit epipolar direction `[u_x, u_y]` (infinity epipole).
    UnitDir([f64; 2]),
}

impl EpipoleDirection {
    /// Evaluate the continuous oriented unit epipolar direction at `ir_xy`.
    #[must_use]
    pub fn unit_dir_at(&self, ir_xy: [f64; 2]) -> Option<[f64; 2]> {
        match *self {
            Self::Homogeneous(e_prime) => oriented_epipole_unit_dir(e_prime, ir_xy),
            Self::UnitDir(dir) => oriented_epipole_unit_dir([dir[0], dir[1], 0.0], ir_xy),
        }
    }
}

/// Parameters for scale/roll-equalized squared-NGF epipolar matching.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NgfMatchConfig {
    /// Half-width of the square NGF patch (default `3` for `7 x 7`).
    pub patch_radius: usize,
    /// Epipolar search half-range as a fraction of IR IOD (default `0.12`).
    pub search_iod_frac: f64,
    /// Minimum squared-NGF peak score (default `0.45`).
    pub min_peak_score: f64,
    /// Minimum peak minus second-lobe local maximum score (default `0.03`).
    pub min_prominence: f64,
    /// Explicit floor on mean `(grad . u_epi)^2` inside patch; `<= 0.0` uses
    /// adaptive `(0.10 * p90_grad_rgb)^2`.
    pub min_epi_grad_energy: f64,
    /// Edge noise parameter fraction of `p90(||grad||)` (default `0.05`).
    pub eta_p90_frac: f64,
    /// Absolute floor on NGF edge parameter `eta` (default `1e-3`).
    pub eta_floor: f64,
}

impl Default for NgfMatchConfig {
    fn default() -> Self {
        Self {
            patch_radius: 3,
            search_iod_frac: 0.12,
            min_peak_score: 0.45,
            min_prominence: 0.03,
            min_epi_grad_energy: 0.0,
            eta_p90_frac: 0.05,
            eta_floor: 1e-3,
        }
    }
}

/// Calibration tier reflecting enrollment depth identifiability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrationTier {
    /// Non-degenerate multi-depth 3D calibration.
    TierBProjective3D,
    /// Constant-depth/planar fallback using the dominant bulk-shift axis.
    TierABaselineAxis,
}

/// Reason why stereo relief evaluation abstained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StereoAbstainReason {
    /// Invalid dimensions, non-finite inputs, or degenerate intrinsics.
    InvalidInput,
    /// Too few valid correspondences for homography or relief estimation.
    InsufficientMatches,
    /// Reference-plane homography estimation failed or was singular.
    HomographyFailed,
    /// Epipole direction was degenerate or non-finite at a match location.
    InvalidEpipole,
    /// Canonical relief variance across matches was too small.
    DegenerateRelief,
    /// Enrolled baseline or relief Z-score is below usable threshold.
    SubThresholdBaseline,
    /// Orthogonal epipolar residual noise exceeded `0.06 * iod_ir_px`.
    HighEpipolarNoise,
    /// Nonlinear fundamental/co-planar optimization failed to converge.
    CalibrationFailed,
    /// Enrollment depth span is planar/degenerate.
    PlanarDegeneracy,
}

/// Output metrics from signed Plane+Parallax 3D facial relief evaluation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StereoReliefMetrics {
    pub match_count: usize,
    pub ref_plane_count: usize,
    pub protruding_count: usize,
    pub homography_rgb_to_ir: Option<[[f64; 3]; 3]>,
    pub sigma_perp_px: Option<f64>,
    /// Signed matched-filter Z-score `S_relief`.
    ///
    /// With pure reference-plane homography weighting (`w_prot = 0.0`), the
    /// linearized null dispersion on flat prints is `std(S_relief) ~ 1.15..1.18`
    /// rather than `1.00`; PR 2B threshold tuning should account for this
    /// leverage factor and pair `S_relief` with `delta_bic_pp`.
    pub s_relief: Option<f64>,
    pub beta_relief: Option<f64>,
    pub beta_raw_px_per_cm: Option<f64>,
    pub sse_planar: Option<f64>,
    pub sse_pp: Option<f64>,
    pub delta_bic_pp: Option<f64>,
    pub relief_r2: Option<f64>,
    pub pp_residual_rms_px: Option<f64>,
    pub nasal_mean_parallax_px: Option<f64>,
    pub nasal_rms_residual_px: Option<f64>,
    pub ref_plane_parallax_rms_px: Option<f64>,
    pub nasal_minus_forehead_px: Option<f64>,
    pub abstain_reason: Option<StereoAbstainReason>,
}

/// One enrollment or probe observation for isotropic bulk stereo scale (`kappa`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BulkScaleObservation {
    pub face_center_rgb_x: f64,
    pub iod_rgb_px: f64,
    pub yaw_deg: Option<f64>,
    pub d_meas_px: f64,
}

/// Fitted isotropic pixel-space bulk stereo scale calibration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BulkScaleCalibration {
    /// Enrollment IOD span `>= 12%`: toe-in offset and scale slope decoupled.
    FullLinear {
        delta0_px: f64,
        kappa: f64,
        alpha_x: f64,
        c_x_rgb: f64,
        residual_mad_px: f64,
    },
    /// Enrollment IOD span `< 12%`: toe-in offset and scale slope coupled.
    SingleDepthAnchor {
        iod_enroll_px: f64,
        d_enroll_px: f64,
        residual_mad_px: f64,
    },
}

/// Evaluation result of [`evaluate_bulk_scale`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BulkScaleEvaluation {
    pub iod_px_3d: f64,
    pub kappa_ratio: Option<f64>,
    pub scale_decoupled: bool,
    pub depth_extrapolated: bool,
}

/// Result of Bartoli-Sturm 7-DOF unit-norm rank-2 fundamental matrix fitting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FundamentalFit {
    pub f: [[f64; 3]; 3],
    pub epipole_ir: [f64; 3],
    pub dlt_sampson_rms_px: f64,
    pub sampson_rms_px: f64,
    pub dlt_kanatani_rek_px: f64,
    pub kanatani_rek_px: f64,
    pub dlt_s7_over_s8: f64,
    pub hessian_cond: f64,
    pub tier: CalibrationTier,
}

/// Result of minimal 5-DOF identifiable co-planar `T_z = 0` extrinsic fitting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CoplanarExtrinsicsFit {
    pub omega_rgb_to_ir: [f64; 3],
    pub r_rgb_to_ir: [[f64; 3]; 3],
    pub theta_b_rad: f64,
    pub t_unit: [f64; 3],
    pub gamma_f: f64,
    pub f: [[f64; 3]; 3],
    pub epipole_ir: [f64; 3],
    pub sampson_rms_px: f64,
    pub kanatani_rek_px: f64,
    pub hessian_cond: f64,
    pub tier: CalibrationTier,
}

/// Result of multi-depth pooled enrollment Torr GRIC model selection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TorrGricResult {
    pub gric_f: f64,
    pub gric_h: f64,
    pub margin_h_minus_f: f64,
    pub prefers_fundamental: bool,
    pub sigma_px: f64,
    pub sample_count: usize,
}

const MESH_MIN_LANDMARKS: usize = 468;
const LEFT_EYE_OUTER: usize = 33;
const LEFT_EYE_INNER: usize = 133;
const RIGHT_EYE_INNER: usize = 362;
const RIGHT_EYE_OUTER: usize = 263;
const MIN_IOD_PX: f64 = 1e-3;
const MIN_EPIPOLE_NORM: f64 = 1e-12;
const MIN_SIGMA_PERP_PX: f64 = 0.15;
const MAX_SIGMA_PERP_IOD_FRAC: f64 = 0.06;
const MIN_ENROLL_BASELINE_S_RELIEF: f64 = 2.0;
const MIN_RELIEF_VAR: f64 = 1e-9;
const MIN_HOMOGRAPHY_DENOM: f64 = 1e-9;
const MIN_HOMOGRAPHY_DET_NORM: f64 = 1e-9;
const PROTRUDING_HOMOGRAPHY_BASE_WEIGHT: f64 = 0.0;
const MIN_REF_PLANE_FOR_WEIGHTED_H: usize = 12;
const MIN_STEREO_MATCHES: usize = 8;
const HOMOG_IRLS_ITERS: usize = 6;
const HUBER_C: f64 = 1.345;
const MAD_TO_SIGMA: f64 = 1.4826;
const JACOBI_TOL: f64 = 1e-14;
const MAX_JACOBI_SWEEPS: usize = 40;
const PIVOT_REL_FLOOR: f64 = 1e-12;
const MIN_DLT_S7_OVER_S8: f64 = 2.2;
const MAX_HESSIAN_COND: f64 = 1e7;
const MIN_BULK_IOD_SPAN_FRAC: f64 = 0.12;
const MIN_BULK_X_SPAN_PX: f64 = 80.0;
const MAX_ANCHOR_EXTRAPOLATION_FRAC: f64 = 0.20;
const YAW_COS_FLOOR: f64 = 0.70;
const MIN_APERTURE_DIR_FRAC: f64 = 0.08;
const NGF_MIN_IOD_IR_PX: f64 = 8.0;
const NGF_MAX_SEARCH_HALF_PX: f64 = 48.0;
const NGF_MAX_SUPERSAMPLE: usize = 7;
const SAMPSON_GRAD_SQ_FLOOR: f64 = 1e-24;
const LM_FD_EPS: f64 = 1e-6;
const PHI_MIN_RAD: f64 = 1e-6;
const PHI_MAX_RAD: f64 = std::f64::consts::FRAC_PI_2 - 1e-6;
const LOG_GAMMA_MIN: f64 = -1.897_119_984_885_881_3; // ln(0.15)
const LOG_GAMMA_MAX: f64 = 1.791_759_469_228_055; // ln(6.0)
const DEFAULT_CANON_REF_PROTRUDING_CUTOFF_CM: f64 = 1.6;
const FOREHEAD_CENTER_MAX_ABS_X_CM: f64 = 2.0;
const FOREHEAD_CENTER_MAX_Y_CM: f64 = -5.0;

fn vertex_by_id(id: u16) -> Option<&'static RigidStereoVertex> {
    RIGID_STEREO_VERTICES
        .binary_search_by_key(&id, |v| v.id)
        .ok()
        .map(|idx| &RIGID_STEREO_VERTICES[idx])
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

fn transpose_3x3(m: &[[f64; 3]; 3]) -> [[f64; 3]; 3] {
    [
        [m[0][0], m[1][0], m[2][0]],
        [m[0][1], m[1][1], m[2][1]],
        [m[0][2], m[1][2], m[2][2]],
    ]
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

fn mul_3x3_vec3(a: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
    [
        a[0][0] * v[0] + a[0][1] * v[1] + a[0][2] * v[2],
        a[1][0] * v[0] + a[1][1] * v[1] + a[1][2] * v[2],
        a[2][0] * v[0] + a[2][1] * v[1] + a[2][2] * v[2],
    ]
}

fn det3_rows(m: &[[f64; 3]; 3]) -> f64 {
    m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
        - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
        + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
}

fn skew3(v: [f64; 3]) -> [[f64; 3]; 3] {
    [[0.0, -v[2], v[1]], [v[2], 0.0, -v[0]], [-v[1], v[0], 0.0]]
}

fn frobenius_3x3(m: &[[f64; 3]; 3]) -> f64 {
    m.iter()
        .flat_map(|r| r.iter())
        .map(|&v| v * v)
        .sum::<f64>()
        .sqrt()
}

fn normalize_frob_3x3(m: &[[f64; 3]; 3]) -> Option<[[f64; 3]; 3]> {
    let n = frobenius_3x3(m);
    if !n.is_finite() || n <= 1e-18 {
        return None;
    }
    let out = [
        [m[0][0] / n, m[0][1] / n, m[0][2] / n],
        [m[1][0] / n, m[1][1] / n, m[1][2] / n],
        [m[2][0] / n, m[2][1] / n, m[2][2] / n],
    ];
    out.iter()
        .flat_map(|r| r.iter())
        .all(|v| v.is_finite())
        .then_some(out)
}

fn rodrigues_exp(omega: [f64; 3]) -> [[f64; 3]; 3] {
    let theta = norm3(omega);
    if theta < 1e-12 {
        return [
            [1.0, -omega[2], omega[1]],
            [omega[2], 1.0, -omega[0]],
            [-omega[1], omega[0], 1.0],
        ];
    }
    let (kx, ky, kz) = (omega[0] / theta, omega[1] / theta, omega[2] / theta);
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

fn rodrigues_log(r: &[[f64; 3]; 3]) -> [f64; 3] {
    let trace = r[0][0] + r[1][1] + r[2][2];
    let cos_theta = ((trace - 1.0) * 0.5).clamp(-1.0, 1.0);
    let theta = cos_theta.acos();
    let vee = [r[2][1] - r[1][2], r[0][2] - r[2][0], r[1][0] - r[0][1]];
    if theta < 1e-8 {
        return [0.5 * vee[0], 0.5 * vee[1], 0.5 * vee[2]];
    }
    let sin_theta = theta.sin();
    if sin_theta.abs() > 1e-6 {
        let s = theta / (2.0 * sin_theta);
        return [s * vee[0], s * vee[1], s * vee[2]];
    }
    // Near-pi fallback: extract unit axis from largest diagonal of (R + I) / 2.
    let diag = [
        (0.5 * (r[0][0] + 1.0)).max(0.0),
        (0.5 * (r[1][1] + 1.0)).max(0.0),
        (0.5 * (r[2][2] + 1.0)).max(0.0),
    ];
    let mut k = 0usize;
    if diag[1] > diag[k] {
        k = 1;
    }
    if diag[2] > diag[k] {
        k = 2;
    }
    let mut axis = [0.0; 3];
    axis[k] = diag[k].sqrt();
    if axis[k] <= 1e-12 {
        return [0.0, 0.0, 0.0];
    }
    for j in 0..3 {
        if j != k {
            axis[j] = 0.25 * (r[k][j] + r[j][k]) / axis[k];
        }
    }
    let n = norm3(axis);
    if n <= 1e-12 {
        return [0.0, 0.0, 0.0];
    }
    [
        theta * axis[0] / n,
        theta * axis[1] / n,
        theta * axis[2] / n,
    ]
}

struct JacobiSvd<const N: usize> {
    w_cols: [[f64; N]; N],
    sigmas: [f64; N],
    v_cols: [[f64; N]; N],
}

/// One-sided Jacobi SVD on an `N x N` column-major matrix (`cols[col][row]`).
fn jacobi_svd<const N: usize>(cols: &[[f64; N]; N]) -> Option<JacobiSvd<N>> {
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

type Mat3 = [[f64; 3]; 3];
type Svd3 = (Mat3, [f64; 3], Mat3);

/// Factor a row-major `3 x 3` matrix as `U * diag(s) * V^T` with `U, V in O(3)`
/// and `det(V) = +1` (when `det(m) < 0` and `s[2] > 1e-15`, `det(U) = -1` to keep
/// all singular values non-negative).
fn svd_3x3_so3(m: &Mat3) -> Option<Svd3> {
    let cols: [[f64; 3]; 3] = std::array::from_fn(|c| std::array::from_fn(|r| m[r][c]));
    let svd = jacobi_svd::<3>(&cols)?;
    let s = svd.sigmas;
    if s[0] <= 1e-18 {
        return None;
    }
    let u0 = [
        svd.w_cols[0][0] / s[0],
        svd.w_cols[0][1] / s[0],
        svd.w_cols[0][2] / s[0],
    ];
    let u1 = if s[1] > 1e-15 {
        let raw = [
            svd.w_cols[1][0] / s[1],
            svd.w_cols[1][1] / s[1],
            svd.w_cols[1][2] / s[1],
        ];
        let proj = dot3(u0, raw);
        let ortho = [
            raw[0] - proj * u0[0],
            raw[1] - proj * u0[1],
            raw[2] - proj * u0[2],
        ];
        let n = norm3(ortho);
        if n > 1e-12 {
            [ortho[0] / n, ortho[1] / n, ortho[2] / n]
        } else {
            any_ortho_unit(u0)
        }
    } else {
        any_ortho_unit(u0)
    };
    let mut u2 = cross3(u0, u1);
    let u2_n = norm3(u2);
    if u2_n <= 1e-12 {
        return None;
    }
    u2 = [u2[0] / u2_n, u2[1] / u2_n, u2[2] / u2_n];

    let v0 = svd.v_cols[0];
    let v1 = svd.v_cols[1];
    let mut v2 = svd.v_cols[2];
    let mut u_mat = [
        [u0[0], u1[0], u2[0]],
        [u0[1], u1[1], u2[1]],
        [u0[2], u1[2], u2[2]],
    ];
    let v_det = dot3(v0, cross3(v1, v2));
    if v_det < 0.0 {
        v2 = [-v2[0], -v2[1], -v2[2]];
        if s[2] > 1e-15 {
            u_mat[0][2] = -u_mat[0][2];
            u_mat[1][2] = -u_mat[1][2];
            u_mat[2][2] = -u_mat[2][2];
        }
    }
    let v_mat = [
        [v0[0], v1[0], v2[0]],
        [v0[1], v1[1], v2[1]],
        [v0[2], v1[2], v2[2]],
    ];
    Some((u_mat, s, v_mat))
}

fn any_ortho_unit(u: [f64; 3]) -> [f64; 3] {
    let ref_v = if u[0].abs() < 0.9 {
        [1.0, 0.0, 0.0]
    } else {
        [0.0, 1.0, 0.0]
    };
    let c = cross3(u, ref_v);
    let n = norm3(c);
    if n <= 1e-12 {
        [0.0, 0.0, 1.0]
    } else {
        [c[0] / n, c[1] / n, c[2] / n]
    }
}

fn nearest_so3(m: &[[f64; 3]; 3]) -> Option<[[f64; 3]; 3]> {
    let (u, _, v) = svd_3x3_so3(m)?;
    let mut r = mul_3x3_3x3(&u, &transpose_3x3(&v));
    if det3_rows(&r) < 0.0 {
        // Flip last column of U and recompute to guarantee det(R) = +1.
        let mut u_fix = u;
        for row in &mut u_fix {
            row[2] = -row[2];
        }
        r = mul_3x3_3x3(&u_fix, &transpose_3x3(&v));
    }
    Some(r)
}

fn solve_linear<const N: usize>(a: &[[f64; N]; N], b: &[f64; N]) -> Option<[f64; N]> {
    let mut max_abs = 0.0_f64;
    for row in a {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
            max_abs = max_abs.max(v.abs());
        }
    }
    if !b.iter().all(|v| v.is_finite()) || max_abs <= 1e-18 {
        return None;
    }
    let pivot_floor = PIVOT_REL_FLOOR * max_abs;
    let mut aug = [[0.0; N]; N];
    let mut rhs = *b;
    aug.copy_from_slice(a);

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

    let mut x = [0.0; N];
    for row in (0..N).rev() {
        let mut acc = rhs[row];
        for (k, &xk) in x.iter().enumerate().take(N).skip(row + 1) {
            acc -= aug[row][k] * xk;
        }
        let val = acc / aug[row][row];
        if !val.is_finite() {
            return None;
        }
        x[row] = val;
    }
    Some(x)
}

/// In-place Householder QR reduction of an `M x 9` design matrix (`M >= 9`) to a
/// column-major `9 x 9` upper-triangular `R` matrix, preserving singular values
/// to full `f64` precision without squaring the condition number.
fn householder_qr_cols_9(rows: &mut [[f64; 9]]) -> Option<[[f64; 9]; 9]> {
    let m = rows.len();
    if m < 9 {
        return None;
    }
    for k in 0..9 {
        let mut norm_sq = 0.0_f64;
        for row in rows.iter().skip(k) {
            let val = row[k];
            norm_sq += val * val;
        }
        let col_norm = norm_sq.sqrt();
        if !col_norm.is_finite() {
            return None;
        }
        if col_norm <= 1e-30 {
            continue;
        }
        let x0 = rows[k][k];
        let sign = if x0 >= 0.0 { 1.0 } else { -1.0 };
        let v0 = x0 + sign * col_norm;
        let mut v_tail_sq = 0.0_f64;
        for row in rows.iter().skip(k + 1) {
            let val = row[k];
            v_tail_sq += val * val;
        }
        let v_norm_sq = v0 * v0 + v_tail_sq;
        if !v_norm_sq.is_finite() || v_norm_sq <= 1e-30 {
            continue;
        }
        let beta = 2.0 / v_norm_sq;
        // Apply reflector I - beta * v * v^T to columns k..9.
        rows[k][k] = -sign * col_norm;
        for j in (k + 1)..9 {
            let mut dot = v0 * rows[k][j];
            for row in rows.iter().skip(k + 1) {
                dot += row[k] * row[j];
            }
            let scale = beta * dot;
            rows[k][j] -= scale * v0;
            for row in rows.iter_mut().skip(k + 1) {
                row[j] -= scale * row[k];
            }
        }
        for row in rows.iter_mut().skip(k + 1) {
            row[k] = 0.0;
        }
    }
    let mut r_cols = [[0.0; 9]; 9];
    for (c, col) in r_cols.iter_mut().enumerate() {
        for (r, row) in rows.iter().enumerate().take(c + 1) {
            col[r] = row[c];
        }
    }
    Some(r_cols)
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

fn hartley_normalize_2d_weighted(
    pts: &[[f64; 2]],
    weights: &[f64],
) -> Option<(f64, [f64; 2], Vec<[f64; 2]>)> {
    let mut w_sum = 0.0;
    let mut mx = 0.0;
    let mut my = 0.0;
    for (p, &w) in pts.iter().zip(weights) {
        if !p[0].is_finite() || !p[1].is_finite() || !w.is_finite() || w < 0.0 {
            return None;
        }
        if w > 0.0 {
            w_sum += w;
            mx += w * p[0];
            my += w * p[1];
        }
    }
    if !w_sum.is_finite() || w_sum <= 1e-18 {
        return None;
    }
    mx /= w_sum;
    my /= w_sum;
    let mut mean_dist = 0.0;
    for (p, &w) in pts.iter().zip(weights) {
        if w > 0.0 {
            mean_dist += w * (p[0] - mx).hypot(p[1] - my);
        }
    }
    mean_dist /= w_sum;
    if !mean_dist.is_finite() || mean_dist <= 1e-6 {
        return None;
    }
    let scale = std::f64::consts::SQRT_2 / mean_dist;
    if !scale.is_finite() {
        return None;
    }
    let norm_pts = pts
        .iter()
        .map(|p| [(p[0] - mx) * scale, (p[1] - my) * scale])
        .collect();
    Some((scale, [mx, my], norm_pts))
}

fn project_homog_2d(h: &[[f64; 3]; 3], p: [f64; 2]) -> Option<[f64; 2]> {
    let x = h[0][0] * p[0] + h[0][1] * p[1] + h[0][2];
    let y = h[1][0] * p[0] + h[1][1] * p[1] + h[1][2];
    let w = h[2][0] * p[0] + h[2][1] * p[1] + h[2][2];
    if !x.is_finite() || !y.is_finite() || !w.is_finite() || w.abs() <= MIN_HOMOGRAPHY_DENOM {
        return None;
    }
    Some([x / w, y / w])
}

fn pose_mean_ref_z(pose: Option<&Pose3D>) -> Option<f64> {
    let p = pose?;
    let mut sum = 0.0;
    let mut count = 0usize;
    for v in &RIGID_STEREO_VERTICES {
        if v.is_reference_plane {
            let xc = p.transform_point_cm(v.pos_w_cm)?;
            sum += xc[2];
            count += 1;
        }
    }
    (count > 0 && sum.is_finite()).then_some(sum / (count as f64))
}

fn canonical_mean_ref_z() -> f64 {
    let (sum, count) = RIGID_STEREO_VERTICES
        .iter()
        .filter(|v| v.is_reference_plane)
        .fold((0.0, 0usize), |(s, c), v| (s + v.pos_w_cm[2], c + 1));
    sum / (count as f64)
}

fn vertex_relief_cm(v: &RigidStereoVertex, pose: Option<&Pose3D>, ref_z: f64) -> f64 {
    if let Some(p) = pose {
        if let Some(xc) = p.transform_point_cm(v.pos_w_cm) {
            return -(xc[2] - ref_z);
        }
    }
    -(v.pos_w_cm[2] - ref_z)
}

fn k_valid(k: CameraIntrinsics) -> bool {
    k.fx.is_finite()
        && k.fy.is_finite()
        && k.cx.is_finite()
        && k.cy.is_finite()
        && k.fx > 0.0
        && k.fy > 0.0
}

fn k_mat(k: CameraIntrinsics) -> [[f64; 3]; 3] {
    [[k.fx, 0.0, k.cx], [0.0, k.fy, k.cy], [0.0, 0.0, 1.0]]
}

fn k_inv(k: CameraIntrinsics) -> [[f64; 3]; 3] {
    [
        [1.0 / k.fx, 0.0, -k.cx / k.fx],
        [0.0, 1.0 / k.fy, -k.cy / k.fy],
        [0.0, 0.0, 1.0],
    ]
}

fn sampson_signed_and_rek(f: &[[f64; 3]; 3], x: [f64; 2], xp: [f64; 2]) -> Option<(f64, f64)> {
    let xh = [x[0], x[1], 1.0];
    let xph = [xp[0], xp[1], 1.0];
    let fx = mul_3x3_vec3(f, xh);
    let ft = transpose_3x3(f);
    let ftxp = mul_3x3_vec3(&ft, xph);
    let a = dot3(xph, fx);
    let g_sq = fx[0] * fx[0] + fx[1] * fx[1] + ftxp[0] * ftxp[0] + ftxp[1] * ftxp[1];
    if !a.is_finite() || !g_sq.is_finite() || g_sq <= SAMPSON_GRAD_SQ_FLOOR {
        return None;
    }
    let re1_signed = a / g_sq.sqrt();
    // 2-step Kanatani iterative Sampson correction (REK).
    let mut dv = [0.0; 4];
    for _ in 0..2 {
        let cx = [x[0] + dv[0], x[1] + dv[1], 1.0];
        let cxp = [xp[0] + dv[2], xp[1] + dv[3], 1.0];
        let c_fx = mul_3x3_vec3(f, cx);
        let c_ftxp = mul_3x3_vec3(&ft, cxp);
        let c_a = dot3(cxp, c_fx);
        let g = [c_ftxp[0], c_ftxp[1], c_fx[0], c_fx[1]];
        let cg_sq = g[0] * g[0] + g[1] * g[1] + g[2] * g[2] + g[3] * g[3];
        if !cg_sq.is_finite() || cg_sq <= SAMPSON_GRAD_SQ_FLOOR {
            return Some((re1_signed, re1_signed.abs()));
        }
        let g_dot_dv = g[0] * dv[0] + g[1] * dv[1] + g[2] * dv[2] + g[3] * dv[3];
        let lambda = (c_a - g_dot_dv) / cg_sq;
        dv = [
            -lambda * g[0],
            -lambda * g[1],
            -lambda * g[2],
            -lambda * g[3],
        ];
    }
    let rek = (dv[0] * dv[0] + dv[1] * dv[1] + dv[2] * dv[2] + dv[3] * dv[3]).sqrt();
    if !re1_signed.is_finite() || !rek.is_finite() {
        return None;
    }
    Some((re1_signed, rek))
}

fn sampson_and_rek_rms(
    f: &[[f64; 3]; 3],
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
) -> Option<(f64, f64)> {
    let mut sum_re1 = 0.0;
    let mut sum_rek = 0.0;
    let mut count = 0usize;
    for (&x, &xp) in rgb_pts.iter().zip(ir_pts) {
        if let Some((re1, rek)) = sampson_signed_and_rek(f, x, xp) {
            sum_re1 += re1 * re1;
            sum_rek += rek * rek;
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    Some((
        (sum_re1 / (count as f64)).sqrt(),
        (sum_rek / (count as f64)).sqrt(),
    ))
}

fn huber_weights_from_abs(abs_err: &[f64], floor_delta: f64) -> Vec<f64> {
    let mut copy: Vec<f64> = abs_err.iter().copied().filter(|v| v.is_finite()).collect();
    let mad = median_f64(&mut copy).unwrap_or(0.0) * MAD_TO_SIGMA;
    let delta = (HUBER_C * mad).max(floor_delta);
    abs_err
        .iter()
        .map(|&e| {
            if !e.is_finite() {
                0.0
            } else if e <= delta {
                1.0
            } else {
                delta / e
            }
        })
        .collect()
}

fn f_from_uv_phi(u: &[[f64; 3]; 3], v: &[[f64; 3]; 3], phi: f64) -> [[f64; 3]; 3] {
    let (s, c) = phi.sin_cos();
    let vt = transpose_3x3(v);
    let mut out = [[0.0; 3]; 3];
    for r in 0..3 {
        for col in 0..3 {
            out[r][col] = c * u[r][0] * vt[0][col] + s * u[r][1] * vt[1][col];
        }
    }
    out
}

fn f_from_t_mat(
    t_ir: &[[f64; 3]; 3],
    f_tilde: &[[f64; 3]; 3],
    t_rgb: &[[f64; 3]; 3],
) -> [[f64; 3]; 3] {
    mul_3x3_3x3(&mul_3x3_3x3(&transpose_3x3(t_ir), f_tilde), t_rgb)
}

fn enforce_exact_rank2_unit_norm(f: &[[f64; 3]; 3]) -> Option<([[f64; 3]; 3], [f64; 3])> {
    let (u, s, v) = svd_3x3_so3(f)?;
    let vt = transpose_3x3(&v);
    let mut r2 = [[0.0; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            r2[r][c] = s[0] * u[r][0] * vt[0][c] + s[1] * u[r][1] * vt[1][c];
        }
    }
    let norm_r2 = normalize_frob_3x3(&r2)?;
    let epipole = [u[0][2], u[1][2], u[2][2]];
    Some((norm_r2, epipole))
}

fn orient_epipole_sign(
    mut epipole: [f64; 3],
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    relief_hint: Option<&[f64]>,
) -> [f64; 3] {
    if let Some(dz) = relief_hint {
        if dz.len() == rgb_pts.len() {
            let weights = vec![1.0; rgb_pts.len()];
            if let Some(h) = fit_homography_irls(rgb_pts, ir_pts, &weights) {
                let mut sum_p = 0.0;
                let mut sum_z = 0.0;
                let mut pairs = Vec::with_capacity(rgb_pts.len());
                for ((&x, &xp), &z) in rgb_pts.iter().zip(ir_pts).zip(dz) {
                    if !z.is_finite() {
                        continue;
                    }
                    if let (Some(proj), Some(u)) = (
                        project_homog_2d(&h, x),
                        oriented_epipole_unit_dir(epipole, xp),
                    ) {
                        let p = (xp[0] - proj[0]) * u[0] + (xp[1] - proj[1]) * u[1];
                        if p.is_finite() {
                            sum_p += p;
                            sum_z += z;
                            pairs.push((p, z));
                        }
                    }
                }
                if pairs.len() >= 4 {
                    let mp = sum_p / (pairs.len() as f64);
                    let mz = sum_z / (pairs.len() as f64);
                    let cov: f64 = pairs.iter().map(|&(p, z)| (p - mp) * (z - mz)).sum();
                    if cov.is_finite() && cov < 0.0 {
                        epipole = [-epipole[0], -epipole[1], -epipole[2]];
                    }
                    return epipole;
                }
            }
        }
    }
    let mut best_k = 0usize;
    if epipole[1].abs() > epipole[best_k].abs() {
        best_k = 1;
    }
    if epipole[2].abs() > epipole[best_k].abs() {
        best_k = 2;
    }
    if epipole[best_k] < 0.0 {
        epipole = [-epipole[0], -epipole[1], -epipole[2]];
    }
    epipole
}

fn hessian_condition_number<const N: usize>(jtj: &[[f64; N]; N]) -> f64 {
    let cols: [[f64; N]; N] = std::array::from_fn(|c| std::array::from_fn(|r| jtj[r][c]));
    match jacobi_svd::<N>(&cols) {
        Some(svd) if svd.sigmas[0].is_finite() && svd.sigmas[N - 1].is_finite() => {
            svd.sigmas[0] / svd.sigmas[N - 1].max(1e-30)
        }
        _ => f64::INFINITY,
    }
}

fn sample_bilinear_f32(img: &[f32], w: usize, h: usize, x: f64, y: f64) -> Option<f64> {
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        return None;
    }
    let max_x = (w - 1) as f64;
    let max_y = (h - 1) as f64;
    if x > max_x || y > max_y {
        return None;
    }
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let dx = x - (x0 as f64);
    let dy = y - (y0 as f64);
    let p00 = f64::from(*img.get(y0 * w + x0)?);
    let p10 = f64::from(*img.get(y0 * w + x1)?);
    let p01 = f64::from(*img.get(y1 * w + x0)?);
    let p11 = f64::from(*img.get(y1 * w + x1)?);
    let top = p00 * (1.0 - dx) + p10 * dx;
    let bot = p01 * (1.0 - dx) + p11 * dx;
    let val = top * (1.0 - dy) + bot * dy;
    val.is_finite().then_some(val)
}

#[derive(Clone, Copy)]
struct PatchBilinear {
    x0: usize,
    y0: usize,
    w00: f32,
    w10: f32,
    w01: f32,
    w11: f32,
}

#[inline]
fn patch_bilinear_interior(
    cx: f64,
    cy: f64,
    r: usize,
    side: usize,
    w: usize,
    h: usize,
) -> Option<PatchBilinear> {
    if !cx.is_finite() || !cy.is_finite() {
        return None;
    }
    let rf = r as f64;
    let base_x = cx - rf;
    let base_y = cy - rf;
    if base_x < 0.0 || base_y < 0.0 {
        return None;
    }
    let x0 = base_x.floor() as usize;
    let y0 = base_y.floor() as usize;
    if x0.checked_add(side).is_none_or(|e| e >= w) || y0.checked_add(side).is_none_or(|e| e >= h) {
        return None;
    }
    let fx = (base_x - (x0 as f64)) as f32;
    let fy = (base_y - (y0 as f64)) as f32;
    let omx = 1.0 - fx;
    let omy = 1.0 - fy;
    Some(PatchBilinear {
        x0,
        y0,
        w00: omx * omy,
        w10: fx * omy,
        w01: omx * fy,
        w11: fx * fy,
    })
}

fn sample_bilinear_vec2_f32(
    field: &[[f32; 2]],
    valid: &[bool],
    w: usize,
    h: usize,
    x: f64,
    y: f64,
) -> Option<[f32; 2]> {
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        return None;
    }
    let max_x = (w - 1) as f64;
    let max_y = (h - 1) as f64;
    if x > max_x || y > max_y {
        return None;
    }
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let i00 = y0 * w + x0;
    let i10 = y0 * w + x1;
    let i01 = y1 * w + x0;
    let i11 = y1 * w + x1;
    if !(*valid.get(i00)? && *valid.get(i10)? && *valid.get(i01)? && *valid.get(i11)?) {
        return None;
    }
    let dx = (x - (x0 as f64)) as f32;
    let dy = (y - (y0 as f64)) as f32;
    let f00 = field[i00];
    let f10 = field[i10];
    let f01 = field[i01];
    let f11 = field[i11];
    let gx =
        (f00[0] * (1.0 - dx) + f10[0] * dx) * (1.0 - dy) + (f01[0] * (1.0 - dx) + f11[0] * dx) * dy;
    let gy =
        (f00[1] * (1.0 - dx) + f10[1] * dx) * (1.0 - dy) + (f01[1] * (1.0 - dx) + f11[1] * dx) * dy;
    (gx.is_finite() && gy.is_finite()).then_some([gx, gy])
}

pub(crate) fn compute_sobel_roi_f32(
    img: &[f32],
    in_valid: &[bool],
    w: usize,
    h: usize,
) -> (Vec<[f32; 2]>, Vec<bool>, Vec<f32>) {
    let len = w * h;
    let mut grad = vec![[0.0_f32; 2]; len];
    let mut out_valid = vec![false; len];
    let mut mags_sq = Vec::with_capacity(len);
    for y in 1..(h.saturating_sub(1)) {
        let r0 = (y - 1) * w;
        let r1 = y * w;
        let r2 = (y + 1) * w;
        let v0 = &in_valid[r0..r0 + w];
        let v1 = &in_valid[r1..r1 + w];
        let v2 = &in_valid[r2..r2 + w];
        let s0 = &img[r0..r0 + w];
        let s1 = &img[r1..r1 + w];
        let s2 = &img[r2..r2 + w];
        let g_row = &mut grad[r1..r1 + w];
        let ov_row = &mut out_valid[r1..r1 + w];
        for x in 1..(w.saturating_sub(1)) {
            if !(v0[x - 1]
                && v0[x]
                && v0[x + 1]
                && v1[x - 1]
                && v1[x]
                && v1[x + 1]
                && v2[x - 1]
                && v2[x]
                && v2[x + 1])
            {
                continue;
            }
            let p00 = s0[x - 1];
            let p01 = s0[x];
            let p02 = s0[x + 1];
            let p10 = s1[x - 1];
            let p12 = s1[x + 1];
            let p20 = s2[x - 1];
            let p21 = s2[x];
            let p22 = s2[x + 1];
            let gx = (-p00 + p02 - 2.0 * p10 + 2.0 * p12 - p20 + p22) * 0.125;
            let gy = (-p00 - 2.0 * p01 - p02 + p20 + 2.0 * p21 + p22) * 0.125;
            if gx.is_finite() && gy.is_finite() {
                g_row[x] = [gx, gy];
                ov_row[x] = true;
                mags_sq.push(gx * gx + gy * gy);
            }
        }
    }
    (grad, out_valid, mags_sq)
}

fn compute_sobel_strided_f32(
    img: &[f32],
    stride: usize,
    x0: usize,
    y0: usize,
    w: usize,
    h: usize,
) -> (Vec<[f32; 2]>, Vec<bool>, Vec<f32>) {
    let len = w * h;
    let mut grad = vec![[0.0_f32; 2]; len];
    let mut out_valid = vec![false; len];
    let mut mags_sq = Vec::with_capacity(len);
    for y in 1..(h.saturating_sub(1)) {
        let s0 = &img[(y0 + y - 1) * stride + x0..(y0 + y - 1) * stride + x0 + w];
        let s1 = &img[(y0 + y) * stride + x0..(y0 + y) * stride + x0 + w];
        let s2 = &img[(y0 + y + 1) * stride + x0..(y0 + y + 1) * stride + x0 + w];
        let g_row = &mut grad[y * w..(y + 1) * w];
        let ov_row = &mut out_valid[y * w..(y + 1) * w];
        for x in 1..(w.saturating_sub(1)) {
            let p00 = s0[x - 1];
            let p01 = s0[x];
            let p02 = s0[x + 1];
            let p10 = s1[x - 1];
            let p12 = s1[x + 1];
            let p20 = s2[x - 1];
            let p21 = s2[x];
            let p22 = s2[x + 1];
            let gx = (-p00 + p02 - 2.0 * p10 + 2.0 * p12 - p20 + p22) * 0.125;
            let gy = (-p00 - 2.0 * p01 - p02 + p20 + 2.0 * p21 + p22) * 0.125;
            let p11 = s1[x];
            if gx.is_finite() && gy.is_finite() && p11.is_finite() {
                g_row[x] = [gx, gy];
                ov_row[x] = true;
                mags_sq.push(gx * gx + gy * gy);
            }
        }
    }
    (grad, out_valid, mags_sq)
}

pub(crate) fn p90_value_from_sq_f32(mags_sq: &mut [f32]) -> f64 {
    if mags_sq.is_empty() {
        return 0.0;
    }
    let idx = ((((mags_sq.len() - 1) as f64) * 0.90).round() as usize).min(mags_sq.len() - 1);
    let (_, val, _) = mags_sq.select_nth_unstable_by(idx, f32::total_cmp);
    f64::from((*val).max(0.0)).sqrt()
}

pub(crate) fn normalize_ngf_f32(grad: &[[f32; 2]], valid: &[bool], eta: f64) -> Vec<[f32; 2]> {
    let eta_sq = (eta * eta) as f32;
    grad.iter()
        .zip(valid)
        .map(|(&[gx, gy], &ok)| {
            if !ok {
                [0.0, 0.0]
            } else {
                let denom = (gx * gx + gy * gy + eta_sq).sqrt();
                if denom > 0.0 && denom.is_finite() {
                    [gx / denom, gy / denom]
                } else {
                    [0.0, 0.0]
                }
            }
        })
        .collect()
}

type CoplanarModel = (Mat3, Mat3, [f64; 3], CameraIntrinsics);

fn coplanar_f_matrix(
    omega: [f64; 3],
    theta_b: f64,
    log_gamma_f: f64,
    k_rgb: CameraIntrinsics,
    ir_cx: f64,
    ir_cy: f64,
) -> Option<CoplanarModel> {
    let gamma_f = log_gamma_f.exp();
    if !gamma_f.is_finite() || gamma_f <= 0.0 {
        return None;
    }
    let k_ir = CameraIntrinsics {
        fx: gamma_f * k_rgb.fx,
        fy: gamma_f * k_rgb.fy,
        cx: ir_cx,
        cy: ir_cy,
    };
    if !k_valid(k_ir) {
        return None;
    }
    let r = rodrigues_exp(omega);
    let (sb, cb) = theta_b.sin_cos();
    let t_unit = [cb, sb, 0.0];
    let k_ir_inv_t = transpose_3x3(&k_inv(k_ir));
    let k_rgb_inv = k_inv(k_rgb);
    let e_mat = mul_3x3_3x3(&skew3(t_unit), &r);
    let f = mul_3x3_3x3(&mul_3x3_3x3(&k_ir_inv_t, &e_mat), &k_rgb_inv);
    let f_norm = normalize_frob_3x3(&f)?;
    Some((f_norm, r, t_unit, k_ir))
}

fn estimate_initial_omega_and_theta(
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    k_rgb: CameraIntrinsics,
    k_ir_init: CameraIntrinsics,
    theta_b_init_rad: Option<f64>,
) -> ([f64; 3], Vec<f64>) {
    let k_r_inv = k_inv(k_rgb);
    let k_i_inv = k_inv(k_ir_init);
    // Solve Wahba's rotation alignment on unit rays: H = sum r_ir * r_rgb^T.
    let mut h_mat = [[0.0; 3]; 3];
    for (&ur, &ui) in rgb_pts.iter().zip(ir_pts) {
        let mut r_r = mul_3x3_vec3(&k_r_inv, [ur[0], ur[1], 1.0]);
        let mut r_i = mul_3x3_vec3(&k_i_inv, [ui[0], ui[1], 1.0]);
        let nr = norm3(r_r);
        let ni = norm3(r_i);
        if nr <= 1e-12 || ni <= 1e-12 {
            continue;
        }
        r_r = [r_r[0] / nr, r_r[1] / nr, r_r[2] / nr];
        r_i = [r_i[0] / ni, r_i[1] / ni, r_i[2] / ni];
        for (r, &ri) in r_i.iter().enumerate() {
            for (c, &rc) in r_r.iter().enumerate() {
                h_mat[r][c] += ri * rc;
            }
        }
    }
    let r0 = nearest_so3(&h_mat).unwrap_or([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]);
    let omega0 = rodrigues_log(&r0);

    // Compute residual ray parallax after removing R0.
    let mut sum_dx = 0.0;
    let mut sum_dy = 0.0;
    let mut diffs = Vec::with_capacity(rgb_pts.len());
    for (&ur, &ui) in rgb_pts.iter().zip(ir_pts) {
        let xr = mul_3x3_vec3(&r0, mul_3x3_vec3(&k_r_inv, [ur[0], ur[1], 1.0]));
        let xi = mul_3x3_vec3(&k_i_inv, [ui[0], ui[1], 1.0]);
        if xr[2].abs() <= 1e-9 || xi[2].abs() <= 1e-9 {
            continue;
        }
        let dx = xi[0] / xi[2] - xr[0] / xr[2];
        let dy = xi[1] / xi[2] - xr[1] / xr[2];
        if dx.is_finite() && dy.is_finite() {
            sum_dx += dx;
            sum_dy += dy;
            diffs.push([dx, dy]);
        }
    }
    let mut seeds = Vec::new();
    if let Some(th) = theta_b_init_rad.filter(|v| v.is_finite()) {
        seeds.push(th);
    }
    if !diffs.is_empty() {
        let n = diffs.len() as f64;
        let mx = sum_dx / n;
        let my = sum_dy / n;
        if mx.hypot(my) > 1e-9 {
            seeds.push(my.atan2(mx));
        }
        let mut cxx = 0.0;
        let mut cxy = 0.0;
        let mut cyy = 0.0;
        for d in &diffs {
            let ax = d[0] - mx;
            let ay = d[1] - my;
            cxx += ax * ax;
            cxy += ax * ay;
            cyy += ay * ay;
        }
        let theta_pca = 0.5 * (2.0 * cxy).atan2(cxx - cyy);
        if theta_pca.is_finite() {
            seeds.push(theta_pca);
            seeds.push(theta_pca + std::f64::consts::FRAC_PI_2);
        }
    }
    for k in 0..4 {
        seeds.push((k as f64) * std::f64::consts::FRAC_PI_4);
    }
    (omega0, seeds)
}

fn resolve_theta_b_cheirality(
    r: &[[f64; 3]; 3],
    theta_b: f64,
    k_rgb: CameraIntrinsics,
    k_ir: CameraIntrinsics,
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
) -> f64 {
    let k_r_inv = k_inv(k_rgb);
    let k_i_inv = k_inv(k_ir);
    let score_sign = |sign: f64| -> (usize, f64) {
        let (sb, cb) = theta_b.sin_cos();
        let t = [sign * cb, sign * sb, 0.0];
        let mut pos_count = 0usize;
        let mut depths = Vec::with_capacity(rgb_pts.len());
        for (&ur, &ui) in rgb_pts.iter().zip(ir_pts) {
            let a = mul_3x3_vec3(r, mul_3x3_vec3(&k_r_inv, [ur[0], ur[1], 1.0]));
            let b = mul_3x3_vec3(&k_i_inv, [ui[0], ui[1], 1.0]);
            // Minimize ||z1 * a - z2 * b + t||^2 via 2 x 2 normal equations.
            let aa = dot3(a, a);
            let ab = -dot3(a, b);
            let bb = dot3(b, b);
            let rhs0 = -dot3(a, t);
            let rhs1 = dot3(b, t);
            let det = aa * bb - ab * ab;
            if !det.is_finite() || det.abs() <= 1e-18 {
                continue;
            }
            let z1 = (bb * rhs0 - ab * rhs1) / det;
            let z2 = (aa * rhs1 - ab * rhs0) / det;
            if z1.is_finite() && z2.is_finite() {
                if z1 > 0.0 && z2 > 0.0 {
                    pos_count += 1;
                }
                depths.push(z1);
            }
        }
        let med_z = median_f64(&mut depths).unwrap_or(0.0);
        (pos_count, med_z)
    };
    let s_pos = score_sign(1.0);
    let s_neg = score_sign(-1.0);
    let raw = if s_neg.0 > s_pos.0 || (s_neg.0 == s_pos.0 && s_neg.1 > s_pos.1) {
        theta_b + std::f64::consts::PI
    } else {
        theta_b
    };
    // Wrap into (-PI, PI].
    raw.sin().atan2(raw.cos())
}

fn abstained_relief(
    reason: StereoAbstainReason,
    match_count: usize,
    ref_plane_count: usize,
    protruding_count: usize,
    homography_rgb_to_ir: Option<[[f64; 3]; 3]>,
    sigma_perp_px: Option<f64>,
) -> StereoReliefMetrics {
    StereoReliefMetrics {
        match_count,
        ref_plane_count,
        protruding_count,
        homography_rgb_to_ir,
        sigma_perp_px,
        s_relief: None,
        beta_relief: None,
        beta_raw_px_per_cm: None,
        sse_planar: None,
        sse_pp: None,
        delta_bic_pp: None,
        relief_r2: None,
        pp_residual_rms_px: None,
        nasal_mean_parallax_px: None,
        nasal_rms_residual_px: None,
        ref_plane_parallax_rms_px: None,
        nasal_minus_forehead_px: None,
        abstain_reason: Some(reason),
    }
}

/// Compute the continuous branchless unit epipolar protrusion direction at `ir_xy`.
///
/// Uses `v_i = [e'_x - e'_z * u'_i, e'_y - e'_z * v'_i]`, which avoids division
/// by `e'_z` and stays smooth with no sign flip across `e'_z = 0`. Returns `None`
/// if any input is non-finite or `ir_xy` coincides with the epipole.
#[must_use]
pub fn oriented_epipole_unit_dir(e_prime: [f64; 3], ir_xy: [f64; 2]) -> Option<[f64; 2]> {
    if !e_prime.iter().all(|v| v.is_finite()) || !ir_xy.iter().all(|v| v.is_finite()) {
        return None;
    }
    let vx = e_prime[0] - e_prime[2] * ir_xy[0];
    let vy = e_prime[1] - e_prime[2] * ir_xy[1];
    let norm = vx.hypot(vy);
    if !norm.is_finite() || norm <= MIN_EPIPOLE_NORM {
        return None;
    }
    let ux = vx / norm;
    let uy = vy / norm;
    (ux.is_finite() && uy.is_finite()).then_some([ux, uy])
}

/// Extract rigid interior stereo correspondences from paired RGB and IR `FaceMesh` landmarks.
#[must_use]
pub fn extract_dual_mesh_matches(
    rgb_landmarks: &[(f32, f32)],
    ir_landmarks: &[(f32, f32)],
    pose: Option<&Pose3D>,
) -> Vec<StereoMatch> {
    if rgb_landmarks.len() < MESH_MIN_LANDMARKS || ir_landmarks.len() < MESH_MIN_LANDMARKS {
        return Vec::new();
    }
    let (pose_opt, ref_z) = match pose_mean_ref_z(pose) {
        Some(rz) => (pose, rz),
        None => (None, canonical_mean_ref_z()),
    };
    let mut out = Vec::with_capacity(RIGID_STEREO_VERTEX_COUNT);
    for v in &RIGID_STEREO_VERTICES {
        let idx = usize::from(v.id);
        let (rx, ry) = rgb_landmarks[idx];
        let (ix, iy) = ir_landmarks[idx];
        if !(rx.is_finite() && ry.is_finite() && ix.is_finite() && iy.is_finite()) {
            continue;
        }
        let dz = vertex_relief_cm(v, pose_opt, ref_z);
        if !dz.is_finite() {
            continue;
        }
        out.push(StereoMatch {
            vertex_id: Some(v.id),
            rgb_xy: [f64::from(rx), f64::from(ry)],
            ir_xy: [f64::from(ix), f64::from(iy)],
            canon_relief_cm: dz,
            weight: 1.0,
        });
    }
    out
}

/// Extract scale/roll-equalized squared-NGF correspondences along epipolar lines.
///
/// Warps the linearized RGB face ROI into IR pixel scale and orientation with
/// box supersampling when downsampling, applies Sobel gradients and NGF
/// normalization, enforces the epipolar-directional aperture gate
/// `(grad . u_epi)^2`, searches along `u_epi` maximizing contrast-inversion-invariant
/// squared NGF, and refines the peak with 3-point parabolic interpolation.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn extract_ngf_epipolar_matches(
    rgb_linear_luma: &[f32],
    rgb_w: u32,
    rgb_h: u32,
    ir_linear_luma: &[f32],
    ir_w: u32,
    ir_h: u32,
    rgb_landmarks: &[(f32, f32)],
    seed_rgb_to_ir: &Affine2,
    epipole: EpipoleDirection,
    pose: Option<&Pose3D>,
    config: NgfMatchConfig,
) -> Vec<StereoMatch> {
    if rgb_w < 5
        || rgb_h < 5
        || ir_w < 5
        || ir_h < 5
        || rgb_landmarks.len() < MESH_MIN_LANDMARKS
        || config.patch_radius == 0
        || config.patch_radius > 16
        || !config.search_iod_frac.is_finite()
        || config.search_iod_frac <= 0.0
        || config.search_iod_frac > 1.0
        || !config.min_peak_score.is_finite()
        || !(0.0..=1.0).contains(&config.min_peak_score)
        || !config.min_prominence.is_finite()
        || !(0.0..=1.0).contains(&config.min_prominence)
        || !config.min_epi_grad_energy.is_finite()
        || config.min_epi_grad_energy < 0.0
        || !config.eta_p90_frac.is_finite()
        || config.eta_p90_frac < 0.0
        || !config.eta_floor.is_finite()
        || config.eta_floor <= 0.0
        || !seed_rgb_to_ir.m.iter().all(|v| v.is_finite())
    {
        return Vec::new();
    }
    let (Some(rw), Some(rh), Some(iw), Some(ih)) = (
        usize::try_from(rgb_w).ok(),
        usize::try_from(rgb_h).ok(),
        usize::try_from(ir_w).ok(),
        usize::try_from(ir_h).ok(),
    ) else {
        return Vec::new();
    };
    if rw.checked_mul(rh) != Some(rgb_linear_luma.len())
        || iw.checked_mul(ih) != Some(ir_linear_luma.len())
    {
        return Vec::new();
    }
    let required_lm_ok = RIGID_STEREO_VERTICES.iter().all(|v| {
        let (x, y) = rgb_landmarks[usize::from(v.id)];
        x.is_finite() && y.is_finite()
    }) && [
        LEFT_EYE_OUTER,
        LEFT_EYE_INNER,
        RIGHT_EYE_INNER,
        RIGHT_EYE_OUTER,
    ]
    .iter()
    .all(|&id| {
        let (x, y) = rgb_landmarks[id];
        x.is_finite() && y.is_finite()
    });
    if !required_lm_ok {
        return Vec::new();
    }
    let Some(inv_seed) = seed_rgb_to_ir.invert() else {
        return Vec::new();
    };
    if !inv_seed.m.iter().all(|v| v.is_finite()) {
        return Vec::new();
    }

    let eye_ir = |id: usize| {
        let (rx, ry) = rgb_landmarks[id];
        let (ix, iy) = seed_rgb_to_ir.apply(rx, ry);
        [f64::from(ix), f64::from(iy)]
    };
    let le0 = eye_ir(LEFT_EYE_OUTER);
    let le1 = eye_ir(LEFT_EYE_INNER);
    let re0 = eye_ir(RIGHT_EYE_INNER);
    let re1 = eye_ir(RIGHT_EYE_OUTER);
    let iod_ir = (0.5 * (re0[0] + re1[0]) - 0.5 * (le0[0] + le1[0]))
        .hypot(0.5 * (re0[1] + re1[1]) - 0.5 * (le0[1] + le1[1]));
    if !iod_ir.is_finite() || iod_ir < NGF_MIN_IOD_IR_PX {
        return Vec::new();
    }

    let search_half = (config.search_iod_frac * iod_ir)
        .round()
        .clamp(2.0, NGF_MAX_SEARCH_HALF_PX) as isize;
    let pad = (search_half as usize)
        .saturating_add(config.patch_radius)
        .saturating_add(4);

    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for v in &RIGID_STEREO_VERTICES {
        let (rx, ry) = rgb_landmarks[usize::from(v.id)];
        let (ix, iy) = seed_rgb_to_ir.apply(rx, ry);
        if ix.is_finite() && iy.is_finite() {
            min_x = min_x.min(f64::from(ix));
            min_y = min_y.min(f64::from(iy));
            max_x = max_x.max(f64::from(ix));
            max_y = max_y.max(f64::from(iy));
        }
    }
    if !min_x.is_finite() || !max_x.is_finite() {
        return Vec::new();
    }

    let roi_x0 = (min_x.floor() as isize - pad as isize).max(0) as usize;
    let roi_y0 = (min_y.floor() as isize - pad as isize).max(0) as usize;
    let roi_x1 = ((max_x.ceil() as isize + pad as isize).min((iw - 1) as isize)).max(0) as usize;
    let roi_y1 = ((max_y.ceil() as isize + pad as isize).min((ih - 1) as isize)).max(0) as usize;
    if roi_x1 < roi_x0 + 4 || roi_y1 < roi_y0 + 4 {
        return Vec::new();
    }
    let roi_w = roi_x1 - roi_x0 + 1;
    let roi_h = roi_y1 - roi_y0 + 1;
    let roi_len = roi_w * roi_h;

    // Scale/roll-equalized anti-aliased warp of RGB luma into IR ROI grid.
    let ds_col0 = f64::from(inv_seed.m[0]).hypot(f64::from(inv_seed.m[3]));
    let ds_col1 = f64::from(inv_seed.m[1]).hypot(f64::from(inv_seed.m[4]));
    let ds = ds_col0.max(ds_col1);
    let supersample = if ds > 1.2 {
        (ds.ceil() as usize).clamp(2, NGF_MAX_SUPERSAMPLE)
    } else {
        1
    };
    let mut warped_rgb = vec![0.0_f32; roi_len];
    let mut rgb_valid = vec![false; roi_len];

    let (m0, m1, m2) = (
        f64::from(inv_seed.m[0]),
        f64::from(inv_seed.m[1]),
        f64::from(inv_seed.m[2]),
    );
    let (m3, m4, m5) = (
        f64::from(inv_seed.m[3]),
        f64::from(inv_seed.m[4]),
        f64::from(inv_seed.m[5]),
    );
    let kf = supersample as f64;
    let inv_ss_area = (1.0 / (kf * kf)) as f32;
    let mut ss_offsets = Vec::with_capacity(supersample * supersample);
    let (o_min, o_max) = if supersample == 1 {
        ss_offsets.push((0.0_f64, 0.0_f64));
        (0.0_f64, 0.0_f64)
    } else {
        for sy_i in 0..supersample {
            let oy = (sy_i as f64 + 0.5) / kf - 0.5;
            for sx_i in 0..supersample {
                let ox = (sx_i as f64 + 0.5) / kf - 0.5;
                ss_offsets.push((m0 * ox + m1 * oy, m3 * ox + m4 * oy));
            }
        }
        let lo = 0.5 / kf - 0.5;
        (lo, -lo)
    };
    let eps = 1e-6_f64;
    let max_rx = (rw - 1) as f64 - eps;
    let max_ry = (rh - 1) as f64 - eps;
    let mut all_in_bounds = true;
    for &corner_ix in &[roi_x0 as f64 + o_min, roi_x1 as f64 + o_max] {
        for &corner_iy in &[roi_y0 as f64 + o_min, roi_y1 as f64 + o_max] {
            let csx = m0 * corner_ix + m1 * corner_iy + m2;
            let csy = m3 * corner_ix + m4 * corner_iy + m5;
            if !csx.is_finite()
                || !csy.is_finite()
                || csx < eps
                || csy < eps
                || csx > max_rx
                || csy > max_ry
            {
                all_in_bounds = false;
            }
        }
    }

    let mut base_sx = m0 * (roi_x0 as f64) + m1 * (roi_y0 as f64) + m2;
    let mut base_sy = m3 * (roi_x0 as f64) + m4 * (roi_y0 as f64) + m5;
    if all_in_bounds && m1 == 0.0 && m3 == 0.0 {
        // Axis-aligned affine fast-path: precompute X and Y tap indices and
        // bilinear weights once per axis instead of floor() per ROI pixel.
        let mut x_taps: Vec<(usize, f32, f32)> = Vec::with_capacity(roi_w * supersample);
        let mut y_taps: Vec<(usize, f32, f32)> = Vec::with_capacity(roi_h * supersample);
        let oxs: Vec<f64> = if supersample == 1 {
            vec![0.0]
        } else {
            (0..supersample)
                .map(|i| m0 * ((i as f64 + 0.5) / kf - 0.5))
                .collect()
        };
        let oys: Vec<f64> = if supersample == 1 {
            vec![0.0]
        } else {
            (0..supersample)
                .map(|i| m4 * ((i as f64 + 0.5) / kf - 0.5))
                .collect()
        };
        for rx_local in 0..roi_w {
            let sx_cur = base_sx + (rx_local as f64) * m0;
            for &dxo in &oxs {
                let sx = sx_cur + dxo;
                let x0 = sx as usize;
                let dx = (sx - (x0 as f64)) as f32;
                x_taps.push((x0, 1.0 - dx, dx));
            }
        }
        for ry_local in 0..roi_h {
            let sy_cur = base_sy + (ry_local as f64) * m4;
            for &dyo in &oys {
                let sy = sy_cur + dyo;
                let y0 = sy as usize;
                let dy = (sy - (y0 as f64)) as f32;
                y_taps.push((y0 * rw, 1.0 - dy, dy));
            }
        }
        for ry_local in 0..roi_h {
            let row_dst = ry_local * roi_w;
            let rgb_dst = &mut warped_rgb[row_dst..row_dst + roi_w];
            let rgb_vdst = &mut rgb_valid[row_dst..row_dst + roi_w];
            let yt = &y_taps[ry_local * supersample..(ry_local + 1) * supersample];
            if supersample == 1 {
                let (yr0, omy, dy) = yt[0];
                let s0 = &rgb_linear_luma[yr0..yr0 + rw];
                let s1 = &rgb_linear_luma[yr0 + rw..yr0 + 2 * rw];
                for rx_local in 0..roi_w {
                    let (x0, omx, dx) = x_taps[rx_local];
                    let val = (s0[x0] * omx + s0[x0 + 1] * dx) * omy
                        + (s1[x0] * omx + s1[x0 + 1] * dx) * dy;
                    if val.is_finite() {
                        rgb_dst[rx_local] = val;
                        rgb_vdst[rx_local] = true;
                    }
                }
            } else if supersample == 2 {
                let (yr0a, omya, dya) = yt[0];
                let (yr0b, omyb, dyb) = yt[1];
                let a0 = &rgb_linear_luma[yr0a..yr0a + rw];
                let a1 = &rgb_linear_luma[yr0a + rw..yr0a + 2 * rw];
                let b0 = &rgb_linear_luma[yr0b..yr0b + rw];
                let b1 = &rgb_linear_luma[yr0b + rw..yr0b + 2 * rw];
                for rx_local in 0..roi_w {
                    let (xa, omxa, dxa) = x_taps[rx_local * 2];
                    let (xb, omxb, dxb) = x_taps[rx_local * 2 + 1];
                    let s00 = (a0[xa] * omxa + a0[xa + 1] * dxa) * omya
                        + (a1[xa] * omxa + a1[xa + 1] * dxa) * dya;
                    let s01 = (a0[xb] * omxb + a0[xb + 1] * dxb) * omya
                        + (a1[xb] * omxb + a1[xb + 1] * dxb) * dya;
                    let s10 = (b0[xa] * omxa + b0[xa + 1] * dxa) * omyb
                        + (b1[xa] * omxa + b1[xa + 1] * dxa) * dyb;
                    let s11 = (b0[xb] * omxb + b0[xb + 1] * dxb) * omyb
                        + (b1[xb] * omxb + b1[xb + 1] * dxb) * dyb;
                    let val = (s00 + s01 + s10 + s11) * inv_ss_area;
                    if val.is_finite() {
                        rgb_dst[rx_local] = val;
                        rgb_vdst[rx_local] = true;
                    }
                }
            } else {
                for rx_local in 0..roi_w {
                    let xt = &x_taps[rx_local * supersample..(rx_local + 1) * supersample];
                    let mut sum = 0.0_f32;
                    for &(yr0, omy, dy) in yt {
                        let s0 = &rgb_linear_luma[yr0..yr0 + rw];
                        let s1 = &rgb_linear_luma[yr0 + rw..yr0 + 2 * rw];
                        for &(x0, omx, dx) in xt {
                            sum += (s0[x0] * omx + s0[x0 + 1] * dx) * omy
                                + (s1[x0] * omx + s1[x0 + 1] * dx) * dy;
                        }
                    }
                    let val = sum * inv_ss_area;
                    if val.is_finite() {
                        rgb_dst[rx_local] = val;
                        rgb_vdst[rx_local] = true;
                    }
                }
            }
        }
    } else {
        for ry_local in 0..roi_h {
            let row_dst = ry_local * roi_w;
            let rgb_dst = &mut warped_rgb[row_dst..row_dst + roi_w];
            let rgb_vdst = &mut rgb_valid[row_dst..row_dst + roi_w];
            let mut sx_cur = base_sx;
            let mut sy_cur = base_sy;
            if all_in_bounds && supersample == 1 {
                for rx_local in 0..roi_w {
                    let x0 = sx_cur as usize;
                    let y0 = sy_cur as usize;
                    let dx = (sx_cur - (x0 as f64)) as f32;
                    let dy = (sy_cur - (y0 as f64)) as f32;
                    let r0 = y0 * rw + x0;
                    let r1 = r0 + rw;
                    let p00 = rgb_linear_luma[r0];
                    let p10 = rgb_linear_luma[r0 + 1];
                    let p01 = rgb_linear_luma[r1];
                    let p11 = rgb_linear_luma[r1 + 1];
                    let val = (p00 * (1.0 - dx) + p10 * dx) * (1.0 - dy)
                        + (p01 * (1.0 - dx) + p11 * dx) * dy;
                    if val.is_finite() {
                        rgb_dst[rx_local] = val;
                        rgb_vdst[rx_local] = true;
                    }
                    sx_cur += m0;
                    sy_cur += m3;
                }
            } else if all_in_bounds {
                for rx_local in 0..roi_w {
                    let mut sum = 0.0_f32;
                    for &(dsx, dsy) in &ss_offsets {
                        let sx = sx_cur + dsx;
                        let sy = sy_cur + dsy;
                        let x0 = sx as usize;
                        let y0 = sy as usize;
                        let dx = (sx - (x0 as f64)) as f32;
                        let dy = (sy - (y0 as f64)) as f32;
                        let r0 = y0 * rw + x0;
                        let r1 = r0 + rw;
                        let p00 = rgb_linear_luma[r0];
                        let p10 = rgb_linear_luma[r0 + 1];
                        let p01 = rgb_linear_luma[r1];
                        let p11 = rgb_linear_luma[r1 + 1];
                        sum += (p00 * (1.0 - dx) + p10 * dx) * (1.0 - dy)
                            + (p01 * (1.0 - dx) + p11 * dx) * dy;
                    }
                    let val = sum * inv_ss_area;
                    if val.is_finite() {
                        rgb_dst[rx_local] = val;
                        rgb_vdst[rx_local] = true;
                    }
                    sx_cur += m0;
                    sy_cur += m3;
                }
            } else if supersample == 1 {
                for rx_local in 0..roi_w {
                    if let Some(val) = sample_bilinear_f32(rgb_linear_luma, rw, rh, sx_cur, sy_cur)
                    {
                        rgb_dst[rx_local] = val as f32;
                        rgb_vdst[rx_local] = true;
                    }
                    sx_cur += m0;
                    sy_cur += m3;
                }
            } else {
                for rx_local in 0..roi_w {
                    let mut sum = 0.0_f64;
                    let mut ok = true;
                    for &(dsx, dsy) in &ss_offsets {
                        if let Some(val) =
                            sample_bilinear_f32(rgb_linear_luma, rw, rh, sx_cur + dsx, sy_cur + dsy)
                        {
                            sum += val;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        rgb_dst[rx_local] = (sum * f64::from(inv_ss_area)) as f32;
                        rgb_vdst[rx_local] = true;
                    }
                    sx_cur += m0;
                    sy_cur += m3;
                }
            }
            base_sx += m1;
            base_sy += m4;
        }
    }

    let (grad_rgb, g_rgb_valid, mut mags_rgb_sq) =
        compute_sobel_roi_f32(&warped_rgb, &rgb_valid, roi_w, roi_h);
    let (grad_ir, g_ir_valid, mut mags_ir_sq) =
        compute_sobel_strided_f32(ir_linear_luma, iw, roi_x0, roi_y0, roi_w, roi_h);
    if mags_rgb_sq.is_empty() || mags_ir_sq.is_empty() {
        return Vec::new();
    }
    let p90_rgb = p90_value_from_sq_f32(&mut mags_rgb_sq);
    let p90_ir = p90_value_from_sq_f32(&mut mags_ir_sq);
    let eta_rgb = (config.eta_p90_frac * p90_rgb).max(config.eta_floor.max(1e-6));
    let eta_ir = (config.eta_p90_frac * p90_ir).max(config.eta_floor.max(1e-6));
    let tau_abs = if config.min_epi_grad_energy > 0.0 {
        config.min_epi_grad_energy
    } else {
        (0.10 * p90_rgb).powi(2).max(1e-6)
    };

    let ngf_rgb = normalize_ngf_f32(&grad_rgb, &g_rgb_valid, eta_rgb);
    let ngf_ir = normalize_ngf_f32(&grad_ir, &g_ir_valid, eta_ir);

    let (pose_opt, ref_z) = match pose_mean_ref_z(pose) {
        Some(rz) => (pose, rz),
        None => (None, canonical_mean_ref_z()),
    };
    let r = config.patch_radius as isize;
    let Some(patch_side) = config
        .patch_radius
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
    else {
        return Vec::new();
    };
    let Some(patch_cells) = patch_side.checked_mul(patch_side) else {
        return Vec::new();
    };
    let patch_area = patch_cells as f64;
    let search_len = (2 * search_half + 1) as usize;
    let mut scores = vec![0.0_f64; search_len];
    let mut patch_rgb: Vec<[f32; 2]> = Vec::with_capacity(patch_cells);
    let mut out = Vec::with_capacity(RIGID_STEREO_VERTEX_COUNT);

    for v in &RIGID_STEREO_VERTICES {
        let (rx_f, ry_f) = rgb_landmarks[usize::from(v.id)];
        let (sx_f, sy_f) = seed_rgb_to_ir.apply(rx_f, ry_f);
        let sx = f64::from(sx_f);
        let sy = f64::from(sy_f);
        let Some(u_epi) = epipole.unit_dir_at([sx, sy]) else {
            continue;
        };
        let ux_f = u_epi[0] as f32;
        let uy_f = u_epi[1] as f32;
        let lx = sx - (roi_x0 as f64);
        let ly = sy - (roi_y0 as f64);

        // Fused epipolar-directional aperture gate and RGB NGF patch pre-sample.
        let mut dir_energy_sum = 0.0_f64;
        let mut grad_energy_sum = 0.0_f64;
        let mut patch_ok = true;
        patch_rgb.clear();
        if let Some(p) =
            patch_bilinear_interior(lx, ly, config.patch_radius, patch_side, roi_w, roi_h)
        {
            let (w00, w10, w01, w11) = (p.w00, p.w10, p.w01, p.w11);
            'ap_fast: for dy in 0..patch_side {
                let ry0 = (p.y0 + dy) * roi_w + p.x0;
                let ry1 = ry0 + roi_w;
                let v0 = &g_rgb_valid[ry0..ry0 + patch_side + 1];
                let v1 = &g_rgb_valid[ry1..ry1 + patch_side + 1];
                let g0 = &grad_rgb[ry0..ry0 + patch_side + 1];
                let g1 = &grad_rgb[ry1..ry1 + patch_side + 1];
                let n0 = &ngf_rgb[ry0..ry0 + patch_side + 1];
                let n1 = &ngf_rgb[ry1..ry1 + patch_side + 1];
                for dx in 0..patch_side {
                    if !(v0[dx] && v0[dx + 1] && v1[dx] && v1[dx + 1]) {
                        patch_ok = false;
                        break 'ap_fast;
                    }
                    let gx = w00 * g0[dx][0]
                        + w10 * g0[dx + 1][0]
                        + w01 * g1[dx][0]
                        + w11 * g1[dx + 1][0];
                    let gy = w00 * g0[dx][1]
                        + w10 * g0[dx + 1][1]
                        + w01 * g1[dx][1]
                        + w11 * g1[dx + 1][1];
                    let ng0 = w00 * n0[dx][0]
                        + w10 * n0[dx + 1][0]
                        + w01 * n1[dx][0]
                        + w11 * n1[dx + 1][0];
                    let ng1 = w00 * n0[dx][1]
                        + w10 * n0[dx + 1][1]
                        + w01 * n1[dx][1]
                        + w11 * n1[dx + 1][1];
                    if !(gx.is_finite() && gy.is_finite() && ng0.is_finite() && ng1.is_finite()) {
                        patch_ok = false;
                        break 'ap_fast;
                    }
                    let dir_g = f64::from(gx * ux_f + gy * uy_f);
                    dir_energy_sum += dir_g * dir_g;
                    grad_energy_sum += f64::from(gx * gx + gy * gy);
                    patch_rgb.push([ng0, ng1]);
                }
            }
        } else {
            'ap_slow: for dy in -r..=r {
                for dx in -r..=r {
                    let px = lx + (dx as f64);
                    let py = ly + (dy as f64);
                    let Some(g) =
                        sample_bilinear_vec2_f32(&grad_rgb, &g_rgb_valid, roi_w, roi_h, px, py)
                    else {
                        patch_ok = false;
                        break 'ap_slow;
                    };
                    let Some(ng) =
                        sample_bilinear_vec2_f32(&ngf_rgb, &g_rgb_valid, roi_w, roi_h, px, py)
                    else {
                        patch_ok = false;
                        break 'ap_slow;
                    };
                    let dir_g = f64::from(g[0] * ux_f + g[1] * uy_f);
                    dir_energy_sum += dir_g * dir_g;
                    grad_energy_sum += f64::from(g[0] * g[0] + g[1] * g[1]);
                    patch_rgb.push(ng);
                }
            }
        }
        if !patch_ok {
            continue;
        }
        let mean_dir_sq = dir_energy_sum / patch_area;
        let mean_grad_sq = grad_energy_sum / patch_area;
        if mean_dir_sq < tau_abs || mean_dir_sq < MIN_APERTURE_DIR_FRAC * mean_grad_sq {
            continue;
        }

        // 1D epipolar search maximizing contrast-inversion-invariant squared NGF.
        let mut all_valid = true;
        for (k, score_slot) in scores.iter_mut().enumerate() {
            let delta = (-search_half + k as isize) as f64;
            let shift_x = delta * u_epi[0];
            let shift_y = delta * u_epi[1];
            let mut sum_sq = 0.0_f32;
            if let Some(p) = patch_bilinear_interior(
                lx + shift_x,
                ly + shift_y,
                config.patch_radius,
                patch_side,
                roi_w,
                roi_h,
            ) {
                let (w00, w10, w01, w11) = (p.w00, p.w10, p.w01, p.w11);
                'ir_fast: for dy in 0..patch_side {
                    let ry0 = (p.y0 + dy) * roi_w + p.x0;
                    let ry1 = ry0 + roi_w;
                    let v0 = &g_ir_valid[ry0..ry0 + patch_side + 1];
                    let v1 = &g_ir_valid[ry1..ry1 + patch_side + 1];
                    let f0 = &ngf_ir[ry0..ry0 + patch_side + 1];
                    let f1 = &ngf_ir[ry1..ry1 + patch_side + 1];
                    let pr = &patch_rgb[dy * patch_side..(dy + 1) * patch_side];
                    for dx in 0..patch_side {
                        if !(v0[dx] && v0[dx + 1] && v1[dx] && v1[dx + 1]) {
                            all_valid = false;
                            break 'ir_fast;
                        }
                        let gi0 = w00 * f0[dx][0]
                            + w10 * f0[dx + 1][0]
                            + w01 * f1[dx][0]
                            + w11 * f1[dx + 1][0];
                        let gi1 = w00 * f0[dx][1]
                            + w10 * f0[dx + 1][1]
                            + w01 * f1[dx][1]
                            + w11 * f1[dx + 1][1];
                        let gr = pr[dx];
                        let dot = gr[0] * gi0 + gr[1] * gi1;
                        sum_sq += dot * dot;
                    }
                }
            } else {
                let mut pi = 0usize;
                for dy in -r..=r {
                    for dx in -r..=r {
                        let Some(gi) = sample_bilinear_vec2_f32(
                            &ngf_ir,
                            &g_ir_valid,
                            roi_w,
                            roi_h,
                            lx + (dx as f64) + shift_x,
                            ly + (dy as f64) + shift_y,
                        ) else {
                            all_valid = false;
                            break;
                        };
                        let gr = patch_rgb[pi];
                        let dot = gr[0] * gi[0] + gr[1] * gi[1];
                        sum_sq += dot * dot;
                        pi += 1;
                    }
                    if !all_valid {
                        break;
                    }
                }
            }
            if !all_valid {
                break;
            }
            *score_slot = f64::from(sum_sq) / patch_area;
        }
        if !all_valid {
            continue;
        }

        let mut k_best = 0usize;
        for k in 1..search_len {
            if scores[k] > scores[k_best] {
                k_best = k;
            }
        }
        if k_best == 0 || k_best + 1 >= search_len {
            continue;
        }
        let peak = scores[k_best];
        if !peak.is_finite() || peak < config.min_peak_score {
            continue;
        }

        // Peak-to-second-lobe prominence gate.
        let mut second_peak = f64::NEG_INFINITY;
        let mut min_score = f64::INFINITY;
        for (m, &sc) in scores.iter().enumerate() {
            min_score = min_score.min(sc);
            if m.abs_diff(k_best) < 2 {
                continue;
            }
            let left_ok = m == 0 || sc >= scores[m - 1];
            let right_ok = m + 1 == search_len || sc >= scores[m + 1];
            if left_ok && right_ok && sc > second_peak {
                second_peak = sc;
            }
        }
        let ref_floor = if second_peak.is_finite() {
            second_peak
        } else {
            min_score
        };
        if peak - ref_floor < config.min_prominence {
            continue;
        }

        // 3-point parabolic sub-pixel refinement.
        let ym = scores[k_best - 1];
        let y0 = scores[k_best];
        let yp = scores[k_best + 1];
        let denom = ym - 2.0 * y0 + yp;
        let sub = if denom.is_finite() && denom < -1e-12 {
            (0.5 * (ym - yp) / denom).clamp(-0.5, 0.5)
        } else {
            0.0
        };
        let delta_star = (-search_half as f64) + (k_best as f64) + sub;
        let ir_xy = [sx + delta_star * u_epi[0], sy + delta_star * u_epi[1]];
        if !ir_xy[0].is_finite() || !ir_xy[1].is_finite() {
            continue;
        }
        let dz = vertex_relief_cm(v, pose_opt, ref_z);
        out.push(StereoMatch {
            vertex_id: Some(v.id),
            rgb_xy: [f64::from(rx_f), f64::from(ry_f)],
            ir_xy,
            canon_relief_cm: dz,
            weight: peak.clamp(config.min_peak_score.min(1.0), 1.0),
        });
    }
    out
}

fn solve_homography_dlt_weighted(
    src_xy: &[[f64; 2]],
    dst_xy: &[[f64; 2]],
    weights: &[f64],
) -> Option<[[f64; 3]; 3]> {
    let (s_src, m_src, n_src) = hartley_normalize_2d_weighted(src_xy, weights)?;
    let (s_dst, m_dst, n_dst) = hartley_normalize_2d_weighted(dst_xy, weights)?;
    let mut rows = Vec::with_capacity(src_xy.len() * 2);
    for ((p, q), &w) in n_src.iter().zip(&n_dst).zip(weights) {
        if w <= 0.0 || !w.is_finite() {
            continue;
        }
        let sw = w.sqrt();
        let [x, y] = *p;
        let [xp, yp] = *q;
        rows.push([
            0.0,
            0.0,
            0.0,
            -sw * x,
            -sw * y,
            -sw,
            sw * yp * x,
            sw * yp * y,
            sw * yp,
        ]);
        rows.push([
            sw * x,
            sw * y,
            sw,
            0.0,
            0.0,
            0.0,
            -sw * xp * x,
            -sw * xp * y,
            -sw * xp,
        ]);
    }
    if rows.len() < 8 {
        return None;
    }
    // Exactly four correspondences produce an 8x9 homogeneous DLT system; pad
    // one zero row so the 9-column Householder QR preserves its 1D nullspace.
    if rows.len() == 8 {
        rows.push([0.0; 9]);
    }
    let r_cols = householder_qr_cols_9(&mut rows)?;
    let svd = jacobi_svd::<9>(&r_cols)?;
    let hv = svd.v_cols[8];
    let h_tilde = [
        [hv[0], hv[1], hv[2]],
        [hv[3], hv[4], hv[5]],
        [hv[6], hv[7], hv[8]],
    ];
    if det3_rows(&h_tilde).abs() <= MIN_HOMOGRAPHY_DET_NORM {
        return None;
    }
    let t_src = [
        [s_src, 0.0, -s_src * m_src[0]],
        [0.0, s_src, -s_src * m_src[1]],
        [0.0, 0.0, 1.0],
    ];
    let t_dst_inv = [
        [1.0 / s_dst, 0.0, m_dst[0]],
        [0.0, 1.0 / s_dst, m_dst[1]],
        [0.0, 0.0, 1.0],
    ];
    let mut h = normalize_frob_3x3(&mul_3x3_3x3(&mul_3x3_3x3(&t_dst_inv, &h_tilde), &t_src))?;
    let mut mean_w = 0.0;
    let mut cnt = 0usize;
    for (p, &w) in src_xy.iter().zip(weights) {
        if w > 0.0 {
            mean_w += h[2][0] * p[0] + h[2][1] * p[1] + h[2][2];
            cnt += 1;
        }
    }
    if cnt > 0 && mean_w < 0.0 {
        for row in &mut h {
            for val in row {
                *val = -*val;
            }
        }
    }
    Some(h)
}

/// Fit a Hartley-normalized homography via DLT and 6-iteration Huber-IRLS.
#[must_use]
pub fn fit_homography_irls(
    src_xy: &[[f64; 2]],
    dst_xy: &[[f64; 2]],
    base_weights: &[f64],
) -> Option<[[f64; 3]; 3]> {
    if src_xy.len() < 4 || src_xy.len() != dst_xy.len() || src_xy.len() != base_weights.len() {
        return None;
    }
    let pos_count = base_weights
        .iter()
        .filter(|&&w| w.is_finite() && w > 0.0)
        .count();
    if pos_count < 4 {
        return None;
    }
    let mut h = solve_homography_dlt_weighted(src_xy, dst_xy, base_weights)?;
    let mut eff_weights = base_weights.to_vec();
    let mut errs = vec![0.0_f64; src_xy.len()];

    for _ in 0..HOMOG_IRLS_ITERS {
        let mut active_errs = Vec::with_capacity(pos_count);
        for i in 0..src_xy.len() {
            if base_weights[i] <= 0.0 {
                errs[i] = 0.0;
                continue;
            }
            let proj = project_homog_2d(&h, src_xy[i])?;
            let e = (dst_xy[i][0] - proj[0]).hypot(dst_xy[i][1] - proj[1]);
            errs[i] = e;
            if e.is_finite() {
                active_errs.push(e);
            }
        }
        let mad = median_f64(&mut active_errs).unwrap_or(0.0) * MAD_TO_SIGMA;
        let delta = (HUBER_C * mad).max(0.25);
        for i in 0..src_xy.len() {
            if base_weights[i] <= 0.0 || !errs[i].is_finite() {
                eff_weights[i] = 0.0;
            } else if errs[i] <= delta {
                eff_weights[i] = base_weights[i];
            } else {
                eff_weights[i] = base_weights[i] * (delta / errs[i]);
            }
        }
        if let Some(h_next) = solve_homography_dlt_weighted(src_xy, dst_xy, &eff_weights) {
            h = h_next;
        }
    }
    // Verify positive-weight points still project cleanly.
    for (p, &w) in src_xy.iter().zip(base_weights) {
        if w > 0.0 && project_homog_2d(&h, *p).is_none() {
            return None;
        }
    }
    Some(h)
}

/// Evaluate signed Plane+Parallax 3D relief `S_relief`, yaw-corrected
/// distance-invariant `beta_relief`, and nested +1-DOF `delta_bic_pp`.
#[must_use]
pub fn evaluate_plane_plus_parallax(
    matches: &[StereoMatch],
    epipole: EpipoleDirection,
    iod_ir_px: f64,
    pose: Option<&Pose3D>,
    enroll_baseline_s_relief: Option<f64>,
) -> StereoReliefMetrics {
    if !iod_ir_px.is_finite() || iod_ir_px <= MIN_IOD_PX {
        return abstained_relief(StereoAbstainReason::InvalidInput, 0, 0, 0, None, None);
    }
    let valid_matches: Vec<&StereoMatch> = matches
        .iter()
        .filter(|m| {
            m.rgb_xy[0].is_finite()
                && m.rgb_xy[1].is_finite()
                && m.ir_xy[0].is_finite()
                && m.ir_xy[1].is_finite()
                && m.canon_relief_cm.is_finite()
                && m.weight.is_finite()
                && m.weight > 0.0
        })
        .collect();
    let n = valid_matches.len();
    if n < MIN_STEREO_MATCHES {
        return abstained_relief(
            StereoAbstainReason::InsufficientMatches,
            n,
            0,
            0,
            None,
            None,
        );
    }

    let (pose_opt, ref_z_pose) = match pose_mean_ref_z(pose) {
        Some(rz) => (pose, rz),
        None => (None, canonical_mean_ref_z()),
    };

    let mut is_ref = Vec::with_capacity(n);
    let mut is_forehead_center = Vec::with_capacity(n);
    let mut dz = Vec::with_capacity(n);
    let mut src_xy = Vec::with_capacity(n);
    let mut dst_xy = Vec::with_capacity(n);
    let mut ref_count = 0usize;
    let mut prot_count = 0usize;

    for m in &valid_matches {
        src_xy.push(m.rgb_xy);
        dst_xy.push(m.ir_xy);
        if let Some(v) = m.vertex_id.and_then(vertex_by_id) {
            is_ref.push(v.is_reference_plane);
            is_forehead_center.push(
                v.pos_w_cm[0].abs() < FOREHEAD_CENTER_MAX_ABS_X_CM
                    && v.pos_w_cm[1] < FOREHEAD_CENTER_MAX_Y_CM,
            );
            if v.is_reference_plane {
                ref_count += 1;
            } else {
                prot_count += 1;
            }
            if pose_opt.is_some() {
                dz.push(vertex_relief_cm(v, pose_opt, ref_z_pose));
            } else {
                dz.push(m.canon_relief_cm);
            }
        } else {
            let ref_flag = m.canon_relief_cm <= DEFAULT_CANON_REF_PROTRUDING_CUTOFF_CM;
            is_ref.push(ref_flag);
            is_forehead_center.push(false);
            if ref_flag {
                ref_count += 1;
            } else {
                prot_count += 1;
            }
            dz.push(m.canon_relief_cm);
        }
    }

    let h_weights: Vec<f64> = if ref_count >= MIN_REF_PLANE_FOR_WEIGHTED_H {
        valid_matches
            .iter()
            .zip(&is_ref)
            .map(|(m, &r)| {
                if r {
                    m.weight
                } else {
                    m.weight * PROTRUDING_HOMOGRAPHY_BASE_WEIGHT
                }
            })
            .collect()
    } else {
        valid_matches.iter().map(|m| m.weight).collect()
    };

    let Some(h) = fit_homography_irls(&src_xy, &dst_xy, &h_weights) else {
        return abstained_relief(
            StereoAbstainReason::HomographyFailed,
            n,
            ref_count,
            prot_count,
            None,
            None,
        );
    };

    let mut parallax = Vec::with_capacity(n);
    let mut r_perp = Vec::with_capacity(n);
    for i in 0..n {
        let Some(proj) = project_homog_2d(&h, src_xy[i]) else {
            return abstained_relief(
                StereoAbstainReason::HomographyFailed,
                n,
                ref_count,
                prot_count,
                Some(h),
                None,
            );
        };
        let Some(u) = epipole.unit_dir_at(dst_xy[i]) else {
            return abstained_relief(
                StereoAbstainReason::InvalidEpipole,
                n,
                ref_count,
                prot_count,
                Some(h),
                None,
            );
        };
        let rx = dst_xy[i][0] - proj[0];
        let ry = dst_xy[i][1] - proj[1];
        parallax.push(rx * u[0] + ry * u[1]);
        r_perp.push(-rx * u[1] + ry * u[0]);
    }

    let mut perp_copy = r_perp.clone();
    let Some(med_perp) = median_f64(&mut perp_copy) else {
        return abstained_relief(
            StereoAbstainReason::InvalidInput,
            n,
            ref_count,
            prot_count,
            Some(h),
            None,
        );
    };
    let mut perp_dev: Vec<f64> = r_perp.iter().map(|&v| (v - med_perp).abs()).collect();
    let mad_perp = median_f64(&mut perp_dev).unwrap_or(0.0);
    let sigma_perp = (MAD_TO_SIGMA * mad_perp).max(MIN_SIGMA_PERP_PX);

    if sigma_perp > MAX_SIGMA_PERP_IOD_FRAC * iod_ir_px {
        return abstained_relief(
            StereoAbstainReason::HighEpipolarNoise,
            n,
            ref_count,
            prot_count,
            Some(h),
            Some(sigma_perp),
        );
    }
    if let Some(s_enr) = enroll_baseline_s_relief {
        if !s_enr.is_finite() || s_enr.abs() < MIN_ENROLL_BASELINE_S_RELIEF {
            return abstained_relief(
                StereoAbstainReason::SubThresholdBaseline,
                n,
                ref_count,
                prot_count,
                Some(h),
                Some(sigma_perp),
            );
        }
    }

    // Scale weights so sum(w_tilde) == n (exact identity when all weights are 1.0).
    let raw_w_sum: f64 = valid_matches.iter().map(|m| m.weight).sum();
    if !raw_w_sum.is_finite() || raw_w_sum <= 1e-18 {
        return abstained_relief(
            StereoAbstainReason::InvalidInput,
            n,
            ref_count,
            prot_count,
            Some(h),
            Some(sigma_perp),
        );
    }
    let w_scale = (n as f64) / raw_w_sum;
    let w: Vec<f64> = valid_matches.iter().map(|m| m.weight * w_scale).collect();
    let p_bar = parallax.iter().zip(&w).map(|(&p, &wi)| wi * p).sum::<f64>() / (n as f64);
    let z_bar = dz.iter().zip(&w).map(|(&z, &wi)| wi * z).sum::<f64>() / (n as f64);

    let mut s_pz = 0.0_f64;
    let mut s_zz = 0.0_f64;
    let mut s_w2z2 = 0.0_f64;
    let mut sse_planar = 0.0_f64;
    for i in 0..n {
        let dp = parallax[i] - p_bar;
        let ddz = dz[i] - z_bar;
        let wi = w[i];
        s_pz += wi * dp * ddz;
        s_zz += wi * ddz * ddz;
        s_w2z2 += wi * wi * ddz * ddz;
        sse_planar += wi * dp * dp;
    }
    if !s_zz.is_finite() || s_zz <= MIN_RELIEF_VAR || !s_w2z2.is_finite() || s_w2z2 <= 1e-18 {
        return abstained_relief(
            StereoAbstainReason::DegenerateRelief,
            n,
            ref_count,
            prot_count,
            Some(h),
            Some(sigma_perp),
        );
    }

    let beta_raw = s_pz / s_zz;
    let s_relief = s_pz / (sigma_perp * s_w2z2.sqrt());
    let yaw_cos = pose_opt.map_or(1.0, |p| {
        f64::from(p.yaw_deg).to_radians().cos().max(YAW_COS_FLOOR)
    });
    let iod_ir_3d = iod_ir_px / yaw_cos;
    let beta_relief = s_pz / (iod_ir_3d * iod_ir_3d * s_zz);

    let mut sse_pp = 0.0_f64;
    let mut nasal_w = 0.0_f64;
    let mut nasal_p_sum = 0.0_f64;
    let mut nasal_sq_sum = 0.0_f64;
    let mut ref_w = 0.0_f64;
    let mut ref_sq_sum = 0.0_f64;
    let mut fh_sum = 0.0_f64;
    let mut fh_count = 0usize;
    let mut nasal_raw_sum = 0.0_f64;
    let mut nasal_raw_count = 0usize;

    for i in 0..n {
        let dp = parallax[i] - p_bar;
        let ddz = dz[i] - z_bar;
        let err_pp = dp - beta_raw * ddz;
        let wi = w[i];
        sse_pp += wi * err_pp * err_pp;
        if is_ref[i] {
            ref_w += wi;
            ref_sq_sum += wi * parallax[i] * parallax[i];
        } else {
            nasal_w += wi;
            nasal_p_sum += wi * parallax[i];
            nasal_sq_sum += wi * parallax[i] * parallax[i];
            nasal_raw_sum += parallax[i];
            nasal_raw_count += 1;
        }
        if is_forehead_center[i] {
            fh_sum += parallax[i];
            fh_count += 1;
        }
    }

    let delta_bic_pp = (sse_planar - sse_pp) / (sigma_perp * sigma_perp) - (n as f64).ln();
    let relief_r2 = (sse_planar > 1e-12).then_some(1.0 - sse_pp / sse_planar);
    let pp_residual_rms_px = Some((sse_pp / (n as f64)).sqrt());
    let nasal_mean_parallax_px = (nasal_w > 0.0).then_some(nasal_p_sum / nasal_w);
    let nasal_rms_residual_px = (nasal_w > 0.0).then_some((nasal_sq_sum / nasal_w).sqrt());
    let ref_plane_parallax_rms_px = (ref_w > 0.0).then_some((ref_sq_sum / ref_w).sqrt());
    let nasal_minus_forehead_px = (nasal_raw_count > 0 && fh_count > 0)
        .then_some(nasal_raw_sum / (nasal_raw_count as f64) - fh_sum / (fh_count as f64));

    StereoReliefMetrics {
        match_count: n,
        ref_plane_count: ref_count,
        protruding_count: prot_count,
        homography_rgb_to_ir: Some(h),
        sigma_perp_px: Some(sigma_perp),
        s_relief: s_relief.is_finite().then_some(s_relief),
        beta_relief: beta_relief.is_finite().then_some(beta_relief),
        beta_raw_px_per_cm: beta_raw.is_finite().then_some(beta_raw),
        sse_planar: sse_planar.is_finite().then_some(sse_planar),
        sse_pp: sse_pp.is_finite().then_some(sse_pp),
        delta_bic_pp: delta_bic_pp.is_finite().then_some(delta_bic_pp),
        relief_r2,
        pp_residual_rms_px,
        nasal_mean_parallax_px,
        nasal_rms_residual_px,
        ref_plane_parallax_rms_px,
        nasal_minus_forehead_px,
        abstain_reason: None,
    }
}

/// Compute positive-`kappa` isotropic virtual-RGB-pixel bulk disparity under
/// `X_IR = R * X_RGB + t`.
#[must_use]
pub fn compute_bulk_disparity_px(
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    k_rgb: CameraIntrinsics,
    k_ir: CameraIntrinsics,
    r_rgb_to_ir: &[[f64; 3]; 3],
    t_unit_rgb_to_ir: [f64; 3],
) -> Option<(f64, [f64; 2])> {
    if rgb_pts.is_empty()
        || rgb_pts.len() != ir_pts.len()
        || !k_valid(k_rgb)
        || !k_valid(k_ir)
        || !t_unit_rgb_to_ir.iter().all(|v| v.is_finite())
        || !r_rgb_to_ir
            .iter()
            .flat_map(|r| r.iter())
            .all(|v| v.is_finite())
    {
        return None;
    }
    let rt = transpose_3x3(r_rgb_to_ir);
    let rt_t = mul_3x3_vec3(&rt, t_unit_rgb_to_ir);
    let u_norm = rt_t[0].hypot(rt_t[1]);
    if !u_norm.is_finite() || u_norm <= MIN_EPIPOLE_NORM {
        return None;
    }
    let u_epi_rgb = [rt_t[0] / u_norm, rt_t[1] / u_norm];
    let h_inf = mul_3x3_3x3(&mul_3x3_3x3(&k_mat(k_rgb), &rt), &k_inv(k_ir));

    let mut shifts = Vec::with_capacity(rgb_pts.len());
    for (&xr, &xi) in rgb_pts.iter().zip(ir_pts) {
        if !xr[0].is_finite() || !xr[1].is_finite() || !xi[0].is_finite() || !xi[1].is_finite() {
            continue;
        }
        if let Some(mapped) = project_homog_2d(&h_inf, xi) {
            let d = (mapped[0] - xr[0]) * u_epi_rgb[0] + (mapped[1] - xr[1]) * u_epi_rgb[1];
            if d.is_finite() {
                shifts.push(d);
            }
        }
    }
    let d_meas = median_f64(&mut shifts)?;
    Some((d_meas, u_epi_rgb))
}

fn yaw_corrected_iod_px(obs: &BulkScaleObservation) -> Option<f64> {
    if !obs.iod_rgb_px.is_finite() || obs.iod_rgb_px <= MIN_IOD_PX {
        return None;
    }
    let yaw_cos = match obs.yaw_deg {
        Some(y) if y.is_finite() => y.to_radians().cos().max(YAW_COS_FLOOR),
        Some(_) => return None,
        None => 1.0,
    };
    let iod_3d = obs.iod_rgb_px / yaw_cos;
    iod_3d.is_finite().then_some(iod_3d)
}

/// Fit the isotropic pixel-space bulk scale model `(delta0, kappa)` with
/// `SingleDepthAnchor` fallback when enrollment IOD span is below `12%`.
#[must_use]
pub fn fit_bulk_scale_model(
    observations: &[BulkScaleObservation],
    c_x_rgb: f64,
    fit_alpha_x: bool,
) -> Option<BulkScaleCalibration> {
    if observations.len() < 2 || !c_x_rgb.is_finite() {
        return None;
    }
    let mut rows = Vec::with_capacity(observations.len());
    let mut iods = Vec::with_capacity(observations.len());
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    for obs in observations {
        if !obs.d_meas_px.is_finite() || !obs.face_center_rgb_x.is_finite() {
            return None;
        }
        let iod_3d = yaw_corrected_iod_px(obs)?;
        iods.push(iod_3d);
        min_x = min_x.min(obs.face_center_rgb_x);
        max_x = max_x.max(obs.face_center_rgb_x);
        rows.push((obs.face_center_rgb_x - c_x_rgb, iod_3d, obs.d_meas_px));
    }
    let mut iods_sorted = iods.clone();
    let med_iod = median_f64(&mut iods_sorted)?;
    if med_iod <= MIN_IOD_PX {
        return None;
    }
    let min_iod = iods.iter().copied().fold(f64::INFINITY, f64::min);
    let max_iod = iods.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span_frac = (max_iod - min_iod) / med_iod;

    if span_frac < MIN_BULK_IOD_SPAN_FRAC {
        let mut ds: Vec<f64> = rows.iter().map(|r| r.2).collect();
        let d_enroll = median_f64(&mut ds)?;
        let mut devs: Vec<f64> = rows.iter().map(|r| (r.2 - d_enroll).abs()).collect();
        let mad = median_f64(&mut devs).unwrap_or(0.0) * MAD_TO_SIGMA;
        return Some(BulkScaleCalibration::SingleDepthAnchor {
            iod_enroll_px: med_iod,
            d_enroll_px: d_enroll,
            residual_mad_px: mad,
        });
    }

    // Attempt 3-parameter [delta0, alpha_x, kappa] if requested and horizontal span suffices.
    let use_alpha = fit_alpha_x && rows.len() >= 6 && (max_x - min_x) >= MIN_BULK_X_SPAN_PX;
    let mut params = [0.0_f64; 3]; // [delta0, alpha_x, kappa]
    let mut used_alpha = false;
    let mut weights = vec![1.0_f64; rows.len()];

    for _ in 0..HOMOG_IRLS_ITERS {
        let solved = if use_alpha {
            let mut ata = [[0.0; 3]; 3];
            let mut atb = [0.0; 3];
            for (&(dx, iod, d), &w) in rows.iter().zip(&weights) {
                let x = [1.0, dx, iod];
                for r in 0..3 {
                    atb[r] += w * x[r] * d;
                    for c in 0..3 {
                        ata[r][c] += w * x[r] * x[c];
                    }
                }
            }
            solve_linear::<3>(&ata, &atb).inspect(|_| {
                used_alpha = true;
            })
        } else {
            None
        };
        if let Some(p3) = solved {
            params = p3;
        } else {
            let mut ata = [[0.0; 2]; 2];
            let mut atb = [0.0; 2];
            for (&(_, iod, d), &w) in rows.iter().zip(&weights) {
                ata[0][0] += w;
                ata[0][1] += w * iod;
                ata[1][0] += w * iod;
                ata[1][1] += w * iod * iod;
                atb[0] += w * d;
                atb[1] += w * iod * d;
            }
            let p2 = solve_linear::<2>(&ata, &atb)?;
            params = [p2[0], 0.0, p2[1]];
            used_alpha = false;
        }
        let abs_res: Vec<f64> = rows
            .iter()
            .map(|&(dx, iod, d)| (d - (params[0] + params[1] * dx + params[2] * iod)).abs())
            .collect();
        weights = huber_weights_from_abs(&abs_res, 0.25);
    }

    if !params.iter().all(|v| v.is_finite()) || params[2] <= 1e-6 {
        return None;
    }
    let mut abs_res: Vec<f64> = rows
        .iter()
        .map(|&(dx, iod, d)| (d - (params[0] + params[1] * dx + params[2] * iod)).abs())
        .collect();
    let mad = median_f64(&mut abs_res).unwrap_or(0.0) * MAD_TO_SIGMA;
    Some(BulkScaleCalibration::FullLinear {
        delta0_px: params[0],
        kappa: params[2],
        alpha_x: if used_alpha { params[1] } else { 0.0 },
        c_x_rgb,
        residual_mad_px: mad,
    })
}

/// Evaluate a live observation against a fitted [`BulkScaleCalibration`].
#[must_use]
pub fn evaluate_bulk_scale(
    calib: &BulkScaleCalibration,
    obs: &BulkScaleObservation,
) -> Option<BulkScaleEvaluation> {
    if !obs.d_meas_px.is_finite() || !obs.face_center_rgb_x.is_finite() {
        return None;
    }
    let iod_px_3d = yaw_corrected_iod_px(obs)?;
    match *calib {
        BulkScaleCalibration::FullLinear {
            delta0_px,
            kappa,
            alpha_x,
            c_x_rgb,
            ..
        } => {
            if !kappa.is_finite() || kappa <= 1e-6 || !delta0_px.is_finite() || !alpha_x.is_finite()
            {
                return None;
            }
            let ratio = (obs.d_meas_px - delta0_px - alpha_x * (obs.face_center_rgb_x - c_x_rgb))
                / (kappa * iod_px_3d);
            Some(BulkScaleEvaluation {
                iod_px_3d,
                kappa_ratio: ratio.is_finite().then_some(ratio),
                scale_decoupled: true,
                depth_extrapolated: false,
            })
        }
        BulkScaleCalibration::SingleDepthAnchor {
            iod_enroll_px,
            d_enroll_px,
            ..
        } => {
            if !iod_enroll_px.is_finite() || iod_enroll_px <= MIN_IOD_PX || !d_enroll_px.is_finite()
            {
                return None;
            }
            let depth_extrapolated =
                ((iod_px_3d / iod_enroll_px) - 1.0).abs() > MAX_ANCHOR_EXTRAPOLATION_FRAC;
            let kappa_ratio = if depth_extrapolated || d_enroll_px.abs() <= 1e-3 {
                None
            } else {
                let r = (obs.d_meas_px / d_enroll_px) * (iod_enroll_px / iod_px_3d);
                r.is_finite().then_some(r)
            };
            Some(BulkScaleEvaluation {
                iod_px_3d,
                kappa_ratio,
                scale_decoupled: false,
                depth_extrapolated,
            })
        }
    }
}

fn dlt_degeneracy_separated(s0: f64, s7: f64, s8: f64) -> (f64, bool) {
    let ratio = s7 / s8.max(1e-30);
    let separated = s0.is_finite()
        && s7.is_finite()
        && s8.is_finite()
        && s7 > 1e-10 * s0
        && ratio >= MIN_DLT_S7_OVER_S8;
    (ratio, separated)
}

fn normalized_dlt_degeneracy_check(
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
) -> Option<(f64, bool)> {
    let n = rgb_pts.len();
    if n < 9 || n != ir_pts.len() {
        return None;
    }
    let unit_w = vec![1.0_f64; n];
    let (_, _, n_rgb) = hartley_normalize_2d_weighted(rgb_pts, &unit_w)?;
    let (_, _, n_ir) = hartley_normalize_2d_weighted(ir_pts, &unit_w)?;
    let mut a_rows = Vec::with_capacity(n);
    for (p, q) in n_rgb.iter().zip(&n_ir) {
        let [u, v] = *p;
        let [up, vp] = *q;
        a_rows.push([up * u, up * v, up, vp * u, vp * v, vp, u, v, 1.0]);
    }
    let r_cols = householder_qr_cols_9(&mut a_rows)?;
    let svd_a = jacobi_svd::<9>(&r_cols)?;
    Some(dlt_degeneracy_separated(
        svd_a.sigmas[0],
        svd_a.sigmas[7],
        svd_a.sigmas[8],
    ))
}

fn weighted_sampson_cost(
    f: &[[f64; 3]; 3],
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    weights: &[f64],
) -> f64 {
    let mut cost = 0.0;
    for ((&x, &xp), &wi) in rgb_pts.iter().zip(ir_pts).zip(weights) {
        if wi <= 0.0 {
            continue;
        }
        if let Some((e, _)) = sampson_signed_and_rek(f, x, xp) {
            cost += wi * e * e;
        } else {
            return f64::INFINITY;
        }
    }
    cost
}

/// Fit a unit-norm rank-2 fundamental matrix via Bartoli-Sturm 7-DOF Sampson LM.
///
/// Requires at least `n >= 9` finite correspondences (so Householder QR yields
/// a full `9 x 9` upper-triangular system and exact `s[7] / s[8]` ratio). When
/// `relief_hint` is `None`, the returned epipole uses the deterministic
/// largest-magnitude-component-positive sign convention.
#[must_use]
pub fn fit_fundamental_sampson_lm(
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    relief_hint: Option<&[f64]>,
) -> Option<FundamentalFit> {
    let n = rgb_pts.len();
    if n < 9 || n != ir_pts.len() {
        return None;
    }
    let unit_w = vec![1.0_f64; n];
    let (s_rgb, m_rgb, n_rgb) = hartley_normalize_2d_weighted(rgb_pts, &unit_w)?;
    let (s_ir, m_ir, n_ir) = hartley_normalize_2d_weighted(ir_pts, &unit_w)?;
    let t_rgb = [
        [s_rgb, 0.0, -s_rgb * m_rgb[0]],
        [0.0, s_rgb, -s_rgb * m_rgb[1]],
        [0.0, 0.0, 1.0],
    ];
    let t_ir = [
        [s_ir, 0.0, -s_ir * m_ir[0]],
        [0.0, s_ir, -s_ir * m_ir[1]],
        [0.0, 0.0, 1.0],
    ];

    // Step 1: Unweighted normalized 8-pt DLT via Householder QR to measure exact s[7] / s[8].
    let mut a_rows = Vec::with_capacity(n);
    for (p, q) in n_rgb.iter().zip(&n_ir) {
        let [u, v] = *p;
        let [up, vp] = *q;
        a_rows.push([up * u, up * v, up, vp * u, vp * v, vp, u, v, 1.0]);
    }
    let r_cols = householder_qr_cols_9(&mut a_rows)?;
    let svd_a = jacobi_svd::<9>(&r_cols)?;
    let (dlt_s7_over_s8, dlt_separated) =
        dlt_degeneracy_separated(svd_a.sigmas[0], svd_a.sigmas[7], svd_a.sigmas[8]);
    let fv0 = svd_a.v_cols[8];
    let mut f_tilde = [
        [fv0[0], fv0[1], fv0[2]],
        [fv0[3], fv0[4], fv0[5]],
        [fv0[6], fv0[7], fv0[8]],
    ];

    // Record initial DLT rank-2 Sampson & Kanatani REK errors.
    // Normalize U to det(U) = +1 by flipping only its unused third column so
    // F = u0*cos(phi)*v0^T + u1*sin(phi)*v1^T is unchanged and subsequent
    // nearest_so3 projections never reflect the first two columns.
    let ensure_proper_u_rank2 = |u: &mut [[f64; 3]; 3]| {
        if det3_rows(u) < 0.0 {
            for row in u.iter_mut() {
                row[2] = -row[2];
            }
        }
    };
    let (mut u_f, s_f, mut v_f) = svd_3x3_so3(&f_tilde)?;
    ensure_proper_u_rank2(&mut u_f);
    let mut phi = s_f[1].atan2(s_f[0]).clamp(PHI_MIN_RAD, PHI_MAX_RAD);
    f_tilde = f_from_uv_phi(&u_f, &v_f, phi);
    let f_dlt_px = enforce_exact_rank2_unit_norm(&f_from_t_mat(&t_ir, &f_tilde, &t_rgb))?.0;
    let (dlt_sampson_rms_px, dlt_kanatani_rek_px) =
        sampson_and_rek_rms(&f_dlt_px, rgb_pts, ir_pts)?;

    // 3 Huber-IRLS passes of normalized DLT weighted by pixel-space Sampson error.
    let mut f_cur_px = f_dlt_px;
    for _ in 0..3 {
        let abs_e: Vec<f64> = rgb_pts
            .iter()
            .zip(ir_pts)
            .map(|(&x, &xp)| sampson_signed_and_rek(&f_cur_px, x, xp).map_or(0.0, |(r, _)| r.abs()))
            .collect();
        let w = huber_weights_from_abs(&abs_e, 0.5);
        let mut w_rows = Vec::with_capacity(n);
        for ((p, q), &wi) in n_rgb.iter().zip(&n_ir).zip(&w) {
            if wi <= 0.0 {
                continue;
            }
            let sw = wi.sqrt();
            let [u, v] = *p;
            let [up, vp] = *q;
            w_rows.push([
                sw * up * u,
                sw * up * v,
                sw * up,
                sw * vp * u,
                sw * vp * v,
                sw * vp,
                sw * u,
                sw * v,
                sw,
            ]);
        }
        if let Some(rc) = householder_qr_cols_9(&mut w_rows) {
            if let Some(svd_w) = jacobi_svd::<9>(&rc) {
                let fw = svd_w.v_cols[8];
                let ft = [
                    [fw[0], fw[1], fw[2]],
                    [fw[3], fw[4], fw[5]],
                    [fw[6], fw[7], fw[8]],
                ];
                if let Some((mut uw, sw_f, vw)) = svd_3x3_so3(&ft) {
                    ensure_proper_u_rank2(&mut uw);
                    let phiw = sw_f[1].atan2(sw_f[0]).clamp(PHI_MIN_RAD, PHI_MAX_RAD);
                    let ftw = f_from_uv_phi(&uw, &vw, phiw);
                    if let Some((fpx_w, _)) =
                        enforce_exact_rank2_unit_norm(&f_from_t_mat(&t_ir, &ftw, &t_rgb))
                    {
                        let cost_w = weighted_sampson_cost(&fpx_w, rgb_pts, ir_pts, &w);
                        let cost_cur = weighted_sampson_cost(&f_cur_px, rgb_pts, ir_pts, &w);
                        if cost_w < cost_cur {
                            u_f = uw;
                            v_f = vw;
                            phi = phiw;
                            f_cur_px = fpx_w;
                        }
                    }
                }
            }
        }
    }

    // Step 2: Bartoli-Sturm 7-DOF LM in Hartley-normalized space minimizing pixel Huber-Sampson.
    let eval_residuals =
        |u: &[[f64; 3]; 3], v: &[[f64; 3]; 3], ph: f64, sqrt_w: &[f64]| -> Option<Vec<f64>> {
            let fpx = f_from_t_mat(&t_ir, &f_from_uv_phi(u, v, ph), &t_rgb);
            let mut res = Vec::with_capacity(n);
            for ((&x, &xp), &sw) in rgb_pts.iter().zip(ir_pts).zip(sqrt_w) {
                let (e, _) = sampson_signed_and_rek(&fpx, x, xp)?;
                res.push(sw * e);
            }
            Some(res)
        };
    let cost_of = |res: &[f64]| -> f64 { res.iter().map(|&r| r * r).sum() };

    let abs_init: Vec<f64> = rgb_pts
        .iter()
        .zip(ir_pts)
        .map(|(&x, &xp)| sampson_signed_and_rek(&f_cur_px, x, xp).map_or(0.0, |(r, _)| r.abs()))
        .collect();
    let mut sqrt_w: Vec<f64> = huber_weights_from_abs(&abs_init, 0.5)
        .into_iter()
        .map(f64::sqrt)
        .collect();
    let mut r_cur = eval_residuals(&u_f, &v_f, phi, &sqrt_w)?;
    let mut cur_cost = cost_of(&r_cur);
    let mut lambda = 1e-3_f64;
    let mut last_jtj = [[0.0; 7]; 7];

    'lm: for _ in 0..25 {
        let mut jtj = [[0.0; 7]; 7];
        let mut jtr = [0.0; 7];
        let mut cols_j: [Vec<f64>; 7] = std::array::from_fn(|_| Vec::with_capacity(n));
        let mut jac_ok = true;
        for p in 0..7 {
            let mut rp = None;
            let mut rm = None;
            for sign in [1.0_f64, -1.0_f64] {
                let (up, vp, pp) = if p < 3 {
                    let mut d = [0.0; 3];
                    d[p] = sign * LM_FD_EPS;
                    (mul_3x3_3x3(&u_f, &rodrigues_exp(d)), v_f, phi)
                } else if p < 6 {
                    let mut d = [0.0; 3];
                    d[p - 3] = sign * LM_FD_EPS;
                    (u_f, mul_3x3_3x3(&v_f, &rodrigues_exp(d)), phi)
                } else {
                    (
                        u_f,
                        v_f,
                        (phi + sign * LM_FD_EPS).clamp(PHI_MIN_RAD, PHI_MAX_RAD),
                    )
                };
                if let Some(res) = eval_residuals(&up, &vp, pp, &sqrt_w) {
                    if sign > 0.0 {
                        rp = Some(res);
                    } else {
                        rm = Some(res);
                    }
                }
            }
            let (Some(rp), Some(rm)) = (rp, rm) else {
                jac_ok = false;
                break;
            };
            let inv_2e = 0.5 / LM_FD_EPS;
            for i in 0..n {
                cols_j[p].push((rp[i] - rm[i]) * inv_2e);
            }
        }
        if !jac_ok {
            break;
        }
        for a in 0..7 {
            let acc_r: f64 = cols_j[a].iter().zip(&r_cur).map(|(&ja, &rc)| ja * rc).sum();
            jtr[a] = acc_r;
            for b in a..7 {
                let acc: f64 = cols_j[a]
                    .iter()
                    .zip(&cols_j[b])
                    .map(|(&ja, &jb)| ja * jb)
                    .sum();
                jtj[a][b] = acc;
                jtj[b][a] = acc;
            }
        }
        last_jtj = jtj;

        let mut accepted = false;
        for _ in 0..8 {
            let mut damped = jtj;
            for (k, row) in damped.iter_mut().enumerate() {
                row[k] += lambda * row[k].max(1e-6);
            }
            let neg_jtr: [f64; 7] = std::array::from_fn(|k| -jtr[k]);
            let Some(xi) = solve_linear::<7>(&damped, &neg_jtr) else {
                lambda *= 10.0;
                continue;
            };
            let dw_u = [xi[0], xi[1], xi[2]];
            let dw_v = [xi[3], xi[4], xi[5]];
            if norm3(dw_u) > 0.5 || norm3(dw_v) > 0.5 || xi[6].abs() > 0.5 {
                lambda *= 10.0;
                continue;
            }
            let u_raw = mul_3x3_3x3(&u_f, &rodrigues_exp(dw_u));
            let v_raw = mul_3x3_3x3(&v_f, &rodrigues_exp(dw_v));
            let u_cand = nearest_so3(&u_raw).unwrap_or(u_raw);
            let v_cand = nearest_so3(&v_raw).unwrap_or(v_raw);
            let phi_cand = (phi + xi[6]).clamp(PHI_MIN_RAD, PHI_MAX_RAD);
            if let Some(r_cand) = eval_residuals(&u_cand, &v_cand, phi_cand, &sqrt_w) {
                let cand_cost = cost_of(&r_cand);
                if cand_cost < cur_cost {
                    let improvement = cur_cost - cand_cost;
                    u_f = u_cand;
                    v_f = v_cand;
                    phi = phi_cand;
                    // Refresh Huber weights on accepted step.
                    let fpx = f_from_t_mat(&t_ir, &f_from_uv_phi(&u_f, &v_f, phi), &t_rgb);
                    let abs_e: Vec<f64> = rgb_pts
                        .iter()
                        .zip(ir_pts)
                        .map(|(&x, &xp)| {
                            sampson_signed_and_rek(&fpx, x, xp).map_or(0.0, |(r, _)| r.abs())
                        })
                        .collect();
                    sqrt_w = huber_weights_from_abs(&abs_e, 0.5)
                        .into_iter()
                        .map(f64::sqrt)
                        .collect();
                    if let Some(r_ref) = eval_residuals(&u_f, &v_f, phi, &sqrt_w) {
                        r_cur = r_ref;
                        cur_cost = cost_of(&r_cur);
                    } else {
                        r_cur = r_cand;
                        cur_cost = cand_cost;
                    }
                    lambda = (lambda * 0.3).max(1e-12);
                    accepted = true;
                    if improvement <= 1e-10 * cur_cost.max(1.0) {
                        break 'lm;
                    }
                    break;
                }
            }
            lambda *= 10.0;
        }
        if !accepted || lambda > 1e10 {
            break;
        }
    }

    let (f_final, raw_epipole) = enforce_exact_rank2_unit_norm(&f_from_t_mat(
        &t_ir,
        &f_from_uv_phi(&u_f, &v_f, phi),
        &t_rgb,
    ))?;
    let epipole_ir = orient_epipole_sign(raw_epipole, rgb_pts, ir_pts, relief_hint);
    let (sampson_rms_px, kanatani_rek_px) = sampson_and_rek_rms(&f_final, rgb_pts, ir_pts)?;
    let hessian_cond = hessian_condition_number::<7>(&last_jtj);
    let tier = if dlt_separated && hessian_cond < MAX_HESSIAN_COND {
        CalibrationTier::TierBProjective3D
    } else {
        CalibrationTier::TierABaselineAxis
    };

    Some(FundamentalFit {
        f: f_final,
        epipole_ir,
        dlt_sampson_rms_px,
        sampson_rms_px,
        dlt_kanatani_rek_px,
        kanatani_rek_px,
        dlt_s7_over_s8,
        hessian_cond,
        tier,
    })
}

/// Fit minimal 5-DOF identifiable co-planar `T_z = 0` extrinsics
/// `(omega, theta_b, gamma_f)` with `t_unit = [cos theta_b, sin theta_b, 0.0]`.
#[must_use]
pub fn fit_coplanar_extrinsics_tz0(
    rgb_pts: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    k_rgb: CameraIntrinsics,
    ir_cx: f64,
    ir_cy: f64,
    gamma_f_init: f64,
    theta_b_init_rad: Option<f64>,
) -> Option<CoplanarExtrinsicsFit> {
    let n = rgb_pts.len();
    if n < 8
        || n != ir_pts.len()
        || !k_valid(k_rgb)
        || !ir_cx.is_finite()
        || !ir_cy.is_finite()
        || !gamma_f_init.is_finite()
        || gamma_f_init <= 0.0
    {
        return None;
    }
    let log_gamma_0 = gamma_f_init.ln().clamp(LOG_GAMMA_MIN, LOG_GAMMA_MAX);
    let k_ir_0 = CameraIntrinsics {
        fx: log_gamma_0.exp() * k_rgb.fx,
        fy: log_gamma_0.exp() * k_rgb.fy,
        cx: ir_cx,
        cy: ir_cy,
    };
    let (omega0, seed_thetas) =
        estimate_initial_omega_and_theta(rgb_pts, ir_pts, k_rgb, k_ir_0, theta_b_init_rad);

    // Score candidate theta_b seeds (with Wahba omega0 and zero omega) and run LM on top 2.
    let mut scored_seeds = Vec::with_capacity(seed_thetas.len() * 2);
    for &th in &seed_thetas {
        for om in [omega0, [0.0, 0.0, 0.0]] {
            if let Some((f, _, _, _)) = coplanar_f_matrix(om, th, log_gamma_0, k_rgb, ir_cx, ir_cy)
            {
                if let Some((rms, _)) = sampson_and_rek_rms(&f, rgb_pts, ir_pts) {
                    scored_seeds.push((rms, om, th));
                }
            }
        }
    }
    if scored_seeds.is_empty() {
        return None;
    }
    scored_seeds.sort_by(|a, b| a.0.total_cmp(&b.0));

    let eval_5 = |p: &[f64; 5], sqrt_w: &[f64]| -> Option<Vec<f64>> {
        let (f, _, _, _) = coplanar_f_matrix([p[0], p[1], p[2]], p[3], p[4], k_rgb, ir_cx, ir_cy)?;
        let mut res = Vec::with_capacity(n);
        for ((&x, &xp), &sw) in rgb_pts.iter().zip(ir_pts).zip(sqrt_w) {
            let (e, _) = sampson_signed_and_rek(&f, x, xp)?;
            res.push(sw * e);
        }
        Some(res)
    };
    let cost_of = |res: &[f64]| -> f64 { res.iter().map(|&r| r * r).sum() };

    let mut chosen: Vec<([f64; 3], f64)> = Vec::with_capacity(2);
    for &(_, om, th) in &scored_seeds {
        let distinct = chosen.iter().all(|&(_, prev_th)| {
            let d = (th - prev_th).sin().abs();
            d > 0.25
        });
        if distinct || chosen.is_empty() {
            chosen.push((om, th));
        }
        if chosen.len() >= 2 {
            break;
        }
    }

    let mut best_sol: Option<([f64; 5], f64, [[f64; 5]; 5])> = None;
    for (om_init, th_init) in chosen {
        let mut p = [om_init[0], om_init[1], om_init[2], th_init, log_gamma_0];
        let Some((f_init, _, _, _)) =
            coplanar_f_matrix([p[0], p[1], p[2]], p[3], p[4], k_rgb, ir_cx, ir_cy)
        else {
            continue;
        };
        let abs_init: Vec<f64> = rgb_pts
            .iter()
            .zip(ir_pts)
            .map(|(&x, &xp)| sampson_signed_and_rek(&f_init, x, xp).map_or(0.0, |(r, _)| r.abs()))
            .collect();
        let mut sqrt_w: Vec<f64> = huber_weights_from_abs(&abs_init, 0.5)
            .into_iter()
            .map(f64::sqrt)
            .collect();
        let Some(mut r_cur) = eval_5(&p, &sqrt_w) else {
            continue;
        };
        let mut cur_cost = cost_of(&r_cur);
        let mut lambda = 1e-3_f64;
        let mut last_jtj = [[0.0; 5]; 5];

        'lm: for _ in 0..30 {
            let mut cols_j: [Vec<f64>; 5] = std::array::from_fn(|_| Vec::with_capacity(n));
            let mut jac_ok = true;
            for k in 0..5 {
                let mut pp = p;
                let mut pm = p;
                pp[k] += LM_FD_EPS;
                pm[k] -= LM_FD_EPS;
                pp[4] = pp[4].clamp(LOG_GAMMA_MIN, LOG_GAMMA_MAX);
                pm[4] = pm[4].clamp(LOG_GAMMA_MIN, LOG_GAMMA_MAX);
                let step = pp[k] - pm[k];
                if step.abs() <= 1e-12 {
                    jac_ok = false;
                    break;
                }
                let (Some(rp), Some(rm)) = (eval_5(&pp, &sqrt_w), eval_5(&pm, &sqrt_w)) else {
                    jac_ok = false;
                    break;
                };
                for i in 0..n {
                    cols_j[k].push((rp[i] - rm[i]) / step);
                }
            }
            if !jac_ok {
                break;
            }
            let mut jtj = [[0.0; 5]; 5];
            let mut jtr = [0.0; 5];
            for a in 0..5 {
                let acc_r: f64 = cols_j[a].iter().zip(&r_cur).map(|(&ja, &rc)| ja * rc).sum();
                jtr[a] = acc_r;
                for b in a..5 {
                    let acc: f64 = cols_j[a]
                        .iter()
                        .zip(&cols_j[b])
                        .map(|(&ja, &jb)| ja * jb)
                        .sum();
                    jtj[a][b] = acc;
                    jtj[b][a] = acc;
                }
            }
            last_jtj = jtj;

            let mut accepted = false;
            for _ in 0..8 {
                let mut damped = jtj;
                for (k, row) in damped.iter_mut().enumerate() {
                    row[k] += lambda * row[k].max(1e-6);
                }
                let neg_jtr: [f64; 5] = std::array::from_fn(|k| -jtr[k]);
                let Some(dp) = solve_linear::<5>(&damped, &neg_jtr) else {
                    lambda *= 10.0;
                    continue;
                };
                if norm3([dp[0], dp[1], dp[2]]) > 0.25 || dp[3].abs() > 0.5 || dp[4].abs() > 0.3 {
                    lambda *= 10.0;
                    continue;
                }
                let p_cand = [
                    p[0] + dp[0],
                    p[1] + dp[1],
                    p[2] + dp[2],
                    p[3] + dp[3],
                    (p[4] + dp[4]).clamp(LOG_GAMMA_MIN, LOG_GAMMA_MAX),
                ];
                if let Some(r_cand) = eval_5(&p_cand, &sqrt_w) {
                    let cand_cost = cost_of(&r_cand);
                    if cand_cost < cur_cost {
                        let improvement = cur_cost - cand_cost;
                        p = p_cand;
                        if let Some((f_acc, _, _, _)) =
                            coplanar_f_matrix([p[0], p[1], p[2]], p[3], p[4], k_rgb, ir_cx, ir_cy)
                        {
                            let abs_e: Vec<f64> = rgb_pts
                                .iter()
                                .zip(ir_pts)
                                .map(|(&x, &xp)| {
                                    sampson_signed_and_rek(&f_acc, x, xp)
                                        .map_or(0.0, |(r, _)| r.abs())
                                })
                                .collect();
                            sqrt_w = huber_weights_from_abs(&abs_e, 0.5)
                                .into_iter()
                                .map(f64::sqrt)
                                .collect();
                        }
                        if let Some(r_ref) = eval_5(&p, &sqrt_w) {
                            r_cur = r_ref;
                            cur_cost = cost_of(&r_cur);
                        } else {
                            r_cur = r_cand;
                            cur_cost = cand_cost;
                        }
                        lambda = (lambda * 0.3).max(1e-12);
                        accepted = true;
                        if improvement <= 1e-12 * cur_cost.max(1.0) {
                            break 'lm;
                        }
                        break;
                    }
                }
                lambda *= 10.0;
            }
            if !accepted || lambda > 1e10 {
                break;
            }
        }

        if let Some((f_end, _, _, _)) =
            coplanar_f_matrix([p[0], p[1], p[2]], p[3], p[4], k_rgb, ir_cx, ir_cy)
        {
            if let Some((rms_end, _)) = sampson_and_rek_rms(&f_end, rgb_pts, ir_pts) {
                let replace = match best_sol {
                    Some((_, best_rms, _)) => rms_end < best_rms,
                    None => true,
                };
                if replace {
                    best_sol = Some((p, rms_end, last_jtj));
                }
            }
        }
    }

    let (p_best, _, jtj_best) = best_sol?;
    let omega_rgb_to_ir = [p_best[0], p_best[1], p_best[2]];
    let r_rgb_to_ir = rodrigues_exp(omega_rgb_to_ir);
    let gamma_f = p_best[4].exp();
    let k_ir = CameraIntrinsics {
        fx: gamma_f * k_rgb.fx,
        fy: gamma_f * k_rgb.fy,
        cx: ir_cx,
        cy: ir_cy,
    };
    let theta_b_rad =
        resolve_theta_b_cheirality(&r_rgb_to_ir, p_best[3], k_rgb, k_ir, rgb_pts, ir_pts);
    let (sb, cb) = theta_b_rad.sin_cos();
    let t_unit = [cb, sb, 0.0];
    let (f_raw, _, _, _) =
        coplanar_f_matrix(omega_rgb_to_ir, theta_b_rad, p_best[4], k_rgb, ir_cx, ir_cy)?;
    let (f, _) = enforce_exact_rank2_unit_norm(&f_raw)?;
    let e_raw = mul_3x3_vec3(&k_mat(k_ir), t_unit);
    let e_n = norm3(e_raw);
    let epipole_ir = if e_n > 1e-18 {
        [e_raw[0] / e_n, e_raw[1] / e_n, e_raw[2] / e_n]
    } else {
        e_raw
    };
    let (sampson_rms_px, kanatani_rek_px) = sampson_and_rek_rms(&f, rgb_pts, ir_pts)?;
    let hessian_cond = hessian_condition_number::<5>(&jtj_best);
    let dlt_separated = normalized_dlt_degeneracy_check(rgb_pts, ir_pts).is_some_and(|(_, ok)| ok);
    let tier = if dlt_separated && hessian_cond < MAX_HESSIAN_COND && sampson_rms_px.is_finite() {
        CalibrationTier::TierBProjective3D
    } else {
        CalibrationTier::TierABaselineAxis
    };

    Some(CoplanarExtrinsicsFit {
        omega_rgb_to_ir,
        r_rgb_to_ir,
        theta_b_rad,
        t_unit,
        gamma_f,
        f,
        epipole_ir,
        sampson_rms_px,
        kanatani_rek_px,
        hessian_cond,
        tier,
    })
}

fn homography_sampson_sq_4d(h: &[[f64; 3]; 3], x: [f64; 2], xp: [f64; 2]) -> Option<f64> {
    let [u, v] = x;
    let [up, vp] = xp;
    let a = h[0][0] * u + h[0][1] * v + h[0][2];
    let b = h[1][0] * u + h[1][1] * v + h[1][2];
    let w = h[2][0] * u + h[2][1] * v + h[2][2];
    let c0 = a - up * w;
    let c1 = b - vp * w;
    let j0 = [h[0][0] - up * h[2][0], h[0][1] - up * h[2][1], -w, 0.0];
    let j1 = [h[1][0] - vp * h[2][0], h[1][1] - vp * h[2][1], 0.0, -w];
    let m00 = j0[0] * j0[0] + j0[1] * j0[1] + j0[2] * j0[2];
    let m01 = j0[0] * j1[0] + j0[1] * j1[1];
    let m11 = j1[0] * j1[0] + j1[1] * j1[1] + j1[3] * j1[3];
    let det = m00 * m11 - m01 * m01;
    if !det.is_finite() || det <= SAMPSON_GRAD_SQ_FLOOR {
        return None;
    }
    let e2 = (m11 * c0 * c0 - 2.0 * m01 * c0 * c1 + m00 * c1 * c1) / det;
    (e2.is_finite() && e2 >= 0.0).then_some(e2)
}

/// Compute multi-depth pooled enrollment Torr GRIC in scale-equalized coordinates
/// using exact 4D Sampson distance for both `F` (`d = 3, k = 7`) and `H` (`d = 2, k = 8`).
#[must_use]
pub fn pooled_enrollment_torr_gric(
    rgb_pts_equalized: &[[f64; 2]],
    ir_pts: &[[f64; 2]],
    f: &[[f64; 3]; 3],
    h_rgb_to_ir: &[[f64; 3]; 3],
    sigma_px: f64,
) -> Option<TorrGricResult> {
    let n = rgb_pts_equalized.len();
    if n < 8 || n != ir_pts.len() || !sigma_px.is_finite() || sigma_px <= 1e-6 {
        return None;
    }
    let inv_sig2 = 1.0 / (sigma_px * sigma_px);
    let cap_f = 2.0; // lambda_3 * (r - d_F) = 2 * (4 - 3)
    let cap_h = 4.0; // lambda_3 * (r - d_H) = 2 * (4 - 2)
    let mut data_f = 0.0_f64;
    let mut data_h = 0.0_f64;
    let mut count = 0usize;
    for (&x, &xp) in rgb_pts_equalized.iter().zip(ir_pts) {
        if let (Some((re1, _)), Some(eh2)) = (
            sampson_signed_and_rek(f, x, xp),
            homography_sampson_sq_4d(h_rgb_to_ir, x, xp),
        ) {
            data_f += (re1 * re1 * inv_sig2).min(cap_f);
            data_h += (eh2 * inv_sig2).min(cap_h);
            count += 1;
        }
    }
    if count < 8 {
        return None;
    }
    let nf = count as f64;
    let lam1 = 4.0_f64.ln();
    let lam2 = (4.0 * nf).ln();
    let gric_f = data_f + lam1 * 3.0 * nf + lam2 * 7.0;
    let gric_h = data_h + lam1 * 2.0 * nf + lam2 * 8.0;
    let margin = gric_h - gric_f;
    Some(TorrGricResult {
        gric_f,
        gric_h,
        margin_h_minus_f: margin,
        prefers_fundamental: gric_f < gric_h,
        sigma_px,
        sample_count: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rot_from_omega(omega: [f64; 3]) -> [[f64; 3]; 3] {
        let theta = (omega[0] * omega[0] + omega[1] * omega[1] + omega[2] * omega[2]).sqrt();
        if theta < 1e-12 {
            return [
                [1.0, -omega[2], omega[1]],
                [omega[2], 1.0, -omega[0]],
                [-omega[1], omega[0], 1.0],
            ];
        }
        let (kx, ky, kz) = (omega[0] / theta, omega[1] / theta, omega[2] / theta);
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

    fn rot_zyx(yaw_deg: f64, pitch_deg: f64, roll_deg: f64) -> [[f64; 3]; 3] {
        let (sy, cy) = yaw_deg.to_radians().sin_cos();
        let (sp, cp) = pitch_deg.to_radians().sin_cos();
        let (sr, cr) = roll_deg.to_radians().sin_cos();
        [
            [cy * cr, sp * sy * cr - cp * sr, cp * sy * cr + sp * sr],
            [cy * sr, sp * sy * sr + cp * cr, cp * sy * sr - sp * cr],
            [-sy, sp * cy, cp * cy],
        ]
    }

    fn mv3(m: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
        [
            m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
            m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
            m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
        ]
    }

    fn geodesic_angle_deg(a: &[[f64; 3]; 3], b: &[[f64; 3]; 3]) -> f64 {
        let mut tr = 0.0;
        for r in 0..3 {
            for c in 0..3 {
                tr += a[r][c] * b[r][c];
            }
        }
        ((tr - 1.0) * 0.5).clamp(-1.0, 1.0).acos().to_degrees()
    }

    fn project_k(p_c: [f64; 3], k: CameraIntrinsics) -> [f64; 2] {
        [
            k.fx * (p_c[0] / p_c[2]) + k.cx,
            k.fy * (p_c[1] / p_c[2]) + k.cy,
        ]
    }

    fn lcg_next(state: &mut u64) -> f64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((*state >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn lcg_gauss(state: &mut u64) -> f64 {
        let u1 = lcg_next(state).max(1e-12);
        let u2 = lcg_next(state);
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }

    fn mean_ref_z_w() -> f64 {
        let (sum, cnt) = RIGID_STEREO_VERTICES
            .iter()
            .filter(|v| v.is_reference_plane)
            .fold((0.0, 0usize), |(s, c), v| (s + v.pos_w_cm[2], c + 1));
        sum / (cnt as f64)
    }

    fn det3(m: &[[f64; 3]; 3]) -> f64 {
        m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
            - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
    }

    fn frob3(m: &[[f64; 3]; 3]) -> f64 {
        m.iter()
            .flat_map(|r| r.iter())
            .map(|&v| v * v)
            .sum::<f64>()
            .sqrt()
    }

    #[test]
    fn rigid_stereo_vertices_match_verified_canonical_counts_and_exclusions() {
        assert_eq!(RIGID_STEREO_VERTICES.len(), 246);
        let mut seen = std::collections::BTreeSet::new();
        let mut ref_count = 0usize;
        let mut prot_count = 0usize;
        let excluded_eyelids: [u16; 28] = [
            159, 160, 161, 158, 157, 173, 144, 145, 153, 154, 155, 163, 7, 246, 386, 387, 388, 385,
            384, 398, 373, 374, 380, 381, 382, 390, 249, 466,
        ];
        for v in &RIGID_STEREO_VERTICES {
            assert!(v.id < 468);
            assert!(seen.insert(v.id), "duplicate id {}", v.id);
            assert!(!excluded_eyelids.contains(&v.id), "eyelid id {}", v.id);
            assert!(v.pos_w_cm.iter().all(|c| c.is_finite()));
            assert!(v.pos_w_cm[1] <= 2.2);
            assert!(v.pos_w_cm[1] >= -8.6);
            assert!(v.pos_w_cm[0].abs() <= 6.4);
            assert_eq!(v.is_reference_plane, v.pos_w_cm[2] >= -5.5);
            if v.is_reference_plane {
                ref_count += 1;
            } else {
                prot_count += 1;
            }
        }
        assert_eq!(ref_count, 173);
        assert_eq!(prot_count, 73);
        assert!(seen.contains(&4));
        assert!(seen.contains(&33));
        assert!(seen.contains(&133));
        assert!(seen.contains(&263));
        assert!(seen.contains(&362));
    }

    #[test]
    fn oriented_epipole_unit_dir_is_continuous_across_infinity() {
        let on_axis_xy = [100.0, 0.0];
        let u_neg = oriented_epipole_unit_dir([1.0, 0.0, -1e-3], on_axis_xy).expect("neg ez");
        let u_zero = oriented_epipole_unit_dir([1.0, 0.0, 0.0], on_axis_xy).expect("zero ez");
        let u_pos = oriented_epipole_unit_dir([1.0, 0.0, 1e-3], on_axis_xy).expect("pos ez");
        let dot = |a: [f64; 2], b: [f64; 2]| a[0] * b[0] + a[1] * b[1];
        assert!((dot(u_neg, u_zero) - 1.0).abs() < 1e-12);
        assert!((dot(u_zero, u_pos) - 1.0).abs() < 1e-12);
        assert!((dot(u_neg, u_pos) - 1.0).abs() < 1e-12);

        // Off-axis point stays smoothly oriented without sign flip across e'_z = 0.
        let off_xy = [120.0, 80.0];
        let o_neg = oriented_epipole_unit_dir([1.0, 0.0, -1e-3], off_xy).expect("off neg");
        let o_zero = oriented_epipole_unit_dir([1.0, 0.0, 0.0], off_xy).expect("off zero");
        let o_pos = oriented_epipole_unit_dir([1.0, 0.0, 1e-3], off_xy).expect("off pos");
        assert!(dot(o_neg, o_zero) > 0.99);
        assert!(dot(o_zero, o_pos) > 0.99);
        assert!(dot(o_neg, o_pos) > 0.98);
        assert!(o_neg[0] > 0.99 && o_zero[0] > 0.99 && o_pos[0] > 0.99);

        // Degenerate (point at epipole) and non-finite inputs fail closed.
        assert_eq!(
            oriented_epipole_unit_dir([100.0, 80.0, 1.0], [100.0, 80.0]),
            None
        );
        assert_eq!(
            oriented_epipole_unit_dir([f64::NAN, 0.0, 0.0], [0.0, 0.0]),
            None
        );
        assert_eq!(
            oriented_epipole_unit_dir([1.0, 0.0, 0.0], [f64::INFINITY, 0.0]),
            None
        );
    }

    #[test]
    fn coplanar_tz0_5dof_solver_converges_under_heterogeneous_fov() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 620.0,
            fy: 620.0,
            cx: 320.0,
            cy: 200.0,
        };
        let gamma_true = k_ir.fx / k_rgb.fx;
        let omega_true = [
            1.4_f64.to_radians(),
            -2.1_f64.to_radians(),
            1.6_f64.to_radians(),
        ];
        assert!(
            (omega_true[0] * omega_true[0]
                + omega_true[1] * omega_true[1]
                + omega_true[2] * omega_true[2])
                .sqrt()
                .to_degrees()
                > 2.5
        );
        let r_true = rot_from_omega(omega_true);
        let theta_b_true = 18.0_f64.to_radians();
        let baseline_cm = 1.5;
        let t_true = [
            baseline_cm * theta_b_true.cos(),
            baseline_cm * theta_b_true.sin(),
            0.0,
        ];

        let poses = [
            (0.0, 0.0, 0.0, [-3.0, -1.0, 38.0]),
            (8.0, -5.0, 3.0, [2.5, 1.0, 42.0]),
            (-7.0, 6.0, -2.0, [-1.5, 2.0, 47.0]),
            (5.0, 4.0, -4.0, [3.0, -1.5, 52.0]),
            (-6.0, -4.0, 2.0, [0.5, 0.5, 57.0]),
            (3.0, -2.0, 1.0, [-2.0, -0.5, 62.0]),
        ];

        let mut rgb_pts = Vec::new();
        let mut ir_pts = Vec::new();
        let mut iod_ratios = Vec::new();
        for (yaw, pitch, roll, t_head) in poses {
            let r_h = rot_zyx(yaw, pitch, roll);
            let mut rgb_map = std::collections::BTreeMap::new();
            let mut ir_map = std::collections::BTreeMap::new();
            for v in &RIGID_STEREO_VERTICES {
                let rh = mv3(&r_h, v.pos_w_cm);
                let p_rgb = [rh[0] + t_head[0], rh[1] + t_head[1], rh[2] + t_head[2]];
                let r_p = mv3(&r_true, p_rgb);
                let p_ir = [r_p[0] + t_true[0], r_p[1] + t_true[1], r_p[2] + t_true[2]];
                let ur = project_k(p_rgb, k_rgb);
                let ui = project_k(p_ir, k_ir);
                rgb_pts.push(ur);
                ir_pts.push(ui);
                rgb_map.insert(v.id, ur);
                ir_map.insert(v.id, ui);
            }
            let iod_r =
                (rgb_map[&263][0] - rgb_map[&33][0]).hypot(rgb_map[&263][1] - rgb_map[&33][1]);
            let iod_i = (ir_map[&263][0] - ir_map[&33][0]).hypot(ir_map[&263][1] - ir_map[&33][1]);
            iod_ratios.push(iod_i / iod_r);
        }
        iod_ratios.sort_by(f64::total_cmp);
        let gamma_init = iod_ratios[iod_ratios.len() / 2];

        let fit = fit_coplanar_extrinsics_tz0(
            &rgb_pts, &ir_pts, k_rgb, k_ir.cx, k_ir.cy, gamma_init, None,
        )
        .expect("coplanar 5-DOF fit should converge");

        let mut theta_err = (fit.theta_b_rad - theta_b_true).abs();
        while theta_err > std::f64::consts::PI {
            theta_err = (theta_err - std::f64::consts::TAU).abs();
        }
        let rot_err_deg = geodesic_angle_deg(&fit.r_rgb_to_ir, &r_true);
        let gamma_rel_err = ((fit.gamma_f - gamma_true) / gamma_true).abs();

        assert_eq!(fit.t_unit[2], 0.0);
        assert!(
            theta_err.to_degrees() < 1.0,
            "theta_b error {} deg >= 1.0 deg (got {} vs {})",
            theta_err.to_degrees(),
            fit.theta_b_rad.to_degrees(),
            theta_b_true.to_degrees()
        );
        assert!(
            rot_err_deg < 0.5,
            "rotation error {rot_err_deg} deg >= 0.5 deg"
        );
        assert!(
            gamma_rel_err < 0.01,
            "gamma_f rel error {gamma_rel_err} >= 1% (got {} vs {})",
            fit.gamma_f,
            gamma_true
        );
        assert_eq!(fit.tier, CalibrationTier::TierBProjective3D);
    }

    #[test]
    fn unit_norm_7dof_fundamental_sampson_lm_and_dlt_degeneracy() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 620.0,
            fy: 620.0,
            cx: 320.0,
            cy: 200.0,
        };
        let r_true = rot_from_omega([
            1.0_f64.to_radians(),
            -2.0_f64.to_radians(),
            1.5_f64.to_radians(),
        ]);
        let t_true = [1.5, 0.25, 0.0];
        let mut rng = 0x5eed_cafe_1234_5678u64;

        // Multi-depth 3D enrollment with realistic 0.35 px noise.
        let mut rgb_3d = Vec::new();
        let mut ir_3d = Vec::new();
        let mut relief_3d = Vec::new();
        let ref_z = mean_ref_z_w();
        for (yaw, pitch, tx, ty, tz) in [
            (0.0, 0.0, -3.0, -1.0, 38.0),
            (10.0, -6.0, 2.5, 1.5, 44.0),
            (-8.0, 5.0, -1.0, 2.0, 50.0),
            (6.0, 4.0, 3.0, -2.0, 56.0),
            (-5.0, -5.0, 0.0, 0.5, 62.0),
        ] {
            let r_h = rot_zyx(yaw, pitch, 0.0);
            for v in &RIGID_STEREO_VERTICES {
                let rh = mv3(&r_h, v.pos_w_cm);
                let p_rgb = [rh[0] + tx, rh[1] + ty, rh[2] + tz];
                let r_p = mv3(&r_true, p_rgb);
                let p_ir = [r_p[0] + t_true[0], r_p[1] + t_true[1], r_p[2] + t_true[2]];
                let ur = project_k(p_rgb, k_rgb);
                let ui = project_k(p_ir, k_ir);
                rgb_3d.push([
                    ur[0] + 0.35 * lcg_gauss(&mut rng),
                    ur[1] + 0.35 * lcg_gauss(&mut rng),
                ]);
                ir_3d.push([
                    ui[0] + 0.35 * lcg_gauss(&mut rng),
                    ui[1] + 0.35 * lcg_gauss(&mut rng),
                ]);
                relief_3d.push(-(v.pos_w_cm[2] - ref_z));
            }
        }

        let fit_3d = fit_fundamental_sampson_lm(&rgb_3d, &ir_3d, Some(&relief_3d))
            .expect("3D fundamental fit");
        assert!((frob3(&fit_3d.f) - 1.0).abs() < 1e-12);
        assert!(det3(&fit_3d.f).abs() < 1e-12);
        assert!(
            fit_3d.sampson_rms_px <= fit_3d.dlt_sampson_rms_px + 1e-9,
            "LM sampson {} > DLT {}",
            fit_3d.sampson_rms_px,
            fit_3d.dlt_sampson_rms_px
        );
        assert!(
            fit_3d.kanatani_rek_px <= fit_3d.dlt_kanatani_rek_px + 1e-9,
            "LM REK {} > DLT {}",
            fit_3d.kanatani_rek_px,
            fit_3d.dlt_kanatani_rek_px
        );
        assert!(
            fit_3d.dlt_s7_over_s8 > 3.0,
            "expected 3D s[7]/s[8] > 3.0, got {}",
            fit_3d.dlt_s7_over_s8
        );
        assert_eq!(fit_3d.tier, CalibrationTier::TierBProjective3D);

        // Single-plane degenerate enrollment: all points lie on Z = 50 cm plane.
        let mut rgb_plane = Vec::new();
        let mut ir_plane = Vec::new();
        for v in &RIGID_STEREO_VERTICES {
            let p_rgb = [v.pos_w_cm[0], v.pos_w_cm[1], 50.0];
            let r_p = mv3(&r_true, p_rgb);
            let p_ir = [r_p[0] + t_true[0], r_p[1] + t_true[1], r_p[2] + t_true[2]];
            let ur = project_k(p_rgb, k_rgb);
            let ui = project_k(p_ir, k_ir);
            rgb_plane.push([
                ur[0] + 0.35 * lcg_gauss(&mut rng),
                ur[1] + 0.35 * lcg_gauss(&mut rng),
            ]);
            ir_plane.push([
                ui[0] + 0.35 * lcg_gauss(&mut rng),
                ui[1] + 0.35 * lcg_gauss(&mut rng),
            ]);
        }
        let fit_plane = fit_fundamental_sampson_lm(&rgb_plane, &ir_plane, None)
            .expect("planar fit returns tier");
        assert!(
            fit_plane.dlt_s7_over_s8 < 2.2,
            "expected planar s[7]/s[8] near 1.0, got {}",
            fit_plane.dlt_s7_over_s8
        );
        assert_eq!(fit_plane.tier, CalibrationTier::TierABaselineAxis);

        // Scale-equalized Torr GRIC picks F on multi-depth 3D scans and H on flat planar scans.
        let scale = k_ir.fx / k_rgb.fx;
        let eq_3d: Vec<[f64; 2]> = rgb_3d
            .iter()
            .map(|p| {
                [
                    (p[0] - k_rgb.cx) * scale + k_ir.cx,
                    (p[1] - k_rgb.cy) * scale + k_ir.cy,
                ]
            })
            .collect();
        let fit_3d_eq = fit_fundamental_sampson_lm(&eq_3d, &ir_3d, Some(&relief_3d)).expect("eq F");
        let w_3d = vec![1.0; eq_3d.len()];
        let h_3d = fit_homography_irls(&eq_3d, &ir_3d, &w_3d).expect("eq H 3D");
        let gric_3d = pooled_enrollment_torr_gric(&eq_3d, &ir_3d, &fit_3d_eq.f, &h_3d, 0.45)
            .expect("gric 3D");
        assert!(
            gric_3d.prefers_fundamental,
            "expected GRIC to prefer F on 3D multi-depth scans: {gric_3d:?}"
        );

        let eq_plane: Vec<[f64; 2]> = rgb_plane
            .iter()
            .map(|p| {
                [
                    (p[0] - k_rgb.cx) * scale + k_ir.cx,
                    (p[1] - k_rgb.cy) * scale + k_ir.cy,
                ]
            })
            .collect();
        let fit_plane_eq =
            fit_fundamental_sampson_lm(&eq_plane, &ir_plane, None).expect("eq plane F");
        let w_pl = vec![1.0; eq_plane.len()];
        let h_pl = fit_homography_irls(&eq_plane, &ir_plane, &w_pl).expect("eq H plane");
        let gric_pl =
            pooled_enrollment_torr_gric(&eq_plane, &ir_plane, &fit_plane_eq.f, &h_pl, 0.45)
                .expect("gric plane");
        assert!(
            !gric_pl.prefers_fundamental,
            "expected GRIC to prefer H on flat planar scans: {gric_pl:?}"
        );
    }

    #[test]
    fn isotropic_bulk_scale_rejects_half_scale_phone_across_offcenter_and_yaw() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 327.0,
            fy: 327.0,
            cx: 170.0,
            cy: 170.0,
        };
        let r_id = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
        let t_unit = [1.0, 0.0, 0.0];
        let baseline_cm = 0.5; // 5 mm
        let toe_in_px = 12.0; // virtual RGB px offset delta_0
        let w_iod_cm = 6.302_291; // exact canonical eye-midpoint distance (33+133)/2 to (263+362)/2

        let obs_for =
            |scale_face: f64, z_cm: f64, off_x_px: f64, yaw_deg: f64| -> BulkScaleObservation {
                let x_cm = off_x_px * z_cm / k_rgb.fx;
                let r_h = rot_zyx(yaw_deg, 0.0, 0.0);
                let mut rgb_pts = Vec::new();
                let mut ir_pts = Vec::new();
                let mut rgb_map = std::collections::BTreeMap::new();
                for v in &RIGID_STEREO_VERTICES {
                    let sp = [
                        v.pos_w_cm[0] * scale_face,
                        v.pos_w_cm[1] * scale_face,
                        v.pos_w_cm[2] * scale_face,
                    ];
                    let rh = mv3(&r_h, sp);
                    let p_rgb = [rh[0] + x_cm, rh[1], rh[2] + z_cm];
                    let p_ir = [p_rgb[0] + baseline_cm, p_rgb[1], p_rgb[2]];
                    let ur = project_k(p_rgb, k_rgb);
                    let mut ui = project_k(p_ir, k_ir);
                    // Inject +12 virtual-RGB-px optical toe-in offset in IR coordinates.
                    ui[0] += toe_in_px * (k_ir.fx / k_rgb.fx);
                    rgb_pts.push(ur);
                    ir_pts.push(ui);
                    rgb_map.insert(v.id, ur);
                }
                let lx = 0.5 * (rgb_map[&33][0] + rgb_map[&133][0]);
                let ly = 0.5 * (rgb_map[&33][1] + rgb_map[&133][1]);
                let rx = 0.5 * (rgb_map[&263][0] + rgb_map[&362][0]);
                let ry = 0.5 * (rgb_map[&263][1] + rgb_map[&362][1]);
                let iod_rgb_px = (rx - lx).hypot(ry - ly);
                let (d_meas_px, u_epi) =
                    compute_bulk_disparity_px(&rgb_pts, &ir_pts, k_rgb, k_ir, &r_id, t_unit)
                        .expect("bulk disparity");
                assert!((u_epi[0] - 1.0).abs() < 1e-12);
                BulkScaleObservation {
                    face_center_rgb_x: 0.5 * (lx + rx),
                    iod_rgb_px,
                    yaw_deg: Some(yaw_deg),
                    d_meas_px,
                }
            };

        let enroll = [
            obs_for(1.0, 38.0, -180.0, -15.0),
            obs_for(1.0, 45.0, 0.0, 0.0),
            obs_for(1.0, 52.0, 190.0, 18.0),
            obs_for(1.0, 62.0, -120.0, 10.0),
        ];
        let calib = fit_bulk_scale_model(&enroll, k_rgb.cx, false).expect("bulk scale fit");
        match calib {
            BulkScaleCalibration::FullLinear {
                delta0_px, kappa, ..
            } => {
                assert!((delta0_px - toe_in_px).abs() < 1.5, "delta0={delta0_px}");
                let expected_kappa = baseline_cm / w_iod_cm;
                assert!(
                    (kappa - expected_kappa).abs() / expected_kappa < 0.08,
                    "kappa={kappa}"
                );
            }
            BulkScaleCalibration::SingleDepthAnchor { .. } => {
                panic!("expected FullLinear for >12% IOD span")
            }
        }

        // Genuine user at 35..70 cm across +-200 px off-center and +-20 deg yaw.
        for (z, off_x, yaw) in [
            (35.0, -200.0, -20.0),
            (50.0, 0.0, 0.0),
            (70.0, 200.0, 20.0),
            (70.0, -200.0, 20.0),
        ] {
            let ev =
                evaluate_bulk_scale(&calib, &obs_for(1.0, z, off_x, yaw)).expect("genuine eval");
            let ratio = ev.kappa_ratio.expect("decoupled ratio");
            assert!(
                (0.90..=1.10).contains(&ratio),
                "genuine z={z} off_x={off_x} yaw={yaw}: kappa_ratio={ratio}"
            );
            assert!(ev.scale_decoupled);
        }

        // 0.5x smartphone held at 0.5x distance (including worst-case b=5 mm, Z_eff=70 cm -> Z_phone=35 cm).
        for (z_phone, off_x, yaw) in [(17.5, -200.0, 0.0), (25.0, 0.0, 15.0), (35.0, 200.0, -20.0)]
        {
            let ev = evaluate_bulk_scale(&calib, &obs_for(0.5, z_phone, off_x, yaw))
                .expect("phone spoof eval");
            let ratio = ev.kappa_ratio.expect("decoupled ratio");
            assert!(
                ratio > 1.75,
                "phone spoof z={z_phone} off_x={off_x} yaw={yaw}: kappa_ratio={ratio}"
            );
        }

        // Narrow enrollment span (< 12%) degrades honestly to SingleDepthAnchor.
        let narrow = [
            obs_for(1.0, 49.0, 0.0, 0.0),
            obs_for(1.0, 50.0, 10.0, 0.0),
            obs_for(1.0, 51.0, -10.0, 0.0),
        ];
        let anchor = fit_bulk_scale_model(&narrow, k_rgb.cx, false).expect("anchor fit");
        assert!(matches!(
            anchor,
            BulkScaleCalibration::SingleDepthAnchor { .. }
        ));
        let far_eval =
            evaluate_bulk_scale(&anchor, &obs_for(1.0, 75.0, 0.0, 0.0)).expect("far eval");
        assert!(!far_eval.scale_decoupled);
        assert!(far_eval.depth_extrapolated);
        assert_eq!(far_eval.kappa_ratio, None);
    }

    #[test]
    fn scale_roll_equalized_ngf_survives_contrast_inversion_and_rejects_aperture_edges() {
        let rgb_w = 1280u32;
        let rgb_h = 720u32;
        let ir_w = 340u32;
        let ir_h = 340u32;
        let scale = 0.42_f64;
        let roll_rad = 4.0_f64.to_radians();
        let (sr, cr) = roll_rad.sin_cos();
        let tx = 170.0 - scale * (cr * 640.0 - sr * 360.0);
        let ty = 170.0 - scale * (sr * 640.0 + cr * 360.0);
        let seed_rgb_to_ir = Affine2 {
            m: [
                (scale * cr) as f32,
                (-scale * sr) as f32,
                tx as f32,
                (scale * sr) as f32,
                (scale * cr) as f32,
                ty as f32,
            ],
        };
        let true_shift_px = 3.4_f64;

        // Deterministic multi-frequency isotropic texture in IR-canonical coords mapped to both frames.
        let tex = |u: f64, v: f64| -> f64 {
            let s1 = (u * 0.23).sin() * (v * 0.21).cos();
            let s2 = (u * 0.41 + 0.7).cos() * (v * 0.37 - 0.3).sin();
            let s3 = (u * 0.31 - v * 0.29).sin();
            (0.5 + 0.18 * s1 + 0.14 * s2 + 0.12 * s3).clamp(0.05, 0.95)
        };

        let mut rgb = vec![0.0f32; (rgb_w * rgb_h) as usize];
        for y in 0..rgb_h {
            for x in 0..rgb_w {
                let (iu, iv) = seed_rgb_to_ir.apply(x as f32, y as f32);
                rgb[(y * rgb_w + x) as usize] = tex(f64::from(iu), f64::from(iv)) as f32;
            }
        }
        // Inverted contrast IR shifted by +3.4 px along horizontal u_epi = [1, 0].
        let mut ir = vec![0.0f32; (ir_w * ir_h) as usize];
        for y in 0..ir_h {
            for x in 0..ir_w {
                ir[(y * ir_w + x) as usize] =
                    (1.0 - tex(f64::from(x) - true_shift_px, f64::from(y))) as f32;
            }
        }

        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let mut rgb_lm = vec![(640.0f32, 360.0f32); 468];
        for v in &RIGID_STEREO_VERTICES {
            let uv = project_k([v.pos_w_cm[0], v.pos_w_cm[1], v.pos_w_cm[2] + 45.0], k_rgb);
            rgb_lm[usize::from(v.id)] = (uv[0] as f32, uv[1] as f32);
        }

        let matches = extract_ngf_epipolar_matches(
            &rgb,
            rgb_w,
            rgb_h,
            &ir,
            ir_w,
            ir_h,
            &rgb_lm,
            &seed_rgb_to_ir,
            EpipoleDirection::UnitDir([1.0, 0.0]),
            None,
            NgfMatchConfig::default(),
        );
        assert!(
            matches.len() >= 100,
            "expected >=100 NGF matches, got {}",
            matches.len()
        );
        let mut sq_err_sum = 0.0;
        for m in &matches {
            let (su, _) = seed_rgb_to_ir.apply(m.rgb_xy[0] as f32, m.rgb_xy[1] as f32);
            let disp = m.ir_xy[0] - f64::from(su);
            let err = disp - true_shift_px;
            sq_err_sum += err * err;
        }
        let rms_err = (sq_err_sum / (matches.len() as f64)).sqrt();
        assert!(
            rms_err < 0.35,
            "NGF RMS disparity error {rms_err} >= 0.35 px"
        );

        // Pure horizontal stripes parallel to u_epi = [1, 0] must be rejected by aperture gate.
        let mut rgb_h_stripes = vec![0.0f32; (rgb_w * rgb_h) as usize];
        for y in 0..rgb_h {
            for x in 0..rgb_w {
                let (_, iv) = seed_rgb_to_ir.apply(x as f32, y as f32);
                rgb_h_stripes[(y * rgb_w + x) as usize] =
                    (0.5 + 0.4 * (f64::from(iv) * 0.45).sin()) as f32;
            }
        }
        let mut ir_h_stripes = vec![0.0f32; (ir_w * ir_h) as usize];
        for y in 0..ir_h {
            let val = (0.5 - 0.4 * (f64::from(y) * 0.45).sin()) as f32;
            for x in 0..ir_w {
                ir_h_stripes[(y * ir_w + x) as usize] = val;
            }
        }
        let aperture_matches = extract_ngf_epipolar_matches(
            &rgb_h_stripes,
            rgb_w,
            rgb_h,
            &ir_h_stripes,
            ir_w,
            ir_h,
            &rgb_lm,
            &seed_rgb_to_ir,
            EpipoleDirection::UnitDir([1.0, 0.0]),
            None,
            NgfMatchConfig::default(),
        );
        assert!(
            aperture_matches.is_empty(),
            "expected pure horizontal edges rejected, got {}",
            aperture_matches.len()
        );
    }

    #[test]
    fn signed_plane_plus_parallax_and_nested_bic_defeat_flat_concave_and_cylindrical_prints() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 620.0,
            fy: 620.0,
            cx: 320.0,
            cy: 200.0,
        };
        let z0 = 50.0;
        let baseline_cm = 1.5; // 15 mm
        let ref_z = mean_ref_z_w();
        let make_matches =
            |z_fn: &dyn Fn([f64; 3]) -> f64, b_cm: f64, seed: u64| -> (Vec<StereoMatch>, f64) {
                let mut rng = seed;
                let mut rgb_lm = vec![(k_rgb.cx as f32, k_rgb.cy as f32); 468];
                let mut ir_lm = vec![(k_ir.cx as f32, k_ir.cy as f32); 468];
                for v in &RIGID_STEREO_VERTICES {
                    let p_rgb = [v.pos_w_cm[0], v.pos_w_cm[1], z_fn(v.pos_w_cm)];
                    let p_ir = [p_rgb[0] + b_cm, p_rgb[1], p_rgb[2]];
                    let ur = project_k(p_rgb, k_rgb);
                    let ui = project_k(p_ir, k_ir);
                    rgb_lm[usize::from(v.id)] = (
                        (ur[0] + 0.4 * lcg_gauss(&mut rng)) as f32,
                        (ur[1] + 0.4 * lcg_gauss(&mut rng)) as f32,
                    );
                    ir_lm[usize::from(v.id)] = (
                        (ui[0] + 0.4 * lcg_gauss(&mut rng)) as f32,
                        (ui[1] + 0.4 * lcg_gauss(&mut rng)) as f32,
                    );
                }
                let lx = 0.5 * (f64::from(ir_lm[33].0) + f64::from(ir_lm[133].0));
                let ly = 0.5 * (f64::from(ir_lm[33].1) + f64::from(ir_lm[133].1));
                let rx = 0.5 * (f64::from(ir_lm[263].0) + f64::from(ir_lm[362].0));
                let ry = 0.5 * (f64::from(ir_lm[263].1) + f64::from(ir_lm[362].1));
                let iod_ir = (rx - lx).hypot(ry - ly);
                let matches = extract_dual_mesh_matches(&rgb_lm, &ir_lm, None);
                (matches, iod_ir)
            };
        let epi = EpipoleDirection::UnitDir([1.0, 0.0]);

        // 1. Genuine 3D face.
        let (m_real, iod_real) = make_matches(&|p| z0 + p[2] - ref_z, baseline_cm, 0x1111);
        let r_real = evaluate_plane_plus_parallax(&m_real, epi, iod_real, None, None);
        assert_eq!(r_real.abstain_reason, None);
        assert!(r_real.s_relief.expect("s_relief") > 5.0, "real={r_real:?}");
        assert!(r_real.delta_bic_pp.expect("bic") > 10.0, "real={r_real:?}");
        assert!(
            r_real.nasal_minus_forehead_px.expect("nasal-fh") > 0.5,
            "real={r_real:?}"
        );

        // 2. Flat print: check calibrated N(0, ~0.94) behavior across 24 deterministic seeds
        //    plus a representative flat print instance.
        let mut flat_s = Vec::new();
        let mut flat_bic_neg = 0usize;
        for k in 0..24u64 {
            let (m_f, iod_f) = make_matches(&|_| z0, baseline_cm, 0x2200 + k.wrapping_mul(0x9e37));
            let r_f = evaluate_plane_plus_parallax(&m_f, epi, iod_f, None, None);
            assert_eq!(r_f.abstain_reason, None);
            flat_s.push(r_f.s_relief.expect("s_relief"));
            if r_f.delta_bic_pp.expect("bic") <= 0.0 {
                flat_bic_neg += 1;
            }
        }
        let flat_mean = flat_s.iter().sum::<f64>() / (flat_s.len() as f64);
        let flat_rms = (flat_s.iter().map(|v| v * v).sum::<f64>() / (flat_s.len() as f64)).sqrt();
        assert!(flat_mean.abs() < 0.75, "flat S_relief mean={flat_mean}");
        assert!(flat_rms < 1.35, "flat S_relief rms={flat_rms}");
        assert!(
            flat_bic_neg >= 22,
            "expected >=22/24 flat prints with delta_bic_pp <= 0, got {flat_bic_neg}/24"
        );
        let (m_flat, iod_flat) = make_matches(&|_| z0, baseline_cm, 0x2200);
        let r_flat = evaluate_plane_plus_parallax(&m_flat, epi, iod_flat, None, None);
        assert!(
            r_flat.s_relief.expect("s_relief").abs() < 1.5,
            "flat={r_flat:?}"
        );
        assert!(r_flat.delta_bic_pp.expect("bic") <= 0.0, "flat={r_flat:?}");

        // 3. Concave bent print (inverted depth relative to canonical face).
        let (m_conc, iod_conc) = make_matches(&|p| z0 - (p[2] - ref_z), baseline_cm, 0x3333);
        let r_conc = evaluate_plane_plus_parallax(&m_conc, epi, iod_conc, None, None);
        assert!(r_conc.s_relief.expect("s_relief") < -3.0, "conc={r_conc:?}");

        // 4. Vertical cylindrical bent paper (centerline X=0 bows toward camera uniformly across forehead and nose).
        let (m_cyl, iod_cyl) =
            make_matches(&|p| z0 - 2.5 + 0.08 * p[0] * p[0], baseline_cm, 0x4444);
        let r_cyl = evaluate_plane_plus_parallax(&m_cyl, epi, iod_cyl, None, None);
        let real_nf = r_real.nasal_minus_forehead_px.expect("real nasal-fh");
        let cyl_nf = r_cyl.nasal_minus_forehead_px.expect("cyl nasal-fh");
        assert!(
            cyl_nf < 0.35 * real_nf,
            "cylinder failed localized nasal relief check: cyl_nf={cyl_nf} vs real_nf={real_nf}, cyl={r_cyl:?}"
        );
        assert!(
            r_cyl.delta_bic_pp.expect("cyl bic") < 10.0,
            "cylinder delta_bic_pp too high: cyl={r_cyl:?}"
        );
        assert!(
            r_cyl.relief_r2.expect("cyl r2") < r_real.relief_r2.expect("real r2") - 0.15,
            "cylinder relief_r2 did not separate from real face: cyl={r_cyl:?} real={r_real:?}"
        );

        // 5. Coaxial b = 0 rig abstains cleanly with SubThresholdBaseline.
        let (m_coax, iod_coax) = make_matches(&|p| z0 + p[2] - ref_z, 0.0, 0x5555);
        let r_coax = evaluate_plane_plus_parallax(&m_coax, epi, iod_coax, None, Some(0.0));
        assert_eq!(
            r_coax.abstain_reason,
            Some(StereoAbstainReason::SubThresholdBaseline)
        );
    }

    #[test]
    fn fail_closed_guards_reject_degenerate_and_non_finite_inputs() {
        assert!(extract_dual_mesh_matches(&[], &[], None).is_empty());
        assert_eq!(
            fit_homography_irls(&[[0.0, 0.0]; 3], &[[0.0, 0.0]; 3], &[1.0; 3]),
            None
        );
        assert_eq!(
            fit_homography_irls(&[[0.0, 0.0]; 4], &[[1.0, 1.0]; 4], &[0.0; 4]),
            None
        );
        assert_eq!(
            evaluate_plane_plus_parallax(
                &[],
                EpipoleDirection::UnitDir([1.0, 0.0]),
                100.0,
                None,
                None
            )
            .abstain_reason,
            Some(StereoAbstainReason::InsufficientMatches)
        );
        assert_eq!(
            evaluate_plane_plus_parallax(
                &[],
                EpipoleDirection::UnitDir([1.0, 0.0]),
                f64::NAN,
                None,
                None
            )
            .abstain_reason,
            Some(StereoAbstainReason::InvalidInput)
        );
        assert_eq!(fit_bulk_scale_model(&[], 640.0, false), None);
        assert_eq!(
            fit_bulk_scale_model(
                &[
                    BulkScaleObservation {
                        face_center_rgb_x: f64::NAN,
                        iod_rgb_px: 100.0,
                        yaw_deg: None,
                        d_meas_px: 10.0,
                    },
                    BulkScaleObservation {
                        face_center_rgb_x: 640.0,
                        iod_rgb_px: 120.0,
                        yaw_deg: None,
                        d_meas_px: 12.0,
                    },
                ],
                640.0,
                false,
            ),
            None
        );
        assert_eq!(
            fit_fundamental_sampson_lm(&[[0.0, 0.0]; 8], &[[0.0, 0.0]; 8], None),
            None
        );
        assert_eq!(
            fit_coplanar_extrinsics_tz0(
                &[[0.0, 0.0]; 8],
                &[[0.0, 0.0]; 8],
                CameraIntrinsics {
                    fx: 0.0,
                    fy: 900.0,
                    cx: 640.0,
                    cy: 360.0,
                },
                320.0,
                200.0,
                0.7,
                None,
            ),
            None
        );
        let id = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
        assert_eq!(
            pooled_enrollment_torr_gric(&[[0.0, 0.0]; 8], &[[0.0, 0.0]; 8], &id, &id, 0.0),
            None
        );
    }

    #[test]
    fn bulk_scale_model_handles_unsorted_n40_without_partition_min_max_bug() {
        // Unsorted sequence of 40 observations with IOD in 100..=139 px (span ~32.6% >> 12%),
        // chosen so select_nth_unstable_by alone fails to place max at [len - 1].
        let mut obs = Vec::with_capacity(40);
        let mut order: Vec<usize> = (0..40).collect();
        // Deterministic Fisher-Yates permutation using the local LCG.
        let mut rng = 0xfeed_face_0000_0040u64;
        for i in (1..order.len()).rev() {
            let j = (lcg_next(&mut rng) * ((i + 1) as f64)) as usize;
            order.swap(i, j.min(i));
        }
        let delta0_true = 12.0;
        let kappa_true = 0.08;
        for idx in order {
            let iod = 100.0 + (idx as f64);
            obs.push(BulkScaleObservation {
                face_center_rgb_x: 640.0,
                iod_rgb_px: iod,
                yaw_deg: Some(0.0),
                d_meas_px: delta0_true + kappa_true * iod,
            });
        }
        let calib = fit_bulk_scale_model(&obs, 640.0, false).expect("n=40 bulk scale fit");
        match calib {
            BulkScaleCalibration::FullLinear {
                delta0_px, kappa, ..
            } => {
                assert!((delta0_px - delta0_true).abs() < 1e-6);
                assert!((kappa - kappa_true).abs() < 1e-6);
            }
            BulkScaleCalibration::SingleDepthAnchor { .. } => {
                panic!("n=40 unsorted observations falsely downgraded to SingleDepthAnchor");
            }
        }
    }

    #[test]
    fn coplanar_tz0_degrades_noisy_single_plane_enrollment_to_tier_a() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 620.0,
            fy: 620.0,
            cx: 320.0,
            cy: 200.0,
        };
        let r_true = rot_from_omega([
            1.4_f64.to_radians(),
            -2.1_f64.to_radians(),
            1.6_f64.to_radians(),
        ]);
        let theta_b_true = 18.0_f64.to_radians();
        let t_true = [1.5 * theta_b_true.cos(), 1.5 * theta_b_true.sin(), 0.0];
        let mut rng = 0xdead_beef_c0de_1234u64;
        let mut rgb_plane = Vec::with_capacity(RIGID_STEREO_VERTICES.len());
        let mut ir_plane = Vec::with_capacity(RIGID_STEREO_VERTICES.len());
        for v in &RIGID_STEREO_VERTICES {
            let p_rgb = [v.pos_w_cm[0], v.pos_w_cm[1], 50.0];
            let rp = mv3(&r_true, p_rgb);
            let p_ir = [rp[0] + t_true[0], rp[1] + t_true[1], rp[2] + t_true[2]];
            let ur = project_k(p_rgb, k_rgb);
            let ui = project_k(p_ir, k_ir);
            rgb_plane.push([
                ur[0] + 0.35 * lcg_gauss(&mut rng),
                ur[1] + 0.35 * lcg_gauss(&mut rng),
            ]);
            ir_plane.push([
                ui[0] + 0.35 * lcg_gauss(&mut rng),
                ui[1] + 0.35 * lcg_gauss(&mut rng),
            ]);
        }
        let fit = fit_coplanar_extrinsics_tz0(
            &rgb_plane,
            &ir_plane,
            k_rgb,
            k_ir.cx,
            k_ir.cy,
            k_ir.fx / k_rgb.fx,
            None,
        )
        .expect("planar fit returns TierABaselineAxis");
        assert_eq!(fit.tier, CalibrationTier::TierABaselineAxis);
    }

    #[test]
    fn ngf_matcher_fails_closed_on_invalid_config_bounds() {
        let img = vec![0.5f32; 64 * 64];
        let lm = vec![(32.0f32, 32.0f32); 468];
        let seed = Affine2 {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
        };
        let epi = EpipoleDirection::UnitDir([1.0, 0.0]);
        let bad_configs = [
            NgfMatchConfig {
                patch_radius: 0,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                patch_radius: 17,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                patch_radius: usize::MAX,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                min_peak_score: 1.5,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                min_peak_score: -0.1,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                min_peak_score: f64::NAN,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                min_prominence: -0.01,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                min_epi_grad_energy: -1.0,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                eta_p90_frac: -0.05,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                eta_floor: 0.0,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                eta_floor: -1e-3,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                search_iod_frac: f64::NAN,
                ..NgfMatchConfig::default()
            },
            NgfMatchConfig {
                search_iod_frac: 1.5,
                ..NgfMatchConfig::default()
            },
        ];
        for cfg in bad_configs {
            assert!(
                extract_ngf_epipolar_matches(
                    &img, 64, 64, &img, 64, 64, &lm, &seed, epi, None, cfg
                )
                .is_empty(),
                "expected empty matches for invalid config {cfg:?}"
            );
        }
    }

    #[test]
    fn fundamental_sampson_lm_preserves_u_handedness_and_never_regresses_past_dlt() {
        let k_rgb = CameraIntrinsics {
            fx: 900.0,
            fy: 900.0,
            cx: 640.0,
            cy: 360.0,
        };
        let k_ir = CameraIntrinsics {
            fx: 620.0,
            fy: 620.0,
            cx: 320.0,
            cy: 200.0,
        };
        let r_rel = rodrigues_exp([0.02, -0.035, 0.025]);
        let t_rel = [1.5_f64, 0.25, 0.0];
        let project = |k: CameraIntrinsics, p: [f64; 3]| -> [f64; 2] {
            [k.fx * p[0] / p[2] + k.cx, k.fy * p[1] / p[2] + k.cy]
        };

        let mut lcg_state: u64 = 14;
        let mut lcg_next = || -> f64 {
            lcg_state = lcg_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((lcg_state >> 11) as f64) / ((1u64 << 53) as f64)
        };

        let mut rgb_pts = Vec::new();
        let mut ir_pts = Vec::new();
        for &z_head in &[38.0_f64, 50.0, 62.0] {
            for (idx, v) in RIGID_STEREO_VERTICES.iter().enumerate() {
                if idx % 3 != 0 {
                    continue;
                }
                let p_rgb = [v.pos_w_cm[0], v.pos_w_cm[1], z_head + v.pos_w_cm[2]];
                let rp = mul_3x3_vec3(&r_rel, p_rgb);
                let p_ir = [rp[0] + t_rel[0], rp[1] + t_rel[1], rp[2] + t_rel[2]];
                let xr = project(k_rgb, p_rgb);
                let xi = project(k_ir, p_ir);
                rgb_pts.push([
                    xr[0] + 1.2 * (lcg_next() - 0.5),
                    xr[1] + 1.2 * (lcg_next() - 0.5),
                ]);
                ir_pts.push([
                    xi[0] + 1.2 * (lcg_next() - 0.5),
                    xi[1] + 1.2 * (lcg_next() - 0.5),
                ]);
            }
        }
        let fit = fit_fundamental_sampson_lm(&rgb_pts, &ir_pts, None)
            .expect("fundamental LM fit must succeed");
        assert!(
            fit.sampson_rms_px <= fit.dlt_sampson_rms_px + 1e-4,
            "LM regressed past DLT: final={} vs dlt={}",
            fit.sampson_rms_px,
            fit.dlt_sampson_rms_px
        );
        assert!(
            fit.sampson_rms_px < 0.6,
            "unexpectedly large final Sampson RMS: {}",
            fit.sampson_rms_px
        );
    }

    #[test]
    fn fit_homography_irls_accepts_minimal_four_point_input() {
        let src = [[0.0, 0.0], [100.0, 0.0], [100.0, 80.0], [0.0, 80.0]];
        let dst = [[10.0, 20.0], [130.0, 24.0], [126.0, 108.0], [14.0, 102.0]];
        let w = [1.0, 1.0, 1.0, 1.0];
        let h = fit_homography_irls(&src, &dst, &w).expect("4-point homography must succeed");
        for (p, q) in src.iter().zip(&dst) {
            let proj = project_homog_2d(&h, *p).expect("projected point");
            assert!(
                (proj[0] - q[0]).hypot(proj[1] - q[1]) < 1e-6,
                "4-point homography mismatch: got {proj:?}, expected {q:?}"
            );
        }
    }
}
