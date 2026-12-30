// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Optional Tier-2 display-coupled active optics photometry and opportunistic
//! 850 nm NIR pupillary dark-flux estimation (`Phase 5A`).
//!
//! Pure CPU-only deterministic `f64`/`f32` arithmetic with zero `unsafe`, zero
//! ONNX calls, zero RNG (`ADR-0038`, `ADR-0039`), and zero `irlume-core`
//! dependency (compiles cleanly under `--no-default-features`).

use std::sync::OnceLock;

use crate::align::{Grey8View, RgbView};
use crate::photometry::{SkinZone, PHOTOMETRY_SKIN_MESH};
use crate::pnp::Pose3D;
use crate::quality::{OFIQ_LEFT_EYE, OFIQ_RIGHT_EYE};
use crate::radiometry::{CodeRange, InverseCrfLut, InverseCrfModel};

/// Canonical MediaPipe 478-point mesh landmark count (468 face + 10 iris).
///
/// Defined unconditionally so `--no-default-features` compiles cleanly while
/// remaining compile-time asserted equal to `crate::MESH_N_IRIS` under `onnx`.
pub const TIER2_MESH_N_IRIS: usize = 478;

#[cfg(feature = "onnx")]
const _: () = assert!(TIER2_MESH_N_IRIS == crate::MESH_N_IRIS);

/// Canonical MediaPipe 478-point image-left iris indices (`[center, 4 cardinal ring]`).
pub const MEDIAPIPE_LEFT_IRIS: [usize; 5] = [468, 469, 470, 471, 472];

/// Canonical MediaPipe 478-point image-right iris indices (`[center, 4 cardinal ring]`).
pub const MEDIAPIPE_RIGHT_IRIS: [usize; 5] = [473, 474, 475, 476, 477];

/// Minimum 6-point Eye Aspect Ratio (EAR) required to classify an eye as open.
pub const EYE_OPEN_EAR_MIN: f64 = 0.20;

/// Minimum validated iris diameter in pixels for 850 nm NIR pupil dark-flux measurement.
pub const NIR_PUPIL_MIN_IRIS_DIAM_PX: f64 = 9.0;

/// Maximum fraction of wider-orbit (`r <= 1.6 * r_iris`) NIR pixels railed at `>= 250` DN.
pub const NIR_PUPIL_MAX_ORBIT_RAILED_FRAC: f64 = 0.20;

/// Maximum fraction of eyelid-clipped iris disk covered by glint pixels.
pub const NIR_PUPIL_MAX_IRIS_GLINT_FRAC: f64 = 0.18;

/// Minimum iris-to-pupil contrast `Delta_C` in 8-bit NIR digital numbers (DN).
pub const NIR_PUPIL_MIN_CONTRAST_DN: f64 = 15.0;

const MESH_MIN_LANDMARKS: usize = 468;
const LEFT_EYE_OUTER: usize = 33;
const LEFT_EYE_INNER: usize = 133;
const RIGHT_EYE_INNER: usize = 362;
const RIGHT_EYE_OUTER: usize = 263;
const LEFT_EAR_TOP_1: usize = 160;
const LEFT_EAR_BOT_1: usize = 144;
const LEFT_EAR_TOP_2: usize = 158;
const LEFT_EAR_BOT_2: usize = 153;
const RIGHT_EAR_TOP_1: usize = 385;
const RIGHT_EAR_BOT_1: usize = 380;
const RIGHT_EAR_TOP_2: usize = 387;
const RIGHT_EAR_BOT_2: usize = 373;

const MIN_EYE_WIDTH_PX: f64 = 8.0;
const MIN_IRIS_RING_RADIUS_PX: f64 = 0.5;
const MAX_IRIS_RING_ASPECT: f64 = 1.65;
const MIN_IRIS_TO_EYE_RATIO: f64 = 0.20;
const MAX_IRIS_TO_EYE_RATIO: f64 = 0.80;
const ORBIT_BBOX_EXPAND: f64 = 1.35;

const SPECULAR_CLIP_U8: u8 = 245;
const NIR_RAILED_U8: u8 = 250;
const MIN_IOD_PX: f64 = 1e-3;
const MIN_VIEW_COS_SPECDIFF: f64 = 0.20;
const BG_GUARD_MARGIN_FRAC: f64 = 0.08;
const BG_MIN_STRIP_PX: usize = 32;
const BG_MIN_AREA_FACE_FRAC: f64 = 0.25;
const BG_MIN_QUAD_PIXELS: usize = 16;
const BG_CLR_MIN_VALID_LUMA: f64 = 0.004;
const BG_CLR_MIN_VALID_FRAC: f64 = 0.25;

const CHOLESKY_RIDGE: f64 = 1e-6;
const TANH_STEP_WIDTH_NORM: f64 = 0.35;
const MAD_TO_SIGMA: f64 = 1.4826;
const IQR_TO_SIGMA: f64 = 1.348_979_500_392_163_4;

/// Widened 4-vertex/side inner-forehead band (`0.5 < |X_w| < 3.6 cm`) on `PHOTOMETRY_SKIN_MESH`.
const INNER_FH_RIGHT: [u16; 4] = [338, 297, 337, 299];
const INNER_FH_LEFT: [u16; 4] = [109, 67, 108, 69];

/// Outer macro-curvature zone (`|X_w| >= 3.5 cm`, 7 vertices/side) on `PHOTOMETRY_SKIN_MESH`.
const OUTER_CURV_RIGHT: [u16; 7] = [297, 332, 333, 346, 347, 280, 425];
const OUTER_CURV_LEFT: [u16; 7] = [67, 103, 104, 117, 118, 50, 205];

const MIN_CORNEAL_HALFMAX_FRAC: f64 = 0.005;

/// Failure reason returned by [`validate_iris_geometry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrisValidationError {
    /// Mesh landmark slice has fewer than [`TIER2_MESH_N_IRIS`] (478) entries.
    Legacy468Mesh,
    /// Frame dimensions are zero, or an eye/iris vertex is non-finite or out of bounds.
    NonFiniteOrOutOfBounds,
    /// Iris center lies outside the 16-vertex eye contour or eye corner X span.
    CenterOutsideEyeContour,
    /// Iris cardinal ring is collapsed (`r_min <= 0.5 px`) or overly elliptical (`r_max / r_min > 1.65`).
    DegenerateIrisRing,
    /// Eye width is `< 8.0 px`, `2 * r_iris / w_eye` is outside `[0.20, 0.80]`, or IOD collapsed.
    AnatomicalRatioOutOfRange,
}

/// Validated single-eye 478-point iris geometry, contour polygon, and blink state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ValidatedEyeIris {
    /// Iris center `(x, y)` in pixel coordinates.
    pub center_px: [f64; 2],
    /// Mean cardinal iris radius in pixels.
    pub radius_px: f64,
    /// Mean iris diameter `2 * radius_px` in pixels.
    pub diameter_px: f64,
    /// Inter-corner eye width in pixels.
    pub eye_width_px: f64,
    /// Expanded eye-orbit bounding box `[x0, y0, x1, y1]` clamped to frame bounds.
    pub orbit_bbox: [f64; 4],
    /// Validated 16-vertex eye contour loop for eyelid clipping and sclera exclusion.
    pub contour_px: [[f64; 2]; 16],
    /// Upper-eyelid minimum Y bound (`+Y` down) for 1 px upper-lid erosion.
    pub upper_lid_y_px: f64,
    /// 6-point Eye Aspect Ratio (EAR).
    pub ear: f64,
    /// `true` iff `ear >= EYE_OPEN_EAR_MIN`.
    pub eye_open: bool,
    /// Iris ring circularity `r_min / r_max` in `(0.0, 1.0]`.
    pub ring_circularity: f64,
}

/// Validated bilateral 478-point iris pair and inter-ocular distance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ValidatedIrisPair {
    /// Image-left eye (`OFIQ_LEFT_EYE` / `MEDIAPIPE_LEFT_IRIS`).
    pub left: ValidatedEyeIris,
    /// Image-right eye (`OFIQ_RIGHT_EYE` / `MEDIAPIPE_RIGHT_IRIS`).
    pub right: ValidatedEyeIris,
    /// Euclidean distance in pixels between left and right iris centers.
    pub iod_px: f64,
}

/// Vision-local abstention reason shared by split-screen `C_LR` and linearized `SpecDiff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhotometryCueAbstain {
    /// Empty, mismatched, truncated, or non-finite inputs or configuration.
    InvalidInputs,
    /// Ambient room illumination dominates the display stimulus.
    AmbientTooBright,
    /// Linear signal or SNR below floor (e.g. dark skin under fixed exposure).
    LowSnrOrDarkSkin,
    /// Baseline face luminance carries strong directional ambient shading.
    DirectionalAmbientUnsupported,
    /// Disjoint background reference region is absent or has too few valid pixels.
    BackgroundUnavailable,
    /// Background AE/AWB gain pump exceeded allowed deviation from unity.
    AeGainPumpExceeded,
    /// Background flash spill across quadrants exceeded uniformity tolerance.
    BackgroundSpillNonUniform,
    /// Excessive clipped pixels inside the facial interior core.
    FaceSpecularClipped,
    /// Inter-frame landmark drift or equal-flux midpoint mismatch exceeded limit.
    LandmarkDriftOrBlur,
    /// Too few valid unclipped skin mesh vertices across required facial zones.
    InsufficientSkinVertices,
}

impl PhotometryCueAbstain {
    /// Compact `ADR-0008`-clean log tag for local debug telemetry.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::InvalidInputs => "bad_in",
            Self::AmbientTooBright => "bright_amb",
            Self::LowSnrOrDarkSkin => "low_snr",
            Self::DirectionalAmbientUnsupported => "dir_amb",
            Self::BackgroundUnavailable => "no_bg",
            Self::AeGainPumpExceeded => "ae_pump",
            Self::BackgroundSpillNonUniform => "bg_spill",
            Self::FaceSpecularClipped => "face_clip",
            Self::LandmarkDriftOrBlur => "lm_drift",
            Self::InsufficientSkinVertices => "few_skin",
        }
    }
}

/// Outcome status of [`evaluate_split_screen_clr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClrStatus {
    /// Consistent with genuine 3D facial relief across all five photometric invariants.
    LiveConsistent,
    /// Rejected as planar print, bent cylinder, pinched-nose flat paper, or inverted replay.
    SpoofPlanarOrCylinder,
    /// Rejected as glossy specular mirror-step reflection.
    SpoofGlossyMirrorStep,
    /// Fail-safe abstention due to insufficient SNR, ambient washout, drift, or bad inputs.
    Abstain(PhotometryCueAbstain),
}

impl ClrStatus {
    /// Compact `ADR-0008`-clean log tag for local debug telemetry.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveConsistent => "live",
            Self::SpoofPlanarOrCylinder => "clr_flat_cyl",
            Self::SpoofGlossyMirrorStep => "clr_mirror",
            Self::Abstain(r) => r.log_tag(),
        }
    }
}

/// Baseline illumination mode used for split-screen `C_LR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitBaselineMode {
    /// Dark screen baseline (`I_dark`) subtracted from both split holds.
    DarkBaseline,
    /// Equal-flux 50% neutral gray baseline (`I_50%`) matching split-screen total flux.
    EqualFluxNeutral,
}

/// Physical display dimensions and camera offset relative to the display top
/// center in the OpenCV camera frame (`+X` right, `+Y` down, `+Z` forward).
///
/// The display lies at `z = 0` and spans:
/// - `x in [camera_offset_x_cm - width_cm / 2.0, camera_offset_x_cm + width_cm / 2.0]`
/// - `y in [camera_offset_y_cm, camera_offset_y_cm + height_cm]`
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayGeometryCm {
    /// Active display width in centimeters (`[10.0, 150.0]`).
    pub width_cm: f64,
    /// Active display height in centimeters (`[8.0, 100.0]`).
    pub height_cm: f64,
    /// Display horizontal center offset from the camera optical axis (`|x| <= 100.0`).
    pub camera_offset_x_cm: f64,
    /// Display top-edge vertical offset below the camera optical axis (`|y| <= 100.0`).
    pub camera_offset_y_cm: f64,
}

impl Default for DisplayGeometryCm {
    fn default() -> Self {
        Self {
            width_cm: 32.0,
            height_cm: 20.0,
            camera_offset_x_cm: 0.0,
            camera_offset_y_cm: 0.0,
        }
    }
}

impl DisplayGeometryCm {
    /// Return `true` when all dimensions and offsets are finite and bounded.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.width_cm.is_finite()
            && (10.0..=150.0).contains(&self.width_cm)
            && self.height_cm.is_finite()
            && (8.0..=100.0).contains(&self.height_cm)
            && self.camera_offset_x_cm.is_finite()
            && self.camera_offset_x_cm.abs() <= 100.0
            && self.camera_offset_y_cm.is_finite()
            && self.camera_offset_y_cm.abs() <= 100.0
    }
}

/// Configuration thresholds for [`evaluate_split_screen_clr`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitScreenClrConfig {
    /// Baseline display mode (`DarkBaseline` or `EqualFluxNeutral`).
    pub baseline_mode: SplitBaselineMode,
    /// Active display panel dimensions and camera bezel offset.
    pub display_geometry: DisplayGeometryCm,
    /// Minimum dark-baseline modulation ratio `r_half`.
    pub min_r_half_dark: f64,
    /// Minimum linear median sum `S_med = median(dY_+ + dY_-)` in `DarkBaseline`.
    pub min_med_sum_dark: f64,
    /// Minimum linear SNR in `DarkBaseline`.
    pub min_snr_clr_dark: f64,
    /// Minimum 90th-percentile modulation `m90` in `EqualFluxNeutral`.
    pub min_m90_equal_flux: f64,
    /// Minimum 90th-percentile linear difference `P90(|Y_+ - Y_-|)` in `EqualFluxNeutral`.
    pub min_p90_diff_equal_flux: f64,
    /// Minimum linear SNR in `EqualFluxNeutral`.
    pub min_snr_clr_equal_flux: f64,
    /// Maximum capped contrast rescale factor in `EqualFluxNeutral`.
    pub max_equal_flux_rescale: f64,
    /// Maximum relative midpoint flux conservation error `e_mid` in `EqualFluxNeutral`.
    pub max_equal_flux_mid_err: f64,
    /// Maximum background per-channel gain deviation `|g_hat_c - 1.0|`.
    pub max_bg_gain_dev: f64,
    /// Maximum clipped pixel fraction in face interior core.
    pub max_clipped_face_frac: f64,
    /// Maximum inter-frame median landmark drift normalized by eye-corner midpoint IOD.
    pub max_landmark_drift_iod: f64,
    /// Minimum viewer-facing normal Z component `n_tilde.z`.
    pub min_view_cos: f64,
    /// Minimum valid skin mesh vertices required.
    pub min_valid_vertices: usize,
    /// Minimum 2D-quadratic-residual partial correlation `rho_3D`.
    pub min_partial_corr: f64,
    /// Minimum nasal-sidewall residual dipole in `DarkBaseline`.
    pub min_nose_dipole_dark: f64,
    /// Minimum nasal-sidewall residual dipole in `EqualFluxNeutral`.
    pub min_nose_dipole_equal_flux: f64,
    /// Minimum raw non-monotonic nasal-to-cheek reversal in `DarkBaseline`.
    pub min_raw_cheek_rev_dark: f64,
    /// Minimum raw non-monotonic nasal-to-cheek reversal in `EqualFluxNeutral`.
    pub min_raw_cheek_rev_equal_flux: f64,
    /// Maximum inner-forehead-to-nose step ratio in `DarkBaseline`.
    pub max_fh_to_nose_dark: f64,
    /// Maximum inner-forehead-to-nose step ratio in `EqualFluxNeutral`.
    pub max_fh_to_nose_equal_flux: f64,
    /// Minimum 3D-normal vs 1D-step `tanh` correlation advantage in `DarkBaseline`.
    pub min_model_adv_dark: f64,
    /// Minimum 3D-normal vs 1D-step `tanh` correlation advantage in `EqualFluxNeutral`.
    pub min_model_adv_equal_flux: f64,
    /// Minimum outer `|X_w| >= 3.5 cm` contrast excess over flat plane in `DarkBaseline`.
    pub min_outer_excess_dark: f64,
    /// Minimum outer-to-nose lateral step ratio in `DarkBaseline`.
    pub min_outer_to_nose_dark: f64,
    /// Minimum outer-to-nose lateral step ratio in `EqualFluxNeutral`.
    pub min_outer_to_nose_equal_flux: f64,
    /// Minimum outer lateral step in `EqualFluxNeutral`.
    pub min_outer_step_equal_flux: f64,
}

impl Default for SplitScreenClrConfig {
    fn default() -> Self {
        Self {
            baseline_mode: SplitBaselineMode::DarkBaseline,
            display_geometry: DisplayGeometryCm::default(),
            min_r_half_dark: 0.06,
            min_med_sum_dark: 0.015,
            min_snr_clr_dark: 6.0,
            min_m90_equal_flux: 0.030,
            min_p90_diff_equal_flux: 0.006,
            min_snr_clr_equal_flux: 3.6,
            max_equal_flux_rescale: 3.0,
            max_equal_flux_mid_err: 0.06,
            max_bg_gain_dev: 0.35,
            max_clipped_face_frac: 0.05,
            max_landmark_drift_iod: 0.04,
            min_view_cos: 0.20,
            min_valid_vertices: 36,
            min_partial_corr: 0.45,
            min_nose_dipole_dark: 0.12,
            min_nose_dipole_equal_flux: 0.055,
            min_raw_cheek_rev_dark: 0.04,
            min_raw_cheek_rev_equal_flux: 0.015,
            max_fh_to_nose_dark: 0.72,
            max_fh_to_nose_equal_flux: 0.75,
            min_model_adv_dark: 0.05,
            min_model_adv_equal_flux: 0.02,
            min_outer_excess_dark: 0.14,
            min_outer_to_nose_dark: 0.40,
            min_outer_to_nose_equal_flux: 0.42,
            min_outer_step_equal_flux: 0.14,
        }
    }
}

impl SplitScreenClrConfig {
    fn is_valid(&self) -> bool {
        let non_neg = [
            self.min_r_half_dark,
            self.min_med_sum_dark,
            self.min_snr_clr_dark,
            self.min_m90_equal_flux,
            self.min_p90_diff_equal_flux,
            self.min_snr_clr_equal_flux,
            self.max_equal_flux_mid_err,
            self.max_bg_gain_dev,
            self.max_clipped_face_frac,
            self.max_landmark_drift_iod,
            self.min_partial_corr,
            self.min_nose_dipole_dark,
            self.min_nose_dipole_equal_flux,
            self.min_raw_cheek_rev_dark,
            self.min_raw_cheek_rev_equal_flux,
            self.max_fh_to_nose_dark,
            self.max_fh_to_nose_equal_flux,
            self.min_outer_excess_dark,
            self.min_outer_to_nose_dark,
            self.min_outer_to_nose_equal_flux,
            self.min_outer_step_equal_flux,
        ];
        non_neg.iter().all(|v| v.is_finite() && *v >= 0.0)
            && self.display_geometry.is_valid()
            && self.max_equal_flux_rescale.is_finite()
            && self.max_equal_flux_rescale > 0.0
            && self.min_view_cos.is_finite()
            && (0.0..1.0).contains(&self.min_view_cos)
            && self.min_model_adv_dark.is_finite()
            && self.min_model_adv_equal_flux.is_finite()
            && self.min_valid_vertices >= 12
    }
}

/// Borrowed RGB frame and associated 468- or 478-point facial mesh landmarks.
pub struct ClrFrameInput<'a> {
    /// Interleaved RGB8 frame view.
    pub view: RgbView<'a>,
    /// Facial mesh landmarks (`>= 468` entries; `478` when iris landmarks are present).
    pub landmarks: &'a [(f32, f32)],
}

/// Diagnostic report produced by [`evaluate_split_screen_clr`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitScreenClrReport {
    /// Final classification or fail-safe abstention status.
    pub status: ClrStatus,
    /// Number of valid unclipped skin mesh vertices evaluated.
    pub valid_vertices: usize,
    /// Relative split-screen modulation ratio (`r_half` in dark mode, `m90` in equal-flux mode).
    pub r_half: f64,
    /// Linear contrast signal-to-noise ratio.
    pub snr_clr: f64,
    /// Flux conservation midpoint error `e_mid` (populated in `EqualFluxNeutral` mode).
    pub equal_flux_mid_err: Option<f64>,
    /// Maximum background per-channel gain deviation when a valid background was available.
    pub bg_gain_max_dev: Option<f64>,
    /// Maximum clipped pixel fraction across the face interior core.
    pub clipped_face_frac: f64,
    /// Maximum inter-frame median landmark drift normalized by eye-corner midpoint IOD.
    pub landmark_drift_iod: f64,
    /// 2D-quadratic-residual partial correlation against facial surface normal predictor.
    pub partial_corr: f64,
    /// OLS slope of quadratic residual against orthogonalized normal predictor.
    pub residual_slope: f64,
    /// Nasal-sidewall residual dipole `mean(R) - mean(L)`.
    pub nose_dipole: f64,
    /// Raw non-monotonic nasal-to-cheek contrast reversal.
    pub raw_cheek_reversal: f64,
    /// Widened 4-vertex inner-forehead to nasal-sidewall step ratio.
    pub fh_to_nose_step_ratio: f64,
    /// Correlation advantage of 3D facial normal over 1D `tanh` mirror-step model.
    pub model_advantage: f64,
    /// Outer `|X_w| >= 3.5 cm` lateral step excess over analytical 16-pt flat-plane integral.
    pub outer_excess_over_flat: f64,
    /// Ratio of outer lateral step to nasal-sidewall lateral step.
    pub outer_to_nose_ratio: f64,
}

/// Single-eye corneal specular reflection classification from [`evaluate_specdiff_flash`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CornealSpecularStatus {
    /// Localized compact convex corneal reflection spike verified inside eroded iris.
    CompactCornealSpot,
    /// Broad or absent corneal prominence on an unoccluded dark/medium iris.
    BroadOrAbsent,
    /// Broad supra-diffuse or clipped reflection across surrounding orbital skin (glasses glare).
    AbstainSpectacleGlare,
    /// High iris-to-skin diffuse ratio masking corneal prominence on pale/light-blue irides.
    AbstainLightIris,
    /// Eye closed or squinted (`EAR < EYE_OPEN_EAR_MIN`).
    AbstainEyeClosed,
    /// Legacy 468-point mesh or invalid iris geometry.
    AbstainLegacy468,
}

impl CornealSpecularStatus {
    /// Compact `ADR-0008`-clean log tag for local debug telemetry.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::CompactCornealSpot => "cornea_ok",
            Self::BroadOrAbsent => "cornea_no",
            Self::AbstainSpectacleGlare => "glare_abs",
            Self::AbstainLightIris => "light_ir",
            Self::AbstainEyeClosed => "eye_cls",
            Self::AbstainLegacy468 => "mesh_468",
        }
    }
}

/// Outcome status of [`evaluate_specdiff_flash`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecDiffStatus {
    /// Consistent with genuine 3D diffuse modulation and non-matte corneal behavior.
    LiveConsistent,
    /// Diffuse flash modulation matches a flat planar surface.
    SpoofFlatDiffuse,
    /// Both eyes unoccluded and non-light-iris yet lack localized convex corneal prominence.
    SpoofNoCornealCompactness,
    /// Fail-safe abstention due to ambient, background, AE pump, drift, or bad inputs.
    Abstain(PhotometryCueAbstain),
}

impl SpecDiffStatus {
    /// Compact `ADR-0008`-clean log tag for local debug telemetry.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveConsistent => "live",
            Self::SpoofFlatDiffuse => "sd_flat",
            Self::SpoofNoCornealCompactness => "sd_glare",
            Self::Abstain(r) => r.log_tag(),
        }
    }
}

/// Configuration thresholds for [`evaluate_specdiff_flash`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpecDiffConfig {
    /// Minimum baseline linear luminance for a valid background reference pixel.
    pub min_bg_valid_luma_lin: f64,
    /// Minimum valid pixel fraction inside the disjoint background region.
    pub min_bg_valid_frac: f64,
    /// Maximum allowed per-channel background AE/AWB gain deviation `|g_hat_c - 1.0|`.
    pub max_bg_gain_dev: f64,
    /// Maximum allowed relative 4-quadrant background gain spread.
    pub max_bg_quad_spread: f64,
    /// Maximum allowed clipped pixel fraction in the face interior core.
    pub max_clipped_face_frac: f64,
    /// Maximum allowed inter-frame median landmark drift normalized by eye-corner midpoint IOD.
    pub max_landmark_drift_iod: f64,
    /// Minimum relative flash-to-ambient skin modulation `r_flash`.
    pub min_r_flash: f64,
    /// Minimum flash SNR over background linear difference noise `sigma_bg`.
    pub min_snr_flash: f64,
    /// Maximum baseline lateral asymmetry on `Y_base` before directional-ambient abstention.
    pub max_baseline_lat_asym: f64,
    /// Maximum baseline axis correlation threshold on `Y_base` normal-shading guard.
    pub max_baseline_axis_corr: f64,
    /// Maximum baseline X-axis shading slope on `Y_base`.
    pub max_baseline_slope_x: f64,
    /// Maximum baseline Y- and Z-axis shading slope on `Y_base`.
    pub max_baseline_slope_yz: f64,
    /// Minimum valid unclipped skin mesh vertices required.
    pub min_valid_vertices: usize,
    /// Minimum diffuse correlation `corr(r_v_norm, n_tilde.z)` for 3D live consistency.
    pub min_diffuse_corr: f64,
    /// Minimum diffuse OLS slope of `r_v_norm` on `n_tilde.z` for 3D live consistency.
    pub min_diffuse_slope: f64,
    /// Maximum clipped pixel fraction in orbital skin before spectacle-glare abstention.
    pub max_orbit_clip_frac: f64,
    /// Skin-relative flash multiplier defining supra-diffuse spectacle glare pixels.
    pub supra_diffuse_skin_mult: f64,
    /// Maximum supra-diffuse fraction in orbital skin (`orbit_bbox \ eye.contour_px`).
    pub max_orbit_supra_diffuse_frac: f64,
    /// Minimum eroded-iris outer-ring prominence ratio `Pi_cornea` for compact corneal spot.
    pub min_corneal_prom_ratio: f64,
    /// Maximum half-maximum prominence area fraction `a50` relative to `0.95 * r_iris` disk.
    pub max_corneal_halfmax_frac: f64,
    /// Minimum iris-to-skin diffuse ratio `eta_iris` triggering fail-safe `AbstainLightIris`.
    pub light_iris_skin_ratio_min: f64,
}

impl Default for SpecDiffConfig {
    fn default() -> Self {
        Self {
            min_bg_valid_luma_lin: 0.004,
            min_bg_valid_frac: 0.25,
            max_bg_gain_dev: 0.35,
            max_bg_quad_spread: 0.20,
            max_clipped_face_frac: 0.05,
            max_landmark_drift_iod: 0.04,
            min_r_flash: 0.08,
            min_snr_flash: 8.0,
            max_baseline_lat_asym: 0.25,
            max_baseline_axis_corr: 0.55,
            max_baseline_slope_x: 0.30,
            max_baseline_slope_yz: 0.35,
            min_valid_vertices: 36,
            min_diffuse_corr: 0.45,
            min_diffuse_slope: 0.35,
            max_orbit_clip_frac: 0.15,
            supra_diffuse_skin_mult: 1.55,
            max_orbit_supra_diffuse_frac: 0.18,
            min_corneal_prom_ratio: 0.14,
            max_corneal_halfmax_frac: 0.22,
            light_iris_skin_ratio_min: 0.42,
        }
    }
}

impl SpecDiffConfig {
    fn is_valid(&self) -> bool {
        let non_neg = [
            self.min_bg_valid_luma_lin,
            self.min_bg_valid_frac,
            self.max_bg_gain_dev,
            self.max_bg_quad_spread,
            self.max_clipped_face_frac,
            self.max_landmark_drift_iod,
            self.min_r_flash,
            self.min_snr_flash,
            self.max_baseline_lat_asym,
            self.max_baseline_axis_corr,
            self.max_baseline_slope_x,
            self.max_baseline_slope_yz,
            self.min_diffuse_corr,
            self.min_diffuse_slope,
            self.max_orbit_clip_frac,
            self.supra_diffuse_skin_mult,
            self.max_orbit_supra_diffuse_frac,
            self.min_corneal_prom_ratio,
            self.max_corneal_halfmax_frac,
            self.light_iris_skin_ratio_min,
        ];
        non_neg.iter().all(|v| v.is_finite() && *v >= 0.0)
            && self.min_bg_valid_luma_lin > 0.0
            && self.min_bg_valid_frac <= 1.0
            && self.max_corneal_halfmax_frac >= MIN_CORNEAL_HALFMAX_FRAC
            && self.min_valid_vertices >= 12
    }
}

/// Diagnostic report produced by [`evaluate_specdiff_flash`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpecDiffReport {
    /// Final classification or fail-safe abstention status.
    pub status: SpecDiffStatus,
    /// Rescued per-channel background AE/AWB gain `[g_r, g_g, g_b]`, when available.
    pub bg_gain_rgb: Option<[f64; 3]>,
    /// Relative 4-quadrant background gain spread, when `>= 2` valid quadrants exist.
    pub bg_quad_spread: Option<f64>,
    /// Baseline face lateral asymmetry on `Y_base`.
    pub baseline_lat_asym: f64,
    /// Baseline face Z-normal shading slope on `Y_base`.
    pub baseline_slope_z: f64,
    /// Median relative skin flash modulation `r_flash`.
    pub r_flash: f64,
    /// Linear skin flash SNR against background difference noise `sigma_bg`.
    pub snr_flash: f64,
    /// Maximum clipped pixel fraction in the face interior core.
    pub clipped_face_frac: f64,
    /// Correlation between normalized albedo-canceling flash ratio and `n_tilde.z`.
    pub diffuse_corr_nz: f64,
    /// OLS slope of normalized albedo-canceling flash ratio against `n_tilde.z`.
    pub diffuse_slope_nz: f64,
    /// Corneal specular status for the image-left eye.
    pub corneal_left: CornealSpecularStatus,
    /// Corneal specular status for the image-right eye.
    pub corneal_right: CornealSpecularStatus,
}

/// Status of single-eye 850 nm NIR pupil dark-flux estimation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NirPupilStatus {
    /// Valid glint-inpainted pupil dark-flux measurement.
    Valid,
    /// Eye closed or squinted (`EAR < EYE_OPEN_EAR_MIN`).
    AbstainEyeClosed,
    /// Iris diameter below [`NIR_PUPIL_MIN_IRIS_DIAM_PX`] (9.0 px).
    AbstainSmallIris,
    /// Orbit railed fraction `> 0.20` or interior iris glint fraction `> 0.18`.
    AbstainGlassesGlare,
    /// Iris-to-pupil contrast below [`NIR_PUPIL_MIN_CONTRAST_DN`] (15.0 DN).
    AbstainLowContrast,
    /// Truncated NIR frame, non-finite ROI, or too few valid eyelid-clipped iris pixels.
    AbstainInvalidRoi,
}

impl NirPupilStatus {
    /// Compact `ADR-0008`-clean log tag for local debug telemetry.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Valid => "ok",
            Self::AbstainEyeClosed => "eye_cls",
            Self::AbstainSmallIris => "small_ir",
            Self::AbstainGlassesGlare => "ir_glare",
            Self::AbstainLowContrast => "low_con",
            Self::AbstainInvalidRoi => "bad_roi",
        }
    }
}

/// Single-eye 850 nm NIR pupil dark-flux and dimensionless area-ratio measurement.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NirEyeDarkFlux {
    /// Measurement validity or fail-safe abstention status.
    pub status: NirPupilStatus,
    /// Integrated glint-inpainted dark flux `M_dark` in DN-pixels.
    pub dark_flux: f64,
    /// Scale-, gain-, and pedestal-invariant pupil-to-iris area ratio `rho_pi^2`.
    pub pupil_area_ratio: f64,
    /// Validated iris radius in pixels.
    pub iris_radius_px: f64,
    /// Clean outer-iris median reflectance `I_iris_bar` in DN.
    pub iris_reflectance_bar: f64,
    /// Iris-to-pupil contrast `Delta_C = I_iris_bar - I_floor` in DN.
    pub iris_pupil_contrast_dn: f64,
    /// Effective pupil diameter `2 * sqrt(A_eff / pi)` in pixels.
    pub effective_pupil_diam_px: f64,
    /// Number of detected glint pixels inside the eyelid-clipped iris disk.
    pub glint_pixel_count: usize,
    /// Fraction of eyelid-clipped iris disk occupied by glint pixels.
    pub iris_glint_frac: f64,
    /// Fraction of wider orbit (`r <= 1.6 * r_iris`) railed at `>= 250` DN.
    pub orbit_railed_frac: f64,
    /// Eye Aspect Ratio (EAR) from [`ValidatedEyeIris`].
    pub ear: f64,
}

/// Bilateral 850 nm NIR pupil dark-flux measurements.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NirBilateralDarkFlux {
    /// Image-left eye measurement.
    pub left: NirEyeDarkFlux,
    /// Image-right eye measurement.
    pub right: NirEyeDarkFlux,
}

// ---------------------------------------------------------------------------
// Internal deterministic math, radiometry, geometry, and background helpers
// ---------------------------------------------------------------------------

fn srgb_lut() -> &'static InverseCrfLut {
    static LUT: OnceLock<InverseCrfLut> = OnceLock::new();
    LUT.get_or_init(|| {
        InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0)
    })
}

#[inline]
fn rec709_lin(r_lin: f64, g_lin: f64, b_lin: f64) -> f64 {
    0.2126 * r_lin + 0.7152 * g_lin + 0.0722 * b_lin
}

#[inline]
fn linear_to_srgb_unit(lin: f64) -> f64 {
    let l = lin.clamp(0.0, 1.0);
    if l <= 0.003_130_8 {
        12.92 * l
    } else {
        1.055 * l.powf(1.0 / 2.4) - 0.055
    }
}

#[inline]
fn srgb_to_linear_deriv(s: f64) -> f64 {
    let sc = s.clamp(0.0, 1.0);
    if sc <= 0.04045 {
        1.0 / 12.92
    } else {
        (2.4 / 1.055) * ((sc + 0.055) / 1.055).powf(1.4)
    }
}

#[inline]
fn valid_rgb_dims(view: &RgbView<'_>) -> Option<(usize, usize)> {
    if view.width < 3 || view.height < 3 {
        return None;
    }
    let w = usize::try_from(view.width).ok()?;
    let h = usize::try_from(view.height).ok()?;
    let needed = w.checked_mul(h)?.checked_mul(3)?;
    (view.data.len() >= needed).then_some((w, h))
}

#[inline]
fn valid_grey_dims(view: &Grey8View<'_>) -> Option<(usize, usize)> {
    if view.width == 0 || view.height == 0 {
        return None;
    }
    let w = usize::try_from(view.width).ok()?;
    let h = usize::try_from(view.height).ok()?;
    let needed = w.checked_mul(h)?;
    (view.data.len() >= needed).then_some((w, h))
}

/// Overflow-free median on an ascending-sorted finite slice.
fn median_sorted(sorted: &[f64]) -> Option<f64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    let val = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * sorted[n / 2 - 1] + 0.5 * sorted[n / 2]
    };
    val.is_finite().then_some(val)
}

fn median_in_place(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() || !vals.iter().all(|v| v.is_finite()) {
        return None;
    }
    vals.sort_unstable_by(f64::total_cmp);
    median_sorted(vals)
}

fn percentile_sorted(sorted: &[f64], p: f64) -> Option<f64> {
    let n = sorted.len();
    if n == 0 || !p.is_finite() {
        return None;
    }
    let pos = p.clamp(0.0, 1.0) * (n - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(n - 1);
    let frac = pos - lo as f64;
    let val = (1.0 - frac) * sorted[lo] + frac * sorted[hi];
    val.is_finite().then_some(val)
}

fn trimmed_median_10pct(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() || !vals.iter().all(|v| v.is_finite()) {
        return None;
    }
    vals.sort_unstable_by(f64::total_cmp);
    let trim = vals.len() / 10;
    let slice = if 2 * trim < vals.len() {
        &vals[trim..vals.len() - trim]
    } else {
        vals
    };
    median_sorted(slice)
}

fn mad_sigma(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() || !vals.iter().all(|v| v.is_finite()) {
        return None;
    }
    let mut copy = vals.to_vec();
    let med = median_in_place(&mut copy)?;
    for v in &mut copy {
        *v = (*v - med).abs();
    }
    let mad = median_in_place(&mut copy)?;
    let sigma = MAD_TO_SIGMA * mad;
    sigma.is_finite().then_some(sigma)
}

fn point_in_polygon(px: f64, py: f64, poly: &[[f64; 2]]) -> bool {
    let n = poly.len();
    if n < 3 || !px.is_finite() || !py.is_finite() {
        return false;
    }
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let xi = poly[i][0];
        let yi = poly[i][1];
        let xj = poly[j][0];
        let yj = poly[j][1];
        if (yi > py) != (yj > py) {
            let t = (py - yi) / (yj - yi);
            let x_int = xi + t * (xj - xi);
            if x_int.is_finite() && px < x_int {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

/// Eye-corner midpoint IOD (`33/133` <-> `362/263`), compatible with 468- and 478-pt meshes.
fn eye_corner_iod_px(landmarks: &[(f32, f32)]) -> Option<f64> {
    if landmarks.len() < MESH_MIN_LANDMARKS {
        return None;
    }
    let p33 = landmarks[LEFT_EYE_OUTER];
    let p133 = landmarks[LEFT_EYE_INNER];
    let p362 = landmarks[RIGHT_EYE_INNER];
    let p263 = landmarks[RIGHT_EYE_OUTER];
    let coords = [p33.0, p33.1, p133.0, p133.1, p362.0, p362.1, p263.0, p263.1];
    if !coords.iter().all(|v| v.is_finite()) {
        return None;
    }
    let lx = 0.5 * f64::from(p33.0) + 0.5 * f64::from(p133.0);
    let ly = 0.5 * f64::from(p33.1) + 0.5 * f64::from(p133.1);
    let rx = 0.5 * f64::from(p362.0) + 0.5 * f64::from(p263.0);
    let ry = 0.5 * f64::from(p362.1) + 0.5 * f64::from(p263.1);
    let iod = (rx - lx).hypot(ry - ly);
    (iod.is_finite() && iod > MIN_IOD_PX).then_some(iod)
}

fn median_skin_landmark_drift(lm_a: &[(f32, f32)], lm_b: &[(f32, f32)], iod: f64) -> Option<f64> {
    if lm_a.len() < MESH_MIN_LANDMARKS || lm_b.len() < MESH_MIN_LANDMARKS || iod <= MIN_IOD_PX {
        return None;
    }
    let mut dists = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    for v in &PHOTOMETRY_SKIN_MESH {
        let idx = usize::from(v.id);
        let a = lm_a[idx];
        let b = lm_b[idx];
        if !(a.0.is_finite() && a.1.is_finite() && b.0.is_finite() && b.1.is_finite()) {
            return None;
        }
        dists.push((f64::from(a.0) - f64::from(b.0)).hypot(f64::from(a.1) - f64::from(b.1)));
    }
    let med = median_in_place(&mut dists)?;
    let norm = med / iod;
    norm.is_finite().then_some(norm)
}

fn max_hold_landmark_drift(holds: &[&[ClrFrameInput<'_>]]) -> Option<f64> {
    let first_hold = holds.first()?;
    let ref_lm = first_hold.first()?.landmarks;
    let iod = eye_corner_iod_px(ref_lm)?;
    let mut max_drift = 0.0_f64;

    for hold in holds {
        if hold.is_empty() {
            return None;
        }
        let hold_ref = hold[0].landmarks;
        for frame in *hold {
            let d_global = median_skin_landmark_drift(ref_lm, frame.landmarks, iod)?;
            let d_local = median_skin_landmark_drift(hold_ref, frame.landmarks, iod)?;
            max_drift = max_drift.max(d_global).max(d_local);
        }
    }
    for i in 0..holds.len() {
        for j in (i + 1)..holds.len() {
            let d = median_skin_landmark_drift(holds[i][0].landmarks, holds[j][0].landmarks, iod)?;
            max_drift = max_drift.max(d);
        }
    }
    max_drift.is_finite().then_some(max_drift)
}

#[derive(Clone, Copy)]
struct FaceBboxGeometry {
    core_x0: usize,
    core_y0: usize,
    core_x1: usize,
    core_y1: usize,
    core_area: usize,
    excl_x0: usize,
    excl_y0: usize,
    excl_x1: usize,
    excl_y1: usize,
    bg_area: usize,
    bg_region_available: bool,
}

fn compute_bbox_geometry(bbox: &[f32; 4], w: usize, h: usize) -> Option<FaceBboxGeometry> {
    if !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    let bw = bx1 - bx0;
    let bh = by1 - by0;
    if !(bw > 2.0 && bh > 2.0) {
        return None;
    }

    let core_x0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let core_x1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    let core_y0 = (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize;
    let core_y1 = (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize;
    let core_w = core_x1.saturating_sub(core_x0);
    let core_h = core_y1.saturating_sub(core_y0);
    let core_area = core_w.checked_mul(core_h)?;
    if core_area == 0 {
        return None;
    }

    let excl_x0 = (bx0 - BG_GUARD_MARGIN_FRAC * bw).floor().clamp(0.0, wf) as usize;
    let excl_y0 = (by0 - BG_GUARD_MARGIN_FRAC * bh).floor().clamp(0.0, hf) as usize;
    let excl_x1 = (bx1 + BG_GUARD_MARGIN_FRAC * bw).ceil().clamp(0.0, wf) as usize;
    let excl_y1 = (by1 + BG_GUARD_MARGIN_FRAC * bh).ceil().clamp(0.0, hf) as usize;

    let excl_area = excl_x1.saturating_sub(excl_x0) * excl_y1.saturating_sub(excl_y0);
    let bg_area = (w * h).saturating_sub(excl_area);
    let has_strip = ((excl_x0 >= BG_MIN_STRIP_PX || w.saturating_sub(excl_x1) >= BG_MIN_STRIP_PX)
        && h >= BG_MIN_STRIP_PX)
        || ((excl_y0 >= BG_MIN_STRIP_PX || h.saturating_sub(excl_y1) >= BG_MIN_STRIP_PX)
            && w >= BG_MIN_STRIP_PX);
    let bg_region_available = has_strip
        && bg_area >= BG_MIN_STRIP_PX * BG_MIN_STRIP_PX
        && (bg_area as f64) >= BG_MIN_AREA_FACE_FRAC * (core_area as f64);

    Some(FaceBboxGeometry {
        core_x0,
        core_y0,
        core_x1,
        core_y1,
        core_area,
        excl_x0,
        excl_y0,
        excl_x1,
        excl_y1,
        bg_area,
        bg_region_available,
    })
}

fn max_face_core_clipped_frac(
    holds: &[&[ClrFrameInput<'_>]],
    w: usize,
    geom: &FaceBboxGeometry,
) -> f64 {
    let step = ((geom.core_area as f64 / 2048.0).sqrt().floor() as usize).clamp(1, 8);
    let mut max_frac = 0.0_f64;
    for hold in holds {
        for frame in *hold {
            let mut clipped = 0usize;
            let mut total = 0usize;
            let mut y = geom.core_y0;
            while y < geom.core_y1 {
                let row = y * w;
                let mut x = geom.core_x0;
                while x < geom.core_x1 {
                    let off = (row + x) * 3;
                    let m = frame.view.data[off]
                        .max(frame.view.data[off + 1])
                        .max(frame.view.data[off + 2]);
                    if m >= SPECULAR_CLIP_U8 {
                        clipped += 1;
                    }
                    total += 1;
                    x += step;
                }
                y += step;
            }
            if total > 0 {
                max_frac = max_frac.max(clipped as f64 / total as f64);
            }
        }
    }
    max_frac
}

struct BackgroundGainResult {
    gain_rgb: [f64; 3],
    quad_spread: Option<f64>,
    sigma_bg: f64,
}

fn estimate_background_gain(
    frames_base: &[ClrFrameInput<'_>],
    frames_target: &[ClrFrameInput<'_>],
    w: usize,
    h: usize,
    geom: &FaceBboxGeometry,
    min_valid_luma: f64,
    min_valid_frac: f64,
) -> Option<BackgroundGainResult> {
    if !geom.bg_region_available || frames_base.is_empty() || frames_target.is_empty() {
        return None;
    }
    let lut = srgb_lut();
    let step = ((geom.bg_area as f64 / 4096.0).sqrt().floor() as usize).clamp(1, 16);
    let inv_nb = 1.0 / (frames_base.len() as f64);
    let inv_nt = 1.0 / (frames_target.len() as f64);
    let mid_x = w / 2;
    let mid_y = h / 2;
    let ch_floor = 0.5 * min_valid_luma;

    let mut total_sampled = 0usize;
    let mut valid_count = 0usize;
    let mut quad_valid = [0usize; 4];

    let mut ratios_all: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut luma_ratios_all: Vec<f64> = Vec::new();
    let mut ratios_quad: [[Vec<f64>; 3]; 4] = [
        [Vec::new(), Vec::new(), Vec::new()],
        [Vec::new(), Vec::new(), Vec::new()],
        [Vec::new(), Vec::new(), Vec::new()],
        [Vec::new(), Vec::new(), Vec::new()],
    ];
    let mut luma_ratios_quad: [Vec<f64>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut valid_pairs: Vec<([f64; 3], [f64; 3])> = Vec::new();

    let mut y = 0usize;
    while y < h {
        let row = y * w;
        let in_excl_y = y >= geom.excl_y0 && y < geom.excl_y1;
        let mut x = 0usize;
        while x < w {
            if in_excl_y && x >= geom.excl_x0 && x < geom.excl_x1 {
                x += step;
                continue;
            }
            total_sampled += 1;
            let off = (row + x) * 3;
            let mut clipped = false;
            let mut b_rgb = [0.0_f64; 3];
            for fb in frames_base {
                let r = fb.view.data[off];
                let g = fb.view.data[off + 1];
                let b = fb.view.data[off + 2];
                if r.max(g).max(b) >= SPECULAR_CLIP_U8 {
                    clipped = true;
                    break;
                }
                b_rgb[0] += f64::from(lut.lookup(r));
                b_rgb[1] += f64::from(lut.lookup(g));
                b_rgb[2] += f64::from(lut.lookup(b));
            }
            if clipped {
                x += step;
                continue;
            }
            let mut t_rgb = [0.0_f64; 3];
            for ft in frames_target {
                let r = ft.view.data[off];
                let g = ft.view.data[off + 1];
                let b = ft.view.data[off + 2];
                if r.max(g).max(b) >= SPECULAR_CLIP_U8 {
                    clipped = true;
                    break;
                }
                t_rgb[0] += f64::from(lut.lookup(r));
                t_rgb[1] += f64::from(lut.lookup(g));
                t_rgb[2] += f64::from(lut.lookup(b));
            }
            if clipped {
                x += step;
                continue;
            }
            for c in 0..3 {
                b_rgb[c] *= inv_nb;
                t_rgb[c] *= inv_nt;
            }
            let b_y = rec709_lin(b_rgb[0], b_rgb[1], b_rgb[2]);
            let t_y = rec709_lin(t_rgb[0], t_rgb[1], t_rgb[2]);
            if !(b_y.is_finite() && t_y.is_finite() && b_y >= min_valid_luma) {
                x += step;
                continue;
            }
            valid_count += 1;
            let q = usize::from(y >= mid_y) * 2 + usize::from(x >= mid_x);
            quad_valid[q] += 1;
            let yr = t_y / b_y;
            if yr.is_finite() {
                luma_ratios_all.push(yr);
                luma_ratios_quad[q].push(yr);
            }
            for c in 0..3 {
                if b_rgb[c] >= ch_floor {
                    let rc = t_rgb[c] / b_rgb[c];
                    if rc.is_finite() {
                        ratios_all[c].push(rc);
                        ratios_quad[q][c].push(rc);
                    }
                }
            }
            valid_pairs.push((b_rgb, t_rgb));
            x += step;
        }
        y += step;
    }

    if total_sampled == 0
        || valid_count < BG_MIN_QUAD_PIXELS
        || (valid_count as f64) / (total_sampled as f64) < min_valid_frac
    {
        return None;
    }

    let luma_gain = trimmed_median_10pct(&mut luma_ratios_all)?;
    let mut gain_rgb = [luma_gain; 3];
    for c in 0..3 {
        if ratios_all[c].len() >= 8 {
            if let Some(gc) = trimmed_median_10pct(&mut ratios_all[c]) {
                gain_rgb[c] = gc;
            }
        }
    }
    if !gain_rgb.iter().all(|g| g.is_finite() && *g > 1e-4) {
        return None;
    }

    let mut q_gains: Vec<[f64; 3]> = Vec::with_capacity(4);
    for q in 0..4 {
        if quad_valid[q] < BG_MIN_QUAD_PIXELS {
            continue;
        }
        let Some(ql) = trimmed_median_10pct(&mut luma_ratios_quad[q]) else {
            continue;
        };
        let mut gq = [ql; 3];
        for (c, slot) in gq.iter_mut().enumerate() {
            if ratios_quad[q][c].len() >= 8 {
                if let Some(gc) = trimmed_median_10pct(&mut ratios_quad[q][c]) {
                    *slot = gc;
                }
            }
        }
        if gq.iter().all(|v| v.is_finite()) {
            q_gains.push(gq);
        }
    }

    let quad_spread = if q_gains.len() >= 2 {
        let mut max_spread = 0.0_f64;
        for c in 0..3 {
            let mut lo = f64::INFINITY;
            let mut hi = f64::NEG_INFINITY;
            for gq in &q_gains {
                lo = lo.min(gq[c]);
                hi = hi.max(gq[c]);
            }
            let spread = (hi - lo) / gain_rgb[c].max(1e-4);
            if spread.is_finite() {
                max_spread = max_spread.max(spread);
            }
        }
        Some(max_spread)
    } else {
        None
    };

    let mut dy_bg = Vec::with_capacity(valid_pairs.len());
    for &(b_rgb, t_rgb) in &valid_pairs {
        let yb = rec709_lin(b_rgb[0], b_rgb[1], b_rgb[2]);
        let yt = rec709_lin(
            t_rgb[0] / gain_rgb[0],
            t_rgb[1] / gain_rgb[1],
            t_rgb[2] / gain_rgb[2],
        );
        let d = yt - yb;
        if d.is_finite() {
            dy_bg.push(d);
        }
    }
    let sigma_bg = mad_sigma(&dy_bg).unwrap_or(0.0);

    Some(BackgroundGainResult {
        gain_rgb,
        quad_spread,
        sigma_bg,
    })
}

/// Samples a `3x3` trimmed mean (drop single min & max, average middle 7) of gain-rescued
/// linear Rec.709 luma at `(mx, my)` plus its `3x3` patch IQR (`P75 - P25`).
///
/// Returns `None` if out of `3x3` bounds, center pixel clipped `>= 245`, or `>= 2` pixels
/// in the `3x3` patch are clipped `>= 245`.
fn sample_patch_3x3_trimmed_mean(
    view: &RgbView<'_>,
    w: usize,
    h: usize,
    mx: f32,
    my: f32,
    gain_rgb: [f64; 3],
) -> Option<(f64, f64)> {
    if !(mx.is_finite() && my.is_finite()) {
        return None;
    }
    let cx = mx.round() as i64;
    let cy = my.round() as i64;
    if cx < 1 || cy < 1 || cx >= (w as i64) - 1 || cy >= (h as i64) - 1 {
        return None;
    }
    let lut = srgb_lut();
    let cxu = cx as usize;
    let cyu = cy as usize;
    let c_off = (cyu * w + cxu) * 3;
    let c_max = view.data[c_off]
        .max(view.data[c_off + 1])
        .max(view.data[c_off + 2]);
    if c_max >= SPECULAR_CLIP_U8 {
        return None;
    }

    let mut patch = [0.0_f64; 9];
    let mut clipped_cnt = 0usize;
    let mut idx = 0usize;
    for dy in -1isize..=1 {
        let ry = (cyu as isize + dy) as usize;
        let row = ry * w;
        for dx in -1isize..=1 {
            let rx = (cxu as isize + dx) as usize;
            let off = (row + rx) * 3;
            let r = view.data[off];
            let g = view.data[off + 1];
            let b = view.data[off + 2];
            if r.max(g).max(b) >= SPECULAR_CLIP_U8 {
                clipped_cnt += 1;
            }
            let r_lin = f64::from(lut.lookup(r)) / gain_rgb[0];
            let g_lin = f64::from(lut.lookup(g)) / gain_rgb[1];
            let b_lin = f64::from(lut.lookup(b)) / gain_rgb[2];
            let y_lin = rec709_lin(r_lin, g_lin, b_lin);
            if !y_lin.is_finite() {
                return None;
            }
            patch[idx] = y_lin;
            idx += 1;
        }
    }
    if clipped_cnt >= 2 {
        return None;
    }
    patch.sort_unstable_by(f64::total_cmp);
    let trimmed_mean =
        (patch[1] + patch[2] + patch[3] + patch[4] + patch[5] + patch[6] + patch[7]) / 7.0;
    let iqr = patch[6] - patch[2];
    (trimmed_mean.is_finite() && iqr.is_finite()).then_some((trimmed_mean, iqr))
}

fn sample_vertex_across_hold(
    hold: &[ClrFrameInput<'_>],
    w: usize,
    h: usize,
    vid: usize,
    gain_rgb: [f64; 3],
) -> Option<(f64, Vec<f64>, f64)> {
    let mut vals = Vec::with_capacity(hold.len());
    let mut iqr_sum = 0.0_f64;
    let mut mean_sum = 0.0_f64;
    for frame in hold {
        let &(mx, my) = frame.landmarks.get(vid)?;
        let (y_val, iqr) = sample_patch_3x3_trimmed_mean(&frame.view, w, h, mx, my, gain_rgb)?;
        mean_sum += y_val;
        iqr_sum += iqr;
        vals.push(y_val);
    }
    let n = hold.len() as f64;
    let mean = mean_sum / n;
    let mean_iqr = iqr_sum / n;
    (mean.is_finite() && mean_iqr.is_finite()).then_some((mean, vals, mean_iqr))
}

/// Small-sample correction dividing median of per-vertex sample std by median of `sqrt(chi2_df / df)`.
fn chi_std_median_factor(df: usize) -> f64 {
    match df {
        0 => 1.0,
        1 => 0.674_489_750_196_081_7,
        2 => std::f64::consts::LN_2.sqrt(),
        3 => 0.888_073_833_977_115_4,
        _ => {
            let d = df as f64;
            let wh = (1.0 - 2.0 / (9.0 * d)).max(0.1);
            (wh * wh * wh).sqrt()
        }
    }
}

fn hold_inter_frame_patch_sigma(per_vertex_series: &[Vec<f64>]) -> Option<f64> {
    let n_frames = per_vertex_series.first()?.len();
    if n_frames < 2 {
        return None;
    }
    let mut stds = Vec::with_capacity(per_vertex_series.len());
    for series in per_vertex_series {
        if series.len() != n_frames {
            return None;
        }
        if n_frames == 2 {
            stds.push((series[0] - series[1]).abs() / std::f64::consts::SQRT_2);
        } else {
            let mean = series.iter().sum::<f64>() / (n_frames as f64);
            let var = series.iter().map(|&v| (v - mean) * (v - mean)).sum::<f64>()
                / ((n_frames - 1) as f64);
            stds.push(var.max(0.0).sqrt());
        }
    }
    let med_std = median_in_place(&mut stds)?;
    let factor = chi_std_median_factor(n_frames - 1);
    let sigma = med_std / factor;
    sigma.is_finite().then_some(sigma)
}

fn solve_cholesky_6x6(a: &[[f64; 6]; 6], b: &[f64; 6]) -> Option<[f64; 6]> {
    let mut l = [[0.0_f64; 6]; 6];
    for i in 0..6 {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= 1e-12 {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                let val = sum / l[j][j];
                if !val.is_finite() {
                    return None;
                }
                l[i][j] = val;
            }
        }
    }
    let mut z = [0.0_f64; 6];
    for i in 0..6 {
        let mut sum = b[i];
        for (&lik, &zk) in l[i].iter().zip(z.iter()).take(i) {
            sum -= lik * zk;
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        z[i] = val;
    }
    let mut x = [0.0_f64; 6];
    for i in (0..6).rev() {
        let mut sum = z[i];
        for k in (i + 1)..6 {
            sum -= l[k][i] * x[k];
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        x[i] = val;
    }
    Some(x)
}

fn quadratic_residual(un: &[f64], vn: &[f64], y: &[f64]) -> Option<Vec<f64>> {
    let n = un.len();
    if n < 6 || vn.len() != n || y.len() != n {
        return None;
    }
    let mut xtx = [[0.0_f64; 6]; 6];
    let mut xty = [0.0_f64; 6];
    for i in 0..n {
        let u = un[i];
        let v = vn[i];
        let row = [1.0, u, v, u * u, u * v, v * v];
        let yi = y[i];
        for r in 0..6 {
            xty[r] += row[r] * yi;
            for c in 0..=r {
                xtx[r][c] += row[r] * row[c];
            }
        }
    }
    for r in 0..6 {
        xtx[r][r] += CHOLESKY_RIDGE;
        for c in 0..r {
            xtx[c][r] = xtx[r][c];
        }
    }
    let beta = solve_cholesky_6x6(&xtx, &xty)?;
    let mut resid = Vec::with_capacity(n);
    for i in 0..n {
        let u = un[i];
        let v = vn[i];
        let fit = beta[0]
            + beta[1] * u
            + beta[2] * v
            + beta[3] * u * u
            + beta[4] * u * v
            + beta[5] * v * v;
        let r = y[i] - fit;
        if !r.is_finite() {
            return None;
        }
        resid.push(r);
    }
    Some(resid)
}

/// Returns `(pearson_r, ols_slope_y_on_x)`.
fn pearson_and_slope(x: &[f64], y: &[f64]) -> (f64, f64) {
    let n = x.len();
    if n < 2 || y.len() != n {
        return (0.0, 0.0);
    }
    let nf = n as f64;
    let mx = x.iter().sum::<f64>() / nf;
    let my = y.iter().sum::<f64>() / nf;
    let mut vx = 0.0_f64;
    let mut vy = 0.0_f64;
    let mut cov = 0.0_f64;
    for i in 0..n {
        let dx = x[i] - mx;
        let dy = y[i] - my;
        vx += dx * dx;
        vy += dy * dy;
        cov += dx * dy;
    }
    let r = if vx > 1e-12 && vy > 1e-12 {
        (cov / (vx * vy).sqrt()).clamp(-1.0, 1.0)
    } else {
        0.0
    };
    let slope = if vx > 1e-12 { cov / (vx + 1e-12) } else { 0.0 };
    (
        if r.is_finite() { r } else { 0.0 },
        if slope.is_finite() { slope } else { 0.0 },
    )
}

/// 16-point (`4x4` midpoint quadrature) analytical `Z^2 / r^4` flat-plane irradiance
/// from one half of `geom` in the OpenCV camera frame (`+X` right, `+Y` down, `+Z` forward).
fn analytical_flat_plane_half_irrad(
    x_cm: f64,
    y_cm: f64,
    z_cm: f64,
    pos_x_half: bool,
    geom: &DisplayGeometryCm,
) -> f64 {
    const NX: usize = 4;
    const NY: usize = 4;
    let half_w = geom.width_cm * 0.5;
    let x_mid = geom.camera_offset_x_cm;
    let (x0, x1) = if pos_x_half {
        (x_mid, x_mid + half_w)
    } else {
        (x_mid - half_w, x_mid)
    };
    let y0 = geom.camera_offset_y_cm;
    let y1 = y0 + geom.height_cm;
    let dx = (x1 - x0) / (NX as f64);
    let dy = (y1 - y0) / (NY as f64);
    let da = dx * dy;
    let z2 = z_cm * z_cm;
    let mut sum = 0.0_f64;
    for ix in 0..NX {
        let sx = x0 + (ix as f64 + 0.5) * dx;
        let vx = sx - x_cm;
        for iy in 0..NY {
            let sy = y0 + (iy as f64 + 0.5) * dy;
            let vy = sy - y_cm;
            let r2 = vx * vx + vy * vy + z2;
            if r2 > 1e-12 {
                sum += (z2 / (r2 * r2)) * da;
            }
        }
    }
    sum
}

fn analytical_flat_plane_clr(x_cm: f64, y_cm: f64, z_cm: f64, geom: &DisplayGeometryCm) -> f64 {
    let ep = analytical_flat_plane_half_irrad(x_cm, y_cm, z_cm, true, geom);
    let em = analytical_flat_plane_half_irrad(x_cm, y_cm, z_cm, false, geom);
    (ep - em) / (ep + em + 1e-12)
}

fn viewer_normal(pose: &Pose3D, n_w: [f64; 3]) -> Option<[f64; 3]> {
    let nc = pose.rotate_normal(n_w)?;
    let raw = [nc[0], -nc[1], -nc[2]];
    let len = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2]).sqrt();
    if !len.is_finite() || len <= 1e-12 {
        return None;
    }
    let out = [raw[0] / len, raw[1] / len, raw[2] / len];
    out.iter().all(|v| v.is_finite()).then_some(out)
}

fn mean_subset(vals: &[f64], indices: &[usize]) -> Option<f64> {
    if indices.is_empty() {
        return None;
    }
    let mut sum = 0.0_f64;
    for &i in indices {
        sum += vals[i];
    }
    let m = sum / (indices.len() as f64);
    m.is_finite().then_some(m)
}

// ---------------------------------------------------------------------------
// Module 5A-2a: 478-Point Iris and Eye-Contour Geometry Validator
// ---------------------------------------------------------------------------

struct EyeSpec<'a> {
    contour: &'a [usize; 16],
    iris: &'a [usize; 5],
    corner_a: usize,
    corner_b: usize,
    ear_top1: usize,
    ear_bot1: usize,
    ear_top2: usize,
    ear_bot2: usize,
}

fn fetch_in_bounds_pt(
    landmarks: &[(f32, f32)],
    idx: usize,
    wf: f64,
    hf: f64,
) -> Result<[f64; 2], IrisValidationError> {
    let &(x_f32, y_f32) = landmarks
        .get(idx)
        .ok_or(IrisValidationError::NonFiniteOrOutOfBounds)?;
    let x = f64::from(x_f32);
    let y = f64::from(y_f32);
    if !(x.is_finite() && y.is_finite() && x >= 0.0 && x < wf && y >= 0.0 && y < hf) {
        return Err(IrisValidationError::NonFiniteOrOutOfBounds);
    }
    Ok([x, y])
}

fn validate_one_eye(
    landmarks: &[(f32, f32)],
    spec: &EyeSpec<'_>,
    wf: f64,
    hf: f64,
) -> Result<ValidatedEyeIris, IrisValidationError> {
    let mut contour_px = [[0.0_f64; 2]; 16];
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for (slot, &vid) in contour_px.iter_mut().zip(spec.contour.iter()) {
        let pt = fetch_in_bounds_pt(landmarks, vid, wf, hf)?;
        min_x = min_x.min(pt[0]);
        max_x = max_x.max(pt[0]);
        min_y = min_y.min(pt[1]);
        max_y = max_y.max(pt[1]);
        *slot = pt;
    }

    let mut iris_pts = [[0.0_f64; 2]; 5];
    for (slot, &vid) in iris_pts.iter_mut().zip(spec.iris.iter()) {
        *slot = fetch_in_bounds_pt(landmarks, vid, wf, hf)?;
    }

    let corner_a = fetch_in_bounds_pt(landmarks, spec.corner_a, wf, hf)?;
    let corner_b = fetch_in_bounds_pt(landmarks, spec.corner_b, wf, hf)?;
    let ear_t1 = fetch_in_bounds_pt(landmarks, spec.ear_top1, wf, hf)?;
    let ear_b1 = fetch_in_bounds_pt(landmarks, spec.ear_bot1, wf, hf)?;
    let ear_t2 = fetch_in_bounds_pt(landmarks, spec.ear_top2, wf, hf)?;
    let ear_b2 = fetch_in_bounds_pt(landmarks, spec.ear_bot2, wf, hf)?;

    let center_px = iris_pts[0];
    let x_lo = corner_a[0].min(corner_b[0]);
    let x_hi = corner_a[0].max(corner_b[0]);
    if center_px[0] < x_lo
        || center_px[0] > x_hi
        || !point_in_polygon(center_px[0], center_px[1], &contour_px)
    {
        return Err(IrisValidationError::CenterOutsideEyeContour);
    }

    let mut r_sum = 0.0_f64;
    let mut r_min = f64::INFINITY;
    let mut r_max = 0.0_f64;
    for ring_pt in &iris_pts[1..5] {
        let r = (ring_pt[0] - center_px[0]).hypot(ring_pt[1] - center_px[1]);
        r_sum += r;
        r_min = r_min.min(r);
        r_max = r_max.max(r);
    }
    let radius_px = 0.25 * r_sum;
    if !(r_min.is_finite()
        && r_max.is_finite()
        && radius_px.is_finite()
        && r_min > MIN_IRIS_RING_RADIUS_PX
        && (r_max / r_min) <= MAX_IRIS_RING_ASPECT)
    {
        return Err(IrisValidationError::DegenerateIrisRing);
    }
    // Reject spatially collapsed or collinear iris rings (e.g. landmarks 469..=472
    // all coincident at 469, which trivially satisfies r_max / r_min == 1.0).
    let d_horiz = (iris_pts[1][0] - iris_pts[3][0]).hypot(iris_pts[1][1] - iris_pts[3][1]);
    let d_vert = (iris_pts[2][0] - iris_pts[4][0]).hypot(iris_pts[2][1] - iris_pts[4][1]);
    let diag1_x = iris_pts[3][0] - iris_pts[1][0];
    let diag1_y = iris_pts[3][1] - iris_pts[1][1];
    let diag2_x = iris_pts[4][0] - iris_pts[2][0];
    let diag2_y = iris_pts[4][1] - iris_pts[2][1];
    let quad_area = 0.5 * (diag1_x * diag2_y - diag1_y * diag2_x).abs();
    if !(d_horiz.is_finite()
        && d_vert.is_finite()
        && quad_area.is_finite()
        && d_horiz >= 1.2 * radius_px
        && d_vert >= 1.2 * radius_px
        && quad_area >= 0.5 * radius_px * radius_px)
    {
        return Err(IrisValidationError::DegenerateIrisRing);
    }
    let ring_circularity = (r_min / r_max).clamp(0.0, 1.0);

    let eye_width_px = (corner_b[0] - corner_a[0]).hypot(corner_b[1] - corner_a[1]);
    let diameter_px = 2.0 * radius_px;
    if !(eye_width_px.is_finite() && eye_width_px >= MIN_EYE_WIDTH_PX) {
        return Err(IrisValidationError::AnatomicalRatioOutOfRange);
    }
    let ratio = diameter_px / eye_width_px;
    if !(ratio.is_finite() && (MIN_IRIS_TO_EYE_RATIO..=MAX_IRIS_TO_EYE_RATIO).contains(&ratio)) {
        return Err(IrisValidationError::AnatomicalRatioOutOfRange);
    }

    let v1 = (ear_t1[0] - ear_b1[0]).hypot(ear_t1[1] - ear_b1[1]);
    let v2 = (ear_t2[0] - ear_b2[0]).hypot(ear_t2[1] - ear_b2[1]);
    let ear = (v1 + v2) / (2.0 * eye_width_px);
    let ear = if ear.is_finite() { ear } else { 0.0 };
    let eye_open = ear >= EYE_OPEN_EAR_MIN;

    let ocx = 0.5 * min_x + 0.5 * max_x;
    let ocy = 0.5 * min_y + 0.5 * max_y;
    let hw = (0.5 * ORBIT_BBOX_EXPAND * (max_x - min_x)).max(ORBIT_BBOX_EXPAND * radius_px);
    let hh = (0.5 * ORBIT_BBOX_EXPAND * (max_y - min_y)).max(ORBIT_BBOX_EXPAND * radius_px);
    let orbit_bbox = [
        (ocx - hw).clamp(0.0, wf),
        (ocy - hh).clamp(0.0, hf),
        (ocx + hw).clamp(0.0, wf),
        (ocy + hh).clamp(0.0, hf),
    ];

    Ok(ValidatedEyeIris {
        center_px,
        radius_px,
        diameter_px,
        eye_width_px,
        orbit_bbox,
        contour_px,
        upper_lid_y_px: min_y,
        ear,
        eye_open,
        ring_circularity,
    })
}

/// Validates 478-point iris geometry, eye-contour containment, ring circularity, and EAR.
///
/// # Errors
/// Returns [`IrisValidationError::Legacy468Mesh`] when `mesh_landmarks.len() < 478`,
/// [`IrisValidationError::NonFiniteOrOutOfBounds`] on zero dimensions or non-finite/out-of-frame
/// eye or iris coordinates, [`IrisValidationError::CenterOutsideEyeContour`] when an iris center
/// lies outside its 16-vertex eye polygon or corner X span,
/// [`IrisValidationError::DegenerateIrisRing`] when `r_min <= 0.5 px` or `r_max / r_min > 1.65`,
/// and [`IrisValidationError::AnatomicalRatioOutOfRange`] when `eye_width_px < 8.0`,
/// `2 * r_iris / eye_width_px` falls outside `[0.20, 0.80]`, or the bilateral IOD collapses.
pub fn validate_iris_geometry(
    mesh_landmarks: &[(f32, f32)],
    width: u32,
    height: u32,
) -> Result<ValidatedIrisPair, IrisValidationError> {
    if mesh_landmarks.len() < TIER2_MESH_N_IRIS {
        return Err(IrisValidationError::Legacy468Mesh);
    }
    if width == 0 || height == 0 {
        return Err(IrisValidationError::NonFiniteOrOutOfBounds);
    }
    let wf = f64::from(width);
    let hf = f64::from(height);

    let left_spec = EyeSpec {
        contour: &OFIQ_LEFT_EYE,
        iris: &MEDIAPIPE_LEFT_IRIS,
        corner_a: LEFT_EYE_OUTER,
        corner_b: LEFT_EYE_INNER,
        ear_top1: LEFT_EAR_TOP_1,
        ear_bot1: LEFT_EAR_BOT_1,
        ear_top2: LEFT_EAR_TOP_2,
        ear_bot2: LEFT_EAR_BOT_2,
    };
    let right_spec = EyeSpec {
        contour: &OFIQ_RIGHT_EYE,
        iris: &MEDIAPIPE_RIGHT_IRIS,
        corner_a: RIGHT_EYE_INNER,
        corner_b: RIGHT_EYE_OUTER,
        ear_top1: RIGHT_EAR_TOP_1,
        ear_bot1: RIGHT_EAR_BOT_1,
        ear_top2: RIGHT_EAR_TOP_2,
        ear_bot2: RIGHT_EAR_BOT_2,
    };

    let left = validate_one_eye(mesh_landmarks, &left_spec, wf, hf)?;
    let right = validate_one_eye(mesh_landmarks, &right_spec, wf, hf)?;
    let iod_px =
        (right.center_px[0] - left.center_px[0]).hypot(right.center_px[1] - left.center_px[1]);
    if !(iod_px.is_finite() && iod_px > left.radius_px + right.radius_px) {
        return Err(IrisValidationError::AnatomicalRatioOutOfRange);
    }

    Ok(ValidatedIrisPair {
        left,
        right,
        iod_px,
    })
}

// ---------------------------------------------------------------------------
// Module 5A-2b: Split-Screen Left/Right Active 3D Photometric Stereo (C_LR)
// ---------------------------------------------------------------------------

fn clr_abstain(reason: PhotometryCueAbstain) -> SplitScreenClrReport {
    SplitScreenClrReport {
        status: ClrStatus::Abstain(reason),
        valid_vertices: 0,
        r_half: 0.0,
        snr_clr: 0.0,
        equal_flux_mid_err: None,
        bg_gain_max_dev: None,
        clipped_face_frac: 0.0,
        landmark_drift_iod: 0.0,
        partial_corr: 0.0,
        residual_slope: 0.0,
        nose_dipole: 0.0,
        raw_cheek_reversal: 0.0,
        fh_to_nose_step_ratio: 0.0,
        model_advantage: 0.0,
        outer_excess_over_flat: 0.0,
        outer_to_nose_ratio: 0.0,
    }
}

struct ClrSampledVertex {
    pos_w: [f64; 3],
    u_px: f64,
    v_px: f64,
    n_tilde: [f64; 3],
    y_base: f64,
    y_pos: f64,
    y_neg: f64,
}

fn validate_hold_views(holds: &[&[ClrFrameInput<'_>]]) -> Option<(usize, usize)> {
    let first = holds.first()?.first()?;
    let (w, h) = valid_rgb_dims(&first.view)?;
    for hold in holds {
        if hold.is_empty() {
            return None;
        }
        for frame in *hold {
            let dims = valid_rgb_dims(&frame.view)?;
            if dims != (w, h) || frame.landmarks.len() < MESH_MIN_LANDMARKS {
                return None;
            }
        }
    }
    Some((w, h))
}

/// Evaluates split-screen left/right active 3D photometric stereo by averaging
/// `>= 1` (recommended `>= 2`) steady tear-free frames per hold window.
#[must_use]
pub fn evaluate_split_screen_clr(
    frames_base: &[ClrFrameInput<'_>],
    frames_pos_x: &[ClrFrameInput<'_>],
    frames_neg_x: &[ClrFrameInput<'_>],
    bbox: &[f32; 4],
    pose: &Pose3D,
    config: &SplitScreenClrConfig,
) -> SplitScreenClrReport {
    let invalid = || clr_abstain(PhotometryCueAbstain::InvalidInputs);
    if !config.is_valid() {
        return invalid();
    }
    let Some(rot) = pose.rotation_matrix() else {
        return invalid();
    };
    let holds = [frames_base, frames_pos_x, frames_neg_x];
    let Some((w, h)) = validate_hold_views(&holds) else {
        return invalid();
    };
    let Some(geom) = compute_bbox_geometry(bbox, w, h) else {
        return invalid();
    };
    let Some(landmark_drift_iod) = max_hold_landmark_drift(&holds) else {
        return invalid();
    };
    if landmark_drift_iod > config.max_landmark_drift_iod {
        return SplitScreenClrReport {
            landmark_drift_iod,
            ..clr_abstain(PhotometryCueAbstain::LandmarkDriftOrBlur)
        };
    }

    let clipped_face_frac = max_face_core_clipped_frac(&holds, w, &geom);
    if clipped_face_frac > config.max_clipped_face_frac {
        return SplitScreenClrReport {
            clipped_face_frac,
            landmark_drift_iod,
            ..clr_abstain(PhotometryCueAbstain::FaceSpecularClipped)
        };
    }

    // Optional background gain rescue when a valid disjoint background exists.
    let bg_pos = estimate_background_gain(
        frames_base,
        frames_pos_x,
        w,
        h,
        &geom,
        BG_CLR_MIN_VALID_LUMA,
        BG_CLR_MIN_VALID_FRAC,
    );
    let bg_neg = estimate_background_gain(
        frames_base,
        frames_neg_x,
        w,
        h,
        &geom,
        BG_CLR_MIN_VALID_LUMA,
        BG_CLR_MIN_VALID_FRAC,
    );
    let (gain_pos, gain_neg, bg_gain_max_dev) = match (bg_pos, bg_neg) {
        (Some(gp), Some(gn)) => {
            let mut max_dev = 0.0_f64;
            for c in 0..3 {
                max_dev = max_dev
                    .max((gp.gain_rgb[c] - 1.0).abs())
                    .max((gn.gain_rgb[c] - 1.0).abs());
            }
            (gp.gain_rgb, gn.gain_rgb, Some(max_dev))
        }
        (None, None) => ([1.0; 3], [1.0; 3], None),
        (Some(g), None) | (None, Some(g)) => {
            let max_dev = g
                .gain_rgb
                .iter()
                .map(|v| (v - 1.0).abs())
                .fold(0.0_f64, f64::max);
            let reason = if !max_dev.is_finite() || max_dev > config.max_bg_gain_dev {
                PhotometryCueAbstain::AeGainPumpExceeded
            } else {
                PhotometryCueAbstain::BackgroundUnavailable
            };
            return SplitScreenClrReport {
                bg_gain_max_dev: Some(max_dev),
                clipped_face_frac,
                landmark_drift_iod,
                ..clr_abstain(reason)
            };
        }
    };
    if let Some(dev) = bg_gain_max_dev {
        if !dev.is_finite() || dev > config.max_bg_gain_dev {
            return SplitScreenClrReport {
                bg_gain_max_dev,
                clipped_face_frac,
                landmark_drift_iod,
                ..clr_abstain(PhotometryCueAbstain::AeGainPumpExceeded)
            };
        }
    }

    // Sample all 82 PHOTOMETRY_SKIN_MESH vertices across holds.
    let mut sampled: Vec<ClrSampledVertex> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut base_series: Vec<Vec<f64>> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut pos_series: Vec<Vec<f64>> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut neg_series: Vec<Vec<f64>> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut flat_iqrs: Vec<f64> = Vec::new();

    let mut zone_present = [false; 4];
    let mut ns_r_idx: Vec<usize> = Vec::new();
    let mut ns_l_idx: Vec<usize> = Vec::new();
    let mut ck_r_idx: Vec<usize> = Vec::new();
    let mut ck_l_idx: Vec<usize> = Vec::new();
    let mut fh_r_idx: Vec<usize> = Vec::new();
    let mut fh_l_idx: Vec<usize> = Vec::new();
    let mut out_r_idx: Vec<usize> = Vec::new();
    let mut out_l_idx: Vec<usize> = Vec::new();

    for v in &PHOTOMETRY_SKIN_MESH {
        let Some(n_tilde) = viewer_normal(pose, v.n_w) else {
            continue;
        };
        if n_tilde[2] < config.min_view_cos {
            continue;
        }
        let vid = usize::from(v.id);
        let Some(&(mx, my)) = frames_base[0].landmarks.get(vid) else {
            continue;
        };
        if !(mx.is_finite() && my.is_finite()) {
            continue;
        }
        let Some((y_base, sb, iqr_b)) =
            sample_vertex_across_hold(frames_base, w, h, vid, [1.0, 1.0, 1.0])
        else {
            continue;
        };
        let Some((y_pos, sp, iqr_p)) = sample_vertex_across_hold(frames_pos_x, w, h, vid, gain_pos)
        else {
            continue;
        };
        let Some((y_neg, sn, iqr_n)) = sample_vertex_across_hold(frames_neg_x, w, h, vid, gain_neg)
        else {
            continue;
        };

        let idx = sampled.len();
        sampled.push(ClrSampledVertex {
            pos_w: v.pos_w,
            u_px: f64::from(mx),
            v_px: f64::from(my),
            n_tilde,
            y_base,
            y_pos,
            y_neg,
        });
        base_series.push(sb);
        pos_series.push(sp);
        neg_series.push(sn);

        match v.zone {
            SkinZone::Forehead => {
                zone_present[0] = true;
                flat_iqrs.push((iqr_b + iqr_p + iqr_n) / 3.0);
            }
            SkinZone::NoseBridgeAndTip => {
                zone_present[1] = true;
            }
            SkinZone::NasalSidewalls => {
                zone_present[2] = true;
                if v.pos_w[0] > 0.0 {
                    ns_r_idx.push(idx);
                } else if v.pos_w[0] < 0.0 {
                    ns_l_idx.push(idx);
                }
            }
            SkinZone::UpperMalarCheeks => {
                zone_present[3] = true;
                flat_iqrs.push((iqr_b + iqr_p + iqr_n) / 3.0);
                if v.pos_w[0] > 0.0 {
                    ck_r_idx.push(idx);
                } else if v.pos_w[0] < 0.0 {
                    ck_l_idx.push(idx);
                }
            }
        }
        if INNER_FH_RIGHT.contains(&v.id) {
            fh_r_idx.push(idx);
        } else if INNER_FH_LEFT.contains(&v.id) {
            fh_l_idx.push(idx);
        }
        if OUTER_CURV_RIGHT.contains(&v.id) {
            out_r_idx.push(idx);
        } else if OUTER_CURV_LEFT.contains(&v.id) {
            out_l_idx.push(idx);
        }
    }

    let valid_vertices = sampled.len();
    let support_ok = valid_vertices >= config.min_valid_vertices
        && zone_present.iter().all(|&p| p)
        && ns_r_idx.len() >= 4
        && ns_l_idx.len() >= 4
        && ck_r_idx.len() >= 4
        && ck_l_idx.len() >= 4
        && fh_r_idx.len() >= 2
        && fh_l_idx.len() >= 2
        && out_r_idx.len() >= 3
        && out_l_idx.len() >= 3;
    if !support_ok {
        return SplitScreenClrReport {
            valid_vertices,
            bg_gain_max_dev,
            clipped_face_frac,
            landmark_drift_iod,
            ..clr_abstain(PhotometryCueAbstain::InsufficientSkinVertices)
        };
    }

    // Per-vertex linear noise scale sigma_hold_lin (inter-frame spread or flat-skin 3x3 IQR,
    // floored by 8-bit sRGB quantization derivative at face median luminance).
    let mut y_base_all: Vec<f64> = sampled.iter().map(|s| s.y_base).collect();
    let Some(y_base_med) = median_in_place(&mut y_base_all) else {
        return invalid();
    };
    let s_bar = linear_to_srgb_unit(y_base_med);
    let sigma_q_px = (1.0 / (255.0 * 12.0_f64.sqrt())) * srgb_to_linear_deriv(s_bar);

    let nb = frames_base.len() as f64;
    let np = frames_pos_x.len() as f64;
    let nn = frames_neg_x.len() as f64;
    let hold_var_factor = match config.baseline_mode {
        SplitBaselineMode::DarkBaseline => ((1.0 / np + 1.0 / nn + 4.0 / nb) / 6.0).sqrt(),
        SplitBaselineMode::EqualFluxNeutral => ((1.0 / np + 1.0 / nn) / 2.0).sqrt(),
    };

    let mut patch_sigmas = Vec::with_capacity(3);
    if let Some(sb) = hold_inter_frame_patch_sigma(&base_series) {
        patch_sigmas.push(sb);
    }
    if let Some(sp) = hold_inter_frame_patch_sigma(&pos_series) {
        patch_sigmas.push(sp);
    }
    if let Some(sn) = hold_inter_frame_patch_sigma(&neg_series) {
        patch_sigmas.push(sn);
    }
    let sigma_patch_est = if !patch_sigmas.is_empty() {
        patch_sigmas.iter().sum::<f64>() / (patch_sigmas.len() as f64)
    } else if let Some(med_iqr) = median_in_place(&mut flat_iqrs) {
        med_iqr / (IQR_TO_SIGMA * 7.0_f64.sqrt())
    } else {
        0.0
    };
    let sigma_q_patch = sigma_q_px / 7.0_f64.sqrt();
    let sigma_hold_lin = sigma_patch_est.max(sigma_q_patch) * hold_var_factor;

    // Linear SNR & modulation floors BEFORE classification (MST-10 fail-safe).
    let (r_half, snr_clr, equal_flux_mid_err, c_vals, p_vals) = match config.baseline_mode {
        SplitBaselineMode::DarkBaseline => {
            let mut sums = Vec::with_capacity(valid_vertices);
            let mut d_pos = Vec::with_capacity(valid_vertices);
            let mut d_neg = Vec::with_capacity(valid_vertices);
            for s in &sampled {
                let dp = s.y_pos - s.y_base;
                let dn = s.y_neg - s.y_base;
                d_pos.push(dp);
                d_neg.push(dn);
                sums.push(dp + dn);
            }
            let Some(s_med) = median_in_place(&mut sums) else {
                return invalid();
            };
            let r_half = s_med / (2.0 * y_base_med.max(0.0) + 1e-4);
            let snr_clr = s_med / (6.0_f64.sqrt() * sigma_hold_lin).max(1e-4);
            if !r_half.is_finite() || r_half < config.min_r_half_dark {
                return SplitScreenClrReport {
                    valid_vertices,
                    r_half: if r_half.is_finite() { r_half } else { 0.0 },
                    snr_clr: if snr_clr.is_finite() { snr_clr } else { 0.0 },
                    bg_gain_max_dev,
                    clipped_face_frac,
                    landmark_drift_iod,
                    ..clr_abstain(PhotometryCueAbstain::AmbientTooBright)
                };
            }
            if !s_med.is_finite()
                || !snr_clr.is_finite()
                || s_med < config.min_med_sum_dark
                || snr_clr < config.min_snr_clr_dark
            {
                return SplitScreenClrReport {
                    valid_vertices,
                    r_half,
                    snr_clr: if snr_clr.is_finite() { snr_clr } else { 0.0 },
                    bg_gain_max_dev,
                    clipped_face_frac,
                    landmark_drift_iod,
                    ..clr_abstain(PhotometryCueAbstain::LowSnrOrDarkSkin)
                };
            }
            let denom_floor = (0.20 * s_med).max(1e-3);
            let mut c_vals = Vec::with_capacity(valid_vertices);
            let mut p_vals = Vec::with_capacity(valid_vertices);
            for i in 0..valid_vertices {
                let denom = (d_pos[i] + d_neg[i]).max(denom_floor);
                let c = ((d_pos[i] - d_neg[i]) / denom).clamp(-1.5, 1.5);
                let p = sampled[i].n_tilde[0] / sampled[i].n_tilde[2].max(0.20);
                c_vals.push(c);
                p_vals.push(p);
            }
            (r_half, snr_clr, None, c_vals, p_vals)
        }
        SplitBaselineMode::EqualFluxNeutral => {
            let mut mid_errs = Vec::with_capacity(valid_vertices);
            let mut abs_diffs = Vec::with_capacity(valid_vertices);
            let mut m_vals = Vec::with_capacity(valid_vertices);
            let mut abs_m = Vec::with_capacity(valid_vertices);
            for s in &sampled {
                let mid = 0.5 * s.y_pos + 0.5 * s.y_neg;
                mid_errs.push((mid - s.y_base).abs());
                abs_diffs.push((s.y_pos - s.y_neg).abs());
                let m = (s.y_pos - s.y_neg) / (s.y_pos + s.y_neg + 1e-4);
                m_vals.push(m);
                abs_m.push(m.abs());
            }
            let Some(mid_err_med) = median_in_place(&mut mid_errs) else {
                return invalid();
            };
            let e_mid = mid_err_med / (y_base_med.max(0.0) + 1e-4);
            if !e_mid.is_finite() || e_mid > config.max_equal_flux_mid_err {
                return SplitScreenClrReport {
                    valid_vertices,
                    equal_flux_mid_err: e_mid.is_finite().then_some(e_mid),
                    bg_gain_max_dev,
                    clipped_face_frac,
                    landmark_drift_iod,
                    ..clr_abstain(PhotometryCueAbstain::LandmarkDriftOrBlur)
                };
            }
            abs_diffs.sort_unstable_by(f64::total_cmp);
            abs_m.sort_unstable_by(f64::total_cmp);
            let Some(p90_diff) = percentile_sorted(&abs_diffs, 0.90) else {
                return invalid();
            };
            let Some(m90) = percentile_sorted(&abs_m, 0.90) else {
                return invalid();
            };
            let snr_clr = p90_diff / (std::f64::consts::SQRT_2 * sigma_hold_lin).max(1e-4);
            if !m90.is_finite() || m90 < config.min_m90_equal_flux {
                return SplitScreenClrReport {
                    valid_vertices,
                    r_half: if m90.is_finite() { m90 } else { 0.0 },
                    snr_clr: if snr_clr.is_finite() { snr_clr } else { 0.0 },
                    equal_flux_mid_err: Some(e_mid),
                    bg_gain_max_dev,
                    clipped_face_frac,
                    landmark_drift_iod,
                    ..clr_abstain(PhotometryCueAbstain::AmbientTooBright)
                };
            }
            if !p90_diff.is_finite()
                || !snr_clr.is_finite()
                || p90_diff < config.min_p90_diff_equal_flux
                || snr_clr < config.min_snr_clr_equal_flux
            {
                return SplitScreenClrReport {
                    valid_vertices,
                    r_half: m90,
                    snr_clr: if snr_clr.is_finite() { snr_clr } else { 0.0 },
                    equal_flux_mid_err: Some(e_mid),
                    bg_gain_max_dev,
                    clipped_face_frac,
                    landmark_drift_iod,
                    ..clr_abstain(PhotometryCueAbstain::LowSnrOrDarkSkin)
                };
            }
            let rescale = (0.45 / m90.max(1e-6)).min(config.max_equal_flux_rescale);
            let mut c_vals = Vec::with_capacity(valid_vertices);
            let mut p_vals = Vec::with_capacity(valid_vertices);
            for i in 0..valid_vertices {
                c_vals.push((m_vals[i] * rescale).clamp(-1.5, 1.5));
                p_vals.push(sampled[i].n_tilde[0]);
            }
            (m90, snr_clr, Some(e_mid), c_vals, p_vals)
        }
    };

    // Standardize 2D image coordinates for 6-term quadratic removal and 1D tanh model.
    let nf = valid_vertices as f64;
    let mu = sampled.iter().map(|s| s.u_px).sum::<f64>() / nf;
    let mv = sampled.iter().map(|s| s.v_px).sum::<f64>() / nf;
    let su = (sampled.iter().map(|s| (s.u_px - mu).powi(2)).sum::<f64>() / nf)
        .sqrt()
        .max(1.0);
    let sv = (sampled.iter().map(|s| (s.v_px - mv).powi(2)).sum::<f64>() / nf)
        .sqrt()
        .max(1.0);
    let un: Vec<f64> = sampled.iter().map(|s| (s.u_px - mu) / su).collect();
    let vn: Vec<f64> = sampled.iter().map(|s| (s.v_px - mv) / sv).collect();

    let insuf = || SplitScreenClrReport {
        valid_vertices,
        r_half,
        snr_clr,
        equal_flux_mid_err,
        bg_gain_max_dev,
        clipped_face_frac,
        landmark_drift_iod,
        ..clr_abstain(PhotometryCueAbstain::InsufficientSkinVertices)
    };
    let Some(resid_c) = quadratic_residual(&un, &vn, &c_vals) else {
        return insuf();
    };
    let Some(resid_p) = quadratic_residual(&un, &vn, &p_vals) else {
        return insuf();
    };
    let q_tanh: Vec<f64> = un
        .iter()
        .map(|&u| (u / TANH_STEP_WIDTH_NORM).tanh())
        .collect();
    let Some(resid_q) = quadratic_residual(&un, &vn, &q_tanh) else {
        return insuf();
    };

    let (partial_corr, residual_slope) = pearson_and_slope(&resid_p, &resid_c);
    let (corr_tanh, _) = pearson_and_slope(&resid_q, &resid_c);
    let model_advantage = partial_corr - corr_tanh.abs();

    let (Some(ns_r_res), Some(ns_l_res)) = (
        mean_subset(&resid_c, &ns_r_idx),
        mean_subset(&resid_c, &ns_l_idx),
    ) else {
        return invalid();
    };
    let nose_dipole = ns_r_res - ns_l_res;

    let (Some(ns_r_raw), Some(ns_l_raw), Some(ck_r_raw), Some(ck_l_raw)) = (
        mean_subset(&c_vals, &ns_r_idx),
        mean_subset(&c_vals, &ns_l_idx),
        mean_subset(&c_vals, &ck_r_idx),
        mean_subset(&c_vals, &ck_l_idx),
    ) else {
        return invalid();
    };
    let raw_cheek_reversal = 0.5 * ((ns_r_raw - ck_r_raw) + (ck_l_raw - ns_l_raw));
    let ns_raw_step = ns_r_raw - ns_l_raw;

    let (Some(fh_r_raw), Some(fh_l_raw)) = (
        mean_subset(&c_vals, &fh_r_idx),
        mean_subset(&c_vals, &fh_l_idx),
    ) else {
        return invalid();
    };
    let fh_to_nose_step_ratio = (fh_r_raw - fh_l_raw) / ns_raw_step.abs().max(1e-4);

    // Outer macro-curvature zone (|X_w| >= 3.5 cm) vs analytical 16-pt Z^2/r^4 flat plane.
    let (Some(out_r_raw), Some(out_l_raw)) = (
        mean_subset(&c_vals, &out_r_idx),
        mean_subset(&c_vals, &out_l_idx),
    ) else {
        return invalid();
    };
    let outer_step = out_r_raw - out_l_raw;
    let outer_to_nose_ratio = outer_step / ns_raw_step.abs().max(1e-4);

    let tx_est = f64::from(pose.translation_cm[0]).clamp(-30.0, 30.0);
    let ty_est = f64::from(pose.translation_cm[1]).clamp(-20.0, 20.0);
    let z_est = f64::from(pose.translation_cm[2]).clamp(25.0, 90.0);
    let mut flat_c = Vec::with_capacity(valid_vertices);
    for s in &sampled {
        let rx = rot[0][0] * s.pos_w[0] + rot[0][1] * s.pos_w[1] + rot[0][2] * s.pos_w[2] + tx_est;
        let ry = rot[1][0] * s.pos_w[0] + rot[1][1] * s.pos_w[1] + rot[1][2] * s.pos_w[2] + ty_est;
        flat_c.push(analytical_flat_plane_clr(
            rx,
            ry,
            z_est,
            &config.display_geometry,
        ));
    }
    let (Some(out_r_flat), Some(out_l_flat)) = (
        mean_subset(&flat_c, &out_r_idx),
        mean_subset(&flat_c, &out_l_idx),
    ) else {
        return invalid();
    };
    let outer_excess_over_flat = outer_step - (out_r_flat - out_l_flat);

    let (is_live, fh_max) = match config.baseline_mode {
        SplitBaselineMode::DarkBaseline => (
            partial_corr >= config.min_partial_corr
                && nose_dipole >= config.min_nose_dipole_dark
                && raw_cheek_reversal >= config.min_raw_cheek_rev_dark
                && fh_to_nose_step_ratio <= config.max_fh_to_nose_dark
                && model_advantage >= config.min_model_adv_dark
                && outer_excess_over_flat >= config.min_outer_excess_dark
                && outer_to_nose_ratio >= config.min_outer_to_nose_dark,
            config.max_fh_to_nose_dark,
        ),
        SplitBaselineMode::EqualFluxNeutral => (
            partial_corr >= config.min_partial_corr
                && nose_dipole >= config.min_nose_dipole_equal_flux
                && raw_cheek_reversal >= config.min_raw_cheek_rev_equal_flux
                && fh_to_nose_step_ratio <= config.max_fh_to_nose_equal_flux
                && model_advantage >= config.min_model_adv_equal_flux
                && outer_to_nose_ratio >= config.min_outer_to_nose_equal_flux
                && outer_step >= config.min_outer_step_equal_flux,
            config.max_fh_to_nose_equal_flux,
        ),
    };

    let mirror_nose_floor = match config.baseline_mode {
        SplitBaselineMode::DarkBaseline => 0.10,
        SplitBaselineMode::EqualFluxNeutral => config.min_nose_dipole_equal_flux,
    };
    let status = if is_live {
        ClrStatus::LiveConsistent
    } else if nose_dipole >= mirror_nose_floor
        && (fh_to_nose_step_ratio > fh_max || (raw_cheek_reversal < 0.0 && model_advantage < 0.0))
    {
        ClrStatus::SpoofGlossyMirrorStep
    } else {
        ClrStatus::SpoofPlanarOrCylinder
    };

    SplitScreenClrReport {
        status,
        valid_vertices,
        r_half,
        snr_clr,
        equal_flux_mid_err,
        bg_gain_max_dev,
        clipped_face_frac,
        landmark_drift_iod,
        partial_corr,
        residual_slope,
        nose_dipole,
        raw_cheek_reversal,
        fh_to_nose_step_ratio,
        model_advantage,
        outer_excess_over_flat,
        outer_to_nose_ratio,
    }
}

// ---------------------------------------------------------------------------
// Module 5A-2c: Linearized SpecDiff White-Flash Analyzer
// ---------------------------------------------------------------------------

fn specdiff_abstain(reason: PhotometryCueAbstain) -> SpecDiffReport {
    SpecDiffReport {
        status: SpecDiffStatus::Abstain(reason),
        bg_gain_rgb: None,
        bg_quad_spread: None,
        baseline_lat_asym: 0.0,
        baseline_slope_z: 0.0,
        r_flash: 0.0,
        snr_flash: 0.0,
        clipped_face_frac: 0.0,
        diffuse_corr_nz: 0.0,
        diffuse_slope_nz: 0.0,
        corneal_left: CornealSpecularStatus::AbstainLegacy468,
        corneal_right: CornealSpecularStatus::AbstainLegacy468,
    }
}

fn evaluate_corneal_eye(
    frames_base: &[ClrFrameInput<'_>],
    frames_flash: &[ClrFrameInput<'_>],
    dims: (usize, usize),
    eye_tracks: (&[&ValidatedEyeIris], &[&ValidatedEyeIris]),
    gain_rgb: [f64; 3],
    dy_skin_med: f64,
    config: &SpecDiffConfig,
) -> CornealSpecularStatus {
    let (base_eyes, flash_eyes) = eye_tracks;
    let (w, h) = dims;
    if base_eyes.len() != frames_base.len()
        || flash_eyes.len() != frames_flash.len()
        || flash_eyes.is_empty()
    {
        return CornealSpecularStatus::AbstainLegacy468;
    }
    if base_eyes
        .iter()
        .chain(flash_eyes.iter())
        .any(|e| !e.eye_open)
    {
        return CornealSpecularStatus::AbstainEyeClosed;
    }
    let eye = flash_eyes[0];
    let lut = srgb_lut();
    let inv_nb = 1.0 / (frames_base.len() as f64);
    let inv_nf = 1.0 / (frames_flash.len() as f64);
    let dy_skin_safe = dy_skin_med.max(1e-4);

    let ox0 = (eye.orbit_bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
    let oy0 = (eye.orbit_bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
    let ox1 = (eye.orbit_bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
    let oy1 = (eye.orbit_bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
    if ox1 < ox0 || oy1 < oy0 {
        return CornealSpecularStatus::AbstainLegacy468;
    }
    let pw = ox1 - ox0 + 1;
    let ph = oy1 - oy0 + 1;
    let wi = w as isize;
    let hi = h as isize;

    let mut dy_patch = vec![0.0_f64; pw * ph];
    let mut orb_skin_total = 0usize;
    let mut orb_skin_clipped = 0usize;
    let mut orb_skin_supra = 0usize;
    let mut orb_all_total = 0usize;
    let mut orb_all_clipped = 0usize;
    let supra_thresh = config.supra_diffuse_skin_mult * dy_skin_safe;

    for py in 0..ph {
        let y = oy0 + py;
        let yf = y as f64;
        let dy_ref = yf - eye.center_px[1];
        let row_p = py * pw;
        for px in 0..pw {
            let x = ox0 + px;
            let xf = x as f64;
            let dx_ref = xf - eye.center_px[0];
            let mut b_y = 0.0_f64;
            for (fb, eye_i) in frames_base.iter().zip(base_eyes.iter()) {
                let sxf = eye_i.center_px[0] + dx_ref;
                let syf = eye_i.center_px[1] + dy_ref;
                if !sxf.is_finite() || !syf.is_finite() {
                    return CornealSpecularStatus::AbstainLegacy468;
                }
                let sx = sxf.round() as isize;
                let sy = syf.round() as isize;
                if sx < 0 || sx >= wi || sy < 0 || sy >= hi {
                    return CornealSpecularStatus::AbstainLegacy468;
                }
                let off = (sy as usize * w + sx as usize) * 3;
                let r = f64::from(lut.lookup(fb.view.data[off]));
                let g = f64::from(lut.lookup(fb.view.data[off + 1]));
                let b = f64::from(lut.lookup(fb.view.data[off + 2]));
                b_y += rec709_lin(r, g, b);
            }
            b_y *= inv_nb;

            let mut f_y = 0.0_f64;
            let mut is_clipped = false;
            for (ff, eye_i) in frames_flash.iter().zip(flash_eyes.iter()) {
                let sxf = eye_i.center_px[0] + dx_ref;
                let syf = eye_i.center_px[1] + dy_ref;
                if !sxf.is_finite() || !syf.is_finite() {
                    return CornealSpecularStatus::AbstainLegacy468;
                }
                let sx = sxf.round() as isize;
                let sy = syf.round() as isize;
                if sx < 0 || sx >= wi || sy < 0 || sy >= hi {
                    return CornealSpecularStatus::AbstainLegacy468;
                }
                let off = (sy as usize * w + sx as usize) * 3;
                let ru = ff.view.data[off];
                let gu = ff.view.data[off + 1];
                let bu = ff.view.data[off + 2];
                if ru.max(gu).max(bu) >= SPECULAR_CLIP_U8 {
                    is_clipped = true;
                }
                let r = f64::from(lut.lookup(ru)) / gain_rgb[0];
                let g = f64::from(lut.lookup(gu)) / gain_rgb[1];
                let b = f64::from(lut.lookup(bu)) / gain_rgb[2];
                f_y += rec709_lin(r, g, b);
            }
            f_y *= inv_nf;
            let dy_val = f_y - b_y;
            dy_patch[row_p + px] = dy_val;

            orb_all_total += 1;
            if is_clipped {
                orb_all_clipped += 1;
            }
            // MST-10 sclera safety: exclude pixels inside validated eye contour polygon
            // so bright bare white sclera on dark skin never triggers spectacle-glare abstention.
            if !point_in_polygon(xf, yf, &eye.contour_px) {
                orb_skin_total += 1;
                if is_clipped {
                    orb_skin_clipped += 1;
                }
                if dy_val > supra_thresh {
                    orb_skin_supra += 1;
                }
            }
        }
    }

    let orbit_clip_frac = if orb_skin_total > 0 {
        orb_skin_clipped as f64 / orb_skin_total as f64
    } else if orb_all_total > 0 {
        orb_all_clipped as f64 / orb_all_total as f64
    } else {
        0.0
    };
    let orbit_supra_frac = if orb_skin_total > 0 {
        orb_skin_supra as f64 / orb_skin_total as f64
    } else {
        0.0
    };
    if orbit_clip_frac > config.max_orbit_clip_frac
        || orbit_supra_frac > config.max_orbit_supra_diffuse_frac
    {
        return CornealSpecularStatus::AbstainSpectacleGlare;
    }

    // Eroded interior iris local outer-ring corneal prominence.
    let cx = eye.center_px[0];
    let cy = eye.center_px[1];
    let r_omega = 0.95 * eye.radius_px;
    let r_pool = 0.82 * eye.radius_px;
    let r_peak = 0.65 * eye.radius_px;
    let (ring_min, ring_max): (isize, isize) = if eye.radius_px >= 6.0 { (3, 4) } else { (2, 3) };

    let mut omega_count = 0usize;
    let mut in_pool = vec![false; pw * ph];
    let mut pool_vals: Vec<f64> = Vec::new();
    let mut peak_coords: Vec<(usize, usize)> = Vec::new();

    for py in 0..ph {
        let yf = (oy0 + py) as f64;
        let row_p = py * pw;
        for px in 0..pw {
            let xf = (ox0 + px) as f64;
            let d = (xf - cx).hypot(yf - cy);
            if d <= r_omega {
                omega_count += 1;
                if d <= r_pool {
                    in_pool[row_p + px] = true;
                    pool_vals.push(dy_patch[row_p + px]);
                    if d <= r_peak {
                        peak_coords.push((px, py));
                    }
                }
            }
        }
    }

    if omega_count == 0 || pool_vals.is_empty() {
        return CornealSpecularStatus::AbstainLegacy468;
    }
    let eta_iris = median_in_place(&mut pool_vals).unwrap_or(0.0) / dy_skin_safe;

    let mut ring_buf: Vec<f64> = Vec::with_capacity(32);
    let mut proms: Vec<f64> = Vec::with_capacity(peak_coords.len());
    let mut max_p = f64::NEG_INFINITY;

    for &(px0, py0) in &peak_coords {
        ring_buf.clear();
        let px0_i = px0 as isize;
        let py0_i = py0 as isize;
        for dy in -ring_max..=ring_max {
            let ny = py0_i + dy;
            if ny < 0 || ny >= ph as isize {
                continue;
            }
            let nyu = ny as usize;
            let row_p = nyu * pw;
            let ady = dy.abs();
            for dx in -ring_max..=ring_max {
                let cheb = ady.max(dx.abs());
                if cheb < ring_min || cheb > ring_max {
                    continue;
                }
                let nx = px0_i + dx;
                if nx < 0 || nx >= pw as isize {
                    continue;
                }
                let idx = row_p + nx as usize;
                if in_pool[idx] {
                    ring_buf.push(dy_patch[idx]);
                }
            }
        }
        if ring_buf.len() < 4 {
            continue;
        }
        if let Some(ring_med) = median_in_place(&mut ring_buf) {
            let p_val = dy_patch[py0 * pw + px0] - ring_med;
            if p_val.is_finite() {
                max_p = max_p.max(p_val);
                proms.push(p_val);
            }
        }
    }

    if proms.is_empty() || !max_p.is_finite() {
        return CornealSpecularStatus::AbstainLegacy468;
    }

    let prom_ratio = max_p / dy_skin_safe;
    let halfmax_count = if max_p > 0.0 {
        proms.iter().filter(|&&p| p > 0.5 * max_p).count()
    } else {
        0
    };
    let a50 = halfmax_count as f64 / omega_count as f64;

    if prom_ratio >= config.min_corneal_prom_ratio
        && a50 >= MIN_CORNEAL_HALFMAX_FRAC
        && a50 <= config.max_corneal_halfmax_frac
    {
        CornealSpecularStatus::CompactCornealSpot
    } else if eta_iris >= config.light_iris_skin_ratio_min {
        CornealSpecularStatus::AbstainLightIris
    } else {
        CornealSpecularStatus::BroadOrAbsent
    }
}

/// Evaluates linearized `SpecDiff` white-flash diffuse 3D modulation and eroded-iris
/// corneal prominence with background AE gain rescue and directional-ambient abstention.
#[must_use]
pub fn evaluate_specdiff_flash(
    frames_base: &[ClrFrameInput<'_>],
    frames_flash: &[ClrFrameInput<'_>],
    bbox: &[f32; 4],
    pose: &Pose3D,
    config: &SpecDiffConfig,
) -> SpecDiffReport {
    let invalid = || specdiff_abstain(PhotometryCueAbstain::InvalidInputs);
    if !config.is_valid() || pose.rotation_matrix().is_none() {
        return invalid();
    }
    let holds = [frames_base, frames_flash];
    let Some((w, h)) = validate_hold_views(&holds) else {
        return invalid();
    };
    let Some(geom) = compute_bbox_geometry(bbox, w, h) else {
        return invalid();
    };
    let Some(drift_iod) = max_hold_landmark_drift(&holds) else {
        return invalid();
    };
    if drift_iod > config.max_landmark_drift_iod {
        return specdiff_abstain(PhotometryCueAbstain::LandmarkDriftOrBlur);
    }

    let clipped_face_frac = max_face_core_clipped_frac(&holds, w, &geom);
    if clipped_face_frac > config.max_clipped_face_frac {
        return SpecDiffReport {
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::FaceSpecularClipped)
        };
    }

    // Disjoint background gain rescue: explicit BackgroundUnavailable when bg absent or invalid.
    let Some(bg) = estimate_background_gain(
        frames_base,
        frames_flash,
        w,
        h,
        &geom,
        config.min_bg_valid_luma_lin,
        config.min_bg_valid_frac,
    ) else {
        return SpecDiffReport {
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::BackgroundUnavailable)
        };
    };

    let bg_gain_rgb = Some(bg.gain_rgb);
    let bg_quad_spread = bg.quad_spread;
    let max_gain_dev = bg
        .gain_rgb
        .iter()
        .map(|g| (g - 1.0).abs())
        .fold(0.0_f64, f64::max);
    if !max_gain_dev.is_finite() || max_gain_dev > config.max_bg_gain_dev {
        return SpecDiffReport {
            bg_gain_rgb,
            bg_quad_spread,
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::AeGainPumpExceeded)
        };
    }
    if let Some(spread) = bg_quad_spread {
        if !spread.is_finite() || spread > config.max_bg_quad_spread {
            return SpecDiffReport {
                bg_gain_rgb,
                bg_quad_spread,
                clipped_face_frac,
                ..specdiff_abstain(PhotometryCueAbstain::BackgroundSpillNonUniform)
            };
        }
    }

    // Sample all 82 PHOTOMETRY_SKIN_MESH vertices.
    let mut yb_vals: Vec<f64> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut dy_vals: Vec<f64> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut nx_vals: Vec<f64> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut ny_vals: Vec<f64> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut nz_vals: Vec<f64> = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut pos_x_yb: Vec<f64> = Vec::new();
    let mut neg_x_yb: Vec<f64> = Vec::new();

    for v in &PHOTOMETRY_SKIN_MESH {
        let Some(n_tilde) = viewer_normal(pose, v.n_w) else {
            continue;
        };
        if n_tilde[2] < MIN_VIEW_COS_SPECDIFF {
            continue;
        }
        let vid = usize::from(v.id);
        let Some((yb, _, _)) = sample_vertex_across_hold(frames_base, w, h, vid, [1.0, 1.0, 1.0])
        else {
            continue;
        };
        let Some((yf, _, _)) = sample_vertex_across_hold(frames_flash, w, h, vid, bg.gain_rgb)
        else {
            continue;
        };
        yb_vals.push(yb);
        dy_vals.push(yf - yb);
        nx_vals.push(n_tilde[0]);
        ny_vals.push(n_tilde[1]);
        nz_vals.push(n_tilde[2]);
        if v.pos_w[0] > 1.0 {
            pos_x_yb.push(yb);
        } else if v.pos_w[0] < -1.0 {
            neg_x_yb.push(yb);
        }
    }

    if yb_vals.len() < config.min_valid_vertices || pos_x_yb.len() < 3 || neg_x_yb.len() < 3 {
        return SpecDiffReport {
            bg_gain_rgb,
            bg_quad_spread,
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::InsufficientSkinVertices)
        };
    }

    let mut yb_copy = yb_vals.clone();
    let mut dy_copy = dy_vals.clone();
    let Some(yb_med) = median_in_place(&mut yb_copy) else {
        return invalid();
    };
    let Some(dy_med) = median_in_place(&mut dy_copy) else {
        return invalid();
    };

    let r_flash = dy_med / (yb_med.max(0.0) + 1e-4);
    let snr_flash = dy_med / bg.sigma_bg.max(1e-4);
    if !r_flash.is_finite()
        || !snr_flash.is_finite()
        || r_flash < config.min_r_flash
        || snr_flash < config.min_snr_flash
    {
        return SpecDiffReport {
            bg_gain_rgb,
            bg_quad_spread,
            r_flash: if r_flash.is_finite() { r_flash } else { 0.0 },
            snr_flash: if snr_flash.is_finite() {
                snr_flash
            } else {
                0.0
            },
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::AmbientTooBright)
        };
    }

    // Baseline directional-ambient isotropy guard on Y_base (C1).
    let yb_denom = yb_med.max(1e-4);
    let ybn: Vec<f64> = yb_vals.iter().map(|&v| v / yb_denom).collect();
    let mean_pos_x = pos_x_yb.iter().sum::<f64>() / (pos_x_yb.len() as f64);
    let mean_neg_x = neg_x_yb.iter().sum::<f64>() / (neg_x_yb.len() as f64);
    let baseline_lat_asym = (mean_pos_x - mean_neg_x).abs() / yb_denom;
    let (rx, sx) = pearson_and_slope(&nx_vals, &ybn);
    let (ry, sy) = pearson_and_slope(&ny_vals, &ybn);
    let (rz, sz) = pearson_and_slope(&nz_vals, &ybn);

    let dir_amb = baseline_lat_asym > config.max_baseline_lat_asym
        || (rx.abs() > config.max_baseline_axis_corr && sx.abs() > config.max_baseline_slope_x)
        || (ry.abs() > config.max_baseline_axis_corr && sy.abs() > config.max_baseline_slope_yz)
        || (rz.abs() > config.max_baseline_axis_corr && sz.abs() > config.max_baseline_slope_yz);
    if dir_amb {
        return SpecDiffReport {
            bg_gain_rgb,
            bg_quad_spread,
            baseline_lat_asym,
            baseline_slope_z: sz,
            r_flash,
            snr_flash,
            clipped_face_frac,
            ..specdiff_abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported)
        };
    }

    // 3D diffuse modulation regression (median-normalized albedo-canceling ratio vs n_tilde.z).
    let mut rv: Vec<f64> = dy_vals
        .iter()
        .zip(yb_vals.iter())
        .map(|(&dy, &yb)| dy / (yb.max(0.0) + 1e-4))
        .collect();
    let mut rv_copy = rv.clone();
    let Some(rv_med) = median_in_place(&mut rv_copy) else {
        return invalid();
    };
    let rv_scale = rv_med.abs().max(1e-4);
    for v in &mut rv {
        *v /= rv_scale;
    }
    let (diffuse_corr_nz, diffuse_slope_nz) = pearson_and_slope(&nz_vals, &rv);

    // Corneal specular evaluation on validated 478-pt eyes across every frame.
    let base_pairs: Option<Vec<ValidatedIrisPair>> = frames_base
        .iter()
        .map(|f| validate_iris_geometry(f.landmarks, f.view.width, f.view.height).ok())
        .collect();
    let flash_pairs: Option<Vec<ValidatedIrisPair>> = frames_flash
        .iter()
        .map(|f| validate_iris_geometry(f.landmarks, f.view.width, f.view.height).ok())
        .collect();
    let (corneal_left, corneal_right) = match (base_pairs, flash_pairs) {
        (Some(bp), Some(fp)) => {
            let base_left: Vec<&ValidatedEyeIris> = bp.iter().map(|p| &p.left).collect();
            let flash_left: Vec<&ValidatedEyeIris> = fp.iter().map(|p| &p.left).collect();
            let base_right: Vec<&ValidatedEyeIris> = bp.iter().map(|p| &p.right).collect();
            let flash_right: Vec<&ValidatedEyeIris> = fp.iter().map(|p| &p.right).collect();
            (
                evaluate_corneal_eye(
                    frames_base,
                    frames_flash,
                    (w, h),
                    (&base_left, &flash_left),
                    bg.gain_rgb,
                    dy_med,
                    config,
                ),
                evaluate_corneal_eye(
                    frames_base,
                    frames_flash,
                    (w, h),
                    (&base_right, &flash_right),
                    bg.gain_rgb,
                    dy_med,
                    config,
                ),
            )
        }
        _ => (
            CornealSpecularStatus::AbstainLegacy468,
            CornealSpecularStatus::AbstainLegacy468,
        ),
    };

    let diffuse_live =
        diffuse_corr_nz >= config.min_diffuse_corr && diffuse_slope_nz >= config.min_diffuse_slope;
    let status = if !diffuse_live {
        SpecDiffStatus::SpoofFlatDiffuse
    } else if corneal_left == CornealSpecularStatus::BroadOrAbsent
        && corneal_right == CornealSpecularStatus::BroadOrAbsent
    {
        SpecDiffStatus::SpoofNoCornealCompactness
    } else {
        SpecDiffStatus::LiveConsistent
    };

    SpecDiffReport {
        status,
        bg_gain_rgb,
        bg_quad_spread,
        baseline_lat_asym,
        baseline_slope_z: sz,
        r_flash,
        snr_flash,
        clipped_face_frac,
        diffuse_corr_nz,
        diffuse_slope_nz,
        corneal_left,
        corneal_right,
    }
}

// ---------------------------------------------------------------------------
// Module 5A-2d: Eyelid-Clipped, Dark-Centroid Glint-Inpainted NIR Pupil Flux
// ---------------------------------------------------------------------------

fn nir_eye_abstain(
    status: NirPupilStatus,
    eye: &ValidatedEyeIris,
    iris_reflectance_bar: f64,
    iris_pupil_contrast_dn: f64,
    glint_pixel_count: usize,
    iris_glint_frac: f64,
    orbit_railed_frac: f64,
) -> NirEyeDarkFlux {
    NirEyeDarkFlux {
        status,
        dark_flux: 0.0,
        pupil_area_ratio: 0.0,
        iris_radius_px: if eye.radius_px.is_finite() {
            eye.radius_px
        } else {
            0.0
        },
        iris_reflectance_bar,
        iris_pupil_contrast_dn,
        effective_pupil_diam_px: 0.0,
        glint_pixel_count,
        iris_glint_frac,
        orbit_railed_frac,
        ear: if eye.ear.is_finite() { eye.ear } else { 0.0 },
    }
}

struct NirIrisPixel {
    x: isize,
    y: isize,
    val: f64,
    r_iris_c: f64,
    is_glint: bool,
}

fn measure_one_nir_eye(nir_frame: &Grey8View<'_>, eye: &ValidatedEyeIris) -> NirEyeDarkFlux {
    let Some((w, h)) = valid_grey_dims(nir_frame) else {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            0.0,
        );
    };
    let wf = w as f64;
    let hf = h as f64;
    let cx = eye.center_px[0];
    let cy = eye.center_px[1];
    let r_iris = eye.radius_px;
    if !(cx.is_finite()
        && cy.is_finite()
        && r_iris.is_finite()
        && eye.diameter_px.is_finite()
        && eye.upper_lid_y_px.is_finite()
        && eye.ear.is_finite()
        && r_iris > 0.0
        && cx >= 0.0
        && cx < wf
        && cy >= 0.0
        && cy < hf
        && eye
            .contour_px
            .iter()
            .all(|p| p[0].is_finite() && p[1].is_finite()))
    {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            0.0,
        );
    }

    if !eye.eye_open || eye.ear < EYE_OPEN_EAR_MIN {
        return nir_eye_abstain(NirPupilStatus::AbstainEyeClosed, eye, 0.0, 0.0, 0, 0.0, 0.0);
    }
    if eye.diameter_px < NIR_PUPIL_MIN_IRIS_DIAM_PX {
        return nir_eye_abstain(NirPupilStatus::AbstainSmallIris, eye, 0.0, 0.0, 0, 0.0, 0.0);
    }

    // Wider-orbit railed pixel check (r <= 1.6 * r_iris, I >= 250 DN).
    let r_orb = 1.6 * r_iris;
    if !r_orb.is_finite() {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            0.0,
        );
    }
    let ox0 = (cx - r_orb).floor().max(0.0) as usize;
    let oy0 = (cy - r_orb).floor().max(0.0) as usize;
    let ox1 = (cx + r_orb).ceil().min((w - 1) as f64) as usize;
    let oy1 = (cy + r_orb).ceil().min((h - 1) as f64) as usize;
    let mut orb_total = 0usize;
    let mut orb_railed = 0usize;
    for y in oy0..=oy1 {
        let yf = y as f64;
        let row = y * w;
        for x in ox0..=ox1 {
            let xf = x as f64;
            if (xf - cx).hypot(yf - cy) <= r_orb {
                orb_total += 1;
                if nir_frame.data[row + x] >= NIR_RAILED_U8 {
                    orb_railed += 1;
                }
            }
        }
    }
    if orb_total == 0 {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            0.0,
        );
    }
    let orbit_railed_frac = orb_railed as f64 / orb_total as f64;
    if orbit_railed_frac > NIR_PUPIL_MAX_ORBIT_RAILED_FRAC {
        return nir_eye_abstain(
            NirPupilStatus::AbstainGlassesGlare,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            orbit_railed_frac,
        );
    }

    // Eyelid-clipped iris disk Omega_iris (0.95 * r_iris, inside eye contour, 1 px upper-lid erosion).
    let r_mask = 0.95 * r_iris;
    let ix0 = (cx - r_mask).floor().max(0.0) as usize;
    let iy0 = (cy - r_mask).floor().max(0.0) as usize;
    let ix1 = (cx + r_mask).ceil().min((w - 1) as f64) as usize;
    let iy1 = (cy + r_mask).ceil().min((h - 1) as f64) as usize;
    let mut omega: Vec<NirIrisPixel> = Vec::new();
    for y in iy0..=iy1 {
        let yf = y as f64;
        if yf < eye.upper_lid_y_px + 1.0 {
            continue;
        }
        let row = y * w;
        for x in ix0..=ix1 {
            let xf = x as f64;
            let d = (xf - cx).hypot(yf - cy);
            if d <= r_mask
                && point_in_polygon(xf, yf, &eye.contour_px)
                && point_in_polygon(xf, yf - 1.0, &eye.contour_px)
            {
                omega.push(NirIrisPixel {
                    x: x as isize,
                    y: y as isize,
                    val: f64::from(nir_frame.data[row + x]),
                    r_iris_c: d,
                    is_glint: false,
                });
            }
        }
    }
    if omega.len() < 12 {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            orbit_railed_frac,
        );
    }

    let mut all_vals: Vec<f64> = omega.iter().map(|p| p.val).collect();
    all_vals.sort_unstable_by(f64::total_cmp);
    let Some(p98_iris) = percentile_sorted(&all_vals, 0.98) else {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            0,
            0.0,
            orbit_railed_frac,
        );
    };
    let mut init_outer: Vec<f64> = omega
        .iter()
        .filter(|p| p.r_iris_c >= 0.65 * r_iris)
        .map(|p| p.val)
        .collect();
    let m_out = if init_outer.len() >= 4 {
        median_in_place(&mut init_outer).unwrap_or(p98_iris)
    } else {
        median_sorted(&all_vals).unwrap_or(p98_iris)
    };

    let glint_thresh = 225.0_f64.min(p98_iris.max(m_out + 32.0));
    let mut seeds: Vec<(isize, isize)> = Vec::new();
    for p in &mut omega {
        if p.val >= glint_thresh {
            p.is_glint = true;
            seeds.push((p.x, p.y));
        }
    }

    // Conditional 3x3 bright-fringe dilation strictly into pixels with I >= m_out + 8.0.
    let fringe_thresh = m_out + 8.0;
    if !seeds.is_empty() {
        for p in &mut omega {
            if !p.is_glint
                && p.val >= fringe_thresh
                && seeds
                    .iter()
                    .any(|&(sx, sy)| (p.x - sx).abs() <= 1 && (p.y - sy).abs() <= 1)
            {
                p.is_glint = true;
            }
        }
    }

    let glint_pixel_count = omega.iter().filter(|p| p.is_glint).count();
    let iris_glint_frac = glint_pixel_count as f64 / omega.len() as f64;
    if iris_glint_frac > NIR_PUPIL_MAX_IRIS_GLINT_FRAC {
        return nir_eye_abstain(
            NirPupilStatus::AbstainGlassesGlare,
            eye,
            0.0,
            0.0,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }

    // Clean outer-iris reflectance I_iris_bar (r >= 0.65 * r_iris, >= 4 pixels).
    let mut clean_outer: Vec<f64> = omega
        .iter()
        .filter(|p| !p.is_glint && p.r_iris_c >= 0.65 * r_iris)
        .map(|p| p.val)
        .collect();
    if clean_outer.len() < 4 {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }
    let Some(i_iris_bar) = median_in_place(&mut clean_outer) else {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            0.0,
            0.0,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    };

    // Dark-deficit weighted centroid c_dark over clean iris pixels.
    let mut sw = 0.0_f64;
    let mut swx = 0.0_f64;
    let mut swy = 0.0_f64;
    for p in &omega {
        if p.is_glint {
            continue;
        }
        let w_def = (i_iris_bar - p.val).max(0.0);
        sw += w_def;
        swx += w_def * (p.x as f64);
        swy += w_def * (p.y as f64);
    }
    let (cdx, cdy) = if sw > 1e-6 {
        (swx / sw, swy / sw)
    } else {
        (cx, cy)
    };

    // k = 3 darkest non-glint inner-core (r_dark <= 0.45 * r_iris) median floor I_floor.
    let r_core = 0.45 * r_iris;
    let mut core_vals: Vec<f64> = Vec::new();
    let mut clean_all: Vec<f64> = Vec::new();
    let mut clean_radial: Vec<(f64, f64)> = Vec::with_capacity(omega.len());
    for p in &omega {
        if p.is_glint {
            continue;
        }
        let rd = ((p.x as f64) - cdx).hypot((p.y as f64) - cdy);
        clean_radial.push((rd, p.val));
        clean_all.push(p.val);
        if rd <= r_core {
            core_vals.push(p.val);
        }
    }
    if clean_all.is_empty() {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            i_iris_bar,
            0.0,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }
    let i_floor_opt = if core_vals.len() >= 3 {
        core_vals.sort_unstable_by(f64::total_cmp);
        median_sorted(&core_vals[..3])
    } else {
        clean_all.sort_unstable_by(f64::total_cmp);
        let k = clean_all.len().min(3);
        median_sorted(&clean_all[..k])
    };
    let Some(i_floor) = i_floor_opt else {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            i_iris_bar,
            0.0,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    };

    let delta_c = i_iris_bar - i_floor;
    if !delta_c.is_finite() || delta_c < NIR_PUPIL_MIN_CONTRAST_DN {
        return nir_eye_abstain(
            NirPupilStatus::AbstainLowContrast,
            eye,
            i_iris_bar,
            if delta_c.is_finite() { delta_c } else { 0.0 },
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }

    // Radius-matched annulus inpainting around c_dark (|dr| <= 1.25 px, k = 4 nearest fallback).
    let mut ring_vals: Vec<f64> = Vec::with_capacity(clean_radial.len());
    let mut nn_buf: Vec<(f64, f64)> = Vec::with_capacity(clean_radial.len());
    let mut m_dark = 0.0_f64;

    for p in &omega {
        let i_tilde = if !p.is_glint {
            p.val
        } else {
            let rg = ((p.x as f64) - cdx).hypot((p.y as f64) - cdy);
            ring_vals.clear();
            for &(rq, vq) in &clean_radial {
                if (rq - rg).abs() <= 1.25 {
                    ring_vals.push(vq);
                }
            }
            if !ring_vals.is_empty() {
                median_in_place(&mut ring_vals).unwrap_or(i_iris_bar)
            } else {
                nn_buf.clear();
                for &(rq, vq) in &clean_radial {
                    nn_buf.push(((rq - rg).abs(), vq));
                }
                nn_buf.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
                let k = nn_buf.len().min(4);
                let mut k_vals: Vec<f64> = nn_buf[..k].iter().map(|&(_, v)| v).collect();
                median_in_place(&mut k_vals).unwrap_or(i_iris_bar)
            }
        };
        m_dark += (i_iris_bar - i_tilde).max(0.0);
    }

    let a_eff = m_dark / delta_c;
    let iris_area = std::f64::consts::PI * r_iris * r_iris;
    if !(iris_area.is_finite() && iris_area > 0.0) {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            i_iris_bar,
            delta_c,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }
    let pupil_area_ratio = a_eff / iris_area;
    let effective_pupil_diam_px = 2.0 * (a_eff / std::f64::consts::PI).max(0.0).sqrt();

    if !(m_dark.is_finite() && pupil_area_ratio.is_finite() && effective_pupil_diam_px.is_finite())
    {
        return nir_eye_abstain(
            NirPupilStatus::AbstainInvalidRoi,
            eye,
            i_iris_bar,
            delta_c,
            glint_pixel_count,
            iris_glint_frac,
            orbit_railed_frac,
        );
    }

    NirEyeDarkFlux {
        status: NirPupilStatus::Valid,
        dark_flux: m_dark,
        pupil_area_ratio,
        iris_radius_px: r_iris,
        iris_reflectance_bar: i_iris_bar,
        iris_pupil_contrast_dn: delta_c,
        effective_pupil_diam_px,
        glint_pixel_count,
        iris_glint_frac,
        orbit_railed_frac,
        ear: eye.ear,
    }
}

/// Measures bilateral eyelid-clipped, dark-centroid glint-inpainted 850 nm NIR pupil
/// dark flux and dimensionless pupil-to-iris area ratio `rho_pi^2`.
#[must_use]
pub fn measure_nir_pupil_dark_flux(
    nir_frame: &Grey8View<'_>,
    iris_pair: &ValidatedIrisPair,
) -> NirBilateralDarkFlux {
    NirBilateralDarkFlux {
        left: measure_one_nir_eye(nir_frame, &iris_pair.left),
        right: measure_one_nir_eye(nir_frame, &iris_pair.right),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::photometry::PHOTOMETRY_SKIN_MESH;
    use crate::pnp::{CameraIntrinsics, OfiqHeadPoseQuality};
    use crate::quality::{OFIQ_LEFT_EYE, OFIQ_RIGHT_EYE};

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_unit(&mut self) -> f64 {
            let bits = self.next_u64() >> 11;
            (bits as f64 + 0.5) / ((1u64 << 53) as f64)
        }

        fn next_normal(&mut self) -> f64 {
            let u1 = self.next_unit().max(1e-12);
            let u2 = self.next_unit();
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        }
    }

    fn linear_to_srgb_u8(lin: f64) -> u8 {
        let s = linear_to_srgb_unit(lin);
        (s * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn linear_to_srgb_noisy_u8(lin: f64, sigma_dn: f64, rng: &mut SplitMix64) -> u8 {
        let s = linear_to_srgb_unit(lin);
        let dn = s * 255.0 + sigma_dn * rng.next_normal();
        dn.round().clamp(0.0, 255.0) as u8
    }

    fn make_pose(yaw_deg: f32, pitch_deg: f32, z_cm: f32) -> Pose3D {
        Pose3D {
            yaw_deg,
            pitch_deg,
            roll_deg: 0.0,
            translation_cm: [0.0, 0.0, z_cm],
            reproj_rms_px: 0.4,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 100,
                roll_q: 100,
            },
            arcface_pose_utility: 1.0,
        }
    }

    fn project_pt(intr: &CameraIntrinsics, pose: &Pose3D, p_w: [f64; 3]) -> (f32, f32) {
        let pc = pose.transform_point_cm(p_w).expect("valid pose");
        let u = intr.fx * (pc[0] / pc[2]) + intr.cx;
        let v = intr.fy * (pc[1] / pc[2]) + intr.cy;
        (u as f32, v as f32)
    }

    /// Populates a 16-vertex eye contour ellipse and 5-vertex iris ring at `center`.
    fn populate_eye_landmarks(
        lm: &mut [(f32, f32)],
        contour_ids: &[usize; 16],
        iris_ids: &[usize; 5],
        center: [f64; 2],
        half_axes: [f64; 2],
        r_iris: f64,
    ) {
        let [cx, cy] = center;
        let [eye_half_w, eye_half_h] = half_axes;
        for (i, &vid) in contour_ids.iter().enumerate() {
            let theta = if i <= 8 {
                std::f64::consts::PI - (i as f64) * std::f64::consts::PI / 8.0
            } else {
                -((i - 8) as f64) * std::f64::consts::PI / 8.0
            };
            let x = cx + eye_half_w * theta.cos();
            let y = cy + eye_half_h * theta.sin();
            lm[vid] = (x as f32, y as f32);
        }
        if lm.len() >= TIER2_MESH_N_IRIS {
            lm[iris_ids[0]] = (cx as f32, cy as f32);
            lm[iris_ids[1]] = ((cx + r_iris) as f32, cy as f32);
            lm[iris_ids[2]] = (cx as f32, (cy - r_iris) as f32);
            lm[iris_ids[3]] = ((cx - r_iris) as f32, cy as f32);
            lm[iris_ids[4]] = (cx as f32, (cy + r_iris) as f32);
        }
    }

    fn build_synthetic_landmarks(
        width: u32,
        height: u32,
        pose: &Pose3D,
        len: usize,
        ear_scale: f64,
        r_iris: f64,
    ) -> (Vec<(f32, f32)>, [f32; 4]) {
        let intr = CameraIntrinsics::default_for_frame(width, height).expect("intrinsics");
        let center = project_pt(&intr, pose, [0.0, 0.0, -5.0]);
        let mut lm = vec![center; len];

        for v in &PHOTOMETRY_SKIN_MESH {
            lm[usize::from(v.id)] = project_pt(&intr, pose, v.pos_w);
        }

        let le_outer = project_pt(&intr, pose, [-4.445_859, -2.663_991, -3.173_422]);
        let le_inner = project_pt(&intr, pose, [-1.856_432, -2.585_245, -3.757_904]);
        let re_inner = project_pt(&intr, pose, [1.856_432, -2.585_245, -3.757_904]);
        let re_outer = project_pt(&intr, pose, [4.445_859, -2.663_991, -3.173_422]);

        let le_cx = 0.5 * f64::from(le_outer.0) + 0.5 * f64::from(le_inner.0);
        let le_cy = 0.5 * f64::from(le_outer.1) + 0.5 * f64::from(le_inner.1);
        let le_hw = (0.5 * (f64::from(le_inner.0) - f64::from(le_outer.0)).abs()).max(14.0);
        let re_cx = 0.5 * f64::from(re_inner.0) + 0.5 * f64::from(re_outer.0);
        let re_cy = 0.5 * f64::from(re_inner.1) + 0.5 * f64::from(re_outer.1);
        let re_hw = (0.5 * (f64::from(re_outer.0) - f64::from(re_inner.0)).abs()).max(14.0);
        // EAR = sin(3*pi/8) * eye_half_h / eye_half_w => divide by sin(3*pi/8) for exact EAR.
        let sin_3pi8 = (3.0 * std::f64::consts::PI / 8.0).sin();

        populate_eye_landmarks(
            &mut lm,
            &OFIQ_LEFT_EYE,
            &MEDIAPIPE_LEFT_IRIS,
            [le_cx, le_cy],
            [le_hw, le_hw * ear_scale / sin_3pi8],
            r_iris,
        );
        populate_eye_landmarks(
            &mut lm,
            &OFIQ_RIGHT_EYE,
            &MEDIAPIPE_RIGHT_IRIS,
            [re_cx, re_cy],
            [re_hw, re_hw * ear_scale / sin_3pi8],
            r_iris,
        );

        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for v in &PHOTOMETRY_SKIN_MESH {
            let (x, y) = lm[usize::from(v.id)];
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
        }
        let pad_x = 0.25 * (max_x - min_x);
        let pad_y = 0.25 * (max_y - min_y);
        let bbox = [
            (min_x - pad_x).max(0.0),
            (min_y - pad_y).max(0.0),
            (max_x + pad_x).min(width as f32),
            (max_y + pad_y).min(height as f32),
        ];
        (lm, bbox)
    }

    fn panel_half_irrad(pos_c: [f64; 3], n_c: [f64; 3], pos_x_half: bool) -> f64 {
        let (x0, x1) = if pos_x_half {
            (0.0, 16.0)
        } else {
            (-16.0, 0.0)
        };
        let (y0, y1) = (0.0, 20.0);
        let dx = (x1 - x0) / 4.0;
        let dy = (y1 - y0) / 4.0;
        let da = dx * dy;
        let mut sum = 0.0;
        for ix in 0..4 {
            let sx = x0 + (ix as f64 + 0.5) * dx;
            for iy in 0..4 {
                let sy = y0 + (iy as f64 + 0.5) * dy;
                let vx = sx - pos_c[0];
                let vy = sy - pos_c[1];
                let vz = -pos_c[2];
                let r2 = vx * vx + vy * vy + vz * vz;
                let r = r2.sqrt();
                let cos_src = (-vz) / r;
                let cos_surf = (vx * n_c[0] + vy * n_c[1] + vz * n_c[2]) / r;
                if cos_src > 0.0 && cos_surf > 0.0 {
                    sum += (cos_src * cos_surf / r2) * da;
                }
            }
        }
        sum
    }

    #[derive(Clone, Copy)]
    enum ClrSurface {
        Real3D,
        FlatPlane,
        BentCylinder { radius_cm: f64 },
        PinchedNose { height_cm: f64, width_cm: f64 },
        GlossyMirrorStep { width_cm: f64 },
    }

    struct ClrRenderParams {
        width: u32,
        height: u32,
        pose: Pose3D,
        surface: ClrSurface,
        albedo: f64,
        screen_scale: f64,
        amb_to_screen: f64,
        bg_lin: f64,
        bg_gain_pos: [f64; 3],
        bg_gain_neg: [f64; 3],
        sigma_dn: f64,
        equal_flux_base: bool,
        lm_len: usize,
    }

    struct ClrTripletFixture {
        landmarks: Vec<(f32, f32)>,
        bbox: [f32; 4],
        base: Vec<Vec<u8>>,
        pos: Vec<Vec<u8>>,
        neg: Vec<Vec<u8>>,
    }

    fn render_clr_triplet(
        params: &ClrRenderParams,
        n_frames_per_hold: usize,
        seed: u64,
    ) -> ClrTripletFixture {
        let (lm, bbox) = build_synthetic_landmarks(
            params.width,
            params.height,
            &params.pose,
            params.lm_len,
            0.30,
            7.0,
        );
        let z_cm = f64::from(params.pose.translation_cm[2]);
        let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
            + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
        let norm_screen = params.screen_scale / e_ref.max(1e-9);
        let e_amb = params.amb_to_screen * params.screen_scale;

        let mut vert_base = [0.0_f64; 82];
        let mut vert_pos = [0.0_f64; 82];
        let mut vert_neg = [0.0_f64; 82];

        for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
            let pc = params.pose.transform_point_cm(v.pos_w).expect("pose");
            let nc = params.pose.rotate_normal(v.n_w).expect("rot");
            let (ep_raw, em_raw) = match params.surface {
                ClrSurface::Real3D => (
                    panel_half_irrad(pc, nc, true) * norm_screen,
                    panel_half_irrad(pc, nc, false) * norm_screen,
                ),
                ClrSurface::FlatPlane => (
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], true) * norm_screen,
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], false) * norm_screen,
                ),
                ClrSurface::BentCylinder { radius_cm } => {
                    let x = v.pos_w[0];
                    let z_cyl =
                        z_cm - ((radius_cm * radius_cm - x * x).max(1.0).sqrt() - radius_cm);
                    let sin_a = (x / radius_cm).clamp(-0.95, 0.95);
                    let cos_a = (1.0 - sin_a * sin_a).max(0.01).sqrt();
                    let n_cyl = [sin_a, 0.0, -cos_a];
                    (
                        panel_half_irrad([x, v.pos_w[1], z_cyl], n_cyl, true) * norm_screen,
                        panel_half_irrad([x, v.pos_w[1], z_cyl], n_cyl, false) * norm_screen,
                    )
                }
                ClrSurface::PinchedNose {
                    height_cm,
                    width_cm,
                } => {
                    let x = v.pos_w[0];
                    let y = v.pos_w[1];
                    let gy = (-((y + 0.5) / 3.5).powi(2)).exp();
                    let gx = (-(x / width_cm).powi(2)).exp();
                    let z_p = z_cm - height_cm * gx * gy;
                    let dzdx = -height_cm * (-2.0 * x / (width_cm * width_cm)) * gx * gy;
                    let dzdy = -height_cm * (-2.0 * (y + 0.5) / (3.5 * 3.5)) * gx * gy;
                    let nl = (dzdx * dzdx + dzdy * dzdy + 1.0).sqrt();
                    let n_p = [dzdx / nl, dzdy / nl, -1.0 / nl];
                    (
                        panel_half_irrad([x, y, z_p], n_p, true) * norm_screen,
                        panel_half_irrad([x, y, z_p], n_p, false) * norm_screen,
                    )
                }
                ClrSurface::GlossyMirrorStep { width_cm } => {
                    let ep_d =
                        panel_half_irrad([v.pos_w[0], v.pos_w[1], z_cm], [0.0, 0.0, -1.0], true)
                            * norm_screen;
                    let em_d =
                        panel_half_irrad([v.pos_w[0], v.pos_w[1], z_cm], [0.0, 0.0, -1.0], false)
                            * norm_screen;
                    let step = (v.pos_w[0] / width_cm).tanh();
                    let spec = 0.25 * params.screen_scale;
                    (
                        ep_d + spec * 0.5 * (1.0 + step),
                        em_d + spec * 0.5 * (1.0 - step),
                    )
                }
            };
            let eb = if params.equal_flux_base {
                e_amb + 0.5 * (ep_raw + em_raw)
            } else {
                e_amb
            };
            vert_base[i] = params.albedo * eb;
            vert_pos[i] = params.albedo * (e_amb + ep_raw);
            vert_neg[i] = params.albedo * (e_amb + em_raw);
        }

        let mut rng = SplitMix64::new(seed);
        let w = params.width as usize;
        let h = params.height as usize;

        let mut paint_hold = |vert_y: &[f64; 82], gain: [f64; 3]| -> Vec<Vec<u8>> {
            let mut frames = Vec::with_capacity(n_frames_per_hold);
            for _ in 0..n_frames_per_hold {
                let mut buf = vec![0u8; w * h * 3];
                for py in 0..h {
                    for px in 0..w {
                        let off = (py * w + px) * 3;
                        for c in 0..3 {
                            buf[off + c] = if params.sigma_dn > 0.0 {
                                linear_to_srgb_noisy_u8(
                                    params.bg_lin * gain[c],
                                    params.sigma_dn,
                                    &mut rng,
                                )
                            } else {
                                linear_to_srgb_u8(params.bg_lin * gain[c])
                            };
                        }
                    }
                }
                // Paint each face pixel using its nearest PHOTOMETRY_SKIN_MESH vertex
                // (Voronoi interpolation) so adjacent nose vertices never clobber one another.
                let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
                let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
                let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
                let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
                let v_coords: [(f64, f64); 82] = std::array::from_fn(|i| {
                    let (mx, my) = lm[usize::from(PHOTOMETRY_SKIN_MESH[i].id)];
                    (f64::from(mx), f64::from(my))
                });
                for py in by0..=by1 {
                    let yf = py as f64;
                    for px in bx0..=bx1 {
                        let xf = px as f64;
                        let mut best_i = 0usize;
                        let mut best_d2 = f64::INFINITY;
                        for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                            let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                            if d2 < best_d2 {
                                best_d2 = d2;
                                best_i = i;
                            }
                        }
                        let off = (py * w + px) * 3;
                        for c in 0..3 {
                            buf[off + c] = if params.sigma_dn > 0.0 {
                                linear_to_srgb_noisy_u8(
                                    vert_y[best_i] * gain[c],
                                    params.sigma_dn,
                                    &mut rng,
                                )
                            } else {
                                linear_to_srgb_u8(vert_y[best_i] * gain[c])
                            };
                        }
                    }
                }
                frames.push(buf);
            }
            frames
        };

        let base = paint_hold(&vert_base, [1.0, 1.0, 1.0]);
        let pos = paint_hold(&vert_pos, params.bg_gain_pos);
        let neg = paint_hold(&vert_neg, params.bg_gain_neg);
        ClrTripletFixture {
            landmarks: lm,
            bbox,
            base,
            pos,
            neg,
        }
    }

    fn gaussian_blur_grid(grid: &[f64], w: usize, h: usize, sigma: f64) -> Vec<f64> {
        if sigma <= 0.0 {
            return grid.to_vec();
        }
        let rad = (3.0 * sigma).ceil() as isize;
        let mut kern = Vec::new();
        let mut ksum = 0.0;
        for k in -rad..=rad {
            let v = (-0.5 * ((k as f64) / sigma).powi(2)).exp();
            kern.push(v);
            ksum += v;
        }
        for v in &mut kern {
            *v /= ksum;
        }
        let mut tmp = vec![0.0_f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kern.iter().enumerate() {
                    let dx = ki as isize - rad;
                    let xx = (x as isize + dx).clamp(0, w as isize - 1) as usize;
                    acc += kv * grid[y * w + xx];
                }
                tmp[y * w + x] = acc;
            }
        }
        let mut out = vec![0.0_f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kern.iter().enumerate() {
                    let dy = ki as isize - rad;
                    let yy = (y as isize + dy).clamp(0, h as isize - 1) as usize;
                    acc += kv * tmp[yy * w + x];
                }
                out[y * w + x] = acc;
            }
        }
        out
    }

    struct NirRenderParams {
        width: u32,
        height: u32,
        d_pupil: f64,
        glint_offset: Option<(isize, isize)>,
        gaze_dx: f64,
        gain: f64,
        pedestal: f64,
        i_iris: f64,
        i_pupil: f64,
    }

    fn render_nir_eye_frame(pair: &ValidatedIrisPair, p: &NirRenderParams) -> Vec<u8> {
        let w = p.width as usize;
        let h = p.height as usize;
        let mut img = vec![150u8; w * h];
        let r_p = 0.5 * p.d_pupil;

        for eye in [&pair.left, &pair.right] {
            let cx = eye.center_px[0];
            let cy = eye.center_px[1];
            let r_i = eye.radius_px;
            let x0 = ((cx - 2.0 * r_i).floor() as isize).max(0) as usize;
            let x1 = ((cx + 2.0 * r_i).ceil() as isize).min(w as isize - 1) as usize;
            let y0 = ((cy - 2.0 * r_i).floor() as isize).max(0) as usize;
            let y1 = ((cy + 2.0 * r_i).ceil() as isize).min(h as isize - 1) as usize;

            for y in y0..=y1 {
                for x in x0..=x1 {
                    let mut acc = 0.0;
                    for sy in 0..5 {
                        let py = y as f64 - 0.4 + 0.2 * sy as f64;
                        for sx in 0..5 {
                            let px = x as f64 - 0.4 + 0.2 * sx as f64;
                            let dp = (px - (cx + p.gaze_dx)).hypot(py - cy);
                            let di = (px - cx).hypot(py - cy);
                            let v = if dp <= r_p {
                                p.i_pupil
                            } else if di <= r_i {
                                p.i_iris
                            } else {
                                155.0
                            };
                            acc += v;
                        }
                    }
                    let val = (p.gain * (acc / 25.0) + p.pedestal)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    img[y * w + x] = val;
                }
            }

            if let Some((gx_off, gy_off)) = p.glint_offset {
                let gx0 = cx.round() as isize + gx_off;
                let gy0 = cy.round() as isize + gy_off;
                for dy in 0..=1 {
                    for dx in 0..=1 {
                        let xx = gx0 + dx;
                        let yy = gy0 + dy;
                        if xx >= 0 && yy >= 0 && (xx as usize) < w && (yy as usize) < h {
                            img[(yy as usize) * w + (xx as usize)] = 252;
                        }
                    }
                }
            }
        }
        img
    }

    #[test]
    fn validate_iris_geometry_enforces_478_containment_circularity_ratio_and_ear() {
        let pose = make_pose(0.0, 0.0, 45.0);
        let (lm_468, _) = build_synthetic_landmarks(320, 240, &pose, 468, 0.30, 7.0);
        assert_eq!(
            validate_iris_geometry(&lm_468, 320, 240),
            Err(IrisValidationError::Legacy468Mesh)
        );

        let (lm_valid, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.30, 7.0);
        assert_eq!(
            validate_iris_geometry(&lm_valid, 0, 240),
            Err(IrisValidationError::NonFiniteOrOutOfBounds)
        );
        let pair = validate_iris_geometry(&lm_valid, 320, 240).expect("valid 478-pt iris");
        assert!(pair.left.eye_open);
        assert!(pair.right.eye_open);
        assert!(pair.left.ear >= EYE_OPEN_EAR_MIN);
        assert!((pair.left.radius_px - 7.0).abs() < 0.05);
        assert!((pair.left.diameter_px - 14.0).abs() < 0.1);
        assert!(pair.left.ring_circularity > 0.95);
        assert!(pair.iod_px > 20.0);
        assert!(pair.left.upper_lid_y_px < pair.left.center_px[1]);
        assert!(pair.left.orbit_bbox[0] < pair.left.center_px[0]);
        assert!(pair.left.orbit_bbox[2] > pair.left.center_px[0]);

        let mut lm_nan = lm_valid.clone();
        lm_nan[468] = (f32::NAN, 100.0);
        assert_eq!(
            validate_iris_geometry(&lm_nan, 320, 240),
            Err(IrisValidationError::NonFiniteOrOutOfBounds)
        );

        let mut lm_oob = lm_valid.clone();
        lm_oob[473] = (325.0, 100.0);
        assert_eq!(
            validate_iris_geometry(&lm_oob, 320, 240),
            Err(IrisValidationError::NonFiniteOrOutOfBounds)
        );

        let mut lm_out = lm_valid.clone();
        lm_out[468].1 -= 25.0;
        assert_eq!(
            validate_iris_geometry(&lm_out, 320, 240),
            Err(IrisValidationError::CenterOutsideEyeContour)
        );

        let mut lm_ellip = lm_valid.clone();
        lm_ellip[469].0 = lm_ellip[468].0 + 14.0;
        lm_ellip[470].1 = lm_ellip[468].1 - 5.0;
        assert_eq!(
            validate_iris_geometry(&lm_ellip, 320, 240),
            Err(IrisValidationError::DegenerateIrisRing)
        );

        let mut lm_tiny_ring = lm_valid.clone();
        for &id in &MEDIAPIPE_LEFT_IRIS[1..] {
            lm_tiny_ring[id] = (lm_tiny_ring[468].0 + 0.3, lm_tiny_ring[468].1);
        }
        assert_eq!(
            validate_iris_geometry(&lm_tiny_ring, 320, 240),
            Err(IrisValidationError::DegenerateIrisRing)
        );

        let (lm_small_ratio, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.30, 1.4);
        assert_eq!(
            validate_iris_geometry(&lm_small_ratio, 320, 240),
            Err(IrisValidationError::AnatomicalRatioOutOfRange)
        );
        let (lm_large_ratio, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.30, 13.3);
        assert_eq!(
            validate_iris_geometry(&lm_large_ratio, 320, 240),
            Err(IrisValidationError::AnatomicalRatioOutOfRange)
        );

        let (lm_closed, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.15, 7.0);
        let closed_pair = validate_iris_geometry(&lm_closed, 320, 240).expect("closed eye valid");
        assert!(!closed_pair.left.eye_open);
        assert!(!closed_pair.right.eye_open);
        assert!(closed_pair.left.ear < EYE_OPEN_EAR_MIN);

        // Eye width < 8.0 px fails AnatomicalRatioOutOfRange even when ring & ratio are valid.
        let mut lm_tiny_eye = lm_valid.clone();
        populate_eye_landmarks(
            &mut lm_tiny_eye,
            &OFIQ_LEFT_EYE,
            &MEDIAPIPE_LEFT_IRIS,
            [120.0, 100.0],
            [3.0, 1.5],
            1.5,
        );
        assert_eq!(
            validate_iris_geometry(&lm_tiny_eye, 320, 240),
            Err(IrisValidationError::AnatomicalRatioOutOfRange)
        );

        // Right-eye center outside contour fails CenterOutsideEyeContour.
        let mut lm_r_out = lm_valid.clone();
        lm_r_out[473].1 += 25.0;
        assert_eq!(
            validate_iris_geometry(&lm_r_out, 320, 240),
            Err(IrisValidationError::CenterOutsideEyeContour)
        );

        // Collapsed bilateral IOD (right eye overlaid on left eye) fails AnatomicalRatioOutOfRange.
        let mut lm_collapsed_iod = lm_valid.clone();
        for (&lid, &rid) in OFIQ_LEFT_EYE.iter().zip(OFIQ_RIGHT_EYE.iter()) {
            lm_collapsed_iod[rid] = lm_collapsed_iod[lid];
        }
        for (&lid, &rid) in MEDIAPIPE_LEFT_IRIS.iter().zip(MEDIAPIPE_RIGHT_IRIS.iter()) {
            lm_collapsed_iod[rid] = lm_collapsed_iod[lid];
        }
        assert_eq!(
            validate_iris_geometry(&lm_collapsed_iod, 320, 240),
            Err(IrisValidationError::AnatomicalRatioOutOfRange)
        );
    }

    #[test]
    fn split_screen_clr_separates_live_3d_from_plane_cylinder_pinched_nose_and_mirror() {
        let base_cfg = SplitScreenClrConfig::default();

        for &(z_cm, yaw_deg, lm_len) in &[
            (35.0_f32, 0.0_f32, 478usize),
            (45.0, 0.0, 468),
            (65.0, 0.0, 478),
            (45.0, 15.0, 468),
        ] {
            let p = ClrRenderParams {
                width: 320,
                height: 240,
                pose: make_pose(yaw_deg, 0.0, z_cm),
                surface: ClrSurface::Real3D,
                albedo: 0.45,
                screen_scale: 0.30,
                amb_to_screen: 1.0,
                bg_lin: 0.08,
                bg_gain_pos: [1.0, 1.0, 1.0],
                bg_gain_neg: [1.0, 1.0, 1.0],
                sigma_dn: 0.0,
                equal_flux_base: false,
                lm_len,
            };
            let ClrTripletFixture {
                landmarks: lm,
                bbox,
                base: b,
                pos,
                neg,
            } = render_clr_triplet(&p, 2, 101);
            let fb: Vec<ClrFrameInput<'_>> = b
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &lm,
                })
                .collect();
            let fp: Vec<ClrFrameInput<'_>> = pos
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &lm,
                })
                .collect();
            let fnx: Vec<ClrFrameInput<'_>> = neg
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &lm,
                })
                .collect();
            let rep = evaluate_split_screen_clr(&fb, &fp, &fnx, &bbox, &p.pose, &base_cfg);
            assert_eq!(
                rep.status,
                ClrStatus::LiveConsistent,
                "z={z_cm} yaw={yaw_deg} lm={lm_len} rep={rep:?}"
            );
            assert!(
                rep.partial_corr >= 0.90,
                "partial_corr={}",
                rep.partial_corr
            );
            assert!(
                rep.outer_excess_over_flat >= 0.14,
                "outer_excess={}",
                rep.outer_excess_over_flat
            );

            // Single-frame (len == 1) fallback noise path on clean live 3D also succeeds.
            if (z_cm - 45.0).abs() < 0.1 && yaw_deg.abs() < 0.1 {
                let rep_1f = evaluate_split_screen_clr(
                    &fb[..1],
                    &fp[..1],
                    &fnx[..1],
                    &bbox,
                    &p.pose,
                    &base_cfg,
                );
                assert_eq!(
                    rep_1f.status,
                    ClrStatus::LiveConsistent,
                    "1-frame={rep_1f:?}"
                );

                let swapped = evaluate_split_screen_clr(&fb, &fnx, &fp, &bbox, &p.pose, &base_cfg);
                assert_eq!(swapped.status, ClrStatus::SpoofPlanarOrCylinder);
            }
        }

        // EqualFluxNeutral live 3D.
        let eq_params = ClrRenderParams {
            width: 320,
            height: 240,
            pose: make_pose(0.0, 0.0, 45.0),
            surface: ClrSurface::Real3D,
            albedo: 0.45,
            screen_scale: 0.30,
            amb_to_screen: 1.5,
            bg_lin: 0.08,
            bg_gain_pos: [1.0, 1.0, 1.0],
            bg_gain_neg: [1.0, 1.0, 1.0],
            sigma_dn: 0.0,
            equal_flux_base: true,
            lm_len: 468,
        };
        let ClrTripletFixture {
            landmarks: lm,
            bbox,
            base: b,
            pos,
            neg,
        } = render_clr_triplet(&eq_params, 2, 202);
        let fb: Vec<_> = b
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let fp: Vec<_> = pos
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let fnx: Vec<_> = neg
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let eq_cfg = SplitScreenClrConfig {
            baseline_mode: SplitBaselineMode::EqualFluxNeutral,
            ..SplitScreenClrConfig::default()
        };
        let eq_rep = evaluate_split_screen_clr(&fb, &fp, &fnx, &bbox, &eq_params.pose, &eq_cfg);
        assert_eq!(
            eq_rep.status,
            ClrStatus::LiveConsistent,
            "eq_rep={eq_rep:?}"
        );
        assert!(eq_rep.equal_flux_mid_err.is_some());

        // Spoofs: Flat plane, Bent cylinder R=10cm, Pinched-nose flat paper, Glossy mirror step.
        let spoof_cases = [
            (
                "flat",
                ClrSurface::FlatPlane,
                ClrStatus::SpoofPlanarOrCylinder,
            ),
            (
                "cyl10",
                ClrSurface::BentCylinder { radius_cm: 10.0 },
                ClrStatus::SpoofPlanarOrCylinder,
            ),
            (
                "pinch",
                ClrSurface::PinchedNose {
                    height_cm: 1.8,
                    width_cm: 1.4,
                },
                ClrStatus::SpoofPlanarOrCylinder,
            ),
            (
                "mirror",
                ClrSurface::GlossyMirrorStep { width_cm: 0.8 },
                ClrStatus::SpoofGlossyMirrorStep,
            ),
        ];
        for (name, surf, expected) in spoof_cases {
            let sp = ClrRenderParams {
                width: 320,
                height: 240,
                pose: make_pose(0.0, 0.0, 45.0),
                surface: surf,
                albedo: 0.45,
                screen_scale: 0.30,
                amb_to_screen: 1.0,
                bg_lin: 0.08,
                bg_gain_pos: [1.0, 1.0, 1.0],
                bg_gain_neg: [1.0, 1.0, 1.0],
                sigma_dn: 0.0,
                equal_flux_base: false,
                lm_len: 468,
            };
            let ClrTripletFixture {
                landmarks: slm,
                bbox: sbbox,
                base: sb,
                pos: spos,
                neg: sneg,
            } = render_clr_triplet(&sp, 2, 303);
            let sfb: Vec<_> = sb
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &slm,
                })
                .collect();
            let sfp: Vec<_> = spos
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &slm,
                })
                .collect();
            let sfn: Vec<_> = sneg
                .iter()
                .map(|d| ClrFrameInput {
                    view: RgbView {
                        data: d,
                        width: 320,
                        height: 240,
                    },
                    landmarks: &slm,
                })
                .collect();
            let rep = evaluate_split_screen_clr(&sfb, &sfp, &sfn, &sbbox, &sp.pose, &base_cfg);
            assert_eq!(rep.status, expected, "case={name} rep={rep:?}");
            if name == "pinch" {
                assert!(
                    rep.nose_dipole > 0.10 && rep.outer_excess_over_flat < 0.05,
                    "pinch expected positive nose dipole and flat outer: {rep:?}"
                );
            }
            if name == "mirror" {
                assert!(
                    rep.fh_to_nose_step_ratio > 0.90,
                    "mirror fh/ns={}",
                    rep.fh_to_nose_step_ratio
                );
            }
        }

        // 468-pt landmark drift > 0.04 * IOD abstains cleanly without indexing iris tail.
        let mut lm_drifted = lm.clone();
        for pt in &mut lm_drifted {
            pt.0 += 6.0;
        }
        let fp_drift: Vec<_> = pos
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm_drifted,
            })
            .collect();
        let drift_rep =
            evaluate_split_screen_clr(&fb, &fp_drift, &fnx, &bbox, &eq_params.pose, &base_cfg);
        assert_eq!(
            drift_rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::LandmarkDriftOrBlur)
        );

        // Background AE gain pump > 0.35 abstains cleanly.
        let pump_p = ClrRenderParams {
            width: 320,
            height: 240,
            pose: make_pose(0.0, 0.0, 45.0),
            surface: ClrSurface::Real3D,
            albedo: 0.45,
            screen_scale: 0.30,
            amb_to_screen: 1.0,
            bg_lin: 0.08,
            bg_gain_pos: [0.55, 0.55, 0.55],
            bg_gain_neg: [1.0, 1.0, 1.0],
            sigma_dn: 0.0,
            equal_flux_base: false,
            lm_len: 468,
        };
        let ClrTripletFixture {
            landmarks: plm,
            bbox: pbbox,
            base: pb,
            pos: ppos,
            neg: pneg,
        } = render_clr_triplet(&pump_p, 2, 404);
        let pfb = [ClrFrameInput {
            view: RgbView {
                data: &pb[0],
                width: 320,
                height: 240,
            },
            landmarks: &plm,
        }];
        let pfp = [ClrFrameInput {
            view: RgbView {
                data: &ppos[0],
                width: 320,
                height: 240,
            },
            landmarks: &plm,
        }];
        let pfn = [ClrFrameInput {
            view: RgbView {
                data: &pneg[0],
                width: 320,
                height: 240,
            },
            landmarks: &plm,
        }];
        let pump_rep = evaluate_split_screen_clr(&pfb, &pfp, &pfn, &pbbox, &pump_p.pose, &base_cfg);
        assert_eq!(
            pump_rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::AeGainPumpExceeded)
        );

        // Tight crop (bg_available == false) still succeeds cleanly in C_LR with bg_gain_max_dev == None.
        let tight_bbox = [2.0_f32, 2.0, 318.0, 238.0];
        let tight_rep =
            evaluate_split_screen_clr(&fb, &fp, &fnx, &tight_bbox, &eq_params.pose, &eq_cfg);
        assert_eq!(tight_rep.status, ClrStatus::LiveConsistent);
        assert!(tight_rep.bg_gain_max_dev.is_none());

        // EqualFluxNeutral midpoint mismatch > 0.06 abstains as LandmarkDriftOrBlur.
        let bad_mid_rep =
            evaluate_split_screen_clr(&pfb, &fp[..1], &fnx[..1], &bbox, &eq_params.pose, &eq_cfg);
        assert_eq!(
            bad_mid_rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::LandmarkDriftOrBlur)
        );

        // Specularly clipped face core (> 5%) abstains as FaceSpecularClipped.
        let clipped_buf = vec![255u8; 320 * 240 * 3];
        let clip_pos = [ClrFrameInput {
            view: RgbView {
                data: &clipped_buf,
                width: 320,
                height: 240,
            },
            landmarks: &lm,
        }];
        let clip_rep = evaluate_split_screen_clr(
            &fb[..1],
            &clip_pos,
            &fnx[..1],
            &bbox,
            &eq_params.pose,
            &base_cfg,
        );
        assert_eq!(
            clip_rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::FaceSpecularClipped)
        );

        // Asymmetric background availability: clipping only frames_pos_x background (face unclipped)
        // yields (None, Some(g)); un-pumped gain abstains as BackgroundUnavailable while a pumped
        // gain exceeding max_bg_gain_dev abstains as AeGainPumpExceeded.
        let mut asym_pos_buf = pos[0].clone();
        let bx0 = (bbox[0].floor() as isize).clamp(0, 319) as usize;
        let by0 = (bbox[1].floor() as isize).clamp(0, 239) as usize;
        let bx1 = (bbox[2].ceil() as isize).clamp(0, 319) as usize;
        let by1 = (bbox[3].ceil() as isize).clamp(0, 239) as usize;
        for py in 0..240usize {
            for px in 0..320usize {
                if px < bx0 || px > bx1 || py < by0 || py > by1 {
                    let off = (py * 320 + px) * 3;
                    asym_pos_buf[off] = 255;
                    asym_pos_buf[off + 1] = 255;
                    asym_pos_buf[off + 2] = 255;
                }
            }
        }
        let asym_pos = [ClrFrameInput {
            view: RgbView {
                data: &asym_pos_buf,
                width: 320,
                height: 240,
            },
            landmarks: &lm,
        }];
        let asym_rep_pos = evaluate_split_screen_clr(
            &fb[..1],
            &asym_pos,
            &fnx[..1],
            &bbox,
            &eq_params.pose,
            &base_cfg,
        );
        assert_eq!(
            asym_rep_pos.status,
            ClrStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable),
            "un-pumped asymmetric pos-bg clip must abstain BackgroundUnavailable: {asym_rep_pos:?}"
        );
        assert!(asym_rep_pos.bg_gain_max_dev.is_some());

        let asym_rep_neg = evaluate_split_screen_clr(
            &fb[..1],
            &fp[..1],
            &asym_pos,
            &bbox,
            &eq_params.pose,
            &base_cfg,
        );
        assert_eq!(
            asym_rep_neg.status,
            ClrStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable),
            "un-pumped asymmetric neg-bg clip must abstain BackgroundUnavailable: {asym_rep_neg:?}"
        );
        assert!(asym_rep_neg.bg_gain_max_dev.is_some());

        // Pumped surviving background exceeding max_bg_gain_dev must still report AeGainPumpExceeded.
        let mut pumped_neg_buf = neg[0].clone();
        for py in 0..240usize {
            for px in 0..320usize {
                if px < bx0 || px > bx1 || py < by0 || py > by1 {
                    let off = (py * 320 + px) * 3;
                    for c in 0..3 {
                        pumped_neg_buf[off + c] =
                            (f32::from(pumped_neg_buf[off + c]) * 1.65).min(240.0) as u8;
                    }
                }
            }
        }
        let pumped_neg = [ClrFrameInput {
            view: RgbView {
                data: &pumped_neg_buf,
                width: 320,
                height: 240,
            },
            landmarks: &lm,
        }];
        let pumped_rep = evaluate_split_screen_clr(
            &fb[..1],
            &asym_pos,
            &pumped_neg,
            &bbox,
            &eq_params.pose,
            &base_cfg,
        );
        assert_eq!(
            pumped_rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::AeGainPumpExceeded),
            "pumped asymmetric bg must abstain AeGainPumpExceeded: {pumped_rep:?}"
        );
        assert!(pumped_rep.bg_gain_max_dev.is_some());
    }

    #[test]
    fn split_screen_clr_mst10_dark_skin_abstains_fail_safe_with_zero_false_spoof() {
        let dark_cfg = SplitScreenClrConfig::default();
        let eq_cfg = SplitScreenClrConfig {
            baseline_mode: SplitBaselineMode::EqualFluxNeutral,
            ..SplitScreenClrConfig::default()
        };

        for trial in 0..10u64 {
            for equal_flux in [false, true] {
                let p = ClrRenderParams {
                    width: 320,
                    height: 240,
                    pose: make_pose(0.0, 0.0, 45.0),
                    surface: ClrSurface::Real3D,
                    albedo: 0.06,
                    screen_scale: 0.18,
                    amb_to_screen: 2.0,
                    bg_lin: 0.08,
                    bg_gain_pos: [1.0, 1.0, 1.0],
                    bg_gain_neg: [1.0, 1.0, 1.0],
                    sigma_dn: 3.5,
                    equal_flux_base: equal_flux,
                    lm_len: 468,
                };
                let ClrTripletFixture {
                    landmarks: lm,
                    bbox,
                    base: b,
                    pos,
                    neg,
                } = render_clr_triplet(&p, 2, 1000 + trial * 7);
                let fb: Vec<_> = b
                    .iter()
                    .map(|d| ClrFrameInput {
                        view: RgbView {
                            data: d,
                            width: 320,
                            height: 240,
                        },
                        landmarks: &lm,
                    })
                    .collect();
                let fp: Vec<_> = pos
                    .iter()
                    .map(|d| ClrFrameInput {
                        view: RgbView {
                            data: d,
                            width: 320,
                            height: 240,
                        },
                        landmarks: &lm,
                    })
                    .collect();
                let fnx: Vec<_> = neg
                    .iter()
                    .map(|d| ClrFrameInput {
                        view: RgbView {
                            data: d,
                            width: 320,
                            height: 240,
                        },
                        landmarks: &lm,
                    })
                    .collect();
                let cfg = if equal_flux { &eq_cfg } else { &dark_cfg };
                let rep = evaluate_split_screen_clr(&fb, &fp, &fnx, &bbox, &p.pose, cfg);
                assert_eq!(
                    rep.status,
                    ClrStatus::Abstain(PhotometryCueAbstain::LowSnrOrDarkSkin),
                    "MST-10 must abstain fail-safe (zero false spoof): equal_flux={equal_flux} rep={rep:?}"
                );
            }
        }

        // Bright sunlight (r_half < 0.06) abstains as AmbientTooBright.
        let bright = ClrRenderParams {
            width: 320,
            height: 240,
            pose: make_pose(0.0, 0.0, 45.0),
            surface: ClrSurface::Real3D,
            albedo: 0.35,
            screen_scale: 0.05,
            amb_to_screen: 18.0,
            bg_lin: 0.15,
            bg_gain_pos: [1.0, 1.0, 1.0],
            bg_gain_neg: [1.0, 1.0, 1.0],
            sigma_dn: 0.0,
            equal_flux_base: false,
            lm_len: 468,
        };
        let ClrTripletFixture {
            landmarks: lm,
            bbox,
            base: b,
            pos,
            neg,
        } = render_clr_triplet(&bright, 2, 555);
        let fb: Vec<_> = b
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let fp: Vec<_> = pos
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let fnx: Vec<_> = neg
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &lm,
            })
            .collect();
        let rep = evaluate_split_screen_clr(&fb, &fp, &fnx, &bbox, &bright.pose, &dark_cfg);
        assert_eq!(
            rep.status,
            ClrStatus::Abstain(PhotometryCueAbstain::AmbientTooBright)
        );

        // Single-frame (len == 1) noisy MST-10 C_LR abstains fail-safe via flat-skin IQR fallback.
        for equal_flux in [false, true] {
            let p1 = ClrRenderParams {
                width: 320,
                height: 240,
                pose: make_pose(0.0, 0.0, 45.0),
                surface: ClrSurface::Real3D,
                albedo: 0.06,
                screen_scale: 0.18,
                amb_to_screen: 2.0,
                bg_lin: 0.08,
                bg_gain_pos: [1.0, 1.0, 1.0],
                bg_gain_neg: [1.0, 1.0, 1.0],
                sigma_dn: 3.5,
                equal_flux_base: equal_flux,
                lm_len: 468,
            };
            let ClrTripletFixture {
                landmarks: lm1,
                bbox: bbox1,
                base: b1,
                pos: pos1,
                neg: neg1,
            } = render_clr_triplet(&p1, 1, 7777 + u64::from(equal_flux));
            let fb1 = [ClrFrameInput {
                view: RgbView {
                    data: &b1[0],
                    width: 320,
                    height: 240,
                },
                landmarks: &lm1,
            }];
            let fp1 = [ClrFrameInput {
                view: RgbView {
                    data: &pos1[0],
                    width: 320,
                    height: 240,
                },
                landmarks: &lm1,
            }];
            let fn1 = [ClrFrameInput {
                view: RgbView {
                    data: &neg1[0],
                    width: 320,
                    height: 240,
                },
                landmarks: &lm1,
            }];
            let cfg = if equal_flux { &eq_cfg } else { &dark_cfg };
            let rep1 = evaluate_split_screen_clr(&fb1, &fp1, &fn1, &bbox1, &p1.pose, cfg);
            assert_eq!(
                rep1.status,
                ClrStatus::Abstain(PhotometryCueAbstain::LowSnrOrDarkSkin),
                "single-frame MST-10 must abstain fail-safe: equal_flux={equal_flux} rep={rep1:?}"
            );
        }
    }

    struct SpecDiffSceneParams {
        width: u32,
        height: u32,
        is_flat: bool,
        amb_dir: [f64; 3],
        amb_weight: f64,
        rho_skin: f64,
        rho_iris: f64,
        rho_sclera: f64,
        has_cornea: bool,
        cornea_f0: f64,
        glasses_f: f64,
        psf_sigma: f64,
        bg_lin: f64,
        bg_gain: [f64; 3],
        bg_quad_spill: bool,
        tight_crop: bool,
        lm_len: usize,
        ear_scale: f64,
    }

    struct SpecDiffPairFixture {
        pose: Pose3D,
        landmarks: Vec<(f32, f32)>,
        bbox: [f32; 4],
        base_rgb: Vec<u8>,
        flash_rgb: Vec<u8>,
    }

    fn render_specdiff_pair(p: &SpecDiffSceneParams) -> SpecDiffPairFixture {
        let pose = make_pose(0.0, 0.0, 45.0);
        let (lm, mut bbox) =
            build_synthetic_landmarks(p.width, p.height, &pose, p.lm_len, p.ear_scale, 7.0);
        if p.tight_crop {
            bbox = [4.0, 4.0, p.width as f32 - 4.0, p.height as f32 - 4.0];
        }
        let w = p.width as usize;
        let h = p.height as usize;

        let e_flash_scale = 0.25_f64;
        let e_amb_base = 0.30_f64;
        let mut base_grid = vec![p.bg_lin; w * h];
        let mut flash_grid = vec![p.bg_lin; w * h];

        let mut vert_yb = [0.0_f64; 82];
        let mut vert_yf = [0.0_f64; 82];
        let mut v_coords = [(0.0_f64, 0.0_f64); 82];
        for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
            let nc = pose.rotate_normal(v.n_w).expect("rot");
            let nt = [nc[0], -nc[1], -nc[2]];
            let surf_n = if p.is_flat { [0.0, 0.0, 1.0] } else { nt };
            let dot_a =
                (surf_n[0] * p.amb_dir[0] + surf_n[1] * p.amb_dir[1] + surf_n[2] * p.amb_dir[2])
                    .max(0.0);
            let e_amb = e_amb_base * ((1.0 - p.amb_weight) + p.amb_weight * 2.0 * dot_a);
            let e_fl = e_flash_scale * surf_n[2].max(0.0);
            vert_yb[i] = p.rho_skin * e_amb;
            vert_yf[i] = p.rho_skin * (e_amb + e_fl);
            let (mx, my) = lm[usize::from(v.id)];
            v_coords[i] = (f64::from(mx), f64::from(my));
        }

        // Paint face bbox via Voronoi over PHOTOMETRY_SKIN_MESH so vertices never clobber neighbors.
        let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
        let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
        let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
        let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
        for y in by0..=by1 {
            let yf = y as f64;
            for x in bx0..=bx1 {
                let xf = x as f64;
                let mut best_i = 0usize;
                let mut best_d2 = f64::INFINITY;
                for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                    let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                    if d2 < best_d2 {
                        best_d2 = d2;
                        best_i = i;
                    }
                }
                base_grid[y * w + x] = vert_yb[best_i];
                flash_grid[y * w + x] = vert_yf[best_i];
            }
        }

        if p.lm_len >= TIER2_MESH_N_IRIS {
            if let Ok(pair) = validate_iris_geometry(&lm, p.width, p.height) {
                for eye in [&pair.left, &pair.right] {
                    let ox0 =
                        (eye.orbit_bbox[0].floor() as isize - 4).clamp(0, w as isize - 1) as usize;
                    let oy0 =
                        (eye.orbit_bbox[1].floor() as isize - 4).clamp(0, h as isize - 1) as usize;
                    let ox1 =
                        (eye.orbit_bbox[2].ceil() as isize + 4).clamp(0, w as isize - 1) as usize;
                    let oy1 =
                        (eye.orbit_bbox[3].ceil() as isize + 4).clamp(0, h as isize - 1) as usize;
                    let pw = ox1 - ox0 + 1;
                    let ph = oy1 - oy0 + 1;
                    let mut patch_b = vec![0.0_f64; pw * ph];
                    let mut patch_f = vec![0.0_f64; pw * ph];
                    let cx = eye.center_px[0];
                    let cy = eye.center_px[1];
                    let eye_a = 0.5 * eye.eye_width_px;
                    let eye_b = (cy - eye.upper_lid_y_px).max(1.0);
                    for py in 0..ph {
                        let y = (oy0 + py) as f64;
                        for px in 0..pw {
                            let x = (ox0 + px) as f64;
                            let d = (x - cx).hypot(y - cy);
                            let in_eye =
                                ((x - cx) / eye_a).powi(2) + ((y - cy) / eye_b).powi(2) <= 1.0;
                            let rho = if in_eye {
                                if d <= eye.radius_px {
                                    p.rho_iris
                                } else {
                                    p.rho_sclera
                                }
                            } else {
                                p.rho_skin
                            };
                            let yb = rho * e_amb_base;
                            let mut yf = rho * (e_amb_base + e_flash_scale);
                            if p.has_cornea
                                && (x - (cx + 0.5)).abs() <= 1.42
                                && (y - (cy - 0.3)).abs() <= 0.885
                            {
                                yf += p.cornea_f0 * (e_flash_scale / 0.10);
                            }
                            if p.glasses_f > 0.0 && (x - cx).abs() <= 18.0 && (y - cy).abs() <= 10.0
                            {
                                yf += p.glasses_f * (e_flash_scale / 0.10);
                            }
                            patch_b[py * pw + px] = yb;
                            patch_f[py * pw + px] = yf;
                        }
                    }
                    let blur_b = gaussian_blur_grid(&patch_b, pw, ph, p.psf_sigma);
                    let blur_f = gaussian_blur_grid(&patch_f, pw, ph, p.psf_sigma);
                    for py in 0..ph {
                        for px in 0..pw {
                            base_grid[(oy0 + py) * w + (ox0 + px)] = blur_b[py * pw + px];
                            flash_grid[(oy0 + py) * w + (ox0 + px)] = blur_f[py * pw + px];
                        }
                    }
                }
            }
        }

        let mut base_rgb = vec![0u8; w * h * 3];
        let mut flash_rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = y * w + x;
                let off = idx * 3;
                let mut quad_mult = 1.0_f64;
                if p.bg_quad_spill && x < w / 2 && y < h / 2 {
                    quad_mult = 1.45;
                }
                for c in 0..3 {
                    base_rgb[off + c] = linear_to_srgb_u8(base_grid[idx]);
                    flash_rgb[off + c] =
                        linear_to_srgb_u8(flash_grid[idx] * p.bg_gain[c] * quad_mult);
                }
            }
        }
        SpecDiffPairFixture {
            pose,
            landmarks: lm,
            bbox,
            base_rgb,
            flash_rgb,
        }
    }

    #[test]
    fn specdiff_directional_ambient_bg_gain_rescue_and_mst10_sclera_glare_safety() {
        let cfg = SpecDiffConfig::default();

        let eval_scene = |params: &SpecDiffSceneParams| -> SpecDiffReport {
            let SpecDiffPairFixture {
                pose,
                landmarks: lm,
                bbox,
                base_rgb,
                flash_rgb,
            } = render_specdiff_pair(params);
            let fb = [ClrFrameInput {
                view: RgbView {
                    data: &base_rgb,
                    width: params.width,
                    height: params.height,
                },
                landmarks: &lm,
            }];
            let ff = [ClrFrameInput {
                view: RgbView {
                    data: &flash_rgb,
                    width: params.width,
                    height: params.height,
                },
                landmarks: &lm,
            }];
            evaluate_specdiff_flash(&fb, &ff, &bbox, &pose, &cfg)
        };

        let base_live = SpecDiffSceneParams {
            width: 640,
            height: 480,
            is_flat: false,
            amb_dir: [0.0, 0.0, 1.0],
            amb_weight: 0.0,
            rho_skin: 0.50,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.0,
            psf_sigma: 0.9,
            bg_lin: 0.08,
            bg_gain: [1.0, 1.0, 1.0],
            bg_quad_spill: false,
            tight_crop: false,
            lm_len: 478,
            ear_scale: 0.30,
        };

        let r_iso = eval_scene(&base_live);
        assert_eq!(
            r_iso.status,
            SpecDiffStatus::LiveConsistent,
            "r_iso={r_iso:?}"
        );
        assert_eq!(
            r_iso.corneal_left,
            CornealSpecularStatus::CompactCornealSpot
        );
        assert_eq!(
            r_iso.corneal_right,
            CornealSpecularStatus::CompactCornealSpot
        );

        let r_mild = eval_scene(&SpecDiffSceneParams {
            amb_dir: [1.0, 0.0, 0.0],
            amb_weight: 0.15,
            ..base_live
        });
        assert_eq!(
            r_mild.status,
            SpecDiffStatus::LiveConsistent,
            "r_mild={r_mild:?}"
        );

        for (label, amb_dir) in [
            ("frontal", [0.0, 0.0, 1.0]),
            (
                "side45",
                [
                    std::f64::consts::FRAC_1_SQRT_2,
                    0.0,
                    std::f64::consts::FRAC_1_SQRT_2,
                ],
            ),
            ("overhead", [0.0, 1.0, 0.0]),
        ] {
            let r_dir = eval_scene(&SpecDiffSceneParams {
                amb_dir,
                amb_weight: 0.80,
                ..base_live
            });
            assert_eq!(
                r_dir.status,
                SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
                "label={label} r_dir={r_dir:?}"
            );
        }

        for amb_weight in [0.0, 0.80] {
            let r_flat = eval_scene(&SpecDiffSceneParams {
                is_flat: true,
                amb_dir: [
                    std::f64::consts::FRAC_1_SQRT_2,
                    0.0,
                    std::f64::consts::FRAC_1_SQRT_2,
                ],
                amb_weight,
                ..base_live
            });
            assert_eq!(
                r_flat.status,
                SpecDiffStatus::SpoofFlatDiffuse,
                "amb_weight={amb_weight} r_flat={r_flat:?}"
            );
        }

        let r_rescue = eval_scene(&SpecDiffSceneParams {
            bg_lin: 0.008,
            bg_gain: [0.85, 0.85, 0.85],
            ..base_live
        });
        assert_eq!(
            r_rescue.status,
            SpecDiffStatus::LiveConsistent,
            "r_rescue={r_rescue:?}"
        );
        let g = r_rescue.bg_gain_rgb.expect("bg gain recorded");
        assert!((g[0] - 0.85).abs() < 0.05, "g={g:?}");

        let r_pump = eval_scene(&SpecDiffSceneParams {
            bg_lin: 0.08,
            bg_gain: [0.55, 0.55, 0.55],
            ..base_live
        });
        assert_eq!(
            r_pump.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::AeGainPumpExceeded)
        );

        let r_spill = eval_scene(&SpecDiffSceneParams {
            bg_quad_spill: true,
            ..base_live
        });
        assert_eq!(
            r_spill.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundSpillNonUniform)
        );

        let r_nobg = eval_scene(&SpecDiffSceneParams {
            tight_crop: true,
            ..base_live
        });
        assert_eq!(
            r_nobg.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable)
        );

        // Explicit MST-10 dark skin (rho=0.10) + bright white bare sclera (rho=0.70) + dark iris
        // with sigma=0.9 px PSF blur -> ZERO false AbstainSpectacleGlare!
        let r_mst10_bare = eval_scene(&SpecDiffSceneParams {
            rho_skin: 0.10,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.0,
            psf_sigma: 0.9,
            ..base_live
        });
        assert_eq!(
            r_mst10_bare.corneal_left,
            CornealSpecularStatus::CompactCornealSpot,
            "MST-10 bare sclera must NOT trigger spectacle glare: {r_mst10_bare:?}"
        );
        assert_eq!(
            r_mst10_bare.corneal_right,
            CornealSpecularStatus::CompactCornealSpot
        );
        assert_eq!(r_mst10_bare.status, SpecDiffStatus::LiveConsistent);

        // Identical MST-10 dark skin wearing uncoated glasses -> AbstainSpectacleGlare!
        let r_mst10_glasses = eval_scene(&SpecDiffSceneParams {
            rho_skin: 0.10,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.075,
            psf_sigma: 0.9,
            ..base_live
        });
        assert_eq!(
            r_mst10_glasses.corneal_left,
            CornealSpecularStatus::AbstainSpectacleGlare,
            "MST-10 uncoated glasses must abstain glare: {r_mst10_glasses:?}"
        );
        assert_eq!(
            r_mst10_glasses.corneal_right,
            CornealSpecularStatus::AbstainSpectacleGlare
        );

        let r_light_iris = eval_scene(&SpecDiffSceneParams {
            rho_skin: 0.50,
            rho_iris: 0.30,
            has_cornea: true,
            cornea_f0: 0.008,
            psf_sigma: 1.1,
            ..base_live
        });
        assert_eq!(
            r_light_iris.corneal_left,
            CornealSpecularStatus::AbstainLightIris,
            "r_light_iris={r_light_iris:?}"
        );
        assert_eq!(r_light_iris.status, SpecDiffStatus::LiveConsistent);

        let r_matte = eval_scene(&SpecDiffSceneParams {
            has_cornea: false,
            ..base_live
        });
        assert_eq!(r_matte.corneal_left, CornealSpecularStatus::BroadOrAbsent);
        assert_eq!(r_matte.corneal_right, CornealSpecularStatus::BroadOrAbsent);
        assert_eq!(r_matte.status, SpecDiffStatus::SpoofNoCornealCompactness);

        let r_468 = eval_scene(&SpecDiffSceneParams {
            lm_len: 468,
            ..base_live
        });
        assert_eq!(r_468.corneal_left, CornealSpecularStatus::AbstainLegacy468);
        assert_eq!(r_468.corneal_right, CornealSpecularStatus::AbstainLegacy468);

        let r_closed = eval_scene(&SpecDiffSceneParams {
            ear_scale: 0.15,
            ..base_live
        });
        assert_eq!(
            r_closed.corneal_left,
            CornealSpecularStatus::AbstainEyeClosed
        );
        assert_eq!(
            r_closed.corneal_right,
            CornealSpecularStatus::AbstainEyeClosed
        );

        // Bare fair skin + hazel iris -> CompactCornealSpot.
        let r_hazel = eval_scene(&SpecDiffSceneParams {
            rho_skin: 0.50,
            rho_iris: 0.16,
            ..base_live
        });
        assert_eq!(
            r_hazel.corneal_left,
            CornealSpecularStatus::CompactCornealSpot
        );
        assert_eq!(r_hazel.status, SpecDiffStatus::LiveConsistent);

        // 468-pt landmark drift > 0.04 * IOD abstains cleanly in SpecDiff.
        let SpecDiffPairFixture {
            pose: pose_d,
            landmarks: lm_d,
            bbox: bbox_d,
            base_rgb: base_d,
            flash_rgb: flash_d,
        } = render_specdiff_pair(&SpecDiffSceneParams {
            lm_len: 468,
            ..base_live
        });
        let lm_d_shift: Vec<(f32, f32)> = lm_d.iter().map(|&(x, y)| (x + 12.0, y)).collect();
        let sd_drift = evaluate_specdiff_flash(
            &[ClrFrameInput {
                view: RgbView {
                    data: &base_d,
                    width: base_live.width,
                    height: base_live.height,
                },
                landmarks: &lm_d,
            }],
            &[ClrFrameInput {
                view: RgbView {
                    data: &flash_d,
                    width: base_live.width,
                    height: base_live.height,
                },
                landmarks: &lm_d_shift,
            }],
            &bbox_d,
            &pose_d,
            &cfg,
        );
        assert_eq!(
            sd_drift.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::LandmarkDriftOrBlur)
        );

        // Under-resolved small iris (valid geometry: r_iris = 1.5 px, eye_width = 10.0 px >= 8.0)
        // must fail-safe abstain as AbstainLegacy468 (keeping LiveConsistent, never BroadOrAbsent).
        let SpecDiffPairFixture {
            pose: pose_s,
            landmarks: mut lm_small_iris,
            bbox: bbox_s,
            base_rgb: base_s,
            flash_rgb: flash_s,
        } = render_specdiff_pair(&SpecDiffSceneParams {
            has_cornea: false,
            ..base_live
        });
        let pair_orig = validate_iris_geometry(&lm_small_iris, base_live.width, base_live.height)
            .expect("orig");
        let sin_3pi8 = (3.0 * std::f64::consts::PI / 8.0).sin();
        populate_eye_landmarks(
            &mut lm_small_iris,
            &OFIQ_LEFT_EYE,
            &MEDIAPIPE_LEFT_IRIS,
            pair_orig.left.center_px,
            [5.0, 5.0 * 0.30 / sin_3pi8],
            1.5,
        );
        populate_eye_landmarks(
            &mut lm_small_iris,
            &OFIQ_RIGHT_EYE,
            &MEDIAPIPE_RIGHT_IRIS,
            pair_orig.right.center_px,
            [5.0, 5.0 * 0.30 / sin_3pi8],
            1.5,
        );
        let pair_tiny = validate_iris_geometry(&lm_small_iris, base_live.width, base_live.height)
            .expect("small r_iris=1.5 px with w_eye=10 px is valid geometry");
        assert!(pair_tiny.left.eye_open && (pair_tiny.left.radius_px - 1.5).abs() < 0.05);
        let r_small_iris = evaluate_specdiff_flash(
            &[ClrFrameInput {
                view: RgbView {
                    data: &base_s,
                    width: base_live.width,
                    height: base_live.height,
                },
                landmarks: &lm_small_iris,
            }],
            &[ClrFrameInput {
                view: RgbView {
                    data: &flash_s,
                    width: base_live.width,
                    height: base_live.height,
                },
                landmarks: &lm_small_iris,
            }],
            &bbox_s,
            &pose_s,
            &cfg,
        );
        assert_eq!(
            r_small_iris.corneal_left,
            CornealSpecularStatus::AbstainLegacy468,
            "small iris must fail-safe abstain: {r_small_iris:?}"
        );
        assert_eq!(
            r_small_iris.corneal_right,
            CornealSpecularStatus::AbstainLegacy468
        );
        assert_eq!(r_small_iris.status, SpecDiffStatus::LiveConsistent);
    }

    #[test]
    fn nir_pupil_dark_flux_invariant_under_pedestal_gain_center_glint_gaze_and_catches_glare() {
        let pose = make_pose(0.0, 0.0, 45.0);
        let (lm_open, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.35, 7.0);
        let pair_open = validate_iris_geometry(&lm_open, 320, 240).expect("valid open iris");

        let base_nir = NirRenderParams {
            width: 320,
            height: 240,
            d_pupil: 4.5,
            glint_offset: Some((0, 0)),
            gaze_dx: 0.0,
            gain: 1.0,
            pedestal: 0.0,
            i_iris: 130.0,
            i_pupil: 35.0,
        };

        let base_c = render_nir_eye_frame(&pair_open, &base_nir);
        let con_c = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 3.38,
                ..base_nir
            },
        );
        let m_base_c = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &base_c,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        let m_con_c = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &con_c,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(m_base_c.left.status, NirPupilStatus::Valid, "{m_base_c:?}");
        assert_eq!(m_con_c.left.status, NirPupilStatus::Valid, "{m_con_c:?}");
        let drop_c = (m_base_c.left.pupil_area_ratio - m_con_c.left.pupil_area_ratio)
            / m_base_c.left.pupil_area_ratio;
        assert!(drop_c >= 0.25, "center-glint drop={drop_c}");

        let base_e = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                glint_offset: Some((2, 0)),
                ..base_nir
            },
        );
        let con_e = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 3.38,
                glint_offset: Some((2, 0)),
                ..base_nir
            },
        );
        let m_base_e = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &base_e,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        let m_con_e = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &con_e,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(m_base_e.left.status, NirPupilStatus::Valid);
        assert_eq!(m_con_e.left.status, NirPupilStatus::Valid);
        let drop_e = (m_base_e.left.pupil_area_ratio - m_con_e.left.pupil_area_ratio)
            / m_base_e.left.pupil_area_ratio;
        assert!(drop_e >= 0.30, "edge-glint drop={drop_e}");

        let stat0 = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 5.0,
                glint_offset: Some((2, 0)),
                ..base_nir
            },
        );
        let stat1 = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 5.0,
                glint_offset: Some((2, 0)),
                gain: 0.88,
                pedestal: 20.0,
                ..base_nir
            },
        );
        let ms0 = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &stat0,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        let ms1 = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &stat1,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(ms0.left.status, NirPupilStatus::Valid);
        assert_eq!(ms1.left.status, NirPupilStatus::Valid);
        let rel_drift = (ms1.left.pupil_area_ratio - ms0.left.pupil_area_ratio).abs()
            / ms0.left.pupil_area_ratio;
        assert!(rel_drift < 0.01, "pedestal+gain rel_drift={rel_drift}");

        let gaze = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 5.0,
                glint_offset: Some((2, 0)),
                gaze_dx: 1.5,
                ..base_nir
            },
        );
        let mg = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &gaze,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(mg.left.status, NirPupilStatus::Valid);
        let gaze_err = (mg.left.pupil_area_ratio - ms0.left.pupil_area_ratio).abs()
            / ms0.left.pupil_area_ratio;
        assert!(gaze_err < 0.05, "gaze_err={gaze_err}");

        let (lm_closed, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.15, 7.0);
        let pair_closed = validate_iris_geometry(&lm_closed, 320, 240).expect("closed pair");
        let mc = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &stat0,
                width: 320,
                height: 240,
            },
            &pair_closed,
        );
        assert_eq!(mc.left.status, NirPupilStatus::AbstainEyeClosed);

        let (lm_small, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.35, 4.0);
        let pair_small = validate_iris_geometry(&lm_small, 320, 240).expect("small iris pair");
        let msm = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &stat0,
                width: 320,
                height: 240,
            },
            &pair_small,
        );
        assert_eq!(msm.left.status, NirPupilStatus::AbstainSmallIris);

        let mut orbit_glare = stat0.clone();
        let lcx = pair_open.left.center_px[0].round() as usize;
        let lcy = pair_open.left.center_px[1].round() as usize;
        for y in (lcy - 10)..=(lcy + 10) {
            for x in (lcx - 10)..=(lcx + 10) {
                orbit_glare[y * 320 + x] = 254;
            }
        }
        let mog = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &orbit_glare,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(mog.left.status, NirPupilStatus::AbstainGlassesGlare);
        assert!(mog.left.orbit_railed_frac > NIR_PUPIL_MAX_ORBIT_RAILED_FRAC);

        // Interior iris glare > 0.18 with CLEAN orbit (orbit_railed_frac <= 0.20).
        let mut inner_glare = stat0.clone();
        for dy in -2isize..=2 {
            for dx in -2isize..=3 {
                let x = (lcx as isize + dx) as usize;
                let y = (lcy as isize + dy) as usize;
                inner_glare[y * 320 + x] = 240;
            }
        }
        let mig = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &inner_glare,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(mig.left.status, NirPupilStatus::AbstainGlassesGlare);
        assert!(mig.left.orbit_railed_frac <= NIR_PUPIL_MAX_ORBIT_RAILED_FRAC);
        assert!(mig.left.iris_glint_frac > NIR_PUPIL_MAX_IRIS_GLINT_FRAC);

        let low_con = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil: 5.0,
                glint_offset: None,
                i_iris: 100.0,
                i_pupil: 92.0,
                ..base_nir
            },
        );
        let mlc = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &low_con,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(mlc.left.status, NirPupilStatus::AbstainLowContrast);

        let minv = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &[],
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(minv.left.status, NirPupilStatus::AbstainInvalidRoi);

        // 1 px upper-eyelid erosion: painting dark 0 DN lashes on the upper-lid margin
        // leaves pupil_area_ratio bit-exact unchanged.
        let mut with_lash = stat0.clone();
        let lid_y = pair_open.left.upper_lid_y_px.ceil() as usize;
        for x in (lcx - 10)..=(lcx + 10) {
            with_lash[lid_y * 320 + x] = 0;
        }
        let m_lash = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &with_lash,
                width: 320,
                height: 240,
            },
            &pair_open,
        );
        assert_eq!(m_lash.left.status, NirPupilStatus::Valid);
        assert!(
            (m_lash.left.pupil_area_ratio - ms0.left.pupil_area_ratio).abs() < 1e-12,
            "upper-lid erosion failed to exclude upper-lash row"
        );

        // ADR-0008 log_tag audit across EVERY enum variant in tier2_photometry.
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        let abstains = [
            PhotometryCueAbstain::InvalidInputs,
            PhotometryCueAbstain::AmbientTooBright,
            PhotometryCueAbstain::LowSnrOrDarkSkin,
            PhotometryCueAbstain::DirectionalAmbientUnsupported,
            PhotometryCueAbstain::BackgroundUnavailable,
            PhotometryCueAbstain::AeGainPumpExceeded,
            PhotometryCueAbstain::BackgroundSpillNonUniform,
            PhotometryCueAbstain::FaceSpecularClipped,
            PhotometryCueAbstain::LandmarkDriftOrBlur,
            PhotometryCueAbstain::InsufficientSkinVertices,
        ];
        let mut tags: Vec<&'static str> = Vec::new();
        for a in abstains {
            tags.push(a.log_tag());
            tags.push(ClrStatus::Abstain(a).log_tag());
            tags.push(SpecDiffStatus::Abstain(a).log_tag());
        }
        for s in [
            ClrStatus::LiveConsistent,
            ClrStatus::SpoofPlanarOrCylinder,
            ClrStatus::SpoofGlossyMirrorStep,
        ] {
            tags.push(s.log_tag());
        }
        for c in [
            CornealSpecularStatus::CompactCornealSpot,
            CornealSpecularStatus::BroadOrAbsent,
            CornealSpecularStatus::AbstainSpectacleGlare,
            CornealSpecularStatus::AbstainLightIris,
            CornealSpecularStatus::AbstainEyeClosed,
            CornealSpecularStatus::AbstainLegacy468,
        ] {
            tags.push(c.log_tag());
        }
        for s in [
            SpecDiffStatus::LiveConsistent,
            SpecDiffStatus::SpoofFlatDiffuse,
            SpecDiffStatus::SpoofNoCornealCompactness,
        ] {
            tags.push(s.log_tag());
        }
        for n in [
            NirPupilStatus::Valid,
            NirPupilStatus::AbstainEyeClosed,
            NirPupilStatus::AbstainSmallIris,
            NirPupilStatus::AbstainGlassesGlare,
            NirPupilStatus::AbstainLowContrast,
            NirPupilStatus::AbstainInvalidRoi,
        ] {
            tags.push(n.log_tag());
        }
        for tag in tags {
            assert!(!tag.is_empty() && tag.is_ascii(), "bad tag: {tag}");
            let lower = tag.to_ascii_lowercase();
            for word in forbidden {
                assert!(
                    !lower.contains(word),
                    "ADR-0008 forbidden word '{word}' in log_tag '{tag}'"
                );
            }
        }
    }

    #[test]
    fn adversarial_nan_inf_empty_truncated_inputs_fail_closed_without_panics() {
        let mut bad_pose = make_pose(0.0, 0.0, 45.0);
        bad_pose.yaw_deg = f32::NAN;
        let good_pose = make_pose(0.0, 0.0, 45.0);
        let (lm, bbox) = build_synthetic_landmarks(320, 240, &good_pose, 468, 0.30, 7.0);
        let tiny_buf = [0u8; 10];
        let trunc = [ClrFrameInput {
            view: RgbView {
                data: &tiny_buf,
                width: 320,
                height: 240,
            },
            landmarks: &lm,
        }];
        let clr_cfg = SplitScreenClrConfig::default();
        let sd_cfg = SpecDiffConfig::default();

        // Empty slices.
        assert_eq!(
            evaluate_split_screen_clr(&[], &[], &[], &bbox, &good_pose, &clr_cfg).status,
            ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        assert_eq!(
            evaluate_specdiff_flash(&[], &[], &bbox, &good_pose, &sd_cfg).status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );

        // Truncated buffers.
        assert_eq!(
            evaluate_split_screen_clr(&trunc, &trunc, &trunc, &bbox, &good_pose, &clr_cfg).status,
            ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        assert_eq!(
            evaluate_specdiff_flash(&trunc, &trunc, &bbox, &good_pose, &sd_cfg).status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );

        // NaN pose, NaN bbox, NaN config.
        let ok_buf = vec![128u8; 320 * 240 * 3];
        let ok_frame = [ClrFrameInput {
            view: RgbView {
                data: &ok_buf,
                width: 320,
                height: 240,
            },
            landmarks: &lm,
        }];
        assert_eq!(
            evaluate_split_screen_clr(&ok_frame, &ok_frame, &ok_frame, &bbox, &bad_pose, &clr_cfg)
                .status,
            ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        assert_eq!(
            evaluate_specdiff_flash(
                &ok_frame,
                &ok_frame,
                &[f32::NAN, 0.0, 100.0, 100.0],
                &good_pose,
                &sd_cfg
            )
            .status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        let bad_clr_cfg = SplitScreenClrConfig {
            min_r_half_dark: f64::NAN,
            ..clr_cfg
        };
        assert_eq!(
            evaluate_split_screen_clr(
                &ok_frame,
                &ok_frame,
                &ok_frame,
                &bbox,
                &good_pose,
                &bad_clr_cfg
            )
            .status,
            ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        let bad_sd_cfg = SpecDiffConfig {
            min_r_flash: f64::INFINITY,
            ..sd_cfg
        };
        assert_eq!(
            evaluate_specdiff_flash(&ok_frame, &ok_frame, &bbox, &good_pose, &bad_sd_cfg).status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );

        // Adversarial NIR frames: 0x0, 1x1, corner-centered eyes, and overflow-scale radii.
        let (lm478, _) = build_synthetic_landmarks(320, 240, &good_pose, 478, 0.35, 7.0);
        let base_pair = validate_iris_geometry(&lm478, 320, 240).expect("valid pair");

        let nir_zero = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &[],
                width: 0,
                height: 0,
            },
            &base_pair,
        );
        assert_eq!(nir_zero.left.status, NirPupilStatus::AbstainInvalidRoi);
        assert_eq!(nir_zero.right.status, NirPupilStatus::AbstainInvalidRoi);

        let mut corner_pair = base_pair;
        corner_pair.left.center_px = [0.0, 0.0];
        corner_pair.left.upper_lid_y_px = 0.0;
        corner_pair.right.center_px = [0.0, 0.0];
        corner_pair.right.upper_lid_y_px = 0.0;
        let nir_1x1 = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &[120u8],
                width: 1,
                height: 1,
            },
            &corner_pair,
        );
        assert_eq!(nir_1x1.left.status, NirPupilStatus::AbstainInvalidRoi);
        assert_eq!(nir_1x1.right.status, NirPupilStatus::AbstainInvalidRoi);

        let full_grey = vec![120u8; 320 * 240];
        let mut corners_320 = base_pair;
        corners_320.left.center_px = [0.0, 0.0];
        corners_320.right.center_px = [319.0, 239.0];
        let nir_corners = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &full_grey,
                width: 320,
                height: 240,
            },
            &corners_320,
        );
        assert_eq!(nir_corners.left.status, NirPupilStatus::AbstainInvalidRoi);
        assert_eq!(nir_corners.right.status, NirPupilStatus::AbstainInvalidRoi);

        // Extreme radius_px = 1e200 (iris_area overflows to +inf) and 1e308 (r_orb overflows).
        let mut huge_r_pair = base_pair;
        huge_r_pair.left.radius_px = 1e200;
        huge_r_pair.left.diameter_px = 2e200;
        huge_r_pair.right.radius_px = 1e308;
        huge_r_pair.right.diameter_px = 1e308;
        let mut contrast_grey = full_grey;
        let lcx = base_pair.left.center_px[0].round() as usize;
        let lcy = base_pair.left.center_px[1].round() as usize;
        for dy in -2isize..=2 {
            for dx in -2isize..=2 {
                let x = (lcx as isize + dx) as usize;
                let y = (lcy as isize + dy) as usize;
                contrast_grey[y * 320 + x] = 20;
            }
        }
        let nir_huge = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &contrast_grey,
                width: 320,
                height: 240,
            },
            &huge_r_pair,
        );
        assert_eq!(nir_huge.left.status, NirPupilStatus::AbstainInvalidRoi);
        assert_eq!(nir_huge.right.status, NirPupilStatus::AbstainInvalidRoi);
    }

    #[test]
    fn iris_validation_rejects_collapsed_rings_and_specdiff_checks_baseline_clipping() {
        let params = SpecDiffSceneParams {
            width: 640,
            height: 480,
            is_flat: false,
            amb_dir: [0.0, 0.0, 1.0],
            amb_weight: 0.0,
            rho_skin: 0.50,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.0,
            psf_sigma: 0.9,
            bg_lin: 0.08,
            bg_gain: [1.0, 1.0, 1.0],
            bg_quad_spill: false,
            tight_crop: false,
            lm_len: 478,
            ear_scale: 0.30,
        };
        let sd_scene = render_specdiff_pair(&params);

        // 1. Spatially collapsed iris rings (4 coincident points or collinear pair)
        // must return DegenerateIrisRing even though center distances are identical.
        assert!(validate_iris_geometry(&sd_scene.landmarks, params.width, params.height).is_ok());

        let mut coincident = sd_scene.landmarks.clone();
        let p469 = coincident[469];
        coincident[470] = p469;
        coincident[471] = p469;
        coincident[472] = p469;
        assert_eq!(
            validate_iris_geometry(&coincident, params.width, params.height),
            Err(IrisValidationError::DegenerateIrisRing)
        );

        let mut collinear = sd_scene.landmarks.clone();
        collinear[470] = collinear[469];
        collinear[472] = collinear[471];
        assert_eq!(
            validate_iris_geometry(&collinear, params.width, params.height),
            Err(IrisValidationError::DegenerateIrisRing)
        );

        // 2. SpecDiff must enforce max_clipped_face_frac on frames_base as well as frames_flash.
        let cfg = SpecDiffConfig::default();
        let clean_base = ClrFrameInput {
            view: RgbView {
                data: &sd_scene.base_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &sd_scene.landmarks,
        };
        let clean_flash = [ClrFrameInput {
            view: RgbView {
                data: &sd_scene.flash_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &sd_scene.landmarks,
        }];
        let clean_rep = evaluate_specdiff_flash(
            &[clean_base],
            &clean_flash,
            &sd_scene.bbox,
            &sd_scene.pose,
            &cfg,
        );
        assert_eq!(clean_rep.status, SpecDiffStatus::LiveConsistent);

        // Clip top third of the baseline face core to 255 while keeping flash clean.
        let mut clipped_base_rgb = sd_scene.base_rgb.clone();
        let bx0 = sd_scene.bbox[0].floor().max(0.0) as usize;
        let by0 = sd_scene.bbox[1].floor().max(0.0) as usize;
        let bx1 = sd_scene.bbox[2].ceil().min(params.width as f32) as usize;
        let by1 = sd_scene.bbox[3].ceil().min(params.height as f32) as usize;
        let clip_y1 = by0 + (by1 - by0) / 3;
        for y in by0..clip_y1 {
            for x in bx0..bx1 {
                let off = (y * params.width as usize + x) * 3;
                clipped_base_rgb[off] = 255;
                clipped_base_rgb[off + 1] = 255;
                clipped_base_rgb[off + 2] = 255;
            }
        }
        let clipped_base = ClrFrameInput {
            view: RgbView {
                data: &clipped_base_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &sd_scene.landmarks,
        };
        let clipped_rep = evaluate_specdiff_flash(
            &[clipped_base],
            &clean_flash,
            &sd_scene.bbox,
            &sd_scene.pose,
            &cfg,
        );
        assert_eq!(
            clipped_rep.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::FaceSpecularClipped)
        );
        assert!(
            clipped_rep.clipped_face_frac > cfg.max_clipped_face_frac,
            "baseline face-core clipping must be measured, got {}",
            clipped_rep.clipped_face_frac
        );
    }

    #[test]
    fn phase5b_corneal_saccade_display_geometry_z_symmetry_and_equal_flux_mirror() {
        // 1. Per-frame 478-pt eye alignment preserves CompactCornealSpot across a 3 px saccade
        // where unaligned frame averaging smears the Purkinje highlight into BroadOrAbsent.
        let params = SpecDiffSceneParams {
            width: 640,
            height: 480,
            is_flat: false,
            amb_dir: [0.0, 0.0, 1.0],
            amb_weight: 0.0,
            rho_skin: 0.50,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.0,
            psf_sigma: 0.9,
            bg_lin: 0.08,
            bg_gain: [1.0, 1.0, 1.0],
            bg_quad_spill: false,
            tight_crop: false,
            lm_len: 478,
            ear_scale: 0.30,
        };
        let scene = render_specdiff_pair(&params);
        let shift_x = 3isize;
        let shift_buf = |src: &[u8], dx: isize| -> Vec<u8> {
            let w = params.width as usize;
            let h = params.height as usize;
            let mut dst = vec![0u8; src.len()];
            for y in 0..h {
                for x in 0..w {
                    let sx = (x as isize - dx).clamp(0, w as isize - 1) as usize;
                    let d = (y * w + x) * 3;
                    let s = (y * w + sx) * 3;
                    dst[d..d + 3].copy_from_slice(&src[s..s + 3]);
                }
            }
            dst
        };
        let flash_shifted = shift_buf(&scene.flash_rgb, shift_x);
        let mut lm_shifted = scene.landmarks.clone();
        for p in &mut lm_shifted {
            p.0 += shift_x as f32;
        }
        let sd_cfg = SpecDiffConfig::default();
        let base_in = [ClrFrameInput {
            view: RgbView {
                data: &scene.base_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &scene.landmarks,
        }];
        let flash_in = [
            ClrFrameInput {
                view: RgbView {
                    data: &scene.flash_rgb,
                    width: params.width,
                    height: params.height,
                },
                landmarks: &scene.landmarks,
            },
            ClrFrameInput {
                view: RgbView {
                    data: &flash_shifted,
                    width: params.width,
                    height: params.height,
                },
                landmarks: &lm_shifted,
            },
        ];
        let aligned_rep =
            evaluate_specdiff_flash(&base_in, &flash_in, &scene.bbox, &scene.pose, &sd_cfg);
        assert_eq!(
            aligned_rep.corneal_left,
            CornealSpecularStatus::CompactCornealSpot,
            "3 px saccade must keep left compact corneal spot: {aligned_rep:?}"
        );
        assert_eq!(
            aligned_rep.corneal_right,
            CornealSpecularStatus::CompactCornealSpot,
            "3 px saccade must keep right compact corneal spot: {aligned_rep:?}"
        );

        // Out-of-bounds shifted frame must abstain AbstainLegacy468 rather than clamping.
        let shift_left = scene.landmarks[MEDIAPIPE_LEFT_IRIS[0]].0 - 1.0;
        let mut oob_lm = scene.landmarks.clone();
        for p in &mut oob_lm {
            p.0 -= shift_left;
        }
        let base_oob = [ClrFrameInput {
            view: RgbView {
                data: &scene.base_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &oob_lm,
        }];
        let oob_rep =
            evaluate_specdiff_flash(&base_oob, &flash_in[..1], &scene.bbox, &scene.pose, &sd_cfg);
        assert_eq!(
            oob_rep.corneal_left,
            CornealSpecularStatus::AbstainLegacy468
        );

        // Closed base frame eye must abstain AbstainEyeClosed.
        let (lm_closed, _) =
            build_synthetic_landmarks(params.width, params.height, &scene.pose, 478, 0.12, 7.0);
        let base_closed = [ClrFrameInput {
            view: RgbView {
                data: &scene.base_rgb,
                width: params.width,
                height: params.height,
            },
            landmarks: &lm_closed,
        }];
        let closed_rep = evaluate_specdiff_flash(
            &base_closed,
            &flash_in[..1],
            &scene.bbox,
            &scene.pose,
            &sd_cfg,
        );
        assert_eq!(
            closed_rep.corneal_left,
            CornealSpecularStatus::AbstainEyeClosed
        );

        // 2. DisplayGeometryCm bounds validation and desktop monitor (60x34 cm) + (tx, ty) shift.
        let desktop_geom = DisplayGeometryCm {
            width_cm: 60.0,
            height_cm: 34.0,
            camera_offset_x_cm: 4.0,
            camera_offset_y_cm: 2.0,
        };
        assert!(desktop_geom.is_valid());
        let bad_geom = DisplayGeometryCm {
            camera_offset_x_cm: 101.0,
            ..desktop_geom
        };
        assert!(!bad_geom.is_valid());
        let c_laptop = analytical_flat_plane_clr(8.0, -4.0, 45.0, &DisplayGeometryCm::default());
        let c_desktop = analytical_flat_plane_clr(8.0, -4.0, 45.0, &desktop_geom);
        assert!(
            (c_desktop - c_laptop).abs() > 0.02,
            "desktop monitor geometry must alter analytical flat-plane C_LR: laptop={c_laptop} desktop={c_desktop}"
        );
        let bad_cfg = SplitScreenClrConfig {
            display_geometry: bad_geom,
            ..SplitScreenClrConfig::default()
        };
        let clr_p = ClrRenderParams {
            width: 320,
            height: 240,
            pose: Pose3D {
                translation_cm: [8.0, -4.0, 45.0],
                ..make_pose(0.0, 0.0, 45.0)
            },
            surface: ClrSurface::Real3D,
            albedo: 0.25,
            screen_scale: 0.18,
            amb_to_screen: 0.2,
            bg_lin: 0.06,
            bg_gain_pos: [1.0; 3],
            bg_gain_neg: [1.0; 3],
            sigma_dn: 0.5,
            equal_flux_base: false,
            lm_len: 468,
        };
        let clr_fx = render_clr_triplet(&clr_p, 1, 9);
        let fbc = [ClrFrameInput {
            view: RgbView {
                data: &clr_fx.base[0],
                width: 320,
                height: 240,
            },
            landmarks: &clr_fx.landmarks,
        }];
        let fpc = [ClrFrameInput {
            view: RgbView {
                data: &clr_fx.pos[0],
                width: 320,
                height: 240,
            },
            landmarks: &clr_fx.landmarks,
        }];
        let fnc = [ClrFrameInput {
            view: RgbView {
                data: &clr_fx.neg[0],
                width: 320,
                height: 240,
            },
            landmarks: &clr_fx.landmarks,
        }];
        assert_eq!(
            evaluate_split_screen_clr(&fbc, &fpc, &fnc, &clr_fx.bbox, &clr_p.pose, &bad_cfg).status,
            ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs)
        );
        let desktop_cfg = SplitScreenClrConfig {
            display_geometry: desktop_geom,
            ..SplitScreenClrConfig::default()
        };
        let desk_rep =
            evaluate_split_screen_clr(&fbc, &fpc, &fnc, &clr_fx.bbox, &clr_p.pose, &desktop_cfg);
        assert!(desk_rep.valid_vertices >= desktop_cfg.min_valid_vertices);

        // 3. Symmetric Z-axis directional ambient guard rejects strongly negative rz/sz.
        let neg_z_params = SpecDiffSceneParams {
            amb_dir: [0.0, 0.0, 1.0],
            amb_weight: 0.0,
            ..params
        };
        let mut neg_z_scene = render_specdiff_pair(&neg_z_params);
        let w = neg_z_params.width as usize;
        let h = neg_z_params.height as usize;
        let bx0 = neg_z_scene.bbox[0].floor().max(0.0) as usize;
        let by0 = neg_z_scene.bbox[1].floor().max(0.0) as usize;
        let bx1 = (neg_z_scene.bbox[2].ceil() as usize).min(w);
        let by1 = (neg_z_scene.bbox[3].ceil() as usize).min(h);
        let mut v_pts = [(0.0_f64, 0.0_f64, 0.0_f64); 82];
        for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
            let nt = viewer_normal(&neg_z_scene.pose, v.n_w).expect("normal");
            let (mx, my) = neg_z_scene.landmarks[usize::from(v.id)];
            // Strictly decreasing baseline radiance with n_z so rz ~ -1.0 and sz < -0.35.
            let lin = (0.35 * (1.0 - 0.85 * nt[2].max(0.0))).clamp(0.02, 0.35);
            let srgb = if lin <= 0.003_130_8 {
                lin * 12.92
            } else {
                1.055 * lin.powf(1.0 / 2.4) - 0.055
            };
            v_pts[i] = (
                f64::from(mx),
                f64::from(my),
                (srgb * 255.0).round().clamp(1.0, 240.0),
            );
        }
        // Paint Voronoi patches over face bbox, leaving disjoint background untouched for gain rescue.
        for y in by0..by1 {
            let yf = y as f64;
            for x in bx0..bx1 {
                let xf = x as f64;
                let mut best_d = f64::INFINITY;
                let mut best_v = 128u8;
                for &(mx, my, u) in &v_pts {
                    let d = (xf - mx) * (xf - mx) + (yf - my) * (yf - my);
                    if d < best_d {
                        best_d = d;
                        best_v = u as u8;
                    }
                }
                let off = (y * w + x) * 3;
                neg_z_scene.base_rgb[off] = best_v;
                neg_z_scene.base_rgb[off + 1] = best_v;
                neg_z_scene.base_rgb[off + 2] = best_v;
            }
        }
        let nz_base = [ClrFrameInput {
            view: RgbView {
                data: &neg_z_scene.base_rgb,
                width: neg_z_params.width,
                height: neg_z_params.height,
            },
            landmarks: &neg_z_scene.landmarks,
        }];
        let nz_flash = [ClrFrameInput {
            view: RgbView {
                data: &neg_z_scene.flash_rgb,
                width: neg_z_params.width,
                height: neg_z_params.height,
            },
            landmarks: &neg_z_scene.landmarks,
        }];
        let nz_rep = evaluate_specdiff_flash(
            &nz_base,
            &nz_flash,
            &neg_z_scene.bbox,
            &neg_z_scene.pose,
            &sd_cfg,
        );
        assert_eq!(
            nz_rep.status,
            SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
            "strongly negative Z-axis baseline slope must abstain symmetrically: {nz_rep:?}"
        );
        assert!(nz_rep.baseline_slope_z < -sd_cfg.max_baseline_slope_yz);

        // 4. EqualFluxNeutral mirror-step classification uses min_nose_dipole_equal_flux (0.055),
        // not the dark-baseline 0.10 floor.
        let eq_mirror_p = ClrRenderParams {
            width: 320,
            height: 240,
            pose: make_pose(0.0, 0.0, 45.0),
            surface: ClrSurface::GlossyMirrorStep { width_cm: 0.8 },
            albedo: 0.45,
            screen_scale: 0.30,
            amb_to_screen: 1.0,
            bg_lin: 0.08,
            bg_gain_pos: [1.0, 1.0, 1.0],
            bg_gain_neg: [1.0, 1.0, 1.0],
            sigma_dn: 0.0,
            equal_flux_base: true,
            lm_len: 468,
        };
        let eq_fx = render_clr_triplet(&eq_mirror_p, 2, 404);
        let eq_fb: Vec<_> = eq_fx
            .base
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &eq_fx.landmarks,
            })
            .collect();
        let eq_fp: Vec<_> = eq_fx
            .pos
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &eq_fx.landmarks,
            })
            .collect();
        let eq_fn: Vec<_> = eq_fx
            .neg
            .iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width: 320,
                    height: 240,
                },
                landmarks: &eq_fx.landmarks,
            })
            .collect();
        let eq_cfg = SplitScreenClrConfig {
            baseline_mode: SplitBaselineMode::EqualFluxNeutral,
            ..SplitScreenClrConfig::default()
        };
        let eq_rep = evaluate_split_screen_clr(
            &eq_fb,
            &eq_fp,
            &eq_fn,
            &eq_fx.bbox,
            &eq_mirror_p.pose,
            &eq_cfg,
        );
        assert_eq!(
            eq_rep.status,
            ClrStatus::SpoofGlossyMirrorStep,
            "EqualFluxNeutral glossy mirror must classify as SpoofGlossyMirrorStep: {eq_rep:?}"
        );
    }
}
