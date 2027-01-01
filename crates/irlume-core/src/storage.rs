// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-user face enrollment: up to 3 named face profiles, each holding multiple
//! named scans (Windows-Hello-style "improve recognition"). Stored as JSON under
//! the state dir (`IRLUME_STATE_DIR`, else `$HOME/.local/share/irlume` for dev,
//! else `/var/lib/irlume`), mode 0600. We store L2-normalized embeddings, never
//! raw images. The old single-profile format is migrated transparently on load.

use crate::account::{Account, Owner, Record};
use crate::{crypto, template_key};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Max face profiles per account, one per person (e.g. self / a partner / a
/// trusted person). A face can only own one profile, so appearance variants
/// (glasses, lighting) are extra scans on that person's profile, not new
/// profiles. A 4th person requires deleting one.
pub const MAX_PROFILES: usize = 3;
/// Max scans per profile: one fresh enrollment plus four improve-recognition
/// rounds ([`DEFAULT_ENROLL_SCANS`] + 4 x [`IMPROVE_SCANS`]). Raised from 5:
/// scans now also feed the per-profile IR calibration fit (ADR-0004). The cap
/// is set where the 2026-07-15 enrollment-size sweep plateaued: calibrated
/// FRR at the production threshold improves steeply from 5 scans (25%) to 15
/// (17%) and flattens by 30 (16%), while past ~30 the fit's growing rank
/// starts to nudge impostor scores upward (FAR@0.40 0.14%→0.42% by 50) for
/// zero FRR gain. Best-of-N FAR inflation stays bounded by
/// [`crate::scaled_threshold`] (+0.074 at 30, under the +0.10 cap).
pub const MAX_SCANS_PER_PROFILE: usize = 30;
/// Scans captured by a fresh enrollment to bootstrap solid recognition and a
/// usable first calibration fit. 10 is the measured knee, not a round number:
/// the 2026-07-15 calibrated cross-condition sweep improves FRR steeply from
/// 5 scans (25%) through ~10 and plateaus by 15 (17%); the 2026-08-23 CBSR
/// deployment-shaped OR-arm N-sweep (dark-path bars, within-session split)
/// is N-insensitive from 5-13 (FAR 3.5-4.0e-4, FRR 0.5-0.7% — noise), so the
/// binding constraint is CROSS-CONDITION coverage + the per-user calibration
/// fit (k=5 fit pairs beat k=3, ADR-0004 Tufts arm), which need headroom
/// above the MIN_FIT_PAIRS floor. Lowering to 5 buys ~15s of enrollment time
/// and costs ~7-8pp of hard-condition FRR; do not.
pub const DEFAULT_ENROLL_SCANS: usize = 10;
/// Scans added per improve-recognition round.
pub const IMPROVE_SCANS: usize = 5;

/// One quality-gated capture under a profile. `rgb` is a 512-D L2-normalized
/// AuraFace embedding; `ir` is the IR-face embedding for dark operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaceScan {
    pub name: String,
    pub rgb: Vec<f32>,
    #[serde(default)]
    pub ir: Option<Vec<f32>>,
    /// Embedding space `ir` lives in: `"raw"` (no adapter) or
    /// `"adapter:<sha256 prefix>"` of the adapter that produced it. Templates
    /// only match probes from the same space, so swapping or removing the
    /// adapter can never silently score against stale-space templates.
    /// `None` = unknown IR pipeline; retained for loading old enrollments,
    /// but excluded from IR matching and calibration.
    #[serde(default)]
    pub ir_space: Option<String>,
    /// The RECOGNIZER that produced `rgb` (and, before any adapter, `ir`),
    /// as `"embed:<sha256>"` of its weights (full digest: this tag exists to
    /// resist an adversarial model, and a truncated hash halves per character).
    ///
    /// Cosine similarity is only meaningful WITHIN one embedding space. A
    /// different recognizer produces a different space, so comparing a fresh
    /// probe against these templates yields a number with no interpretation
    /// that may land either side of the threshold, granting or denying at
    /// random. `ir_space` already guards the adapter for the same reason;
    /// this guards the model underneath it, which #276 needs before any
    /// user-supplied recognizer can be considered and which a change to the
    /// shipped weights would need regardless.
    ///
    /// `None` = scan predates this tagging, which means exactly one recognizer
    /// can have produced it: the historically shipped one. Compatibility is
    /// decided by [`recognizer_space_matches`], which accepts `None` only when
    /// the running recognizer IS [`LEGACY_RECOGNIZER_SPACE`]. IR adapter
    /// provenance is independent: an absent `ir_space` remains unknown.
    #[serde(default)]
    pub embed_space: Option<String>,
    /// Per-scan IR liveness calibration: the center/edge brightness ratio of the
    /// face region at capture, and the face brightness. The on-disk key stays
    /// `ir_depth` (the name it shipped under) so an enrollment written here still
    /// loads on an older binary; renaming the key would make a downgrade read the
    /// field as absent, which silently drops this user's fitted ratio floor.
    #[serde(default, rename = "ir_depth")]
    pub ir_center_edge_ratio: f32,
    #[serde(default)]
    pub ir_brightness: f32,
    /// Head `pitch_frac` at capture. The median across scans is this user's
    /// frontal neutral, used to CENTRE the enrollment framing band on their
    /// camera (a below-eye laptop cam reads pitch high even when level). 0.0 =
    /// not recorded (pre-calibration scan); ignored by [`Enrollment::pitch_neutral`].
    #[serde(default)]
    pub pitch: f32,
    /// When the scan was captured, in unix seconds (ADR-0030 §2: Faces shows
    /// each camera's capture date range). Display metadata, never a matching
    /// input. `None` for a scan that predates the field or was captured with
    /// the clock before the epoch. Omitted when absent, so an older scan
    /// re-serialises byte for byte: on a host without a TPM key the file is
    /// that plaintext, and a rewrite that changes nothing else leaves the
    /// bytes the added cameras' snapshot binding hashes as they were (an
    /// encrypted store changes on every write through its fresh nonce, a
    /// cost ADR-0024 accepts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<u64>,
    /// Signed horizontal head yaw (`HeadPose::yaw_signed`, in non-mirrored
    /// image space: negative = nose toward image-left / person turned right,
    /// positive = nose toward image-right / person turned left) at capture.
    /// Display and coverage metadata only, never a matching input. Omitted when
    /// absent so legacy scans re-serialize byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaw: Option<f32>,
    /// Mean 8-bit RGB frame brightness (`0.0..=255.0`) at capture. Display and
    /// coverage metadata only, never a matching input. Omitted when absent so
    /// legacy scans re-serialize byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rgb_brightness: Option<f32>,
    /// Whether ambient room light dominated the IR burst at capture. Display
    /// and coverage metadata only, never a matching input. Omitted when absent
    /// so legacy scans re-serialize byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_lit: Option<bool>,
    /// Generational refresh cohort (`None` or `Some(0)` = baseline generation 0;
    /// `Some(g)` with `g >= 1` = explicit generational refresh round `g`,
    /// ADR-0005 amendment 2026-12-19). Omitted when `None` so legacy and
    /// pre-refresh scans re-serialize byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u32>,
}

/// Now as unix seconds for a scan's [`FaceScan::captured_at`]; `None` when
/// the clock reads before the epoch, so a broken clock records no date
/// rather than 1970.
#[must_use]
pub fn capture_time_now() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
        .filter(|&secs| secs > 0)
}

/// A face profile: a named set of scans of one face.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaceProfile {
    pub name: String,
    pub scans: Vec<FaceScan>,
    /// The LEGACY single calibration slot: the shipped recognizer's
    /// calibration, and the only one an irlume older than per-model keying
    /// can read. Kept in step with `ir_calibs[LEGACY_RECOGNIZER_SPACE]` so a
    /// downgrade still finds it. New code reads [`Self::calib_for`].
    #[serde(default)]
    pub ir_calib: Option<crate::calib::IrCalibration>,
    /// Per-profile IR calibration (ADR-0004) KEYED BY RECOGNIZER, fitted from
    /// this profile's own scan pairs at enroll/add-scan time. Only fitted and
    /// applied when no global IR adapter is loaded (raw embedding space).
    ///
    /// Keyed because a calibration maps one recognizer's IR embeddings onto
    /// its own RGB embeddings: applying model A's calibration to model B's
    /// templates puts uninterpretable numbers into the matcher. A single slot
    /// was silently overwritten by a refit under whichever model happened to
    /// be loaded (#288), which is what made switching models corrupt the
    /// calibration of the model you switched away from.
    #[serde(default)]
    pub ir_calibs: std::collections::BTreeMap<String, crate::calib::IrCalibration>,
    /// Additive per-profile isometric IR calibration (Phase 1A, ADR-0004) keyed
    /// by recognizer. Omitted when empty so downgrades to `<= v0.21.0` and
    /// uncalibrated profiles stay byte-identical and deserialize cleanly.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub ir_calibs_v2: std::collections::BTreeMap<String, crate::calib::IsometricCalibration>,
}

impl FaceProfile {
    /// How many of this profile's scans belong to `space`.
    ///
    /// The scan limit is counted per recognizer, not per profile, because the
    /// limit exists to bound false-accept inflation from taking the best of N
    /// templates, and a comparison only ever ranges over one embedding space
    /// (#288). Ten scans under each of two recognizers is two independent
    /// best-of-ten operations, and a profile full of one model's scans must
    /// still be able to hold another's.
    pub fn scans_in(&self, space: &str) -> usize {
        self.scans
            .iter()
            .filter(|s| recognizer_space_matches(s.embed_space.as_deref(), space))
            .count()
    }

    /// Highest recorded scan generation among scans compatible with `space`
    /// (`None` counts as generation `0`).
    #[must_use]
    pub fn max_generation_in(&self, space: &str) -> u32 {
        self.scans
            .iter()
            .filter(|s| recognizer_space_matches(s.embed_space.as_deref(), space))
            .map(|s| s.generation.unwrap_or(0))
            .max()
            .unwrap_or(0)
    }

    /// Next generational refresh round for scans compatible with `space`
    /// (`max_generation_in(space).saturating_add(1)`).
    #[must_use]
    pub fn next_generation_in(&self, space: &str) -> u32 {
        self.max_generation_in(space).saturating_add(1)
    }

    /// Maximum scans replaceable in one explicit generational refresh round
    /// `next_gen` (ADR-0005 amendment 2026-12-19): decays as
    /// `MAX_SCANS_PER_PROFILE / (next_gen + 1).min(10)` with a floor of `1`
    /// (gen 1 -> 15, gen 2 -> 10, gen 3 -> 7, ..., gen >= 7 -> 3).
    #[must_use]
    pub fn generational_refresh_budget(next_gen: u32) -> usize {
        let divisor = usize::try_from(next_gen.saturating_add(1).min(10)).unwrap_or(10);
        (MAX_SCANS_PER_PROFILE / divisor).max(1)
    }

    /// Indices into `self.scans` of scans compatible with `space` that are
    /// eligible for generational eviction, ordered oldest-first by
    /// `(generation, scan_index)`.
    ///
    /// Permanently preserves the first [`DEFAULT_ENROLL_SCANS`] baseline gen-0
    /// scans in `space` and never includes scans from another recognizer space.
    /// All `gen >= 1` scans in `space`, plus any gen-0 scans in `space` beyond
    /// the first [`DEFAULT_ENROLL_SCANS`] baseline gen-0 scans, are eligible.
    #[must_use]
    pub fn evictable_indices_in(&self, space: &str) -> Vec<usize> {
        let mut seen_gen0 = 0usize;
        let mut eligible: Vec<(u32, usize)> = Vec::new();
        for (idx, scan) in self.scans.iter().enumerate() {
            if !recognizer_space_matches(scan.embed_space.as_deref(), space) {
                continue;
            }
            let gen = scan.generation.unwrap_or(0);
            if gen == 0 {
                if seen_gen0 < DEFAULT_ENROLL_SCANS {
                    seen_gen0 += 1;
                    continue;
                }
                seen_gen0 += 1;
            }
            eligible.push((gen, idx));
        }
        eligible.sort_unstable();
        eligible.into_iter().map(|(_, idx)| idx).collect()
    }

    /// Evict up to `count` oldest eligible scans compatible with `space`,
    /// returning the number of scans removed. Preserves the relative order of
    /// all remaining scans, the protected baseline floor, and all scans from
    /// other recognizer spaces.
    pub fn evict_oldest_in(&mut self, space: &str, count: usize) -> usize {
        if count == 0 {
            return 0;
        }
        let eligible = self.evictable_indices_in(space);
        let remove_count = count.min(eligible.len());
        if remove_count == 0 {
            return 0;
        }
        let mut remove = vec![false; self.scans.len()];
        for &idx in &eligible[..remove_count] {
            remove[idx] = true;
        }
        let mut i = 0usize;
        self.scans.retain(|_| {
            let keep = !remove[i];
            i += 1;
            keep
        });
        remove_count
    }

    /// Compute deterministic pose and lighting bucket coverage strictly over
    /// scans compatible with `space` (same filter as [`Self::scans_in`]).
    ///
    /// Display and enrollment-guidance metadata only; never a matching input.
    /// Legacy scans lacking `yaw`, `rgb_brightness`, and `ambient_lit` do not
    /// increment `classified_scans`, and non-finite or unrecorded (`pitch == 0.0`)
    /// values are ignored.
    #[must_use]
    pub fn coverage_in(&self, space: &str) -> irlume_common::ProfileCoverage {
        const YAW_CENTER_LIMIT: f32 = 0.10;
        // Frontal enrollment envelope (`FRAME_YAW_ASYM_MAX = 0.36`, `PITCH_TOL = 0.13`
        // in `irlume-auth`), split evenly into 6 heuristic 2D-ratio bins (not degree-
        // calibrated Euler angles).
        const YAW_BIN_HALF_RANGE: f64 = 0.36;
        const PITCH_DEFAULT_NEUTRAL: f32 = 0.50;
        const PITCH_LEVEL_TOL: f32 = 0.08;
        const PITCH_BIN_HALF_RANGE: f64 = 0.13;
        const RGB_DIM_MAX: f32 = 70.0;
        const RGB_BRIGHT_MIN: f32 = 170.0;

        fn histogram_bin_6(value: f32, min: f64, max: f64) -> usize {
            let v = f64::from(value);
            let span = max - min;
            if !v.is_finite() || !span.is_finite() || span <= 0.0 || v <= min {
                return 0;
            }
            if v >= max {
                return 5;
            }
            let frac = (v - min) / span;
            ((frac * 6.0).floor() as usize).min(5)
        }

        let matching: Vec<&FaceScan> = self
            .scans
            .iter()
            .filter(|s| recognizer_space_matches(s.embed_space.as_deref(), space))
            .collect();

        let mut pitches: Vec<f32> = matching
            .iter()
            .map(|s| s.pitch)
            .filter(|&p| p.is_finite() && p > 0.0)
            .collect();
        let pitch_neutral = if pitches.len() >= 2 {
            pitches.sort_by(f32::total_cmp);
            pitches[pitches.len() / 2]
        } else {
            PITCH_DEFAULT_NEUTRAL
        };
        let pitch_lo = pitch_neutral - PITCH_LEVEL_TOL;
        let pitch_hi = pitch_neutral + PITCH_LEVEL_TOL;
        let pitch_bin_min = f64::from(pitch_neutral) - PITCH_BIN_HALF_RANGE;
        let pitch_bin_max = f64::from(pitch_neutral) + PITCH_BIN_HALF_RANGE;

        let mut cov = irlume_common::ProfileCoverage {
            total_scans: matching.len(),
            max_scans: MAX_SCANS_PER_PROFILE,
            classified_scans: 0,
            yaw: irlume_common::PoseYawBuckets::default(),
            pitch: irlume_common::PosePitchBuckets::default(),
            lighting: irlume_common::LightingBuckets::default(),
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        let mut yaw_bins = [0usize; 6];
        let mut saw_yaw = false;
        let mut pitch_bins = [0usize; 6];
        let mut saw_pitch = false;

        for s in matching {
            let has_yaw = if let Some(yaw) = s.yaw.filter(|v| v.is_finite()) {
                // `HeadPose::yaw_signed` is in non-mirrored image space:
                // negative = nose toward image-left (user turned their right),
                // positive = nose toward image-right (user turned their left).
                if yaw < -YAW_CENTER_LIMIT {
                    cov.yaw.right += 1;
                } else if yaw > YAW_CENTER_LIMIT {
                    cov.yaw.left += 1;
                } else {
                    cov.yaw.center += 1;
                }
                // User-frame left-to-right ordering (`-yaw_signed`): bin 0 is
                // far-left (`yaw_signed > 0`) through bin 5 far-right (`yaw_signed < 0`).
                let bin = histogram_bin_6(-yaw, -YAW_BIN_HALF_RANGE, YAW_BIN_HALF_RANGE);
                yaw_bins[bin] += 1;
                saw_yaw = true;
                true
            } else {
                false
            };

            if s.pitch.is_finite() && s.pitch > 0.0 {
                if s.pitch < pitch_lo {
                    cov.pitch.up += 1;
                } else if s.pitch > pitch_hi {
                    cov.pitch.down += 1;
                } else {
                    cov.pitch.level += 1;
                }
                let bin = histogram_bin_6(s.pitch, pitch_bin_min, pitch_bin_max);
                pitch_bins[bin] += 1;
                saw_pitch = true;
            }

            let has_lighting = if s.ambient_lit == Some(true) {
                cov.lighting.bright += 1;
                true
            } else if let Some(b) = s
                .rgb_brightness
                .filter(|v| v.is_finite() && (0.0..=255.0).contains(v))
            {
                if b < RGB_DIM_MAX {
                    cov.lighting.dim += 1;
                } else if b > RGB_BRIGHT_MIN {
                    cov.lighting.bright += 1;
                } else {
                    cov.lighting.normal += 1;
                }
                true
            } else {
                false
            };

            if has_yaw || has_lighting {
                cov.classified_scans += 1;
            }
        }

        if saw_yaw {
            cov.yaw_bins_6 = Some(yaw_bins);
        }
        if saw_pitch {
            cov.pitch_bins_6 = Some(pitch_bins);
        }

        cov
    }

    /// Whether any scan in `space` carries an IR embedding without `ir_space`
    /// provenance (`ir.is_some()` and `ir_space.is_none()`).
    ///
    /// ADR-0004 provenance guard: when true for a recognizer space, cached or
    /// derived IR calibrations for that space are withheld without mutating
    /// stored scans.
    #[must_use]
    pub fn has_untagged_ir_in(&self, space: &str) -> bool {
        self.scans.iter().any(|s| {
            s.ir.is_some()
                && s.ir_space.is_none()
                && recognizer_space_matches(s.embed_space.as_deref(), space)
        })
    }

    /// This profile's calibration for `space`, or `None`.
    ///
    /// Falls back to the legacy single slot for the shipped recognizer, so a
    /// profile written before per-model keying keeps its calibration. Withhold
    /// both slots while this recognizer has untagged IR: older fits admitted
    /// those scans and the cache does not record which pairs produced it.
    /// Tagged templates can still match without calibration. This read never
    /// changes stored scans or calibration; adding tagged scans alone does not
    /// establish the provenance of a cache in a mixed legacy profile.
    pub fn calib_for(&self, space: &str) -> Option<&crate::calib::IrCalibration> {
        if self.has_untagged_ir_in(space) {
            return None;
        }
        self.ir_calibs.get(space).or_else(|| {
            (space == LEGACY_RECOGNIZER_SPACE)
                .then_some(self.ir_calib.as_ref())
                .flatten()
        })
    }

    /// Record (or clear) this profile's calibration for `space`, leaving every
    /// other recognizer's calibration untouched.
    pub fn set_calib_for(&mut self, space: &str, calib: Option<crate::calib::IrCalibration>) {
        match &calib {
            Some(c) => {
                self.ir_calibs.insert(space.to_string(), c.clone());
            }
            None => {
                self.ir_calibs.remove(space);
            }
        }
        // Mirror the shipped recognizer's calibration into the legacy slot so
        // an older irlume reading this file still finds it.
        if space == LEGACY_RECOGNIZER_SPACE {
            self.ir_calib = calib;
        }
    }

    /// This profile's isometric calibration for `space`, or `None`.
    ///
    /// Enforces the same ADR-0004 untagged-IR provenance guard as
    /// [`Self::calib_for`]: while `space` has any scan with `ir.is_some()` and
    /// `ir_space.is_none()`, calibration is withheld without mutating stored
    /// state.
    pub fn calib_v2_for(&self, space: &str) -> Option<&crate::calib::IsometricCalibration> {
        if self.has_untagged_ir_in(space) {
            return None;
        }
        self.ir_calibs_v2.get(space)
    }

    /// Record (or clear) this profile's isometric calibration for `space`,
    /// leaving every other recognizer's calibration and the legacy `ir_calib` /
    /// `ir_calibs` slots untouched.
    pub fn set_calib_v2_for(
        &mut self,
        space: &str,
        calib: Option<crate::calib::IsometricCalibration>,
    ) {
        match calib {
            Some(c) => {
                self.ir_calibs_v2.insert(space.to_string(), c);
            }
            None => {
                self.ir_calibs_v2.remove(space);
            }
        }
    }
}

/// The role-labelled camera binding captured at enrollment for anti-swap checks.
/// Ordinary bindings retain optional `irlume_camera::device_identity` strings;
/// split bindings retain both unit keys. Identity-only matching never admits split.
pub use irlume_common::binding_key::PairBinding as CameraBinding;

pub use crate::calib::IrToRgbRegistration;

#[cfg(test)]
#[path = "binding_contract_tests.rs"]
mod binding_contract_tests;

/// All face data for one OS user.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Enrollment {
    pub user: String,
    /// The uid of the account this enrollment was written for
    /// ([`crate::account`]). A loader treats an enrollment recorded for
    /// another uid as absent. `None` for an enrollment written before it was
    /// recorded: accepted, and [`save`] records it on the next write. Inside
    /// the ciphertext on an encrypted store. Older releases ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The uid of the account the load that returned this enrollment was
    /// for: the uid its records record ([`load`] checks the enrollment and
    /// its template key), or, when neither records one, the uid the name
    /// resolved to at the load. `None` for an enrollment built in memory, or
    /// loaded when the name resolved to no account or could not be resolved.
    /// Never stored or read from a file. [`save`] writes the enrollment only
    /// for this uid (or the one it records), so an enrollment loaded for one
    /// account is not saved for an account that took the name in between,
    /// even when neither the enrollment nor its key records a uid yet.
    #[serde(skip)]
    pub loaded_for: Option<u32>,
    /// Highest automatic scan number reserved since the first refresh.
    /// Keep it across renames and deletions so pending confirmations cannot target new scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_number: Option<u64>,
    pub profiles: Vec<FaceProfile>,
    /// Retired eyes-open policy, retained for one release so old files load and
    /// the explicit OFF cleanup can clear it. New saves omit it.
    #[serde(default, skip_serializing)]
    pub require_eyes_open: bool,
    /// Camera identity captured at enroll, verified at auth (anti-swap). `None`
    /// for pre-binding enrollments; enforcement only kicks in once bound.
    #[serde(default)]
    pub camera_binding: Option<CameraBinding>,
    /// Camera-scoped 2D affine mapping normalized IR coordinates into
    /// normalized RGB coordinates, fitted from paired enrollment scans
    /// (ADR-0024). Omitted when absent so pre-registration stores stay
    /// byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_to_rgb_registration: Option<crate::calib::IrToRgbRegistration>,
    /// Retired eye-closure calibration, retained for one release so old files
    /// load. New saves omit it.
    #[serde(default, skip_serializing)]
    pub closure_calibration: Option<(f32, f32)>,
}

/// The one recognizer irlume ever shipped before templates recorded their
/// producer: `glintr100.onnx` (AuraFace), as `"embed:<sha256>"` of its weights,
/// pinned in `models/SHA256SUMS`. Every scan that deserializes with
/// `embed_space: None` was produced by it, because no other recognizer existed
/// when those scans were written.
pub const LEGACY_RECOGNIZER_SPACE: &str =
    "embed:a7933ea5330113b01c9b60351d8f4c33003f145d8470ac5f0e52ee2effe25c60";

/// Is a template tagged `have` comparable with embeddings from the recognizer
/// whose space is `want`?
///
/// Cosine similarity is only meaningful inside one embedding space, so a
/// mismatch means the comparison must not happen at all. An untagged template
/// (`None`) is comparable ONLY when the running recognizer is the historical
/// shipped one: grandfathering it into any space would hand every pre-tagging
/// enrollment to whatever model is loaded, which is the exact hole the tag
/// exists to close.
pub fn recognizer_space_matches(have: Option<&str>, want: &str) -> bool {
    match have {
        Some(have) => have == want,
        None => want == LEGACY_RECOGNIZER_SPACE,
    }
}

/// The IR embedding space of the shipped pipeline with no adapter loaded.
/// Untagged legacy scans may instead predate the adapter removal (ADR-0004).
pub const IR_RAW_SPACE: &str = "raw";

impl Enrollment {
    pub fn new(user: &str) -> Self {
        Self {
            user: user.into(),
            uid: None,
            loaded_for: None,
            last_scan_number: None,
            profiles: Vec::new(),
            require_eyes_open: false,
            camera_binding: None,
            ir_to_rgb_registration: None,
            closure_calibration: None,
        }
    }

    /// Total scans across all profiles (drives threshold scaling).
    pub fn total_scans(&self) -> usize {
        self.profiles.iter().map(|p| p.scans.len()).sum()
    }

    /// Every RGB template with its (profile, scan) labels, unfiltered.
    ///
    /// Diagnostic/export callers only. Anything that COMPARES vectors must go
    /// through [`Self::rgb_scans_in`]: this accessor returns templates from
    /// every embedding space, and a cosine across spaces is meaningless.
    pub fn rgb_scans(&self) -> Vec<(&str, &str, &[f32])> {
        self.profiles
            .iter()
            .flat_map(|p| {
                p.scans
                    .iter()
                    .map(move |s| (p.name.as_str(), s.name.as_str(), s.rgb.as_slice()))
            })
            .collect()
    }

    /// Every RGB template that lives in `space`, with (profile, scan) labels.
    ///
    /// Drops scans from a DIFFERENT recognizer: their vectors are in another
    /// embedding space and a cosine against them is a number with no
    /// interpretation, free to land either side of the threshold. Untagged
    /// scans are compatible only with [`LEGACY_RECOGNIZER_SPACE`], the one
    /// recognizer that can have produced them (#276).
    pub fn rgb_scans_in(&self, space: &str) -> Vec<(&str, &str, &[f32])> {
        self.profiles
            .iter()
            .flat_map(|p| {
                p.scans.iter().filter_map(move |s| {
                    recognizer_space_matches(s.embed_space.as_deref(), space).then_some((
                        p.name.as_str(),
                        s.name.as_str(),
                        s.rgb.as_slice(),
                    ))
                })
            })
            .collect()
    }

    /// Every IR template (dark path), with (profile, scan) labels.
    pub fn ir_scans(&self) -> Vec<(&str, &str, &[f32])> {
        self.profiles
            .iter()
            .flat_map(|p| {
                p.scans.iter().filter_map(move |s| {
                    s.ir.as_ref()
                        .map(|ir| (p.name.as_str(), s.name.as_str(), ir.as_slice()))
                })
            })
            .collect()
    }

    /// IR templates with an explicit matching pipeline tag and the same
    /// dimensionality as the probe. Recognizer filtering is the caller's job.
    /// Wrong-dimension or foreign-adapter templates never reach this selector's
    /// consumers for comparison.
    pub fn ir_scans_for(&self, space: &str, dim: usize) -> Vec<(&str, &str, &[f32])> {
        self.profiles
            .iter()
            .flat_map(|p| {
                p.scans.iter().filter_map(move |s| {
                    let ir = s.ir.as_ref()?;
                    if ir.len() != dim {
                        return None;
                    }
                    (s.ir_space.as_deref() == Some(space)).then_some((
                        p.name.as_str(),
                        s.name.as_str(),
                        ir.as_slice(),
                    ))
                })
            })
            .collect()
    }

    /// IR scans with an unknown or different pipeline tag. These cannot be
    /// selected by [`Enrollment::ir_scans_for`]; fresh captures are needed to
    /// use this pipeline. Stored RGB data remains available.
    pub fn stale_ir_scans(&self, live_space: &str) -> usize {
        self.profiles
            .iter()
            .flat_map(|p| &p.scans)
            .filter(|s| s.ir.is_some())
            .filter(|s| s.ir_space.as_deref() != Some(live_space))
            .count()
    }

    /// IR scans explicitly tagged with the live pipeline. This is the
    /// complement of [`Enrollment::stale_ir_scans`], for compatibility notices;
    /// it does not check recognizer or dimension and is not an auth decision.
    pub fn usable_ir_scans(&self, live_space: &str) -> usize {
        self.profiles
            .iter()
            .flat_map(|p| &p.scans)
            .filter(|s| s.ir.is_some())
            .filter(|s| s.ir_space.as_deref() == Some(live_space))
            .count()
    }

    /// Per-user floor on the IR center/edge brightness ratio for the
    /// anti-screen/photo gate: 75% of the weakest ratio this user enrolled with.
    /// Needs ≥2 IR scans. RATIO ONLY; the former per-user IR *brightness* floor
    /// was removed: IR face brightness is strongly ambient-dependent (emitter-only
    /// ~40 in the dark vs ~140 in a lit room, measured on the ASUS Hello cam), so a
    /// brightness floor derived from lit enrollment false-rejects a genuine
    /// dim/night login as a "screen/photo". The global liveness gate (`evaluate`)
    /// already enforces an ambient-tolerant IR brightness floor
    /// (`IR_FACE_MIN_BRIGHTNESS`) and the global ratio floor
    /// (`MIN_CENTER_EDGE_RATIO`); this personalizes the ratio floor on top.
    pub fn ir_center_edge_ratio_floor(&self) -> Option<f32> {
        let mut ratios = Vec::new();
        for p in &self.profiles {
            for s in &p.scans {
                if s.ir.is_some() && s.ir_center_edge_ratio > 0.0 {
                    ratios.push(s.ir_center_edge_ratio);
                }
            }
        }
        if ratios.len() < 2 {
            return None;
        }
        let min = ratios.iter().copied().fold(f32::INFINITY, f32::min);
        Some(min * 0.75)
    }

    /// This user's frontal pitch neutral (the median of the per-scan capture
    /// pitches), or `None` until at least two calibrated scans exist. Lets the
    /// framing guide + capture gate centre on where a LEVEL face actually reads
    /// on this camera instead of a hand-tuned global constant. Scans with pitch
    /// 0.0 (pre-calibration) are ignored, so it stays backward-compatible.
    pub fn pitch_neutral(&self) -> Option<f32> {
        let mut v: Vec<f32> = self
            .profiles
            .iter()
            .flat_map(|p| p.scans.iter())
            .map(|s| s.pitch)
            .filter(|&p| p > 0.0)
            .collect();
        if v.len() < 2 {
            return None;
        }
        v.sort_by(f32::total_cmp);
        Some(v[v.len() / 2])
    }

    /// Default name for the next profile ("Face Profile N", first free slot).
    pub fn next_profile_name(&self) -> String {
        for n in 1..=MAX_PROFILES {
            let cand = format!("Face Profile {n}");
            if !self.profiles.iter().any(|p| p.name == cand) {
                return cand;
            }
        }
        format!("Face Profile {}", self.profiles.len() + 1)
    }
}

impl FaceProfile {
    /// Default name for the next scan ("Face Scan N", first free slot).
    pub fn next_scan_name(&self) -> String {
        // Names span recognizers, while the scan limit applies to each recognizer.
        for n in 1..=self.scans.len() {
            let cand = format!("Face Scan {n}");
            if !self.scans.iter().any(|s| s.name == cand) {
                return cand;
            }
        }
        format!("Face Scan {}", self.scans.len() + 1)
    }
}

// --- legacy (pre-multi-profile) format, for transparent migration ---
#[derive(Deserialize)]
struct LegacyProfile {
    user: String,
    #[serde(default)]
    templates: Vec<Vec<f32>>,
    #[serde(default)]
    ir_templates: Vec<Vec<f32>>,
    #[serde(default)]
    ir_depth_samples: Vec<f32>,
    #[serde(default)]
    ir_brightness_samples: Vec<f32>,
}

fn migrate(old: LegacyProfile) -> Enrollment {
    let scans = old
        .templates
        .iter()
        .enumerate()
        .map(|(i, t)| FaceScan {
            name: format!("Face Scan {}", i + 1),
            rgb: t.clone(),
            ir: old.ir_templates.get(i).cloned(),
            ir_space: None,    // legacy scans predate space tagging
            embed_space: None, // and predate recognizer tagging

            ir_center_edge_ratio: old.ir_depth_samples.get(i).copied().unwrap_or(0.0),
            ir_brightness: old.ir_brightness_samples.get(i).copied().unwrap_or(0.0),
            pitch: 0.0,        // legacy scans predate pitch calibration
            captured_at: None, // and record no capture time
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        })
        .collect();
    Enrollment {
        user: old.user,
        uid: None,
        loaded_for: None,
        last_scan_number: None,
        profiles: vec![FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "Face Profile 1".into(),
            scans,
            ir_calibs_v2: Default::default(),
        }],
        require_eyes_open: false,
        camera_binding: None,
        ir_to_rgb_registration: None,
        closure_calibration: None,
    }
}

pub(crate) fn state_dir() -> PathBuf {
    if let Ok(d) = std::env::var("IRLUME_STATE_DIR") {
        return PathBuf::from(d);
    }
    if let Ok(home) = std::env::var("HOME") {
        // A `sudo irlume ...` run keeps HOME at the invoking user's home on
        // default sudoers (env_keep). Writing user state from the ROOT uid
        // leaves root-owned files in $HOME that later user-mode runs cannot
        // touch (found on the 2026-08-23 fleet audit: a root-owned
        // ~/.local/share/irlume/<user>.json from July). The dev fallback is
        // for the HUMAN running as themselves; privilege-mismatched HOME is
        // never a dev sandbox, so it resolves to the system state dir instead.
        if !sudo_writing_into_user_home(&home) {
            return PathBuf::from(home).join(".local/share/irlume");
        }
        return PathBuf::from(irlume_common::STATE_DIR);
    }
    PathBuf::from(irlume_common::STATE_DIR)
}

/// True when this process is privileged but $HOME belongs to a non-root user
/// (the `sudo irlume` shape). libc-free: /proc/self/status is Linux-standard.
fn privileged_with_foreign_home(euid: u32, home: &str) -> bool {
    if euid == 0 {
        // Root's own $HOME (/root) is fine; any other HOME means env_keep
        // carried the invoking user's home into the privileged process.
        return home != "/root";
    }
    false
}

fn sudo_writing_into_user_home(home: &str) -> bool {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("Uid:")).and_then(|l| {
                l.split_whitespace()
                    .nth(2)
                    .and_then(|v| v.parse::<u32>().ok())
            })
        });
    euid.is_some_and(|euid| privileged_with_foreign_home(euid, home))
}

use crate::backend_enrollment::EnrollmentStore;
const HYBRID: EnrollmentStore = EnrollmentStore::HYBRID;

pub fn profile_path(user: &str) -> PathBuf {
    HYBRID.primary_path(user)
}

/// On-disk wrapper for an encrypted enrollment (historical version 2 or current
/// version 3). The plaintext under `enc` is the same JSON an unencrypted
/// `Enrollment` serializes to.
#[derive(Serialize, Deserialize)]
struct EncEnvelope {
    version: u32,
    /// Public identifier of the random template key. It is not a password
    /// verifier: template keys have 256 bits of entropy. This distinguishes a
    /// mismatched persisted key from damaged GCM data without logging a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    /// base64 of `crypto`'s `nonce ‖ ciphertext+tag`.
    enc: String,
}

/// Version written into new [`EncEnvelope`]s.
const ENC_ENVELOPE_VERSION: u32 = 3;
const LEGACY_ENC_ENVELOPE_VERSION: u32 = 2;

fn is_encrypted_enrollment(v: &serde_json::Value) -> irlume_common::Result<bool> {
    if v.get("enc").is_none() {
        return Ok(false);
    }
    let version = v.get("version").and_then(serde_json::Value::as_u64);
    if matches!(version, Some(version) if version == u64::from(LEGACY_ENC_ENVELOPE_VERSION) || version == u64::from(ENC_ENVELOPE_VERSION))
    {
        return Ok(true);
    }
    let version = version.map_or_else(|| "missing or invalid".to_string(), |v| v.to_string());
    Err(irlume_common::Error::Protocol(format!(
        "unsupported encrypted enrollment version: {version}"
    )))
}

/// Serialize an enrollment, encrypting under `key` when one is supplied (TPM
/// host) or emitting pretty plaintext when not (dev / no-TPM). Pure; tested
/// without a TPM.
/// The on-disk bytes of `e`: the sealed envelope under `key`, or plaintext.
fn validate_enrollment_registration(e: &Enrollment) -> irlume_common::Result<()> {
    if let Some(reg) = &e.ir_to_rgb_registration {
        if !reg.is_valid() {
            return Err(irlume_common::Error::Protocol(
                "enrollment contains invalid ir_to_rgb_registration".into(),
            ));
        }
    }
    Ok(())
}

/// Public for fixtures that write a store without touching a TPM.
///
/// # Errors
/// Returns an error when validation, serialization or encryption fails.
pub fn serialize_enrollment(e: &Enrollment, key: Option<&[u8]>) -> irlume_common::Result<Vec<u8>> {
    validate_enrollment_registration(e)?;
    match key {
        Some(k) => {
            // The serialized enrollment is template plaintext; keep it zeroized
            // once the encrypted blob exists (mirrors the load path).
            let json = Zeroizing::new(
                serde_json::to_vec(e)
                    .map_err(|er| irlume_common::Error::Protocol(er.to_string()))?,
            );
            let blob = crypto::encrypt(k, &json)?;
            let env = EncEnvelope {
                version: ENC_ENVELOPE_VERSION,
                key_id: Some(irlume_common::sha256_hex(k)),
                enc: STANDARD.encode(blob),
            };
            serde_json::to_vec_pretty(&env)
                .map_err(|er| irlume_common::Error::Protocol(er.to_string()))
        }
        None => serde_json::to_vec_pretty(e)
            .map_err(|er| irlume_common::Error::Protocol(er.to_string())),
    }
}

/// What a stored JSON file that does not parse is reported as: "does not
/// parse", the parser's category of failure and, when it has one, the
/// position. Never the parser's message, which quotes the value it rejects
/// and so can carry any text from the file into a reply or the journal
/// (#1457). Shared by the enrollment and added-camera store loaders.
pub(crate) fn parse_failure(error: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let kind = match error.classify() {
        Category::Io => "it could not be read",
        Category::Syntax => "it is not well-formed JSON",
        Category::Data => "its contents do not match the format",
        Category::Eof => "it ends early",
    };
    if error.line() == 0 {
        // A value already parsed (`from_value`) has no position.
        format!("does not parse: {kind}")
    } else {
        format!(
            "does not parse: {kind} (line {}, column {})",
            error.line(),
            error.column()
        )
    }
}

/// [`parse_failure`] for the enrollment file, as the protocol error its
/// loader returns.
fn enrollment_parse_error(error: &serde_json::Error) -> irlume_common::Error {
    irlume_common::Error::Protocol(format!("the enrollment file {}", parse_failure(error)))
}

/// Parse on-disk bytes into an `Enrollment`, handling all three formats:
/// encrypted (v2/v3, needs `key`), plaintext multi-profile, and the legacy
/// single-profile layout (migrated). Pure; tested without a TPM.
fn deserialize_enrollment(data: &[u8], key: Option<&[u8]>) -> irlume_common::Result<Enrollment> {
    deserialize_enrollment_or(
        data,
        key,
        "template key does not match enrollment; preserve state and try recovery restore",
    )
}

/// [`deserialize_enrollment`], with the refusal for a key the envelope does
/// not name supplied by the caller: the restore check has no restore to
/// suggest.
fn deserialize_enrollment_or(
    data: &[u8],
    key: Option<&[u8]>,
    key_mismatch: &str,
) -> irlume_common::Result<Enrollment> {
    let v: serde_json::Value =
        serde_json::from_slice(data).map_err(|e| enrollment_parse_error(&e))?;
    if is_encrypted_enrollment(&v)? {
        let env: EncEnvelope = serde_json::from_value(v).map_err(|e| enrollment_parse_error(&e))?;
        let key = key.ok_or_else(|| {
            irlume_common::Error::Policy(
                "enrollment is encrypted but no template key is available".into(),
            )
        })?;
        if env
            .key_id
            .as_deref()
            .is_some_and(|expected| expected != irlume_common::sha256_hex(key))
        {
            return Err(irlume_common::Error::Policy(key_mismatch.into()));
        }
        let blob = STANDARD
            .decode(env.enc.as_bytes())
            .map_err(|_| irlume_common::Error::Protocol("bad enc blob: not base64".into()))?;
        let plain = crypto::decrypt(key, &blob)?;
        serde_json::from_slice(&plain).map_err(|e| enrollment_parse_error(&e))
    } else if v.get("profiles").is_some() {
        serde_json::from_value(v).map_err(|e| enrollment_parse_error(&e))
    } else {
        let old: LegacyProfile =
            serde_json::from_value(v).map_err(|e| enrollment_parse_error(&e))?;
        Ok(migrate(old))
    }
}

/// Resolve the key to encrypt `user`'s templates with: the TPM-sealed template
/// key on a TPM host (generated on first save, and replaced when it was
/// sealed for another uid or the records coupled to it show it is another
/// account's, [`key_is_another_accounts`]), or `None` on a no-TPM host
/// (plaintext fallback so dev boxes still work). `account` is the save's view
/// of the account.
fn save_key(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
) -> irlume_common::Result<Option<template_key::WriteKey>> {
    if template_key::tpm_reachable() {
        Ok(Some(template_key::ensure_enrollment_key_unlocked(
            store,
            user,
            account,
            &|user, key, account| key_is_another_accounts_in(store, user, key, account),
        )?))
    } else {
        Ok(None)
    }
}

/// Whether `key`, the template key sealed for `user`, is another account's
/// as `account` resolves it ([`template_key::KeyIsAnotherAccounts`]). A key
/// an earlier release sealed without a uid carries no uid of its own to
/// check, so the records coupled to it decide:
///
/// - the enrollment stored for `user`, read with `key`, records one once it
///   has been written again, and one recorded for another uid makes the key
///   that account's, whatever the key records;
/// - when that enrollment records no uid either (or none is stored, or `key`
///   does not read it), the recovery envelope does: a setup records the uid
///   it wrapped the key for
///   ([`template_key::unbound_key_has_another_accounts_recovery`]), and one
///   that is stored but cannot be read is an error.
///
/// A write for this account then does not reuse the key: it protects that
/// account's templates, and that account's recovery envelope restores it.
/// An enrollment write replaces the key; an added-camera store write is
/// refused ([`template_key::ensure_camera_store_key`]). An error refuses
/// either write.
pub(crate) fn key_is_another_accounts(
    user: &str,
    key: &[u8],
    account: &mut Account<'_>,
) -> irlume_common::Result<bool> {
    key_is_another_accounts_in(HYBRID, user, key, account)
}

pub(crate) fn key_is_another_accounts_in(
    store: EnrollmentStore,
    user: &str,
    key: &[u8],
    account: &mut Account<'_>,
) -> irlume_common::Result<bool> {
    match account.owner(stored_enrollment_uid_in(store, user, Some(key))) {
        Owner::Other { .. } => Ok(true),
        Owner::Unrecorded => {
            template_key::unbound_key_has_another_accounts_recovery(store, user, account)
        }
        Owner::Current | Owner::Unknown { .. } => Ok(false),
    }
}

/// Whether `user` has an enrollment a load would return, as far as can be told
/// without unsealing a key: a profile is stored, and neither the enrollment
/// (when plaintext) nor its template key records another account's uid, which
/// a load reads as absent (`load_snapshot_with`). For the enrollment seal
/// preflight (#1077): a request that adds to an enrollment the account does
/// not have gets its handler's "not enrolled". An encrypted enrollment whose
/// key records no uid cannot be told apart here and counts as present.
pub fn has_enrollment_for(user: &str) -> bool {
    HYBRID.has_enrollment_for(user)
}

/// Lock-free, key-free pre-check result for an account's primary enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryPrecheck {
    /// No primary enrollment exists (`NotFound`), or a readable plaintext
    /// enrollment or an encrypted primary's sealed template-key header names
    /// another account's uid while no replacement of the enrollment is
    /// pending.
    AbsentOrOtherAccount,
    /// The primary enrollment is a valid encrypted envelope (`EncEnvelope`
    /// v2/v3) with a readable sealed template-key envelope owned by this
    /// account (or unbound on Hybrid) and passes store availability checks, so
    /// loading it will perform key unseal.
    Encrypted,
    /// The primary enrollment is plaintext for this account, or inspection
    /// encountered an invalid account name, unavailable store/removal state,
    /// non-`NotFound` error, malformed content, missing/unreadable/unbound
    /// key, or unresolvable account ownership that the authoritative loader
    /// must surface, or another account's uid while a replacement record is
    /// present or its absence cannot be established, which the loader settles
    /// first.
    SerialLoad,
}

fn deserialize_present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<bool, D::Error> {
    let _ = serde::de::IgnoredAny::deserialize(d)?;
    Ok(true)
}

#[derive(Deserialize)]
struct PrecheckHeader {
    #[serde(default, rename = "enc", deserialize_with = "deserialize_present")]
    has_enc: bool,
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    uid: Option<u32>,
}

impl EnrollmentStore {
    /// Camera-free, conservative probe used to decide whether a seal preflight is needed.
    #[must_use]
    pub fn has_enrollment_for(self, user: &str) -> bool {
        if self.require_available(user).is_err() || !self.primary_path(user).exists() {
            return false;
        }
        let mut account = Account::new(user);
        !stored_enrollment_is_another_accounts(self, user, None, &mut account)
            && !template_key::key_is_for_another_account(self, user, &mut account)
    }

    /// Lock-free, key-free pre-check of `user`'s primary enrollment for
    /// authentication entry.
    ///
    /// Validates store and account-name availability first, then performs a
    /// bounded, symlink- and FIFO-safe read (`O_NOFOLLOW | O_NONBLOCK |
    /// O_CLOEXEC`, regular-file check, 64 MiB cap).
    /// Returns [`PrimaryPrecheck::AbsentOrOtherAccount`] only when the primary
    /// file is missing (`NotFound`), when an encrypted primary's sealed
    /// template-key header names another account's uid, or when a plaintext
    /// primary's enrollment header names another account's uid. Either uid
    /// denies only once the replacement record is definitely absent: a
    /// pending replacement is settled by the serial load's state lock, which
    /// can restore the account's own key.
    ///
    /// Invalid account names, broken backend layouts, pending removals,
    /// symlinks, FIFOs, `EACCES`, oversized files, malformed envelopes or JSON,
    /// missing/unreadable/corrupt sealed keys, unbound LiteRT keys, and
    /// unresolvable ownership all return [`PrimaryPrecheck::SerialLoad`] so the
    /// authoritative loader surfaces the real error without opening cameras
    /// speculatively.
    #[must_use]
    pub fn inspect_primary_precheck(self, user: &str) -> PrimaryPrecheck {
        if self.require_available(user).is_err() {
            return PrimaryPrecheck::SerialLoad;
        }
        let path = self.primary_path(user);
        let data = match crate::envelope::read_bounded(&path, RECOVERY_PRIMARY_MAX_BYTES) {
            Ok(data) => Zeroizing::new(data),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return PrimaryPrecheck::AbsentOrOtherAccount;
            }
            Err(_) => return PrimaryPrecheck::SerialLoad,
        };
        let Ok(header) = serde_json::from_slice::<PrecheckHeader>(&data) else {
            return PrimaryPrecheck::SerialLoad;
        };
        let mut account = Account::new(user);
        if header.has_enc {
            if !matches!(
                header.version,
                Some(version)
                    if version == u64::from(LEGACY_ENC_ENVELOPE_VERSION)
                        || version == u64::from(ENC_ENVELOPE_VERSION)
            ) {
                return PrimaryPrecheck::SerialLoad;
            }
            if serde_json::from_slice::<EncEnvelope>(&data).is_err() {
                return PrimaryPrecheck::SerialLoad;
            }
            let Ok(env) = crate::envelope::SealedEnvelope::load(&self.key_path(user)) else {
                return PrimaryPrecheck::SerialLoad;
            };
            if self != Self::HYBRID && env.uid.is_none() {
                return PrimaryPrecheck::SerialLoad;
            }
            return match account.owner(env.uid) {
                Owner::Other { .. } if self.no_replacement_pending(user) => {
                    PrimaryPrecheck::AbsentOrOtherAccount
                }
                Owner::Current | Owner::Unrecorded => PrimaryPrecheck::Encrypted,
                Owner::Other { .. } | Owner::Unknown { .. } => PrimaryPrecheck::SerialLoad,
            };
        }
        // Only the fast denial needs a full plaintext decode. Malformed records
        // must reach the ordinary loader so callers see the original error.
        if matches!(account.owner(header.uid), Owner::Other { .. })
            && self.no_replacement_pending(user)
            && deserialize_enrollment(&data, None).is_ok_and(|enrollment| {
                enrollment.uid == header.uid
                    && validate_scope(self, user, &enrollment, enrollment.uid).is_ok()
            })
        {
            return PrimaryPrecheck::AbsentOrOtherAccount;
        }
        PrimaryPrecheck::SerialLoad
    }

    /// Whether no replacement of `user`'s enrollment is pending: only a
    /// definite absence of its record counts. The serial load settles a
    /// pending one under the state lock before it reads ownership
    /// ([`crate::replacement::settle_interrupted`]), which can put the
    /// account's own key back.
    fn no_replacement_pending(self, user: &str) -> bool {
        matches!(
            fs::symlink_metadata(crate::replacement::record_path_in(self, user)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }
}

/// Whether the enrollment stored for `user`, read with `key` (`None`: only a
/// plaintext one reads), records a uid that `account` resolves as another
/// account's. `false` when no enrollment is stored or `key` does not read it.
fn stored_enrollment_is_another_accounts(
    store: EnrollmentStore,
    user: &str,
    key: Option<&[u8]>,
    account: &mut Account<'_>,
) -> bool {
    matches!(
        account.owner(stored_enrollment_uid_in(store, user, key)),
        Owner::Other { .. }
    )
}

/// The uid the enrollment stored for `user` records, read with `key`
/// (`None`: only a plaintext one reads). `None` when no enrollment is
/// stored, `key` does not read it, or it records no uid.
pub(crate) fn stored_enrollment_uid_in(
    store: EnrollmentStore,
    user: &str,
    key: Option<&[u8]>,
) -> Option<u32> {
    let data = Zeroizing::new(fs::read(store.primary_path(user)).ok()?);
    deserialize_enrollment(&data, key).ok()?.uid
}

/// What the recovery restore check found for the primary enrollment, once
/// every stored enrollment has been read and authenticated under the
/// candidate key. A store that does not read is an error; `Absent` means no
/// file is there.
pub(crate) enum RecoveryEnrollment {
    Absent,
    Unbound,
    Bound(u32),
}

/// Read bound for the primary enrollment in the recovery restore check. It
/// is a bound on this one read, not a format limit: nothing caps the primary
/// when it is saved or loaded. [`MAX_PROFILES`] profiles holding
/// [`MAX_SCANS_PER_PROFILE`] scans in each of four recognizer spaces, with a
/// calibration per space, measure about 13.8 MB encrypted and about 22.1 MB
/// as plaintext (`a_full_primary_fits_the_restore_read_bound`).
pub(crate) const RECOVERY_PRIMARY_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Text of a restore-check refusal: the recovered key is not the one a store
/// names.
const RECOVERY_KEY_MISMATCH: &str = "the recovery file holds a different template key";

/// Inspect without loading a TPM key, migrating files, or changing any state.
/// The recovery restore uses this reader: every stored enrollment must read
/// and authenticate under `key` and belong to the account. Each store is read
/// once, the primary up to [`RECOVERY_PRIMARY_MAX_BYTES`] and the added-camera
/// store up to [`crate::multi_camera::MAX_STORE_BYTES`], the limit its own
/// loader has. A refusal names the store and its path.
pub(crate) fn inspect_recovery_enrollment_in(
    store: EnrollmentStore,
    user: &str,
    key: &[u8],
) -> irlume_common::Result<RecoveryEnrollment> {
    let path = store.primary_path(user);
    let primary = inspect_recovery_primary(user, key, &path)
        .map_err(|error| in_recovery_store("stored enrollment", &path, error))?;
    let path = store.secondary_path(user);
    inspect_recovery_secondary(user, key, &path)
        .map_err(|error| in_recovery_store("added-camera store", &path, error))?;
    Ok(primary)
}

/// `error` with the store and its path in front of the message; the error
/// keeps its kind.
fn in_recovery_store(
    store: &str,
    path: &Path,
    error: irlume_common::Error,
) -> irlume_common::Error {
    use irlume_common::Error;
    let named = |message: String| format!("{store} {}: {message}", path.display());
    match error {
        Error::Io(message) => Error::Io(named(message)),
        Error::Protocol(message) => Error::Protocol(named(message)),
        Error::Policy(message) => Error::Policy(named(message)),
        other => other,
    }
}

fn inspect_recovery_primary(
    user: &str,
    key: &[u8],
    path: &Path,
) -> irlume_common::Result<RecoveryEnrollment> {
    let Some(data) = read_recovery_store(path, RECOVERY_PRIMARY_MAX_BYTES)? else {
        return Ok(RecoveryEnrollment::Absent);
    };
    let enrollment = deserialize_enrollment_or(&data, Some(key), RECOVERY_KEY_MISMATCH)?;
    if enrollment.user != user {
        return Err(irlume_common::Error::Policy(
            "belongs to another account".into(),
        ));
    }
    Ok(match enrollment.uid {
        Some(uid) => RecoveryEnrollment::Bound(uid),
        None => RecoveryEnrollment::Unbound,
    })
}

fn read_recovery_store(path: &Path, max: u64) -> irlume_common::Result<Option<Zeroizing<Vec<u8>>>> {
    match crate::envelope::read_bounded(path, max) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // `open` found no file. The store counts as absent only when
            // `symlink_metadata` agrees; one that appears in between is an
            // error. A missing parent directory, or a dangling link among
            // the parent components, reads as absent.
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Err(irlume_common::Error::Io(
                    "changed while it was being read".into(),
                )),
            }
        }
        Err(error) => Err(irlume_common::Error::Io(error.to_string())),
    }
}

fn inspect_recovery_secondary(user: &str, key: &[u8], path: &Path) -> irlume_common::Result<()> {
    let Some(data) = read_recovery_store(path, crate::multi_camera::MAX_STORE_BYTES as u64)? else {
        return Ok(());
    };
    // The ordinary loader of this store reads a pathname itself. Inspect the
    // bytes read above instead, so the store is read once, under the bound.
    // Reuse the loader's public store type, versions, and structural
    // validator.
    #[derive(Deserialize)]
    struct Version {
        format_version: u64,
    }
    #[derive(Deserialize)]
    struct Encrypted {
        key_id: String,
        enc: String,
    }
    let protocol = |e: serde_json::Error| irlume_common::Error::Protocol(parse_failure(&e));
    let version: Version = serde_json::from_slice(&data).map_err(protocol)?;
    let plain = match version.format_version {
        crate::multi_camera::SECONDARY_ENC_ENVELOPE_VERSION => {
            let encrypted: Encrypted = serde_json::from_slice(&data).map_err(protocol)?;
            if encrypted.key_id != irlume_common::sha256_hex(key) {
                return Err(irlume_common::Error::Policy(RECOVERY_KEY_MISMATCH.into()));
            }
            let blob = STANDARD
                .decode(encrypted.enc)
                .map_err(|_| irlume_common::Error::Protocol("bad enc blob: not base64".into()))?;
            Some(crypto::decrypt(key, &blob)?)
        }
        version if version == u64::from(crate::multi_camera::SECONDARY_STORE_VERSION) => None,
        _ => {
            return Err(irlume_common::Error::Protocol(
                "unsupported format version".into(),
            ))
        }
    };
    let bytes = plain
        .as_deref()
        .map_or(data.as_slice(), |bytes| bytes.as_slice());
    let store: crate::multi_camera::SecondaryStore =
        serde_json::from_slice(bytes).map_err(protocol)?;
    store
        .validate()
        .map_err(|e| irlume_common::Error::Protocol(e.to_string()))?;
    if store.owner != user {
        return Err(irlume_common::Error::Policy(
            "belongs to another account".into(),
        ));
    }
    Ok(())
}

/// Publish `bytes` as the enrollment at `path`; [`publication_result`] turns
/// the outcome into the write's result.
fn persist_enrollment(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<irlume_common::AtomicWrite> {
    irlume_common::write_atomic_reporting(path, bytes, 0o600)
}

fn publication_result(
    result: std::io::Result<irlume_common::AtomicWrite>,
) -> irlume_common::Result<()> {
    match result {
        Ok(irlume_common::AtomicWrite::Durable) => Ok(()),
        Ok(irlume_common::AtomicWrite::VisibleNotDurable(error)) => Err(irlume_common::Error::Io(
            format!("enrollment was published, but durability could not be confirmed: {error}; inspect profiles before retrying"),
        )),
        Err(error) => Err(irlume_common::Error::Io(error.to_string())),
    }
}

#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn save(e: &Enrollment) -> irlume_common::Result<()> {
    HYBRID.save(e)
}

/// Save using a late atomic publisher after state locking and key preparation.
/// The publisher must preserve owner-only atomic-write and receipt semantics.
///
/// # Errors
/// Returns preparation or publication errors; replacement settlement still runs
/// when the publisher refuses before writing.
pub fn save_with_publisher(
    e: &Enrollment,
    publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
) -> irlume_common::Result<()> {
    HYBRID.save_with_publisher(e, publish)
}

/// Publish a replacement enrollment, preserving an existing template key and
/// recovery envelope. An encrypted store cannot become plaintext if its key
/// is missing or the TPM becomes unavailable.
///
/// # Errors
/// Returns key, serialization, or filesystem errors. If publication succeeded
/// but directory synchronization failed, the error explicitly says so.
pub fn save_replacement(e: &Enrollment) -> irlume_common::Result<()> {
    save_replacement_with_publisher(e, |path, bytes| {
        persist_enrollment(path, bytes).map_err(|error| irlume_common::Error::Io(error.to_string()))
    })
}

/// Replacement save with admission at the final atomic publication boundary.
/// Existing template-key retention, rollback and durability settlement apply.
///
/// # Errors
/// Returns key, serialization or publisher errors without skipping settlement.
pub fn save_replacement_with_publisher(
    e: &Enrollment,
    publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
) -> irlume_common::Result<()> {
    HYBRID.save_replacement_with_publisher(e, publish)
}

impl EnrollmentStore {
    /// Save only this backend's primary enrollment and template key.
    ///
    /// # Errors
    /// Returns account, key, pending removal or persistence errors.
    pub fn save(&self, e: &Enrollment) -> irlume_common::Result<()> {
        self.save_with_publisher(e, |path, bytes| {
            persist_enrollment(path, bytes)
                .map_err(|error| irlume_common::Error::Io(error.to_string()))
        })
    }

    /// Save using a late publisher while the account lock is held.
    ///
    /// # Errors
    /// As [`save_with_publisher`].
    pub fn save_with_publisher(
        self,
        e: &Enrollment,
        publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
    ) -> irlume_common::Result<()> {
        save_in(
            self,
            e,
            |user, account| save_key(self, user, account),
            publish,
        )
    }

    /// Replace only this backend's primary enrollment, retaining its recovery key.
    ///
    /// # Errors
    /// As [`save_replacement_with_publisher`].
    pub fn save_replacement_with_publisher(
        self,
        e: &Enrollment,
        publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
    ) -> irlume_common::Result<()> {
        save_in(
            self,
            e,
            |user, account| {
                replacement_key_in(
                    self,
                    user,
                    account,
                    |user, account| {
                        template_key::load_in(
                            self,
                            user,
                            account,
                            template_key::KeyLoadPolicy::Keep,
                        )
                    },
                    |user, key| template_key::move_kept_in(self, user, key),
                    |user, account| save_key(self, user, account),
                )
            },
            publish,
        )
    }
}

/// The key a replacement enrollment is written under; `account` is the
/// save's view of the account. The existing key is loaded with
/// `load_existing`, which writes nothing, and moves to a stronger TPM policy
/// (`move_kept`) only once the write keeps it: a write refused over the key
/// leaves the key file as it was, and `first_save` sets aside a key it
/// replaces as it was.
#[cfg(test)]
fn replacement_key(
    user: &str,
    account: &mut Account<'_>,
    load_existing: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    first_save: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
) -> irlume_common::Result<Option<template_key::WriteKey>> {
    replacement_key_in(HYBRID, user, account, load_existing, move_kept, first_save)
}

fn replacement_key_in(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    load_existing: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    first_save: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
) -> irlume_common::Result<Option<template_key::WriteKey>> {
    // Probe first even when a key exists: the probe admits the stored format,
    // and short-circuiting it would let replacement overwrite a future schema.
    let encrypted_store = store.store_is_encrypted(user)? == Some(true);
    // A key sealed for another uid protects that account's enrollment, which
    // this one replaces: the first-save path gives the account its own key
    // (`template_key::ensure_enrollment_key_unlocked`) and never unseals the
    // other.
    if template_key::key_is_for_another_account(store, user, account) {
        return first_save(user, account);
    }
    let key_present = crate::path_present(&store.key_path(user))
        .map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    if key_present || encrypted_store {
        // Never mint a replacement key or fall back to plaintext on unseal
        // failure. The user can restore recovery or explicitly delete state.
        let key = load_existing(user, account)?;
        // A key that opens an enrollment recorded for another uid, or whose
        // recovery envelope records one while neither it nor its enrollment
        // does (a key an earlier release sealed without a uid), is that
        // account's key: the first-save path replaces it, as it does a key
        // sealed for another uid. A recovery envelope that cannot be read
        // refuses the write.
        if key_is_another_accounts_in(store, user, &key, account)? {
            return first_save(user, account);
        }
        move_kept(user, &key);
        Ok(Some(template_key::WriteKey::kept(key)))
    } else {
        first_save(user, account)
    }
}

#[cfg(test)]
fn save_with_key(
    e: &Enrollment,
    resolve_key: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
) -> irlume_common::Result<()> {
    save_with_key_and_publisher(e, resolve_key, |path, bytes| {
        persist_enrollment(path, bytes).map_err(|error| irlume_common::Error::Io(error.to_string()))
    })
}

#[cfg(test)]
fn save_with_key_and_publisher(
    e: &Enrollment,
    resolve_key: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
    publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
) -> irlume_common::Result<()> {
    save_in(HYBRID, e, resolve_key, publish)
}

fn save_in(
    store: EnrollmentStore,
    e: &Enrollment,
    resolve_key: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
    publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
) -> irlume_common::Result<()> {
    save_in_with_key_dir_sync(store, e, resolve_key, publish, sync_directory)
}

fn save_in_with_key_dir_sync(
    store: EnrollmentStore,
    e: &Enrollment,
    resolve_key: impl FnOnce(
        &str,
        &mut Account<'_>,
    ) -> irlume_common::Result<Option<template_key::WriteKey>>,
    publish: impl FnOnce(&Path, &[u8]) -> irlume_common::Result<irlume_common::AtomicWrite>,
    sync_dir: impl FnOnce(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<()> {
    validate_enrollment_registration(e)?;
    let _state = template_key::UserStateLock::acquire_in(store, &e.user, false)?;
    let dir = store.primary_dir();
    irlume_common::create_dir_all_durable(&dir)
        .map_err(|er| irlume_common::Error::Io(er.to_string()))?;
    let path = store.primary_path(&e.user);
    // The uid this enrollment belongs to: the one it records, or else the uid
    // of the account its load was for (`loaded_for`). The write keeps it, and
    // is refused with nothing written when the name now resolves to another
    // uid or to no account, so a load and the save after it act for one
    // account. A new enrollment, or one without a uid loaded while the name
    // resolved to no uid, records the current uid. When the uid cannot be
    // resolved the enrollment keeps the one it has, and one without a uid is
    // not written. The key is chosen against the same resolution.
    let mut account = Account::new(&e.user);
    reject_if_pending_scoped_deletion_with(store, &e.user, &mut account)?;
    // A prior deletion may have unlinked `<user>.deleting` in VFS and failed
    // `sync_dir(key_dir)`. Make its absence durable before publishing a new
    // primary enrollment so power loss cannot resurrect the pending-deletion
    // marker beside the new enrollment. Only a missing `key_dir` skips sync.
    let key_dir = store.key_dir();
    match sync_dir(&key_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(irlume_common::Error::Io(format!(
                "sync {}: {err}",
                key_dir.display()
            )));
        }
    }
    let uid = account.uid_to_record(Record::Enrollment, e.uid.or(e.loaded_for))?;
    validate_scope(store, &e.user, e, uid)?;
    let key = resolve_key(&e.user, &mut account)?;
    // Whether this write replaces another account's enrollment: its key was
    // replaced as another uid's (the replacement is recorded already), or
    // the stored enrollment is plaintext and records another uid (a host
    // without a TPM), which is recorded here before anything is written.
    let key_replaces = key
        .as_ref()
        .is_some_and(template_key::WriteKey::replaces_another);
    let replaces_other =
        key_replaces || stored_enrollment_is_another_accounts(store, &e.user, None, &mut account);
    if replaces_other && !key_replaces {
        crate::replacement::begin(store, &e.user, None)?;
    }
    let stamped;
    let e = if uid == e.uid {
        e
    } else {
        stamped = Enrollment { uid, ..e.clone() };
        &stamped
    };
    let written = serialize_enrollment(e, key.as_ref().map(template_key::WriteKey::as_slice))
        .map(|bytes| publish(&path, &bytes));
    let published = match &written {
        Ok(Ok(published)) => Some(published),
        _ => None,
    };
    // A replacement becomes final only once this enrollment is durable: the
    // replaced key's recovery envelope and the replaced enrollment's
    // added-camera store go then. A write that published nothing puts the
    // replaced key back. One that may not survive a power loss keeps its
    // record, which the next acquisition of the state lock settles.
    let settled = match key {
        Some(key) if key_replaces => key.settle(published),
        _ if replaces_other => match published {
            Some(irlume_common::AtomicWrite::Durable) => crate::replacement::finish(store, &e.user),
            Some(irlume_common::AtomicWrite::VisibleNotDurable(_)) => Ok(()),
            None => crate::replacement::undo(store, &e.user),
        },
        _ => Ok(()),
    };
    settled?;
    publication_result(Ok(written??))
}

fn validate_scope(
    store: EnrollmentStore,
    user: &str,
    e: &Enrollment,
    uid: Option<u32>,
) -> irlume_common::Result<()> {
    if store != HYBRID
        && (uid.is_none()
            || e.user != user
            || e.profiles
                .iter()
                .flat_map(|profile| &profile.scans)
                .any(|scan| scan.embed_space.as_deref().is_none_or(str::is_empty)))
    {
        return Err(irlume_common::Error::Policy(
            "LiteRT enrollment must name its account UID and recognizer".into(),
        ));
    }
    Ok(())
}

/// Load an enrollment, transparently decrypting v2/v3 and migrating the legacy
/// single-profile format. A plaintext file loads without touching the TPM; an
/// encrypted file unseals the template key (and fails cleanly, with face auth
/// falling back to the password, if the seal can no longer be satisfied).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn load(user: &str) -> irlume_common::Result<Option<Enrollment>> {
    HYBRID.load(user)
}

/// Load an enrollment before a possible write without moving its sealed key
/// to a stronger TPM policy. The write moves a key only after deciding to keep
/// it, so a refused mutation leaves the key envelope as it was.
///
/// # Errors
/// As [`load`].
pub fn load_unmoved(user: &str) -> irlume_common::Result<Option<Enrollment>> {
    HYBRID.load_unmoved(user)
}

/// An enrollment together with the template key its load unsealed (`None`
/// for a plaintext store).
pub type LoadedEnrollment = (Enrollment, Option<Zeroizing<Vec<u8>>>);

/// [`load`] that also returns the template key it unsealed (`None` for a
/// plaintext store), so the rest of an authentication request can lend that
/// key to its later encrypted reads instead of unsealing again (ADR-0025).
/// Unlike [`load`], it never moves the key to a stronger TPM policy, whose
/// round trip would unseal it a second time; irlumed does that at startup.
///
/// # Errors
/// As [`load`].
pub fn load_with_key(user: &str) -> irlume_common::Result<Option<LoadedEnrollment>> {
    HYBRID
        .load_snapshot(user)
        .map(|loaded| loaded.map(|snapshot| (snapshot.enrollment, snapshot.key)))
}

/// Load an enrollment without writing enrollment, key, recovery, or lock files
/// or initializing a persistent TPM storage root key. Legacy migration happens
/// only in memory; encrypted stores still require successful TPM unsealing.
///
/// # Errors
/// Returns an error if the existing user lock is absent, or on a read, unseal,
/// or decryption failure. This diagnostic path does not initialize state.
pub fn load_read_only(user: &str) -> irlume_common::Result<Option<Enrollment>> {
    HYBRID
        .load_snapshot_read_only(user)
        .map(|loaded| loaded.map(|snapshot| snapshot.enrollment))
}

/// A primary enrollment together with the key its load unsealed and the
/// exact bytes it was parsed from. The IR-only route pins its primary
/// scope by these bytes' digest, offers them to the secondary store's
/// activation check without a second read, and lends the key to the
/// request so nothing unseals twice (ADR-0028 §4-5).
pub struct PrimarySnapshot {
    pub enrollment: Enrollment,
    /// `None` for a plaintext store.
    pub key: Option<Zeroizing<Vec<u8>>>,
    /// The file's bytes as parsed (ciphertext for an encrypted store).
    pub bytes: Vec<u8>,
}

/// [`load_with_key`] as a [`PrimarySnapshot`].
///
/// # Errors
/// As [`load_with_key`].
pub fn load_snapshot(user: &str) -> irlume_common::Result<Option<PrimarySnapshot>> {
    HYBRID.load_snapshot(user)
}

/// [`load_read_only`] as a [`PrimarySnapshot`], keeping the key it unsealed.
///
/// # Errors
/// As [`load_read_only`].
pub fn load_snapshot_read_only(user: &str) -> irlume_common::Result<Option<PrimarySnapshot>> {
    HYBRID.load_snapshot_read_only(user)
}

impl EnrollmentStore {
    /// Read only this store's primary, with the normal key-upgrade policy.
    ///
    /// # Errors
    /// As [`load`].
    pub fn load(self, user: &str) -> irlume_common::Result<Option<Enrollment>> {
        self.snapshot_in(user, template_key::KeyLoadPolicy::Upgrade)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.enrollment))
    }

    /// Like [`Self::load`], but bounds waiting on the per-account state lock by
    /// `timeout` so startup maintenance cannot block indefinitely behind a held
    /// lock.
    ///
    /// # Errors
    /// As [`load`].
    pub fn try_load_bounded(
        self,
        user: &str,
        timeout: std::time::Duration,
    ) -> irlume_common::Result<template_key::BoundedOutcome<Option<Enrollment>>> {
        let Some(_state) =
            template_key::UserStateLock::try_acquire_in_bounded(self, user, true, timeout)?
        else {
            return Ok(template_key::BoundedOutcome::Contended);
        };
        self.snapshot_locked_in(user, template_key::KeyLoadPolicy::Upgrade)
            .map(|snapshot| {
                template_key::BoundedOutcome::Completed(
                    snapshot.map(|snapshot| snapshot.enrollment),
                )
            })
    }

    /// Read only this store's primary without moving the sealed key.
    ///
    /// # Errors
    /// As [`load_unmoved`].
    pub fn load_unmoved(&self, user: &str) -> irlume_common::Result<Option<Enrollment>> {
        self.load_snapshot(user)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.enrollment))
    }

    /// Snapshot only this store's primary and adopt the request's one unseal.
    ///
    /// # Errors
    /// As [`load_snapshot`], including a pending account-wide removal.
    pub fn load_snapshot(&self, user: &str) -> irlume_common::Result<Option<PrimarySnapshot>> {
        self.snapshot_in(user, template_key::KeyLoadPolicy::Keep)
    }

    /// Like [`Self::load_snapshot`], but bounds waiting on the per-account
    /// state lock by `timeout` and stops early when `cancelled` returns `true`.
    ///
    /// # Errors
    /// As [`Self::load_snapshot`], plus [`irlume_common::Error::Preempted`]
    /// when cancelled while waiting on the lock and
    /// [`irlume_common::Error::DeadlineExpired`] when lock acquisition times
    /// out.
    pub fn load_snapshot_bounded(
        &self,
        user: &str,
        timeout: std::time::Duration,
        cancelled: impl Fn() -> bool,
    ) -> irlume_common::Result<Option<PrimarySnapshot>> {
        let deadline = std::time::Instant::now().checked_add(timeout);
        let _state = loop {
            if cancelled() {
                return Err(irlume_common::Error::Preempted(
                    "authentication cancelled".into(),
                ));
            }
            if let Some(lock) = template_key::UserStateLock::try_acquire_in_bounded(
                *self,
                user,
                true,
                std::time::Duration::ZERO,
            )? {
                break lock;
            }
            let sleep = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(irlume_common::Error::DeadlineExpired);
                    }
                    remaining.min(std::time::Duration::from_millis(20))
                }
                None => std::time::Duration::from_millis(20),
            };
            std::thread::sleep(sleep);
        };
        if cancelled() {
            return Err(irlume_common::Error::Preempted(
                "authentication cancelled".into(),
            ));
        }
        self.snapshot_locked_in(user, template_key::KeyLoadPolicy::Keep)
    }

    /// Snapshot without creating state, settling a replacement or persisting a TPM key.
    ///
    /// # Errors
    /// As [`load_snapshot_read_only`].
    pub fn load_snapshot_read_only(
        self,
        user: &str,
    ) -> irlume_common::Result<Option<PrimarySnapshot>> {
        self.snapshot_in(user, template_key::KeyLoadPolicy::ReadOnly)
    }

    /// Like [`Self::load_snapshot_read_only`], but bounds waiting on the
    /// existing per-account state lock by `timeout` and stops early when
    /// `cancelled` returns `true`, without creating lock state or settling
    /// replacements.
    ///
    /// # Errors
    /// As [`Self::load_snapshot_read_only`], plus
    /// [`irlume_common::Error::Preempted`] when cancelled while waiting on the
    /// lock and [`irlume_common::Error::DeadlineExpired`] when lock acquisition
    /// times out.
    pub fn load_snapshot_read_only_bounded(
        self,
        user: &str,
        timeout: std::time::Duration,
        cancelled: impl Fn() -> bool,
    ) -> irlume_common::Result<Option<PrimarySnapshot>> {
        let deadline = std::time::Instant::now().checked_add(timeout);
        let _state = loop {
            if cancelled() {
                return Err(irlume_common::Error::Preempted(
                    "authentication cancelled".into(),
                ));
            }
            if let Some(lock) = try_acquire_read_only_state_lock(user)? {
                break lock;
            }
            let sleep = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(irlume_common::Error::DeadlineExpired);
                    }
                    remaining.min(std::time::Duration::from_millis(20))
                }
                None => std::time::Duration::from_millis(20),
            };
            std::thread::sleep(sleep);
        };
        self.require_available(user)?;
        if cancelled() {
            return Err(irlume_common::Error::Preempted(
                "authentication cancelled".into(),
            ));
        }
        self.snapshot_locked_in(user, template_key::KeyLoadPolicy::ReadOnly)
    }

    fn snapshot_in(
        self,
        user: &str,
        policy: template_key::KeyLoadPolicy,
    ) -> irlume_common::Result<Option<PrimarySnapshot>> {
        let _state = if policy == template_key::KeyLoadPolicy::ReadOnly {
            template_key::UserStateLock::read_only_in(self, user)?
        } else {
            template_key::UserStateLock::acquire_in(self, user, true)?
        };
        self.snapshot_locked_in(user, policy)
    }

    fn snapshot_locked_in(
        self,
        user: &str,
        policy: template_key::KeyLoadPolicy,
    ) -> irlume_common::Result<Option<PrimarySnapshot>> {
        reject_if_pending_scoped_deletion(self, user)?;
        let path = self.primary_path(user);
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(irlume_common::Error::Io(error.to_string())),
        };
        parse_snapshot_in(self, user, data, |user, account| {
            template_key::load_in(self, user, account, policy)
        })
    }
}

struct ReadOnlyStateLock(fs::File);

impl Drop for ReadOnlyStateLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            // SAFETY: the guard owns a valid open descriptor throughout Drop.
            unsafe {
                libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Nonblocking acquisition of an existing per-account state lock without
/// creating directories, creating the lock file, or settling replacements.
fn try_acquire_read_only_state_lock(
    user: &str,
) -> irlume_common::Result<Option<ReadOnlyStateLock>> {
    let path = template_key::key_dir().join(".locks").join(format!(
        "{}.lock",
        irlume_common::sha256_hex(user.as_bytes())
    ));
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(false)
        .create(false)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&path).map_err(|error| {
        irlume_common::Error::Io(format!("open state lock {}: {error}", path.display()))
    })?;
    if !file
        .metadata()
        .map_err(|error| irlume_common::Error::Io(error.to_string()))?
        .file_type()
        .is_file()
    {
        return Err(irlume_common::Error::Io(format!(
            "state lock is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `file` owns this live descriptor; LOCK_NB cannot block and
        // the returned guard keeps the descriptor open until Drop unlocks it.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(irlume_common::Error::Io(format!(
                "lock state transaction {}: {err}",
                path.display(),
            )));
        }
    }
    Ok(Some(ReadOnlyStateLock(file)))
}

#[cfg(test)]
fn load_with(
    user: &str,
    acquire_lock: impl FnOnce(&str) -> irlume_common::Result<template_key::UserStateLock>,
    load_key: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
) -> irlume_common::Result<Option<LoadedEnrollment>> {
    load_snapshot_with(user, acquire_lock, load_key)
        .map(|loaded| loaded.map(|snapshot| (snapshot.enrollment, snapshot.key)))
}

#[cfg(test)]
fn load_snapshot_with(
    user: &str,
    acquire_lock: impl FnOnce(&str) -> irlume_common::Result<template_key::UserStateLock>,
    load_key: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
) -> irlume_common::Result<Option<PrimarySnapshot>> {
    let _state = acquire_lock(user)?;
    let path = profile_path(user);
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(&path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    parse_snapshot_with(user, data, load_key)
}

/// Parse already-read bytes while a diagnostic holds the account lock.
#[cfg(any(test, feature = "ir-only-evaluation"))]
pub(crate) fn snapshot_locked(
    user: &str,
    data: Vec<u8>,
    _state: &template_key::UserStateLock,
    load_key: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
) -> irlume_common::Result<Option<PrimarySnapshot>> {
    parse_snapshot_with(user, data, load_key)
}

#[cfg(any(test, feature = "ir-only-evaluation"))]
fn parse_snapshot_with(
    user: &str,
    data: Vec<u8>,
    load_key: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
) -> irlume_common::Result<Option<PrimarySnapshot>> {
    parse_snapshot_in(HYBRID, user, data, load_key)
}

fn parse_snapshot_in(
    store: EnrollmentStore,
    user: &str,
    data: Vec<u8>,
    load_key: impl FnOnce(&str, &mut Account<'_>) -> irlume_common::Result<Zeroizing<Vec<u8>>>,
) -> irlume_common::Result<Option<PrimarySnapshot>> {
    // Error and account-mismatch returns must erase a plaintext source buffer.
    let mut data = Zeroizing::new(data);
    // Validate the encrypted format before resolving a key: on TPM hosts,
    // key resolution can open a TPM context and attempt an unseal.
    let is_enc = match serde_json::from_slice::<serde_json::Value>(&data) {
        Ok(value) => is_encrypted_enrollment(&value)?,
        Err(_) => false,
    };
    // An enrollment, or the key it is encrypted under, recorded for another
    // uid reads as absent: the account is not enrolled (`crate::account`).
    let mut account = Account::new(user);
    let key = if is_enc {
        let loaded = load_key(user, &mut account);
        match account.absent_if_other(loaded)? {
            Some(key) => Some(key),
            None => return Ok(None),
        }
    } else {
        None
    };
    let mut enrollment = deserialize_enrollment(&data, key.as_ref().map(|k| k.as_slice()))?;
    validate_scope(store, user, &enrollment, enrollment.uid)?;
    let checked = account.require(Record::Enrollment, enrollment.uid);
    if account.absent_if_other(checked)?.is_none() {
        return Ok(None);
    }
    // The uid the checks above held the enrollment and its key to, carried
    // to a save of this enrollment ([`Enrollment::loaded_for`]). When neither
    // records one, the uid the name resolves to now: the save is then held
    // to the account this load was for, not to one that takes the name in
    // between.
    enrollment.loaded_for = account.current_uid();
    Ok(Some(PrimarySnapshot {
        enrollment,
        key,
        bytes: std::mem::take(&mut *data),
    }))
}

/// Ownership preflight under the raw account lock. No replacement recovery
/// or key rewrite may take place before the removal is authorized.
pub(crate) fn snapshot_for_removal(
    store: EnrollmentStore,
    user: &str,
) -> irlume_common::Result<Option<PrimarySnapshot>> {
    let Some(mut data) =
        read_recovery_store(&store.primary_path(user), RECOVERY_PRIMARY_MAX_BYTES)?
    else {
        return Ok(None);
    };
    parse_snapshot_in(store, user, std::mem::take(&mut *data), |user, account| {
        template_key::load_in(store, user, account, template_key::KeyLoadPolicy::ReadOnly)
    })
}

/// Parses the enrollment at an explicit path WITHOUT acquiring the user
/// state lock (ADR-0024 §1.1 note: the coordinator's pin and grant
/// boundary run after the authentication-flow loader, which held the
/// lock; a concurrent legacy write can at worst change the file's bytes,
/// which the snapshot-digest binding treats as a change - fail-closed).
///
/// Same parse semantics as [`load`]: legacy-format files migrate in
/// memory, sealed envelopes require a loadable template key for `user`.
/// A missing file is `Ok(None)`.
///
/// # Errors
/// Returns an error on read, envelope-version, key-load, or parse
/// failure - never a plaintext fallback for an encrypted store.
pub fn load_path_unlocked(
    user: &str,
    path: &std::path::Path,
) -> irlume_common::Result<Option<Enrollment>> {
    load_path_with_source(
        user,
        path,
        &mut template_key::RequestTemplateKey::production(),
    )
}

/// [`load_path_unlocked`] with the request's key source (ADR-0025): an
/// encrypted store borrows the key the request already holds, or has the
/// source unseal once; a plaintext store never asks for a key. An encrypted
/// store on a host whose source lends no key fails closed.
///
/// # Errors
/// As [`load_path_unlocked`].
pub fn load_path_with_source(
    user: &str,
    path: &std::path::Path,
    keys: &mut dyn template_key::TemplateKeySource,
) -> irlume_common::Result<Option<Enrollment>> {
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    let is_enc = match serde_json::from_slice::<serde_json::Value>(&data) {
        Ok(value) => is_encrypted_enrollment(&value)?,
        Err(_) => false,
    };
    let enrollment = if is_enc {
        // The key source checks the sealed key's uid before it unseals.
        let Some(key) = keys.template_key(user)? else {
            return Err(irlume_common::Error::Policy(format!(
                "no template key is available to read '{user}'s encrypted store"
            )));
        };
        deserialize_enrollment(&data, Some(key))?
    } else {
        deserialize_enrollment(&data, None)?
    };
    // Recorded for another uid: absent, as in `load`.
    let mut account = Account::new(user);
    let checked = account.require(Record::Enrollment, enrollment.uid);
    if account.absent_if_other(checked)?.is_none() {
        return Ok(None);
    }
    Ok(Some(Enrollment {
        loaded_for: account.current_uid(),
        ..enrollment
    }))
}

/// Whether the on-disk store for `user` is encrypted, `Ok(None)` when there
/// is no store at all, and `Err` when a store exists but cannot be read.
///
/// Read from the file's own `enc` envelope, NOT from whether a template key
/// exists. Those two answers disagree in exactly one state, and it is the state
/// the user most needs told about: an encrypted store whose key has been lost.
/// Reporting that as "plaintext at rest" both understates the privacy posture
/// and hides the data loss, and it points the user at `recovery setup` when the
/// only remaining move is to re-enroll.
///
/// An unreadable store is NOT the same as an absent one: collapsing it to
/// `None` would deny "not enrolled" where the caller's full load reports an
/// error (and the password fallback). Unparseable bytes read as plaintext so
/// that full load surfaces the real parse error instead of this probe.
///
/// # Errors
/// `Io` when a store exists but cannot be read.
pub fn store_is_encrypted(user: &str) -> irlume_common::Result<Option<bool>> {
    HYBRID.store_is_encrypted(user)
}

impl EnrollmentStore {
    /// Inspect the on-disk encryption indication in this namespace.
    ///
    /// # Errors
    /// As [`store_is_encrypted`].
    pub fn store_is_encrypted(self, user: &str) -> irlume_common::Result<Option<bool>> {
        self.require_available(user)?;
        let path = self.primary_path(user);
        match fs::read(&path) {
            Ok(data) => match serde_json::from_slice::<serde_json::Value>(&data) {
                Ok(value) => is_encrypted_enrollment(&value).map(Some),
                Err(_) => Ok(Some(false)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match fs::symlink_metadata(&path)
            {
                Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Ok(_) => Err(irlume_common::Error::Io(format!(
                    "dangling enrollment link at {}",
                    path.display()
                ))),
                Err(meta_err) => Err(irlume_common::Error::Io(meta_err.to_string())),
            },
            Err(e) => Err(irlume_common::Error::Io(e.to_string())),
        }
    }
}

/// What [`delete`] found and removed for one account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// The primary enrollment file existed and was removed.
    pub enrollment: bool,
    /// The added cameras' store (`cameras/<user>.json`), its commit journal
    /// or a staging file one of their writers left existed and was removed.
    pub camera_store: bool,
}

/// Deletes all of `user`'s face data under the user state lock: the added
/// cameras' store, its commit journal and any staging file an interrupted
/// write of either left beside them (removing the account's face data
/// covers every camera group, ADR-0024 §4.2), then the primary enrollment,
/// then the now-orphaned template key and recovery envelope (a fresh
/// enrollment mints a new key).
///
/// The camera store goes first, its journal before it: a journal left
/// behind would let the next authentication's commit recovery rewrite the
/// store from it. A failure part way leaves the primary enrollment in place,
/// so the same request can be repeated, rather than an unenrolled account
/// whose camera store no request removes any more.
///
/// # Errors
/// Returns the lock error, or the I/O error of the first removal or
/// directory sync that fails; whatever was removed before it stays removed.
pub fn delete(user: &str) -> irlume_common::Result<Deleted> {
    delete_with(user, sync_directory)
}

/// [`delete`] with the camera directory's sync supplied (tests fail it).
fn delete_with(
    user: &str,
    mut sync_dir: impl FnMut(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<Deleted> {
    delete_in(HYBRID, user, None, &mut sync_dir, || Ok(()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingScopedDeletion {
    #[serde(default)]
    pub(crate) enrollment: bool,
    #[serde(default)]
    pub(crate) camera_store: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<String>,
}

/// Durable marker for an in-progress scoped account deletion: lives beside the
/// namespace's replacement record in `store.key_dir()` so a failure after
/// committing deletion intent remains resumable under the account lock.
pub(crate) fn scoped_deletion_record_path(store: EnrollmentStore, user: &str) -> PathBuf {
    store.key_dir().join(format!("{user}.deleting"))
}

const MAX_PENDING_DELETION_BYTES: u64 = 64 * 1024;

pub(crate) fn read_pending_scoped_deletion(
    path: &Path,
) -> irlume_common::Result<Option<PendingScopedDeletion>> {
    match crate::envelope::read_bounded(path, MAX_PENDING_DELETION_BYTES) {
        Ok(bytes) => serde_json::from_slice::<PendingScopedDeletion>(&bytes)
            .map(Some)
            .map_err(|e| {
                irlume_common::Error::Io(format!("parse pending deletion {}: {e}", path.display()))
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match fs::symlink_metadata(path) {
            Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Ok(_) => Err(irlume_common::Error::Io(format!(
                "dangling pending deletion link {}",
                path.display()
            ))),
            Err(meta_err) => Err(irlume_common::Error::Io(meta_err.to_string())),
        },
        Err(e) => Err(irlume_common::Error::Io(format!(
            "read pending deletion {}: {e}",
            path.display()
        ))),
    }
}

pub(crate) fn reject_if_pending_scoped_deletion(
    store: EnrollmentStore,
    user: &str,
) -> irlume_common::Result<()> {
    let mut account = Account::new(user);
    reject_if_pending_scoped_deletion_with(store, user, &mut account)
}

fn reject_if_pending_scoped_deletion_with(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
) -> irlume_common::Result<()> {
    let pending_marker = scoped_deletion_record_path(store, user);
    if let Some(pending) = read_pending_scoped_deletion(&pending_marker)? {
        account.require(Record::Enrollment, pending.uid)?;
        let detail = match pending.profile.as_deref() {
            Some(profile) => format!(
                "deletion of profile '{profile}' for '{user}' is still pending; retry deleting '{profile}' before continuing"
            ),
            None => format!(
                "a face deletion for '{user}' is still pending; finish the pending deletion before continuing"
            ),
        };
        return Err(irlume_common::Error::Policy(detail));
    }
    Ok(())
}

fn write_pending_scoped_deletion(
    path: &Path,
    record: &PendingScopedDeletion,
) -> irlume_common::Result<()> {
    let json =
        serde_json::to_vec(record).map_err(|e| irlume_common::Error::Protocol(e.to_string()))?;
    if json.len() as u64 > MAX_PENDING_DELETION_BYTES {
        return Err(irlume_common::Error::Policy(
            "the profile name is too long to record a pending deletion".into(),
        ));
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    irlume_common::create_dir_all_durable_mode(dir, 0o700)
        .map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    irlume_common::write_0600_atomic(path, &json)
        .map_err(|e| irlume_common::Error::Io(e.to_string()))
}

pub(crate) fn remove_file_and_sync_dir(
    path: &Path,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<bool> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let existed = match fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(irlume_common::Error::Io(format!(
                "remove {}: {e}",
                path.display()
            )));
        }
    };
    match sync_dir(dir) {
        Ok(()) => Ok(existed),
        Err(e) if !existed && e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(irlume_common::Error::Io(format!(
            "sync {}: {e}",
            dir.display()
        ))),
    }
}

impl EnrollmentStore {
    /// Remove one namespace only, preserving the historical scoped deletion semantics.
    ///
    /// # Errors
    /// As [`delete`].
    pub fn delete(self, user: &str) -> irlume_common::Result<Deleted> {
        self.delete_with_guard(user, || Ok(()))
    }

    /// Remove one namespace with a final guard under the shared account lock.
    ///
    /// # Errors
    /// As [`delete`], or the guard's refusal before removing any file.
    pub fn delete_with_guard(
        self,
        user: &str,
        check: impl FnOnce() -> irlume_common::Result<()>,
    ) -> irlume_common::Result<Deleted> {
        delete_in(self, user, None, &mut sync_directory, check)
    }

    /// Remove one namespace as a last-profile deletion, recording `profile` in
    /// the pending-deletion marker so an interrupted cleanup can be resumed by
    /// repeating the same profile deletion.
    ///
    /// # Errors
    /// As [`delete`], or the guard's refusal before removing any file.
    pub fn delete_profile_with_guard(
        self,
        user: &str,
        profile: &str,
        check: impl FnOnce() -> irlume_common::Result<()>,
    ) -> irlume_common::Result<Deleted> {
        delete_in(self, user, Some(profile), &mut sync_directory, check)
    }

    /// Resume an interrupted scoped deletion if its pending marker exists.
    ///
    /// Returns `Ok(None)` when no pending deletion is recorded. Enforces exact
    /// UID binding (`Account::require`) and exact `profile` scope match so an
    /// unrelated request or reassigned UID never swallows a pending deletion.
    ///
    /// # Errors
    /// Returns lock, account-ownership, scope-mismatch, guard, marker, or
    /// remaining removal/sync errors.
    pub fn resume_pending_deletion_with_guard(
        self,
        user: &str,
        profile: Option<&str>,
        check: impl FnOnce() -> irlume_common::Result<()>,
    ) -> irlume_common::Result<Option<Deleted>> {
        let marker = scoped_deletion_record_path(self, user);
        if !crate::path_present(&marker).map_err(|e| irlume_common::Error::Io(e.to_string()))? {
            return Ok(None);
        }
        let _state = template_key::UserStateLock::acquire_in(self, user, false)?;
        let Some(pending) = read_pending_scoped_deletion(&marker)? else {
            return Ok(None);
        };
        let mut account = Account::new(user);
        account.require(Record::Enrollment, pending.uid)?;
        check_pending_deletion_scope(profile, pending.profile.as_deref())?;
        validate_delete_ownership_unlocked(self, user, &mut account)?;
        check()?;
        finish_delete_unlocked(
            self,
            user,
            pending,
            &marker,
            true,
            &mut account,
            &mut sync_directory,
        )
        .map(Some)
    }
}

fn check_pending_deletion_scope(
    requested: Option<&str>,
    recorded: Option<&str>,
) -> irlume_common::Result<()> {
    if requested != recorded {
        let msg = match recorded {
            Some(recorded) => format!(
                "deletion of profile '{recorded}' is still pending; retry deleting '{recorded}'"
            ),
            None => "an account-level face deletion is still pending; retry forgetting the recognizer or removing face data".into(),
        };
        return Err(irlume_common::Error::Protocol(msg));
    }
    Ok(())
}

/// Validate on-disk UID ownership of a JSON artifact before scoped deletion
/// writes `<user>.deleting` or unlinks any file. Refuses symbolic links,
/// non-regular non-directory nodes, malformed JSON, and UID mismatches.
/// Directories are tolerated here because `remove_file` cannot unlink them.
fn validate_artifact_uid_for_delete(
    path: &Path,
    max_bytes: u64,
    record: Record,
    account: &mut Account<'_>,
) -> irlume_common::Result<()> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(irlume_common::Error::Io(format!(
                "refusing symbolic link at {}",
                path.display()
            )));
        }
        Err(e) => {
            return Err(irlume_common::Error::Io(format!(
                "open {}: {e}",
                path.display()
            )));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| irlume_common::Error::Io(format!("stat {}: {e}", path.display())))?;
    if meta.is_dir() {
        return Ok(());
    }
    if !meta.is_file() {
        return Err(irlume_common::Error::Io(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(irlume_common::Error::Io(format!(
            "{} exceeds maximum size",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| irlume_common::Error::Io(format!("read {}: {e}", path.display())))?;
    if bytes.len() as u64 > max_bytes {
        return Err(irlume_common::Error::Io(format!(
            "{} exceeds maximum size",
            path.display()
        )));
    }
    let probe = match parse_artifact_uid_probe(&bytes) {
        Ok(probe) => probe,
        Err(e) => {
            let trimmed = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
            if record == Record::Enrollment || trimmed == Some(b'{') {
                return Err(irlume_common::Error::Io(format!(
                    "parse {}: {e}",
                    path.display()
                )));
            }
            // Non-JSON sentinel bytes on a template-key or recovery path cannot
            // hold a valid UID-bound envelope written by irlume; treat as unbound.
            return Ok(());
        }
    };
    match probe {
        ArtifactUidProbe::NonObject => {
            if record == Record::Enrollment {
                return Err(irlume_common::Error::Io(format!(
                    "parse {}: expected JSON object",
                    path.display()
                )));
            }
            Ok(())
        }
        ArtifactUidProbe::Object(None | Some(UidField::Null)) => Ok(()),
        ArtifactUidProbe::Object(Some(UidField::Valid(uid))) => account.require(record, Some(uid)),
        ArtifactUidProbe::Object(Some(UidField::Invalid)) => Err(irlume_common::Error::Io(
            format!("invalid uid field in {}", path.display()),
        )),
    }
}

enum UidField {
    Null,
    Valid(u32),
    Invalid,
}

enum ArtifactUidProbe {
    NonObject,
    Object(Option<UidField>),
}

enum UidProbeFieldKey {
    Uid,
    Other,
}

impl<'de> serde::Deserialize<'de> for UidProbeFieldKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldKeyVisitor;
        impl serde::de::Visitor<'_> for FieldKeyVisitor {
            type Value = UidProbeFieldKey;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(if v == "uid" {
                    UidProbeFieldKey::Uid
                } else {
                    UidProbeFieldKey::Other
                })
            }
        }
        deserializer.deserialize_str(FieldKeyVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for UidField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UidFieldVisitor;
        impl<'de> serde::de::Visitor<'de> for UidFieldVisitor {
            type Value = UidField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value for uid")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UidField::Null)
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(u32::try_from(v).map_or(UidField::Invalid, UidField::Valid))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(u32::try_from(v).map_or(UidField::Invalid, UidField::Valid))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(UidField::Invalid)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(UidField::Invalid)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(UidField::Invalid)
            }
            fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(UidField::Invalid)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(UidField::Invalid)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(UidField::Invalid)
            }
        }
        deserializer.deserialize_any(UidFieldVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for ArtifactUidProbe {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ProbeVisitor;
        impl<'de> serde::de::Visitor<'de> for ProbeVisitor {
            type Value = ArtifactUidProbe;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON document")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ArtifactUidProbe::NonObject)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut uid_field: Option<UidField> = None;
                while let Some(key) = map.next_key::<UidProbeFieldKey>()? {
                    match key {
                        UidProbeFieldKey::Uid => {
                            let value = map.next_value::<UidField>()?;
                            if uid_field.is_some() {
                                uid_field = Some(UidField::Invalid);
                            } else {
                                uid_field = Some(value);
                            }
                        }
                        UidProbeFieldKey::Other => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ArtifactUidProbe::Object(uid_field))
            }
        }
        deserializer.deserialize_any(ProbeVisitor)
    }
}

/// Streaming JSON probe that validates syntax and root object shape while
/// reading only the top-level `"uid"` field and skipping every other value via
/// `serde::de::IgnoredAny`, so plaintext biometric templates are never copied
/// into unzeroized heap allocations.
fn parse_artifact_uid_probe(bytes: &[u8]) -> Result<ArtifactUidProbe, serde_json::Error> {
    serde_json::from_slice(bytes)
}

/// Mirror `backend_enrollment.rs` UID ownership validation across primary,
/// template-key, and recovery envelopes before committing scoped deletion.
fn validate_delete_ownership_unlocked(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
) -> irlume_common::Result<()> {
    validate_artifact_uid_for_delete(
        &store.primary_path(user),
        RECOVERY_PRIMARY_MAX_BYTES,
        Record::Enrollment,
        account,
    )?;
    validate_artifact_uid_for_delete(
        &store.key_path(user),
        crate::envelope::MAX_ENVELOPE_BYTES,
        Record::TemplateKey,
        account,
    )?;
    validate_artifact_uid_for_delete(
        &store.recovery_path(user),
        crate::recovery::MAX_RECOVERY_FILE_BYTES,
        Record::Recovery,
        account,
    )?;
    Ok(())
}

fn camera_artifacts_present_unlocked(
    namespace: EnrollmentStore,
    user: &str,
) -> irlume_common::Result<bool> {
    let store = namespace.secondary_path(user);
    let dir = store.parent().unwrap_or_else(|| Path::new("."));
    let intent = crate::multi_camera::commit::intent_path_for(&store);
    if crate::path_present(&intent).map_err(|e| irlume_common::Error::Io(e.to_string()))?
        || crate::path_present(&store).map_err(|e| irlume_common::Error::Io(e.to_string()))?
    {
        return Ok(true);
    }
    Ok(!camera_staging_files(&store, dir)?.is_empty())
}

/// Reconcile leftover `.<user>.deleting.tmp.<pid>.<seq>` staging files under
/// the account lock. Only staging files whose parsed record matches `user` and
/// `account` are unlinked and synced; unverifiable or foreign-UID staging files
/// fail closed.
fn cleanup_pending_deletion_stages_unlocked(
    marker: &Path,
    user: &str,
    account: &mut Account<'_>,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<()> {
    let dir = marker.parent().unwrap_or_else(|| Path::new("."));
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(irlume_common::Error::Io(format!(
                "list {}: {e}",
                dir.display()
            )));
        }
    };
    let mut stages = Vec::new();
    for entry in entries {
        let stage = entry
            .map_err(|e| irlume_common::Error::Io(format!("list {}: {e}", dir.display())))?
            .path();
        if crate::backend_enrollment::is_atomic_stage_of(marker, &stage) {
            stages.push(stage);
        }
    }
    for stage in stages {
        let Some(staged) = read_pending_scoped_deletion(&stage)? else {
            continue;
        };
        if staged.user.as_deref().is_some_and(|u| u != user) {
            return Err(irlume_common::Error::Policy(format!(
                "pending deletion staging file {} belongs to another account",
                stage.display()
            )));
        }
        if account.current_uid().is_some() && staged.uid.is_none() {
            return Err(irlume_common::Error::Policy(format!(
                "pending deletion staging file {} is missing owner uid",
                stage.display()
            )));
        }
        account.require(Record::Enrollment, staged.uid)?;
        let _ = remove_file_and_sync_dir(&stage, sync_dir)?;
    }
    Ok(())
}

fn delete_in(
    store: EnrollmentStore,
    user: &str,
    profile: Option<&str>,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
    check: impl FnOnce() -> irlume_common::Result<()>,
) -> irlume_common::Result<Deleted> {
    let _state = template_key::UserStateLock::acquire_in(store, user, false)?;
    check()?;
    let mut account = Account::new(user);
    let marker = scoped_deletion_record_path(store, user);
    let existing_marker = read_pending_scoped_deletion(&marker)?;
    let mut pending = match existing_marker {
        Some(existing) => {
            account.require(Record::Enrollment, existing.uid)?;
            check_pending_deletion_scope(profile, existing.profile.as_deref())?;
            existing
        }
        None => PendingScopedDeletion {
            profile: profile.map(str::to_owned),
            user: Some(user.to_owned()),
            ..PendingScopedDeletion::default()
        },
    };
    validate_delete_ownership_unlocked(store, user, &mut account)?;
    let primary_path = store.primary_path(user);
    let primary_present =
        crate::path_present(&primary_path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    let camera_present = camera_artifacts_present_unlocked(store, user)?;
    let key_present = crate::path_present(&store.key_path(user))
        .map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    let recovery_present = crate::path_present(&store.recovery_path(user))
        .map_err(|e| irlume_common::Error::Io(e.to_string()))?;
    let has_marker =
        crate::path_present(&marker).map_err(|e| irlume_common::Error::Io(e.to_string()))?;

    if primary_present || camera_present || key_present || recovery_present || has_marker {
        pending.enrollment |= primary_present;
        pending.camera_store |= camera_present;
        if pending.user.is_none() {
            pending.user = Some(user.to_owned());
        }
        if pending.uid.is_none() {
            pending.uid = account.uid_to_record(Record::Enrollment, None)?;
        }
        // Persist the pending deletion intent BEFORE the first destructive
        // mutation so secondary camera removal cannot occur without a durable
        // recovery marker and retries preserve what was removed.
        write_pending_scoped_deletion(&marker, &pending)?;
        finish_delete_unlocked(store, user, pending, &marker, true, &mut account, sync_dir)
    } else {
        cleanup_pending_deletion_stages_unlocked(&marker, user, &mut account, sync_dir)?;
        let marker_dir = marker.parent().unwrap_or_else(|| Path::new("."));
        match sync_dir(marker_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(irlume_common::Error::Io(format!(
                    "sync {}: {e}",
                    marker_dir.display()
                )));
            }
        }
        Ok(Deleted::default())
    }
}

fn finish_delete_unlocked(
    store: EnrollmentStore,
    user: &str,
    mut pending: PendingScopedDeletion,
    marker: &Path,
    clean_camera_store: bool,
    account: &mut Account<'_>,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<Deleted> {
    if clean_camera_store {
        let camera_store = delete_camera_store_unlocked(store, user, sync_dir)?;
        pending.camera_store |= camera_store;
    }
    let primary_removed = remove_file_and_sync_dir(&store.primary_path(user), sync_dir)?;
    pending.enrollment |= primary_removed;
    template_key::forget_key_in_with(store, user, sync_dir)?;
    template_key::forget_recovery_in_with(store, user, sync_dir)?;
    cleanup_pending_deletion_stages_unlocked(marker, user, account, sync_dir)?;
    let _ = remove_file_and_sync_dir(marker, sync_dir)?;
    Ok(Deleted {
        enrollment: pending.enrollment,
        camera_store: pending.camera_store,
    })
}

/// Removes `user`'s added-camera commit journal, then the store, then the
/// staging files their writers left ([`camera_staging_files`]), syncing the
/// directory after each removal so the journal cannot outlive the store
/// after a crash. The caller holds the user state lock. `Ok(true)` when any
/// of these files existed.
///
/// When every file is already gone the directory is synced anyway: an
/// earlier attempt may have removed the last of them and then failed to
/// sync, and the primary enrollment must not go while a power loss could
/// still bring that file back. Only a missing directory skips the sync.
fn delete_camera_store_unlocked(
    namespace: EnrollmentStore,
    user: &str,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> irlume_common::Result<bool> {
    let store = namespace.secondary_path(user);
    let dir = store.parent().unwrap_or_else(|| Path::new("."));
    let mut paths = vec![
        crate::multi_camera::commit::intent_path_for(&store),
        store.clone(),
    ];
    paths.extend(camera_staging_files(&store, dir)?);
    let sync_error =
        |e: std::io::Error| irlume_common::Error::Io(format!("sync {}: {e}", dir.display()));
    let mut removed = false;
    for path in &paths {
        match fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(irlume_common::Error::Io(format!(
                    "remove {}: {e}",
                    path.display()
                )))
            }
        }
        sync_dir(dir).map_err(sync_error)?;
    }
    if !removed {
        match sync_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(sync_error(e)),
        }
    }
    Ok(removed)
}

/// Makes the removals in `dir` durable.
pub(crate) fn sync_directory(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// The staging files in `dir` that a writer of the added cameras' store at
/// `store`, or of its commit journal, left before its rename: an interrupted
/// or failed write keeps the new store bytes there
/// ([`crate::multi_camera::is_staging_file_of`]). A missing directory has
/// none.
pub(crate) fn camera_staging_files(
    store: &Path,
    dir: &Path,
) -> irlume_common::Result<Vec<PathBuf>> {
    let list_error =
        |e: std::io::Error| irlume_common::Error::Io(format!("list {}: {e}", dir.display()));
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(list_error(e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(list_error)?;
        if crate::multi_camera::is_staging_file_of(store, &entry.file_name()) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Has the startup IR compatibility sweep already run for this space?
/// The historical name and marker format are retained for compatibility;
/// the daemon no longer retags enrollment data.
///
/// Reading scan metadata is not free. The answer lives inside the
/// encrypted enrollment, so the daemon used to unseal every user's TPM-sealed
/// template key at startup just to find nothing to do. On a discrete TPM that
/// is seconds per user, it happens on every boot, and the TPM serializes, so it
/// collided with the login it was delaying: a keyring unseal measured 2.70s on a
/// quiet daemon and 18.97s against that startup (#249).
///
/// The marker records the embedding space the sweep completed for. It only ever
/// SKIPS WORK: a missing, stale or unreadable marker runs the sweep, and no
/// security decision reads it. Its absence costs a slow startup, never a wrong
/// answer.
pub fn retag_done_for(space: &str) -> bool {
    HYBRID.retag_done_for(space)
}

impl EnrollmentStore {
    /// Has this store already completed its notice-only compatibility sweep?
    #[must_use]
    pub fn retag_done_for(self, space: &str) -> bool {
        fs::read_to_string(self.primary_dir().join(".ir-retag-space"))
            .map(|s| s.trim() == space)
            .unwrap_or(false)
    }
}

/// Record that the sweep finished for `space`. Best-effort: failing to write it
/// costs a repeated sweep next boot, which is the pre-existing behaviour.
pub fn mark_retag_done(space: &str) {
    HYBRID.mark_retag_done(space);
}

impl EnrollmentStore {
    /// Mark only this store's notice-only compatibility sweep as complete.
    pub fn mark_retag_done(self, space: &str) {
        let path = self.primary_dir().join(".ir-retag-space");
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        // 0600 like every other state file: the content is only a space tag, but
        // a state-dir override can point at a looser directory than production's
        // root-only /var/lib/irlume, and a plain `fs::write` lands 0644 there
        // (found by the 2026-09-17 sandbox battery).
        let _ = irlume_common::write_0600_atomic(&path, format!("{space}\n").as_bytes());
    }
}

/// Every OS user with an enrollment on this host (the `<user>.json` stems in the
/// state dir), sorted. For 1:N identify and status reporting. Returns an empty
/// list if the state dir doesn't exist yet.
pub fn list_users() -> Vec<String> {
    list_users_at(&state_dir())
}

/// Fallible [`list_users`] against the active state directory.
///
/// # Errors
/// Returns any I/O error other than `NotFound` when opening the state directory
/// or reading its entries.
pub fn try_list_users() -> std::io::Result<Vec<String>> {
    try_list_users_at(&state_dir())
}

/// [`list_users`] against an explicit state directory, for callers that sweep
/// state the process environment does not carry (the uninstaller's
/// source-install roots under `~/.local/share/irlume`).
pub fn list_users_at(dir: &Path) -> Vec<String> {
    try_list_users_at(dir).unwrap_or_default()
}

/// Fallible [`list_users_at`]: returns `Ok(Vec::new())` only when `dir` does
/// not exist (`ErrorKind::NotFound`), and propagates directory-open or
/// entry-read errors instead of silently returning a partial user set.
///
/// # Errors
/// Returns any I/O error other than `NotFound` when opening `dir` or reading
/// an entry from it.
pub fn try_list_users_at(dir: &Path) -> std::io::Result<Vec<String>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut users = Vec::new();
    for ent in rd {
        let ent = ent?;
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                users.push(stem.to_string());
            }
        }
    }
    users.sort();
    Ok(users)
}

#[cfg(test)]
mod tests {

    /// ADR-0039 section 4: a nightly build wrote `embed_producer` on its scans.
    /// Such a scan still loads with the same embeddings, and writing it back
    /// omits the field.
    #[test]
    fn a_scan_with_a_retired_embed_producer_loads_and_rewrites_without_it() {
        let original = scan("s", 0.5, Some("embed:x"));
        let mut stored = serde_json::to_value(&original).unwrap();
        stored
            .as_object_mut()
            .unwrap()
            .insert("embed_producer".into(), "cpu:abc:ort-1.28.1:d1g3st".into());
        let loaded: FaceScan = serde_json::from_value(stored).unwrap();
        assert_eq!(loaded.rgb, original.rgb);
        assert_eq!(
            serde_json::to_value(&loaded).unwrap(),
            serde_json::to_value(&original).unwrap()
        );
    }

    #[test]
    fn retag_marker_is_written_no_looser_than_0600() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("retag-marker-mode"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        mark_retag_done("embed:test");
        std::env::remove_var("IRLUME_STATE_DIR");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(".ir-retag-space"))
            .expect("marker written")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "the retag marker must not be group/world readable"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_users_at_reads_only_the_named_dir() {
        let dir = PathBuf::from(crate::test_tmp_dir("list-users-at"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("cameras")).unwrap();
        fs::write(dir.join("bob.json"), b"{}").unwrap();
        fs::write(dir.join("cameras/bob.json"), b"{}").unwrap();
        fs::write(dir.join("note.txt"), b"").unwrap();
        assert_eq!(list_users_at(&dir), vec!["bob".to_string()]);
        assert!(
            list_users_at(&dir.join("nonexistent")).is_empty(),
            "a missing dir is no users, never an error"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Plants `u`'s enrollment (plaintext), added-camera store and journal,
    /// sealed-key and recovery files, plus another account's camera store,
    /// under a fresh state dir. Returns (primary, store, journal, other).
    fn plant_account_state(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let _ = fs::remove_dir_all(dir);
        std::env::set_var("IRLUME_STATE_DIR", dir);
        let primary = profile_path("u");
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        fs::write(&primary, serialize_enrollment(&sample(), None).unwrap()).unwrap();
        let store = crate::multi_camera::secondary_store_path("u");
        let journal = crate::multi_camera::commit::intent_path_for(&store);
        let other = crate::multi_camera::secondary_store_path("v");
        fs::create_dir_all(store.parent().unwrap()).unwrap();
        for path in [&store, &journal, &other] {
            fs::write(path, b"{}").unwrap();
        }
        for path in [
            template_key::key_path("u"),
            template_key::recovery_path("u"),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"{}").unwrap();
        }
        (primary, store, journal, other)
    }

    #[test]
    fn deleting_an_account_removes_its_added_camera_store_and_journal() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-camera-store"));
        let (primary, store, journal, other) = plant_account_state(&dir);

        assert_eq!(
            delete("u").unwrap(),
            Deleted {
                enrollment: true,
                camera_store: true
            }
        );
        for path in [
            primary,
            store.clone(),
            journal,
            template_key::key_path("u"),
            template_key::recovery_path("u"),
        ] {
            assert!(!path.exists(), "{} outlived the deletion", path.display());
        }
        assert!(
            other.exists(),
            "another account's camera store is untouched"
        );

        // A camera store left without its enrollment goes on the next
        // deletion too, and a deletion with nothing left is a no-op.
        fs::write(&store, b"{}").unwrap();
        assert_eq!(
            delete("u").unwrap(),
            Deleted {
                enrollment: false,
                camera_store: true
            }
        );
        assert!(!store.exists());
        assert_eq!(delete("u").unwrap(), Deleted::default());
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_camera_journal_that_cannot_be_removed_keeps_the_store_and_the_enrollment() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-camera-journal"));
        let (primary, store, journal, _) = plant_account_state(&dir);
        // A directory in the journal's place cannot be unlinked, even by root.
        fs::remove_file(&journal).unwrap();
        fs::create_dir_all(journal.join("blocker")).unwrap();

        delete("u").expect_err("a journal that stays must fail the deletion");
        assert!(store.exists(), "the store goes only after its journal");
        assert!(
            primary.exists(),
            "the enrollment stays so the deletion can be repeated"
        );
        assert!(template_key::key_path("u").exists());

        fs::remove_dir_all(&journal).unwrap();
        assert_eq!(
            delete("u").unwrap(),
            Deleted {
                enrollment: true,
                camera_store: true
            }
        );
        assert!(!store.exists() && !primary.exists());
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_repeated_deletion_syncs_the_camera_directory_before_the_enrollment_goes() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-camera-resync"));
        let (primary, store, journal, _) = plant_account_state(&dir);
        let cameras = store.parent().unwrap().to_path_buf();
        let failed = || std::io::Error::other("sync failed");

        // The journal's removal is synced, the store's is not: both files
        // are gone, but a power loss could still bring the store back.
        let mut syncs = 0;
        delete_with("u", |_| {
            syncs += 1;
            if syncs == 1 {
                Ok(())
            } else {
                Err(failed())
            }
        })
        .expect_err("a failed sync must fail the deletion");
        assert!(!journal.exists() && !store.exists());
        assert!(primary.exists(), "the enrollment stays after a failed sync");

        // The repeated request finds nothing left to remove in the camera
        // directory and still syncs it; a failure keeps the enrollment.
        delete_with("u", |_| Err(failed()))
            .expect_err("the camera directory must be synced before the enrollment goes");
        assert!(primary.exists() && template_key::key_path("u").exists());

        let mut synced = Vec::new();
        assert_eq!(
            delete_with("u", |dir| {
                synced.push(dir.to_path_buf());
                Ok(())
            })
            .unwrap(),
            Deleted {
                enrollment: true,
                // The durable pending deletion marker persisted before the
                // first unlink preserves that secondary camera data was removed.
                camera_store: true
            }
        );
        assert_eq!(synced.first(), Some(&cameras));
        assert!(
            synced.contains(&dir),
            "primary parent directory must be synced: {synced:?}"
        );
        assert!(
            synced.contains(&template_key::key_dir()),
            "template-key directory must be synced: {synced:?}"
        );
        assert!(!primary.exists());

        // Without a camera directory there is nothing to sync there, while
        // existing parent directories still sync cleanly.
        fs::remove_dir_all(&cameras).unwrap();
        assert_eq!(
            delete_with("u", sync_directory).unwrap(),
            Deleted::default()
        );
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_scoped_deletion_after_primary_unlink_resumes_and_syncs_parents() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-resume-after-primary"));
        let (primary, _store, _journal, _) = plant_account_state(&dir);
        let recovery = HYBRID.recovery_path("u");
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // A directory at the recovery path makes `remove_file` fail with EISDIR
        // even when tests run as root, simulating a post-primary removal fault.
        let _ = fs::remove_file(&recovery);
        fs::create_dir(&recovery).unwrap();

        let err = HYBRID
            .delete_profile_with_guard("u", "Face Profile 1", || Ok(()))
            .expect_err("recovery unlink fault must fail the deletion");
        assert!(err.to_string().contains("remove"), "{err}");
        assert!(!primary.exists(), "primary was already unlinked");
        assert!(
            scoped_deletion_record_path(HYBRID, "u").is_file(),
            "pending deletion marker must survive failure"
        );

        // Wrong profile name or account-level resume must not swallow a profile-scoped marker.
        let mismatch = HYBRID
            .resume_pending_deletion_with_guard("u", Some("Other Profile"), || Ok(()))
            .expect_err("wrong profile must refuse");
        assert!(
            mismatch.to_string().contains("Face Profile 1"),
            "{mismatch}"
        );
        let scope_mismatch = HYBRID
            .resume_pending_deletion_with_guard("u", None, || Ok(()))
            .expect_err("None scope must not swallow a profile-scoped pending deletion");
        assert!(
            scope_mismatch.to_string().contains("Face Profile 1"),
            "{scope_mismatch}"
        );

        // Saving a new enrollment while deletion is pending must refuse.
        let mut new_enr = sample();
        new_enr.user = "u".into();
        let save_err = save_with_key(&new_enr, |_, _| Ok(None))
            .expect_err("save_in must refuse while a scoped deletion is pending");
        assert!(save_err.to_string().contains("still pending"), "{save_err}");

        // Resolve the fault and retry with the same profile.
        fs::remove_dir(&recovery).unwrap();
        fs::write(&recovery, b"{}").unwrap();
        let resumed = HYBRID
            .resume_pending_deletion_with_guard("u", Some("Face Profile 1"), || Ok(()))
            .expect("retry must complete cleanly")
            .expect("pending deletion was present");
        assert!(resumed.enrollment);
        assert!(!recovery.exists());
        assert!(!template_key::key_path("u").exists());
        assert!(!scoped_deletion_record_path(HYBRID, "u").exists());

        // A further retry reports no pending deletion.
        assert_eq!(
            HYBRID
                .resume_pending_deletion_with_guard("u", Some("Face Profile 1"), || Ok(()))
                .unwrap(),
            None
        );

        // Cross-UID refusal and exact-profile refusal for `profile: None` markers.
        {
            let _orig_uid = crate::account::remember("u", 4100);
            let (_primary2, _, _, _) = plant_account_state(&dir);
            let _ = fs::remove_file(&recovery);
            fs::create_dir(&recovery).unwrap();
            HYBRID
                .delete_with_guard("u", || Ok(()))
                .expect_err("recovery fault pauses account-level deletion");
            // A profile-scoped call must NOT resume a `profile: None` marker.
            let err = HYBRID
                .resume_pending_deletion_with_guard("u", Some("Nonexistent"), || Ok(()))
                .expect_err("Some(profile) must not resume an account-level pending deletion");
            assert!(err.to_string().contains("account-level"), "{err}");

            // Reassigned UID must be refused on resume.
            let _moved_uid = crate::account::remember("u", 4200);
            let uid_err = HYBRID
                .resume_pending_deletion_with_guard("u", None, || Ok(()))
                .expect_err("different UID must not resume prior UID's pending deletion");
            assert!(uid_err.to_string().contains("4100"), "{uid_err}");
            drop(_moved_uid);

            // Original UID resumes cleanly once the fault clears.
            fs::remove_dir(&recovery).unwrap();
            fs::write(&recovery, b"{}").unwrap();
            let done = HYBRID
                .resume_pending_deletion_with_guard("u", None, || Ok(()))
                .expect("original UID resumes account-level deletion")
                .expect("pending deletion existed");
            assert!(done.enrollment);
            assert!(!scoped_deletion_record_path(HYBRID, "u").exists());
        }

        // Dangling template-key symlink must fail closed in replacement_key_in.
        let key_link = HYBRID.key_path("dangling-key-user");
        fs::create_dir_all(key_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(dir.join("missing-key"), &key_link).unwrap();
        let mut account = Account::new("dangling-key-user");
        let key_err = replacement_key_in(
            HYBRID,
            "dangling-key-user",
            &mut account,
            |_, _| Err(irlume_common::Error::Io("unreadable dangling key".into())),
            |_, _| {},
            |_, _| panic!("must not fall through to first_save over a dangling key symlink"),
        );
        assert!(key_err.is_err());

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_in_refuses_scope_mismatch_while_primary_is_still_present() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-scope-mismatch-with-primary"));
        let _uid = crate::account::remember("u", 4100);
        let (primary, _, _, _) = plant_account_state(&dir);
        let marker = scoped_deletion_record_path(HYBRID, "u");
        let pending = PendingScopedDeletion {
            enrollment: true,
            camera_store: false,
            profile: None,
            uid: Some(4100),
            user: Some("u".into()),
        };
        write_pending_scoped_deletion(&marker, &pending).unwrap();

        // A profile-scoped deletion must refuse with Error::Protocol and leave
        // both the marker (`profile: None`) and the primary enrollment untouched.
        let err = HYBRID
            .delete_profile_with_guard("u", "Face Profile 1", || Ok(()))
            .expect_err("profile deletion must refuse an account-level pending marker");
        assert!(
            matches!(err, irlume_common::Error::Protocol(_)),
            "expected Protocol error, got: {err:?}"
        );
        assert!(err.to_string().contains("account-level"), "{err}");
        assert!(primary.is_file(), "primary must remain intact on refusal");
        assert_eq!(
            read_pending_scoped_deletion(&marker).unwrap(),
            Some(pending),
            "pending marker must not be mutated into a profile-scoped marker"
        );

        // Retrying with the matching account-level scope succeeds cleanly.
        let deleted = HYBRID
            .delete_with_guard("u", || Ok(()))
            .expect("matching account-level retry must succeed");
        assert!(deleted.enrollment);
        assert!(!primary.exists());
        assert!(!marker.exists());

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_in_syncs_key_dir_before_publishing_after_pending_marker_unlink() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("save-syncs-key-dir"));
        let (primary, _, _, _) = plant_account_state(&dir);
        let marker = scoped_deletion_record_path(HYBRID, "u");
        let key_dir = HYBRID.key_dir();

        // Simulate a deletion that unlinks `<user>.deleting` in VFS and then
        // fails the final `sync_dir(key_dir)`.
        let mut fail_marker_sync = |sync_target: &Path| {
            if sync_target == key_dir && !marker.exists() {
                Err(std::io::Error::other("simulated key_dir sync failure"))
            } else {
                sync_directory(sync_target)
            }
        };
        let del_err = delete_in(HYBRID, "u", None, &mut fail_marker_sync, || Ok(()))
            .expect_err("simulated marker-unlink key_dir sync error must fail deletion");
        assert!(del_err.to_string().contains("sync"), "{del_err}");
        assert!(!primary.exists());
        assert!(!marker.exists());

        // While `key_dir` sync still fails, `save_in` must refuse to publish a
        // fresh enrollment so power loss cannot resurrect `<user>.deleting`.
        let mut fresh = sample();
        fresh.user = "u".into();
        let save_err = save_in_with_key_dir_sync(
            HYBRID,
            &fresh,
            |_, _| Ok(None),
            |_path, _bytes| panic!("publisher must not run while key_dir sync fails"),
            |sync_target| {
                assert_eq!(sync_target, key_dir);
                Err(std::io::Error::other("key_dir still failing sync"))
            },
        )
        .expect_err("save_in must propagate key_dir sync errors");
        assert!(save_err.to_string().contains("sync"), "{save_err}");
        assert!(
            !primary.exists(),
            "primary must not be published while key_dir sync fails"
        );

        // Once `key_dir` sync succeeds, publishing the new enrollment succeeds.
        save_in_with_key_dir_sync(
            HYBRID,
            &fresh,
            |_, _| Ok(None),
            |path, bytes| {
                irlume_common::write_atomic_reporting(path, bytes, 0o600)
                    .map_err(|e| irlume_common::Error::Io(e.to_string()))
            },
            sync_directory,
        )
        .expect("save_in must succeed once key_dir sync succeeds");
        assert!(primary.is_file());

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_an_account_removes_the_staging_files_its_camera_store_writers_left() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-camera-staging"));
        let (primary, store, journal, other) = plant_account_state(&dir);
        fs::remove_file(&store).unwrap();
        fs::remove_file(&journal).unwrap();
        let cameras = store.parent().unwrap();
        // What an interrupted save_secondary, and an interrupted commit of
        // the store or of its journal, leave: the store's bytes under a
        // staging name.
        let left = [
            ".u.json.tmp-4242",
            ".u.json.commit-tmp-17",
            ".u.json.intent.commit-tmp-17",
        ];
        // Another account's staging files ("v", and "u.json" whose store is
        // u.json.json), and names that only resemble u's.
        let kept = [
            ".v.json.tmp-4242",
            ".u.json.json.tmp-17",
            ".u.json.tmp-",
            ".u.json.tmp-17.swp",
            "u.json.tmp-17",
            ".u.json.bak",
        ];
        for name in left.iter().chain(&kept) {
            fs::write(cameras.join(name), b"{}").unwrap();
        }

        assert_eq!(
            delete("u").unwrap(),
            Deleted {
                enrollment: true,
                camera_store: true
            }
        );
        for name in left {
            assert!(!cameras.join(name).exists(), "{name} outlived the deletion");
        }
        for name in kept {
            assert!(cameras.join(name).exists(), "{name} is not u's and stays");
        }
        assert!(!primary.exists() && other.exists());
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_only_plaintext_load_preserves_enrollment_and_missing_state() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-store"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        assert!(load_read_only("u").is_err());
        assert!(!dir.exists());
        drop(template_key::UserStateLock::acquire("u").unwrap());
        assert!(load_read_only("u").unwrap().is_none());
        let path = profile_path("u");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let bytes = serialize_enrollment(&sample(), None).unwrap();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(load_read_only("u").unwrap().unwrap().user, "u");
        assert_eq!(fs::read(&path).unwrap(), bytes);
        std::env::remove_var("IRLUME_STATE_DIR");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn protected_load_decrypts_without_rewriting_enrollment() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-encrypted-store"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        drop(template_key::UserStateLock::acquire("u").unwrap());
        let path = profile_path("u");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let bytes = serialize_enrollment(&sample(), Some(&[42; 32])).unwrap();
        fs::write(&path, &bytes).unwrap();
        let loaded = load_with(
            "u",
            template_key::UserStateLock::acquire_read_only,
            |user, _| {
                assert_eq!(user, "u");
                Ok(Zeroizing::new(vec![42; 32]))
            },
        )
        .unwrap()
        .unwrap();
        let (loaded, key) = loaded;
        assert_eq!(
            key.as_deref().map(Vec::as_slice),
            Some(&[42u8; 32][..]),
            "the key the load unsealed is returned for the request to lend"
        );
        assert_eq!(
            loaded.profiles[0].scans[0].ir.as_deref(),
            Some(&[0.5, 0.6][..])
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(load_with(
            "u",
            template_key::UserStateLock::acquire_read_only,
            |_, _| {
                Err(irlume_common::Error::Policy(
                    "synthetic unseal refusal".into(),
                ))
            }
        )
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        std::env::remove_var("IRLUME_STATE_DIR");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_ir_withholds_both_calibration_slots_only_for_its_recognizer() {
        let c = crate::calib::IrCalibration {
            m: vec![vec![1.0]],
            n_rows: vec![vec![1.0]],
            lambda: 0.1,
            fitted_pairs: 5,
        };
        let mut p = FaceProfile {
            name: "p".into(),
            scans: vec![scan_in_space("legacy", 4, None)],
            ir_calib: Some(c.clone()),
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        // Old calibration may have fitted this unknown IR, even though newly
        // tagged templates are the only templates that matching will admit.
        assert!(p.calib_for(LEGACY_RECOGNIZER_SPACE).is_none());
        p.set_calib_for(LEGACY_RECOGNIZER_SPACE, Some(c.clone()));
        assert!(p.calib_for(LEGACY_RECOGNIZER_SPACE).is_none());
        p.set_calib_for("embed:other", Some(c));
        assert!(p.calib_for("embed:other").is_some());
        let before = serde_json::to_value(&p).unwrap();
        assert!(p.calib_for(LEGACY_RECOGNIZER_SPACE).is_none());
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            before,
            "read preserves stored data"
        );
        p.scans[0].embed_space = Some("embed:other".into());
        assert!(p.calib_for(LEGACY_RECOGNIZER_SPACE).is_some());
        assert!(p.calib_for("embed:other").is_none());
        p.scans[0].ir = None;
        assert!(
            p.calib_for("embed:other").is_some(),
            "RGB-only is not unknown IR"
        );
    }

    fn scan(name: &str, v: f32, space: Option<&str>) -> FaceScan {
        FaceScan {
            name: name.into(),
            rgb: vec![v; 4],
            ir: None,
            ir_space: None,
            embed_space: space.map(str::to_string),
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    #[test]
    fn rgb_templates_from_another_recognizer_are_not_offered_for_matching() {
        // Cosine is only meaningful inside one embedding space, so a template
        // tagged with a different recognizer must not reach the comparison at
        // all, and an untagged scan is comparable only with the one recognizer
        // that can have produced it (#276).
        let enr = Enrollment {
            user: "u".into(),
            profiles: vec![FaceProfile {
                name: "p".into(),
                scans: vec![
                    scan("same", 1.0, Some("embed:aaaaaaaaaaaa")),
                    scan("other", 2.0, Some("embed:bbbbbbbbbbbb")),
                    scan("legacy", 3.0, None),
                ],
                ir_calib: None,
                ir_calibs: Default::default(),
                ir_calibs_v2: Default::default(),
            }],
            ..Default::default()
        };
        let names = |v: Vec<(&str, &str, &[f32])>| {
            v.into_iter()
                .map(|(_, n, _)| n.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(enr.rgb_scans_in("embed:aaaaaaaaaaaa")),
            vec!["same"],
            "a foreign tag and an untagged scan must both be excluded \
             under a non-legacy recognizer"
        );
        assert_eq!(
            names(enr.rgb_scans_in(LEGACY_RECOGNIZER_SPACE)),
            vec!["legacy"],
            "an untagged scan is comparable only with the legacy recognizer"
        );
        // The unfiltered accessor is for diagnostics and keeps everything.
        assert_eq!(names(enr.rgb_scans()), vec!["same", "other", "legacy"]);
        // A recognizer nothing was enrolled under gets NO templates: matching
        // must come up empty rather than score across spaces.
        assert!(enr.rgb_scans_in("embed:cccccccccccc").is_empty());
    }

    #[test]
    fn scans_are_counted_per_recognizer() {
        // #288: the scan limit bounds best-of-N false-accept inflation, and a
        // comparison only ranges over one space, so a profile full of one
        // model's scans must still be able to hold another's.
        let p = FaceProfile {
            name: "p".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: vec![
                scan("a", 1.0, Some("embed:model-a")),
                scan("b", 2.0, Some("embed:model-a")),
                scan("c", 3.0, Some("embed:model-b")),
                scan("legacy", 4.0, None),
            ],
            ir_calibs_v2: Default::default(),
        };
        assert_eq!(p.scans_in("embed:model-a"), 2);
        assert_eq!(p.scans_in("embed:model-b"), 1);
        // Untagged scans belong to the shipped recognizer, the same rule
        // matching applies, so they count there and nowhere else.
        assert_eq!(p.scans_in(LEGACY_RECOGNIZER_SPACE), 1);
        assert_eq!(p.scans_in("embed:model-c"), 0);
        // And the total is not the per-recognizer count.
        assert_eq!(p.scans.len(), 4);
    }

    #[test]
    fn calibrations_are_per_recognizer_and_the_legacy_slot_still_reads() {
        use crate::calib::IrCalibration;
        let calib = |pairs: usize| IrCalibration {
            m: vec![vec![1.0]],
            n_rows: vec![vec![1.0]],
            lambda: 0.1,
            fitted_pairs: pairs,
        };
        let mut p = FaceProfile {
            name: "p".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };

        // A profile written before per-model keying carries only the legacy
        // slot; it must still read under the shipped recognizer, and must NOT
        // be handed to another model.
        p.ir_calib = Some(calib(5));
        assert_eq!(
            p.calib_for(LEGACY_RECOGNIZER_SPACE).map(|c| c.fitted_pairs),
            Some(5)
        );
        assert!(p.calib_for("embed:model-b").is_none());

        // Recording model B's calibration must leave the shipped one intact.
        // This is the #288 bug: one slot, overwritten by whichever model was
        // loaded at refit, so switching back applied B's calibration to A's
        // templates.
        p.set_calib_for("embed:model-b", Some(calib(7)));
        assert_eq!(
            p.calib_for("embed:model-b").map(|c| c.fitted_pairs),
            Some(7)
        );
        assert_eq!(
            p.calib_for(LEGACY_RECOGNIZER_SPACE).map(|c| c.fitted_pairs),
            Some(5),
            "another model's refit must not touch the shipped calibration"
        );

        // Recording the shipped recognizer's calibration mirrors into the
        // legacy slot, so an older irlume reading this file still finds it.
        p.set_calib_for(LEGACY_RECOGNIZER_SPACE, Some(calib(9)));
        assert_eq!(p.ir_calib.as_ref().map(|c| c.fitted_pairs), Some(9));
        assert_eq!(
            p.calib_for("embed:model-b").map(|c| c.fitted_pairs),
            Some(7)
        );

        // Clearing is per model, and clears the mirror for the shipped one.
        p.set_calib_for("embed:model-b", None);
        assert!(p.calib_for("embed:model-b").is_none());
        assert_eq!(
            p.calib_for(LEGACY_RECOGNIZER_SPACE).map(|c| c.fitted_pairs),
            Some(9)
        );
        p.set_calib_for(LEGACY_RECOGNIZER_SPACE, None);
        assert!(p.ir_calib.is_none());
        assert!(p.calib_for(LEGACY_RECOGNIZER_SPACE).is_none());
    }

    #[test]
    fn an_enrollment_written_before_keying_still_deserializes() {
        // On-disk compatibility: the keyed map is additive, so a file from an
        // older irlume (legacy slot only, no ir_calibs key) must load and keep
        // its calibration.
        let json = r#"{"user":"u","profiles":[{"name":"p","scans":[],
            "ir_calib":{"m":[[1.0]],"n_rows":[[1.0]],"lambda":0.1,"fitted_pairs":4}}]}"#;
        let enr: Enrollment = serde_json::from_str(json).expect("old file must load");
        let p = &enr.profiles[0];
        assert!(p.ir_calibs.is_empty());
        assert_eq!(
            p.calib_for(LEGACY_RECOGNIZER_SPACE).map(|c| c.fitted_pairs),
            Some(4)
        );
    }

    #[test]
    fn recognizer_space_matching_pins_the_legacy_concession() {
        // Tagged scans compare by equality.
        assert!(recognizer_space_matches(Some("embed:aa"), "embed:aa"));
        assert!(!recognizer_space_matches(Some("embed:aa"), "embed:bb"));
        // Untagged scans belong to the one recognizer that predates tagging,
        // and to nothing else: `None` under an arbitrary model would hand every
        // pre-tagging enrollment to whatever weights are loaded.
        assert!(recognizer_space_matches(None, LEGACY_RECOGNIZER_SPACE));
        assert!(!recognizer_space_matches(None, "embed:aa"));
        // The pinned digest is the full 64-hex sha256 of glintr100.onnx from
        // models/SHA256SUMS; a truncated pin would weaken every comparison
        // above.
        assert_eq!(LEGACY_RECOGNIZER_SPACE.len(), "embed:".len() + 64);
    }
    use super::*;

    /// The retag marker skips work and answers a question about work only.
    ///
    /// It exists because ASKING whether a user needs a retag costs a TPM unseal,
    /// and doing that per user at startup collided with the login it delayed
    /// (#249). Its whole contract: it matches only the space it recorded, an
    /// absent or unreadable marker means "sweep", and a different embedding
    /// space means "sweep again". Nothing security-relevant may ever read it,
    /// which is why it lives beside the enrollments rather than inside one.
    #[test]
    fn the_retag_marker_only_matches_the_space_it_recorded() {
        // Held across the whole test, not just the set_var: every assertion
        // below reads a path derived from IRLUME_STATE_DIR, and another test
        // repointing it mid-run makes those reads describe a different
        // directory than the one just written.
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("irlume-retag-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);

        // Nothing recorded yet: the sweep must run.
        assert!(
            !retag_done_for("raw"),
            "an absent marker must not skip the sweep"
        );

        mark_retag_done("raw");
        assert!(
            retag_done_for("raw"),
            "the recorded space must be recognised"
        );

        // An adapter change moves the space, so the sweep is owed again.
        assert!(
            !retag_done_for("adapter:deadbeef"),
            "a different embedding space must run the sweep again"
        );

        // Garbage on disk is not a match, so it fails towards doing the work.
        fs::write(dir.join(".ir-retag-space"), b"\x00not a space").unwrap();
        assert!(
            !retag_done_for("raw"),
            "an unreadable or unexpected marker must fall back to sweeping"
        );

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_format_migrates_to_one_profile() {
        let old = LegacyProfile {
            user: "u".into(),
            templates: vec![vec![0.1; 4], vec![0.2; 4]],
            ir_templates: vec![vec![0.3; 4]],
            ir_depth_samples: vec![1.4],
            ir_brightness_samples: vec![90.0],
        };
        let e = migrate(old);
        assert_eq!(e.profiles.len(), 1);
        assert_eq!(e.profiles[0].name, "Face Profile 1");
        assert_eq!(e.profiles[0].scans.len(), 2);
        assert_eq!(e.profiles[0].scans[0].name, "Face Scan 1");
        assert_eq!(e.profiles[0].scans[0].ir.as_ref().unwrap().len(), 4);
        assert!(e.profiles[0].scans[1].ir.is_none()); // only one ir template
        assert_eq!(e.total_scans(), 2);
        assert!(!e.require_eyes_open);
    }

    fn sample() -> Enrollment {
        Enrollment {
            user: "u".into(),
            uid: None,
            loaded_for: None,
            last_scan_number: None,
            profiles: vec![FaceProfile {
                ir_calib: None,
                ir_calibs: Default::default(),
                name: "Face Profile 1".into(),
                scans: vec![FaceScan {
                    name: "Face Scan 1".into(),
                    rgb: vec![0.1, 0.2, 0.3, 0.4],
                    ir: Some(vec![0.5, 0.6]),
                    ir_space: None,
                    embed_space: None,
                    ir_center_edge_ratio: 1.4,
                    ir_brightness: 90.0,
                    pitch: 0.52,
                    captured_at: None,
                    yaw: None,
                    rgb_brightness: None,
                    ambient_lit: None,
                    generation: None,
                }],
                ir_calibs_v2: Default::default(),
            }],
            require_eyes_open: true,
            camera_binding: None,
            ir_to_rgb_registration: None,
            closure_calibration: None,
        }
    }

    /// `sample()` as `user`'s plaintext enrollment recording `uid`.
    fn plant_plaintext(dir: &Path, user: &str, uid: Option<u32>) -> Vec<u8> {
        let mut enrollment = sample();
        enrollment.user = user.into();
        enrollment.uid = uid;
        let bytes = serialize_enrollment(&enrollment, None).unwrap();
        fs::create_dir_all(dir).unwrap();
        fs::write(profile_path(user), &bytes).unwrap();
        bytes
    }

    /// A fresh state dir for one uid test, under `IRLUME_STATE_DIR`.
    fn uid_sandbox(name: &str) -> PathBuf {
        let dir = PathBuf::from(crate::test_tmp_dir(name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        dir
    }

    fn leave_uid_sandbox(dir: &Path) {
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(dir);
    }

    /// Plant a synthetic added-camera store for `user` and the commit journal
    /// beside it; returns both paths.
    fn plant_camera_store(user: &str) -> (PathBuf, PathBuf) {
        let store = crate::multi_camera::secondary_store_path(user);
        let journal = crate::multi_camera::commit::intent_path_for(&store);
        fs::create_dir_all(store.parent().unwrap()).unwrap();
        fs::write(&store, b"synthetic camera store").unwrap();
        fs::write(&journal, b"synthetic commit journal").unwrap();
        (store, journal)
    }

    struct PublicationSandbox {
        dir: PathBuf,
        previous: Option<std::ffi::OsString>,
    }
    impl PublicationSandbox {
        fn new(tag: &str) -> Self {
            let previous = std::env::var_os("IRLUME_STATE_DIR");
            Self {
                dir: uid_sandbox(tag),
                previous,
            }
        }
    }
    impl Drop for PublicationSandbox {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
                None => std::env::remove_var("IRLUME_STATE_DIR"),
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn late_publisher_refuses_loss_during_key_preparation_without_replacing_primary() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let sandbox = PublicationSandbox::new("late-key-loss");
        let user = "late-key-loss";
        let _account = crate::account::remember(user, 6811);
        let before = plant_plaintext(&sandbox.dir, user, Some(6811));
        let current = std::cell::Cell::new(true);
        let calls = std::cell::Cell::new(0);
        let mut replacement = sample();
        replacement.user = user.into();
        replacement.uid = Some(6811);
        replacement.profiles[0].name = "New profile".into();
        let error = save_with_key_and_publisher(
            &replacement,
            |_, _| {
                current.set(false); // The retained admission is lost during blocking preparation.
                Ok(None)
            },
            |_, _| {
                calls.set(calls.get() + 1);
                assert!(!current.get(), "the publisher ran before key preparation");
                Err(irlume_common::Error::Policy(
                    "camera continuity lost".into(),
                ))
            },
        )
        .unwrap_err();
        assert!(
            matches!(error, irlume_common::Error::Policy(ref message) if message == "camera continuity lost")
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(fs::read(profile_path(user)).unwrap(), before);
        assert!(!crate::replacement::record_path(user).exists());
    }

    #[test]
    fn late_publisher_refusal_restores_another_accounts_key_before_returning() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let _sandbox = PublicationSandbox::new("late-key-rollback");
        let user = "late-key-rollback";
        let key_before = plant_replaced(user, &[41u8; 32], 6821);
        let primary_before = fs::read(profile_path(user)).unwrap();
        let recovery = template_key::recovery_path(user);
        let store = crate::multi_camera::secondary_store_path(user);
        let intent = crate::multi_camera::commit::intent_path_for(&store);
        let recovery_before = fs::read(&recovery).unwrap();
        let store_before = fs::read(&store).unwrap();
        let intent_before = fs::read(&intent).unwrap();
        let _account = crate::account::remember(user, 6822);
        let mut replacement = sample();
        replacement.user = user.into();
        replacement.uid = Some(6822);
        let error = save_with_key_and_publisher(
            &replacement,
            |user, account| {
                template_key::ensure_key_with(
                    user,
                    account,
                    Some(&key_is_another_accounts),
                    fake_load,
                    no_move,
                    fake_seal,
                )
                .map(Some)
            },
            |_, _| {
                assert!(
                    fs::read(template_key::key_path(user)).unwrap() != key_before,
                    "key preparation did not replace the other account's key"
                );
                assert!(crate::replacement::record_path(user).exists());
                Err(irlume_common::Error::Policy("late camera refusal".into()))
            },
        )
        .unwrap_err();
        assert!(
            matches!(error, irlume_common::Error::Policy(ref message) if message == "late camera refusal")
        );
        assert!(
            fs::read(template_key::key_path(user)).unwrap() == key_before,
            "the refused publication did not restore the original key"
        );
        assert!(
            fs::read(profile_path(user)).unwrap() == primary_before,
            "primary changed on refusal"
        );
        assert!(
            fs::read(recovery).unwrap() == recovery_before,
            "recovery changed on refusal"
        );
        assert!(
            fs::read(store).unwrap() == store_before,
            "secondary changed on refusal"
        );
        assert!(
            fs::read(intent).unwrap() == intent_before,
            "intent changed on refusal"
        );
        assert!(
            !crate::replacement::record_path(user).exists(),
            "rollback must precede the refusal return"
        );
    }

    #[test]
    fn late_publisher_visible_receipt_keeps_replacement_pending_instead_of_rollback() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let _sandbox = PublicationSandbox::new("late-visible-receipt");
        let user = "late-visible-receipt";
        let key_before = plant_replaced(user, &[42u8; 32], 6831);
        let primary_before = fs::read(profile_path(user)).unwrap();
        let _account = crate::account::remember(user, 6832);
        let mut replacement = sample();
        replacement.user = user.into();
        replacement.uid = Some(6832);
        let error = save_with_key_and_publisher(
            &replacement,
            |user, account| {
                template_key::ensure_key_with(
                    user,
                    account,
                    Some(&key_is_another_accounts),
                    fake_load,
                    no_move,
                    fake_seal,
                )
                .map(Some)
            },
            |path, bytes| {
                assert!(matches!(
                    persist_enrollment(path, bytes)
                        .map_err(|error| irlume_common::Error::Io(error.to_string()))?,
                    irlume_common::AtomicWrite::Durable
                ));
                Ok(irlume_common::AtomicWrite::VisibleNotDurable(
                    std::io::Error::other("injected directory sync failure"),
                ))
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("published") && error.contains("durability"),
            "{error}"
        );
        assert!(
            fs::read(profile_path(user)).unwrap() != primary_before,
            "the receipt describes no visible primary change"
        );
        assert!(
            fs::read(template_key::key_path(user)).unwrap() != key_before,
            "the visible publication rolled back its key"
        );
        assert!(crate::replacement::record_path(user).exists());
        assert!(template_key::recovery_path(user).exists());
        assert!(crate::multi_camera::secondary_store_path(user).exists());
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert!(!crate::replacement::record_path(user).exists());
        assert!(!template_key::recovery_path(user).exists());
        assert!(!crate::multi_camera::secondary_store_path(user).exists());
        assert!(
            fs::read(template_key::key_path(user)).unwrap() != key_before,
            "settlement rolled back the published key"
        );
    }

    /// An enrollment records the uid it was written for. Every loader reads
    /// one recorded for another uid as absent (not enrolled), and the file
    /// stays on disk; the same file loads for the uid it records.
    #[test]
    fn an_enrollment_recorded_for_another_uid_reads_as_not_enrolled() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-other-enrollment");
        let user = "uid-other-owner";
        let bytes = plant_plaintext(&dir, user, Some(4601));
        {
            let _now = crate::account::remember(user, 4602);
            assert!(load(user).unwrap().is_none());
            assert!(load_read_only(user).unwrap().is_none());
            assert!(load_with_key(user).unwrap().is_none());
            assert!(load_snapshot(user).unwrap().is_none());
            assert!(load_snapshot_read_only(user).unwrap().is_none());
            assert!(load_path_unlocked(user, &profile_path(user))
                .unwrap()
                .is_none());
            assert_eq!(fs::read(profile_path(user)).unwrap(), bytes, "kept");
            assert_eq!(store_is_encrypted(user).unwrap(), Some(false));
        }
        {
            // No account has the name any more: not enrolled either.
            let _gone =
                crate::account::remember_resolution(user, crate::account::Resolution::NoAccount);
            assert!(load(user).unwrap().is_none());
        }
        let _then = crate::account::remember(user, 4601);
        assert_eq!(load(user).unwrap().unwrap().uid, Some(4601));
        leave_uid_sandbox(&dir);
    }

    /// #1077: the enrollment preflight's presence check, read without
    /// unsealing, reads an enrollment as a load does: no profile, a plaintext
    /// one recorded for another uid, or a template key recorded for another
    /// uid is absent; the account's own or a legacy enrollment is present.
    #[test]
    fn has_enrollment_for_reads_another_accounts_enrollment_or_key_as_absent() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("has-enrollment-for");
        let user = "has-enrollment-owner";
        let _now = crate::account::remember(user, 4802);
        assert!(!has_enrollment_for(user), "no profile");
        plant_plaintext(&dir, user, Some(4801));
        assert!(!has_enrollment_for(user), "another uid's enrollment");
        plant_plaintext(&dir, user, Some(4802));
        assert!(has_enrollment_for(user));
        plant_plaintext(&dir, user, None);
        assert!(has_enrollment_for(user), "a legacy enrollment");
        let key = template_key::key_path(user);
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        let mut envelope: crate::envelope::SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        envelope.uid = Some(4801);
        envelope.save(&key).unwrap();
        assert!(
            !has_enrollment_for(user),
            "a template key recorded for another uid"
        );
        leave_uid_sandbox(&dir);
    }

    #[test]
    fn inspect_primary_precheck_preserves_errors_and_classifies_encryption() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("primary-precheck");
        let user = "precheck-owner";
        let _now = crate::account::remember(user, 4902);
        let store = EnrollmentStore::HYBRID;

        // 1. Invalid account name (path traversal) MUST return SerialLoad,
        //    never AbsentOrOtherAccount even when the target does not exist.
        assert_eq!(
            store.inspect_primary_precheck("../nonexistent"),
            PrimaryPrecheck::SerialLoad
        );

        // 2. Missing primary store (`NotFound`) for a valid user denies instantly.
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );

        // 3. Non-NotFound read error (directory at primary path -> EISDIR) and
        //    symlinks (valid target or dangling -> ELOOP/InvalidInput) never
        //    deny as absent and never trigger speculative encryption overlap.
        let primary_path = store.primary_path(user);
        fs::create_dir(&primary_path).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad
        );
        fs::remove_dir(&primary_path).unwrap();

        let symlink_target = dir.join("symlink-target.json");
        fs::write(&symlink_target, br#"{"user":"x","uid":4901,"profiles":[]}"#).unwrap();
        symlink(&symlink_target, &primary_path).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "regular-target symlink must not be followed"
        );
        fs::remove_file(&symlink_target).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "dangling symlink must not be reported as NotFound"
        );
        fs::remove_file(&primary_path).unwrap();

        // 4. Plaintext enrollment owned by another uid denies instantly.
        plant_plaintext(&dir, user, Some(4901));
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );

        // 5. Current user's valid plaintext enrollment and legacy plaintext
        //    (uid = None) stay on SerialLoad; a stale wrong-uid sealed key on
        //    disk alongside a plaintext primary MUST NOT deny as absent
        //    (matching `parse_snapshot_in`).
        let key = template_key::key_path(user);
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        let mut envelope: crate::envelope::SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        envelope.uid = Some(4901);
        envelope.save(&key).unwrap();

        plant_plaintext(&dir, user, Some(4902));
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "plaintext primary + stale wrong-uid key must stay SerialLoad"
        );
        plant_plaintext(&dir, user, None);
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "legacy plaintext + stale wrong-uid key must stay SerialLoad"
        );

        // 6. Corrupt JSON, malformed plaintext shapes, unsupported EncEnvelope
        //    versions, and malformed EncEnvelope fields all return SerialLoad.
        for bad in [
            &b"not json"[..],
            br#"{"user":123,"uid":4901,"profiles":[]}"#,
            br#"{"user":"precheck-owner","uid":4901,"profiles":123}"#,
            br#"{"user":"precheck-owner","uid":4901,"profiles":[null]}"#,
            br#"{"user":"precheck-owner","uid":4901,"profiles":[{"name":"Main","scans":[{}]}]}"#,
            br#"{"uid":4901}"#,
            br#"{"version":99,"enc":"AAAA"}"#,
            br#"{"version":2,"enc":123}"#,
            br#"{"version":2,"key_id":99,"enc":"AAAA"}"#,
            br#"{"enc":null,"user":"precheck-owner","uid":4901,"profiles":[]}"#,
        ] {
            fs::write(&primary_path, bad).unwrap();
            assert_eq!(
                store.inspect_primary_precheck(user),
                PrimaryPrecheck::SerialLoad,
                "malformed input must stay SerialLoad: {}",
                String::from_utf8_lossy(bad)
            );
        }

        // 7. Encrypted enrollment checks sealed template key strictly:
        //    missing or corrupt sealed key -> SerialLoad; current or unbound
        //    Hybrid key -> Encrypted; wrong-uid key -> AbsentOrOtherAccount;
        //    unresolvable account uid (Owner::Unknown) -> SerialLoad.
        let mut enr = Enrollment::new(user);
        enr.uid = Some(4902);
        let key_bytes = [0x42u8; 32];
        let enc_bytes = serialize_enrollment(&enr, Some(&key_bytes)).unwrap();
        fs::write(&primary_path, &enc_bytes).unwrap();

        let _ = fs::remove_file(&key);
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "missing sealed key must not trigger speculative open"
        );
        fs::write(&key, b"not a valid sealed envelope").unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "corrupt sealed key must not trigger speculative open"
        );

        envelope.uid = Some(4902);
        envelope.save(&key).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::Encrypted
        );
        envelope.uid = None;
        envelope.save(&key).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::Encrypted,
            "legacy unbound sealed key on Hybrid stays Encrypted"
        );

        envelope.uid = Some(4901);
        envelope.save(&key).unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );

        {
            let _unknown = crate::account::remember_resolution(
                "precheck-unknown-owner",
                crate::account::Resolution::Unknown,
            );
            let unknown_enr = Enrollment::new("precheck-unknown-owner");
            let unknown_enc = serialize_enrollment(&unknown_enr, Some(&key_bytes)).unwrap();
            fs::write(store.primary_path("precheck-unknown-owner"), &unknown_enc).unwrap();
            let unknown_key = store.key_path("precheck-unknown-owner");
            envelope.uid = Some(4902);
            envelope.save(&unknown_key).unwrap();
            assert_eq!(
                store.inspect_primary_precheck("precheck-unknown-owner"),
                PrimaryPrecheck::SerialLoad,
                "Owner::Unknown must stay SerialLoad"
            );
        }

        // 8. Unreadable primary file (EACCES) and unsearchable parent dir
        //    (EACCES) must NEVER be swallowed as "not enrolled", even with a
        //    wrong-uid key on disk.
        {
            let _restore_file = RestoreMode(primary_path.clone(), 0o600);
            fs::set_permissions(&primary_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&primary_path).is_err() {
                assert_eq!(
                    store.inspect_primary_precheck(user),
                    PrimaryPrecheck::SerialLoad,
                    "file EACCES must not be reported as absent"
                );
            }
        }
        {
            let _restore_dir = RestoreMode(dir.clone(), 0o700);
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::metadata(&primary_path).is_err() {
                assert_eq!(
                    store.inspect_primary_precheck(user),
                    PrimaryPrecheck::SerialLoad,
                    "parent-dir EACCES must not be reported as absent"
                );
            }
        }

        // 9. Pending account-wide removal marker on an encrypted enrollment
        //    must never be swallowed as absent or overlapped.
        envelope.uid = Some(4902);
        envelope.save(&key).unwrap();
        let removal_marker = dir.join(format!(
            ".face-removal-{}",
            irlume_common::sha256_hex(user.as_bytes())
        ));
        fs::write(&removal_marker, b"removing").unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad
        );
        let _ = fs::remove_file(&removal_marker);

        // 10. LiteRT backend store: broken layout stays SerialLoad, missing
        //     user under valid layout denies as AbsentOrOtherAccount, unbound
        //     sealed key (`env.uid == None`) stays SerialLoad, bound current
        //     uid -> Encrypted, bound other uid -> AbsentOrOtherAccount.
        let litert = EnrollmentStore::for_backend(irlume_common::backend::Backend::LiteRt);
        let litert_root = dir.join("litert-v1");
        fs::write(&litert_root, b"not a directory").unwrap();
        assert_eq!(
            litert.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "broken LiteRT layout must not deny as absent"
        );
        fs::remove_file(&litert_root).unwrap();
        assert_eq!(
            litert.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );
        let litert_primary = litert.primary_path(user);
        fs::create_dir_all(litert_primary.parent().unwrap()).unwrap();
        fs::write(&litert_primary, &enc_bytes).unwrap();
        let litert_key = litert.key_path(user);
        fs::create_dir_all(litert_key.parent().unwrap()).unwrap();
        envelope.uid = None;
        envelope.save(&litert_key).unwrap();
        assert_eq!(
            litert.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "LiteRT sealed key with uid = None must stay SerialLoad"
        );
        envelope.uid = Some(4902);
        envelope.save(&litert_key).unwrap();
        assert_eq!(
            litert.inspect_primary_precheck(user),
            PrimaryPrecheck::Encrypted
        );
        envelope.uid = Some(4901);
        envelope.save(&litert_key).unwrap();
        assert_eq!(
            litert.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );

        leave_uid_sandbox(&dir);
    }

    /// An enrollment written before the uid was recorded loads for any uid,
    /// and its next write records the account's uid. A write for a name no
    /// account has records none (writes never fail on the lookup).
    #[test]
    fn an_enrollment_without_a_uid_loads_and_its_next_write_records_the_uid() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-legacy-enrollment");
        let user = "uid-legacy-owner";
        plant_plaintext(&dir, user, None);
        let _now = crate::account::remember(user, 4701);
        let loaded = load(user).unwrap().expect("a legacy enrollment loads");
        assert_eq!(loaded.uid, None);
        assert_eq!(
            loaded.loaded_for,
            Some(4701),
            "loaded for the uid the name resolved to"
        );
        // A plaintext write, as on a host without a TPM.
        save_with_key(&loaded, |_, _| Ok(None)).unwrap();
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(profile_path(user)).unwrap()).unwrap();
        assert_eq!(on_disk["uid"], 4701);
        assert_eq!(load(user).unwrap().unwrap().uid, Some(4701));

        let missing = "irlume-test-no-such-account";
        save_with_key(&Enrollment::new(missing), |_, _| Ok(None)).unwrap();
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(profile_path(missing)).unwrap()).unwrap();
        assert!(on_disk.get("uid").is_none(), "{on_disk}");
        leave_uid_sandbox(&dir);
    }

    /// When the account's uid cannot be resolved, an enrollment that records
    /// a uid is an error (the password fallback), never a grant or "not
    /// enrolled"; one without a uid needs no lookup.
    #[test]
    fn an_enrollment_with_a_uid_is_an_error_when_the_account_cannot_be_resolved() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-unknown-enrollment");
        let user = "uid-unknown-owner";
        let _unknown =
            crate::account::remember_resolution(user, crate::account::Resolution::Unknown);
        plant_plaintext(&dir, user, Some(4801));
        let error = load(user).unwrap_err().to_string();
        assert!(error.contains("could not be resolved"), "{error}");
        assert!(load_with_key(user).is_err());
        plant_plaintext(&dir, user, None);
        assert!(load(user).unwrap().is_some());
        leave_uid_sandbox(&dir);
    }

    /// When the account's uid cannot be resolved, an enrollment write keeps
    /// the uid the enrollment carries, and one without a uid is refused
    /// before anything is written: it would otherwise be a record that any
    /// later account of the same name accepts.
    #[test]
    fn an_enrollment_without_a_uid_is_not_written_when_the_account_cannot_be_resolved() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-unknown-write");
        let user = "uid-unknown-writer";
        let _unknown =
            crate::account::remember_resolution(user, crate::account::Resolution::Unknown);
        let mut enrollment = Enrollment::new(user);
        enrollment.profiles = sample().profiles;
        let error = save_with_key(&enrollment, |_, _| {
            panic!("no key is resolved for a write that is refused")
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("could not be resolved") && error.contains("face enrollment"),
            "{error}"
        );
        assert!(!profile_path(user).exists(), "nothing was written");

        enrollment.uid = Some(4811);
        save_with_key(&enrollment, |_, _| Ok(None)).unwrap();
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(profile_path(user)).unwrap()).unwrap();
        assert_eq!(on_disk["uid"], 4811);
        leave_uid_sandbox(&dir);
    }

    /// A seal for [`template_key::ensure_key_with`] in the replacement tests.
    type FakeSeal = dyn Fn(&str, &[u8], Option<u32>) -> irlume_common::Result<()>;

    /// The fake TPM of the replacement tests: the "sealed blob" is the key.
    fn fake_seal(user: &str, key: &[u8], uid: Option<u32>) -> irlume_common::Result<()> {
        let mut env: crate::envelope::SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        env.private = key.to_vec();
        env.uid = uid;
        env.save(&template_key::key_path(user))
    }

    fn fake_load(
        user: &str,
        account: &mut Account<'_>,
    ) -> irlume_common::Result<Zeroizing<Vec<u8>>> {
        template_key::load_key_with(
            user,
            account,
            template_key::KeyLoadPolicy::Keep,
            |env| Ok(Zeroizing::new(env.private.clone())),
            |_| false,
            |_| panic!("a replacement does not move a key to another policy"),
        )
    }

    /// The move of a kept key to a stronger policy in the tests where none
    /// is available.
    fn no_move(_: &str, _: &[u8]) {}

    /// The move of a kept key to a stronger policy
    /// ([`template_key::move_kept_key`]) in the replacement tests.
    type FakeMove = dyn Fn(&str, &[u8]);

    /// The move of a kept key when the fake TPM always has a stronger
    /// policy: it seals the key under pcrlock, as the ladder would.
    fn fake_move(user: &str, key: &[u8]) {
        template_key::move_kept_key_with(
            user,
            key,
            |_| true,
            |env| Ok(zeroize::Zeroizing::new(env.private.clone())),
            |key| {
                let mut env: crate::envelope::SealedEnvelope =
                    serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                        .unwrap();
                env.policy = crate::envelope::PolicyKind::PcrlockNv {
                    nv_index: crate::tpm::tests::PredictionFixture::NV,
                };
                env.private = key.to_vec();
                Ok(env)
            },
        );
    }

    /// Save `e` with the key choice of `save_replacement` (`replacing`) or of
    /// `save`, sealing a new key with `reseal`.
    fn save_choosing_key(
        e: &Enrollment,
        replacing: bool,
        reseal: &FakeSeal,
    ) -> irlume_common::Result<()> {
        save_moving_kept_key(e, replacing, reseal, &no_move)
    }

    /// [`save_choosing_key`], moving a key the write keeps with `move_kept`.
    fn save_moving_kept_key(
        e: &Enrollment,
        replacing: bool,
        reseal: &FakeSeal,
        move_kept: &FakeMove,
    ) -> irlume_common::Result<()> {
        let enrollment_key = |user: &str, account: &mut Account<'_>| {
            template_key::ensure_key_with(
                user,
                account,
                Some(&key_is_another_accounts),
                fake_load,
                move_kept,
                reseal,
            )
            .map(Some)
        };
        save_with_key(e, |user, account| {
            if replacing {
                replacement_key(user, account, fake_load, move_kept, enrollment_key)
            } else {
                enrollment_key(user, account)
            }
        })
    }

    /// The files of a replacement of `user`'s enrollment, sealed for uid
    /// `old_uid` under `old_key`, with a recovery envelope and an
    /// added-camera store beside it. Returns the key file's bytes.
    fn plant_replaced(user: &str, old_key: &[u8], old_uid: u32) -> Vec<u8> {
        let mut old = sample();
        old.user = user.into();
        old.uid = Some(old_uid);
        fs::write(
            profile_path(user),
            serialize_enrollment(&old, Some(old_key)).unwrap(),
        )
        .unwrap();
        fake_seal(user, old_key, Some(old_uid)).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        fs::write(&recovery, b"synthetic recovery of the replaced key").unwrap();
        plant_camera_store(user);
        fs::read(template_key::key_path(user)).unwrap()
    }

    /// Seal a new key over `user`'s, as an enrollment write that replaces
    /// another uid's does, under the state lock, and stop there: the key is
    /// never settled.
    fn replace_key_and_stop(user: &str) -> Zeroizing<Vec<u8>> {
        let _state = template_key::UserStateLock::acquire(user).unwrap();
        let key = template_key::ensure_key_with(
            user,
            &mut Account::new(user),
            Some(&key_is_another_accounts),
            fake_load,
            no_move,
            fake_seal,
        )
        .unwrap();
        assert!(key.replaces_another());
        Zeroizing::new(key.as_slice().to_vec())
    }

    /// An enrollment write that replaces another uid's records the
    /// replacement durably before it seals the new key. When it stops
    /// before the new enrollment is published, the next acquisition of the
    /// state lock puts the replaced key back and leaves the replaced
    /// enrollment, its recovery envelope and its added-camera store as they
    /// were.
    #[test]
    fn a_replacement_that_stops_before_its_enrollment_is_published_is_undone() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-stop-early");
        let user = "replace-stop-early";
        let key_before = plant_replaced(user, &[31u8; 32], 6201);
        let enrollment_before = fs::read(profile_path(user)).unwrap();
        let record = crate::replacement::record_path(user);
        let _now = crate::account::remember(user, 6202);

        replace_key_and_stop(user);
        assert!(record.exists(), "recorded before the new key");
        assert_ne!(fs::read(template_key::key_path(user)).unwrap(), key_before);

        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert_eq!(
            fs::read(template_key::key_path(user)).unwrap(),
            key_before,
            "the replaced key is back"
        );
        assert_eq!(fs::read(profile_path(user)).unwrap(), enrollment_before);
        assert!(template_key::recovery_path(user).exists());
        assert!(crate::multi_camera::secondary_store_path(user).exists());
        assert!(!record.exists(), "settled");
        leave_uid_sandbox(&dir);
    }

    /// The lock-free precheck leaves another uid's enrollment or key to the
    /// serial load while a replacement record is present or its absence
    /// cannot be established: only the load's state lock settles the
    /// replacement. Here a write for uid 6502 stopped after sealing its key,
    /// and the account name resolves to the replaced uid 6501 again, so the
    /// settlement puts that account's own key back.
    #[test]
    fn inspect_primary_precheck_leaves_a_pending_replacement_to_the_serial_load() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("precheck-replace-pending");
        let user = "precheck-replace-pending";
        let store = EnrollmentStore::HYBRID;
        let key_before = plant_replaced(user, &[34u8; 32], 6501);
        let record = crate::replacement::record_path(user);
        {
            let _writer = crate::account::remember(user, 6502);
            replace_key_and_stop(user);
        }
        assert!(record.exists(), "the replacement is pending");
        let _replaced = crate::account::remember(user, 6501);
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "the new key's uid must not deny while the replacement is pending"
        );

        drop(template_key::UserStateLock::acquire_for_load(user).unwrap());
        assert!(!record.exists(), "settled");
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::Encrypted
        );

        // Another uid's plaintext enrollment denies at once only while no
        // record is pending.
        plant_plaintext(&dir, user, Some(6502));
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );
        fs::write(&record, b"pending").unwrap();
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::SerialLoad,
            "a pending plaintext replacement"
        );
        fs::remove_file(&record).unwrap();
        let key_dir = record.parent().unwrap().to_path_buf();
        let mode = fs::metadata(&key_dir).unwrap().permissions().mode() & 0o7777;
        {
            let _restore = RestoreMode(key_dir.clone(), mode);
            fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::symlink_metadata(&record)
                .is_err_and(|error| error.kind() != std::io::ErrorKind::NotFound)
            {
                assert_eq!(
                    store.inspect_primary_precheck(user),
                    PrimaryPrecheck::SerialLoad,
                    "a record whose absence cannot be established"
                );
            }
        }
        assert_eq!(
            store.inspect_primary_precheck(user),
            PrimaryPrecheck::AbsentOrOtherAccount
        );
        leave_uid_sandbox(&dir);
    }

    /// When the write stops after the new enrollment is published, or its
    /// enrollment may not survive a power loss, the record stays, and the
    /// next acquisition of the state lock finishes the replacement: the
    /// replaced key's recovery envelope and the replaced enrollment's
    /// added-camera store go, and the new key stays. A file written since
    /// the replacement began is not the replaced one and stays.
    #[test]
    fn a_replacement_that_stops_after_its_enrollment_is_published_is_finished() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-stop-late");
        let user = "replace-stop-late";
        let record = crate::replacement::record_path(user);
        let recovery = template_key::recovery_path(user);
        let store = crate::multi_camera::secondary_store_path(user);
        let journal = crate::multi_camera::commit::intent_path_for(&store);
        let _now = crate::account::remember(user, 6302);
        let mut new = Enrollment::new(user);
        new.profiles = sample().profiles;
        new.uid = Some(6302);
        let publish = |key: &[u8]| {
            fs::write(
                profile_path(user),
                serialize_enrollment(&new, Some(key)).unwrap(),
            )
            .unwrap();
        };

        for rewritten_store in [false, true] {
            plant_replaced(user, &[32u8; 32], 6301);
            let key = replace_key_and_stop(user);
            publish(&key);
            if rewritten_store {
                fs::write(&store, b"a store written since").unwrap();
            }
            assert!(record.exists());
            drop(template_key::UserStateLock::acquire(user).unwrap());
            assert!(!record.exists(), "settled");
            assert!(
                !recovery.exists(),
                "the replaced key's recovery envelope goes"
            );
            assert_eq!(
                store.exists(),
                rewritten_store,
                "only the replaced store goes"
            );
            assert!(!journal.exists(), "the replaced store's journal goes");
            let sealed =
                crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
            assert_eq!(sealed.private, *key, "the new key stays");
            let _ = fs::remove_file(&store);
            let _ = fs::remove_file(&journal);
        }

        // Published but maybe not durable: the write keeps the record.
        plant_replaced(user, &[33u8; 32], 6301);
        let written = {
            let _state = template_key::UserStateLock::acquire(user).unwrap();
            let key = template_key::ensure_key_with(
                user,
                &mut Account::new(user),
                Some(&key_is_another_accounts),
                fake_load,
                no_move,
                fake_seal,
            )
            .unwrap();
            publish(key.as_slice());
            let written = Zeroizing::new(key.as_slice().to_vec());
            key.settle(Some(&irlume_common::AtomicWrite::VisibleNotDurable(
                std::io::Error::other("synthetic sync failure"),
            )))
            .unwrap();
            written
        };
        assert!(record.exists(), "kept while it may not last");
        assert!(recovery.exists() && store.exists());
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert!(!record.exists() && !recovery.exists() && !store.exists());
        let sealed = crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
        assert_eq!(sealed.private, *written);
        leave_uid_sandbox(&dir);
    }

    /// A replacement whose added-camera store cannot be removed keeps its
    /// record: the next writer of the account is refused while the removal
    /// fails, a load goes on, and the next acquisition of the state lock
    /// once the removal can succeed removes the store. On a host without a
    /// TPM, where no key is replaced, a plaintext enrollment's replacement
    /// is recorded the same way and leaves the recovery envelope alone.
    #[test]
    fn a_camera_store_a_replacement_could_not_remove_goes_on_the_next_change() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-store-pending");
        let user = "replace-store-pending";
        let record = crate::replacement::record_path(user);
        let recovery = template_key::recovery_path(user);
        let store = crate::multi_camera::secondary_store_path(user);
        let journal = crate::multi_camera::commit::intent_path_for(&store);
        let _now = crate::account::remember(user, 6402);
        let mut new = Enrollment::new(user);
        new.profiles = sample().profiles;
        new.uid = Some(6402);
        // A directory where the store's commit journal was: the removal
        // fails there, as it would in a damaged or read-only directory.
        let block_removal = || {
            fs::remove_file(&journal).unwrap();
            fs::create_dir_all(journal.join("blocked")).unwrap();
        };
        let pending = || {
            assert!(
                template_key::UserStateLock::acquire(user).is_err(),
                "a writer is refused while the removal fails"
            );
            drop(template_key::UserStateLock::acquire_for_load(user).unwrap());
            assert!(record.exists(), "the removal stays pending");
            assert!(store.exists());
        };

        plant_replaced(user, &[34u8; 32], 6401);
        let key = replace_key_and_stop(user);
        fs::write(
            profile_path(user),
            serialize_enrollment(&new, Some(&key)).unwrap(),
        )
        .unwrap();
        block_removal();
        pending();
        fs::remove_dir_all(&journal).unwrap();
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert!(!store.exists(), "removed on the next change");
        assert!(!record.exists() && !recovery.exists());

        // No TPM and no key: a plaintext enrollment of another uid.
        let _ = fs::remove_file(template_key::key_path(user));
        let mut old = sample();
        old.user = user.into();
        old.uid = Some(6401);
        fs::write(
            profile_path(user),
            serialize_enrollment(&old, None).unwrap(),
        )
        .unwrap();
        fs::write(&recovery, b"a recovery envelope of this account's own").unwrap();
        plant_camera_store(user);
        {
            let _state = template_key::UserStateLock::acquire(user).unwrap();
            crate::replacement::begin(HYBRID, user, None).unwrap();
        }
        fs::write(
            profile_path(user),
            serialize_enrollment(&new, None).unwrap(),
        )
        .unwrap();
        block_removal();
        pending();
        fs::remove_dir_all(&journal).unwrap();
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert!(!store.exists() && !record.exists());
        assert!(recovery.exists(), "no key was replaced");
        leave_uid_sandbox(&dir);
    }

    /// A write whose enrollment published nothing puts the replaced key
    /// back and drops the record. A put-back that fails keeps the record,
    /// and the next acquisition of the state lock puts the key back.
    #[test]
    fn a_replaced_key_goes_back_when_nothing_was_published_even_after_a_failed_put_back() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-put-back");
        let user = "replace-put-back";
        let record = crate::replacement::record_path(user);
        let key_path = template_key::key_path(user);
        let _now = crate::account::remember(user, 6602);

        let before = plant_replaced(user, &[36u8; 32], 6601);
        {
            let _state = template_key::UserStateLock::acquire(user).unwrap();
            let key = template_key::ensure_key_with(
                user,
                &mut Account::new(user),
                Some(&key_is_another_accounts),
                fake_load,
                no_move,
                fake_seal,
            )
            .unwrap();
            assert!(record.exists());
            key.settle(None).unwrap();
        }
        assert_eq!(fs::read(&key_path).unwrap(), before, "put back");
        assert!(!record.exists());

        replace_key_and_stop(user);
        // A directory where the key goes: the put-back fails there.
        fs::remove_file(&key_path).unwrap();
        fs::create_dir(&key_path).unwrap();
        assert!(template_key::UserStateLock::acquire(user).is_err());
        assert!(record.exists(), "kept while the put-back fails");
        fs::remove_dir(&key_path).unwrap();
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert_eq!(
            fs::read(&key_path).unwrap(),
            before,
            "put back on the next change"
        );
        assert!(!record.exists());
        leave_uid_sandbox(&dir);
    }

    /// Finishing a replacement removes the replaced key's recovery envelope
    /// only while it is the one recorded: an envelope written since stays.
    #[test]
    fn a_recovery_envelope_written_since_the_replacement_began_stays() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-recovery-since");
        let user = "replace-recovery-since";
        let recovery = template_key::recovery_path(user);
        let _now = crate::account::remember(user, 6702);
        let mut new = Enrollment::new(user);
        new.profiles = sample().profiles;
        new.uid = Some(6702);

        plant_replaced(user, &[37u8; 32], 6701);
        let key = replace_key_and_stop(user);
        fs::write(
            profile_path(user),
            serialize_enrollment(&new, Some(&key)).unwrap(),
        )
        .unwrap();
        fs::write(&recovery, b"an envelope written since").unwrap();
        drop(template_key::UserStateLock::acquire(user).unwrap());
        assert_eq!(fs::read(&recovery).unwrap(), b"an envelope written since");
        assert!(!crate::multi_camera::secondary_store_path(user).exists());
        assert!(!crate::replacement::record_path(user).exists());
        leave_uid_sandbox(&dir);
    }

    /// A record that cannot be read refuses every writer of the account,
    /// naming the record, and changes nothing.
    #[test]
    fn an_unreadable_replacement_record_refuses_the_account_s_writers() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("replace-record-unreadable");
        let user = "replace-record-unreadable";
        let key_before = plant_replaced(user, &[35u8; 32], 6501);
        let record = crate::replacement::record_path(user);
        fs::write(&record, b"not a record").unwrap();
        let error = template_key::UserStateLock::acquire(user)
            .err()
            .expect("refused")
            .to_string();
        assert!(
            error.contains(&record.display().to_string()) && error.contains("move the record away"),
            "{error}"
        );
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert!(record.exists());
        assert!(crate::multi_camera::secondary_store_path(user).exists());
        leave_uid_sandbox(&dir);
    }

    /// Replacing a template key sealed for another uid is final only once
    /// the new enrollment is published under the new key. A failed seal, or
    /// an enrollment write that publishes nothing, leaves that account's key,
    /// enrollment and recovery envelope as they were; a published one
    /// removes the recovery envelope, which can only restore the replaced
    /// key.
    #[test]
    fn a_failed_replacement_leaves_the_replaced_key_and_its_recovery_in_place() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-replace-settle");
        let user = "uid-replace-owner";
        let old_key = [7u8; 32];
        let mut old = sample();
        old.user = user.into();
        old.uid = Some(6101);
        let enrollment_before = serialize_enrollment(&old, Some(&old_key)).unwrap();
        fs::write(profile_path(user), &enrollment_before).unwrap();
        fake_seal(user, &old_key, Some(6101)).unwrap();
        let key_before = fs::read(template_key::key_path(user)).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        fs::write(&recovery, b"synthetic recovery of the replaced key").unwrap();
        let _now = crate::account::remember(user, 6102);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let replace = |reseal: &FakeSeal| {
            save_with_key(&replacement, |user, account| {
                template_key::ensure_key_with(
                    user,
                    account,
                    Some(&key_is_another_accounts),
                    fake_load,
                    no_move,
                    reseal,
                )
                .map(Some)
            })
        };
        let unchanged = |what: &str| {
            assert_eq!(
                fs::read(template_key::key_path(user)).unwrap(),
                key_before,
                "{what}: the replaced key"
            );
            assert!(recovery.exists(), "{what}: its recovery envelope");
            assert!(
                !crate::replacement::record_path(user).exists(),
                "{what}: the replacement is undone"
            );
        };

        let error =
            replace(&|_, _, _| Err(irlume_common::Error::Policy("injected seal failure".into())))
                .unwrap_err()
                .to_string();
        assert!(error.contains("injected seal failure"), "{error}");
        unchanged("a failed seal");
        assert_eq!(fs::read(profile_path(user)).unwrap(), enrollment_before);

        // The new key is sealed, but the enrollment write publishes nothing:
        // a directory stands where the enrollment goes.
        fs::remove_file(profile_path(user)).unwrap();
        fs::create_dir(profile_path(user)).unwrap();
        assert!(replace(&fake_seal).is_err());
        unchanged("an unpublished enrollment");
        fs::remove_dir(profile_path(user)).unwrap();
        fs::write(profile_path(user), &enrollment_before).unwrap();

        replace(&fake_seal).unwrap();
        let key = crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
        assert_eq!(key.uid, Some(6102), "the account has a key of its own");
        assert_ne!(key.private, old_key);
        assert!(
            !recovery.exists(),
            "the replaced key's recovery envelope goes"
        );
        let saved =
            deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&key.private))
                .unwrap();
        assert_eq!(saved.uid, Some(6102));
        assert!(
            !crate::replacement::record_path(user).exists(),
            "the replacement is finished"
        );
        leave_uid_sandbox(&dir);
    }

    /// A template key an earlier release sealed without a uid records none,
    /// but the enrollment under it records the uid its last write recorded.
    /// Once the name resolves to another uid, neither a replacement
    /// enrollment nor a first save for that account reuses the key: the
    /// account gets a key of its own, and the old key's recovery envelope
    /// goes once the new enrollment is published. A failed seal leaves the
    /// key, the enrollment and the recovery envelope as they were. Under the
    /// same key, an enrollment recorded for the current uid, or for none,
    /// keeps the key and its recovery envelope. The added-camera store beside
    /// the enrollment, and its commit journal, are removed when the recovery
    /// envelope is, and kept when it is kept.
    #[test]
    fn a_key_without_a_uid_is_replaced_when_its_enrollment_records_another_uid() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-unbound-key");
        let user = "uid-unbound-key";
        let old_key = [5u8; 32];
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // A recovery envelope of the key that records no uid, as an earlier
        // release wrote it.
        let wrapped =
            serde_json::to_vec(&crate::recovery::wrap(b"a recovery passphrase", &old_key).unwrap())
                .unwrap();
        // The enrollment under `old_key` records `uid`; the key records none.
        let plant = |uid: Option<u32>| {
            let mut old = sample();
            old.user = user.into();
            old.uid = uid;
            let enrollment = serialize_enrollment(&old, Some(&old_key)).unwrap();
            fs::write(profile_path(user), &enrollment).unwrap();
            fake_seal(user, &old_key, None).unwrap();
            fs::write(&recovery, &wrapped).unwrap();
            plant_camera_store(user);
            (enrollment, fs::read(template_key::key_path(user)).unwrap())
        };
        let (store, journal) = plant_camera_store(user);
        let _now = crate::account::remember(user, 6602);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let write_with =
            |replacing: bool, reseal: &FakeSeal| save_choosing_key(&replacement, replacing, reseal);
        let failing_seal: &FakeSeal =
            &|_, _, _| Err(irlume_common::Error::Policy("injected seal failure".into()));
        let no_seal: &FakeSeal = &|_, _, _| panic!("a key this account may use is kept");

        for (what, replacing) in [("a replacement", true), ("a first save", false)] {
            let write = |reseal: &FakeSeal| write_with(replacing, reseal);
            let (enrollment_before, key_before) = plant(Some(6601));
            let error = write(failing_seal).unwrap_err().to_string();
            assert!(error.contains("injected seal failure"), "{what}: {error}");
            assert_eq!(
                fs::read(template_key::key_path(user)).unwrap(),
                key_before,
                "{what}: a failed seal keeps the key"
            );
            assert_eq!(fs::read(profile_path(user)).unwrap(), enrollment_before);
            assert!(recovery.exists(), "{what}: and its recovery envelope");
            assert!(
                store.exists() && journal.exists(),
                "{what}: and the camera store"
            );

            write(&fake_seal).unwrap();
            let key = crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
            assert_eq!(key.uid, Some(6602), "{what}: a key of the account's own");
            assert_ne!(key.private, old_key, "{what}");
            assert!(
                !recovery.exists(),
                "{what}: the old key's recovery envelope goes"
            );
            assert!(
                !store.exists() && !journal.exists(),
                "{what}: so does the camera store and its journal"
            );
            let saved =
                deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&key.private))
                    .unwrap();
            assert_eq!(saved.uid, Some(6602), "{what}");

            for uid in [Some(6602), None] {
                let (_, key_before) = plant(uid);
                write(no_seal).unwrap();
                assert_eq!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    key_before,
                    "{what}: an enrollment recorded for {uid:?} keeps the key"
                );
                assert!(recovery.exists(), "{what}: {uid:?}");
                assert!(store.exists() && journal.exists(), "{what}: {uid:?}");
                let saved =
                    deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&old_key))
                        .unwrap();
                assert_eq!(saved.uid, Some(6602), "{what}: {uid:?}");
            }
        }
        leave_uid_sandbox(&dir);
    }

    /// A template key an earlier release sealed without a uid, under an
    /// enrollment that records none (or none stored), belongs to the account
    /// its recovery envelope records: a recovery setup wraps the key for the
    /// uid it records. Once the name resolves to another uid, neither a
    /// replacement enrollment nor a first save for that account reuses the
    /// key: the account gets a key of its own, and the recovery envelope,
    /// which restores the old key, goes once the new enrollment is published,
    /// with the added-camera store beside the replaced enrollment. A failed
    /// seal leaves the key, the enrollment, the recovery envelope and the
    /// store as they were. A recovery envelope recorded for the current uid,
    /// or for none, keeps the key, and so does one recorded for another uid
    /// beside a key recorded for the current uid (the envelope then wraps an
    /// earlier key).
    #[test]
    fn a_key_without_a_uid_is_replaced_when_its_recovery_envelope_records_another_uid() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-unbound-key-recovery");
        let user = "uid-unbound-key-recovery";
        let old_key = [11u8; 32];
        let wrapped = crate::recovery::wrap(b"a recovery passphrase", &old_key).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // The key records `key_uid` and the recovery envelope wrapping it
        // `recovery_uid`; with `enrolled`, an enrollment that records no uid
        // is stored under the key.
        let plant = |key_uid: Option<u32>, enrolled: bool, recovery_uid: Option<u32>| {
            let _ = fs::remove_file(profile_path(user));
            if enrolled {
                let mut old = sample();
                old.user = user.into();
                old.uid = None;
                let bytes = serialize_enrollment(&old, Some(&old_key)).unwrap();
                fs::write(profile_path(user), bytes).unwrap();
            }
            fake_seal(user, &old_key, key_uid).unwrap();
            let mut envelope = wrapped.clone();
            envelope.uid = recovery_uid;
            fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();
            plant_camera_store(user);
            (
                fs::read(profile_path(user)).ok(),
                fs::read(template_key::key_path(user)).unwrap(),
                fs::read(&recovery).unwrap(),
            )
        };
        let (store, journal) = plant_camera_store(user);
        let _now = crate::account::remember(user, 6902);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let failing_seal: &FakeSeal =
            &|_, _, _| Err(irlume_common::Error::Policy("injected seal failure".into()));
        let no_seal: &FakeSeal = &|_, _, _| panic!("a key this account may use is kept");

        for (what, replacing) in [("a replacement", true), ("a first save", false)] {
            let write = |reseal: &FakeSeal| save_choosing_key(&replacement, replacing, reseal);
            for enrolled in [true, false] {
                let case = format!("{what}, enrolled {enrolled}");
                let (enrollment_before, key_before, recovery_before) =
                    plant(None, enrolled, Some(6901));
                let error = write(failing_seal).unwrap_err().to_string();
                assert!(error.contains("injected seal failure"), "{case}: {error}");
                assert_eq!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    key_before,
                    "{case}: a failed seal keeps the key"
                );
                assert_eq!(
                    fs::read(profile_path(user)).ok(),
                    enrollment_before,
                    "{case}"
                );
                assert_eq!(
                    fs::read(&recovery).unwrap(),
                    recovery_before,
                    "{case}: and the recovery envelope"
                );
                assert!(store.exists() && journal.exists(), "{case}: and the store");

                write(&fake_seal).unwrap();
                let key =
                    crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
                assert_eq!(key.uid, Some(6902), "{case}: a key of the account's own");
                assert_ne!(key.private, old_key, "{case}");
                assert!(
                    !recovery.exists(),
                    "{case}: the old key's recovery envelope goes"
                );
                assert!(
                    !store.exists() && !journal.exists(),
                    "{case}: so does the camera store and its journal"
                );
                let saved = deserialize_enrollment(
                    &fs::read(profile_path(user)).unwrap(),
                    Some(&key.private),
                )
                .unwrap();
                assert_eq!(saved.uid, Some(6902), "{case}");
            }

            for (key_uid, recovery_uid) in
                [(None, Some(6902)), (None, None), (Some(6902), Some(6901))]
            {
                let case = format!("{what}, key {key_uid:?}, recovery {recovery_uid:?}");
                let (_, key_before, recovery_before) = plant(key_uid, true, recovery_uid);
                write(no_seal).unwrap();
                assert_eq!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    key_before,
                    "{case}: the key is kept"
                );
                assert_eq!(fs::read(&recovery).unwrap(), recovery_before, "{case}");
                assert!(store.exists() && journal.exists(), "{case}");
                let saved =
                    deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&old_key))
                        .unwrap();
                assert_eq!(saved.uid, Some(6902), "{case}");
            }
        }
        leave_uid_sandbox(&dir);
    }

    /// A template key an earlier release sealed without a uid, under an
    /// enrollment that records none (or none stored), is reused only when
    /// its recovery envelope shows no other uid. An envelope that is stored
    /// but cannot be read (not JSON, not an envelope, not a file) cannot
    /// show that, so neither a replacement enrollment nor a first save is
    /// written: nothing is sealed, and the key, the enrollment, the envelope
    /// and the added-camera store stay as they were. The refusal names
    /// `irlume recovery forget` for a file, which it removes, and otherwise
    /// says to move the path away. With no envelope stored the key is
    /// reused, as before. Beside a key or an enrollment that records the
    /// current uid the envelope is not needed, and the write goes ahead.
    #[test]
    fn an_unreadable_recovery_envelope_refuses_a_write_that_would_reuse_an_unbound_key() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-unreadable-recovery");
        let user = "uid-unreadable-recovery";
        let old_key = [13u8; 32];
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        let clear_recovery = || {
            let _ = fs::remove_file(&recovery);
            let _ = fs::remove_dir(&recovery);
        };
        // The key records `key_uid`; with `enrolled`, an enrollment that
        // records the uid it holds is stored under the key.
        let plant = |key_uid: Option<u32>, enrolled: Option<Option<u32>>| {
            clear_recovery();
            let _ = fs::remove_file(profile_path(user));
            if let Some(uid) = enrolled {
                let mut old = sample();
                old.user = user.into();
                old.uid = uid;
                let bytes = serialize_enrollment(&old, Some(&old_key)).unwrap();
                fs::write(profile_path(user), bytes).unwrap();
            }
            fake_seal(user, &old_key, key_uid).unwrap();
            (
                fs::read(profile_path(user)).ok(),
                fs::read(template_key::key_path(user)).unwrap(),
            )
        };
        let not_json = || fs::write(&recovery, b"synthetic, not an envelope").unwrap();
        let not_an_envelope = || fs::write(&recovery, br#"{"version":1}"#).unwrap();
        let not_a_file = || fs::create_dir(&recovery).unwrap();
        // Whether `irlume recovery forget` removes what is at the path, and
        // so whether the refusal names it.
        let unreadable: [(&str, &dyn Fn(), bool); 3] = [
            ("not JSON", &not_json, true),
            ("not an envelope", &not_an_envelope, true),
            ("not a file", &not_a_file, false),
        ];
        let (store, journal) = plant_camera_store(user);
        let _now = crate::account::remember(user, 7102);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let no_seal: &FakeSeal = &|_, _, _| panic!("no key is sealed");

        for (what, replacing) in [("a replacement", true), ("a first save", false)] {
            let write = || save_choosing_key(&replacement, replacing, no_seal);
            for enrolled in [Some(None), None] {
                for (kind, make_unreadable, forget_removes) in unreadable {
                    let case = format!("{what}, enrolled {enrolled:?}, recovery {kind}");
                    let (enrollment_before, key_before) = plant(None, enrolled);
                    make_unreadable();
                    let error = write().unwrap_err().to_string();
                    assert!(
                        error.contains("recovery envelope") && error.contains("cannot be read"),
                        "{case}: {error}"
                    );
                    let next_step = if forget_removes {
                        format!(
                            "remove it with `irlume recovery forget`, or move {} away",
                            recovery.display()
                        )
                    } else {
                        format!(
                            "{} is not a file that `irlume recovery forget` removes, so move it \
                             away",
                            recovery.display()
                        )
                    };
                    assert!(error.ends_with(&next_step), "{case}: {error}");
                    assert_eq!(
                        fs::read(template_key::key_path(user)).unwrap(),
                        key_before,
                        "{case}: the key is kept"
                    );
                    assert_eq!(
                        fs::read(profile_path(user)).ok(),
                        enrollment_before,
                        "{case}: no enrollment is written"
                    );
                    assert!(recovery.exists(), "{case}: the envelope stays");
                    assert!(store.exists() && journal.exists(), "{case}: and the store");
                }

                let case = format!("{what}, enrolled {enrolled:?}, no recovery envelope");
                let (_, key_before) = plant(None, enrolled);
                write().unwrap();
                assert_eq!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    key_before,
                    "{case}: the key is reused"
                );
                let saved =
                    deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&old_key))
                        .unwrap();
                assert_eq!(saved.uid, Some(7102), "{case}");
                assert!(store.exists() && journal.exists(), "{case}");
            }

            for (key_uid, enrollment_uid) in [(Some(7102), None), (None, Some(7102))] {
                let case = format!("{what}, key {key_uid:?}, enrollment {enrollment_uid:?}");
                let (_, key_before) = plant(key_uid, Some(enrollment_uid));
                not_json();
                write().unwrap();
                assert_eq!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    key_before,
                    "{case}: the key is reused"
                );
                assert_eq!(
                    fs::read(&recovery).unwrap(),
                    b"synthetic, not an envelope",
                    "{case}: the envelope is left alone"
                );
            }
        }
        clear_recovery();
        leave_uid_sandbox(&dir);
    }

    /// An added-camera store write uses the account's template key only
    /// when an enrollment write would reuse it too. A key that opens an
    /// enrollment recorded for another uid, or that records no uid under an
    /// enrollment that records none (or none stored) while its recovery
    /// envelope records another uid, is refused with nothing sealed: the
    /// store write does not replace the key, since the enrollment beside the
    /// store is encrypted under it. So is such a key when its recovery
    /// envelope cannot be read, and a key sealed for another uid. The key is
    /// used when those records show the current uid or none, and a new key
    /// is sealed for the account when none is stored.
    #[test]
    fn an_added_camera_store_write_refuses_a_key_an_enrollment_write_would_replace() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-camera-store-key");
        let user = "uid-camera-store-key";
        let old_key = [17u8; 32];
        let wrapped = crate::recovery::wrap(b"a recovery passphrase", &old_key).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // The key records `key_uid`; with `enrolled`, an enrollment that
        // records the uid it holds is stored under it; with `recovery_uid`, a
        // recovery envelope that records the uid it holds is stored.
        let plant = |key_uid: Option<u32>,
                     enrolled: Option<Option<u32>>,
                     recovery_uid: Option<Option<u32>>| {
            let _ = fs::remove_file(profile_path(user));
            let _ = fs::remove_file(&recovery);
            if let Some(uid) = enrolled {
                let mut old = sample();
                old.user = user.into();
                old.uid = uid;
                let bytes = serialize_enrollment(&old, Some(&old_key)).unwrap();
                fs::write(profile_path(user), bytes).unwrap();
            }
            fake_seal(user, &old_key, key_uid).unwrap();
            if let Some(uid) = recovery_uid {
                let mut envelope = wrapped.clone();
                envelope.uid = uid;
                fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();
            }
            (
                fs::read(profile_path(user)).ok(),
                fs::read(template_key::key_path(user)).unwrap(),
                fs::read(&recovery).ok(),
            )
        };
        let _now = crate::account::remember(user, 7202);
        let no_seal: &FakeSeal = &|_, _, _| panic!("no key is sealed over an existing one");
        let store_key = |reseal: &FakeSeal| {
            template_key::camera_store_key_with(
                user,
                &mut Account::new(user),
                &key_is_another_accounts,
                fake_load,
                no_move,
                reseal,
            )
        };

        let refused = [
            (
                "its enrollment records another uid",
                None,
                Some(Some(7201)),
                Some(None),
                "belongs to another uid",
            ),
            (
                "its enrollment records another uid, the key the current one",
                Some(7202),
                Some(Some(7201)),
                None,
                "belongs to another uid",
            ),
            (
                "its recovery envelope records another uid",
                None,
                Some(None),
                Some(Some(7201)),
                "belongs to another uid",
            ),
            (
                "no enrollment, its recovery envelope records another uid",
                None,
                None,
                Some(Some(7201)),
                "belongs to another uid",
            ),
            (
                "the key records another uid",
                Some(7201),
                Some(None),
                None,
                "uid 7201",
            ),
        ];
        for (case, key_uid, enrolled, recovery_uid, expected) in refused {
            let before = plant(key_uid, enrolled, recovery_uid);
            let error = store_key(no_seal).unwrap_err().to_string();
            assert!(error.contains(expected), "{case}: {error}");
            assert_eq!(
                (
                    fs::read(profile_path(user)).ok(),
                    fs::read(template_key::key_path(user)).unwrap(),
                    fs::read(&recovery).ok(),
                ),
                before,
                "{case}: nothing changes"
            );
        }

        let (_, key_before, _) = plant(None, Some(None), None);
        fs::write(&recovery, b"synthetic, not an envelope").unwrap();
        let error = store_key(no_seal).unwrap_err().to_string();
        assert!(error.contains("cannot be read"), "{error}");
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);

        let kept = [
            (
                "its enrollment records the current uid",
                None,
                Some(Some(7202)),
                Some(Some(7201)),
            ),
            (
                "the key records the current uid",
                Some(7202),
                Some(None),
                Some(Some(7201)),
            ),
            (
                "its recovery envelope records the current uid",
                None,
                Some(None),
                Some(Some(7202)),
            ),
            ("nothing records a uid", None, Some(None), Some(None)),
            ("no recovery envelope", None, None, None),
        ];
        for (case, key_uid, enrolled, recovery_uid) in kept {
            let before = plant(key_uid, enrolled, recovery_uid);
            let key = store_key(no_seal).unwrap();
            assert_eq!(&*key, &old_key, "{case}: the key is used");
            assert_eq!(
                fs::read(template_key::key_path(user)).unwrap(),
                before.1,
                "{case}"
            );
        }

        let _ = fs::remove_file(profile_path(user));
        let _ = fs::remove_file(&recovery);
        fs::remove_file(template_key::key_path(user)).unwrap();
        let key = store_key(&fake_seal).unwrap();
        let sealed = crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
        assert_eq!(sealed.private, key.to_vec(), "a new key is sealed");
        assert_eq!(sealed.uid, Some(7202), "for the account");
        leave_uid_sandbox(&dir);
    }

    /// The production loader for a read before a possible write must not
    /// upgrade a sealed key before the write decides whether to keep it.
    #[test]
    fn a_read_before_a_write_uses_the_unmoved_key_loader() {
        let source = include_str!("storage.rs");
        let loader = source
            .split_once("pub fn load_unmoved(user: &str)")
            .expect("the production read-before-write loader exists")
            .1
            .split_once("/// An enrollment together with the template key")
            .expect("the loader ends before the next public API")
            .0;
        assert!(loader.contains("HYBRID.load_unmoved(user)"));
        let scoped = source
            .split_once("pub fn load_unmoved(&self, user: &str)")
            .expect("the scoped read-before-write loader exists")
            .1
            .split_once("/// Snapshot without creating state")
            .expect("the loader ends before the diagnostic-only API")
            .0;
        assert!(scoped.contains("self.load_snapshot(user)"));
        assert!(scoped.contains("self.snapshot_in(user, template_key::KeyLoadPolicy::Keep)"));
        assert!(!scoped.contains("KeyLoadPolicy::Upgrade"));
    }

    /// A write moves an existing template key to a stronger TPM policy only
    /// once it keeps the key as the account's: the key is checked on a load
    /// that writes nothing. So a write refused over the key (an enrollment
    /// write over an unreadable recovery envelope, an added-camera store
    /// write or a recovery setup over a key whose records name another uid)
    /// leaves the key file byte for byte as it was, although a stronger
    /// policy is available. Nor does a key an enrollment write replaces as
    /// another account's move: a failed replacement puts it back as it was.
    /// A key each write keeps moves, and keeps the uid it records.
    #[test]
    fn a_write_moves_a_template_key_to_a_stronger_policy_only_once_it_keeps_it() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let prediction = crate::tpm::tests::PredictionFixture::new();
        prediction.write(&[7]);
        let dir = uid_sandbox("uid-kept-key-move");
        let user = "uid-kept-key-move";
        let old_key = [19u8; 32];
        let passphrase: &[u8] = b"a recovery passphrase";
        let wrapped = crate::recovery::wrap(passphrase, &old_key).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // What is stored at the recovery path.
        #[derive(Clone, Copy, Debug)]
        enum Recovery {
            Absent,
            Records(Option<u32>),
            Unreadable,
        }
        // The key records `key_uid`; with `enrolled`, an enrollment that
        // records the uid it holds is stored under it. Returns the key file.
        let plant = |key_uid: Option<u32>, enrolled: Option<Option<u32>>, stored: Recovery| {
            let _ = fs::remove_file(profile_path(user));
            let _ = fs::remove_file(&recovery);
            if let Some(uid) = enrolled {
                let mut old = sample();
                old.user = user.into();
                old.uid = uid;
                let bytes = serialize_enrollment(&old, Some(&old_key)).unwrap();
                fs::write(profile_path(user), bytes).unwrap();
            }
            fake_seal(user, &old_key, key_uid).unwrap();
            match stored {
                Recovery::Absent => {}
                Recovery::Records(uid) => {
                    let mut envelope = wrapped.clone();
                    envelope.uid = uid;
                    fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();
                }
                Recovery::Unreadable => {
                    fs::write(&recovery, b"synthetic, not an envelope").unwrap();
                }
            }
            fs::read(template_key::key_path(user)).unwrap()
        };
        let _now = crate::account::remember(user, 7302);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let no_seal: &FakeSeal = &|_, _, _| panic!("no key is sealed over one the write checks");
        let enrollment = || save_moving_kept_key(&replacement, false, no_seal, &fake_move);
        let replacing = || save_moving_kept_key(&replacement, true, no_seal, &fake_move);
        let camera_store = || {
            template_key::camera_store_key_with(
                user,
                &mut Account::new(user),
                &key_is_another_accounts,
                fake_load,
                fake_move,
                no_seal,
            )
            .map(drop)
        };
        let recovery_setup =
            || template_key::setup_recovery_with(user, passphrase, fake_load, fake_move);
        type Write<'w> = &'w dyn Fn() -> irlume_common::Result<()>;
        // The write, the enrollment and recovery envelope beside a key that
        // records no uid, and the refusal expected.
        type Refused<'w> = (&'w str, Write<'w>, Option<Option<u32>>, Recovery, &'w str);

        let refused: [Refused<'_>; 9] = [
            (
                "an enrollment write",
                &enrollment,
                Some(None),
                Recovery::Unreadable,
                "cannot be read",
            ),
            (
                "an enrollment write",
                &enrollment,
                None,
                Recovery::Unreadable,
                "cannot be read",
            ),
            (
                "a replacement enrollment write",
                &replacing,
                Some(None),
                Recovery::Unreadable,
                "cannot be read",
            ),
            (
                "a replacement enrollment write",
                &replacing,
                None,
                Recovery::Unreadable,
                "cannot be read",
            ),
            (
                "an added-camera store write",
                &camera_store,
                Some(Some(7301)),
                Recovery::Absent,
                "belongs to another uid",
            ),
            (
                "an added-camera store write",
                &camera_store,
                Some(None),
                Recovery::Records(Some(7301)),
                "belongs to another uid",
            ),
            (
                "an added-camera store write",
                &camera_store,
                Some(None),
                Recovery::Unreadable,
                "cannot be read",
            ),
            (
                "a recovery setup",
                &recovery_setup,
                Some(Some(7301)),
                Recovery::Absent,
                "face enrollment",
            ),
            (
                "a recovery setup",
                &recovery_setup,
                Some(None),
                Recovery::Records(Some(7301)),
                "recovery envelope",
            ),
        ];
        for (what, write, enrolled, stored, expected) in refused {
            let case = format!("{what}, enrolled {enrolled:?}, recovery {stored:?}");
            let before = plant(None, enrolled, stored);
            let error = write().unwrap_err().to_string();
            assert!(error.contains(expected), "{case}: {error}");
            assert_eq!(
                fs::read(template_key::key_path(user)).unwrap(),
                before,
                "{case}: the key file is as it was"
            );
        }

        // An enrollment write replaces a key whose enrollment records another
        // uid, and a failed seal of the new key puts back the replaced key
        // exactly as it was: it was not moved before it was set aside.
        let failing_seal: &FakeSeal =
            &|_, _, _| Err(irlume_common::Error::Policy("injected seal failure".into()));
        for replacing in [false, true] {
            let before = plant(None, Some(Some(7301)), Recovery::Absent);
            let error = save_moving_kept_key(&replacement, replacing, failing_seal, &fake_move)
                .unwrap_err()
                .to_string();
            assert!(error.contains("injected seal failure"), "{error}");
            assert_eq!(
                fs::read(template_key::key_path(user)).unwrap(),
                before,
                "replacing {replacing}: the replaced key is put back as it was"
            );
        }

        let kept: [(&str, Write<'_>); 4] = [
            ("an enrollment write", &enrollment),
            ("a replacement enrollment write", &replacing),
            ("an added-camera store write", &camera_store),
            ("a recovery setup", &recovery_setup),
        ];
        for (what, write) in kept {
            for key_uid in [None, Some(7302)] {
                let case = format!("{what}, key {key_uid:?}");
                let before = plant(key_uid, Some(None), Recovery::Absent);
                write().unwrap();
                assert_ne!(
                    fs::read(template_key::key_path(user)).unwrap(),
                    before,
                    "{case}: the kept key moved"
                );
                let moved =
                    crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
                assert!(
                    matches!(moved.policy, crate::envelope::PolicyKind::PcrlockNv { .. }),
                    "{case}"
                );
                assert_eq!(moved.private, old_key.to_vec(), "{case}: the same key");
                assert_eq!(moved.uid, key_uid, "{case}: and the uid it records");
            }
        }
        let _ = fs::remove_file(&recovery);
        leave_uid_sandbox(&dir);
    }

    /// A recovery setup wraps the template key for the account only when the
    /// records coupled to the key do not show it is another account's. An
    /// enrollment under the key recorded for another uid refuses it, whatever
    /// the key records. Under a key that records no uid, with an enrollment
    /// that records none (or none stored), a recovery envelope recorded for
    /// another uid refuses it too. A refusal keeps the envelope as it was.
    /// An enrollment recorded for the account's uid, or a key recorded for
    /// it, lets the envelope be replaced whatever it records. A restore seals
    /// nothing when the enrollment the restored key opens records another
    /// uid, and otherwise seals the key for the account.
    #[test]
    fn recovery_setup_and_restore_check_the_enrollment_a_key_opens() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-recovery-owner");
        let user = "uid-recovery-owner";
        let key = [13u8; 32];
        let passphrase: &[u8] = b"a recovery passphrase";
        let wrapped = crate::recovery::wrap(passphrase, &key).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // The enrollment under `key` records `enrollment_uid` (`None` for the
        // outer option: no enrollment), the key `key_uid`, and the recovery
        // envelope wrapping it `recovery_uid`.
        let plant = |key_uid: Option<u32>,
                     enrollment_uid: Option<Option<u32>>,
                     recovery_uid: Option<u32>| {
            let _ = fs::remove_file(profile_path(user));
            if let Some(uid) = enrollment_uid {
                let mut enrollment = sample();
                enrollment.user = user.into();
                enrollment.uid = uid;
                let bytes = serialize_enrollment(&enrollment, Some(&key)).unwrap();
                fs::write(profile_path(user), bytes).unwrap();
            }
            fake_seal(user, &key, key_uid).unwrap();
            let mut envelope = wrapped.clone();
            envelope.uid = recovery_uid;
            fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();
            fs::read(&recovery).unwrap()
        };
        let recovery_uid = || {
            serde_json::from_slice::<crate::recovery::RecoveryEnvelope>(
                &fs::read(&recovery).unwrap(),
            )
            .unwrap()
            .uid
        };
        let _now = crate::account::remember(user, 6802);

        for (key_uid, enrollment_uid, recovery_before, refused_as) in [
            (None, Some(Some(6801)), Some(6801), "face enrollment"),
            (None, Some(Some(6801)), None, "face enrollment"),
            (Some(6802), Some(Some(6801)), None, "face enrollment"),
            (None, Some(None), Some(6801), "recovery envelope"),
            (None, None, Some(6801), "recovery envelope"),
        ] {
            let case = format!("{key_uid:?} {enrollment_uid:?} {recovery_before:?}");
            let before = plant(key_uid, enrollment_uid, recovery_before);
            let error = template_key::setup_recovery_with(user, passphrase, fake_load, no_move)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("no recovery passphrase was set")
                    && error.contains(refused_as)
                    && error.contains("uid 6801")
                    && error.contains("now uid 6802")
                    && error.contains("irlume enroll"),
                "{case}: {error}"
            );
            assert!(!error.contains('\u{2014}'));
            assert_eq!(fs::read(&recovery).unwrap(), before, "{case}: kept");
        }
        // Nor can the envelope be erased first to get past that check.
        let before = plant(None, None, Some(6801));
        let error = template_key::forget_recovery(user).unwrap_err().to_string();
        assert!(
            error.contains("recovery envelope") && error.contains("uid 6801"),
            "{error}"
        );
        assert_eq!(fs::read(&recovery).unwrap(), before, "forget kept it");
        for (key_uid, enrollment_uid, recovery_before) in [
            (None, Some(Some(6802)), Some(6801)),
            (None, Some(None), None),
            (Some(6802), Some(None), Some(6801)),
        ] {
            plant(key_uid, enrollment_uid, recovery_before);
            template_key::setup_recovery_with(user, passphrase, fake_load, no_move).unwrap();
            assert_eq!(
                recovery_uid(),
                Some(6802),
                "{key_uid:?} {enrollment_uid:?} {recovery_before:?}"
            );
        }

        // A restore from a recovery file that records no uid, over a key
        // that records none.
        plant(None, Some(Some(6801)), None);
        let key_before = fs::read(template_key::key_path(user)).unwrap();
        let recovery_before = fs::read(&recovery).unwrap();
        let error = template_key::restore_with(user, passphrase, |_, _, _| {
            panic!("a key whose enrollment records another uid is not sealed")
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("was not restored")
                && error.contains("face enrollment")
                && error.contains("uid 6801")
                && error.contains("irlume enroll"),
            "{error}"
        );
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert_eq!(fs::read(&recovery).unwrap(), recovery_before);
        for enrollment_uid in [Some(Some(6802)), Some(None), None] {
            plant(None, enrollment_uid, None);
            template_key::restore_with(user, passphrase, fake_seal).unwrap();
            let sealed =
                crate::envelope::SealedEnvelope::load(&template_key::key_path(user)).unwrap();
            assert_eq!(sealed.uid, Some(6802), "{enrollment_uid:?}");
            assert_eq!(sealed.private, key);
        }
        leave_uid_sandbox(&dir);
    }

    /// On a host without a TPM, an enrollment write over a plaintext
    /// enrollment recorded for another uid removes the added-camera store
    /// beside it, and its commit journal, once the new enrollment is durable:
    /// the store was captured for the replaced enrollment. A write that
    /// publishes nothing leaves the store, and so does a write over an
    /// enrollment recorded for the current uid or for none.
    #[test]
    fn a_write_over_another_uids_plaintext_enrollment_removes_its_camera_store() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-other-camera-store");
        let user = "uid-other-camera-store";
        let _now = crate::account::remember(user, 6702);
        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;

        for uid in [Some(6702), None] {
            plant_plaintext(&dir, user, uid);
            let (store, journal) = plant_camera_store(user);
            save_with_key(&replacement, |_, _| Ok(None)).unwrap();
            assert!(store.exists() && journal.exists(), "recorded for {uid:?}");
        }

        let before = plant_plaintext(&dir, user, Some(6701));
        let (store, journal) = plant_camera_store(user);
        // Root writes into a read-only directory, so only another user can
        // make the publication fail this way.
        if fs::metadata(&dir).unwrap().uid() != 0 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
            let failed = save_with_key(&replacement, |_, _| Ok(None));
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            let error = failed.expect_err("the state dir takes no new file");
            assert_eq!(fs::read(profile_path(user)).unwrap(), before, "{error}");
            assert!(store.exists() && journal.exists(), "{error}");
        }
        save_with_key(&replacement, |_, _| Ok(None)).unwrap();
        assert!(!store.exists(), "the store goes");
        assert!(
            !journal.exists(),
            "and its journal, so recovery cannot restore it"
        );
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(profile_path(user)).unwrap()).unwrap();
        assert_eq!(on_disk["uid"], 6702);
        leave_uid_sandbox(&dir);
    }

    /// An encrypted enrollment whose template key was sealed for another uid
    /// reads as not enrolled without an unseal; under a key for the current
    /// uid, the enrollment inside is checked as well.
    #[test]
    fn an_encrypted_enrollment_under_a_key_sealed_for_another_uid_is_not_unsealed() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-other-key");
        let user = "uid-key-owner";
        let _now = crate::account::remember(user, 4902);
        let write = |key_uid: Option<u32>, enrollment_uid: Option<u32>| {
            let mut enrollment = sample();
            enrollment.user = user.into();
            enrollment.uid = enrollment_uid;
            fs::write(
                profile_path(user),
                serialize_enrollment(&enrollment, Some(&[42; 32])).unwrap(),
            )
            .unwrap();
            let mut key: crate::envelope::SealedEnvelope =
                serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                    .unwrap();
            key.uid = key_uid;
            key.save(&template_key::key_path(user)).unwrap();
        };
        let load_keyed = |unsealed: bool| {
            load_with(
                user,
                template_key::UserStateLock::acquire,
                |user, account| {
                    template_key::load_key_with(
                        user,
                        account,
                        template_key::KeyLoadPolicy::Keep,
                        |_| {
                            assert!(
                                unsealed,
                                "a key sealed for another uid must not be unsealed"
                            );
                            Ok(Zeroizing::new(vec![42; 32]))
                        },
                        |_| panic!("an authentication load does not probe upgrades"),
                        |_| panic!("an authentication load does not seal"),
                    )
                },
            )
        };

        write(Some(4901), None);
        assert!(load_keyed(false).unwrap().is_none());
        write(Some(4902), Some(4901));
        assert!(load_keyed(true).unwrap().is_none());
        for (key_uid, enrollment_uid) in [(Some(4902), Some(4902)), (None, None)] {
            write(key_uid, enrollment_uid);
            let (enrollment, key) = load_keyed(true).unwrap().expect("loads");
            assert_eq!(enrollment.uid, enrollment_uid);
            assert!(key.is_some());
        }
        leave_uid_sandbox(&dir);
    }

    /// A replacement enrollment never unseals a key sealed for another uid:
    /// it takes the first-save path, which gives the account its own key.
    #[test]
    fn a_replacement_never_unseals_a_key_sealed_for_another_uid() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-replacement");
        let user = "uid-replacement-owner";
        let _now = crate::account::remember(user, 5202);
        let mut old = sample();
        old.user = user.into();
        old.uid = Some(5201);
        fs::write(
            profile_path(user),
            serialize_enrollment(&old, Some(&[7; 32])).unwrap(),
        )
        .unwrap();
        let mut key: crate::envelope::SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        key.uid = Some(5201);
        key.save(&template_key::key_path(user)).unwrap();
        assert!(load(user).unwrap().is_none());

        let mut replacement = Enrollment::new(user);
        replacement.profiles = sample().profiles;
        let mut first_saves = 0;
        save_with_key(&replacement, |user, account| {
            replacement_key(
                user,
                account,
                |_, _| panic!("a key sealed for another uid must not be unsealed"),
                no_move,
                |_, _| {
                    first_saves += 1;
                    Ok(None)
                },
            )
        })
        .unwrap();
        assert_eq!(first_saves, 1);
        assert_eq!(load(user).unwrap().unwrap().uid, Some(5202));
        leave_uid_sandbox(&dir);
    }

    /// A load-modify-save (adding scans, renaming a profile) writes the
    /// enrollment for the uid it was loaded for. When the name resolves to
    /// another uid by the save, or to no account, the save is refused before
    /// any key is chosen and the enrollment stays as it was: the new uid is
    /// never recorded on the loaded enrollment. The same save goes through
    /// once the name resolves to the loaded uid again.
    #[test]
    fn a_save_after_the_name_resolves_to_another_uid_writes_nothing() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-owner-changed");
        let user = "uid-owner-changed";
        let before = plant_plaintext(&dir, user, Some(6201));
        let _then = crate::account::remember(user, 6201);
        let mut loaded = load(user).unwrap().expect("loads for its own uid");
        assert_eq!(loaded.loaded_for, Some(6201));
        loaded.profiles[0].name = "Renamed".into();
        let refused = |loaded: &Enrollment| {
            save_with_key(loaded, |_, _| {
                panic!("no key is chosen for a write that is refused")
            })
            .unwrap_err()
            .to_string()
        };
        {
            let _recreated = crate::account::remember(user, 6202);
            let error = refused(&loaded);
            assert!(
                error.contains("belongs to uid 6201")
                    && error.contains("now uid 6202")
                    && error.contains("nothing was written"),
                "{error}"
            );
            assert_eq!(fs::read(profile_path(user)).unwrap(), before);
        }
        {
            let _gone =
                crate::account::remember_resolution(user, crate::account::Resolution::NoAccount);
            let error = refused(&loaded);
            assert!(error.contains("no account named"), "{error}");
            assert_eq!(fs::read(profile_path(user)).unwrap(), before);
        }
        save_with_key(&loaded, |_, _| Ok(None)).unwrap();
        let saved = load(user).unwrap().unwrap();
        assert_eq!(saved.uid, Some(6201));
        assert_eq!(saved.profiles[0].name, "Renamed");
        leave_uid_sandbox(&dir);
    }

    /// An enrollment written before the uid was recorded, under a template
    /// key that records one, is loaded for the key's uid. A save after the
    /// name resolved to another uid is refused: it neither records the new
    /// uid on the enrollment nor replaces the key, so the templates never
    /// move to the other account. For the key's uid, the save records that
    /// uid on the enrollment and keeps the key.
    #[test]
    fn a_save_keeps_the_uid_an_enrollment_was_loaded_for_under_its_key() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-loaded-for");
        let user = "uid-loaded-for";
        let key = [9u8; 32];
        let mut legacy = sample();
        legacy.user = user.into();
        let enrollment_before = serialize_enrollment(&legacy, Some(&key)).unwrap();
        fs::write(profile_path(user), &enrollment_before).unwrap();
        fake_seal(user, &key, Some(6301)).unwrap();
        let key_before = fs::read(template_key::key_path(user)).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        fs::write(&recovery, b"synthetic recovery of the key").unwrap();

        let _then = crate::account::remember(user, 6301);
        let (mut loaded, _) = load_with(user, template_key::UserStateLock::acquire, fake_load)
            .unwrap()
            .expect("loads for the key's uid");
        assert_eq!(loaded.uid, None, "the enrollment itself records none");
        assert_eq!(loaded.loaded_for, Some(6301));
        loaded.profiles[0].name = "Renamed".into();
        let save = |loaded: &Enrollment| {
            save_with_key(loaded, |user, account| {
                template_key::ensure_key_with(
                    user,
                    account,
                    Some(&key_is_another_accounts),
                    fake_load,
                    no_move,
                    fake_seal,
                )
                .map(Some)
            })
        };
        {
            let _recreated = crate::account::remember(user, 6302);
            let error = save(&loaded).unwrap_err().to_string();
            assert!(
                error.contains("belongs to uid 6301") && error.contains("now uid 6302"),
                "{error}"
            );
            assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
            assert_eq!(fs::read(profile_path(user)).unwrap(), enrollment_before);
            assert!(recovery.exists());
        }
        save(&loaded).unwrap();
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert!(recovery.exists());
        let saved =
            deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&key)).unwrap();
        assert_eq!(saved.uid, Some(6301));
        assert_eq!(saved.profiles[0].name, "Renamed");
        leave_uid_sandbox(&dir);
    }

    /// An enrollment an earlier release wrote, with no template key (a host
    /// without a TPM) or under a key that records no uid either, is loaded
    /// for the uid the name resolves to at the load. A save after the name
    /// resolved to another uid is refused before any key is chosen, and the
    /// enrollment, the key and its recovery envelope stay as they were: the
    /// other uid is never recorded on these templates. For the uid it was
    /// loaded for, the save records that uid and keeps the key.
    #[test]
    fn a_save_of_an_enrollment_loaded_without_any_uid_is_held_to_the_load() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = uid_sandbox("uid-loaded-unbound");
        let user = "uid-loaded-unbound";
        let refused = |loaded: &Enrollment| {
            let _recreated = crate::account::remember(user, 6502);
            save_with_key(loaded, |_, _| {
                panic!("no key is chosen for a write that is refused")
            })
            .unwrap_err()
            .to_string()
        };
        let loaded_as_the_first_account = |load: &dyn Fn() -> Enrollment| {
            let _then = crate::account::remember(user, 6501);
            let mut loaded = load();
            assert_eq!(loaded.uid, None, "the enrollment records none");
            assert_eq!(loaded.loaded_for, Some(6501));
            loaded.profiles[0].name = "Renamed".into();
            loaded
        };

        // Plaintext, no key.
        let before = plant_plaintext(&dir, user, None);
        let loaded = loaded_as_the_first_account(&|| load(user).unwrap().unwrap());
        loaded_as_the_first_account(&|| {
            load_path_unlocked(user, &profile_path(user))
                .unwrap()
                .unwrap()
        });
        let error = refused(&loaded);
        assert!(
            error.contains("belongs to uid 6501") && error.contains("now uid 6502"),
            "{error}"
        );
        assert_eq!(fs::read(profile_path(user)).unwrap(), before);

        // Encrypted under a key that records no uid.
        let key = [11u8; 32];
        let mut legacy = sample();
        legacy.user = user.into();
        let enrollment_before = serialize_enrollment(&legacy, Some(&key)).unwrap();
        fs::write(profile_path(user), &enrollment_before).unwrap();
        fake_seal(user, &key, None).unwrap();
        let key_before = fs::read(template_key::key_path(user)).unwrap();
        let recovery = template_key::recovery_path(user);
        fs::create_dir_all(recovery.parent().unwrap()).unwrap();
        // A recovery envelope of the key that records no uid either.
        let wrapped = crate::recovery::wrap(b"a recovery passphrase", &key).unwrap();
        fs::write(&recovery, serde_json::to_vec(&wrapped).unwrap()).unwrap();
        let loaded = loaded_as_the_first_account(&|| {
            load_with(user, template_key::UserStateLock::acquire, fake_load)
                .unwrap()
                .unwrap()
                .0
        });
        let error = refused(&loaded);
        assert!(
            error.contains("belongs to uid 6501") && error.contains("now uid 6502"),
            "{error}"
        );
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert_eq!(fs::read(profile_path(user)).unwrap(), enrollment_before);
        assert!(recovery.exists());

        let _then = crate::account::remember(user, 6501);
        save_with_key(&loaded, |user, account| {
            template_key::ensure_key_with(
                user,
                account,
                Some(&key_is_another_accounts),
                fake_load,
                no_move,
                |_, _, _| panic!("the key of the loaded account is kept"),
            )
            .map(Some)
        })
        .unwrap();
        assert_eq!(fs::read(template_key::key_path(user)).unwrap(), key_before);
        assert!(recovery.exists());
        let saved =
            deserialize_enrollment(&fs::read(profile_path(user)).unwrap(), Some(&key)).unwrap();
        assert_eq!(saved.uid, Some(6501));
        assert_eq!(saved.profiles[0].name, "Renamed");
        leave_uid_sandbox(&dir);
    }

    /// The uid a load checked is never written to or read from a file.
    #[test]
    fn the_uid_a_load_checked_is_never_stored() {
        let mut enrollment = sample();
        enrollment.loaded_for = Some(6401);
        let bytes = serialize_enrollment(&enrollment, None).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value.get("loaded_for").is_none(), "{value}");
        let mut forged = value;
        forged["loaded_for"] = 6402.into();
        let read = deserialize_enrollment(&serde_json::to_vec(&forged).unwrap(), None).unwrap();
        assert_eq!(read.loaded_for, None);
    }

    #[test]
    fn encrypted_round_trip_with_key() {
        let key = crypto::generate_key();
        let e = sample();
        let bytes = serialize_enrollment(&e, Some(&key)).unwrap();
        // The ciphertext must not leak the embeddings or the user in cleartext.
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("\"enc\""));
        assert!(!text.contains("Face Profile 1"));
        let back = deserialize_enrollment(&bytes, Some(&key)).unwrap();
        assert_eq!(back.user, "u");
        assert_eq!(back.total_scans(), 1);
        assert!(!back.require_eyes_open);
        assert_eq!(back.profiles[0].scans[0].rgb, vec![0.1, 0.2, 0.3, 0.4]);
    }

    #[test]
    fn plaintext_save_lazily_removes_retired_eye_fields() {
        let old = r#"{"user":"u","profiles":[],"require_eyes_open":true,
            "closure_calibration":[0.24,0.05]}"#;
        let loaded = deserialize_enrollment(old.as_bytes(), None).expect("old plaintext loads");
        assert!(loaded.require_eyes_open);
        assert_eq!(loaded.closure_calibration, Some((0.24, 0.05)));

        let saved = serialize_enrollment(&loaded, None).expect("next plaintext save");
        let saved: serde_json::Value = serde_json::from_slice(&saved).expect("saved enrollment");
        assert!(saved.get("require_eyes_open").is_none());
        assert!(saved.get("closure_calibration").is_none());
    }

    #[test]
    fn encrypted_save_lazily_removes_retired_eye_fields() {
        let key = crypto::generate_key();
        let old = br#"{"user":"u","profiles":[],"require_eyes_open":true,
            "closure_calibration":[0.24,0.05]}"#;
        let envelope = EncEnvelope {
            version: ENC_ENVELOPE_VERSION,
            key_id: Some(irlume_common::sha256_hex(&key)),
            enc: STANDARD.encode(crypto::encrypt(&key, old).expect("encrypt old payload")),
        };
        let envelope = serde_json::to_vec(&envelope).expect("old envelope");
        let loaded = deserialize_enrollment(&envelope, Some(&key)).expect("old encrypted loads");
        assert!(loaded.require_eyes_open);
        assert_eq!(loaded.closure_calibration, Some((0.24, 0.05)));

        let saved = serialize_enrollment(&loaded, Some(&key)).expect("next encrypted save");
        let envelope: EncEnvelope = serde_json::from_slice(&saved).expect("new envelope");
        let blob = STANDARD.decode(envelope.enc).expect("encoded ciphertext");
        let plaintext = crypto::decrypt(&key, &blob).expect("decrypt new payload");
        let saved: serde_json::Value = serde_json::from_slice(&plaintext).expect("inner payload");
        assert!(saved.get("require_eyes_open").is_none());
        assert!(saved.get("closure_calibration").is_none());
    }

    #[test]
    fn encrypted_envelope_binds_itself_to_the_template_key() {
        let key = crypto::generate_key();
        let bytes = serialize_enrollment(&sample(), Some(&key)).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["version"], 3);
        assert_eq!(
            value["key_id"],
            irlume_common::sha256_hex(key.as_slice()),
            "the public key identifier lets load distinguish key divergence from ciphertext damage"
        );
    }

    #[test]
    fn encrypted_enrollment_accepts_historical_and_current_versions() {
        let key = crypto::generate_key();
        let plain = serde_json::to_vec(&sample()).unwrap();
        for version in [2, ENC_ENVELOPE_VERSION] {
            let envelope = EncEnvelope {
                version,
                key_id: (version == ENC_ENVELOPE_VERSION).then(|| irlume_common::sha256_hex(&key)),
                enc: STANDARD.encode(crypto::encrypt(&key, &plain).unwrap()),
            };
            let bytes = serde_json::to_vec(&envelope).unwrap();
            let loaded = deserialize_enrollment(&bytes, Some(&key)).unwrap();
            assert_eq!(loaded.user, "u");
            assert_eq!(loaded.total_scans(), 1);
        }
    }

    #[test]
    fn encrypted_enrollment_rejects_unknown_versions_before_payload_processing() {
        for version in [0, 1, ENC_ENVELOPE_VERSION + 1] {
            let bytes = format!(r#"{{"version":{version},"enc":"not base64"}}"#);
            assert!(matches!(
                deserialize_enrollment(bytes.as_bytes(), Some(&[42; 32])),
                Err(irlume_common::Error::Protocol(message))
                    if message.contains("unsupported encrypted enrollment version")
            ));
        }
    }

    /// Letters only, so no digit stripping downstream can hide a leak.
    const FILE_SENTINEL: &str = "QuotedFromTheFileSentinel";

    /// #1457: an enrollment that does not parse is reported by the kind of
    /// failure and its position, never by the parser's text, which quotes
    /// the value it rejects. Each parse step of the loader is covered: the
    /// outer JSON, the multi-profile and legacy layouts, the envelope's
    /// blob and the decrypted payload.
    #[test]
    fn an_enrollment_that_does_not_parse_is_named_without_quoting_the_file() {
        // The fixture means something only if the parser quotes the value.
        let raw = serde_json::from_str::<Vec<u8>>(&format!("\"{FILE_SENTINEL}\""))
            .expect_err("a string where a list belongs");
        assert!(raw.to_string().contains(FILE_SENTINEL), "{raw}");

        let key = crypto::generate_key();
        let sealed = |payload: &[u8]| {
            serde_json::to_vec(&EncEnvelope {
                version: ENC_ENVELOPE_VERSION,
                key_id: Some(irlume_common::sha256_hex(&key)),
                enc: STANDARD.encode(crypto::encrypt(&key, payload).unwrap()),
            })
            .unwrap()
        };
        let wrong_profiles = format!(r#"{{"user":"u","profiles":"{FILE_SENTINEL}"}}"#);
        let cases: [(&str, Vec<u8>, &str); 5] = [
            (
                "multi-profile layout",
                wrong_profiles.clone().into_bytes(),
                "protocol: the enrollment file does not parse: \
                 its contents do not match the format",
            ),
            (
                "legacy layout",
                format!(r#"{{"user":"u","templates":"{FILE_SENTINEL}"}}"#).into_bytes(),
                "protocol: the enrollment file does not parse: \
                 its contents do not match the format",
            ),
            (
                "decrypted payload",
                sealed(wrong_profiles.as_bytes()),
                "protocol: the enrollment file does not parse: \
                 its contents do not match the format (line 1, column ",
            ),
            (
                "outer JSON cut short",
                format!(r#"{{"user":"{FILE_SENTINEL}","profiles":["#).into_bytes(),
                "protocol: the enrollment file does not parse: it ends early (line 1, column ",
            ),
            (
                "outer JSON malformed",
                format!(r#"{{"user":"u",{FILE_SENTINEL}}}"#).into_bytes(),
                "protocol: the enrollment file does not parse: \
                 it is not well-formed JSON (line 1, column ",
            ),
        ];
        for (what, bytes, expected) in cases {
            let error = deserialize_enrollment(&bytes, Some(&key))
                .expect_err(what)
                .to_string();
            assert!(!error.contains(FILE_SENTINEL), "{what}: {error}");
            assert!(error.starts_with(expected), "{what}: {error}");
        }
        // The envelope's blob: a base64 error names the rejected byte.
        let error = deserialize_enrollment(br#"{"version":3,"enc":"AA!A"}"#, Some(&key))
            .expect_err("not base64")
            .to_string();
        assert_eq!(error, "protocol: bad enc blob: not base64");
    }

    /// Each category the parser reports has its own fixed words; the
    /// source error's text, an I/O error's included, never appears.
    #[test]
    fn parse_failure_names_every_category_in_fixed_words() {
        let io = serde_json::Error::io(std::io::Error::other(FILE_SENTINEL));
        assert_eq!(parse_failure(&io), "does not parse: it could not be read");
        let at =
            |text: &str| parse_failure(&serde_json::from_str::<Vec<String>>(text).expect_err(text));
        assert_eq!(
            at(&format!("[{FILE_SENTINEL}]")),
            "does not parse: it is not well-formed JSON (line 1, column 2)"
        );
        assert_eq!(
            at(&format!("[\"{FILE_SENTINEL}\", 7]")),
            "does not parse: its contents do not match the format (line 1, column 31)"
        );
        assert_eq!(
            at(&format!("[\"{FILE_SENTINEL}\"")),
            "does not parse: it ends early (line 1, column 28)"
        );
        let value = serde_json::from_value::<Vec<String>>(serde_json::json!(FILE_SENTINEL))
            .expect_err("a string where a list belongs");
        assert!(value.to_string().contains(FILE_SENTINEL), "{value}");
        assert_eq!(
            parse_failure(&value),
            "does not parse: its contents do not match the format"
        );
    }

    /// #1457: the recovery restore check reads the added-camera store
    /// itself; a store that does not parse is named the same way.
    #[test]
    fn the_restore_check_names_an_added_camera_store_without_quoting_it() {
        let dir = PathBuf::from(crate::test_tmp_dir("restore-check-unparsed-store"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("u.cameras.json");
        fs::write(&path, format!(r#"{{"format_version":"{FILE_SENTINEL}"}}"#)).unwrap();
        let error = inspect_recovery_secondary("u", &[42; 32], &path)
            .expect_err("a version that is not a number")
            .to_string();
        assert!(!error.contains(FILE_SENTINEL), "{error}");
        assert!(
            error.starts_with(
                "protocol: does not parse: its contents do not match the format (line 1, column "
            ),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unknown_encrypted_version_before_loading_key_and_preserves_file() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("unknown-encrypted-version"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        drop(template_key::UserStateLock::acquire("u").unwrap());
        let path = profile_path("u");
        let bytes = br#"{"version":4,"enc":"not base64"}"#;
        fs::write(&path, bytes).unwrap();

        assert!(matches!(
            load_with("u", template_key::UserStateLock::acquire_read_only, |_, _| {
                panic!("unknown versions must be rejected before key loading")
            }),
            Err(irlume_common::Error::Protocol(message))
                if message.contains("unsupported encrypted enrollment version")
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);

        std::env::remove_var("IRLUME_STATE_DIR");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn plaintext_round_trip_without_key() {
        let e = sample();
        let bytes = serialize_enrollment(&e, None).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("Face Profile 1"));
        let back = deserialize_enrollment(&bytes, None).unwrap();
        assert_eq!(back.total_scans(), 1);
    }

    #[test]
    fn encrypted_file_needs_a_key_to_load() {
        let key = crypto::generate_key();
        let bytes = serialize_enrollment(&sample(), Some(&key)).unwrap();
        assert!(deserialize_enrollment(&bytes, None).is_err());
        let err = deserialize_enrollment(&bytes, Some(&crypto::generate_key())).unwrap_err();
        assert!(
            err.to_string()
                .contains("template key does not match enrollment"),
            "a known key mismatch must be diagnosed before the generic GCM check: {err}"
        );
    }

    fn scan_with_ir(ratio: f32, bright: f32) -> FaceScan {
        FaceScan {
            name: "s".into(),
            rgb: vec![0.1; 4],
            ir: Some(vec![0.2; 4]),
            ir_space: None,
            embed_space: None,
            ir_center_edge_ratio: ratio,
            ir_brightness: bright,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    fn scan_with_pitch(pitch: f32) -> FaceScan {
        FaceScan {
            name: "s".into(),
            rgb: vec![0.1; 4],
            ir: None,
            ir_space: None,
            embed_space: None,
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    #[test]
    fn pitch_neutral_is_median_of_calibrated_scans() {
        let mut e = Enrollment::new("u");
        // One calibrated scan -> not enough.
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "p".into(),
            scans: vec![scan_with_pitch(0.60)],
            ir_calibs_v2: Default::default(),
        });
        assert!(e.pitch_neutral().is_none());
        // Add more -> median of {0.60, 0.58, 0.62} = 0.60.
        e.profiles[0].scans.push(scan_with_pitch(0.58));
        e.profiles[0].scans.push(scan_with_pitch(0.62));
        assert!((e.pitch_neutral().unwrap() - 0.60).abs() < 1e-6);
        // Pre-calibration scans (pitch 0.0) are ignored.
        e.profiles[0].scans.push(scan_with_pitch(0.0));
        assert!((e.pitch_neutral().unwrap() - 0.60).abs() < 1e-6);
    }

    #[test]
    fn ir_calibration_needs_two_scans_then_floors_below_weakest() {
        // One IR scan -> not enough to characterise the user's rig.
        let mut e = Enrollment::new("u");
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "p".into(),
            scans: vec![scan_with_ir(1.5, 100.0)],
            ir_calibs_v2: Default::default(),
        });
        assert!(e.ir_center_edge_ratio_floor().is_none());

        // Two+ scans -> floor at 75% of the weakest enrolled ratio.
        // (brightness is intentionally NOT floored per-user; it is ambient-dependent.)
        e.profiles[0].scans.push(scan_with_ir(1.2, 80.0));
        let depth_floor = e.ir_center_edge_ratio_floor().unwrap();
        assert!((depth_floor - 1.2 * 0.75).abs() < 1e-5);
    }

    fn scan_in_space(name: &str, dim: usize, space: Option<&str>) -> FaceScan {
        FaceScan {
            name: name.into(),
            rgb: vec![0.1; 4],
            ir: Some(vec![0.2; dim]),
            ir_space: space.map(Into::into),
            embed_space: None,
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    #[test]
    fn unknown_ir_selection_requires_a_tag_and_matching_dimension() {
        let mut e = Enrollment::new("u");
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "p".into(),
            scans: vec![
                scan_in_space("legacy-untagged", 4, None),
                scan_in_space("raw", 4, Some("raw")),
                scan_in_space("v3", 4, Some("adapter:abc123")),
                scan_in_space("v1-256", 2, None), // unknown regardless of width
                scan_in_space("tagged-short", 2, Some("raw")),
            ],
            ir_calibs_v2: Default::default(),
        });
        // Only the explicitly matching tag is admitted in either pipeline.
        let raw: Vec<_> = e.ir_scans_for("raw", 4).iter().map(|s| s.1).collect();
        assert_eq!(raw, vec!["raw"]);
        // A matching adapter tag remains usable.
        let v3: Vec<_> = e
            .ir_scans_for("adapter:abc123", 4)
            .iter()
            .map(|s| s.1)
            .collect();
        assert_eq!(v3, vec!["v3"]);
        // Unknown provenance cannot substitute for a different adapter build.
        assert!(e.ir_scans_for("adapter:zzz999", 4).is_empty());
        // The unfiltered accessor still reports every IR-bearing scan.
        assert_eq!(e.ir_scans().len(), 5);
        assert_eq!(
            e.ir_scans_for("raw", 2)
                .iter()
                .map(|s| s.1)
                .collect::<Vec<_>>(),
            vec!["tagged-short"]
        );
    }

    #[test]
    fn scan_json_without_ir_space_loads_as_untagged() {
        // Enrollments written before space tagging must load unchanged.
        let json = r#"{"name":"s","rgb":[0.1],"ir":[0.2]}"#;
        let s: FaceScan = serde_json::from_str(json).unwrap();
        assert!(s.ir_space.is_none());
        assert_eq!(s.ir.as_ref().unwrap().len(), 1);
    }

    /// ADR-0030 §2: a scan's capture time is optional display metadata. A
    /// scan written before it loads as undated and re-serialises without the
    /// key, byte for byte (on a host without a TPM key that plaintext is the
    /// file an added camera's snapshot binding hashes), while a dated scan
    /// keeps its time through both store forms.
    #[test]
    fn capture_time_is_optional_and_absent_times_leave_the_bytes_alone() {
        let old = r#"{"name":"s","rgb":[0.1],"ir":null,"ir_space":null,"embed_space":null,"ir_depth":0.0,"ir_brightness":0.0,"pitch":0.0}"#;
        let scan: FaceScan = serde_json::from_str(old).unwrap();
        assert_eq!(scan.captured_at, None);
        assert_eq!(serde_json::to_string(&scan).unwrap(), old);

        let mut e = sample();
        let before = serialize_enrollment(&e, None).unwrap();
        assert!(!String::from_utf8_lossy(&before).contains("captured_at"));
        assert_eq!(
            serialize_enrollment(&deserialize_enrollment(&before, None).unwrap(), None).unwrap(),
            before,
            "an undated enrollment rewrites to the same bytes"
        );
        e.profiles[0].scans[0].captured_at = Some(1_790_000_000);
        for key in [None, Some(crypto::generate_key())] {
            let key = key.as_ref().map(|key| key.as_slice());
            let bytes = serialize_enrollment(&e, key).unwrap();
            let back = deserialize_enrollment(&bytes, key).unwrap();
            assert_eq!(back.profiles[0].scans[0].captured_at, Some(1_790_000_000));
        }
        assert!(capture_time_now().is_some_and(|now| now > 1_700_000_000));
    }

    #[test]
    fn ir_calibration_ignores_scans_without_ir() {
        // RGB-only scans (no IR) must not count toward the floor.
        let mut e = Enrollment::new("u");
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "p".into(),
            scans: vec![
                FaceScan {
                    name: "a".into(),
                    rgb: vec![0.1; 4],
                    ir: None,
                    ir_space: None,
                    embed_space: None,
                    ir_center_edge_ratio: 0.0,
                    ir_brightness: 0.0,
                    pitch: 0.0,
                    captured_at: None,
                    yaw: None,
                    rgb_brightness: None,
                    ambient_lit: None,
                    generation: None,
                },
                scan_with_ir(1.5, 100.0),
            ],
            ir_calibs_v2: Default::default(),
        });
        assert!(e.ir_center_edge_ratio_floor().is_none()); // only one IR-bearing scan
    }

    #[test]
    fn default_names_fill_first_free_slot() {
        let mut e = Enrollment::new("u");
        assert_eq!(e.next_profile_name(), "Face Profile 1");
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "Face Profile 1".into(),
            scans: vec![],
            ir_calibs_v2: Default::default(),
        });
        assert_eq!(e.next_profile_name(), "Face Profile 2");
        let p = &e.profiles[0];
        assert_eq!(p.next_scan_name(), "Face Scan 1");
    }

    // Regression: 0be786b. write_0600 is the save-path primitive that closes
    // the world-readable window: the file must be born 0600, not chmodded
    // after the bytes are already on disk.
    #[test]
    #[cfg(unix)]
    fn write_0600_creates_owner_only_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("irlume-core-w600-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.bin");
        irlume_common::write_0600(&p, b"secret bytes").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "profile files must never be world-readable");
        assert_eq!(fs::read(&p).unwrap(), b"secret bytes");
        let _ = fs::remove_dir_all(&dir);
    }

    // A fixed `<user>.json.tmp` pathname lets a stale directory or planted
    // entry block every future save. The save primitive must use create-new,
    // call-unique temporary names and publish with one durable rename.
    #[test]
    #[cfg(unix)]
    fn enrollment_publication_ignores_a_stale_fixed_temp_path() {
        let dir =
            std::env::temp_dir().join(format!("irlume-core-unique-save-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alice.json");
        fs::write(&path, b"old").unwrap();
        fs::create_dir(path.with_extension("json.tmp")).unwrap();

        persist_enrollment(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert!(path.with_extension("json.tmp").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publication_error_distinguishes_visible_replacement() {
        use irlume_common::AtomicWrite;
        let failure = || std::io::Error::other("injected storage failure");
        assert!(publication_result(Ok(AtomicWrite::Durable)).is_ok());
        let before = publication_result(Err(failure())).unwrap_err().to_string();
        assert!(!before.contains("published"), "{before}");
        let after = publication_result(Ok(AtomicWrite::VisibleNotDurable(failure())))
            .unwrap_err()
            .to_string();
        assert!(after.contains("published"), "{after}");
        assert!(after.contains("durability"), "{after}");
    }

    #[test]
    fn replacement_reuses_key_and_preserves_state_on_key_failure() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("irlume-replacement-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("template-keys")).unwrap();
        fs::create_dir_all(dir.join("recovery")).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let mut old = sample();
        old.user = "replacement-test".into();
        let key = vec![7u8; 32]; // Synthetic, never sealed against a real TPM.
        let path = profile_path(&old.user);
        let key_path = template_key::key_path(&old.user);
        let recovery_path = dir.join("recovery/replacement-test.json");
        let before = serialize_enrollment(&old, Some(&key)).unwrap();
        fs::write(&path, &before).unwrap();
        fs::write(&key_path, b"synthetic sealed key").unwrap();
        fs::write(&recovery_path, b"synthetic recovery").unwrap();
        let mut replacement = sample();
        replacement.user = old.user.clone();
        replacement.profiles[0].name = "Replacement".into();

        // Exercise the same lock, key selection, encryption and publication as
        // save_replacement; replace only the real TPM operation.
        let err = save_with_key(&replacement, |user, account| {
            replacement_key(
                user,
                account,
                |_, _| {
                    Err(irlume_common::Error::Policy(
                        "injected unseal failure".into(),
                    ))
                },
                no_move,
                |_, _| panic!("an existing key must not be replaced"),
            )
        })
        .unwrap_err();
        assert!(err.to_string().contains("injected unseal failure"));
        assert_eq!(fs::read(&path).unwrap(), before);

        save_with_key(&replacement, |user, account| {
            replacement_key(
                user,
                account,
                |_, _| Ok(Zeroizing::new(key.clone())),
                no_move,
                |_, _| panic!("an existing key must not be replaced"),
            )
        })
        .unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap()
            .get("enc")
            .is_some());
        assert_eq!(
            deserialize_enrollment(&bytes, Some(&key)).unwrap().profiles[0].name,
            "Replacement"
        );
        assert_eq!(fs::read(&key_path).unwrap(), b"synthetic sealed key");
        assert_eq!(fs::read(&recovery_path).unwrap(), b"synthetic recovery");

        // Even with no key file, an encrypted enrollment cannot enter the
        // first-save/plaintext fallback path. The real missing-key gate is
        // safe to call: it refuses before touching the TPM.
        fs::remove_file(&key_path).unwrap();
        assert!(save_with_key(&old, |user, account| replacement_key(
            user,
            account,
            template_key::load_key_unmoved_as,
            template_key::move_kept_key,
            |_, _| panic!("an encrypted store must not generate a new key"),
        ))
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!key_path.exists());
        assert_eq!(fs::read(&recovery_path).unwrap(), b"synthetic recovery");
        // First enrollment and a plaintext store without a sealed key retain
        // the existing first-save policy, represented here by a no-TPM result.
        for plaintext_exists in [true, false] {
            if plaintext_exists {
                fs::write(&path, serialize_enrollment(&old, None).unwrap()).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
            save_with_key(&replacement, |user, account| {
                replacement_key(
                    user,
                    account,
                    |_, _| panic!("there is no existing key to unseal"),
                    no_move,
                    |_, _| Ok(None),
                )
            })
            .unwrap();
            assert_eq!(
                deserialize_enrollment(&fs::read(&path).unwrap(), None)
                    .unwrap()
                    .profiles[0]
                    .name,
                "Replacement"
            );
        }
        std::env::remove_var("IRLUME_STATE_DIR");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replacement_rejects_unknown_version_before_key_selection_and_preserves_state() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("irlume-replacement-version-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let before = br#"{"version":4,"enc":"future ciphertext"}"#;

        for (user, has_key) in [("with-key", true), ("without-key", false)] {
            let path = profile_path(user);
            fs::write(&path, before).unwrap();
            if has_key {
                let key_path = template_key::key_path(user);
                fs::create_dir_all(key_path.parent().unwrap()).unwrap();
                fs::write(key_path, b"synthetic sealed key").unwrap();
            }
            let mut replacement = sample();
            replacement.user = user.into();

            let error = save_with_key(&replacement, |user, account| {
                replacement_key(
                    user,
                    account,
                    |_, _| panic!("unknown versions must be rejected before loading a key"),
                    no_move,
                    |_, _| panic!("unknown versions must be rejected before creating a key"),
                )
            })
            .unwrap_err();
            assert!(matches!(
                error,
                irlume_common::Error::Protocol(message)
                    if message.contains("unsupported encrypted enrollment version")
            ));
            assert_eq!(fs::read(&path).unwrap(), before);
        }

        std::env::remove_var("IRLUME_STATE_DIR");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Every regular file under `dir` with its bytes, lock files aside (the
    /// user state lock creates its stable lock file before any key work).
    fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(next) = pending.pop() {
            for entry in fs::read_dir(&next).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_none_or(|extension| extension != "lock") {
                    let bytes = fs::read(&path).unwrap();
                    files.push((path, bytes));
                }
            }
        }
        files.sort();
        files
    }

    /// #1458: an explicit transport (`IRLUME_TCTI`) is a TPM for template
    /// keys too, with or without a device node. With the transport configured
    /// but unreachable, or named in a form the TPM layer rejects, a save
    /// returns the TPM error and writes nothing: no plaintext primary appears
    /// behind the administrator's back. The error names the variable, never
    /// its value. The probe is pinned false, as on a host whose TPM has no
    /// `/dev/tpm*` node, and `open_context_through` obeys the variable alone,
    /// so no path here reaches a device.
    #[test]
    fn save_through_an_unreachable_explicit_transport_fails_and_writes_no_plaintext() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct Tcti(Option<std::ffi::OsString>);
        impl Drop for Tcti {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(value) => std::env::set_var("IRLUME_TCTI", value),
                    None => std::env::remove_var("IRLUME_TCTI"),
                }
            }
        }
        let _probe = crate::template_key::test_support::TpmPresence::device_node(false);
        let _tcti = Tcti(std::env::var_os("IRLUME_TCTI"));
        for (case, transport) in [
            ("unreachable", "swtpm:host=127.0.0.1,port=1"),
            ("invalid", "invalid-irlume-test-tcti"),
        ] {
            std::env::set_var("IRLUME_TCTI", transport);
            let tag = format!("tcti-{case}-save");
            let sandbox = PublicationSandbox::new(&tag);
            let user = tag.as_str();
            let _account = crate::account::remember(user, 6831);
            let before = files_under(&sandbox.dir);
            let mut enrollment = sample();
            enrollment.user = user.into();
            enrollment.uid = Some(6831);

            let result = save(&enrollment);
            let after = files_under(&sandbox.dir);

            let error = result.expect_err("a save through an unusable transport succeeded");
            assert!(
                matches!(error, irlume_common::Error::Tpm(_)),
                "{case}: not the transport error: {error:?}"
            );
            let text = error.to_string();
            assert!(
                text.starts_with(
                    "tpm: the TPM could not be opened through the explicit transport \
                     IRLUME_TCTI: "
                ),
                "{case}: {text}"
            );
            assert!(
                !text.contains("127.0.0.1") && !text.contains("invalid-irlume"),
                "{case}: the error quotes the variable's value: {text}"
            );
            assert!(
                !profile_path(user).exists(),
                "{case}: a plaintext primary was written"
            );
            assert_eq!(
                after, before,
                "{case}: the failed save changed files on disk"
            );
        }
    }

    /// #1458, the positive path: with only an explicit transport and no TPM
    /// device node (the probe pinned false, as the swtpm lane has none), a
    /// save seals a template key through the transport and writes the
    /// enrollment encrypted, and a load unseals that key read-only and reads
    /// it back. Swtpm only: `scripts/with-swtpm.sh` sets `IRLUME_TCTI`, and
    /// the TPM layer obeys it alone, so no device is opened.
    #[test]
    #[ignore = "requires swtpm via IRLUME_TCTI (scripts/with-swtpm.sh); never runs against a real TPM"]
    fn tpm_a_template_key_seals_and_loads_through_an_explicit_transport_without_a_device_node() {
        assert!(
            std::env::var("IRLUME_TCTI").is_ok_and(|tcti| tcti.starts_with("swtpm:")),
            "run with scripts/with-swtpm.sh: this test never opens a hardware TPM"
        );
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _no_node = crate::template_key::test_support::TpmPresence::device_node(false);
        let state = crate::testenv::StateRoot::set("tcti-seal-load");
        let previous_keys = std::env::var_os("IRLUME_TEMPLATE_KEY_DIR");
        let previous_recovery = std::env::var_os("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        let user = "tcti-seal-load";
        let _account = crate::account::remember(user, 6841);
        let mut enrollment = sample();
        enrollment.user = user.into();
        enrollment.uid = Some(6841);

        let saved = save(&enrollment);
        let sealed = template_key::has_key(user);
        let encrypted = store_is_encrypted(user);
        let loaded = load(user);
        let _ = template_key::forget_key(user);
        drop(state);
        for (name, previous) in [
            ("IRLUME_TEMPLATE_KEY_DIR", previous_keys),
            ("IRLUME_RECOVERY_DIR", previous_recovery),
        ] {
            if let Some(value) = previous {
                std::env::set_var(name, value);
            }
        }

        saved.expect("the save seals through the transport");
        assert!(sealed, "no template key was sealed");
        assert_eq!(
            encrypted.unwrap(),
            Some(true),
            "the primary is not encrypted"
        );
        let loaded = loaded.unwrap().expect("the enrollment loads");
        assert_eq!(loaded.user, user);
        assert_eq!(loaded.profiles.len(), enrollment.profiles.len());
        assert_eq!(
            loaded.profiles[0].scans[0].rgb,
            enrollment.profiles[0].scans[0].rgb
        );
    }

    // Regression: 0be786b. save() used fs::write straight onto the profile
    // path: a crash mid-write left a truncated profile and the umask window
    // made it briefly world-readable. The fix writes a 0600 temp file and
    // renames it in, so a failed save leaves the existing profile untouched
    // and a successful one leaves no temp residue.
    #[test]
    #[cfg(unix)]
    fn save_writes_temp_then_rename_and_survives_a_failed_save() {
        use std::os::unix::fs::PermissionsExt;
        // See the sibling test: this one writes through save() and then stats
        // profile_path(), two reads of the same process-global. Without the
        // lock a concurrent test that repoints IRLUME_STATE_DIR makes the stat
        // look for a file under a directory nothing wrote to, which surfaces
        // as a NotFound unwrap far from the cause.
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Pin TPM presence off under ENV_LOCK so the plaintext atomic-save path
        // is always exercised, including on TPM-equipped hosts.
        let _no_tpm = crate::template_key::test_support::TpmPresence::force(false);
        let dir = std::env::temp_dir().join(format!("irlume-core-save-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);

        let mut e = sample();
        e.user = "atomic-save-test".into();
        save(&e).unwrap();
        let path = profile_path(&e.user);
        let file_name = path.file_name().unwrap().to_str().unwrap();
        let temp_prefix = format!(".{file_name}.tmp.");
        let has_temp_residue = || {
            fs::read_dir(&dir).unwrap().flatten().any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(&temp_prefix))
            })
        };
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            !has_temp_residue(),
            "a successful save must leave no {temp_prefix}<pid>.<seq> temp file behind"
        );
        let before = fs::read(&path).unwrap();

        // Simulated failure: the dir refuses new files, so the temp file
        // cannot be created. The old in-place fs::write would still open the
        // (writable) profile file and replace it; temp+rename must instead
        // fail cleanly and leave the previous profile byte-for-byte intact.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(dir.join("probe"), b"x").is_ok() {
            // Running with CAP_DAC_OVERRIDE (root/container): the simulation
            // cannot bite; restore and bail rather than assert a non-failure.
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            std::env::remove_var("IRLUME_STATE_DIR");
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipping failure phase: dir permissions not enforced here");
            return;
        }
        let mut e2 = e.clone();
        e2.profiles[0].name = "Face Profile Replacement".into();
        let replacement_bytes = serialize_enrollment(&e2, None).unwrap();
        assert_ne!(
            replacement_bytes, before,
            "replacement payload must serialize differently from the existing profile"
        );
        assert!(
            save(&e2).is_err(),
            "save must fail when the temp file cannot be created"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            !has_temp_residue(),
            "a failed save must leave no {temp_prefix}<pid>.<seq> temp file behind"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "a failed save must not disturb the existing profile"
        );
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_ir_counts_as_stale_and_counts_partition_the_scans() {
        let ir_scan = |name: &str, space: Option<&str>| FaceScan {
            name: name.into(),
            rgb: vec![0.0; 4],
            ir: Some(vec![0.0; 4]),
            ir_space: space.map(String::from),
            embed_space: None,
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        };
        let mut e = Enrollment::new("u");
        e.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "P".into(),
            scans: vec![
                ir_scan("adapter-era", Some("adapter:deadbeef0123")),
                ir_scan("fresh", Some("raw")),
                ir_scan("legacy-untagged", None),
            ],
            ir_calibs_v2: Default::default(),
        });
        // The upgrade-outage notice keys off this split: stale>0 AND usable==0.
        assert_eq!(e.stale_ir_scans("raw"), 2);
        assert_eq!(e.usable_ir_scans("raw"), 1);
        // Everything stale, nothing usable -> notice.
        e.profiles[0].scans.retain(|s| s.name == "adapter-era");
        assert_eq!(e.stale_ir_scans("raw"), 1);
        assert_eq!(e.usable_ir_scans("raw"), 0);
        // An RGB-only scan (no ir) counts for neither side.
        e.profiles[0].scans.push(FaceScan {
            ir: None,
            ..ir_scan("rgb-only", None)
        });
        assert_eq!(e.usable_ir_scans("raw"), 0);
    }

    #[test]
    fn store_is_encrypted_distinguishes_absent_shape_and_unreadable() {
        // Held across the whole test: every assertion reads a path derived
        // from IRLUME_STATE_DIR (same pattern as the retag-marker test).
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("irlume-enc-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);

        // Absent: Ok(None), the "not enrolled" answer.
        assert_eq!(store_is_encrypted("absent").unwrap(), None);

        // Plaintext JSON: Ok(Some(false)) — the synchronous pre-camera path.
        fs::write(dir.join("plain.json"), br#"{"user":"plain"}"#).unwrap();
        assert_eq!(store_is_encrypted("plain").unwrap(), Some(false));

        // Encrypted envelope: Ok(Some(true)) — detection is the `enc` field.
        fs::write(dir.join("sealed.json"), br#"{"version":3,"enc":"AAAA"}"#).unwrap();
        assert_eq!(store_is_encrypted("sealed").unwrap(), Some(true));

        for (user, version) in [("zero", 0), ("future", ENC_ENVELOPE_VERSION + 1)] {
            fs::write(
                dir.join(format!("{user}.json")),
                format!(r#"{{"version":{version},"enc":"AAAA"}}"#),
            )
            .unwrap();
            assert!(matches!(
                store_is_encrypted(user),
                Err(irlume_common::Error::Protocol(message))
                    if message.contains("unsupported encrypted enrollment version")
            ));
        }

        // Unparseable bytes read as plaintext so the FULL load reports the
        // real parse error instead of this probe.
        fs::write(dir.join("garbage.json"), b"\x00not json").unwrap();
        assert_eq!(store_is_encrypted("garbage").unwrap(), Some(false));

        // A store that exists but cannot be read is an ERROR, not "absent":
        // collapsing it to None would deny "not enrolled" where the
        // caller's load reports an error (and the password fallback).
        fs::create_dir(dir.join("locked.json")).unwrap();
        assert!(store_is_encrypted("locked").is_err());

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(test)]
    mod sudo_state_dir_tests {
        use super::*;

        #[test]
        fn sudo_with_env_keep_home_resolves_to_the_system_state_dir() {
            // The pure decision: root euid + the invoking user's HOME is the
            // `sudo irlume` env_keep shape and must NOT use $HOME.
            assert!(privileged_with_foreign_home(0, "/home/wisbfime"));
            // Root's own home is legitimate.
            assert!(!privileged_with_foreign_home(0, "/root"));
            // Unprivileged processes (the dev fallback's actual audience) are
            // never the sudo shape, whatever HOME is.
            assert!(!privileged_with_foreign_home(1000, "/home/wisbfime"));
        }
    }

    #[test]
    fn legacy_face_scan_without_coverage_fields_reserializes_byte_for_byte() {
        let legacy = FaceScan {
            name: "Face Scan 1".into(),
            rgb: vec![0.25, 0.75],
            ir: None,
            ir_space: None,
            embed_space: Some(LEGACY_RECOGNIZER_SPACE.into()),
            ir_center_edge_ratio: 1.15,
            ir_brightness: 82.0,
            pitch: 0.49,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        };
        let raw = serde_json::to_string(&legacy).unwrap();
        assert!(!raw.contains("\"yaw\""));
        assert!(!raw.contains("\"rgb_brightness\""));
        assert!(!raw.contains("\"ambient_lit\""));
        assert!(!raw.contains("\"generation\""));
        let decoded: FaceScan = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded.yaw, None);
        assert_eq!(decoded.rgb_brightness, None);
        assert_eq!(decoded.ambient_lit, None);
        assert_eq!(decoded.generation, None);
        let reserialized = serde_json::to_string(&decoded).unwrap();
        assert_eq!(
            reserialized, raw,
            "legacy FaceScan must re-serialize byte-for-byte unchanged"
        );
    }

    #[test]
    fn profile_coverage_classifies_yaw_pitch_lighting_buckets_and_handles_legacy_or_non_finite() {
        let space = "embed:test-space";
        let other_space = "embed:other-space";
        let mk = |name: &str,
                  embed_space: Option<&str>,
                  pitch: f32,
                  yaw: Option<f32>,
                  rgb_brightness: Option<f32>,
                  ambient_lit: Option<bool>| FaceScan {
            name: name.into(),
            rgb: vec![1.0],
            ir: None,
            ir_space: None,
            embed_space: embed_space.map(String::from),
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch,
            captured_at: None,
            yaw,
            rgb_brightness,
            ambient_lit,
            generation: None,
        };

        // Pure legacy profile: pitch recorded on some scans, pitch=0.0 on others,
        // no yaw/rgb_brightness/ambient_lit => classified_scans MUST be 0.
        let legacy_profile = FaceProfile {
            name: "Legacy".into(),
            scans: vec![
                mk("s1", Some(space), 0.50, None, None, None),
                mk("s2", Some(space), 0.0, None, None, None),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let legacy_cov = legacy_profile.coverage_in(space);
        assert_eq!(legacy_cov.total_scans, 2);
        assert_eq!(legacy_cov.max_scans, MAX_SCANS_PER_PROFILE);
        assert_eq!(legacy_cov.classified_scans, 0);
        assert_eq!(legacy_cov.yaw, irlume_common::PoseYawBuckets::default());
        assert_eq!(
            legacy_cov.lighting,
            irlume_common::LightingBuckets::default()
        );
        // s1 pitch 0.50 falls in level around default 0.50; s2 pitch 0.0 is ignored.
        assert_eq!(
            legacy_cov.pitch,
            irlume_common::PosePitchBuckets {
                up: 0,
                level: 1,
                down: 0,
            }
        );

        // Mixed profile with neutral pitch around 0.60, exact threshold edges,
        // asymmetric user-frame left/right yaw counts (image-space yaw_signed > +0.10
        // = user turned left; yaw_signed < -0.10 = user turned right), ambient_lit
        // overriding brightness into bright once, other-space scans skipped, and
        // NaN/infinite/negative values ignored cleanly.
        let profile = FaceProfile {
            name: "Mixed".into(),
            scans: vec![
                // Nose image-left (yaw < -0.10 = user turned right), pitch up (< 0.52), dim (< 70.0)
                mk(
                    "s1",
                    Some(space),
                    0.45,
                    Some(-0.15),
                    Some(69.9),
                    Some(false),
                ),
                // Center yaw (-0.10 exact), pitch level (0.60), normal (70.0 exact)
                mk(
                    "s2",
                    Some(space),
                    0.60,
                    Some(-0.10),
                    Some(70.0),
                    Some(false),
                ),
                // Center yaw (0.10 exact), pitch level (0.60), normal (170.0 exact)
                mk("s3", Some(space), 0.60, Some(0.10), Some(170.0), None),
                // Nose image-right (yaw > 0.10 = user turned left), pitch down (> 0.68), bright (> 170.0)
                mk(
                    "s4",
                    Some(space),
                    0.72,
                    Some(0.20),
                    Some(170.1),
                    Some(false),
                ),
                // Second nose image-right (yaw > 0.10 = user turned left), pitch 0.60,
                // ambient_lit=true overrides normal brightness into bright ONCE
                mk("s5", Some(space), 0.60, Some(0.18), Some(110.0), Some(true)),
                // Legacy scan (unclassified) with unrecorded pitch 0.0
                mk("legacy", Some(space), 0.0, None, None, None),
                // Non-finite and out-of-range fields must be ignored cleanly
                mk(
                    "bad-num",
                    Some(space),
                    f32::NAN,
                    Some(f32::INFINITY),
                    Some(f32::NAN),
                    None,
                ),
                mk(
                    "neg-bright",
                    Some(space),
                    f32::INFINITY,
                    Some(f32::NEG_INFINITY),
                    Some(-10.0),
                    None,
                ),
                // Other recognizer space: completely ignored
                mk(
                    "foreign",
                    Some(other_space),
                    0.40,
                    Some(-0.50),
                    Some(20.0),
                    Some(true),
                ),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let cov = profile.coverage_in(space);
        assert_eq!(cov.total_scans, 8);
        assert_eq!(cov.max_scans, MAX_SCANS_PER_PROFILE);
        assert_eq!(cov.classified_scans, 5);
        assert_eq!(
            cov.yaw,
            irlume_common::PoseYawBuckets {
                left: 2,
                center: 2,
                right: 1,
            }
        );
        // Valid finite pitches > 0: [0.45, 0.60, 0.60, 0.60, 0.72] -> median = 0.60.
        // up (< 0.52): 0.45 (1); level (0.52..=0.68): 0.60 x3 (3); down (> 0.68): 0.72 (1).
        assert_eq!(
            cov.pitch,
            irlume_common::PosePitchBuckets {
                up: 1,
                level: 3,
                down: 1,
            }
        );
        // dim: 69.9 (1); normal: 70.0, 170.0 (2); bright: 170.1, ambient_lit=true (2).
        assert_eq!(
            cov.lighting,
            irlume_common::LightingBuckets {
                dim: 1,
                normal: 2,
                bright: 2,
            }
        );
    }

    #[test]
    fn coverage_in_populates_6_bin_pose_histograms_with_clamping_and_neutral_recentering() {
        let space = "embed:pose-bins-test";
        let mk = |name: &str, pitch: f32, yaw: Option<f32>| FaceScan {
            name: name.into(),
            rgb: vec![1.0],
            ir: None,
            ir_space: None,
            embed_space: Some(space.into()),
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch,
            captured_at: None,
            yaw,
            rgb_brightness: Some(120.0),
            ambient_lit: Some(false),
            generation: None,
        };

        // Empty profile: both 6-bin histograms are None.
        let empty = FaceProfile {
            name: "Empty".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let empty_cov = empty.coverage_in(space);
        assert_eq!(empty_cov.yaw_bins_6, None);
        assert_eq!(empty_cov.pitch_bins_6, None);

        // Scans with only unrecorded pitch (0.0), negative pitch, and non-finite
        // values must yield None for both 6-bin histograms.
        let non_finite = FaceProfile {
            name: "BadNums".into(),
            scans: vec![
                mk("zero", 0.0, None),
                mk("nan", f32::NAN, Some(f32::NAN)),
                mk("inf", f32::INFINITY, Some(f32::NEG_INFINITY)),
                mk("neg-pitch", -0.20, Some(f32::INFINITY)),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let bad_cov = non_finite.coverage_in(space);
        assert_eq!(bad_cov.yaw_bins_6, None);
        assert_eq!(bad_cov.pitch_bins_6, None);

        // All 6 yaw bins (user-frame left-to-right = -yaw_signed across [-0.36, +0.36])
        // plus clamping beyond +-0.36, and all 6 pitch bins centered on median neutral 0.50
        // across [0.37, 0.63] plus clamping outside that range.
        // Pitches sorted: [0.20, 0.39, 0.435, 0.48, 0.50, 0.50, 0.52, 0.565, 0.61, 0.85]
        // len = 10 -> pitches[5] = 0.50 exact median!
        let sweep = FaceProfile {
            name: "Sweep".into(),
            scans: vec![
                // Clamped far-left (+0.80 -> bin 0), clamped far-up (0.20 -> bin 0)
                mk("clamp-lo", 0.20, Some(0.80)),
                // Bin 0 far-left (+0.30), bin 0 far-up (0.39)
                mk("b0", 0.39, Some(0.30)),
                // Bin 1 mid-left (+0.18), bin 1 mid-up (0.435)
                mk("b1", 0.435, Some(0.18)),
                // Bin 2 center-left (+0.06), bin 2 center-up (0.48)
                mk("b2", 0.48, Some(0.06)),
                // Bin 3 center-right (0.00), bin 3 center-down (0.50)
                mk("b3a", 0.50, Some(0.00)),
                // Bin 3 center-right (-0.06), bin 3 center-down (0.50)
                mk("b3b", 0.50, Some(-0.06)),
                // Bin 4 mid-right (-0.18), bin 3 center-down (0.52)
                mk("b4", 0.52, Some(-0.18)),
                // Bin 5 far-right (-0.30), bin 4 mid-down (0.565)
                mk("b5", 0.565, Some(-0.30)),
                // Clamped far-right (-0.80 -> bin 5), bin 5 far-down (0.61)
                mk("clamp-hi", 0.61, Some(-0.80)),
                // Non-finite yaw ignored; clamped far-down (0.85 -> bin 5)
                mk("clamp-pitch-hi", 0.85, Some(f32::NAN)),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let sweep_cov = sweep.coverage_in(space);
        assert_eq!(sweep_cov.yaw_bins_6, Some([2, 1, 1, 2, 1, 2]));
        assert_eq!(sweep_cov.pitch_bins_6, Some([2, 1, 1, 3, 1, 2]));
        // Totals across the 6-bin histograms must equal the 3-bin totals.
        assert_eq!(
            sweep_cov.yaw_bins_6.unwrap().iter().sum::<usize>(),
            sweep_cov.yaw.left + sweep_cov.yaw.center + sweep_cov.yaw.right
        );
        assert_eq!(
            sweep_cov.pitch_bins_6.unwrap().iter().sum::<usize>(),
            sweep_cov.pitch.up + sweep_cov.pitch.level + sweep_cov.pitch.down
        );

        // Below-eye camera with pitch_neutral = 0.70 must recenter pitch_bins_6
        // around 0.70 ([0.57, 0.83]) instead of saturating bin 5 against a fixed 0.50 band.
        let low_cam = FaceProfile {
            name: "LowCam".into(),
            scans: vec![
                mk("u", 0.59, None),
                mk("n1", 0.70, None),
                mk("n2", 0.70, None),
                mk("d", 0.81, None),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let low_cov = low_cam.coverage_in(space);
        assert_eq!(low_cov.yaw_bins_6, None);
        assert_eq!(low_cov.pitch_bins_6, Some([1, 0, 0, 2, 0, 1]));

        // Exact bin boundary values for yaw (+-0.36, +-0.24, +-0.12, -0.0) and
        // pitch (0.37, 0.63 around neutral 0.50). Note that f32 0.12 and 0.24
        // round slightly below exact decimals (0.119999997 / 0.239999995), so
        // positive yaw (+0.24/+0.12) steps into bins 1/2 while negative yaw
        // (-0.12/-0.24) stays in bins 3/4, and +-0.36 clamps cleanly to 0/5.
        let boundaries = FaceProfile {
            name: "Boundaries".into(),
            scans: vec![
                mk("y_pos_36", 0.37, Some(0.36)),
                mk("y_pos_24", 0.50, Some(0.24)),
                mk("y_pos_12", 0.50, Some(0.12)),
                mk("y_neg_zero", 0.50, Some(-0.0)),
                mk("y_neg_12", 0.50, Some(-0.12)),
                mk("y_neg_24", 0.50, Some(-0.24)),
                mk("y_neg_36", 0.63, Some(-0.36)),
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let bound_cov = boundaries.coverage_in(space);
        assert_eq!(bound_cov.yaw_bins_6, Some([1, 1, 1, 2, 1, 1]));
        assert_eq!(bound_cov.pitch_bins_6, Some([1, 0, 0, 5, 0, 1]));

        // With only a single valid pitch (pitches.len() == 1), pitch_neutral must
        // fall back to PITCH_DEFAULT_NEUTRAL (0.50), placing 0.60 in bin 5 rather
        // than centering on 0.60 (which would place it in bin 3).
        let single_pitch = FaceProfile {
            name: "SinglePitch".into(),
            scans: vec![mk("only", 0.60, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let single_cov = single_pitch.coverage_in(space);
        assert_eq!(single_cov.yaw_bins_6, None);
        assert_eq!(single_cov.pitch_bins_6, Some([0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn legacy_enrollment_without_registration_deserializes_as_none_and_omits_field() {
        let legacy_json = r#"{"user":"alice","profiles":[]}"#;
        let parsed: Enrollment = serde_json::from_str(legacy_json).expect("legacy parse");
        assert!(parsed.ir_to_rgb_registration.is_none());

        let reserialized = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            !reserialized.contains("ir_to_rgb_registration"),
            "None registration must be omitted from JSON: {reserialized}"
        );

        let reg = IrToRgbRegistration {
            matrix: [1.0, 0.0, 0.02, 0.0, 1.0, -0.01],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let mut with_reg = parsed;
        with_reg.ir_to_rgb_registration = Some(reg.clone());
        let encoded = serde_json::to_string(&with_reg).expect("serialize with reg");
        let decoded: Enrollment = serde_json::from_str(&encoded).expect("round-trip");
        assert_eq!(decoded.ir_to_rgb_registration, Some(reg));
    }

    #[test]
    fn enrollment_save_rejects_invalid_ir_to_rgb_registration() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "irlume-core-invalid-reg-save-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var_os("IRLUME_STATE_DIR");
        std::env::set_var("IRLUME_STATE_DIR", &dir);

        let invalid_reg = IrToRgbRegistration {
            matrix: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let valid_reg = IrToRgbRegistration {
            matrix: [1.0, 0.0, 0.02, 0.0, 1.0, -0.01],
            point_pairs: 15,
            rms_error: 0.01,
        };

        let mut invalid = sample();
        invalid.user = "invalid-reg-user".into();
        invalid.ir_to_rgb_registration = Some(invalid_reg);

        // serialize_enrollment rejects invalid registration before encoding.
        let ser_err = serialize_enrollment(&invalid, None).unwrap_err();
        assert!(
            ser_err.to_string().contains("ir_to_rgb_registration"),
            "unexpected serialize error: {ser_err}"
        );

        // save_in rejects invalid registration before resolving keys or touching disk.
        let mut key_resolved = false;
        let save_err = save_with_key(&invalid, |_, _| {
            key_resolved = true;
            Ok(None)
        })
        .unwrap_err();
        assert!(
            save_err.to_string().contains("ir_to_rgb_registration"),
            "unexpected save error: {save_err}"
        );
        assert!(
            !key_resolved,
            "invalid registration must fail before template key resolution"
        );
        assert!(
            !profile_path(&invalid.user).exists(),
            "invalid registration must not write a profile file"
        );

        // Valid registration and None both save and deserialize cleanly.
        let mut valid = sample();
        valid.user = "valid-reg-user".into();
        valid.ir_to_rgb_registration = Some(valid_reg.clone());
        save_with_key(&valid, |_, _| Ok(None)).expect("valid registration saves");
        let saved_bytes = fs::read(profile_path(&valid.user)).expect("saved bytes");
        let loaded = deserialize_enrollment(&saved_bytes, None).expect("loads back");
        assert_eq!(loaded.ir_to_rgb_registration, Some(valid_reg));

        let mut none_reg = sample();
        none_reg.user = "none-reg-user".into();
        none_reg.ir_to_rgb_registration = None;
        save_with_key(&none_reg, |_, _| Ok(None)).expect("None registration saves");
        let none_bytes = fs::read(profile_path(&none_reg.user)).expect("none bytes");
        let loaded_none = deserialize_enrollment(&none_bytes, None).expect("loads none back");
        assert!(loaded_none.ir_to_rgb_registration.is_none());

        match prev {
            Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
            None => std::env::remove_var("IRLUME_STATE_DIR"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn face_scan_generation_is_backward_compatible_and_omitted_when_none() {
        let legacy_json = serde_json::json!({
            "name": "Face Scan 1",
            "rgb": [0.25, 0.75],
            "ir": null,
            "ir_space": null,
            "embed_space": LEGACY_RECOGNIZER_SPACE,
            "ir_depth": 1.1,
            "ir_brightness": 80.0,
            "pitch": 0.5
        });
        let decoded: FaceScan = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(decoded.generation, None);
        let serialized = serde_json::to_string(&decoded).unwrap();
        assert!(
            !serialized.contains("\"generation\""),
            "None generation must be omitted from JSON: {serialized}"
        );

        let mut refreshed = decoded.clone();
        refreshed.generation = Some(3);
        let refreshed_json = serde_json::to_string(&refreshed).unwrap();
        assert!(
            refreshed_json.contains("\"generation\":3"),
            "{refreshed_json}"
        );
        let roundtrip: FaceScan = serde_json::from_str(&refreshed_json).unwrap();
        assert_eq!(roundtrip.generation, Some(3));
    }

    #[test]
    fn a_profile_rename_preserves_refresh_history_and_scan_numbering() {
        let mut enrollment = sample();
        let legacy = serialize_enrollment(&enrollment, None).unwrap();
        assert!(!std::str::from_utf8(&legacy)
            .unwrap()
            .contains("last_scan_number"));
        enrollment.last_scan_number = Some(35);
        enrollment.profiles[0].scans[0].generation = Some(1);
        for key in [None, Some(&[42u8; 32][..])] {
            let bytes = serialize_enrollment(&enrollment, key).unwrap();
            let mut edited = deserialize_enrollment(&bytes, key).unwrap();
            edited.profiles[0].name = "Renamed".into();
            let written = serialize_enrollment(&edited, key).unwrap();
            let loaded = deserialize_enrollment(&written, key).unwrap();
            assert_eq!(loaded.last_scan_number, Some(35));
            let next = loaded.profiles[0].next_generation_in(LEGACY_RECOGNIZER_SPACE);
            assert_eq!(FaceProfile::generational_refresh_budget(next), 10);
        }
    }

    #[test]
    fn generational_refresh_budget_decays_and_clamps_without_overflow() {
        assert_eq!(FaceProfile::generational_refresh_budget(1), 15);
        assert_eq!(FaceProfile::generational_refresh_budget(2), 10);
        assert_eq!(FaceProfile::generational_refresh_budget(3), 7);
        assert_eq!(FaceProfile::generational_refresh_budget(4), 6);
        assert_eq!(FaceProfile::generational_refresh_budget(5), 5);
        assert_eq!(FaceProfile::generational_refresh_budget(6), 4);
        assert_eq!(FaceProfile::generational_refresh_budget(7), 3);
        assert_eq!(FaceProfile::generational_refresh_budget(8), 3);
        assert_eq!(FaceProfile::generational_refresh_budget(9), 3);
        assert_eq!(FaceProfile::generational_refresh_budget(100), 3);
        assert_eq!(FaceProfile::generational_refresh_budget(u32::MAX), 3);
    }

    #[test]
    fn refresh_reuses_free_scan_names_across_two_full_recognizers() {
        let mut profile = FaceProfile {
            name: "Primary".into(),
            scans: (1..=60)
                .map(|i| {
                    let space = if i <= 30 { "embed:a" } else { "embed:b" };
                    scan(&format!("Face Scan {i}"), 1.0, Some(space))
                })
                .collect(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        assert_eq!(profile.evict_oldest_in("embed:b", 5), 5);
        for i in 41..=45 {
            let name = profile.next_scan_name();
            assert_eq!(name, format!("Face Scan {i}"));
            profile.scans.push(scan(&name, 1.0, Some("embed:b")));
        }
    }

    #[test]
    fn generational_eviction_protects_baseline_floor_orders_oldest_first_and_isolates_spaces() {
        let space_a = "embed:space-a";
        let space_b = "embed:space-b";
        let mk = |name: &str, space: &str, generation: Option<u32>| FaceScan {
            name: name.into(),
            rgb: vec![1.0],
            ir: None,
            ir_space: None,
            embed_space: Some(space.into()),
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation,
        };

        // 1. Legacy full profile (30 gen-0 scans in space_a) + 2 scans in space_b:
        //    first 10 gen-0 scans in space_a stay protected, later 20 are eligible,
        //    space_b scans are untouched.
        let mut legacy = FaceProfile {
            name: "Primary".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        legacy.scans.push(mk("b0", space_b, None));
        for i in 0..MAX_SCANS_PER_PROFILE {
            legacy.scans.push(mk(&format!("a{i}"), space_a, None));
        }
        legacy.scans.push(mk("b1", space_b, Some(5)));

        assert_eq!(legacy.max_generation_in(space_a), 0);
        assert_eq!(legacy.next_generation_in(space_a), 1);
        assert_eq!(legacy.max_generation_in(space_b), 5);
        assert_eq!(legacy.next_generation_in(space_b), 6);

        let evictable = legacy.evictable_indices_in(space_a);
        assert_eq!(
            evictable.len(),
            MAX_SCANS_PER_PROFILE - DEFAULT_ENROLL_SCANS
        );
        // Index 0 is b0, indices 1..=10 are protected a0..a9, indices 11..=30 are a10..a29.
        assert_eq!(evictable, (11..=30).collect::<Vec<_>>());

        // Evicting 5 removes a10..a14 while keeping b0, a0..a9, a15..a29, and b1 in order.
        assert_eq!(legacy.evict_oldest_in(space_a, 5), 5);
        assert_eq!(legacy.scans_in(space_a), 25);
        assert_eq!(legacy.scans_in(space_b), 2);
        let remaining_names: Vec<&str> = legacy.scans.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(remaining_names[0], "b0");
        assert_eq!(remaining_names[1], "a0");
        assert_eq!(remaining_names[10], "a9");
        assert_eq!(remaining_names[11], "a15");
        assert_eq!(*remaining_names.last().unwrap(), "b1");

        // 2. Profile with 10 baseline gen-0 scans + mixed gen-2, gen-1, gen-3 scans:
        //    all 20 gen >= 1 scans are eligible, ordered oldest generation then index,
        //    and baseline gen-0 scans are never evicted.
        let mut mixed = FaceProfile {
            name: "Primary".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        for i in 0..DEFAULT_ENROLL_SCANS {
            mixed.scans.push(mk(&format!("base{i}"), space_a, None));
        }
        // Interleave generations out of order to verify generation-first ordering.
        for i in 0..8 {
            mixed.scans.push(mk(&format!("g2_{i}"), space_a, Some(2)));
        }
        for i in 0..7 {
            mixed.scans.push(mk(&format!("g1_{i}"), space_a, Some(1)));
        }
        for i in 0..5 {
            mixed.scans.push(mk(&format!("g3_{i}"), space_a, Some(3)));
        }
        assert_eq!(mixed.max_generation_in(space_a), 3);
        assert_eq!(mixed.next_generation_in(space_a), 4);
        let order: Vec<&str> = mixed
            .evictable_indices_in(space_a)
            .into_iter()
            .map(|i| mixed.scans[i].name.as_str())
            .collect();
        assert_eq!(order.len(), 20);
        assert_eq!(
            &order[0..7],
            &["g1_0", "g1_1", "g1_2", "g1_3", "g1_4", "g1_5", "g1_6"]
        );
        assert_eq!(
            &order[7..15],
            &["g2_0", "g2_1", "g2_2", "g2_3", "g2_4", "g2_5", "g2_6", "g2_7"]
        );
        assert_eq!(&order[15..20], &["g3_0", "g3_1", "g3_2", "g3_3", "g3_4"]);

        // Requesting eviction of more than evictable never touches the 10 baseline scans.
        assert_eq!(mixed.evict_oldest_in(space_a, 100), 20);
        assert_eq!(mixed.scans.len(), DEFAULT_ENROLL_SCANS);
        assert!(mixed.evictable_indices_in(space_a).is_empty());

        // 3. Explicit Some(0) and None are treated identically as baseline gen 0.
        let mut explicit_zero = FaceProfile {
            name: "ZeroEquiv".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        for i in 0..DEFAULT_ENROLL_SCANS {
            let gen = if i % 2 == 0 { None } else { Some(0) };
            explicit_zero
                .scans
                .push(mk(&format!("zbase{i}"), space_a, gen));
        }
        explicit_zero.scans.push(mk("zextra_none", space_a, None));
        explicit_zero
            .scans
            .push(mk("zextra_zero", space_a, Some(0)));
        assert_eq!(explicit_zero.max_generation_in(space_a), 0);
        assert_eq!(explicit_zero.evictable_indices_in(space_a), vec![10, 11]);

        // 4. Saturating u32::MAX generation never overflows next_generation_in.
        let saturated = FaceProfile {
            name: "MaxGen".into(),
            scans: vec![mk("sat", space_a, Some(u32::MAX))],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        assert_eq!(saturated.max_generation_in(space_a), u32::MAX);
        assert_eq!(saturated.next_generation_in(space_a), u32::MAX);
    }

    #[test]
    fn try_list_users_at_distinguishes_missing_dir_from_io_errors() {
        let dir = PathBuf::from(crate::test_tmp_dir("try-list-users-at"));
        let _ = fs::remove_dir_all(&dir);
        assert!(try_list_users_at(&dir.join("absent")).unwrap().is_empty());

        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("alice.json"), b"{}").unwrap();
        fs::write(dir.join("bob.json"), b"{}").unwrap();
        assert_eq!(
            try_list_users_at(&dir).unwrap(),
            vec!["alice".to_string(), "bob".to_string()]
        );

        // A regular file where a directory is expected must return Err (ENOTDIR),
        // never silently return an empty list.
        let file = dir.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert!(
            try_list_users_at(&file).is_err(),
            "non-directory must propagate an I/O error"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_scoped_deletion_blocks_snapshot_loads_and_writes_before_secondary_unlink() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-before-secondary"));
        let _uid = crate::account::remember("u", 4100);
        let (primary, store, journal, _) = plant_account_state(&dir);
        let marker = scoped_deletion_record_path(HYBRID, "u");

        // Block journal unlink with a directory so delete_camera_store_unlocked fails.
        fs::remove_file(&journal).unwrap();
        fs::create_dir_all(journal.join("blocker")).unwrap();
        let err = HYBRID
            .delete_profile_with_guard("u", "Face Profile 1", || Ok(()))
            .expect_err("journal removal failure must fail deletion");
        assert!(err.to_string().contains("remove"), "{err}");

        // The pending deletion marker MUST already be durably present BEFORE
        // secondary removal ran, and snapshot loads MUST fail closed while it exists.
        let recorded = read_pending_scoped_deletion(&marker)
            .unwrap()
            .expect("pending deletion marker must be written before secondary removal");
        assert!(recorded.enrollment);
        assert!(recorded.camera_store);
        assert_eq!(recorded.uid, Some(4100));
        assert!(primary.is_file(), "primary remains on disk");
        assert!(store.is_file(), "secondary remains on disk");

        for load_result in [
            HYBRID.load_snapshot("u").map(|_| ()),
            HYBRID.load_snapshot_read_only("u").map(|_| ()),
            HYBRID.load("u").map(|_| ()),
        ] {
            let load_err = load_result
                .expect_err("snapshot_in must refuse to load while pending deletion exists");
            assert!(load_err.to_string().contains("still pending"), "{load_err}");
        }

        // Clearing the journal blocker lets resume finish cleanly.
        fs::remove_dir_all(&journal).unwrap();
        let resumed = HYBRID
            .resume_pending_deletion_with_guard("u", Some("Face Profile 1"), || Ok(()))
            .unwrap()
            .expect("pending deletion should resume");
        assert!(resumed.enrollment);
        assert!(resumed.camera_store);
        assert!(!primary.exists());
        assert!(!store.exists());
        assert!(!marker.exists());

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_in_refuses_reassigned_uid_recovery_envelope_before_unlinking_anything() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("delete-uid-recovery-guard"));
        let (primary, store, _journal, _) = plant_account_state(&dir);
        let recovery = HYBRID.recovery_path("u");
        let mut envelope =
            crate::recovery::wrap(b"valid passphrase for recovery test", &[0x55; 32]).unwrap();
        envelope.uid = Some(4100);
        fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();

        // Username "u" is now reassigned to UID 4101 while primary & template key
        // are legacy unbound (uid: None) and recovery is bound to UID 4100.
        let _reassigned = crate::account::remember("u", 4101);
        let err = HYBRID
            .delete_with_guard("u", || Ok(()))
            .expect_err("reassigned UID must not delete prior UID's recovery envelope");
        assert!(err.to_string().contains("4100"), "{err}");
        assert!(primary.is_file(), "primary must not be unlinked on refusal");
        assert!(store.is_file(), "secondary must not be unlinked on refusal");
        assert!(
            recovery.is_file(),
            "recovery must not be unlinked on refusal"
        );
        assert!(
            !scoped_deletion_record_path(HYBRID, "u").exists(),
            "pending marker must not be written on refusal"
        );

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_litert_uid_replacement_creates_missing_template_keys_dir_durably() {
        use std::os::unix::fs::PermissionsExt as _;

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let dir = PathBuf::from(crate::test_tmp_dir("litert-plaintext-replace"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let litert = EnrollmentStore::for_backend(irlume_common::backend::Backend::LiteRt);

        // First enrollment by UID 4100 on no-TPM LiteRT: creates primary dir only,
        // NOT litert-v1/template-keys/.
        {
            let _orig = crate::account::remember("u", 4100);
            let mut enr = sample();
            enr.user = "u".into();
            enr.uid = Some(4100);
            for scan in &mut enr.profiles[0].scans {
                scan.embed_space = Some("embed:litert-fixture".into());
            }
            litert.save(&enr).unwrap();
        }
        assert!(
            !litert.key_dir().exists(),
            "plaintext LiteRT save should not pre-create litert-v1/template-keys"
        );

        // UID 4101 replaces UID 4100's enrollment on no-TPM LiteRT.
        {
            let _next = crate::account::remember("u", 4101);
            let mut enr = sample();
            enr.user = "u".into();
            enr.uid = Some(4101);
            for scan in &mut enr.profiles[0].scans {
                scan.embed_space = Some("embed:litert-fixture".into());
            }
            litert
                .save(&enr)
                .expect("plaintext LiteRT UID replacement must create key_dir instead of ENOENT");
            let loaded = litert.load("u").unwrap().expect("replacement must load");
            assert_eq!(loaded.uid, Some(4101));
        }
        assert!(litert.key_dir().is_dir());
        assert_eq!(
            fs::metadata(litert.key_dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );

        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_load_bounded_returns_contended_while_lock_is_held_and_loads_after_release() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let dir = PathBuf::from(crate::test_tmp_dir("bounded-load-lock"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", dir.join("template-keys"));

        let mut enr = sample();
        enr.user = "u".into();
        HYBRID.save(&enr).unwrap();

        let held = template_key::UserStateLock::acquire_raw("u").unwrap();
        let started = std::time::Instant::now();
        let outcome = HYBRID
            .try_load_bounded("u", std::time::Duration::from_millis(80))
            .unwrap();
        assert!(matches!(outcome, template_key::BoundedOutcome::Contended));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        drop(held);

        let loaded = HYBRID
            .try_load_bounded("u", std::time::Duration::from_millis(200))
            .unwrap();
        assert!(matches!(
            loaded,
            template_key::BoundedOutcome::Completed(Some(ref e)) if e.user == "u"
        ));

        std::env::remove_var("IRLUME_STATE_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_snapshot_bounded_and_read_only_bounded_respect_timeout_and_cancel() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let dir = PathBuf::from(crate::test_tmp_dir("bounded-snapshot-lock"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let key_dir = dir.join("template-keys");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &key_dir);

        // Read-only bounded load must fail without creating `.locks` or a lock file.
        let missing_err = HYBRID
            .load_snapshot_read_only_bounded("u", std::time::Duration::from_millis(50), || false)
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(missing_err, irlume_common::Error::Io(_)),
            "{missing_err}"
        );
        assert!(
            !key_dir.join(".locks").exists(),
            "load_snapshot_read_only_bounded must not create .locks directory or lock file"
        );

        let mut enr = sample();
        enr.user = "u".into();
        HYBRID.save(&enr).unwrap();

        let held = template_key::UserStateLock::acquire_raw("u").unwrap();

        let started = std::time::Instant::now();
        let err = HYBRID
            .load_snapshot_bounded("u", std::time::Duration::from_millis(60), || false)
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(err, irlume_common::Error::DeadlineExpired),
            "{err}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        let started = std::time::Instant::now();
        let err = HYBRID
            .load_snapshot_read_only_bounded("u", std::time::Duration::from_millis(60), || false)
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(err, irlume_common::Error::DeadlineExpired),
            "{err}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        for read_only in [false, true] {
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cancel_bg = std::sync::Arc::clone(&cancel);
            let trigger = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(40));
                cancel_bg.store(true, std::sync::atomic::Ordering::Release);
            });
            let started = std::time::Instant::now();
            let err = if read_only {
                HYBRID
                    .load_snapshot_read_only_bounded("u", std::time::Duration::MAX, || {
                        cancel.load(std::sync::atomic::Ordering::Acquire)
                    })
                    .map(|_| ())
                    .unwrap_err()
            } else {
                HYBRID
                    .load_snapshot_bounded("u", std::time::Duration::MAX, || {
                        cancel.load(std::sync::atomic::Ordering::Acquire)
                    })
                    .map(|_| ())
                    .unwrap_err()
            };
            trigger.join().unwrap();
            assert!(
                matches!(err, irlume_common::Error::Preempted(_)),
                "read_only={read_only}: {err}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "read_only={read_only}: cancel must stop lock polling promptly"
            );
        }

        drop(held);

        let snap = HYBRID
            .load_snapshot_bounded("u", std::time::Duration::from_millis(200), || false)
            .unwrap()
            .expect("snapshot loads once lock releases");
        assert_eq!(snap.enrollment.user, "u");

        let ro_snap = HYBRID
            .load_snapshot_read_only_bounded("u", std::time::Duration::from_millis(200), || false)
            .unwrap()
            .expect("read-only snapshot loads once lock releases");
        assert_eq!(ro_snap.enrollment.user, "u");

        std::env::remove_var("IRLUME_STATE_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_scoped_deletion_blocks_template_key_move_and_secondary_commit_and_non_object_json_rejected(
    ) {
        use std::os::unix::fs::PermissionsExt as _;
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let dir = PathBuf::from(crate::test_tmp_dir("pending-del-consistency"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", dir.join("template-keys"));

        // 1. Non-object valid JSON (e.g. `null`, `[]`, `123`) on primary
        //    enrollment must be rejected by validate_artifact_uid_for_delete.
        let mut account = Account::new("u");
        let primary = HYBRID.primary_path("u");
        fs::create_dir_all(primary.parent().unwrap()).unwrap();
        for bad in [&b"null"[..], b"[]", b"123", b"\"str\""] {
            fs::write(&primary, bad).unwrap();
            let err = validate_artifact_uid_for_delete(
                &primary,
                RECOVERY_PRIMARY_MAX_BYTES,
                Record::Enrollment,
                &mut account,
            )
            .expect_err("non-object JSON enrollment must be rejected");
            assert!(err.to_string().contains("expected JSON object"), "{err}");
        }
        fs::remove_dir_all(&dir).unwrap();

        // 2. Plant a pending scoped deletion marker + dummy template key +
        //    secondary intent journal; verify move_template_key,
        //    try_move_template_key_bounded, commit::prepare_in, and
        //    commit::resolve_in all fail closed.
        let marker = scoped_deletion_record_path(HYBRID, "u");
        write_pending_scoped_deletion(
            &marker,
            &PendingScopedDeletion {
                enrollment: true,
                camera_store: true,
                profile: None,
                uid: None,
                user: Some("u".into()),
            },
        )
        .unwrap();
        assert_eq!(
            fs::metadata(marker.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let key_path = HYBRID.key_path("u");
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        fs::write(&key_path, b"{}").unwrap();
        let err = HYBRID
            .move_template_key("u")
            .expect_err("move_template_key must refuse during pending deletion");
        assert!(err.to_string().contains("still pending"), "{err}");
        let err = HYBRID
            .try_move_template_key_bounded("u", std::time::Duration::from_millis(100))
            .expect_err("try_move_template_key_bounded must refuse during pending deletion");
        assert!(err.to_string().contains("still pending"), "{err}");

        let secondary_path = HYBRID.secondary_path("u");
        fs::create_dir_all(secondary_path.parent().unwrap()).unwrap();
        let intent_path = crate::multi_camera::commit::intent_path_for(&secondary_path);
        fs::write(&intent_path, b"{}").unwrap();
        let err = crate::multi_camera::commit::resolve_in(HYBRID, "u")
            .expect_err("commit::resolve_in must refuse during pending deletion");
        assert!(err.to_string().contains("still pending"), "{err}");

        let digest = "0".repeat(64);
        let store = crate::multi_camera::SecondaryStore {
            format_version: crate::multi_camera::SECONDARY_STORE_VERSION,
            owner: "u".into(),
            generation: 1,
            primary_snapshot_sha256: digest.clone(),
            groups: Vec::new(),
        };
        let err = crate::multi_camera::commit::prepare_in(HYBRID, &secondary_path, &store, &digest)
            .err()
            .expect("commit::prepare_in must refuse during pending deletion");
        assert!(err.to_string().contains("still pending"), "{err}");

        std::env::remove_var("IRLUME_STATE_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_deletion_bounds_marker_size_orders_stage_cleanup_and_syncs_empty_retry() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let dir = PathBuf::from(crate::test_tmp_dir("pending-del-hardening"));
        let _ = fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", dir.join("template-keys"));

        // 1. Oversized profile name must fail before writing a marker or touching files.
        let mut enr = sample();
        enr.user = "u".into();
        HYBRID.save(&enr).unwrap();
        let huge_profile = "p".repeat(MAX_PENDING_DELETION_BYTES as usize + 128);
        let err = HYBRID
            .delete_profile_with_guard("u", &huge_profile, || Ok(()))
            .expect_err("oversized profile marker must be rejected before deletion");
        assert!(
            matches!(err, irlume_common::Error::Policy(_)),
            "expected Policy error, got: {err:?}"
        );
        assert!(HYBRID.primary_path("u").is_file());
        assert!(!scoped_deletion_record_path(HYBRID, "u").exists());

        // 2. Corrupt staging file must fail finish_delete_unlocked BEFORE unlinking
        //    the pending deletion marker so retry remains resumable.
        let marker = scoped_deletion_record_path(HYBRID, "u");
        let corrupt_stage = marker.parent().unwrap().join(".u.deleting.tmp.999999.1");
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&corrupt_stage, b"{not valid json").unwrap();
        let err = HYBRID
            .delete_with_guard("u", || Ok(()))
            .expect_err("corrupt staging file must fail deletion");
        assert!(err.to_string().contains("parse pending deletion"), "{err}");
        assert!(
            marker.is_file(),
            "marker must remain on disk when staging cleanup fails"
        );
        fs::remove_file(&corrupt_stage).unwrap();
        HYBRID
            .delete_with_guard("u", || Ok(()))
            .expect("retry succeeds once corrupt staging file is cleared");
        assert!(!marker.exists());

        // 3. Empty-retry branch must still sync marker_dir and propagate sync errors.
        let marker_dir = marker.parent().unwrap().to_path_buf();
        let mut synced = false;
        let err = delete_in(
            HYBRID,
            "u",
            None,
            &mut |p| {
                if p == marker_dir {
                    synced = true;
                    return Err(std::io::Error::other("simulated marker dir sync failure"));
                }
                Ok(())
            },
            || Ok(()),
        )
        .expect_err("empty retry must propagate marker_dir sync error");
        assert!(synced, "empty retry must invoke sync_dir on marker_dir");
        assert!(
            err.to_string()
                .contains("simulated marker dir sync failure"),
            "{err}"
        );

        // 4. Streaming UID probe validates valid/null/missing/invalid/duplicate UIDs.
        let probe_file = dir.join("uid-probe.json");
        let mut account = Account::new("u");
        let _bound = crate::account::remember("u", 4242);
        for ok_json in [
            &b"{}"[..],
            br#"{"uid":null,"profiles":[{"scans":[1,2,3]}]}"#,
            br#"{"profiles":[{"scans":[1.0,2.0]}],"uid":4242}"#,
        ] {
            fs::write(&probe_file, ok_json).unwrap();
            validate_artifact_uid_for_delete(
                &probe_file,
                RECOVERY_PRIMARY_MAX_BYTES,
                Record::Enrollment,
                &mut account,
            )
            .expect("valid or unbound enrollment JSON must pass");
        }
        for bad_uid_json in [
            &br#"{"uid":"4242"}"#[..],
            br#"{"uid":-1}"#,
            br#"{"uid":4294967296}"#,
            br#"{"uid":[4242]}"#,
            br#"{"uid":{"nested":4242}}"#,
            br#"{"uid":4242,"uid":4242}"#,
            br#"{"uid":4242,"uid":null}"#,
        ] {
            fs::write(&probe_file, bad_uid_json).unwrap();
            let err = validate_artifact_uid_for_delete(
                &probe_file,
                RECOVERY_PRIMARY_MAX_BYTES,
                Record::Enrollment,
                &mut account,
            )
            .expect_err("malformed or duplicate uid field must be rejected");
            assert!(err.to_string().contains("invalid uid field"), "{err}");
        }
        // Foreign UID must still be refused.
        fs::write(&probe_file, br#"{"uid":9999,"templates":[1,2,3]}"#).unwrap();
        let err = validate_artifact_uid_for_delete(
            &probe_file,
            RECOVERY_PRIMARY_MAX_BYTES,
            Record::Enrollment,
            &mut account,
        )
        .expect_err("foreign uid must be refused");
        assert!(err.to_string().contains("9999"), "{err}");
        // Non-object JSON on Recovery remains tolerated as unbound.
        fs::write(&probe_file, b"[1,2,3]").unwrap();
        validate_artifact_uid_for_delete(
            &probe_file,
            crate::recovery::MAX_RECOVERY_FILE_BYTES,
            Record::Recovery,
            &mut account,
        )
        .expect("non-object JSON on Recovery must be treated as unbound");

        std::env::remove_var("IRLUME_STATE_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn face_profile_with_ir_calibs_v2_downgrades_cleanly_to_legacy_v021_parser() {
        #[derive(Debug, Deserialize)]
        struct LegacyFaceProfileV021 {
            name: String,
            scans: Vec<FaceScan>,
            #[serde(default)]
            ir_calib: Option<crate::calib::IrCalibration>,
            #[serde(default)]
            ir_calibs: std::collections::BTreeMap<String, crate::calib::IrCalibration>,
        }

        let geo = crate::calib::IsometricCalibration::GeodesicTransportV1 {
            u1: vec![1.0, 0.0, 0.0, 0.0],
            u2: vec![0.0, 1.0, 0.0, 0.0],
            cos_theta: 1.0,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: 4,
        };
        let proc = crate::calib::IsometricCalibration::ProcrustesSubspaceV1 {
            dim: 4,
            rank: 2,
            q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            delta: vec![0.0, 0.0, 0.0, 0.0],
            lambda: 0.5,
            max_angle_rad: 0.5,
            fitted_pairs: 8,
        };

        let mut profile = FaceProfile {
            name: "p".into(),
            scans: vec![scan_in_space("tagged", 4, Some("raw"))],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };

        // Empty ir_calibs_v2 must omit the key completely for byte-for-byte legacy parity.
        let empty_json = serde_json::to_string(&profile).unwrap();
        assert!(!empty_json.contains("\"ir_calibs_v2\""));
        let empty_val = serde_json::to_value(&profile).unwrap();
        assert!(empty_val.get("ir_calibs_v2").is_none());

        // Populated with both IsometricCalibration variants; legacy slots remain empty.
        profile.set_calib_v2_for(LEGACY_RECOGNIZER_SPACE, Some(geo.clone()));
        profile.set_calib_v2_for("embed:other", Some(proc.clone()));
        assert!(profile.ir_calib.is_none());
        assert!(profile.ir_calibs.is_empty());

        let populated_json = serde_json::to_string(&profile).unwrap();
        let legacy: LegacyFaceProfileV021 =
            serde_json::from_str(&populated_json).expect("v0.21 parser must ignore ir_calibs_v2");
        assert_eq!(legacy.name, "p");
        assert_eq!(legacy.scans.len(), 1);
        assert_eq!(legacy.scans[0].name, "tagged");
        assert!(legacy.ir_calib.is_none());
        assert!(legacy.ir_calibs.is_empty());

        // Round-trip in current parser preserves both variants.
        let roundtrip: FaceProfile = serde_json::from_str(&populated_json).unwrap();
        assert_eq!(roundtrip.calib_v2_for(LEGACY_RECOGNIZER_SPACE), Some(&geo));
        assert_eq!(roundtrip.calib_v2_for("embed:other"), Some(&proc));
    }

    #[test]
    fn calib_v2_for_enforces_adr0004_untagged_ir_withholding_and_per_recognizer_isolation() {
        let geo = crate::calib::IsometricCalibration::GeodesicTransportV1 {
            u1: vec![1.0, 0.0, 0.0, 0.0],
            u2: vec![0.0, 1.0, 0.0, 0.0],
            cos_theta: 1.0,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: 5,
        };
        let proc = crate::calib::IsometricCalibration::ProcrustesSubspaceV1 {
            dim: 4,
            rank: 2,
            q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            delta: vec![0.0, 0.0, 0.0, 0.0],
            lambda: 0.5,
            max_angle_rad: 0.5,
            fitted_pairs: 9,
        };

        let mut p = FaceProfile {
            name: "p".into(),
            scans: vec![scan_in_space("legacy", 4, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };

        // 1. Untagged IR scan in LEGACY_RECOGNIZER_SPACE withholds calib_v2_for(LEGACY_RECOGNIZER_SPACE),
        //    while calib_v2_for("embed:other") still returns Some.
        p.set_calib_v2_for(LEGACY_RECOGNIZER_SPACE, Some(geo.clone()));
        p.set_calib_v2_for("embed:other", Some(proc.clone()));
        assert!(p.calib_v2_for(LEGACY_RECOGNIZER_SPACE).is_none());
        assert_eq!(p.calib_v2_for("embed:other"), Some(&proc));
        assert!(p.ir_calib.is_none());
        assert!(p.ir_calibs.is_empty());

        let before = serde_json::to_value(&p).unwrap();
        assert!(p.calib_v2_for(LEGACY_RECOGNIZER_SPACE).is_none());
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            before,
            "calib_v2_for read must preserve stored data"
        );

        // 2. Explicitly tagged IR scans return Some(&IsometricCalibration).
        p.scans[0].ir_space = Some("raw".into());
        assert_eq!(p.calib_v2_for(LEGACY_RECOGNIZER_SPACE), Some(&geo));
        assert_eq!(p.calib_v2_for("embed:other"), Some(&proc));

        // 3. set_calib_v2_for(space, None) removes only that recognizer's entry and does not
        //    mutate ir_calib/ir_calibs in PR 1A.
        let legacy_c = crate::calib::IrCalibration {
            m: vec![vec![1.0]],
            n_rows: vec![vec![1.0]],
            lambda: 0.1,
            fitted_pairs: 5,
        };
        p.set_calib_for(LEGACY_RECOGNIZER_SPACE, Some(legacy_c.clone()));
        p.set_calib_for("embed:other", Some(legacy_c));

        p.set_calib_v2_for("embed:other", None);
        assert!(p.calib_v2_for("embed:other").is_none());
        assert_eq!(p.calib_v2_for(LEGACY_RECOGNIZER_SPACE), Some(&geo));
        assert!(p.ir_calib.is_some());
        assert_eq!(p.ir_calibs.len(), 2);

        p.set_calib_v2_for(LEGACY_RECOGNIZER_SPACE, None);
        assert!(p.calib_v2_for(LEGACY_RECOGNIZER_SPACE).is_none());
        assert!(p.ir_calib.is_some());
        assert_eq!(p.ir_calibs.len(), 2);
    }
}
