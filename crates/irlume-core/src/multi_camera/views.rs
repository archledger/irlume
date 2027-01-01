// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Camera-scoped enrollment views (ADR-0024 Phase 1, §3): validated
//! per-(profile, camera group) candidate sets and derived state, so no
//! scoring or calibration consumer ever handles unfiltered enrollment data.
//!
//! Composition is the only way authentication-relevant code obtains
//! candidates: [`CameraScopedViews::compose`] takes the primary enrollment WITH its exact
//! bytes and an optional secondary store, checks the activation binding,
//! and returns one view per camera group. An INACTIVE secondary store
//! contributes NOTHING while the primary's own view remains valid
//! (§1.2: the independently valid primary stays usable).
//!
//! The scoped derived-state functions mirror the existing pooled
//! implementations exactly - same arithmetic, narrowed inputs - so scoping
//! is a pure restriction and cannot change behavior for the primary
//! group's existing single-camera results.

use super::{Activation, GroupPair, SecondaryStore};
use crate::storage::{
    recognizer_space_matches, Enrollment, FaceProfile, FaceScan, IR_RAW_SPACE,
    LEGACY_RECOGNIZER_SPACE,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The camera scope a view is bound to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum GroupScope {
    /// The legacy primary store in its entirety: one validated camera
    /// scope by construction (ADR-0024 §2).
    Primary,
    /// One secondary group, identified by its immutable id.
    Secondary(String),
}

/// One profile's candidate scans on one camera group, plus the scoped
/// derived state computed ONLY from those scans.
#[derive(Clone, Debug)]
pub struct ScopedProfileView {
    pub profile: String,
    pub scans: Vec<FaceScan>,
    /// This group's own per-recognizer IR calibrations (primary view: the
    /// primary profile's map; secondary view: the group's map). Carried so
    /// the matching bridge can hand the engine calibrated IR without any
    /// cross-group borrowing.
    pub ir_calibs: BTreeMap<String, crate::calib::IrCalibration>,
    /// Per-recognizer isometric `SO(d)` IR-to-RGB calibrations (primary view:
    /// the primary profile's map; secondary view: derived in memory from this
    /// group's raw-tagged scans without altering `SecondaryProfileScans`).
    pub ir_calibs_v2: BTreeMap<String, crate::calib::IsometricCalibration>,
}

/// Derives per-recognizer isometric `SO(d)` calibrations in memory from a
/// profile's scoped scans (ADR-0004).
///
/// Enforces the ADR-0004 untagged-IR provenance guard per recognizer space:
/// if any scan matching `space` has `ir.is_some()` and `ir_space.is_none()`,
/// calibration for `space` is withheld. Otherwise, paired scans tagged with
/// [`IR_RAW_SPACE`] whose IR and RGB vectors share a non-zero width (matching
/// the first valid pair's width) are passed to [`crate::calib::fit_isometric`].
#[must_use]
pub fn derive_isometric_calibs(
    scans: &[FaceScan],
) -> BTreeMap<String, crate::calib::IsometricCalibration> {
    let spaces: BTreeSet<&str> = scans
        .iter()
        .map(|s| s.embed_space.as_deref().unwrap_or(LEGACY_RECOGNIZER_SPACE))
        .collect();
    let mut out = BTreeMap::new();
    for space in spaces {
        let has_untagged = scans.iter().any(|s| {
            s.ir.is_some()
                && s.ir_space.is_none()
                && recognizer_space_matches(s.embed_space.as_deref(), space)
        });
        if has_untagged {
            continue;
        }
        let mut expected_dim: Option<usize> = None;
        let mut ir_rows = Vec::new();
        let mut rgb_rows = Vec::new();
        for s in scans {
            if !recognizer_space_matches(s.embed_space.as_deref(), space)
                || s.ir_space.as_deref() != Some(IR_RAW_SPACE)
            {
                continue;
            }
            let Some(ir) = &s.ir else {
                continue;
            };
            if ir.is_empty() || ir.len() != s.rgb.len() {
                continue;
            }
            let dim = match expected_dim {
                Some(d) => d,
                None => {
                    expected_dim = Some(ir.len());
                    ir.len()
                }
            };
            if ir.len() != dim {
                continue;
            }
            ir_rows.push(ir.clone());
            rgb_rows.push(s.rgb.clone());
        }
        if let Some(cal) = crate::calib::fit_isometric(&ir_rows, &rgb_rows) {
            out.insert(space.to_owned(), cal);
        }
    }
    out
}

impl ScopedProfileView {
    /// Pitch neutral from THIS group's scans only (same median arithmetic
    /// as the pooled `Enrollment::pitch_neutral`: pitches > 0.0, at least
    /// two, upper-middle median).
    #[must_use]
    pub fn pitch_neutral(&self) -> Option<f32> {
        let mut v: Vec<f32> = self
            .scans
            .iter()
            .map(|s| s.pitch)
            .filter(|&p| p > 0.0)
            .collect();
        if v.len() < 2 {
            return None;
        }
        v.sort_by(f32::total_cmp);
        Some(v[v.len() / 2])
    }

    /// Personalized IR ratio floor from THIS group's applicable scans only
    /// (same 75%-of-minimum arithmetic as the pooled
    /// `Enrollment::ir_center_edge_ratio_floor`: scans with IR and a
    /// positive ratio, at least two).
    #[must_use]
    pub fn ir_ratio_floor(&self) -> Option<f32> {
        let ratios: Vec<f32> = self
            .scans
            .iter()
            .filter(|s| s.ir.is_some() && s.ir_center_edge_ratio > 0.0)
            .map(|s| s.ir_center_edge_ratio)
            .collect();
        if ratios.len() < 2 {
            return None;
        }
        let min = ratios.iter().copied().fold(f32::INFINITY, f32::min);
        Some(min * 0.75)
    }

    /// Scans whose RGB embedding is usable by a recognizer in `space`
    /// (the existing selection rule, narrowed to this group).
    pub fn rgb_candidates<'a>(&'a self, space: &'a str) -> impl Iterator<Item = &'a FaceScan> {
        self.scans.iter().filter(move |scan| {
            scan.embed_space
                .as_deref()
                .unwrap_or(crate::storage::LEGACY_RECOGNIZER_SPACE)
                == space
        })
    }

    /// Scans with a compatible IR embedding in (`space`, `dim`), the
    /// existing selection rule narrowed to this group.
    pub fn ir_candidates<'a>(
        &'a self,
        space: &'a str,
        dim: usize,
    ) -> impl Iterator<Item = &'a FaceScan> {
        self.scans.iter().filter(move |scan| {
            scan.ir_space.as_deref() == Some(space)
                && scan.ir.as_ref().is_some_and(|ir| ir.len() == dim)
        })
    }

    /// Readiness predicates, kept DISTINCT (ADR-0024 §3): the capture
    /// target, the calibration-fit minimum, and authentication readiness
    /// answer different questions and are never derived from one another.
    /// The RGB and IR pipelines are named separately: the recognizer's
    /// embedding space and the IR adapter space are different spaces.
    #[must_use]
    pub fn readiness(&self, embed_space: &str, ir_space: &str, ir_dim: usize) -> GroupReadiness {
        let rgb = self.rgb_candidates(embed_space).count();
        let ir_pairs = if ir_dim == 0 {
            0
        } else {
            self.rgb_candidates(embed_space)
                .filter(|scan| {
                    scan.rgb.len() == ir_dim
                        && scan.ir_space.as_deref() == Some(ir_space)
                        && scan.ir.as_ref().is_some_and(|ir| ir.len() == ir_dim)
                })
                .count()
        };
        GroupReadiness {
            scan_count: self.scans.len(),
            capture_target_met: self.scans.len() >= crate::storage::DEFAULT_ENROLL_SCANS,
            calibration_fittable: ir_pairs >= crate::calib::MIN_FIT_PAIRS,
            compatible_rgb_candidates: rgb,
            compatible_ir_pairs: ir_pairs,
        }
    }
}

/// Readiness facts for one (profile, group, pipeline). Fields are raw
/// observations; POLICY on top of them belongs to the existing modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupReadiness {
    /// Total retained scans in this profile-group.
    pub scan_count: usize,
    /// Whether the add-camera capture target (DEFAULT_ENROLL_SCANS) was met.
    pub capture_target_met: bool,
    /// Whether enough compatible IR pairs exist to ATTEMPT calibration
    /// fitting (MIN_FIT_PAIRS). Distinct from authentication eligibility.
    pub calibration_fittable: bool,
    /// RGB candidates in the recognizer space.
    pub compatible_rgb_candidates: usize,
    /// IR pairs compatible with (space, dim).
    pub compatible_ir_pairs: usize,
}

/// One camera group's complete view: its scope, per-profile views, and the
/// activation context that produced them.
#[derive(Clone, Debug)]
pub struct CameraGroupView {
    pub scope: GroupScope,
    /// The complete role-labelled pair this group authorizes (the primary
    /// view carries the legacy binding, restated as a pair).
    pub pair: GroupPair,
    pub profiles: Vec<ScopedProfileView>,
    /// This camera group's own IR-to-RGB affine registration, strictly scoped
    /// to this physical camera pair (ADR-0024).
    pub ir_to_rgb_registration: Option<crate::calib::IrToRgbRegistration>,
}

impl CameraGroupView {
    /// The engine-facing bridge: ONE group's view as a scoped `Enrollment`
    /// whose pooled accessors then compute over exactly this group's data
    /// (the engine's own arithmetic, narrowed inputs - so primary results
    /// are unchanged and secondary results are the scoped arithmetic by
    /// construction). The camera binding is the group's complete pair, so
    /// the engine's anti-swap check verifies the group pair. Secondary
    /// calibrations ride in `ir_calibs`; the legacy single slot stays
    /// `None` because this enrollment is never shown to a legacy reader.
    ///
    /// Primary-path attempts do NOT use this bridge: they consume the real
    /// enrollment unchanged. Only a pinned secondary group substitutes the
    /// bridge (ADR-0024 §3: the view is the only door).
    #[must_use]
    pub fn matching_enrollment(&self, user: &str) -> Enrollment {
        Enrollment {
            user: user.to_owned(),
            profiles: self
                .profiles
                .iter()
                .map(|view| FaceProfile {
                    name: view.profile.clone(),
                    scans: view.scans.clone(),
                    ir_calib: None,
                    ir_calibs: view.ir_calibs.clone(),
                    ir_calibs_v2: view.ir_calibs_v2.clone(),
                })
                .collect(),
            camera_binding: Some(self.pair.clone()),
            ir_to_rgb_registration: self.ir_to_rgb_registration.clone(),
            ..Enrollment::default()
        }
    }
}

/// Why composition refused to produce views. Composition never guesses
/// (§1.2): an invalid secondary store is reported, and the caller decides
/// whether to proceed with primary-only views.
#[derive(Debug, PartialEq, Eq)]
pub enum ComposeError {
    /// The secondary store failed validation or loading; the diagnostic
    /// kind travels with it.
    SecondaryStore(String),
}

impl std::fmt::Display for ComposeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComposeError::SecondaryStore(detail) => {
                write!(f, "secondary store unusable: {detail}")
            }
        }
    }
}

impl std::error::Error for ComposeError {}

/// The composed, camera-scoped view of one account's enrollment.
///
/// Authentication-relevant consumers use [`Self::group_views`] and never
/// the raw stores; that is the structural guarantee ADR-0024 §3 requires
/// ("diagnostic accessors that expose unfiltered data are not available as
/// authentication inputs").
#[derive(Clone, Debug)]
pub struct CameraScopedViews {
    groups: Vec<CameraGroupView>,
    secondary_active: bool,
}

impl CameraScopedViews {
    /// Composes the views. The primary's exact bytes are REQUIRED: the
    /// activation check compares the digest of the bytes actually read, not
    /// a digest stored elsewhere.
    ///
    /// # Errors
    ///
    /// Returns [`ComposeError::SecondaryStore`] when the secondary store
    /// fails its own validation (the caller may compose again without it).
    pub fn compose(
        primary: &Enrollment,
        primary_bytes: &[u8],
        secondary: Option<&SecondaryStore>,
    ) -> Result<Self, ComposeError> {
        if let Some(store) = secondary {
            store
                .validate()
                .map_err(|error| ComposeError::SecondaryStore(error.to_string()))?;
        }
        let mut groups = vec![CameraGroupView {
            scope: GroupScope::Primary,
            pair: primary.camera_binding.clone().unwrap_or_default(),
            profiles: primary
                .profiles
                .iter()
                .map(|profile| ScopedProfileView {
                    profile: profile.name.clone(),
                    scans: profile.scans.clone(),
                    ir_calibs: profile.ir_calibs.clone(),
                    ir_calibs_v2: profile.ir_calibs_v2.clone(),
                })
                .collect(),
            ir_to_rgb_registration: primary.ir_to_rgb_registration.clone(),
        }];
        let mut secondary_active = false;
        if let Some(store) = secondary {
            if matches!(
                store.activation_against(Some(primary_bytes)),
                Activation::Active
            ) {
                secondary_active = true;
                for group in &store.groups {
                    groups.push(CameraGroupView {
                        scope: GroupScope::Secondary(group.id.as_str().to_owned()),
                        pair: group.pair.clone(),
                        profiles: group
                            .profiles
                            .iter()
                            .map(|scans| ScopedProfileView {
                                profile: scans.profile.clone(),
                                scans: scans.scans.clone(),
                                ir_calibs: scans.ir_calibs.clone(),
                                ir_calibs_v2: derive_isometric_calibs(&scans.scans),
                            })
                            .collect(),
                        ir_to_rgb_registration: group.ir_to_rgb_registration.clone(),
                    });
                }
            }
        }
        Ok(Self {
            groups,
            secondary_active,
        })
    }

    /// All group views, primary first.
    #[must_use]
    pub fn group_views(&self) -> &[CameraGroupView] {
        &self.groups
    }

    /// Whether any secondary data contributed views (activation held).
    #[must_use]
    pub fn secondary_active(&self) -> bool {
        self.secondary_active
    }

    /// The view for one secondary group id, if it is active.
    #[must_use]
    pub fn secondary_view(&self, id: &str) -> Option<&CameraGroupView> {
        self.groups.iter().find(|group| match &group.scope {
            GroupScope::Secondary(scope_id) => scope_id == id,
            GroupScope::Primary => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multi_camera::{CameraGroupId, GroupPair, SecondaryGroup, SecondaryProfileScans};
    use crate::storage::{Enrollment, FaceProfile, FaceScan};

    fn scan(pitch: f32, ratio: f32, with_ir: bool) -> FaceScan {
        FaceScan {
            name: "s".into(),
            rgb: vec![0.5; 4],
            ir: with_ir.then(|| vec![0.25; 4]),
            ir_space: with_ir.then(|| "adapter:test".into()),
            embed_space: Some("embed:test".into()),
            ir_center_edge_ratio: ratio,
            ir_brightness: 1.0,
            pitch,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    fn primary() -> (Enrollment, Vec<u8>) {
        let enrollment = Enrollment {
            user: "alice".into(),
            profiles: vec![FaceProfile {
                name: "main".into(),
                scans: vec![
                    scan(0.10, 2.0, true),
                    scan(0.12, 2.2, true),
                    scan(0.14, 2.4, true),
                ],
                ir_calib: None,
                ir_calibs: Default::default(),
                ir_calibs_v2: Default::default(),
            }],
            ..Enrollment::default()
        };
        let bytes = serde_json::to_vec(&enrollment).expect("serialize primary");
        (enrollment, bytes)
    }

    fn secondary_for(primary_bytes: &[u8]) -> SecondaryStore {
        SecondaryStore {
            format_version: crate::multi_camera::SECONDARY_STORE_VERSION,
            owner: "alice".into(),
            generation: 1,
            primary_snapshot_sha256: irlume_common::sha256_hex(primary_bytes),
            groups: vec![SecondaryGroup {
                id: CameraGroupId::new("desk".into()).unwrap(),
                pair: GroupPair::Ordinary {
                    rgb: Some("3443:c803".into()),
                    ir: Some("3443:c803".into()),
                },
                profiles: vec![SecondaryProfileScans {
                    ir_calibs: Default::default(),
                    profile: "main".into(),
                    scans: vec![
                        scan(0.50, 1.2, true),
                        scan(0.52, 1.3, true),
                        scan(0.54, 1.4, true),
                    ],
                }],
                ir_to_rgb_registration: None,
            }],
            last_consumed_authorization_id: None,
        }
    }

    #[test]
    fn primary_view_is_alone_without_a_secondary_store() {
        let (enrollment, bytes) = primary();
        let views = CameraScopedViews::compose(&enrollment, &bytes, None).expect("compose");
        assert!(!views.secondary_active());
        assert_eq!(views.group_views().len(), 1);
        assert_eq!(views.group_views()[0].scope, GroupScope::Primary);
        let view = &views.group_views()[0].profiles[0];
        assert_eq!(view.scans.len(), 3);
        assert!((view.pitch_neutral().unwrap() - 0.12).abs() < f32::EPSILON);
        assert!((view.ir_ratio_floor().unwrap() - 1.5).abs() < f32::EPSILON);
    }

    #[test]
    fn an_active_secondary_contributes_only_its_own_group() {
        let (enrollment, bytes) = primary();
        let secondary = secondary_for(&bytes);
        let views =
            CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary)).expect("compose");
        assert!(views.secondary_active());
        assert_eq!(views.group_views().len(), 2);
        let desk = views.secondary_view("desk").expect("desk view");
        let view = &desk.profiles[0];
        // Scoped derived state comes ONLY from the desk scans: pitch ~0.52
        // (not the primary's 0.12) and the ratio floor from the desk's
        // ratios (1.2 * 0.75 = 0.9, not the primary's 1.5).
        assert!((view.pitch_neutral().unwrap() - 0.52).abs() < f32::EPSILON);
        assert!((view.ir_ratio_floor().unwrap() - 0.9).abs() < f32::EPSILON);
        // Foreign-group data cannot influence the primary's view.
        let primary_view = &views.group_views()[0].profiles[0];
        assert!((primary_view.pitch_neutral().unwrap() - 0.12).abs() < f32::EPSILON);
        assert!((primary_view.ir_ratio_floor().unwrap() - 1.5).abs() < f32::EPSILON);
    }

    #[test]
    fn a_changed_primary_deactivates_secondary_data_but_keeps_the_primary() {
        let (enrollment, bytes) = primary();
        let secondary = secondary_for(&bytes);
        let changed = b"different-primary-bytes";
        let views =
            CameraScopedViews::compose(&enrollment, changed, Some(&secondary)).expect("compose");
        assert!(!views.secondary_active());
        assert_eq!(views.group_views().len(), 1);
        assert!(views.secondary_view("desk").is_none());
        // The independently valid primary remains usable (§1.2).
        assert_eq!(views.group_views()[0].profiles[0].scans.len(), 3);
    }

    #[test]
    fn candidate_selection_scopes_by_group_and_pipeline() {
        let (enrollment, bytes) = primary();
        let secondary = secondary_for(&bytes);
        let views =
            CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary)).expect("compose");
        let desk = views.secondary_view("desk").expect("desk view");
        let view = &desk.profiles[0];
        assert_eq!(view.rgb_candidates("embed:test").count(), 3);
        assert_eq!(view.rgb_candidates("embed:other").count(), 0);
        assert_eq!(view.ir_candidates("adapter:test", 4).count(), 3);
        assert_eq!(view.ir_candidates("adapter:test", 8).count(), 0);
        assert_eq!(view.ir_candidates("raw", 4).count(), 0);
        // The primary's candidates are its own three scans only.
        let primary_view = &views.group_views()[0].profiles[0];
        assert_eq!(primary_view.rgb_candidates("embed:test").count(), 3);
    }

    #[test]
    fn readiness_predicates_stay_distinct() {
        let (enrollment, bytes) = primary();
        let views = CameraScopedViews::compose(&enrollment, &bytes, None).expect("compose");
        let view = &views.group_views()[0].profiles[0];
        let readiness = view.readiness("embed:test", "adapter:test", 4);
        // Three scans: below the ten-scan capture target, but enough IR
        // pairs to ATTEMPT fitting - the predicates are distinct facts.
        assert_eq!(readiness.scan_count, 3);
        assert!(!readiness.capture_target_met);
        assert!(readiness.calibration_fittable);
        assert_eq!(readiness.compatible_rgb_candidates, 3);
        assert_eq!(readiness.compatible_ir_pairs, 3);
    }

    #[test]
    fn readiness_scopes_compatible_ir_pairs_to_recognizer_and_both_widths() {
        let make_raw = |embed_space: Option<&str>, rgb_len: usize, ir_len: usize| FaceScan {
            name: "s".into(),
            rgb: vec![0.5; rgb_len],
            ir: Some(vec![0.25; ir_len]),
            ir_space: Some(crate::storage::IR_RAW_SPACE.into()),
            embed_space: embed_space.map(str::to_owned),
            ir_center_edge_ratio: 1.5,
            ir_brightness: 1.0,
            pitch: 0.1,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        };

        // 10 valid raw pairs for recognizer A: querying recognizer B must see 0
        // compatible IR pairs and calibration_fittable == false while keeping
        // the raw capture target independent.
        let mut view = ScopedProfileView {
            profile: "main".into(),
            scans: (0..crate::storage::DEFAULT_ENROLL_SCANS)
                .map(|_| make_raw(Some("embed:model-a"), 8, 8))
                .collect(),
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let r0 = view.readiness("embed:model-b", crate::storage::IR_RAW_SPACE, 8);
        assert_eq!(r0.scan_count, crate::storage::DEFAULT_ENROLL_SCANS);
        assert!(r0.capture_target_met);
        assert_eq!(r0.compatible_rgb_candidates, 0);
        assert_eq!(r0.compatible_ir_pairs, 0);
        assert!(!r0.calibration_fittable);

        // Incompatible RGB width for B must not count toward B's compatible IR pairs.
        view.scans.push(make_raw(Some("embed:model-b"), 4, 8));
        view.scans.push(make_raw(Some("embed:model-b"), 8, 4));
        let r_bad_width = view.readiness("embed:model-b", crate::storage::IR_RAW_SPACE, 8);
        assert_eq!(r_bad_width.compatible_rgb_candidates, 2);
        assert_eq!(r_bad_width.compatible_ir_pairs, 0);
        assert!(!r_bad_width.calibration_fittable);

        // Add 2 valid pairs for B -> 2 compatible pairs, still below MIN_FIT_PAIRS.
        view.scans.push(make_raw(Some("embed:model-b"), 8, 8));
        view.scans.push(make_raw(Some("embed:model-b"), 8, 8));
        let r2 = view.readiness("embed:model-b", crate::storage::IR_RAW_SPACE, 8);
        assert_eq!(r2.compatible_ir_pairs, 2);
        assert!(!r2.calibration_fittable);

        // Add a 3rd valid pair for B -> 3 compatible pairs, now fittable.
        view.scans.push(make_raw(Some("embed:model-b"), 8, 8));
        let r3 = view.readiness("embed:model-b", crate::storage::IR_RAW_SPACE, 8);
        assert_eq!(r3.compatible_ir_pairs, 3);
        assert!(r3.calibration_fittable);

        // Zero requested IR width never counts as a compatible pair, even for
        // degenerate zero-length vectors.
        view.scans.push(make_raw(Some("embed:model-b"), 0, 0));
        let r_zero = view.readiness("embed:model-b", crate::storage::IR_RAW_SPACE, 0);
        assert_eq!(r_zero.compatible_ir_pairs, 0);
        assert!(!r_zero.calibration_fittable);

        // Legacy recognizer mapping (`embed_space: None` maps to LEGACY_RECOGNIZER_SPACE).
        let legacy_view = ScopedProfileView {
            profile: "legacy".into(),
            scans: vec![
                make_raw(None, 8, 8),
                make_raw(None, 8, 8),
                make_raw(None, 8, 8),
                make_raw(None, 4, 8),
            ],
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        let legacy_hit = legacy_view.readiness(
            crate::storage::LEGACY_RECOGNIZER_SPACE,
            crate::storage::IR_RAW_SPACE,
            8,
        );
        assert_eq!(legacy_hit.compatible_rgb_candidates, 4);
        assert_eq!(legacy_hit.compatible_ir_pairs, 3);
        assert!(legacy_hit.calibration_fittable);
        let legacy_miss = legacy_view.readiness("embed:other", crate::storage::IR_RAW_SPACE, 8);
        assert_eq!(legacy_miss.compatible_rgb_candidates, 0);
        assert_eq!(legacy_miss.compatible_ir_pairs, 0);
        assert!(!legacy_miss.calibration_fittable);
    }

    #[test]
    fn matching_enrollment_bridges_one_group_into_a_scoped_enrollment() {
        let (enrollment, bytes) = primary();
        let mut secondary = secondary_for(&bytes);
        secondary.groups[0].profiles[0].ir_calibs.insert(
            "embed:test".into(),
            crate::calib::IrCalibration {
                m: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
                n_rows: vec![vec![0.0; 2], vec![0.0; 2]],
                lambda: 0.5,
                fitted_pairs: 3,
            },
        );
        let views =
            CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary)).expect("compose");
        let desk = views.secondary_view("desk").expect("desk view");
        let bridged = desk.matching_enrollment("alice");
        // Structure: exactly the desk group's pair, profile, scans, calibs.
        assert_eq!(bridged.user, "alice");
        assert_eq!(
            bridged.camera_binding,
            Some(crate::storage::CameraBinding::Ordinary {
                rgb: Some("3443:c803".into()),
                ir: Some("3443:c803".into())
            })
        );
        assert_eq!(bridged.profiles.len(), 1);
        assert_eq!(bridged.profiles[0].name, "main");
        assert_eq!(bridged.profiles[0].scans.len(), 3);
        assert_eq!(
            serde_json::to_vec(&bridged.profiles[0].ir_calibs).unwrap(),
            serde_json::to_vec(&secondary.groups[0].profiles[0].ir_calibs).unwrap()
        );
        // No legacy-slot mirror: old readers must never see group calibs.
        assert!(bridged.profiles[0].ir_calib.is_none());
        // The engine's own pooled accessors, narrowed to the group through
        // the bridge, reproduce the scoped derived state exactly.
        assert!((bridged.pitch_neutral().unwrap() - 0.52).abs() < f32::EPSILON);
        assert!((bridged.ir_center_edge_ratio_floor().unwrap() - 0.9).abs() < f32::EPSILON);
        assert_eq!(bridged.rgb_scans_in("embed:test").len(), 3);
        assert_eq!(bridged.ir_scans_for("adapter:test", 4).len(), 3);
    }

    #[test]
    fn an_invalid_secondary_store_refuses_composition_with_a_diagnostic() {
        let (enrollment, bytes) = primary();
        let mut secondary = secondary_for(&bytes);
        secondary.groups.push(secondary.groups[0].clone());
        let error = CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary))
            .expect_err("duplicate ids refuse");
        assert!(error.to_string().contains("duplicate group id"));
    }

    #[test]
    fn matching_enrollment_isolates_ir_to_rgb_registration_per_camera_group() {
        let primary_reg = crate::calib::IrToRgbRegistration {
            matrix: [1.0, 0.0, 0.05, 0.0, 1.0, -0.02],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let desk_reg = crate::calib::IrToRgbRegistration {
            matrix: [0.95, 0.01, -0.04, -0.01, 0.95, 0.03],
            point_pairs: 20,
            rms_error: 0.02,
        };

        let (mut enrollment, _) = primary();
        enrollment.ir_to_rgb_registration = Some(primary_reg.clone());
        let bytes = serde_json::to_vec(&enrollment).expect("serialize primary");

        let mut secondary = secondary_for(&bytes);
        secondary.groups[0].ir_to_rgb_registration = Some(desk_reg.clone());
        secondary.groups.push(SecondaryGroup {
            id: CameraGroupId::new("dock".into()).unwrap(),
            pair: GroupPair::Ordinary {
                rgb: Some("046d:085e".into()),
                ir: Some("046d:085e".into()),
            },
            profiles: vec![SecondaryProfileScans {
                ir_calibs: Default::default(),
                profile: "main".into(),
                scans: vec![scan(0.30, 1.6, true)],
            }],
            ir_to_rgb_registration: None,
        });

        let views =
            CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary)).expect("compose");

        // Primary view carries only the primary registration.
        assert_eq!(
            views.group_views()[0].ir_to_rgb_registration,
            Some(primary_reg.clone())
        );
        assert_eq!(
            views.group_views()[0]
                .matching_enrollment("alice")
                .ir_to_rgb_registration,
            Some(primary_reg)
        );

        // Desk secondary group carries only its own registration.
        let desk = views.secondary_view("desk").expect("desk view");
        assert_eq!(desk.ir_to_rgb_registration, Some(desk_reg.clone()));
        assert_eq!(
            desk.matching_enrollment("alice").ir_to_rgb_registration,
            Some(desk_reg)
        );

        // Dock secondary group without registration never borrows primary or desk.
        let dock = views.secondary_view("dock").expect("dock view");
        assert!(dock.ir_to_rgb_registration.is_none());
        assert!(dock
            .matching_enrollment("alice")
            .ir_to_rgb_registration
            .is_none());
    }

    fn raw_scan_8d(rgb: [f32; 8], ir: [f32; 8], embed_space: &str) -> FaceScan {
        FaceScan {
            name: "raw".into(),
            rgb: rgb.to_vec(),
            ir: Some(ir.to_vec()),
            ir_space: Some(crate::storage::IR_RAW_SPACE.into()),
            embed_space: Some(embed_space.into()),
            ir_center_edge_ratio: 1.5,
            ir_brightness: 1.0,
            pitch: 0.1,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
            generation: None,
        }
    }

    #[test]
    fn secondary_matching_enrollment_derives_ir_calibs_v2_in_memory_without_primary_borrowing() {
        let primary_cal = crate::calib::fit_isometric(
            &[
                vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ],
            &[
                vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ],
        )
        .expect("primary calib");
        let (mut enrollment, _) = primary();
        enrollment.profiles[0].set_calib_v2_for("embed:test", Some(primary_cal.clone()));
        let bytes = serde_json::to_vec(&enrollment).expect("serialize primary");

        let mut secondary = secondary_for(&bytes);
        secondary.groups[0].profiles[0].ir_calibs = Default::default();
        secondary.groups[0].profiles[0].scans = vec![
            raw_scan_8d(
                [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
            raw_scan_8d(
                [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [-0.6, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
            raw_scan_8d(
                [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.0, 0.0, 0.96, 0.28, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
        ];

        let views =
            CameraScopedViews::compose(&enrollment, &bytes, Some(&secondary)).expect("compose");
        let desk = views.secondary_view("desk").expect("desk view");
        let cal = desk.profiles[0]
            .ir_calibs_v2
            .get("embed:test")
            .expect("derived ir_calibs_v2");
        assert!(cal.is_valid(8));
        assert_eq!(cal.fitted_pairs(), 3);
        let bridged = desk.matching_enrollment("alice");
        assert_eq!(bridged.profiles[0].calib_v2_for("embed:test"), Some(cal));
        assert_ne!(cal, &primary_cal);

        let json = serde_json::to_string(&secondary).expect("serialize secondary");
        assert!(
            !json.contains("ir_calibs_v2"),
            "SecondaryStore must not persist ir_calibs_v2: {json}"
        );
    }

    #[test]
    fn secondary_derive_isometric_calibs_withholds_recognizer_with_untagged_ir() {
        let mut untagged = raw_scan_8d(
            [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            [0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            "embed:test",
        );
        untagged.ir_space = None;

        let scans = vec![
            untagged,
            raw_scan_8d(
                [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
            raw_scan_8d(
                [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [-0.6, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
            raw_scan_8d(
                [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.0, 0.0, 0.96, 0.28, 0.0, 0.0, 0.0, 0.0],
                "embed:test",
            ),
            raw_scan_8d(
                [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:other",
            ),
            raw_scan_8d(
                [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [-0.6, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "embed:other",
            ),
            raw_scan_8d(
                [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                [0.0, 0.0, 0.96, 0.28, 0.0, 0.0, 0.0, 0.0],
                "embed:other",
            ),
        ];

        let derived = derive_isometric_calibs(&scans);
        assert!(!derived.contains_key("embed:test"));
        let other = derived.get("embed:other").expect("embed:other derived");
        assert!(other.is_valid(8));
        assert_eq!(other.fitted_pairs(), 3);
    }
}
