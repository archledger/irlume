// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The identity arms that turn match scores into a grant, as pure
//! functions. Authentication calls them, and the tests' decision fingerprint
//! runs exactly this code on fixed synthetic inputs and pins the result, so a
//! change to a grant decision has to show up in review (ADR-0039 section 2).
//!
//! Gates (liveness, PAD, the per-user IR floor, scene routing) run before
//! these arms and stay in the engine: they decide whether an attempt may be
//! scored at all, not what a score means.

use super::rgb_primary_grant_admissible_q30;
use irlume_core::fusion::{self, Fusion};
use irlume_vision::align;
use subtle::{Choice, ConditionallySelectable};
#[cfg(test)]
pub(super) mod fingerprint;
#[cfg(test)]
mod thresholds;
#[cfg(test)]
mod witnesses;
#[cfg(test)]
use fingerprint::decision_fingerprint;

/// The identity arm whose comparison consumes the threshold.
#[derive(Clone, Copy, Debug)]
pub(super) enum ThresholdArm {
    Rgb { base: f32 },
    LitFallback { adapter: bool },
    LitCentroid { adapter: bool },
    LitCrossSpectralBest,
    LitCrossSpectralCentroid,
    DarkBest { adapter: bool },
    DarkCentroid { adapter: bool },
    DarkCrossSpectralBest,
    DarkCrossSpectralCentroid,
}

/// Compute the existing threshold without changing its expression order.
/// `count` is the compared template count for RGB/best-match arms and the
/// enrollment profile count for centroid arms.
pub(super) fn arm_threshold(arm: ThresholdArm, count: usize) -> f32 {
    match arm {
        ThresholdArm::Rgb { base } => irlume_core::scaled_threshold(base, count),
        ThresholdArm::LitFallback { adapter } | ThresholdArm::LitCentroid { adapter } => {
            let base = if adapter {
                irlume_core::IR_ADAPTED_MATCH_THRESHOLD
            } else {
                irlume_core::IR_MATCH_THRESHOLD
            };
            irlume_core::scaled_threshold(base, count) + irlume_core::IR_FALLBACK_MARGIN
        }
        ThresholdArm::LitCrossSpectralBest | ThresholdArm::LitCrossSpectralCentroid => {
            irlume_core::scaled_threshold(irlume_core::LIT_CROSS_SPECTRAL_BASE, count)
        }
        ThresholdArm::DarkBest { adapter } | ThresholdArm::DarkCentroid { adapter } => {
            let base = if adapter {
                irlume_core::IR_ADAPTED_MATCH_THRESHOLD
            } else {
                irlume_core::IR_DARK_MATCH_THRESHOLD
            };
            irlume_core::scaled_threshold(base, count)
        }
        ThresholdArm::DarkCrossSpectralBest | ThresholdArm::DarkCrossSpectralCentroid => {
            irlume_core::scaled_threshold(irlume_core::DARK_CROSS_SPECTRAL_BASE, count)
        }
    }
}

/// Q30-scored match candidate with its `f32` projection and winning profile.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Q30Candidate {
    pub(super) score: f32,
    pub(super) score_q30: i64,
    pub(super) who: String,
}

pub(super) fn q30_to_f32(score_q30: i64) -> f32 {
    (score_q30 as f64 / align::Q30_SCALE as f64) as f32
}

pub(super) fn clears_q30(score_q30: Option<i64>, threshold: f32) -> bool {
    if !threshold.is_finite() {
        return false;
    }
    let threshold_q30 = align::threshold_q30(threshold);
    score_q30.is_some_and(|score| bool::from(align::ct_ge_i64(score, threshold_q30)))
}

fn normalized_centroid_q15<'a>(
    vectors: impl Iterator<Item = &'a [f32]>,
    dim: usize,
) -> Option<align::Q15Embedding> {
    let mut sum = vec![0.0f64; dim];
    let mut used = 0usize;
    for vector in vectors {
        if vector.len() != dim || vector.iter().any(|v| !v.is_finite()) {
            continue;
        }
        for (acc, &v) in sum.iter_mut().zip(vector) {
            *acc += f64::from(v);
        }
        used += 1;
    }
    if used == 0 {
        return None;
    }
    let sum_f32: Vec<f32> = sum.into_iter().map(|v| v as f32).collect();
    let normalized = align::normalize_embedding(&sum_f32)?;
    align::quantize_q15(&normalized)
}

/// Calibration-aware IR match result (see [`ir_match_in`]).
pub(super) struct IrMatch {
    pub(super) best: f32,
    pub(super) best_q30: Option<i64>,
    pub(super) best_who: String,
    pub(super) n_templates: usize,
    /// Best per-profile raw IR centroid score under a raw pipeline for
    /// profiles eligible under ADR-0004 provenance rules.
    pub(super) centroid: Option<Q30Candidate>,
    /// Number of compatible RGB templates scored across cross-spectral rescues.
    pub(super) n_rgb_templates: usize,
    /// Best cross-spectral rotated-IR-probe vs RGB template match.
    pub(super) cross_spectral_best: Option<Q30Candidate>,
    /// Best cross-spectral rotated-IR-probe vs normalized RGB centroid match.
    pub(super) cross_spectral_centroid: Option<Q30Candidate>,
}

pub(super) struct IdentityThresholds {
    pub(super) best: f32,
    pub(super) centroid: f32,
    pub(super) cross_spectral_best: Option<f32>,
    pub(super) cross_spectral_centroid: Option<f32>,
}

impl IdentityThresholds {
    pub(super) fn new(
        templates: usize,
        rgb_templates: usize,
        profiles: usize,
        adapter: bool,
    ) -> Self {
        Self {
            best: arm_threshold(ThresholdArm::DarkBest { adapter }, templates),
            centroid: arm_threshold(ThresholdArm::DarkCentroid { adapter }, profiles),
            cross_spectral_best: (!adapter)
                .then(|| arm_threshold(ThresholdArm::DarkCrossSpectralBest, rgb_templates)),
            cross_spectral_centroid: (!adapter)
                .then(|| arm_threshold(ThresholdArm::DarkCrossSpectralCentroid, profiles)),
        }
    }

    pub(super) fn arms(&self, matched: &IrMatch) -> (bool, bool, bool, bool) {
        if matched.n_templates == 0 {
            return (false, false, false, false);
        }
        let best = clears_q30(matched.best_q30, self.best);
        let centroid = matched
            .centroid
            .as_ref()
            .is_some_and(|c| clears_q30(Some(c.score_q30), self.centroid));
        let cross_spectral_best = matched.n_rgb_templates > 0
            && matched
                .cross_spectral_best
                .as_ref()
                .zip(self.cross_spectral_best)
                .is_some_and(|(c, threshold)| clears_q30(Some(c.score_q30), threshold));
        let cross_spectral_centroid = matched
            .cross_spectral_centroid
            .as_ref()
            .zip(self.cross_spectral_centroid)
            .is_some_and(|(c, threshold)| clears_q30(Some(c.score_q30), threshold));
        (best, centroid, cross_spectral_best, cross_spectral_centroid)
    }
}

/// The selected dark-path grant and data from the match that produced it.
#[derive(Clone, Copy, Debug)]
pub(super) enum DarkGrant<'a> {
    Best { score: f32, who: &'a str },
    Centroid { score: f32, who: &'a str },
    CrossSpectralBest { score: f32, who: &'a str },
    CrossSpectralCentroid { score: f32, who: &'a str },
}

/// Dark identity results, including all arm flags for trace and reporting.
pub(super) struct DarkVerdict<'a> {
    pub(super) thresholds: IdentityThresholds,
    pub(super) best: bool,
    pub(super) centroid: bool,
    pub(super) cross_spectral_best: bool,
    pub(super) cross_spectral_centroid: bool,
    pub(super) grant: Option<DarkGrant<'a>>,
}

/// Select best before centroid, then cross-spectral best and centroid, without
/// performing liveness or PAD checks.
pub(super) fn dark_verdict(matched: &IrMatch, profiles: usize, adapter: bool) -> DarkVerdict<'_> {
    let thresholds = IdentityThresholds::new(
        matched.n_templates,
        matched.n_rgb_templates,
        profiles,
        adapter,
    );
    let (best, centroid, cross_spectral_best, cross_spectral_centroid) = thresholds.arms(matched);
    let grant = if best {
        Some(DarkGrant::Best {
            score: matched.best,
            who: &matched.best_who,
        })
    } else if centroid {
        matched.centroid.as_ref().map(|c| DarkGrant::Centroid {
            score: c.score,
            who: &c.who,
        })
    } else if cross_spectral_best {
        matched
            .cross_spectral_best
            .as_ref()
            .map(|c| DarkGrant::CrossSpectralBest {
                score: c.score,
                who: &c.who,
            })
    } else if cross_spectral_centroid {
        matched
            .cross_spectral_centroid
            .as_ref()
            .map(|c| DarkGrant::CrossSpectralCentroid {
                score: c.score,
                who: &c.who,
            })
    } else {
        None
    };
    DarkVerdict {
        thresholds,
        best,
        centroid,
        cross_spectral_best,
        cross_spectral_centroid,
        grant,
    }
}

/// IR matching across profiles with Q15/Q30 constant-time scoring and optional
/// SO(d) cross-spectral rescue against RGB templates (raw space only).
pub(super) fn ir_match_in(
    space: &str,
    embed_space: &str,
    adapter_loaded: bool,
    enr: &irlume_core::storage::Enrollment,
    probe: &[f32],
) -> IrMatch {
    let mut m = IrMatch {
        best: f32::NEG_INFINITY,
        best_q30: None,
        best_who: String::new(),
        n_templates: 0,
        centroid: None,
        n_rgb_templates: 0,
        cross_spectral_best: None,
        cross_spectral_centroid: None,
    };
    let dim = probe.len();
    // Older custom adapters could store arbitrary vector magnitudes.
    // Normalize both sides in memory; a corrected new probe alone
    // would still let an oversized historical template inflate its dot product.
    let adapted_probe = adapter_loaded
        .then(|| align::normalize_embedding(probe))
        .flatten();
    let qprobe = if adapter_loaded {
        adapted_probe
            .as_deref()
            .filter(|p| p.len() <= align::Q15_MAX_DIM)
            .and_then(align::quantize_q15)
    } else {
        (dim <= align::Q15_MAX_DIM)
            .then(|| align::quantize_q15(probe))
            .flatten()
    };

    let mut raw_ir_templates: Vec<(usize, align::Q15Embedding)> = Vec::new();
    let mut raw_ir_centroids: Vec<(usize, align::Q15Embedding)> = Vec::new();
    let mut cross_best_q30: i64 = i64::MIN;
    let mut cross_best_owner: u64 = 0;
    let mut cross_best_has = Choice::from(0u8);
    let mut cross_cent_q30: i64 = i64::MIN;
    let mut cross_cent_owner: u64 = 0;
    let mut cross_cent_has = Choice::from(0u8);
    let one = Choice::from(1u8);

    for (p_idx, p) in enr.profiles.iter().enumerate() {
        let tmpls: Vec<std::borrow::Cow<'_, [f32]>> = p
            .scans
            .iter()
            .filter_map(|s| {
                // The RECOGNIZER produces the raw IR embedding, so a template
                // from another recognizer is in a foreign space regardless of
                // its adapter tag.
                if !irlume_core::storage::recognizer_space_matches(
                    s.embed_space.as_deref(),
                    embed_space,
                ) {
                    return None;
                }
                let ir = s.ir.as_ref()?;
                if ir.len() != dim {
                    return None;
                }
                // Before tagging, both raw and adapted IR shipped. An absent
                // tag cannot establish either space, even at the same width.
                if s.ir_space.as_deref() != Some(space) {
                    return None;
                }
                if adapter_loaded {
                    align::normalize_embedding(ir).map(std::borrow::Cow::Owned)
                } else {
                    Some(std::borrow::Cow::Borrowed(ir.as_slice()))
                }
            })
            .collect();
        if tmpls.is_empty() {
            continue;
        }
        m.n_templates += tmpls.len();
        // Diagnostic preflight uses a zero probe to count eligible templates.
        // Retain that count, but invalid adapted probes never produce scores.
        if qprobe.is_none() {
            continue;
        }
        for t in &tmpls {
            if let Some(qt) = align::quantize_q15(t) {
                raw_ir_templates.push((p_idx, qt));
            }
        }
        if !adapter_loaded {
            let untagged = p.has_untagged_ir_in(embed_space);
            if !untagged {
                let has_stored_v2 = p.ir_calibs_v2.contains_key(embed_space);
                let (raw_centroid_eligible, active_calib): (
                    bool,
                    Option<std::borrow::Cow<'_, irlume_core::calib::IsometricCalibration>>,
                ) = if has_stored_v2 {
                    match p.calib_v2_for(embed_space) {
                        Some(cal) if cal.is_valid(dim) => {
                            (true, Some(std::borrow::Cow::Borrowed(cal)))
                        }
                        _ => (false, None),
                    }
                } else {
                    let raw_ok = space == irlume_core::storage::IR_RAW_SPACE
                        && tmpls.len() >= irlume_core::calib::MIN_FIT_PAIRS;
                    let fitted = if space == irlume_core::storage::IR_RAW_SPACE {
                        let (mut ir_rows, mut rgb_rows) = (Vec::new(), Vec::new());
                        for s in &p.scans {
                            if !irlume_core::storage::recognizer_space_matches(
                                s.embed_space.as_deref(),
                                embed_space,
                            ) {
                                continue;
                            }
                            if s.ir_space.as_deref() != Some(irlume_core::storage::IR_RAW_SPACE) {
                                continue;
                            }
                            let Some(ir) = &s.ir else { continue };
                            if ir.len() != dim || s.rgb.len() != dim {
                                continue;
                            }
                            ir_rows.push(ir.clone());
                            rgb_rows.push(s.rgb.clone());
                        }
                        irlume_core::calib::fit_isometric(&ir_rows, &rgb_rows)
                            .map(std::borrow::Cow::Owned)
                    } else {
                        None
                    };
                    (raw_ok, fitted)
                };
                if raw_centroid_eligible {
                    if let Some(q_centroid) =
                        normalized_centroid_q15(tmpls.iter().map(|t| t.as_ref()), dim)
                    {
                        raw_ir_centroids.push((p_idx, q_centroid));
                    }
                }
                if let Some(cal) = active_calib {
                    if let Some(q_cprobe) = cal.apply(probe).and_then(|cp| align::quantize_q15(&cp))
                    {
                        let prof_rgb_slices: Vec<&[f32]> = p
                            .scans
                            .iter()
                            .filter(|s| {
                                irlume_core::storage::recognizer_space_matches(
                                    s.embed_space.as_deref(),
                                    embed_space,
                                ) && s.rgb.len() == dim
                                    && s.rgb.iter().all(|v| v.is_finite())
                            })
                            .map(|s| s.rgb.as_slice())
                            .collect();
                        let prof_rgb_q15: Vec<(usize, align::Q15Embedding)> = prof_rgb_slices
                            .iter()
                            .filter_map(|rgb| align::quantize_q15(rgb).map(|qr| (p_idx, qr)))
                            .collect();
                        if !prof_rgb_q15.is_empty() {
                            m.n_rgb_templates += prof_rgb_q15.len();
                            let prof_rgb_refs: Vec<(usize, &[i16])> = prof_rgb_q15
                                .iter()
                                .map(|(owner, qr)| (*owner, qr.0.as_slice()))
                                .collect();
                            let (prof_best_q30, _, prof_has) =
                                align::ct_select_best_q30(&q_cprobe.0, &prof_rgb_refs);
                            let owner_u64 = u64::try_from(p_idx).unwrap_or(u64::MAX);
                            let better_best =
                                align::ct_gt_i64(prof_best_q30, cross_best_q30) & prof_has;
                            cross_best_q30.conditional_assign(&prof_best_q30, better_best);
                            cross_best_owner.conditional_assign(&owner_u64, better_best);
                            cross_best_has.conditional_assign(&one, better_best);

                            if let Some(q_rgb_cent) =
                                normalized_centroid_q15(prof_rgb_slices.into_iter(), dim)
                            {
                                let cent_q30 = align::dot_q30(&q_cprobe.0, &q_rgb_cent.0);
                                let better_cent = align::ct_gt_i64(cent_q30, cross_cent_q30);
                                cross_cent_q30.conditional_assign(&cent_q30, better_cent);
                                cross_cent_owner.conditional_assign(&owner_u64, better_cent);
                                cross_cent_has.conditional_assign(&one, better_cent);
                            }
                        }
                    }
                }
            }
        }
    }

    let Some(qprobe) = qprobe else {
        return m;
    };
    let raw_ir_refs: Vec<(usize, &[i16])> = raw_ir_templates
        .iter()
        .map(|(owner, qt)| (*owner, qt.0.as_slice()))
        .collect();
    let (best_q30, best_owner, has_best) = align::ct_select_best_q30(&qprobe.0, &raw_ir_refs);
    if bool::from(has_best) {
        if let Some(prof) = enr.profiles.get(best_owner) {
            m.best = q30_to_f32(best_q30);
            m.best_q30 = Some(best_q30);
            m.best_who = prof.name.clone();
        }
    }
    if !adapter_loaded {
        let raw_cent_refs: Vec<(usize, &[i16])> = raw_ir_centroids
            .iter()
            .map(|(owner, qc)| (*owner, qc.0.as_slice()))
            .collect();
        let (cent_q30, cent_owner, has_cent) = align::ct_select_best_q30(&qprobe.0, &raw_cent_refs);
        if bool::from(has_cent) {
            if let Some(prof) = enr.profiles.get(cent_owner) {
                m.centroid = Some(Q30Candidate {
                    score: q30_to_f32(cent_q30),
                    score_q30: cent_q30,
                    who: prof.name.clone(),
                });
            }
        }
        if bool::from(cross_best_has) {
            let owner = usize::try_from(cross_best_owner).unwrap_or(0);
            if let Some(prof) = enr.profiles.get(owner) {
                m.cross_spectral_best = Some(Q30Candidate {
                    score: q30_to_f32(cross_best_q30),
                    score_q30: cross_best_q30,
                    who: prof.name.clone(),
                });
            }
        }
        if bool::from(cross_cent_has) {
            let owner = usize::try_from(cross_cent_owner).unwrap_or(0);
            if let Some(prof) = enr.profiles.get(owner) {
                m.cross_spectral_centroid = Some(Q30Candidate {
                    score: q30_to_f32(cross_cent_q30),
                    score_q30: cross_cent_q30,
                    who: prof.name.clone(),
                });
            }
        }
    }
    m
}

/// Best RGB match over labeled templates in Q15/Q30 constant time:
/// (score, score_q30, profile name). Strict `>` keeps the first template on a tie.
pub(super) fn best_rgb(
    probe: &[f32],
    scans: &[(&str, &str, &[f32])],
) -> (f32, Option<i64>, String) {
    if probe.is_empty() || probe.len() > align::Q15_MAX_DIM {
        return (f32::NEG_INFINITY, None, String::new());
    }
    let Some(qprobe) = align::quantize_q15(probe) else {
        return (f32::NEG_INFINITY, None, String::new());
    };
    let quantized: Vec<(usize, align::Q15Embedding)> = scans
        .iter()
        .enumerate()
        .filter_map(|(idx, (_profile, _scan, template))| {
            if template.len() != probe.len() {
                return None;
            }
            align::quantize_q15(template).map(|qt| (idx, qt))
        })
        .collect();
    let refs: Vec<(usize, &[i16])> = quantized
        .iter()
        .map(|(idx, qt)| (*idx, qt.0.as_slice()))
        .collect();
    let (best_q30, best_idx, has_winner) = align::ct_select_best_q30(&qprobe.0, &refs);
    if bool::from(has_winner) {
        let who = scans
            .get(best_idx)
            .map(|(profile, _, _)| (*profile).to_owned())
            .unwrap_or_default();
        (q30_to_f32(best_q30), Some(best_q30), who)
    } else {
        (f32::NEG_INFINITY, None, String::new())
    }
}

/// The RGB-primary arm: the threshold and Q30 threshold for `templates`
/// templates of base `base`, and whether `score_q30` grants or defers on it.
/// A sequential-schedule pair never grants on RGB alone (ADR-0014).
pub(super) fn rgb_arm(
    score_q30: Option<i64>,
    base: f32,
    templates: usize,
    sequential: bool,
) -> (f32, i64, bool, bool) {
    let threshold = arm_threshold(ThresholdArm::Rgb { base }, templates);
    let threshold_q30 = align::threshold_q30(threshold);
    let grants = rgb_primary_grant_admissible_q30(score_q30, threshold_q30, sequential);
    let deferred = sequential && clears_q30(score_q30, threshold);
    (threshold, threshold_q30, grants, deferred)
}

/// Which lit IR arm granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IrArm {
    Fusion,
    Fallback,
    Centroid,
    CrossSpectralBest,
    CrossSpectralCentroid,
}

/// The lit-path IR arms after the RGB-primary arm did not grant: their
/// values for tracing, and the arm that granted, if any.
#[derive(Clone, Copy, Debug)]
pub(super) struct IrArms {
    pub(super) fusion: Fusion,
    pub(super) fallback_threshold: f32,
    pub(super) fallback_passes: bool,
    pub(super) centroid_threshold: Option<f32>,
    pub(super) centroid_passes: bool,
    pub(super) cross_spectral_best_threshold: Option<f32>,
    pub(super) cross_spectral_best_passes: bool,
    pub(super) cross_spectral_centroid_threshold: Option<f32>,
    pub(super) cross_spectral_centroid_passes: bool,
    pub(super) grant: Option<IrArm>,
}

/// The lit-path IR arms for an IR match with templates: brightness-weighted
/// fusion (never for a sequential-schedule pair, ADR-0014), the pure IR
/// fallback, the raw IR centroid at the base threshold scaled by profile count,
/// and raw-only SO(d) cross-spectral rescue against RGB templates/centroids.
pub(super) fn lit_ir_arms(
    rgb_score: f32,
    rgb_brightness: f32,
    matched: &IrMatch,
    ir_brightness: f32,
    sequential: bool,
    adapter: bool,
    profiles: usize,
) -> IrArms {
    let fusion = fusion::fuse(
        fusion::rgb_genuine_prob(rgb_score),
        fusion::rgb_quality_weight(rgb_brightness),
        fusion::ir_genuine_prob(matched.best),
        fusion::ir_quality_weight(true, ir_brightness),
    );
    let fallback_threshold =
        arm_threshold(ThresholdArm::LitFallback { adapter }, matched.n_templates);
    let fallback_passes = clears_q30(matched.best_q30, fallback_threshold);
    let centroid_threshold = matched
        .centroid
        .as_ref()
        .map(|_| arm_threshold(ThresholdArm::LitCentroid { adapter }, profiles));
    let centroid_passes = matched
        .centroid
        .as_ref()
        .zip(centroid_threshold)
        .is_some_and(|(c, threshold)| clears_q30(Some(c.score_q30), threshold));
    let cross_spectral_best_threshold =
        (!adapter && matched.n_rgb_templates > 0 && matched.cross_spectral_best.is_some())
            .then(|| arm_threshold(ThresholdArm::LitCrossSpectralBest, matched.n_rgb_templates));
    let cross_spectral_best_passes = matched
        .cross_spectral_best
        .as_ref()
        .zip(cross_spectral_best_threshold)
        .is_some_and(|(c, threshold)| clears_q30(Some(c.score_q30), threshold));
    let cross_spectral_centroid_threshold = (!adapter && matched.cross_spectral_centroid.is_some())
        .then(|| arm_threshold(ThresholdArm::LitCrossSpectralCentroid, profiles));
    let cross_spectral_centroid_passes = matched
        .cross_spectral_centroid
        .as_ref()
        .zip(cross_spectral_centroid_threshold)
        .is_some_and(|(c, threshold)| clears_q30(Some(c.score_q30), threshold));
    let grant = if fusion.grant && !sequential {
        Some(IrArm::Fusion)
    } else if fallback_passes {
        Some(IrArm::Fallback)
    } else if centroid_passes {
        Some(IrArm::Centroid)
    } else if cross_spectral_best_passes {
        Some(IrArm::CrossSpectralBest)
    } else if cross_spectral_centroid_passes {
        Some(IrArm::CrossSpectralCentroid)
    } else {
        None
    };
    IrArms {
        fusion,
        fallback_threshold,
        fallback_passes,
        centroid_threshold,
        centroid_passes,
        cross_spectral_best_threshold,
        cross_spectral_best_passes,
        cross_spectral_centroid_threshold,
        cross_spectral_centroid_passes,
        grant,
    }
}

/// Fixed identity inputs borrowed from one engine.
pub(super) struct DecisionContext<'a> {
    pub(super) embed_space: &'a str,
    pub(super) ir_space: &'a str,
    pub(super) adapter: bool,
    pub(super) rgb_base: f32,
}

/// A lit attempt's identity inputs after its caller's gates passed.
pub(super) struct LitProbe<'a> {
    pub(super) rgb: &'a [f32],
    pub(super) ir: Option<&'a [f32]>,
    pub(super) rgb_brightness: f32,
    pub(super) ir_brightness: f32,
    pub(super) sequential: bool,
}

pub(super) struct RgbDecision {
    pub(super) score: f32,
    pub(super) score_q30: Option<i64>,
    pub(super) who: String,
    pub(super) templates: usize,
    pub(super) threshold: f32,
    #[cfg(test)]
    pub(super) threshold_q30: i64,
    pub(super) grants: bool,
    pub(super) deferred: bool,
}

pub(super) struct LitIrDecision {
    pub(super) matched: IrMatch,
    pub(super) arms: IrArms,
    pub(super) fusion_deferred: bool,
}

pub(super) struct LitVerdict {
    pub(super) rgb: RgbDecision,
    pub(super) ir: Option<LitIrDecision>,
}

/// A selected lit grant whose profile is borrowed from this verdict.
#[derive(Clone, Copy, Debug)]
pub(super) enum LitGrant<'a> {
    Rgb { score: f32, who: &'a str },
    Fusion { score: f32, who: &'a str },
    Fallback { score: f32, who: &'a str },
    Centroid { score: f32, who: &'a str },
    CrossSpectralBest { score: f32, who: &'a str },
    CrossSpectralCentroid { score: f32, who: &'a str },
}

impl LitVerdict {
    pub(super) fn grant(&self) -> Option<LitGrant<'_>> {
        if self.rgb.grants {
            return Some(LitGrant::Rgb {
                score: self.rgb.score,
                who: &self.rgb.who,
            });
        }
        let ir = self.ir.as_ref()?;
        Some(match ir.arms.grant? {
            IrArm::Fusion => {
                let ir_wins = match (ir.matched.best_q30, self.rgb.score_q30) {
                    (Some(ir_q30), Some(rgb_q30)) => bool::from(align::ct_ge_i64(ir_q30, rgb_q30)),
                    _ => ir.matched.best >= self.rgb.score,
                };
                LitGrant::Fusion {
                    score: ir.arms.fusion.prob,
                    who: if ir_wins {
                        &ir.matched.best_who
                    } else {
                        &self.rgb.who
                    },
                }
            }
            IrArm::Fallback => LitGrant::Fallback {
                score: ir.matched.best,
                who: &ir.matched.best_who,
            },
            IrArm::Centroid => {
                let c = ir.matched.centroid.as_ref()?;
                LitGrant::Centroid {
                    score: c.score,
                    who: &c.who,
                }
            }
            IrArm::CrossSpectralBest => {
                let c = ir.matched.cross_spectral_best.as_ref()?;
                LitGrant::CrossSpectralBest {
                    score: c.score,
                    who: &c.who,
                }
            }
            IrArm::CrossSpectralCentroid => {
                let c = ir.matched.cross_spectral_centroid.as_ref()?;
                LitGrant::CrossSpectralCentroid {
                    score: c.score,
                    who: &c.who,
                }
            }
        })
    }
}

/// Run RGB first; only an ungranted RGB stage can reach IR matching.
pub(super) fn lit_verdict(
    context: &DecisionContext<'_>,
    enrollment: &irlume_core::storage::Enrollment,
    probe: &LitProbe<'_>,
) -> LitVerdict {
    let scans = enrollment.rgb_scans_in(context.embed_space);
    let (score, score_q30, who) = best_rgb(probe.rgb, &scans);
    let (threshold, threshold_q30, grants, deferred) =
        rgb_arm(score_q30, context.rgb_base, scans.len(), probe.sequential);
    #[cfg(not(test))]
    let _ = threshold_q30;
    let rgb = RgbDecision {
        score,
        score_q30,
        who,
        templates: scans.len(),
        threshold,
        #[cfg(test)]
        threshold_q30,
        grants,
        deferred,
    };
    if grants {
        return LitVerdict { rgb, ir: None };
    }
    let ir = probe.ir.and_then(|ir_probe| {
        let matched = ir_match_in(
            context.ir_space,
            context.embed_space,
            context.adapter,
            enrollment,
            ir_probe,
        );
        if matched.n_templates == 0 {
            return None;
        }
        let arms = lit_ir_arms(
            score,
            probe.rgb_brightness,
            &matched,
            probe.ir_brightness,
            probe.sequential,
            context.adapter,
            enrollment.profiles.len(),
        );
        Some(LitIrDecision {
            matched,
            fusion_deferred: arms.fusion.grant && probe.sequential,
            arms,
        })
    });
    LitVerdict { rgb, ir }
}

#[cfg(test)]
/// How often each arm granted and denied over the fingerprint's grid, so a
/// test can show the grid crosses every boundary.
#[derive(Debug, Default)]
pub(super) struct Coverage {
    pub(super) rgb: [usize; 2],
    pub(super) fusion: [usize; 2],
    pub(super) fallback: [usize; 2],
    pub(super) centroid: [usize; 2],
    pub(super) cross_spectral_best: [usize; 2],
    pub(super) cross_spectral_centroid: [usize; 2],
    pub(super) dark_best: [usize; 2],
    pub(super) dark_centroid: [usize; 2],
    pub(super) dark_cross_spectral_best: [usize; 2],
    pub(super) dark_cross_spectral_centroid: [usize; 2],
    pub(super) calibrated: usize,
}

#[cfg(test)]
/// Count a grid outcome for [`Coverage`] and return it as a byte.
fn count(value: bool, counts: &mut [usize; 2]) -> u8 {
    counts[usize::from(value)] += 1;
    u8::from(value)
}

#[cfg(test)]
/// The recognizer space the fingerprint's synthetic templates live in.
const SPACE: &str = "embed:decision-fingerprint";

#[cfg(test)]
/// A unit vector of `dim` components, varied by `seed`.
fn unit(dim: usize, seed: usize) -> Vec<f32> {
    let mut v: Vec<f32> = (0..dim)
        .map(|i| (((i + 1) * (seed * 7 + 3)) % 17) as f32 - 8.0 + 0.5 * seed as f32)
        .collect();
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    for x in &mut v {
        *x /= norm;
    }
    v
}

#[cfg(test)]
fn scan(name: &str, seed: usize, dim: usize) -> irlume_core::storage::FaceScan {
    irlume_core::storage::FaceScan {
        name: name.into(),
        rgb: unit(dim, seed),
        ir: Some(unit(dim, seed + 40)),
        ir_space: Some(irlume_core::storage::IR_RAW_SPACE.into()),
        embed_space: Some(SPACE.into()),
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

#[cfg(test)]
/// A synthetic enrollment: one profile with an isometric IR calibration fitted
/// as enrollment fits it, and one without.
fn enrollment(dim: usize) -> irlume_core::storage::Enrollment {
    let mut enrollment = irlume_core::storage::Enrollment::new("fingerprint");
    for (p, calibrated) in [(0usize, true), (1, false)] {
        let scans: Vec<_> = (0..4)
            .map(|s| scan(&format!("p{p}s{s}"), p * 10 + s, dim))
            .collect();
        let mut ir_calibs_v2 = std::collections::BTreeMap::new();
        if calibrated {
            let ir: Vec<Vec<f32>> = scans.iter().filter_map(|s| s.ir.clone()).collect();
            let rgb: Vec<Vec<f32>> = scans.iter().map(|s| s.rgb.clone()).collect();
            if let Some(calibration) = irlume_core::calib::fit_isometric(&ir, &rgb) {
                ir_calibs_v2.insert(SPACE.to_owned(), calibration);
            }
        }
        enrollment.profiles.push(irlume_core::storage::FaceProfile {
            name: format!("profile{p}"),
            scans,
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2,
        });
    }
    enrollment
}

#[cfg(test)]
/// Run the production decision code over a fixed synthetic grid, writing
/// every output to `out`.
pub(super) fn decision_grid(out: &mut dyn FnMut(&[u8]), coverage: &mut Coverage) {
    let f = |out: &mut dyn FnMut(&[u8]), value: f32| out(&value.to_bits().to_le_bytes());
    let i64_out = |out: &mut dyn FnMut(&[u8]), value: i64| out(&value.to_le_bytes());
    let q30_score =
        |value: f32| -> Option<i64> { value.is_finite().then(|| align::threshold_q30(value)) };
    let q30_cand = |value: f32, who: &str| -> Q30Candidate {
        Q30Candidate {
            score: value,
            score_q30: align::threshold_q30(value),
            who: who.to_owned(),
        }
    };
    let hash_cand = |out: &mut dyn FnMut(&[u8]), cand: Option<&Q30Candidate>| {
        out(&[u8::from(cand.is_some())]);
        if let Some(c) = cand {
            f(out, c.score);
            i64_out(out, c.score_q30);
            out(c.who.as_bytes());
        }
    };
    // RGB matching over labeled templates.
    let dim = 8;
    let templates: Vec<Vec<f32>> = (0..6).map(|s| unit(dim, s)).collect();
    let labeled: Vec<(&str, &str, &[f32])> = templates
        .iter()
        .enumerate()
        .map(|(i, t)| (["a", "b", "c"][i % 3], "scan", t.as_slice()))
        .collect();
    for probe in 0..4 {
        let (score, score_q30, who) = best_rgb(&unit(dim, probe + 2), &labeled);
        f(out, score);
        out(&[u8::from(score_q30.is_some())]);
        if let Some(q) = score_q30 {
            i64_out(out, q);
        }
        out(who.as_bytes());
    }
    // The IR matcher with and without a fitted isometric calibration, raw space.
    let enrollment = enrollment(dim);
    for probe in 0..6 {
        let matched = ir_match_in(
            irlume_core::storage::IR_RAW_SPACE,
            SPACE,
            false,
            &enrollment,
            &unit(dim, probe + 41),
        );
        f(out, matched.best);
        out(&[u8::from(matched.best_q30.is_some())]);
        if let Some(q) = matched.best_q30 {
            i64_out(out, q);
        }
        out(matched.best_who.as_bytes());
        out(&matched.n_templates.to_le_bytes());
        out(&matched.n_rgb_templates.to_le_bytes());
        if matched.centroid.is_some() {
            coverage.calibrated += 1;
        }
        hash_cand(out, matched.centroid.as_ref());
        hash_cand(out, matched.cross_spectral_best.as_ref());
        hash_cand(out, matched.cross_spectral_centroid.as_ref());
    }
    let scores = [
        0.30f32, 0.45, 0.52, 0.55, 0.56, 0.58, 0.60, 0.62, 0.635, 0.66, 0.70, 0.80,
    ];
    let counts = [1usize, 2, 3, 5, 10, 30, 90];
    // The RGB-primary arm.
    for &score in &scores {
        for &n in &counts {
            for sequential in [false, true] {
                let (threshold, threshold_q30, grants, deferred) = rgb_arm(
                    q30_score(score),
                    irlume_core::RGB_MATCH_THRESHOLD,
                    n,
                    sequential,
                );
                f(out, threshold);
                i64_out(out, threshold_q30);
                out(&[count(grants, &mut coverage.rgb), u8::from(deferred)]);
            }
        }
    }
    // The lit IR arms (raw IR + centroid).
    for &rgb in &[0.30f32, 0.45, 0.52, 0.56, 0.70] {
        for &ir in &scores {
            for centroid in [None, Some(0.55f32), Some(0.62), Some(0.70)] {
                for &n in &[1usize, 10, 90] {
                    let matched = IrMatch {
                        best: ir,
                        best_q30: q30_score(ir),
                        best_who: "p".into(),
                        n_templates: n,
                        centroid: centroid.map(|c| q30_cand(c, "c")),
                        n_rgb_templates: 0,
                        cross_spectral_best: None,
                        cross_spectral_centroid: None,
                    };
                    for &rgb_brightness in &[20.0f32, 60.0, 120.0, 200.0] {
                        for &ir_brightness in &[20.0f32, 60.0, 140.0] {
                            for sequential in [false, true] {
                                for adapter in [false, true] {
                                    for profiles in [1usize, 3] {
                                        let arms = lit_ir_arms(
                                            rgb,
                                            rgb_brightness,
                                            &matched,
                                            ir_brightness,
                                            sequential,
                                            adapter,
                                            profiles,
                                        );
                                        f(out, arms.fusion.prob);
                                        f(out, arms.fusion.p_rgb);
                                        f(out, arms.fusion.p_ir);
                                        f(out, arms.fallback_threshold);
                                        f(out, arms.centroid_threshold.unwrap_or(f32::NAN));
                                        let arm = arms.grant;
                                        out(&[
                                            u8::from(arms.fusion.grant),
                                            count(arm == Some(IrArm::Fusion), &mut coverage.fusion),
                                            count(
                                                arm == Some(IrArm::Fallback),
                                                &mut coverage.fallback,
                                            ),
                                            count(
                                                arm == Some(IrArm::Centroid),
                                                &mut coverage.centroid,
                                            ),
                                        ]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Cross-spectral lit IR arms.
    for &cs_best in &[None, Some(0.62f32), Some(0.70), Some(0.80)] {
        for &cs_cent in &[None, Some(0.62f32), Some(0.70), Some(0.80)] {
            for &n_rgb in &[1usize, 10, 90] {
                for profiles in [1usize, 3] {
                    for adapter in [false, true] {
                        let matched = IrMatch {
                            best: 0.2,
                            best_q30: q30_score(0.2),
                            best_who: "p".into(),
                            n_templates: n_rgb,
                            centroid: None,
                            n_rgb_templates: n_rgb,
                            cross_spectral_best: cs_best.map(|s| q30_cand(s, "cs")),
                            cross_spectral_centroid: cs_cent.map(|s| q30_cand(s, "csc")),
                        };
                        let arms =
                            lit_ir_arms(0.2, 120.0, &matched, 100.0, true, adapter, profiles);
                        f(out, arms.cross_spectral_best_threshold.unwrap_or(f32::NAN));
                        f(
                            out,
                            arms.cross_spectral_centroid_threshold.unwrap_or(f32::NAN),
                        );
                        let arm = arms.grant;
                        out(&[
                            count(
                                arm == Some(IrArm::CrossSpectralBest),
                                &mut coverage.cross_spectral_best,
                            ),
                            count(
                                arm == Some(IrArm::CrossSpectralCentroid),
                                &mut coverage.cross_spectral_centroid,
                            ),
                        ]);
                    }
                }
            }
        }
    }
    // The dark path's IR arms (including cross-spectral).
    for &ir in &scores {
        for centroid in [None, Some(0.62f32), Some(0.70)] {
            for &n in &counts {
                for profiles in [1usize, 3] {
                    for adapter in [false, true] {
                        let matched = IrMatch {
                            best: ir,
                            best_q30: q30_score(ir),
                            best_who: "p".into(),
                            n_templates: n,
                            centroid: centroid.map(|c| q30_cand(c, "c")),
                            n_rgb_templates: 0,
                            cross_spectral_best: None,
                            cross_spectral_centroid: None,
                        };
                        let thresholds = IdentityThresholds::new(n, 0, profiles, adapter);
                        let (best, centroid, _, _) = thresholds.arms(&matched);
                        f(out, thresholds.best);
                        f(out, thresholds.centroid);
                        out(&[
                            count(best, &mut coverage.dark_best),
                            count(centroid, &mut coverage.dark_centroid),
                        ]);
                    }
                }
            }
        }
    }
    for &cs_best in &[None, Some(0.62f32), Some(0.70), Some(0.80)] {
        for &cs_cent in &[None, Some(0.62f32), Some(0.70), Some(0.80)] {
            for &n_rgb in &counts {
                for profiles in [1usize, 3] {
                    for adapter in [false, true] {
                        let matched = IrMatch {
                            best: 0.2,
                            best_q30: q30_score(0.2),
                            best_who: "p".into(),
                            n_templates: n_rgb,
                            centroid: None,
                            n_rgb_templates: n_rgb,
                            cross_spectral_best: cs_best.map(|s| q30_cand(s, "cs")),
                            cross_spectral_centroid: cs_cent.map(|s| q30_cand(s, "csc")),
                        };
                        let thresholds = IdentityThresholds::new(n_rgb, n_rgb, profiles, adapter);
                        let (_, _, cs_b, cs_c) = thresholds.arms(&matched);
                        f(out, thresholds.cross_spectral_best.unwrap_or(f32::NAN));
                        f(out, thresholds.cross_spectral_centroid.unwrap_or(f32::NAN));
                        out(&[
                            count(cs_b, &mut coverage.dark_cross_spectral_best),
                            count(cs_c, &mut coverage.dark_cross_spectral_centroid),
                        ]);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "identity_arms/lit_tests.rs"]
mod lit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_verdict_preserves_priority_flags_and_identity_data() {
        for adapter in [false, true] {
            for templates in [0, 1, 30, 90, usize::MAX] {
                for profiles in [0, 1, 3, 90] {
                    let thresholds =
                        IdentityThresholds::new(templates, templates, profiles, adapter);
                    let best_thr_q30 = align::threshold_q30(thresholds.best);
                    let cent_thr_q30 = align::threshold_q30(thresholds.centroid);
                    let cs_best_thr_q30 = thresholds.cross_spectral_best.map(align::threshold_q30);
                    let cs_cent_thr_q30 =
                        thresholds.cross_spectral_centroid.map(align::threshold_q30);
                    for best_q30 in [
                        None,
                        Some(best_thr_q30 - 1),
                        Some(best_thr_q30),
                        Some(best_thr_q30 + 1),
                    ] {
                        for cent_q30 in [None, Some(cent_thr_q30 - 1), Some(cent_thr_q30)] {
                            for cs_best_q30 in
                                [None, cs_best_thr_q30.map(|t| t - 1), cs_best_thr_q30]
                            {
                                for cs_cent_q30 in
                                    [None, cs_cent_thr_q30.map(|t| t - 1), cs_cent_thr_q30]
                                {
                                    let best = best_q30.map_or(f32::NAN, q30_to_f32);
                                    let matched = IrMatch {
                                        best,
                                        best_q30,
                                        best_who: "best-profile".into(),
                                        n_templates: templates,
                                        centroid: cent_q30.map(|q| Q30Candidate {
                                            score: q30_to_f32(q),
                                            score_q30: q,
                                            who: "centroid-profile".into(),
                                        }),
                                        n_rgb_templates: templates,
                                        cross_spectral_best: cs_best_q30.map(|q| Q30Candidate {
                                            score: q30_to_f32(q),
                                            score_q30: q,
                                            who: "cs-best-profile".into(),
                                        }),
                                        cross_spectral_centroid: cs_cent_q30.map(|q| {
                                            Q30Candidate {
                                                score: q30_to_f32(q),
                                                score_q30: q,
                                                who: "cs-cent-profile".into(),
                                            }
                                        }),
                                    };
                                    let best_passes = templates > 0
                                        && best_q30.is_some_and(|q| q >= best_thr_q30);
                                    let centroid_passes = templates > 0
                                        && cent_q30.is_some_and(|q| q >= cent_thr_q30);
                                    let cs_best_passes = templates > 0
                                        && !adapter
                                        && cs_best_thr_q30
                                            .zip(cs_best_q30)
                                            .is_some_and(|(t, q)| q >= t);
                                    let cs_cent_passes = templates > 0
                                        && !adapter
                                        && cs_cent_thr_q30
                                            .zip(cs_cent_q30)
                                            .is_some_and(|(t, q)| q >= t);
                                    let expected = if best_passes {
                                        Some((0, best.to_bits(), "best-profile"))
                                    } else if centroid_passes {
                                        cent_q30.map(|q| {
                                            (1, q30_to_f32(q).to_bits(), "centroid-profile")
                                        })
                                    } else if cs_best_passes {
                                        cs_best_q30.map(|q| {
                                            (2, q30_to_f32(q).to_bits(), "cs-best-profile")
                                        })
                                    } else if cs_cent_passes {
                                        cs_cent_q30.map(|q| {
                                            (3, q30_to_f32(q).to_bits(), "cs-cent-profile")
                                        })
                                    } else {
                                        None
                                    };
                                    let verdict = dark_verdict(&matched, profiles, adapter);
                                    assert_eq!(
                                        verdict.thresholds.best.to_bits(),
                                        thresholds.best.to_bits()
                                    );
                                    assert_eq!(
                                        verdict.thresholds.centroid.to_bits(),
                                        thresholds.centroid.to_bits()
                                    );
                                    assert_eq!(
                                        (
                                            verdict.best,
                                            verdict.centroid,
                                            verdict.cross_spectral_best,
                                            verdict.cross_spectral_centroid,
                                        ),
                                        (
                                            best_passes,
                                            centroid_passes,
                                            cs_best_passes,
                                            cs_cent_passes
                                        )
                                    );
                                    let actual = verdict.grant.map(|grant| match grant {
                                        DarkGrant::Best { score, who } => (0, score.to_bits(), who),
                                        DarkGrant::Centroid { score, who } => {
                                            (1, score.to_bits(), who)
                                        }
                                        DarkGrant::CrossSpectralBest { score, who } => {
                                            (2, score.to_bits(), who)
                                        }
                                        DarkGrant::CrossSpectralCentroid { score, who } => {
                                            (3, score.to_bits(), who)
                                        }
                                    });
                                    assert_eq!(actual, expected);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn threshold_roles_preserve_the_existing_expression_bits() {
        let counts = (0usize..=256)
            .chain((0..usize::BITS).map(|shift| 1usize << shift))
            .chain([usize::MAX]);
        for count in counts {
            for base in [
                -1.0,
                -0.0,
                0.0,
                0.55,
                1.0,
                f32::from_bits(1),
                f32::from_bits(0x7fc1_2345),
                f32::NEG_INFINITY,
                f32::INFINITY,
            ] {
                let expected = irlume_core::scaled_threshold(base, count);
                assert_eq!(
                    arm_threshold(ThresholdArm::Rgb { base }, count).to_bits(),
                    expected.to_bits(),
                    "RGB count={count}, base={:08x}",
                    base.to_bits()
                );
            }
            for adapter in [false, true] {
                let lit_base = if adapter {
                    irlume_core::IR_ADAPTED_MATCH_THRESHOLD
                } else {
                    irlume_core::IR_MATCH_THRESHOLD
                };
                let dark_base = if adapter {
                    irlume_core::IR_ADAPTED_MATCH_THRESHOLD
                } else {
                    irlume_core::IR_DARK_MATCH_THRESHOLD
                };
                for (arm, expected) in [
                    (
                        ThresholdArm::LitFallback { adapter },
                        irlume_core::scaled_threshold(lit_base, count)
                            + irlume_core::IR_FALLBACK_MARGIN,
                    ),
                    (
                        ThresholdArm::LitCentroid { adapter },
                        irlume_core::scaled_threshold(lit_base, count)
                            + irlume_core::IR_FALLBACK_MARGIN,
                    ),
                    (
                        ThresholdArm::LitCrossSpectralBest,
                        irlume_core::scaled_threshold(irlume_core::LIT_CROSS_SPECTRAL_BASE, count),
                    ),
                    (
                        ThresholdArm::LitCrossSpectralCentroid,
                        irlume_core::scaled_threshold(irlume_core::LIT_CROSS_SPECTRAL_BASE, count),
                    ),
                    (
                        ThresholdArm::DarkBest { adapter },
                        irlume_core::scaled_threshold(dark_base, count),
                    ),
                    (
                        ThresholdArm::DarkCentroid { adapter },
                        irlume_core::scaled_threshold(dark_base, count),
                    ),
                    (
                        ThresholdArm::DarkCrossSpectralBest,
                        irlume_core::scaled_threshold(irlume_core::DARK_CROSS_SPECTRAL_BASE, count),
                    ),
                    (
                        ThresholdArm::DarkCrossSpectralCentroid,
                        irlume_core::scaled_threshold(irlume_core::DARK_CROSS_SPECTRAL_BASE, count),
                    ),
                ] {
                    assert_eq!(
                        arm_threshold(arm, count).to_bits(),
                        expected.to_bits(),
                        "{arm:?}, count={count}"
                    );
                }
            }
        }
    }

    fn matched(best: f32, n_templates: usize, centroid: Option<f32>) -> IrMatch {
        IrMatch {
            best,
            best_q30: best.is_finite().then(|| align::threshold_q30(best)),
            best_who: "p".into(),
            n_templates,
            centroid: centroid.map(|score| Q30Candidate {
                score,
                score_q30: align::threshold_q30(score),
                who: "c".to_owned(),
            }),
            n_rgb_templates: 0,
            cross_spectral_best: None,
            cross_spectral_centroid: None,
        }
    }

    // Updated for Q15/Q30 constant-time scoring and SO(d) cross-spectral arms.
    // Recorded on Linux x86_64 GNU with Rust 1.88.0.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    #[test]
    fn the_existing_arm_grid_fingerprint_matches_the_recorded_reference() {
        assert_eq!(
            fingerprint::arm_grid_fingerprint(),
            "0b94b98fe8ddb7dab16619bb6c7a98ee53e4cc708388168dec5a35254daab754",
            "preserve the Q15/Q30 arm grid reference"
        );
    }

    #[test]
    fn the_decision_fingerprint_is_stable_and_crosses_every_boundary() {
        assert_eq!(decision_fingerprint(), decision_fingerprint());
        assert_eq!(decision_fingerprint().len(), 64);
        let mut coverage = Coverage::default();
        decision_grid(&mut |_: &[u8]| {}, &mut coverage);
        for (arm, counts) in [
            ("rgb", coverage.rgb),
            ("fusion", coverage.fusion),
            ("fallback", coverage.fallback),
            ("centroid", coverage.centroid),
            ("cross spectral best", coverage.cross_spectral_best),
            ("cross spectral centroid", coverage.cross_spectral_centroid),
            ("dark best", coverage.dark_best),
            ("dark centroid", coverage.dark_centroid),
            (
                "dark cross spectral best",
                coverage.dark_cross_spectral_best,
            ),
            (
                "dark cross spectral centroid",
                coverage.dark_cross_spectral_centroid,
            ),
        ] {
            assert!(counts[0] > 0 && counts[1] > 0, "{arm} never {counts:?}");
        }
        assert!(coverage.calibrated > 0, "the calibrated IR matcher ran");
    }

    #[test]
    fn the_rgb_arm_is_the_scaled_threshold_and_never_grants_a_sequential_pair_alone() {
        let base = irlume_core::RGB_MATCH_THRESHOLD;
        for n in [1, 2, 10, 90] {
            let (threshold, _, _, _) = rgb_arm(Some(0), base, n, false);
            assert_eq!(threshold, irlume_core::scaled_threshold(base, n));
        }
        assert!(rgb_arm(Some(align::threshold_q30(0.95)), base, 1, false).2);
        let (_, _, seq_grants, seq_deferred) =
            rgb_arm(Some(align::threshold_q30(0.95)), base, 1, true);
        assert!(!seq_grants, "ADR-0014");
        assert!(seq_deferred, "ADR-0014");
        assert!(!rgb_arm(Some(align::threshold_q30(base) - 1), base, 1, false).2);
    }

    #[test]
    fn the_lit_ir_arms_grant_in_order_and_a_sequential_pair_never_fuses() {
        // Fusion first, unless the pair is sequential.
        let strong = matched(0.70, 1, None);
        let fused = lit_ir_arms(0.52, 120.0, &strong, 60.0, false, false, 1);
        assert_eq!(fused.grant, Some(IrArm::Fusion));
        let sequential = lit_ir_arms(0.52, 120.0, &strong, 60.0, true, false, 1);
        assert!(sequential.fusion.grant);
        assert_eq!(
            sequential.grant,
            Some(IrArm::Fallback),
            "IR identity arms only"
        );
        // A weak IR score: no fallback; the centroid decides alone.
        let weak = matched(0.40, 10, Some(0.70));
        let arms = lit_ir_arms(0.30, 120.0, &weak, 60.0, true, false, 1);
        assert_eq!(arms.grant, Some(IrArm::Centroid));
        assert_eq!(
            arms.centroid_threshold,
            Some(
                irlume_core::scaled_threshold(irlume_core::IR_MATCH_THRESHOLD, 1)
                    + irlume_core::IR_FALLBACK_MARGIN
            )
        );
        let none = lit_ir_arms(0.30, 120.0, &matched(0.40, 10, None), 60.0, true, false, 1);
        assert_eq!(none.grant, None);
        assert_eq!(none.centroid_threshold, None);
    }

    fn q30_exact_pair(target_q30: i64) -> (Vec<f32>, Vec<f32>) {
        let mut p_f = vec![0.0f32; 8];
        p_f[0] = 32_760.0 / align::Q15_SCALE as f32;
        for slot in &mut p_f[1..5] {
            *slot = 1.0 / align::Q15_SCALE as f32;
        }
        let p_sum_sq: f64 = p_f[0..5].iter().map(|&v| f64::from(v) * f64::from(v)).sum();
        p_f[5] = (1.0 - p_sum_sq).max(0.0).sqrt() as f32;

        let q = (target_q30 + 16_380) / 32_760;
        let r = target_q30 - q * 32_760;
        let r1 = r / 4;
        let r2 = (r - r1) / 3;
        let r3 = (r - r1 - r2) / 2;
        let r4 = r - r1 - r2 - r3;

        let mut t_f = vec![0.0f32; 8];
        t_f[0] = q as f32 / align::Q15_SCALE as f32;
        t_f[1] = r1 as f32 / align::Q15_SCALE as f32;
        t_f[2] = r2 as f32 / align::Q15_SCALE as f32;
        t_f[3] = r3 as f32 / align::Q15_SCALE as f32;
        t_f[4] = r4 as f32 / align::Q15_SCALE as f32;
        let t_sum_sq: f64 = t_f[0..5].iter().map(|&v| f64::from(v) * f64::from(v)).sum();
        t_f[6] = (1.0 - t_sum_sq).max(0.0).sqrt() as f32;

        let qp = align::quantize_q15(&p_f).expect("finite probe");
        let qt = align::quantize_q15(&t_f).expect("finite template");
        assert_eq!(align::dot_q30(&qp.0, &qt.0), target_q30);
        (p_f, t_f)
    }

    fn rotated_60_deg(v: &[f32]) -> Vec<f32> {
        let angle = std::f64::consts::FRAC_PI_3;
        let (sin_a, cos_a) = angle.sin_cos();
        let mut out = v.to_vec();
        let x = f64::from(v[0]);
        let y = f64::from(v[1]);
        out[0] = (cos_a * x - sin_a * y) as f32;
        out[1] = (sin_a * x + cos_a * y) as f32;
        out
    }

    fn raw_pair_scan(name: &str, rgb: Vec<f32>, ir: Vec<f32>) -> irlume_core::storage::FaceScan {
        irlume_core::storage::FaceScan {
            name: name.into(),
            rgb,
            ir: Some(ir),
            ir_space: Some(irlume_core::storage::IR_RAW_SPACE.into()),
            embed_space: Some(SPACE.into()),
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
    fn malformed_stored_ir_calibs_v2_fails_closed_without_refitting() {
        let dim = 8;
        let scans: Vec<_> = (0..5)
            .map(|i| raw_pair_scan(&format!("s{i}"), unit(dim, i + 1), unit(dim, i + 1)))
            .collect();
        let mut bad_non_unit_u1 = vec![0.0f32; dim];
        bad_non_unit_u1[0] = 2.0;
        let cases = [
            irlume_core::calib::IsometricCalibration::GeodesicTransportV1 {
                u1: bad_non_unit_u1,
                u2: vec![0.0; dim],
                cos_theta: 1.0,
                sin_theta: 0.0,
                theta_rad: 0.0,
                fitted_pairs: 5,
            },
            irlume_core::calib::IsometricCalibration::GeodesicTransportV1 {
                u1: unit(dim + 1, 1),
                u2: vec![0.0; dim + 1],
                cos_theta: 1.0,
                sin_theta: 0.0,
                theta_rad: 0.0,
                fitted_pairs: 5,
            },
            irlume_core::calib::IsometricCalibration::ProcrustesSubspaceV1 {
                dim,
                rank: 2,
                q_t: {
                    let mut q = vec![0.0f32; 2 * dim];
                    q[0] = 1.0;
                    q[dim + 1] = 1.0;
                    q
                },
                // Reflection with det = -1 must fail validation.
                delta: vec![0.0, 0.0, 0.0, -2.0],
                lambda: 0.5,
                max_angle_rad: std::f32::consts::FRAC_PI_2,
                fitted_pairs: 5,
            },
        ];
        for bad in cases {
            let mut enr = irlume_core::storage::Enrollment::new("u");
            let mut prof = irlume_core::storage::FaceProfile {
                name: "p".into(),
                scans: scans.clone(),
                ir_calib: None,
                ir_calibs: Default::default(),
                ir_calibs_v2: Default::default(),
            };
            prof.set_calib_v2_for(SPACE, Some(bad));
            enr.profiles.push(prof);
            let m = ir_match_in(
                irlume_core::storage::IR_RAW_SPACE,
                SPACE,
                false,
                &enr,
                &unit(dim, 1),
            );
            assert_eq!(m.n_templates, 5);
            assert!(m.centroid.is_none());
            assert!(m.cross_spectral_best.is_none());
            assert!(m.cross_spectral_centroid.is_none());
        }
    }

    #[test]
    fn legacy_ridge_profile_derives_isometric_rescue_in_memory_without_mutation() {
        let dim = 8;
        let scans: Vec<_> = (0..5)
            .map(|i| {
                let angle = -0.1 + 0.05 * i as f64;
                let mut ir = vec![0.0f32; dim];
                ir[0] = angle.cos() as f32;
                ir[1] = angle.sin() as f32;
                let rgb = rotated_60_deg(&ir);
                raw_pair_scan(&format!("s{i}"), rgb, ir)
            })
            .collect();
        let ir_rows: Vec<_> = scans.iter().filter_map(|s| s.ir.clone()).collect();
        let rgb_rows: Vec<_> = scans.iter().map(|s| s.rgb.clone()).collect();
        let legacy = irlume_core::calib::fit(&ir_rows, &rgb_rows).expect("legacy ridge fits");
        let mut prof = irlume_core::storage::FaceProfile {
            name: "legacy".into(),
            scans,
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        prof.set_calib_for(SPACE, Some(legacy));
        let mut enr = irlume_core::storage::Enrollment::new("u");
        enr.profiles.push(prof);

        let mut probe = vec![0.0f32; dim];
        probe[0] = 1.0;
        let m = ir_match_in(
            irlume_core::storage::IR_RAW_SPACE,
            SPACE,
            false,
            &enr,
            &probe,
        );
        assert!(enr.profiles[0].ir_calibs_v2.is_empty());
        let cs = m
            .cross_spectral_best
            .as_ref()
            .expect("in-memory geodesic rescue expected");
        assert!(cs.score > 0.90, "expected rescue > 0.90, got {}", cs.score);
        assert_eq!(cs.who, "legacy");
    }

    #[test]
    fn q30_boundary_rejects_minus_one_even_when_f32_projection_rounds_up() {
        for (tau, is_rgb) in [
            (irlume_core::RGB_MATCH_THRESHOLD, true),
            (irlume_core::LIT_CROSS_SPECTRAL_BASE, false),
        ] {
            let thr_q30 = align::threshold_q30(tau);
            let minus_one = thr_q30 - 1;
            assert!(
                q30_to_f32(minus_one) >= tau,
                "f32 projection of threshold_q30 - 1 must falsely round up to >= {tau}"
            );
            for (target_q30, expect_grant) in [(minus_one, false), (thr_q30, true)] {
                let (probe_vec, tmpl_vec) = q30_exact_pair(target_q30);
                let mut enr = irlume_core::storage::Enrollment::new("u");
                if is_rgb {
                    enr.profiles.push(irlume_core::storage::FaceProfile {
                        name: "p".into(),
                        scans: vec![raw_pair_scan("s0", tmpl_vec, vec![0.0; 8])],
                        ir_calib: None,
                        ir_calibs: Default::default(),
                        ir_calibs_v2: Default::default(),
                    });
                    let verdict = lit_verdict(
                        &DecisionContext {
                            embed_space: SPACE,
                            ir_space: irlume_core::storage::IR_RAW_SPACE,
                            adapter: false,
                            rgb_base: tau,
                        },
                        &enr,
                        &LitProbe {
                            rgb: &probe_vec,
                            ir: None,
                            rgb_brightness: 120.0,
                            ir_brightness: 100.0,
                            sequential: false,
                        },
                    );
                    assert_eq!(
                        matches!(verdict.grant(), Some(LitGrant::Rgb { .. })),
                        expect_grant,
                        "rgb target={target_q30} thr={thr_q30}"
                    );
                } else {
                    let mut ir_orth = vec![0.0f32; 8];
                    ir_orth[7] = 1.0;
                    let mut prof = irlume_core::storage::FaceProfile {
                        name: "p".into(),
                        scans: vec![raw_pair_scan("s0", tmpl_vec, ir_orth)],
                        ir_calib: None,
                        ir_calibs: Default::default(),
                        ir_calibs_v2: Default::default(),
                    };
                    // Identity geodesic transform maps probe_vec straight into RGB space.
                    prof.set_calib_v2_for(
                        SPACE,
                        Some(
                            irlume_core::calib::IsometricCalibration::GeodesicTransportV1 {
                                u1: {
                                    let mut u = vec![0.0; 8];
                                    u[0] = 1.0;
                                    u
                                },
                                u2: vec![0.0; 8],
                                cos_theta: 1.0,
                                sin_theta: 0.0,
                                theta_rad: 0.0,
                                fitted_pairs: 3,
                            },
                        ),
                    );
                    enr.profiles.push(prof);
                    let verdict = lit_verdict(
                        &DecisionContext {
                            embed_space: SPACE,
                            ir_space: irlume_core::storage::IR_RAW_SPACE,
                            adapter: false,
                            rgb_base: irlume_core::RGB_MATCH_THRESHOLD,
                        },
                        &enr,
                        &LitProbe {
                            rgb: &[0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0],
                            ir: Some(&probe_vec),
                            rgb_brightness: 120.0,
                            ir_brightness: 100.0,
                            sequential: true,
                        },
                    );
                    assert_eq!(
                        matches!(verdict.grant(), Some(LitGrant::CrossSpectralBest { .. })),
                        expect_grant,
                        "cross_spectral target={target_q30} thr={thr_q30}"
                    );
                }
            }
        }
    }

    #[test]
    fn non_finite_and_oversized_probes_and_mismatched_templates_fail_closed() {
        let dim = 8;
        let scans = vec![
            raw_pair_scan("short", vec![1.0; 4], vec![1.0; 4]),
            raw_pair_scan("nan", vec![f32::NAN; dim], vec![f32::NAN; dim]),
            raw_pair_scan("inf", vec![f32::INFINITY; dim], vec![f32::INFINITY; dim]),
        ];
        let mut enr = irlume_core::storage::Enrollment::new("u");
        enr.profiles.push(irlume_core::storage::FaceProfile {
            name: "p".into(),
            scans,
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        });
        let valid_u = unit(dim, 1);
        let short_slice = [1.0f32; 4];
        let nan_slice = [f32::NAN; 8];
        let inf_slice = [f32::INFINITY; 8];
        let labeled: [(&str, &str, &[f32]); 3] = [
            ("short", "s", &short_slice),
            ("nan", "s", &nan_slice),
            ("inf", "s", &inf_slice),
        ];
        let oversized = vec![0.0f32; align::Q15_MAX_DIM + 1];
        for probe in [
            &[][..],
            &[f32::NAN; 8][..],
            &[f32::INFINITY; 8][..],
            oversized.as_slice(),
        ] {
            let (s, sq, who) = best_rgb(probe, &labeled);
            assert!(!s.is_finite() && sq.is_none() && who.is_empty());
            let m = ir_match_in(
                irlume_core::storage::IR_RAW_SPACE,
                SPACE,
                false,
                &enr,
                probe,
            );
            assert!(m.best_q30.is_none() && !m.best.is_finite() && m.best_who.is_empty());
            assert!(m.cross_spectral_best.is_none() && m.cross_spectral_centroid.is_none());
        }
        let (s, sq, who) = best_rgb(&valid_u, &labeled);
        assert!(!s.is_finite() && sq.is_none() && who.is_empty());
        let m = ir_match_in(
            irlume_core::storage::IR_RAW_SPACE,
            SPACE,
            false,
            &enr,
            &valid_u,
        );
        assert!(m.best_q30.is_none() && !m.best.is_finite());
        assert!(m.cross_spectral_best.is_none() && m.cross_spectral_centroid.is_none());
    }

    #[test]
    fn adapter_mode_suppresses_cross_spectral_arms_even_with_v2_or_synthetic_match() {
        let dim = 8;
        let scans: Vec<_> = (0..3)
            .map(|i| raw_pair_scan(&format!("s{i}"), unit(dim, i + 1), unit(dim, i + 1)))
            .collect();
        let ir_rows: Vec<_> = scans.iter().filter_map(|s| s.ir.clone()).collect();
        let rgb_rows: Vec<_> = scans.iter().map(|s| s.rgb.clone()).collect();
        let v2 = irlume_core::calib::fit_isometric(&ir_rows, &rgb_rows).expect("v2 fits");
        let mut prof = irlume_core::storage::FaceProfile {
            name: "p".into(),
            scans,
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        };
        prof.set_calib_v2_for(SPACE, Some(v2));
        let mut enr = irlume_core::storage::Enrollment::new("u");
        enr.profiles.push(prof);
        let m = ir_match_in(
            irlume_core::storage::IR_RAW_SPACE,
            SPACE,
            true,
            &enr,
            &unit(dim, 1),
        );
        assert!(m.cross_spectral_best.is_none());
        assert!(m.cross_spectral_centroid.is_none());
        assert_eq!(m.n_rgb_templates, 0);

        let synthetic = IrMatch {
            best: 0.0,
            best_q30: Some(0),
            best_who: "p".into(),
            n_templates: 3,
            centroid: None,
            n_rgb_templates: 3,
            cross_spectral_best: Some(Q30Candidate {
                score: 1.0,
                score_q30: align::Q30_SCALE,
                who: "p".into(),
            }),
            cross_spectral_centroid: Some(Q30Candidate {
                score: 1.0,
                score_q30: align::Q30_SCALE,
                who: "p".into(),
            }),
        };
        let arms = lit_ir_arms(0.0, 120.0, &synthetic, 100.0, true, true, 1);
        assert!(arms.cross_spectral_best_threshold.is_none());
        assert!(arms.cross_spectral_centroid_threshold.is_none());
        assert!(!arms.cross_spectral_best_passes);
        assert!(!arms.cross_spectral_centroid_passes);
        assert_eq!(arms.grant, None);
        let dark = dark_verdict(&synthetic, 1, true);
        assert!(dark.thresholds.cross_spectral_best.is_none());
        assert!(dark.thresholds.cross_spectral_centroid.is_none());
        assert!(!dark.cross_spectral_best);
        assert!(!dark.cross_spectral_centroid);
        assert!(dark.grant.is_none());
    }
}
