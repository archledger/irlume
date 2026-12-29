// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use crate::identity_arms::{
    ir_match_in, lit_verdict, DecisionContext, IrMatch, LitProbe, LitVerdict,
};
use irlume_core::calib::{self, IsometricCalibration};
use irlume_core::storage::{Enrollment, FaceProfile, FaceScan};
use irlume_vision::align;

const SPACE: &str = "embed:witness";
const IR_SPACE: &str = "raw";

pub(super) struct Inputs {
    pub(super) enrollment: Enrollment,
    pub(super) rgb: Vec<f32>,
    pub(super) ir: Vec<f32>,
    pub(super) ir_present: bool,
    pub(super) adapter: bool,
    pub(super) sequential: bool,
    pub(super) rgb_brightness: f32,
    pub(super) ir_brightness: f32,
}

impl Inputs {
    pub(super) fn set_rgb_scores(&mut self, score: f32) {
        for profile in &mut self.enrollment.profiles {
            for scan in &mut profile.scans {
                scan.rgb = vector(score);
            }
        }
    }

    pub(super) fn lit(&self) -> LitVerdict {
        lit_verdict(
            &DecisionContext {
                embed_space: SPACE,
                ir_space: IR_SPACE,
                adapter: self.adapter,
                rgb_base: irlume_core::RGB_MATCH_THRESHOLD,
            },
            &self.enrollment,
            &LitProbe {
                rgb: &self.rgb,
                ir: self.ir_present.then_some(self.ir.as_slice()),
                rgb_brightness: self.rgb_brightness,
                ir_brightness: self.ir_brightness,
                sequential: self.sequential,
            },
        )
    }

    pub(super) fn matched(&self) -> IrMatch {
        ir_match_in(IR_SPACE, SPACE, self.adapter, &self.enrollment, &self.ir)
    }
}

fn q30_probe() -> Vec<f32> {
    let mut p = vec![0.0f32; 8];
    p[0] = 32_760.0 / align::Q15_SCALE as f32;
    for slot in &mut p[1..5] {
        *slot = 1.0 / align::Q15_SCALE as f32;
    }
    let sum_sq: f64 = p[0..5].iter().map(|&v| f64::from(v) * f64::from(v)).sum();
    p[5] = (1.0 - sum_sq).max(0.0).sqrt() as f32;
    p
}

pub(super) fn q30_template(target_q30: i64) -> Vec<f32> {
    let q = (target_q30 + 16_380) / 32_760;
    let r = target_q30 - q * 32_760;
    let r1 = r / 4;
    let r2 = (r - r1) / 3;
    let r3 = (r - r1 - r2) / 2;
    let r4 = r - r1 - r2 - r3;

    let mut t = vec![0.0f32; 8];
    t[0] = q as f32 / align::Q15_SCALE as f32;
    t[1] = r1 as f32 / align::Q15_SCALE as f32;
    t[2] = r2 as f32 / align::Q15_SCALE as f32;
    t[3] = r3 as f32 / align::Q15_SCALE as f32;
    t[4] = r4 as f32 / align::Q15_SCALE as f32;
    let sum_sq: f64 = t[0..5].iter().map(|&v| f64::from(v) * f64::from(v)).sum();
    t[6] = (1.0 - sum_sq).max(0.0).sqrt() as f32;
    t
}

fn q30_centroid_pair(target_q30: i64) -> (Vec<f32>, Vec<f32>) {
    let base = q30_template(target_q30);
    let mut pos = vec![0.0f32; 8];
    for i in 0..7 {
        pos[i] = 0.5 * base[i];
    }
    pos[7] = (1.0f64 - 0.25).sqrt() as f32;
    let mut neg = pos.clone();
    neg[7] = -pos[7];
    (pos, neg)
}

fn orth_e5() -> Vec<f32> {
    let mut v = vec![0.0f32; 8];
    v[5] = 1.0;
    v
}

fn orth_e7() -> Vec<f32> {
    let mut v = vec![0.0f32; 8];
    v[7] = 1.0;
    v
}

fn identity_v2(fitted_pairs: usize) -> IsometricCalibration {
    let mut u1 = vec![0.0f32; 8];
    u1[0] = 1.0;
    IsometricCalibration::GeodesicTransportV1 {
        u1,
        u2: vec![0.0; 8],
        cos_theta: 1.0,
        sin_theta: 0.0,
        theta_rad: 0.0,
        fitted_pairs,
    }
}

fn vector(cosine: f32) -> Vec<f32> {
    let mut v = vec![0.0; 8];
    v[0] = cosine;
    let x = f64::from(cosine);
    let mut y = (1.0 - x * x).sqrt() as f32;
    if x * x + f64::from(y).powi(2) > 1.0 {
        y = y.next_down();
    }
    v[1] = y;
    v[2] = (1.0 - x * x - f64::from(y).powi(2)).sqrt() as f32;
    v
}

fn rotate_xy(v: &[f32], angle_rad: f64) -> Vec<f32> {
    let (s, c) = angle_rad.sin_cos();
    let mut out = v.to_vec();
    let x = f64::from(v[0]);
    let y = f64::from(v[1]);
    out[0] = (c * x - s * y) as f32;
    out[1] = (s * x + c * y) as f32;
    out
}

fn scan(rgb: Vec<f32>, ir: Vec<f32>) -> FaceScan {
    FaceScan {
        name: "synthetic".into(),
        rgb,
        ir: Some(ir),
        ir_space: Some(IR_SPACE.into()),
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

fn profile(name: &str, scans: Vec<FaceScan>) -> FaceProfile {
    FaceProfile {
        name: name.into(),
        scans,
        ir_calib: None,
        ir_calibs: Default::default(),
        ir_calibs_v2: Default::default(),
    }
}

fn inputs(profiles: Vec<FaceProfile>) -> Inputs {
    let mut enrollment = Enrollment::new("synthetic");
    enrollment.profiles = profiles;
    Inputs {
        enrollment,
        rgb: vector(1.0),
        ir: vector(1.0),
        ir_present: true,
        adapter: false,
        sequential: false,
        rgb_brightness: 130.0,
        ir_brightness: 110.0,
    }
}

pub(super) fn accumulation() -> Inputs {
    let mut v = vec![0.0; 512];
    for index in [0, 8, 248, 504] {
        v[index] = 0.5;
    }
    let mut input = inputs(vec![profile(
        "accumulation",
        vec![scan(v.clone(), v.clone())],
    )]);
    input.rgb = v.clone();
    input.ir = v;
    input
}

pub(super) fn provenance(mixed: bool) -> Inputs {
    let mut p = profile("provenance", vec![scan(vector(0.1), vector(0.4))]);
    p.set_calib_v2_for(SPACE, Some(identity_v2(3)));
    if mixed {
        let mut untagged = scan(vector(0.1), vector(0.9));
        untagged.ir_space = None;
        p.scans.push(untagged);
    }
    inputs(vec![p])
}

pub(super) fn fusion_winner(ir_score: f32, rgb_brightness: f32, ir_brightness: f32) -> Inputs {
    let mut input = inputs(vec![
        profile("ir-winner", vec![scan(vector(0.4), vector(ir_score))]),
        profile("rgb-winner", vec![scan(vector(0.5), vector(0.1))]),
    ]);
    input.rgb_brightness = rgb_brightness;
    input.ir_brightness = ir_brightness;
    input
}

pub(super) fn rgb_boundary_q30(count: usize, target_q30: i64) -> Inputs {
    let mut input = inputs(vec![profile(
        "rgb-boundary",
        vec![scan(q30_template(target_q30), orth_e7()); count],
    )]);
    input.rgb = q30_probe();
    input.ir = q30_probe();
    input
}

pub(super) fn fallback_boundary_q30(count: usize, target_q30: i64) -> Inputs {
    let mut scans = Vec::with_capacity(count);
    scans.push(scan(orth_e7(), q30_template(target_q30)));
    if count >= 2 {
        let neg: Vec<f32> = q30_template(target_q30).into_iter().map(|v| -v).collect();
        scans.push(scan(orth_e7(), neg));
    }
    for _ in 2..count {
        scans.push(scan(orth_e7(), orth_e7()));
    }
    let mut input = inputs(vec![profile("ir-boundary", scans)]);
    input.rgb = q30_probe();
    input.ir = q30_probe();
    input
}

pub(super) fn centroid_boundary_q30(profiles: usize, target_q30: i64) -> Inputs {
    let (positive, negative) = q30_centroid_pair(target_q30);
    let mut p = profile(
        "ir-centroid",
        vec![scan(orth_e7(), positive), scan(orth_e7(), negative)],
    );
    p.set_calib_v2_for(SPACE, Some(identity_v2(3)));
    let mut input = inputs(vec![p; profiles]);
    for (index, profile) in input.enrollment.profiles.iter_mut().enumerate().skip(1) {
        profile.name = format!("ir-centroid-{index}");
    }
    input.rgb = q30_probe();
    input.ir = q30_probe();
    input
}

pub(super) fn cross_spectral_best_boundary_q30(count: usize, target_q30: i64) -> Inputs {
    let mut scans = Vec::with_capacity(count);
    scans.push(scan(q30_template(target_q30), orth_e7()));
    if count >= 2 {
        let neg: Vec<f32> = q30_template(target_q30).into_iter().map(|v| -v).collect();
        scans.push(scan(neg, orth_e7()));
    }
    for _ in 2..count {
        scans.push(scan(orth_e7(), orth_e7()));
    }
    let mut p = profile("cs-best", scans);
    p.set_calib_v2_for(SPACE, Some(identity_v2(3)));
    let mut input = inputs(vec![p]);
    input.rgb = orth_e5();
    input.ir = q30_probe();
    input.ir_brightness = 100.0;
    input.rgb_brightness = 120.0;
    input
}

pub(super) fn cross_spectral_centroid_boundary_q30(profiles: usize, target_q30: i64) -> Inputs {
    let (positive, negative) = q30_centroid_pair(target_q30);
    let mut p = profile(
        "cs-centroid",
        vec![scan(positive, orth_e7()), scan(negative, orth_e7())],
    );
    p.set_calib_v2_for(SPACE, Some(identity_v2(3)));
    let mut input = inputs(vec![p; profiles]);
    for (index, profile) in input.enrollment.profiles.iter_mut().enumerate().skip(1) {
        profile.name = format!("cs-centroid-{index}");
    }
    input.rgb = orth_e5();
    input.ir = q30_probe();
    input.ir_brightness = 100.0;
    input.rgb_brightness = 120.0;
    input
}

pub(super) fn cross_spectral_rotated(use_procrustes: bool, legacy_ridge_only: bool) -> Inputs {
    let n = if use_procrustes { 9 } else { 5 };
    let angle = std::f64::consts::FRAC_PI_3;
    let scans: Vec<FaceScan> = (0..n)
        .map(|i| {
            let theta = -0.2 + 0.05 * i as f64;
            let mut ir = vec![0.0f32; 8];
            ir[0] = theta.cos() as f32;
            ir[1] = theta.sin() as f32;
            if use_procrustes && i % 2 == 1 {
                ir[2] = 0.05;
                if let Some(norm) = align::normalize_embedding(&ir) {
                    ir = norm;
                }
            }
            let rgb = rotate_xy(&ir, angle);
            scan(rgb, ir)
        })
        .collect();
    let ir_rows: Vec<_> = scans.iter().filter_map(|s| s.ir.clone()).collect();
    let rgb_rows: Vec<_> = scans.iter().map(|s| s.rgb.clone()).collect();
    let mut p = profile("rotated", scans);
    if legacy_ridge_only {
        if let Some(legacy) = calib::fit(&ir_rows, &rgb_rows) {
            p.set_calib_for(SPACE, Some(legacy));
        }
    } else if let Some(v2) = calib::fit_isometric(&ir_rows, &rgb_rows) {
        p.set_calib_v2_for(SPACE, Some(v2));
    }
    let mut input = inputs(vec![p]);
    let mut ir_probe = vec![0.0f32; 8];
    ir_probe[0] = 1.0;
    input.rgb = orth_e7();
    input.ir = ir_probe;
    input.sequential = true;
    input
}

pub(super) fn cross_spectral_precedence(kind: usize) -> Inputs {
    let high_q30 = align::threshold_q30(0.90);
    let t_high = q30_template(high_q30);
    let (t_pos, t_neg) = q30_centroid_pair(high_q30);
    let scans = match kind {
        0 => vec![scan(t_high.clone(), q30_probe()), scan(t_high, q30_probe())],
        1 => vec![scan(t_high.clone(), t_pos), scan(t_high, t_neg)],
        2 => vec![scan(t_high.clone(), orth_e7()), scan(t_high, orth_e7())],
        _ => vec![scan(t_pos, orth_e7()), scan(t_neg, orth_e7())],
    };
    let mut p = profile("precedence", scans);
    p.set_calib_v2_for(SPACE, Some(identity_v2(3)));
    let mut input = inputs(vec![p]);
    input.rgb = orth_e5();
    input.ir = q30_probe();
    input.sequential = true;
    input
}

pub(super) fn competing() -> Inputs {
    let mut input = centroid_boundary_q30(1, align::threshold_q30(0.95));
    input.enrollment.profiles.insert(
        0,
        profile(
            "ir-best",
            vec![scan(vector(0.4), q30_template(align::threshold_q30(0.8)))],
        ),
    );
    input
}

pub(super) fn rgb_priority() -> Inputs {
    let mut input = competing();
    input
        .enrollment
        .profiles
        .push(profile("rgb-winner", vec![scan(vector(0.9), orth_e7())]));
    input.rgb = vector(1.0);
    input
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Unavailable {
    NoProbe,
    NoTemplate,
    ForeignTag,
    ForeignRecognizer,
    WrongWidth,
    ZeroAdaptedProbe,
    Empty,
    MalformedCalibration,
}

pub(super) fn unavailable(kind: Unavailable) -> Inputs {
    let mut input = provenance(false);
    match kind {
        Unavailable::NoProbe => input.ir_present = false,
        Unavailable::NoTemplate => input.enrollment.profiles[0].scans[0].ir = None,
        Unavailable::ForeignTag => {
            input.enrollment.profiles[0].scans[0].ir_space = Some("foreign".into())
        }
        Unavailable::ForeignRecognizer => {
            input.enrollment.profiles[0].scans[0].embed_space = Some("foreign".into())
        }
        Unavailable::WrongWidth => input.enrollment.profiles[0].scans[0].ir = Some(vec![1.0]),
        Unavailable::ZeroAdaptedProbe => {
            input.ir.fill(0.0);
            input.adapter = true;
        }
        Unavailable::Empty => input.enrollment.profiles.clear(),
        Unavailable::MalformedCalibration => {
            let mut s = input.enrollment.profiles[0].scans[0].clone();
            input.enrollment.profiles[0].scans = vec![s.clone(), s.clone(), {
                s.name = "s2".into();
                s
            }];
            let mut bad_u1 = vec![0.0f32; 8];
            bad_u1[0] = 2.0;
            input.enrollment.profiles[0].set_calib_v2_for(
                SPACE,
                Some(IsometricCalibration::GeodesicTransportV1 {
                    u1: bad_u1,
                    u2: vec![0.0; 8],
                    cos_theta: 1.0,
                    sin_theta: 0.0,
                    theta_rad: 0.0,
                    fitted_pairs: 3,
                }),
            );
        }
    }
    input
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_arms::{
        arm_threshold, dark_verdict, q30_to_f32, DarkGrant, LitGrant, ThresholdArm,
    };

    #[test]
    fn production_width_witness_uses_successive_accumulation_chunks() {
        let mut input = accumulation();
        assert_eq!(input.rgb.len(), 512);
        let lit = input.lit();
        assert_eq!(lit.rgb.score.to_bits(), 1.0f32.to_bits());
        assert!(matches!(
            lit.grant(),
            Some(LitGrant::Rgb {
                who: "accumulation",
                ..
            })
        ));
        input.sequential = true;
        let lit = input.lit();
        assert!(lit.rgb.deferred);
        assert_eq!(
            lit.ir.as_ref().unwrap().matched.best.to_bits(),
            1.0f32.to_bits()
        );
        assert!(matches!(
            lit.grant(),
            Some(LitGrant::Fallback {
                who: "accumulation",
                ..
            })
        ));
        let matched = input.matched();
        assert!(matches!(
            dark_verdict(&matched, 1, false).grant,
            Some(DarkGrant::Best {
                score: 1.0,
                who: "accumulation"
            })
        ));
    }

    #[test]
    fn mixed_provenance_withholds_a_distinguishable_calibration() {
        let calibrated = provenance(false).matched();
        let raw = provenance(true).matched();
        assert_eq!(calibrated.n_templates, 1);
        assert_eq!(raw.n_templates, 1);
        assert_eq!(calibrated.best_q30, raw.best_q30);
        assert!(calibrated.centroid.is_some());
        assert!(calibrated.cross_spectral_best.is_some());
        assert!(raw.centroid.is_none());
        assert!(raw.cross_spectral_best.is_none());
        assert!(raw.cross_spectral_centroid.is_none());
        assert_eq!(raw.best_who, "provenance");
    }

    #[test]
    fn all_fixed_fusion_winners_and_the_tie_are_observable() {
        for ir_score in [0.4, 0.5, 0.6] {
            for rgb_brightness in [60.0, 130.0] {
                for ir_brightness in [35.0, 110.0] {
                    let input = fusion_winner(ir_score, rgb_brightness, ir_brightness);
                    let lit = input.lit();
                    let expected = if ir_score < 0.5 {
                        "rgb-winner"
                    } else {
                        "ir-winner"
                    };
                    assert!((lit.rgb.score - 0.5).abs() < 1e-4);
                    assert!((lit.ir.as_ref().unwrap().matched.best - ir_score).abs() < 1e-4);
                    assert!(
                        matches!(lit.grant(), Some(LitGrant::Fusion { who, .. }) if who == expected)
                    );
                }
            }
        }
    }

    #[test]
    fn matched_boundary_scores_remain_exact_with_and_without_normalization() {
        for count in [1, 17, 90, 102] {
            let threshold = arm_threshold(
                ThresholdArm::Rgb {
                    base: irlume_core::RGB_MATCH_THRESHOLD,
                },
                count,
            );
            let thr_q30 = align::threshold_q30(threshold);
            for score_q30 in [thr_q30 - 1, thr_q30, thr_q30 + 1] {
                let lit = rgb_boundary_q30(count, score_q30).lit();
                assert_eq!(lit.rgb.score_q30, Some(score_q30));
                assert_eq!(lit.rgb.score.to_bits(), q30_to_f32(score_q30).to_bits());
                assert_eq!(lit.rgb.grants, score_q30 >= thr_q30);
            }
            for adapter in [false, true] {
                let threshold = arm_threshold(ThresholdArm::LitFallback { adapter }, count);
                let thr_q30 = align::threshold_q30(threshold);
                for score_q30 in [thr_q30 - 1, thr_q30, thr_q30 + 1] {
                    for sequential in [false, true] {
                        let mut input = fallback_boundary_q30(count, score_q30);
                        input.adapter = adapter;
                        input.sequential = sequential;
                        let lit = input.lit();
                        let matched = &lit.ir.as_ref().unwrap().matched;
                        assert_eq!(matched.best_q30, Some(score_q30));
                        assert_eq!(matched.n_templates, count);
                        assert_eq!(
                            matches!(lit.grant(), Some(LitGrant::Fallback { .. })),
                            score_q30 >= thr_q30
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn normalized_centroid_boundaries_remain_exact() {
        for count in [1, 2, 3] {
            let threshold = arm_threshold(ThresholdArm::LitCentroid { adapter: false }, count);
            let thr_q30 = align::threshold_q30(threshold);
            for score_q30 in [thr_q30 - 1, thr_q30, thr_q30 + 1] {
                for sequential in [false, true] {
                    let mut input = centroid_boundary_q30(count, score_q30);
                    input.sequential = sequential;
                    let lit = input.lit();
                    let matched = &lit.ir.as_ref().unwrap().matched;
                    assert!(matched.best < 0.4);
                    assert_eq!(matched.centroid.as_ref().unwrap().score_q30, score_q30);
                    assert_eq!(
                        matches!(lit.grant(), Some(LitGrant::Centroid { .. })),
                        score_q30 >= thr_q30
                    );
                }
            }
        }
    }

    #[test]
    fn calibrated_profile_ties_keep_the_first_distinct_name() {
        for count in [2, 3] {
            let input = centroid_boundary_q30(count, align::threshold_q30(0.95));
            assert_ne!(
                input.enrollment.profiles[0].name,
                input.enrollment.profiles[1].name
            );
            let matched = input.matched();
            assert_eq!(matched.centroid.as_ref().unwrap().who, "ir-centroid");
            assert!(matches!(
                input.lit().grant(),
                Some(LitGrant::Centroid {
                    who: "ir-centroid",
                    ..
                })
            ));
        }
    }

    #[test]
    fn priorities_have_distinct_successful_alternatives() {
        let mut input = competing();
        let mut orth_e6 = vec![0.0f32; 8];
        orth_e6[6] = 1.0;
        input.rgb = orth_e6;
        let lit = input.lit();
        let ir = lit.ir.as_ref().unwrap();
        assert!(ir.arms.fallback_passes);
        assert!(ir.arms.centroid_passes);
        assert_eq!(ir.matched.best_who, "ir-best");
        assert_eq!(ir.matched.centroid.as_ref().unwrap().who, "ir-centroid");
        assert!(matches!(
            lit.grant(),
            Some(LitGrant::Fallback { who: "ir-best", .. })
        ));
        input.sequential = true;
        let lit = input.lit();
        assert!(matches!(
            lit.grant(),
            Some(LitGrant::Fallback { who: "ir-best", .. })
        ));
        let mut input = rgb_priority();
        input.rgb = vector(1.0);
        let lit = input.lit();
        assert!(lit.ir.is_none());
        assert!(matches!(
            lit.grant(),
            Some(LitGrant::Rgb {
                who: "rgb-winner",
                ..
            })
        ));
        assert!(matches!(
            dark_verdict(&input.matched(), 3, false).grant,
            Some(DarkGrant::Best { who: "ir-best", .. })
        ));
    }

    #[test]
    fn unavailable_ir_layouts_keep_their_expected_refusals() {
        for kind in [
            Unavailable::NoProbe,
            Unavailable::NoTemplate,
            Unavailable::ForeignTag,
            Unavailable::ForeignRecognizer,
            Unavailable::WrongWidth,
            Unavailable::ZeroAdaptedProbe,
            Unavailable::Empty,
        ] {
            let input = unavailable(kind);
            assert!(input.lit().grant().is_none());
        }
        let input = unavailable(Unavailable::MalformedCalibration);
        let matched = input.matched();
        assert_eq!(matched.n_templates, 3);
        assert!(matched.centroid.is_none());
        assert!(matched.cross_spectral_best.is_none());
        assert!(matched.cross_spectral_centroid.is_none());
    }
}
