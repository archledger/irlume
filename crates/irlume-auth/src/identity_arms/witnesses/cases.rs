// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::{encoding, inputs, Collector, WitnessError};
use crate::identity_arms::{
    arm_threshold, dark_verdict, q30_to_f32, DarkGrant, IrMatch, LitGrant, LitVerdict,
    Q30Candidate, ThresholdArm,
};
use irlume_core::fusion;
use irlume_vision::align;

fn neighbors(value: f32) -> [f32; 3] {
    [value.next_down(), value, value.next_up()]
}

fn q30_neighbors(threshold: f32) -> (i64, [i64; 3]) {
    let thr = align::threshold_q30(threshold);
    (thr, [thr - 1, thr, thr + 1])
}

fn arm(value: &LitVerdict) -> u8 {
    match value.grant() {
        None => 0,
        Some(LitGrant::Rgb { .. }) => 1,
        Some(LitGrant::Fusion { .. }) => 2,
        Some(LitGrant::Fallback { .. }) => 3,
        Some(LitGrant::Centroid { .. }) => 4,
        Some(LitGrant::CrossSpectralBest { .. }) => 5,
        Some(LitGrant::CrossSpectralCentroid { .. }) => 6,
    }
}

pub(super) fn boundaries(out: &mut Collector) -> Result<(), WitnessError> {
    for count in [1, 17, 90, 102] {
        let threshold = arm_threshold(
            ThresholdArm::Rgb {
                base: irlume_core::RGB_MATCH_THRESHOLD,
            },
            count,
        );
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            for sequential in [false, true] {
                let mut input = inputs::rgb_boundary_q30(count, score_q30);
                input.sequential = sequential;
                out.input(0, &input, |lit, _| {
                    lit.rgb.score_q30 == Some(score_q30)
                        && lit.rgb.templates == count
                        && arm(lit) == u8::from(!sequential && score_q30 >= thr_q30)
                        && lit.rgb.deferred == (sequential && score_q30 >= thr_q30)
                })?;
            }
        }
    }
    for count in [1, 17, 90, 102] {
        for adapter in [false, true] {
            let threshold = arm_threshold(ThresholdArm::LitFallback { adapter }, count);
            let (thr_q30, scores) = q30_neighbors(threshold);
            for score_q30 in scores {
                for sequential in [false, true] {
                    let mut input = inputs::fallback_boundary_q30(count, score_q30);
                    input.adapter = adapter;
                    input.sequential = sequential;
                    out.input(1, &input, |lit, matched| {
                        matched.is_some_and(|m| {
                            m.n_templates == count && m.best_q30 == Some(score_q30)
                        }) && arm(lit) == if score_q30 >= thr_q30 { 3 } else { 0 }
                    })?;
                }
            }
        }
    }
    for profiles in [1, 2, 3] {
        let threshold = arm_threshold(ThresholdArm::LitCentroid { adapter: false }, profiles);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            for sequential in [false, true] {
                let mut input = inputs::centroid_boundary_q30(profiles, score_q30);
                input.sequential = sequential;
                out.input(2, &input, |lit, matched| {
                    matched.is_some_and(|m| {
                        m.best < 0.4
                            && m.centroid
                                .as_ref()
                                .is_some_and(|c| c.score_q30 == score_q30 && c.who == "ir-centroid")
                    }) && arm(lit) == if score_q30 >= thr_q30 { 4 } else { 0 }
                })?;
            }
        }
    }
    for count in [1, 17, 90, 102] {
        for adapter in [false, true] {
            let threshold = arm_threshold(ThresholdArm::DarkBest { adapter }, count);
            let (thr_q30, scores) = q30_neighbors(threshold);
            for score_q30 in scores {
                let mut input = inputs::fallback_boundary_q30(count, score_q30);
                input.adapter = adapter;
                out.input(3, &input, |_, matched| {
                    matched.is_some_and(|m| {
                        m.best_q30 == Some(score_q30)
                            && dark_verdict(m, 1, adapter).best == (score_q30 >= thr_q30)
                    })
                })?;
            }
        }
    }
    for profiles in [1, 2, 3] {
        let threshold = arm_threshold(ThresholdArm::DarkCentroid { adapter: false }, profiles);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            let input = inputs::centroid_boundary_q30(profiles, score_q30);
            out.input(4, &input, |_, matched| {
                matched.is_some_and(|m| {
                    m.best < 0.4
                        && m.centroid
                            .as_ref()
                            .is_some_and(|c| c.score_q30 == score_q30 && c.who == "ir-centroid")
                        && dark_verdict(m, profiles, false).centroid == (score_q30 >= thr_q30)
                })
            })?;
        }
    }
    Ok(())
}

pub(super) fn dark_grid(out: &mut Collector) -> Result<(), WitnessError> {
    for count in [0, 1, 3, 90, 102] {
        for profiles in [1, 2, 3] {
            for adapter in [false, true] {
                let best_threshold = arm_threshold(ThresholdArm::DarkBest { adapter }, count);
                let centroid_threshold =
                    arm_threshold(ThresholdArm::DarkCentroid { adapter }, profiles);
                let (best_thr_q30, best_scores) = q30_neighbors(best_threshold);
                let (cent_thr_q30, cent_scores) = q30_neighbors(centroid_threshold);
                for score_q30 in best_scores {
                    for centroid_q30 in [
                        None,
                        Some(cent_scores[0]),
                        Some(cent_scores[1]),
                        Some(cent_scores[2]),
                    ] {
                        let matched = IrMatch {
                            best: q30_to_f32(score_q30),
                            best_q30: Some(score_q30),
                            best_who: "ir-best".into(),
                            n_templates: count,
                            centroid: centroid_q30.map(|q| Q30Candidate {
                                score: q30_to_f32(q),
                                score_q30: q,
                                who: "ir-centroid".into(),
                            }),
                            n_rgb_templates: 0,
                            cross_spectral_best: None,
                            cross_spectral_centroid: None,
                        };
                        let verdict = dark_verdict(&matched, profiles, adapter);
                        let best = count > 0 && score_q30 >= best_thr_q30;
                        let center = count > 0 && centroid_q30.is_some_and(|q| q >= cent_thr_q30);
                        let selected = match verdict.grant {
                            Some(DarkGrant::Best { score: got, who }) => {
                                best && got.to_bits() == q30_to_f32(score_q30).to_bits()
                                    && who == "ir-best"
                            }
                            Some(DarkGrant::Centroid { score: got, who }) => {
                                !best
                                    && center
                                    && centroid_q30
                                        .is_some_and(|q| q30_to_f32(q).to_bits() == got.to_bits())
                                    && who == "ir-centroid"
                            }
                            Some(
                                DarkGrant::CrossSpectralBest { .. }
                                | DarkGrant::CrossSpectralCentroid { .. },
                            ) => false,
                            None => !best && !center,
                        };
                        if verdict.best != best || verdict.centroid != center || !selected {
                            return Err(WitnessError::MissingCoverage);
                        }
                        let mut bytes = encoding::Writer::default();
                        bytes.count(profiles)?;
                        bytes.boolean(adapter);
                        encoding::matched(&mut bytes, &matched)?;
                        encoding::dark(&mut bytes, &verdict)?;
                        out.push(5, bytes)?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn fusion_boundaries(out: &mut Collector) -> Result<(), WitnessError> {
    let floor = fusion::FUSION_MIN_PER_MODALITY_PROB;
    let threshold = fusion::FUSION_PROB_THRESHOLD;
    let mut samples = Vec::with_capacity(11);
    for p in neighbors(floor) {
        samples.push((p, 0.0, 0.9, 1.0, p >= floor, None));
    }
    for p in neighbors(floor) {
        samples.push((0.9, 1.0, p, 0.25, p >= floor, None));
    }
    for p in neighbors(threshold) {
        samples.push((p, 1.0, p, 1.0, p >= threshold, Some(p)));
    }
    for w in [0.0, f32::MIN_POSITIVE] {
        samples.push((1.0, 1.0, 1.0, w, w > 0.0, None));
    }
    for (rgb, wrgb, ir, wir, grants, exact) in samples {
        let result = fusion::fuse(rgb, wrgb, ir, wir);
        if result.grant != grants
            || exact.is_some_and(|p| result.prob.to_bits() != p.to_bits())
            || result.p_rgb.to_bits() != rgb.to_bits()
            || result.p_ir.to_bits() != ir.to_bits()
        {
            return Err(WitnessError::MissingCoverage);
        }
        let mut bytes = encoding::Writer::default();
        for v in [rgb, wrgb, ir, wir] {
            bytes.float(v);
        }
        encoding::fusion(&mut bytes, &result);
        out.push(6, bytes)?;
    }
    Ok(())
}

pub(super) fn scenarios(out: &mut Collector) -> Result<(), WitnessError> {
    for ir in [0.4, 0.5, 0.6] {
        for rgb_brightness in [60.0, 130.0] {
            for ir_brightness in [35.0, 110.0] {
                let input = inputs::fusion_winner(ir, rgb_brightness, ir_brightness);
                out.input(7, &input, |lit, _| {
                    let who = if ir < 0.5 { "rgb-winner" } else { "ir-winner" };
                    (lit.rgb.score - 0.5).abs() < 1e-4
                        && lit
                            .ir
                            .as_ref()
                            .is_some_and(|r| (r.matched.best - ir).abs() < 1e-4)
                        && matches!(lit.grant(), Some(LitGrant::Fusion { who: got, .. }) if got == who)
                })?;
            }
        }
    }
    for kind in 0..5 {
        let mut input = if kind == 0 {
            inputs::rgb_priority()
        } else if kind == 4 {
            inputs::centroid_boundary_q30(1, align::threshold_q30(0.95))
        } else {
            inputs::competing()
        };
        if kind == 2 {
            input.sequential = true;
        }
        if kind == 3 {
            input.set_rgb_scores(0.1);
        }
        out.input(8, &input, |lit, matched| {
            let Some(m) = matched else { return false };
            let alternative = crate::identity_arms::lit_ir_arms(
                lit.rgb.score,
                input.rgb_brightness,
                m,
                input.ir_brightness,
                input.sequential,
                input.adapter,
                input.enrollment.profiles.len(),
            );
            if !alternative.centroid_passes {
                return false;
            }
            if kind == 4 {
                return !alternative.fallback_passes && arm(lit) == 4;
            }
            let competing = alternative.fallback_passes
                && m.centroid.as_ref().is_some_and(|c| c.who != m.best_who);
            let expected = [1, 2, 3, 3][kind];
            competing
                && arm(lit) == expected
                && match kind {
                    0 => lit.ir.is_none() && alternative.fusion.grant && lit.rgb.who != m.best_who,
                    1 => alternative.fusion.grant,
                    2 => lit.ir.as_ref().is_some_and(|ir| ir.fusion_deferred),
                    3 => !alternative.fusion.grant,
                    _ => false,
                }
        })?;
    }
    for adapter in [false, true] {
        for sequential in [false, true] {
            let mut input = inputs::accumulation();
            input.adapter = adapter;
            input.sequential = sequential;
            out.input(9, &input, |lit, matched| {
                lit.rgb.score.to_bits() == 1.0f32.to_bits()
                    && matched
                        .is_some_and(|m| m.n_templates == 1 && m.best.to_bits() == 1.0f32.to_bits())
                    && arm(lit) == if sequential { 3 } else { 1 }
            })?;
        }
    }
    for mixed in [false, true] {
        for adapter in [false, true] {
            let mut input = inputs::provenance(mixed);
            input.adapter = adapter;
            out.input(10, &input, |_, matched| {
                matched.is_some_and(|m| {
                    m.n_templates == 1
                        && if mixed || adapter {
                            m.centroid.is_none()
                                && m.cross_spectral_best.is_none()
                                && m.cross_spectral_centroid.is_none()
                        } else {
                            m.centroid.is_some() && m.cross_spectral_best.is_some()
                        }
                })
            })?;
        }
    }
    use inputs::Unavailable;
    for kind in [
        Unavailable::NoProbe,
        Unavailable::NoTemplate,
        Unavailable::ForeignTag,
        Unavailable::ForeignRecognizer,
        Unavailable::WrongWidth,
        Unavailable::ZeroAdaptedProbe,
        Unavailable::Empty,
        Unavailable::MalformedCalibration,
    ] {
        let input = inputs::unavailable(kind);
        out.input(11, &input, |lit, matched| {
            arm(lit) == 0
                && match kind {
                    Unavailable::NoProbe => matched.is_none() && lit.ir.is_none(),
                    Unavailable::NoTemplate
                    | Unavailable::ForeignTag
                    | Unavailable::ForeignRecognizer
                    | Unavailable::WrongWidth
                    | Unavailable::Empty => {
                        matched.is_some_and(|m| m.n_templates == 0) && lit.ir.is_none()
                    }
                    Unavailable::ZeroAdaptedProbe => {
                        matched.is_some_and(|m| m.n_templates == 1 && !m.best.is_finite())
                    }
                    Unavailable::MalformedCalibration => matched.is_some_and(|m| {
                        m.n_templates == 3
                            && m.centroid.is_none()
                            && m.cross_spectral_best.is_none()
                            && m.cross_spectral_centroid.is_none()
                    }),
                }
        })?;
    }
    Ok(())
}

pub(super) fn cross_spectral(out: &mut Collector) -> Result<(), WitnessError> {
    // Family 12: LitCrossSpectralBest boundaries.
    for count in [1, 17, 90, 102] {
        let threshold = arm_threshold(ThresholdArm::LitCrossSpectralBest, count);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            for sequential in [false, true] {
                let mut input = inputs::cross_spectral_best_boundary_q30(count, score_q30);
                input.sequential = sequential;
                out.input(12, &input, |lit, matched| {
                    matched.is_some_and(|m| {
                        m.n_rgb_templates == count
                            && m.cross_spectral_best
                                .as_ref()
                                .is_some_and(|c| c.score_q30 == score_q30)
                    }) && arm(lit) == if score_q30 >= thr_q30 { 5 } else { 0 }
                })?;
            }
        }
    }
    // Family 13: LitCrossSpectralCentroid boundaries.
    for profiles in [1, 2, 3] {
        let threshold = arm_threshold(ThresholdArm::LitCrossSpectralCentroid, profiles);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            for sequential in [false, true] {
                let mut input = inputs::cross_spectral_centroid_boundary_q30(profiles, score_q30);
                input.sequential = sequential;
                out.input(13, &input, |lit, matched| {
                    matched.is_some_and(|m| {
                        m.cross_spectral_centroid
                            .as_ref()
                            .is_some_and(|c| c.score_q30 == score_q30 && c.who == "cs-centroid")
                    }) && arm(lit) == if score_q30 >= thr_q30 { 6 } else { 0 }
                })?;
            }
        }
    }
    // Family 14: DarkCrossSpectralBest boundaries.
    for count in [1, 17, 90, 102] {
        let threshold = arm_threshold(ThresholdArm::DarkCrossSpectralBest, count);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            let input = inputs::cross_spectral_best_boundary_q30(count, score_q30);
            out.input(14, &input, |_, matched| {
                matched.is_some_and(|m| {
                    m.n_rgb_templates == count
                        && m.cross_spectral_best
                            .as_ref()
                            .is_some_and(|c| c.score_q30 == score_q30)
                        && dark_verdict(m, 1, false).cross_spectral_best == (score_q30 >= thr_q30)
                })
            })?;
        }
    }
    // Family 15: DarkCrossSpectralCentroid boundaries + SO(d) rescue scenarios + precedence.
    for profiles in [1, 2, 3] {
        let threshold = arm_threshold(ThresholdArm::DarkCrossSpectralCentroid, profiles);
        let (thr_q30, scores) = q30_neighbors(threshold);
        for score_q30 in scores {
            let input = inputs::cross_spectral_centroid_boundary_q30(profiles, score_q30);
            out.input(15, &input, |_, matched| {
                matched.is_some_and(|m| {
                    m.cross_spectral_centroid
                        .as_ref()
                        .is_some_and(|c| c.score_q30 == score_q30)
                        && dark_verdict(m, profiles, false).cross_spectral_centroid
                            == (score_q30 >= thr_q30)
                })
            })?;
        }
    }
    // Non-identity GeodesicTransportV1 and ProcrustesSubspaceV1 rescue.
    for use_procrustes in [false, true] {
        let input = inputs::cross_spectral_rotated(use_procrustes, false);
        out.input(15, &input, |lit, matched| {
            matched.is_some_and(|m| {
                m.cross_spectral_best
                    .as_ref()
                    .is_some_and(|c| c.score > 0.90)
                    && matches!(
                        dark_verdict(m, 1, false).grant,
                        Some(DarkGrant::Best { .. } | DarkGrant::CrossSpectralBest { .. })
                    )
            }) && lit.grant().is_some()
        })?;
    }
    // Legacy-ridge upgrade derives isometric rescue in memory without mutation.
    let legacy = inputs::cross_spectral_rotated(false, true);
    out.input(15, &legacy, |lit, matched| {
        legacy.enrollment.profiles[0].ir_calibs_v2.is_empty()
            && matched.is_some_and(|m| {
                m.cross_spectral_best
                    .as_ref()
                    .is_some_and(|c| c.score > 0.90)
            })
            && lit.grant().is_some()
    })?;
    // Mixed-provenance withholding of both centroid and cross-spectral.
    let mixed = inputs::provenance(true);
    out.input(15, &mixed, |lit, matched| {
        arm(lit) == 0
            && matched.is_some_and(|m| {
                m.centroid.is_none()
                    && m.cross_spectral_best.is_none()
                    && m.cross_spectral_centroid.is_none()
            })
    })?;
    // Malformed stored ir_calibs_v2 fails closed without re-fit.
    let malformed = inputs::unavailable(inputs::Unavailable::MalformedCalibration);
    out.input(15, &malformed, |lit, matched| {
        arm(lit) == 0
            && matched.is_some_and(|m| {
                m.n_templates == 3
                    && m.centroid.is_none()
                    && m.cross_spectral_best.is_none()
                    && m.cross_spectral_centroid.is_none()
            })
    })?;
    // Precedence: Fallback > Centroid > CrossSpectralBest > CrossSpectralCentroid.
    for (kind, expected_lit, check_dark) in [(0usize, 3u8, 1u8), (1, 4, 2), (2, 5, 3), (3, 6, 4)] {
        let input = inputs::cross_spectral_precedence(kind);
        out.input(15, &input, |lit, matched| {
            let dark_tag = matched.map_or(0, |m| match dark_verdict(m, 1, false).grant {
                None => 0,
                Some(DarkGrant::Best { .. }) => 1,
                Some(DarkGrant::Centroid { .. }) => 2,
                Some(DarkGrant::CrossSpectralBest { .. }) => 3,
                Some(DarkGrant::CrossSpectralCentroid { .. }) => 4,
            });
            arm(lit) == expected_lit && dark_tag == check_dark
        })?;
    }
    Ok(())
}
