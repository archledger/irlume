# ADR-0051: Exact algebraic 3-of-5 RGB ViT early-spoof short-circuit and Phase 3A shadow remediation

## Status

Accepted (2026-12-29). Amends [ADR-0001](0001-liveness-pad-strategy.md),
[ADR-0013](0013-ship-pad-models-default-on.md), and
[ADR-0020](0020-managed-concurrent-pad-collection.md). Builds on
[ADR-0008](0008-privacy-bounded-diagnostics.md),
[ADR-0014](0014-schedule-aware-pairing-budget.md),
[ADR-0016](0016-securedark-ir-path.md),
[ADR-0017](0017-no-adaptive-enrollment.md),
[ADR-0019](0019-fail-closed-pad-availability.md),
[ADR-0024](0024-multi-camera-enrollment.md),
[ADR-0049](0049-q15-matching-and-ofiq-quality-spine.md), and
[ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md).

## Context

Under [ADR-0013](0013-ship-pad-models-default-on.md) and
[ADR-0020](0020-managed-concurrent-pad-collection.md), RGB ViT PAD
(`liveness_vit.onnx`) collects five fresh finite scores (`VIT_PAD_VOTE_N = 5`)
before evaluating the five-frame median against `VIT_PAD_THRESHOLD = 0.55`.
Because `vit_vote_denies` previously abstained for every prefix shorter than
five scores, even a presentation attack whose first three frames all cross
`0.55` still captured and scored Votes 4 and 5 (including Vote-4 speculative
ArcFace work when eligible and Vote-5 Track 2.2 FaceMesh work on managed pairs)
despite the five-frame median already being mathematically determined to deny.

Multi-corpus and hardware qualification across 2,484 PAD sequences (16,094
frames across 9 corpora, including 521 qualified `>= 5`-frame consecutive 30
fps RGB videos), 199 attended paired RGB+IR hardware trials (Logitech BRIO
`046d:085e` and ASUS UX5406S `3277:0059`), and 13,177 face recognition and OFIQ
embeddings (detailed in
[`2026-12-29-phase3b-pad-fusion-and-sequential-qualification.md`](../../pad-results/2026-12-29-phase3b-pad-fusion-and-sequential-qualification.md))
established both what is safe to activate now and what must remain deferred:

1. **High temporal correlation at 30 fps:** Consecutive RGB video frames exhibit
   lag-1 autocorrelation `rho_1 = 0.9760` (`ICC = 0.9694`, effective 5-frame
   sample size `N_eff(5) = 1.03`) on live videos and `rho_1 = 0.9868`
   (`ICC = 0.9840`, `N_eff(5) = 1.01`) on spoof videos. Naive frame-product
   e-processes for early live acceptance (`t < 5`) are statistically invalid,
   and genuine grants must retain the complete five-vote window.
2. **Exact algebraic early-spoof stopping:** For any uninterrupted finite
   five-score window `(v_1, ..., v_5)`, the order-statistic identity
   `|{i : v_i >= 0.55}| >= 3 <=> median_5 >= 0.55` is exact and
   distribution-free. Short-circuiting as soon as 3 of the first `< 5` finite
   scores reach `0.55` stops `166/170` (`97.6%`) of ViT-caught spoofs early
   (`t=3: 159`, `t=4: 7`, `t=5: 4`), cutting mean spoof frames from `5.000` to
   `3.088` (`-38.2%`) with `0/217` (`0.00%` exact) added live false denies on
   uninterrupted five-vote windows.
3. **Why active multi-cue PAD fusion, PSDA identity, and CTM drift blocking stay
   deferred:**
   - **Active multi-cue PAD LLR fusion:** On default-on hardware (ViT + FLIR +
     ADR-0050 Track 2.2) and WMCA five-frame median (`med5`), a deny-only
     multi-cue veto yielded `0` incremental catches while cross-examination
     against committed multi-subject live baselines ([ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md)
     277-subject CBSR/OULU-CASIA glare tails at `huber 0.413..0.439`,
     [ADR-0013](0013-ship-pad-models-default-on.md) Zenbook `0.502` / ThinkPad
     T480 `0.507` / LFW `16.69% >= 0.50` alongside genuine FLIR up to `0.702`
     and BRIO cold-start `ae_sync` spikes `0.810..0.970`) demonstrated real
     false-deny collisions on genuine users. Multi-subject (`>= 10` subjects)
     paired RGB+IR+photometry calibration is required before activating joint
     multi-cue fusion.
   - **PSDA vMF identity matcher:** `glintr100.onnx` shows a 3x shift in
     intrinsic spherical dimensionality across cameras (`d_eff = 83..240` vs
     `512`), `0.00%` `FNMR@1e-3` gain over Phase 1B Q15 `max_cos`, severe
     `N = 1..20` multi-template threshold collapse (`+20.79 -> -19.60`), and
     20x within-group FairFace FMR spread across 7 racial strata.
   - **Active CTM drift blocking & online ACI:** Frozen-reference CTM exhibits
     Conformal Blindness on WMCA 3D `flexible_silicone` (`max_log_e = 0.73`)
     and `rigid_mask` (`1.09`), `irlumed` has no Clean-BOM `n >= 500`
     per-camera `D_0` baseline pool, and online ACI violates
     [ADR-0017](0017-no-adaptive-enrollment.md).

## Decision

### 1. Exact algebraic 3-of-5 RGB ViT early-spoof short-circuit

- Preserve `pub fn irlume_auth::vit_vote_denies(scores: &[f32]) -> bool`
  unchanged so all existing full-window and sliding-window contracts remain
  intact.
- Add `pub fn irlume_auth::vit_vote_early_spoof_guaranteed(scores: &[f32]) -> bool`:
  returns `true` if and only if `scores.len() < VIT_PAD_VOTE_N`, every entry
  in `scores` is finite, and at least `VIT_PAD_VOTE_N / 2 + 1` (`3`) entries
  are `>= VIT_PAD_THRESHOLD` (`0.55`). Returns `false` once
  `scores.len() >= VIT_PAD_VOTE_N` (handing sliding-window control exclusively
  to `vit_vote_denies`) and returns `false` on any slice containing `NaN` or
  `+/-INFINITY` (strictly fail-neutral).
- Wire early-spoof short-circuiting into paired RGB+IR settlement
  (`Engine::settle_rgb_pad_with_ir_status`, called by
  `Engine::assess_pair_with_guidance` and `test_support::settle_fixture`) and
  RGB-only settlement (`settle_rgb_only_pad_and_trace`). Genuine live grants
  still require all five votes (`self.vit_scores.len() >= VIT_PAD_VOTE_N` in
  `qualify_rgb_pad_evidence`), and non-`Live` assessments continue clearing the
  vote ring unconditionally via `clear_pad_vote_state()`.
- Distinguish early short-circuit denials from five-frame median denials in
  debug logs (`IRLUME_LOG=debug|trace|1`):
  `pad-vit: early 3-of-5 spoof majority >= 0.55; downgrading Live to Spoof` vs
  `pad-vit: 5-frame median >= 0.55; downgrading Live to Spoof`.
- **Route behavior:**
  - **Managed concurrent pairs ([ADR-0020](0020-managed-concurrent-pad-collection.md)):**
    Vote 3 or Vote 4 early-spoof stops capture immediately (skipping Votes 4
    and 5 capture, Vote-4 speculative ArcFace, and Vote-5 Track 2.2 FaceMesh),
    preserves eager materialization (`PreparedPairAuthentication::Ready`),
    causes `PairWindows::complete_vote` to return `false` (withholding IR
    renewal), and delivers `OutcomeKind::Spoof` before releasing the camera
    pair ([ADR-0027](0027-decision-before-stream-teardown.md)).
  - **Grouped sequential and split routes:** Stop evaluating the pre-acquired
    five-sample batch at index 2 or 3, skipping remaining assessment work and
    identity materialization and clearing `vit_scores`, without undoing
    already-captured frames or precomputed overlap inference.
- **Exactness scope:** On uninterrupted finite five-score windows, added live
  BPCER is mathematically `0.00%`. At the multi-attempt request level, if
  three consecutive frames score `>= 0.55` before an interruption that would
  otherwise have cleared the partial window and recovered five fresh live
  frames within the grace window, early 3-of-5 fails closed immediately at
  Vote 3.

### 2. Fail-closed ADR-0019 precedence for required IR PAD failures

- Pre-existing terminal refusals retain their 2026-11-17
  [ADR-0019](0019-fail-closed-pad-availability.md) precedence.
- On paired RGB+IR, `Engine::settle_rgb_pad_with_ir_status` suppresses the
  newly introduced early 3-of-5 short-circuit whenever
  `managed_pad::recorded_pad_execution_failure(ir_pad)` is `true`
  (`Unavailable`, `InferenceFailed`, or non-finite `Score`). On those frames,
  the verdict stays `Verdict::Live` through RGB settlement so
  `pad_policy_refusal(PadRequirements::RgbAndIr, ...)` (and
  `grouped_evidence_refusal`) returns non-retryable
  `OutcomeKind::RuntimeUnavailable` rather than misclassifying a required IR
  PAD outage as `OutcomeKind::Spoof`.

### 3. Single shared PAM/setuid-safe rollback valve

- Add `pub fn irlume_common::config::phase3_pad_enabled() -> bool`, read
  through `crate::client::secure_env("IRLUME_PHASE3_PAD")`. Default is ON;
  only explicit falsy values (`0`, `false`, `no`, `off`) disable early-spoof
  short-circuiting and restore exact five-frame settlement. Unset, empty,
  unrecognized, and Unix non-UTF-8 values fail safe to enabled.
- Because `irlumed` reads `IRLUME_PHASE3_PAD` from its daemon process
  environment, operators roll back by adding `Environment=IRLUME_PHASE3_PAD=0`
  via `sudo systemctl edit irlumed` (or `sudo systemctl daemon-reload` after
  editing a drop-in file directly) and running `sudo systemctl restart irlumed`.
  No enrollment, template, or storage schema changes are required.

### 4. Targeted Phase 3A shadow remediation and CTM lifecycle reset

- **Unknown-rail-only `flat_cross` washout (`irlume-auth`):** Gate the shadow
  `flat_cross_washout` anomaly check in `phase3_pad_cues_from_assessment` on
  `!a.signals.ir_ceiling_known && should_apply_flat_cross_washout_abstain(None, fc.tight_bright_frac)`,
  aligning Phase 3A shadow telemetry with [ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md) §2.
- **Calibrated `SequentialShadowState` (`irlume-auth`):** Rename
  `observe_pad_vote` to `observe_pad_spoof_vote(&mut self, p_spoof: f32)`
  across all call sites (removing the `p_live_from_p_fake` drop on finite
  `p > 1.0`), clamp `ui_pad` Beta-calibrated LLRs to `[-8.0, 8.0]` anchored at
  `p_spoof = 0.48`, and replace the miscalibrated `m0 = 0.10` reverse bounded
  e-process with exact algebraic 3-of-5 spoof vote tracking
  (`spoof_votes_ge_threshold`, reset in `SequentialShadowState::reset()`).
- **SecureDark shadow manifest (`irlume-core`, `irlume-auth`):** Add
  `PadHardwareManifest::secure_dark_ir_only()` (`require_two_families: false`,
  `min_observed_cues: 1`, `available_mask: Radiometry | Photometry | FlirIrPad`)
  and select it in `evaluate_phase3_shadow` strictly on dark IR-only frames
  (`self.ir_available && a.embedding.is_none() && a.ir_embedding.is_some()`),
  keeping `PadHardwareManifest::secure_rgb_ir()` unchanged on all lit paired
  frames so physical `RuntimeCaptureAnomaly` tamper signals are never masked.
- **CTM guardrail lifecycle (`irlume-core`):** Add deterministic `reset(&mut self)`
  on `ConditionalCtmChannel` (restoring uniform `log_weights_pos` and
  `log_weights_neg` and `sessions_seen = 0` while preserving `sorted_ref_d0`
  and DKW calibration parameters) and `ParallelDriftGuardrail` plus read-only
  getters `channels()`, `alpha_drift()`, and `total_delta()`.

### 5. Explicit deferrals

- Active multi-cue PAD LLR fusion, PSDA vMF identity scoring, forward
  early-live acceptance (`t < 5`), probabilistic 2-frame early-spoof stopping,
  active CTM drift blocking, and `FaceSensorPolicy::IrOnlyExperimental`
  activation remain inactive or deferred. Online ACI is permanently rejected
  under [ADR-0017](0017-no-adaptive-enrollment.md).
- `irlume-decision-fingerprint/3`, `arm_grid_fingerprint()`,
  `identity-characterization-v2`, `Cargo.lock`, `fuzz/Cargo.lock`,
  `Assessment`, `DarkLivenessInputs`, `FaceProfile`, `FaceScan`, and
  `SecondaryStore` remain 100% unchanged.

## Consequences

- **Positive:** ViT-caught presentation attacks terminate 1 to 2 frames earlier
  (`-38.2%` mean frames on caught spoofs), skipping wasted Votes 4 and 5
  capture, Vote-4 speculative ArcFace, and Vote-5 Track 2.2 FaceMesh on managed
  pairs, with zero live-tail false-deny risk on uninterrupted windows and zero
  new production calibration constants.
- **Positive:** Three verified Phase 3A shadow defects and CTM reset ergonomics
  are fixed cleanly without masking lit-frame MNAR tamper telemetry or changing
  any serialized schema.
- **Accepted trade-off:** Double-borderline spoofs falling simultaneously below
  `VIT_PAD_THRESHOLD = 0.55`, `IR_PAD_THRESHOLD = 0.90`, and Track 2.2
  (`delta_r2_quad < -0.45 && huber < 0.42`) remain governed by the existing
  independent single-cue gates until multi-subject paired RGB+IR+photometry
  live data justifies a joint operating point without false-deny collisions on
  genuine users.

## Acceptance tests

- `irlume-common`: `phase3_pad_rollback_valve_defaults_on_and_disables_only_on_falsy`
  (unset, falsy, non-falsy, and Unix non-UTF-8).
- `irlume-core`: `pad_hardware_manifest_secure_dark_ir_only_reaches_three_class_verdicts`
  and `parallel_drift_guardrail_reset_matches_fresh_instance_over_subsequent_observations`.
- `irlume-auth`: `vit_vote_early_spoof_guaranteed_matches_5_frame_median_algebraically`
  (exhaustive 32-pattern binary truth table, sliding-window non-interference at
  `len >= 5`, and non-finite fail-neutrality),
  `managed_and_grouped_early_spoof_respects_adr0019_complete_vote_and_interruption_boundaries`,
  `managed_pair_early_spoof_defers_to_adr0019_on_nan_ir_pad_input`,
  `phase3_shadow_fixes_cover_flat_cross_known_rail_spoof_vote_reset_and_dark_manifest`,
  dual default-on and `IRLUME_PHASE3_PAD=0` rollback assertions across all six
  updated vote-ring regression tests, and `phase3_ablation --synthetic` (5/5
  PASS).
