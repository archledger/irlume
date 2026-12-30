# ADR-0052: Phase 4 forensics, relight, and swap-guard remediation, bounded diagnostic activation, and deferral record

## Status

Accepted (2026-12-30). Amends [ADR-0001](0001-liveness-pad-strategy.md).
Respects [ADR-0008](0008-privacy-bounded-diagnostics.md),
[ADR-0013](0013-ship-pad-models-default-on.md),
[ADR-0014](0014-schedule-aware-pairing-budget.md),
[ADR-0017](0017-no-adaptive-enrollment.md),
[ADR-0019](0019-fail-closed-pad-availability.md),
[ADR-0020](0020-managed-concurrent-pad-collection.md),
[ADR-0027](0027-decision-before-stream-teardown.md),
[ADR-0031](0031-descriptor-attested-yuyv-luma-ir.md),
[ADR-0032](0032-cross-device-pairing-by-administrator-pin.md),
[ADR-0049](0049-q15-matching-and-ofiq-quality-spine.md),
[ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md), and
[ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md).

## Context

Phase 4A introduced pure-Rust, zero-unsafe, non-serialized offline modules
across `irlume-core` (`changepoint.rs`, `tracking.rs`, `ae_control.rs`),
`irlume-vision` (`forensics.rs`, `relight.rs`, `swap_guards.rs`,
`sensor_forensics.rs`), and `irlume-auth` (two-stage in-memory shadow
telemetry gated by `IRLUME_PHASE4_SHADOW_TELEMETRY`). Synthetic qualification
passed `6/6` gates, while real-corpus evaluation (`phase4_ablation --gate all`)
passed `4/6` and surfaced two real-corpus failures:

- Gate 4.1: FairFace 7-group `blue_shadow_ratio` variance ratio `10.2966x`
  (above `1.5x`) from the unbounded `ms / (ml + 1e-4)` denominator.
- Gate 4.2: `relight.rs` balanced-light FairFace skew (`> 1.4x`), normal-face
  over-trigger on WFLW and clean pairs, and negative `glintr100` cosine deltas
  on `3/4` directional lighting conditions (only CFP-W `side_45deg` was
  positive).

Independent codebase audit also surfaced math/calibration defects (narrow
background flanks suppressing face FFT, smooth mid-luma walls falsely flagging
`noise_spray_detected`, `reg[2]` collinearity and absolute periocular luma in
`relight.rs`, unguarded `bezel_step_ratio` on sunlit edges and asymmetric NGF
fallback in `swap_guards.rs`, unaligned PRNU crop origins, uncalibrated
`CH1_NGF_BASELINE = 0.78 / sigma = 0.06` vs matched `oulu_casia_nir` median
`0.6484`, single-channel `tracker_swap_reset` escalation, unbounded pose
compensation, backwards-timestamp handling and measured-scale Kalman `R_k`,
`LogExposureSmithAe` reversal probe / missing exposure readback check, and
missing `div_ceil` stride bounds on `1920x1080` frames), plus shadow-wiring
seams (raw `std::env::var` reads instead of `secure_env`, missing enrollment
isolation, duplicated Track 2.1 demodulation, `observe_per_vote` running before
`stale_pair_reason`/`verdict`, unwrapped Euler diffs, unmasked saturated RGB
pixels in `warp_rgb_linear_to_ir_bbox`, and missing `check_request_active()?`
calls).

Re-running `phase4_ablation` after remediation (see
[`2026-12-30-phase4b-forensics-relight-and-swap-qualification.md`](../../pad-results/2026-12-30-phase4b-forensics-relight-and-swap-qualification.md))
confirmed both the fixes and the hard empirical limits against live activation:

- `blue_shadow_ratio` with `((ms + 0.10) / (ml + 0.10)).clamp(0.25, 2.5)` cut
  FairFace variance ratio from `10.2966x` to `1.7256x` (zero groups hitting
  the `2.5` clamp, `mean_ratio = 1.0884`, `std_ratio = 1.3136`, and `White`
  holding the 2nd-lowest IQR `0.1437` alongside the highest tail variance
  `0.04382`), while improving `oulu_npu` within-AUC (`0.7884`), `casia_fasd`
  excl-HR_1 AUC (`0.8315`), and cross-dataset transfer (`0.7549` / `0.8622`).
- `relight.rs` reached `fairface_all_valid_hybrid_pass = true` (`1.2732x`) and
  `lfw_1155_routing_pass = true`, but balanced-light FairFace stayed `2.4500x`
  (`0.3571..0.8750`, driven solely by `sh_lateral_ratio` and `c2/c0`), WFLW
  remained unseparated (`74.53%` extreme vs `76.11%` normal), and frozen
  `glintr100` deltas stayed negative on `3/4` cases (`-0.00077`, `-0.00012`,
  `-0.00193`; only CFP-W `side_45deg` `+0.00162`).
- `1920x1080` textured RGB Stage-B CPU shadow latency dropped from `11.710 ms`
  median (before adding `div_ceil` stride bounds on `analyze_chroma_face`,
  `estimate_rect_block_noise`, and `evaluate_tightened_emitter_off_guard`) to
  `2.965 ms` median (`3.070 ms` p95) while preserving native 4-px central
  differences in `analyze_chroma_face`.

## Decision

### 1. Shared PAM/setuid-safe controls

Add two helpers in `crates/irlume-common/src/config.rs` backed by
`crate::client::secure_env` (matching `phase2_photometry_enabled()` and
`phase3_pad_enabled()`):

- `phase4_guards_enabled()` reads `IRLUME_PHASE4_GUARDS`, defaults ON (`true`),
  and disables only on explicit falsy values (`0`, `false`, `no`, `off`);
  empty, unrecognized, and non-UTF-8 values fail safe to `true`.
- `phase4_shadow_telemetry_enabled()` reads `IRLUME_PHASE4_SHADOW_TELEMETRY`,
  defaults OFF (`false`), and enables only on explicit truthy values (`1`,
  `true`, `yes`, `on`); empty, unrecognized, and non-UTF-8 values fail closed
  to `false`.

Both `irlume-auth` and `irlume-camera` delegate to these helpers with zero raw
`std::env::var` reads.

### 2. Bounded remediation across `irlume-core`, `irlume-vision`, and `irlume-auth`

- **`irlume-core`:** calibrate `SwapChangePointGuard` Ch1 to `(0.65, 0.10)`
  (matched `oulu_casia_nir` median `0.6484`), cap pose compensation at
  `MAX_POSE_COMP_DEG = 25.0`, require 2-channel corroboration on
  `tracker_swap_reset` (`1` Stationary / `11` SuspectedSingleChannel / `500`
  ConfirmedSwapResetRequired across all 512 states), reject backwards `dt < 0.0`
  without mutating state (preserving duplicate-`dt` hold and epoch/discontinuity
  resets), key Kalman `r_pos` and `motion_pos_var` to predicted scale, add
  `LogExposureSmithAe::step_with_readback` (tracking `last_readback_t` so stuck
  firmware still latches while moving exposure readback does not falsely latch)
  and reversal probe cancellation, and expose `ema_abs_err()`.
- **`irlume-vision`:** stabilize `blue_shadow_ratio` to
  `((ms + 0.10) / (ml + 0.10)).clamp(0.25, 2.5)`, decouple face FFT from narrow
  `32..47 px` background flanks, require `face_luma_p50 >= 65.0 && bg_srgb >= 0.40`
  for `noise_spray_detected`, add deterministic `div_ceil` stride bounds on
  `rect_median_luma`, `specular_frac`, `analyze_chroma_face`,
  `estimate_rect_block_noise`, and `compute_bayer_purple_excess`; update
  `relight.rs` (`reg[2] = 2.5e-2 * scale`, `ofiq_uniformity_trigger = 0.45`,
  `sh_negative_frontal_trigger = -0.10`, skin-tone-relative periocular ratio
  vs `y in 64..84`, forehead bangs occlusion guard, `flat_skin_sigma.unwrap_or(8.0)`);
  update `swap_guards.rs` (`int_mags.len() < MIN_VALID_FACE_PIXELS -> 0.0`,
  `outer_halo_p10 <= 0.50 * amb_p50` bezel override gate, symmetric
  `allow_b_edge_fallback = false`); and align PRNU centered crops to `16x16` /
  `8x8` MCU boundaries.
- **`irlume-auth`:** isolate Phase 4 shadow telemetry from enrollment via
  `Engine::in_enrollment` + `with_enrollment_active` wrapping
  `capture_scan_loop` ([ADR-0017](0017-no-adaptive-enrollment.md)); reuse
  precomputed Track 2.1 `LinearLockInResult` inside `Phase2DeferredInputs`
  (populated only when `phase2_shadow_eligible()`, dropped on `Pending`);
  add `check_request_active()?` inside `evaluate_phase4_materialized_shadow`;
  move `observe_per_vote` after `stale_pair` and `verdict` checks with a
  `last_capture_end` backwards-`dt` guard; align `245`/`5` thresholds; wrap
  Euler angle diffs into `[-180.0, 180.0]`; mask saturated RGB pixels
  `>= srgb_lut(245)` as `f32::NAN` in `warp_rgb_linear_to_ir_bbox`; update
  `combine_same_vote_swap_outputs` to the 2-channel rule; and clear
  `pending_stage_a_swap` on Vote-4 speculative `Ready`.

### 3. Strictly non-denying bounded diagnostic activation

Enabled by default (disabled by setting `IRLUME_PHASE4_GUARDS=0`), populate a
dedicated
`Phase2ShadowTelemetry.tightened_emitter_off_verdict: Option<EmitterOffVerdict>`
field from `evaluate_track22_ir_native_photometry` (IR-only) and upgrade it in
`compute_phase2_shadow_telemetry_with_artifacts` (RGB-informed, reused without
double execution inside `evaluate_phase4_materialized_shadow`). Leave
`radiometry.emissive_display_anomaly` untouched so Phase 2, `phase2_ablation`,
and Phase 3 shadow telemetry stay invariant. Zero live grants or denials are
changed (`0.00%` added live BPCER). Setting `IRLUME_PHASE4_GUARDS=0` forces
`tightened_emitter_off_verdict` to `None` everywhere.

### 4. Explicitly deferred live actuation gates

The following remain strictly inactive and deferred pending the listed
qualification evidence:

1. **Live 9D SH relighting into AuraFace:** negative `glintr100` cosine deltas
   on `3/4` real directional lighting conditions (`-0.00077`, `-0.00012`,
   `-0.00193`; only CFP-W `side_45deg` `+0.00162`), balanced-light FairFace
   skew `2.4500x > 1.4x`, and WFLW `74.53%` extreme vs `76.11%` normal
   separation. Prerequisite: statistically significant FNMR improvement at
   fixed FMR on multi-subject webcam lighting data with `<= 1.4x` demographic
   parity.
2. **Passive RGB forensics standalone deny:** weak single-feature OULU AUCs
   (`0.3451..0.6785`), FairFace `blue_shadow_ratio` tail variance ratio
   `1.7256x > 1.5x`, and known compression/blur collapse. Prerequisite:
   per-camera/per-codec (`YUYV`/`MJPEG`) multi-subject webcam ROC proving
   incremental APCER reduction at near-zero BPCER over ViT + FLIR + Track 2.2.
3. **`#1155` `PadVitNoiseTier` routing to SecureDark IR-only:** misses
   `grain_3` (`12.5%` refusal) and `grain_6` (`22.5%` refusal), unverified
   vinyl-print APCER impact, and drops required RGB ViT. Prerequisite: real T480
   dim-room genuine and print capture under shadow telemetry plus an explicit
   [ADR-0019](0019-fail-closed-pad-availability.md) amendment.
4. **Live `SwapChangePointGuard` auto-reset / deny:** zero live mid-session
   physical swap recordings, single-shot Ch0/Ch1/Ch3 updates, and uncalibrated
   split-pair parallax ([ADR-0032](0032-cross-device-pairing-by-administrator-pin.md)).
   Prerequisite: attended physical swap traces, per-vote multi-channel wiring,
   and [ADR-0014](0014-schedule-aware-pairing-budget.md) /
   [ADR-0020](0020-managed-concurrent-pad-collection.md) governance.
5. **Active V4L2 Smith-predictor AE / gain writes:** synthetic dead-time plant
   only, heterogeneous UVC firmware quirks, and uncalibrated MST 1-10
   `target_linear_luma`. Prerequisite: attended UVC hardware qualification
   with non-clobbering RAII restore across the camera fleet.
6. **Active coprime OLED PWM and PRNU / NLF bursts:** synthetic only, 4x
   union-OR false-positive surface, motion/row-FPN/dark-skin SNR risks, and
   static-user enrollment UX conflict. Prerequisite: attended OLED/IPS/AC-lamp
   and virtual-camera qualification proving low BPCER without violating
   [ADR-0020](0020-managed-concurrent-pad-collection.md) timing.

## Consequences

- `IRLUME_PHASE4_GUARDS=0` cleanly rolls back `tightened_emitter_off_verdict`
  to `None` with zero enrollment or schema changes.
- `IRLUME_PHASE4_SHADOW_TELEMETRY` stays default-OFF, setuid/PAM-safe,
  enrollment-isolated, non-serialized, and zero-`unsafe`.
- Live authentication decisions, `irlume-decision-fingerprint/3`,
  `identity-characterization-v2`, `Phase3ShadowTelemetry`, and
  `radiometry.emissive_display_anomaly` remain unchanged.
- `1920x1080` textured RGB Stage-B CPU shadow overhead is bounded below
  `4.0 ms` median (`2.965 ms`, p95 `3.070 ms`).

## Acceptance tests

- `irlume-common`: `phase4_guards_rollback_valve_defaults_on_and_disables_only_on_falsy`
  and `phase4_shadow_telemetry_defaults_off_and_enables_only_on_truthy`.
- `irlume-core`: `changepoint` Ch1 `(0.65, 0.10)`, 25 deg pose cap, 512-state
  `1 / 11 / 500` truth table; `tracking` negative-`dt` rejection, duplicate-`dt`
  hold, predicted-scale `R_k`/`S_coh`; `ae_control` `step_with_readback` and
  reversal probe cancellation.
- `irlume-vision`: `forensics` narrow-flank FFT decoupling, smooth/dark
  `noise_spray_detected` guards, stabilized `blue_shadow_ratio`; `relight`
  `None -> 1.80` gain cap, relative periocular ratio, forehead bangs guard;
  `swap_guards` sunlit halo washout preservation, small-interior bezel `0.0`,
  `1080p` Bayer stride; `sensor_forensics` MCU-aligned crop origins.
- `irlume-auth`: `phase4b_guards_rollback_backwards_dt_euler_wrap_sat_mask_and_2ch_combine`,
  `with_enrollment_active` isolation, single `vit_scores.clear()`, exact `3`
  `rgb_ofiq_eligible` calls, and `phase4_ablation --synthetic` (`6/6 PASS`).
