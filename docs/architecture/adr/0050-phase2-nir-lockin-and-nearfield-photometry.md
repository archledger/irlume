# ADR-0050: Phase 2 NIR lock-in radiometry and deny-only near-field 3D-mesh photometry

## Status

Accepted (2026-12-29). Amends [ADR-0001](0001-liveness-pad-strategy.md).
Builds on [ADR-0008](0008-privacy-bounded-diagnostics.md),
[ADR-0013](0013-ship-pad-models-default-on.md),
[ADR-0014](0014-schedule-aware-pairing-budget.md),
[ADR-0016](0016-securedark-ir-path.md),
[ADR-0023](0023-camera-profile-layer.md),
[ADR-0024](0024-multi-camera-enrollment.md),
[ADR-0031](0031-descriptor-attested-yuyv-luma-ir.md), and
[ADR-0048](0048-washout-only-ir-face-roi.md).

## Context

[ADR-0001](0001-liveness-pad-strategy.md) documented that single-frame scalar
IR brightness falloff (`ir_center_edge_ratio`) is bypassed by large-format
850 nm reflective prints (a life-size glossy vinyl banner passed the built-in
liveness gate at `69/70 = 98.6%` APCER because planar near-field irradiance
falloff can mimic or exceed a real face's scalar center/edge ratio).
[ADR-0013](0013-ship-pad-models-default-on.md) mitigated this class with
shipped deny-only learned PAD models (`flir.onnx`, `liveness_vit.onnx`), while
leaving the underlying pure-physics IR layer unable to distinguish planar
reflectors from 3D facial relief on its own.

Active-IR Windows Hello class cameras emit frame-locked alternating `Lit` and
`Dark` 850 nm strobe frames from a point-like near-field emitter offset by a
few centimeters from the IR lens. Linearizing a strobe burst (`Track 2.1`) and
fitting a physical near-field Lambertian shading model against the 3D canonical
skull mesh projected directly onto the native IR frame (`Track 2.2`,
`IrSamplingSource::IrNativeMesh`) directly tests whether observed active-IR
shading obeys 3D facial surface normals (forehead, nose bridge, nasal
sidewalls, and malar cheeks) or collapses onto a smooth 2D quadratic surface
typical of flat and curved prints.

Five-camera qualification across 568 evaluated live frames (278 distinct human
subjects across 4 active-IR cameras) and 90 flat/tilted/curved/on-actor 2D
spoof attempts across 3 active-IR cameras (76 Track 2.2-eligible after 14
upstream Logitech BRIO `face_in_ir` rejections: 72 non-abstaining evaluations
and 4 fail-neutral abstentions) established four implementation requirements:

1. **Non-linear 8-bit UVC IR response:** Treating 8-bit UVC IR streams as
   linear shifted median live `delta_r2_quad` from `+0.291` to `-0.432`
   (`254/495 = 51.3%` false denies on multi-subject offline corpora).
   `PowerGamma(2.2)` linearization is required for 8-bit IR while `Grey16`
   streams remain `Linear`.
2. **Bilateral yaw and forehead bangs occlusion:** Single-side yaw
   self-occlusion and thick forehead bangs broke naive 6-subzone constant-albedo
   fits (`8/277` live subjects). Supporting one visible bilateral half per side
   and dropping in-frame dark occluded foreheads (`fh_med < 0.70 * mf_med`) to
   a 3-zone mid-face fit eliminates bangs false denies while preserving
   border-cutoff abstention (`fh < min_z`) and dark-forehead flat print
   rejection.
3. **Joint L2 + robust Huber deny agreement:** Isolated eyeglass glare vertices
   can pull squared-error `delta_r2_quad` negative while leaving the shared
   Huber loss ratio high (`>= 0.439`). Requiring joint agreement
   (`delta_r2_quad < -0.45 && huber_loss_ratio_quad_over_3d < 0.42`) cuts
   multi-subject live BPCER from `2.82%` (`16/568`) to `0.18%` (`1/568`,
   95% CI `[0.00%, 0.98%]`) while catching `71/76` (`93.4%`, 95% CI
   `[85.31%, 97.83%]`) of all Track 2.2-eligible 2D/curved spoof attempts
   (counting the 4 fail-neutral abstentions as uncaught; `71/72 = 98.6%`, 95%
   CI `[92.50%, 99.96%]` conditional on non-abstention; `85/90 = 94.4%`, 95% CI
   `[87.51%, 98.17%]` overall when including the 14 upstream BRIO `face_in_ir`
   rejections).
4. **Device-accurate ISP saturation ceiling:** On fd-bound Logitech BRIO
   (`046d:085e`) `Grey8` streams, the ISP clamps clipped highlights around
   `250` rather than `255`, masking `9/10` close-range washout frames as `0%`
   saturated under a `255` ceiling.

## Decision

### 1. Deny-only Track 2.2 activation over `IrNativeMesh`

Activate Track 2.2 near-field 3D-mesh NIR photometry (`irlume-vision::radiometry`
and `irlume-vision::photometry`) as a **deny-only** liveness veto inside
`irlume-auth` (`Engine::assess_pair_with_guidance` via
`Engine::evaluate_track22_ir_native_photometry`):

- **Sampling geometry:** Evaluate directly in native IR coordinates using
  `IrSamplingSource::IrNativeMesh` (reusing `ir_rescue_mesh` when IR BlazeFace
  rescue already ran `FaceMesh`; otherwise running `FaceMesh` once on
  `ir_grey_rgb` only after Track 2.1 radiometry succeeds without abstention).
- **Joint deny predicate (`is_photometry_flat_spoof`):** Deny a presentation as
  a flat-surface spoof if and only if:
  - Track 2.1 radiometry returns `abstain_reason == None`,
  - Track 2.2 photometry returns `abstain_reason == None`,
  - `delta_r2_quad` is finite and `< -0.45` (`TRACK22_DENY_MAX_DELTA_R2_QUAD`),
    and
  - `huber_loss_ratio_quad_over_3d` is finite and `< 0.42`
    (`TRACK22_DENY_MAX_HUBER_RATIO`).
- **Strict fail-neutral abstention:** Every abstention reason
  (`ExcessSaturation`, `SunlightWashoutLowSnr`, `ExposureTransient`,
  `MissingOrInvertedStrobe`, `InvalidTimestamps`, `Grey16ZeroShiftClamp`,
  `InsufficientValidSupport`, `FlatActiveField`, `UnphysicalFlux`,
  `SolverFailed`, missing `FaceMesh`, missing `strobe_burst`, or non-finite
  metric) leaves the existing liveness verdict unchanged and never weakens any
  other gate.
- **Route coverage:**
  - **Multi-vote paired RGB+IR (`authentication_deadline.is_some()`):** Runs
    once on the settled Vote-5 `Verdict::Live` frame (or immediately when ViT
    PAD is absent or unscored), avoiding 5x latency and 5x single-frame BPCER
    compounding on intermediate Votes 1 to 4.
  - **One-shot paired entrypoints (`identify`, `assess`, `liveness_selftest`,
    enrollment `capture_scans`, and `IRLUME_GRACE_MS=0`):** Runs immediately on
    every `Verdict::Live && !stale_pair` frame (including `identify` with
    `identification_control.is_some()` and `vit_scores.len() == 1`).
  - **SecureDark IR-only (`rgb_top.is_none()`):** Runs immediately on dark
    frames that pass `gate.evaluate_ir_only` and `shipped_ir_fake`, even on
    stale pairs (since `IrNativeMesh` has no RGB skew dependency). Records
    in-memory `Assessment::phase2_photometry_denied = true` while leaving
    `verdict == Verdict::Uncertain` so dark admission runs and enforces denial
    with `OutcomeKind::Spoof` in both `settle_dark_liveness_and_trace` (with
    `DiagnosticTraceRoute::DarkIrOnly` `Verdict::Spoof`) and
    `grouped_evidence_refusal`, while `assess_prepared` skips wasted
    concurrent-to-sequential retries when `phase2_photometry_denied` is true.

### 2. Compiled per-camera-class inverse-CRF LUT and rail-decoupled `flat_cross`

- Preserve [ADR-0023](0023-camera-profile-layer.md): authentication-safety
  radiometric parameters remain compiled in Rust rather than loaded from
  `cameras.d/`. `default_ir_inverse_crf_model` selects `InverseCrfModel::Linear`
  for linear 16-bit (`Grey16`) streams and `InverseCrfModel::PowerGamma { gamma: 2.2 }`
  for 8-bit UVC IR streams; `default_ir_inverse_crf_lut` preserves
  `CodeRange::Limited16To235` whenever `white_level == Some(235)` and uses
  `CodeRange::Full0To255` otherwise.
- Share `should_apply_flat_cross_washout_abstain(white_level, tight_bright_frac)`
  returning `true` only when `white_level.is_none()` and `tight_bright_frac > 0.15`.
  Known-rail cameras rely on exact per-pixel rail clipping (`white_level`),
  preventing both indoor smooth-skin false abstains and matte-paper bright
  plateau bypasses. Unknown-rail cameras compute `oriented_flat_cross_of` on
  demand inside `evaluate_track22_ir_native_photometry` even when debug logging
  is disabled.

### 3. One-sided bilateral yaw and in-frame forehead bangs occlusion guard

Inside `irlume_vision::photometry::evaluate_mesh_photometry`:

- Require in-frame minimum support `fh >= min_z && nb >= min_z && (ns_l >= min_z || ns_r >= min_z) && (ch_l >= min_z || ch_r >= min_z)`.
  Border-cropped foreheads (`fh < min_z`) and both-sides-occluded poses remain
  fail-closed (`InsufficientValidSupport`).
- After the border check, if `fh_med < 0.70 * mf_med`
  (`FOREHEAD_OCCLUSION_MIN_RATIO = 0.70`, with `mf_med` over
  `NoseBridgeAndTip | UpperMalarCheeks`), drop `Forehead` vertices to a 3-zone
  mid-face regression (`1/3` weight per zone, `MIN_MIDFACE_TOTAL_VERTICES = 24`
  propagated into `compute_i3d_corr`), record `forehead_occluded_dropped = true`,
  and keep raw in-frame zone counts for diagnostics.
- Retain only bilateral halves meeting `min_z`, assigning full zone weight to
  the visible half when only one side is visible so zone weights always sum to
  `1.0`.

### 4. Fd-bound Logitech BRIO `250` ISP rail and default-on burst retention

- `IrCamera::open` records `is_brio_ir: bool` once from fd-bound USB descriptor
  inspection (`brio_ir_reopen::brio_ir_reopen_endpoint`, failing safe to
  `false` when descriptor context is absent).
- `cap_brio_ir_rail` caps known full-range white levels to
  `flat_cross::LOGITECH_BRIO_GREY8_ISP_RAIL` (`250`) on BRIO IR endpoints
  while preserving `Some(235)` limited range, `None` unknown-rail refusal
  ([ADR-0031](0031-descriptor-attested-yuyv-luma-ir.md)), and all non-BRIO cameras.
- `IrSession::capture_with_stats_inner` retains bounded in-memory
  `StrobeBurstTelemetry` (`<= 16` frames, dropped immediately after assessment)
  by default whenever `irlume_common::config::phase2_photometry_enabled()` is
  true.

### 5. Single shared rollback valve

Define `irlume_common::config::phase2_photometry_enabled() -> bool` once in
`irlume-common` and consume it in both `irlume-camera` and `irlume-auth`.
Default is ON. To disable both the Track 2.2 deny gate and default-on strobe
burst retention on `irlumed`, add `Environment=IRLUME_PHASE2_PHOTOMETRY=0` (or
`false`/`no`/`off`) in a systemd service override (`sudo systemctl edit irlumed`),
reload systemd configuration if edited outside `systemctl edit`
(`sudo systemctl daemon-reload`), and restart `irlumed`
(`sudo systemctl restart irlumed`) so the running daemon picks up the updated
environment. Rollback requires no enrollment, template, or schema changes.

### 6. Explicit deferrals

The following Phase 2 items remain inactive and unchanged:

- **Track 2.3 projective stereo (`HW-5`):** Remains shadow-only / offline until
  a wide-baseline (`>= 10 mm`) concurrent RGB+IR rig is qualified.
- **`#358` `ExposureUnmeasurable` lift (`ADR-0031`):** Zero live hardware
  trials on unknown-rail formats (`Grey16`, `YuyvLuma`, `Nv12Luma`); `#358`
  fail-closed refusal stays intact.
- **`HW-2` `CaptureStats` normalization:** Neither qualified camera emits UVC
  `MetadataId_CaptureStats`; uncompensated path stays active.
- **`FaceSensorPolicy::IrOnlyExperimental` (`ir_assessment.rs`):** Deferred to
  a dedicated follow-up; standard paired and SecureDark IR-only auth paths are
  covered.
- **On-disk schemas & decision fingerprint:** `SecondaryStore`
  ([ADR-0024](0024-multi-camera-enrollment.md)), IPC schemas, and
  `irlume-decision-fingerprint/3` are unchanged.

## Consequences

- **Pure-physics closure of large-format flat and curved print bypasses:**
  Closes the [ADR-0001](0001-liveness-pad-strategy.md) glossy vinyl banner
  bypass in pure deterministic Rust with zero new ML weights and zero new
  dependencies (`Cargo.lock` and `fuzz/Cargo.lock` unchanged).
- **Privacy (`ADR-0008`):** Strobe burst buffers, `Assessment::phase2_telemetry`,
  and `Assessment::phase2_photometry_denied` remain strictly in memory and are
  never serialized to disk or IPC. Debug logs emit only bounded scalar counts
  and fit ratios (zero pixels, landmarks, `led_pos_cm`, or embeddings).
- **Residual risks and qualification scope:**
  - 3D physical masks (e.g., silicone masks or 3D cutouts with a real nose
    protruding), extreme direct sunlight washout (which abstains fail-neutral),
    and active IR-emitting spoofs remain outside Track 2.2's single-emitter
    near-field shading guarantee.
  - Live hardware strobe-burst trials (`199` trials across Logitech BRIO
    `046d:085e` and ASUS UX5406S `3277:0059`) are `n_subjects = 1`; multi-subject
    generalization (`277` additional live humans + `2` unseen spoof subjects on
    a third active-IR camera) was validated on offline static/video active-IR
    corpora lacking alternating Lit/Dark strobe pairs (see
    [`docs/pad-results/2026-12-29-phase2b-photometry-qualification.md`](../../pad-results/2026-12-29-phase2b-photometry-qualification.md)).
    External offline datasets are strictly evaluation-only and contribute zero
    trained weights or shipped artifacts.

## Acceptance tests

- `irlume-common`: `phase2_photometry_rollback_valve_defaults_on_and_disables_only_on_falsy`.
- `irlume-vision`: `default_ir_crf_lut_and_flat_cross_unknown_rail_guard`,
  `bilateral_both_sides_occluded_still_fails_closed`,
  `forehead_bangs_guard_recovers_live_keeps_flat_spoof_denied_and_runs_i3d_corr`,
  `is_photometry_flat_spoof_requires_joint_agreement_and_fails_safe`, and the
  updated single-side off-axis yaw accuracy assertions.
- `irlume-camera`: `brio_ir_rail_caps_only_fd_bound_brio_full_range_and_preserves_limited_and_unknown`,
  `phase2_burst_retention_*`, plus unchanged ADR-0031 source-contract tests.
- `irlume-auth`: `track22_photometry_route_covers_multivote_oneshot_identify_and_securedark`,
  `track22_active_photometry_denies_flat_spoof_passes_3d_live_and_fails_neutral_on_unknown_rail_washout`,
  `track22_dark_grouped_refusal_assess_prepared_non_retry_and_telemetry_merge`,
  and `dark_ir_only_trace_decision_reflects_ir_pad_cer_floor_and_policy_refusals`
  (case 5 for Track 2.2 dark spoof denial).
- Offline qualification harnesses: `phase2_ablation --gate all` (5/5 gates pass)
  and `phase2_hw_replay` on both 2026-12-28 hardware bundles (`0/78` live false
  denies, `9/10` UX5406S vinyl catch with `1` fail-neutral abstention and `9/9`
  conditional on non-abstention, `2/6` Track 2.2 BRIO vinyl catch after `14/20`
  `face_in_ir` rejections with `3` abstentions and `2/3` conditional on
  non-abstention, `16/20` combined BRIO catch).
