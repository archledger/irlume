# Phase 2B Track 2.2 Near-Field NIR Photometry Qualification Report, 2026-12-29

Offline and attended hardware qualification record for [ADR-0050](../architecture/adr/0050-phase2-nir-lockin-and-nearfield-photometry.md)
(amending [ADR-0001](../architecture/adr/0001-liveness-pad-strategy.md)).
This report is strictly scalar-only per [ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md):
no raw frames, crops, landmarks, embeddings, camera serials, or host paths are
recorded here.

## 1. Evaluated Algorithm and Activation Configuration

- **Track 2.1 radiometry (`crates/irlume-vision/src/radiometry.rs`):**
  - Compiled per-camera-class inverse CRF (`default_ir_inverse_crf_lut`):
    `InverseCrfModel::PowerGamma { gamma: 2.2 }` for 8-bit UVC IR sensors and
    `InverseCrfModel::Linear` for linear 16-bit (`Grey16`) sensors, preserving
    `CodeRange::Limited16To235` whenever `white_level == Some(235)`.
  - Fd-bound Logitech BRIO (`046d:085e`) `Grey8` ISP ceiling cap
    `LOGITECH_BRIO_GREY8_ISP_RAIL = 250` (`crates/irlume-camera/src/lib.rs`),
    preserving limited `Some(235)` and unknown `None` ([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md)).
  - Rail-decoupled `flat_cross` washout abstention
    (`should_apply_flat_cross_washout_abstain`): active strictly when
    `white_level.is_none()` and `tight_bright_frac > 0.15` (computed on demand
    even with debug logging off). Known-rail cameras rely on exact per-pixel
    rail clipping (`MAX_SAT_FRAC_ABSTAIN = 0.15`).
- **Track 2.2 near-field 3D-mesh photometry (`crates/irlume-vision/src/photometry.rs`):**
  - Native IR 478-point `FaceMesh` sampling (`IrSamplingSource::IrNativeMesh`)
    with `oDLT+LOST` 3D pose recovery.
  - One-sided bilateral yaw support (`fh >= min_z && nb >= min_z && (ns_l >= min_z || ns_r >= min_z) && (ch_l >= min_z || ch_r >= min_z)`),
    preserving fail-closed abstention when both sides are occluded or the
    forehead is cropped out of frame.
  - In-frame forehead hair/bangs occlusion guard: when `fh >= min_z` and
    `fh_med < 0.70 * mf_med` (`mf_med` across `NoseBridgeAndTip | UpperMalarCheeks`),
    drops `Forehead` vertices to a 3-zone mid-face fit (`1/3` weight per zone,
    `MIN_MIDFACE_TOTAL_VERTICES = 24` propagated into `compute_i3d_corr`).
  - **Joint deny-only decision rule (`is_photometry_flat_spoof`):**
    `delta_r2_quad < -0.45 && huber_loss_ratio_quad_over_3d < 0.42` with zero
    radiometry or photometry abstention. Every abstention is strictly
    fail-neutral.
  - **Rollback valve:** Set `Environment=IRLUME_PHASE2_PHOTOMETRY=0` in the
    `irlumed` systemd service override (`sudo systemctl edit irlumed`), reload
    systemd configuration if edited outside `systemctl edit`
    (`sudo systemctl daemon-reload`), and restart `irlumed`
    (`sudo systemctl restart irlumed`) to disable both Track 2.2 gating and
    default-on bounded in-memory strobe burst retention. Rollback requires no
    enrollment, template, or schema changes.

## 2. Five-Camera Evaluation Summary

The unified Track 2.2 algorithm was evaluated across **5 independent active-IR
cameras** (**568 evaluated live frames across 278 distinct human subjects**,
**90 flat/tilted/curved/on-actor 2D spoof attempts** -- 76 Track 2.2-eligible
after 14 upstream BRIO `face_in_ir` rejections, comprising 72 non-abstaining
evaluations and 4 fail-neutral abstentions -- and **20 3D
paper-mask-with-nose-cutout spoofs**):

1. **Logitech BRIO (`046d:085e`):** 160 attended concurrent strobe-burst trials
   (`250` ISP rail, 1 live subject across frontal, glasses, dark, distance,
   pose, close washout, enrollment pool, moving, phone OLED, flat vinyl, and
   tilted vinyl strata).
2. **ASUS UX5406S built-in IR (`3277:0059`):** 39 attended sequential
   strobe-burst trials (`656 ms` skew, `255` rail, 1 live subject across
   frontal, close washout, enrollment pool, and flat vinyl strata).
3. **CBSR NIR (offline eval only):** 261 single-frame 850 nm ring-LED portraits
   across 197 distinct live subjects (`197` bare + `64` eyeglasses; `250`
   non-abstaining evaluations).
4. **OULU-CASIA NIR (offline eval only):** 240 single-frame active-IR portraits
   across 80 distinct live subjects x 3 lighting regimes (`Dark`, `Weak`,
   `Strong`).
5. **AxonData IR+RGB iBeta L1 Sample (offline eval only, `cc-by-nc-4.0`):**
   80 frames sampled evenly from 16 1080p active-IR spoof videos across 4 attack
   species (`01_Print_cut`, `02_Culinder`, `03_On_Actor`, `04_3D` paper mask
   with a live actor's real nose protruding through a cutout). Zero weights or
   dataset artifacts are shipped (Clean-BOM [ADR-0001](../architecture/adr/0001-liveness-pad-strategy.md)).

### 2.1 Confusion Matrix (`delta_r2_quad < -0.45 && huber_loss_ratio_quad_over_3d < 0.42`)

| Camera / Corpus | Class | Evaluated `n` | `delta_r2_quad` `[min..max]` | `huber_ratio` `[min..max]` | Flagged Spoof | Rate (95% Clopper-Pearson CI) |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| Logitech BRIO (`046d:085e`) | Live (8 strata incl. glasses, dark, pose, moving) | 55 | `[-0.340 .. +0.463]` | `[0.586 .. 2.100]` | 0 / 55 | 0.00% BPCER `[0.00%, 6.49%]` |
| ASUS UX5406S (`3277:0059`) | Live (frontal, close_washout, enroll_pool) | 23 | `[-0.363 .. +0.075]` | `[0.732 .. 1.251]` | 0 / 23 | 0.00% BPCER `[0.00%, 14.82%]` |
| CBSR NIR (197 subjects) | Live (bare + glasses) | 250 | `[-1.152 .. +0.736]` | `[0.413 .. 3.004]` | 1 / 250 | 0.40% BPCER `[0.01%, 2.21%]` |
| OULU-CASIA NIR (80 subj x 3) | Live (`Dark`, `Weak`, `Strong`, incl. bangs & glare) | 240 | `[-1.352 .. +0.784]` | `[0.439 .. 3.436]` | 0 / 240 | 0.00% BPCER `[0.00%, 1.53%]` |
| **Combined Live (278 humans)** | **All 4 live active-IR cameras** | **568** | `[-1.352 .. +0.784]` | `[0.413 .. 3.436]` | **1 / 568** | **0.18% BPCER** `[0.00%, 0.98%]` |
| ASUS UX5406S (`3277:0059`) | Glossy vinyl banner (`vinyl_flat`, `10` attempts: `1` abstained) | 9 (10 total) | `[-1.306 .. -0.462]` | `[0.170 .. 0.405]` | 9 / 9 (`9 / 10` all-attempt) | 90.0% all-attempt `[55.50%, 99.75%]` (`100.0%` conditional `[66.37%, 100.0%]`) |
| Logitech BRIO (`046d:085e`) | Glossy vinyl banner (`vinyl_flat` + `vinyl_tilt`, `20` attempts: `14` `face_in_ir`, `3` abstained) | 3 (6 eligible / 20 total) | `[-1.386 .. -0.346]` | `[0.354 .. 0.627]` | 2 / 3 (`2 / 6` eligible, `16 / 20` combined) | 33.3% Track 2.2 eligible `[4.33%, 77.72%]` (`66.7%` conditional `[9.43%, 99.16%]`; `80.0%` combined w/ `face_in_ir` `[56.34%, 94.27%]`) |
| AxonData IR (`01_Print_cut`) | Flat paper print with eye cutouts | 20 | `[-3.22 .. -0.83]` | `[0.01 .. 0.30]` | 20 / 20 | 100.0% caught `[83.16%, 100.0%]` |
| AxonData IR (`02_Culinder`) | Curved cylindrical paper print | 20 | `[-1.98 .. -0.83]` | `[0.01 .. 0.21]` | 20 / 20 | 100.0% caught `[83.16%, 100.0%]` |
| AxonData IR (`03_On_Actor`) | Moving flat paper mask worn on actor | 20 | `[-10.94 .. -1.59]` | `[0.00 .. 0.19]` | 20 / 20 | 100.0% caught `[83.16%, 100.0%]` |
| **Combined 2D / Curved (all Track 2.2-eligible, incl. 4 abstentions)** | **All 3 spoof cameras (excl. 14 upstream BRIO `face_in_ir` & 3D cutout)** | **76 eligible** | `[-10.94 .. -0.346]` | `[0.004 .. 0.627]` | **71 / 76** | **93.4% caught** `[85.31%, 97.83%]` |
| **Combined 2D / Curved (conditional on non-abstention)** | **Non-abstaining Track 2.2 evaluations only** | **72 evaluated** | `[-10.94 .. -0.346]` | `[0.004 .. 0.627]` | **71 / 72** | **98.6% conditional** `[92.50%, 99.96%]` |
| **Combined 2D / Curved (all attempts w/ upstream `face_in_ir`)** | **All 90 attempts incl. 14 BRIO `face_in_ir` rejections and 4 abstentions** | **90 attempts** | `[-10.94 .. -0.346]` | `[0.004 .. 0.627]` | **85 / 90** | **94.4% overall** `[87.51%, 98.17%]` |
| AxonData IR (`04_3D`) | 3D paper mask with live actor's real nose | 20 | `[-10.91 .. -0.061]` | `[0.008 .. 0.974]` | 5 / 20 | 25.0% caught `[8.66%, 49.10%]` (documented residual risk) |

### 2.2 SecureDark IR-Only Live Baseline

Across pure dark active-IR frames (`BRIO bonafide_dark` + `OULU-CASIA Dark`),
Track 2.2 produced `0/85` (`0.00%` BPCER, 95% CI `[0.00%, 4.25%]`) live false
denies while closing glossy vinyl bypasses on the SecureDark IR-only path.

## 3. Ablation Evidence

| Ablation Axis | Baseline Configuration | PR 2B Configuration | Measured Effect |
| :--- | :--- | :--- | :--- |
| 8-bit IR inverse CRF | `Linear` | `PowerGamma(2.2)` | Offline live median `delta_r2_quad` improves from `-0.432` (`254/495 = 51.3%` false denies) to `+0.291`. |
| Forehead hair/bangs guard | Always 4-zone | Drop `Forehead` iff `fh >= min_z && fh_med < 0.70 * mf_med` | Eliminates bangs false denies across `OULU-CASIA` (`0/240`) while keeping dark-forehead flat prints denied (`delta_r2_quad = -11.0`, `huber = 3.5e-7`) and border-cropped foreheads abstaining. |
| Decision rule | `delta_r2_quad < -0.45` alone | `delta_r2_quad < -0.45 && huber < 0.42` | Multi-subject live BPCER drops from `16/568` (`2.82%`) to `1/568` (`0.18%`), an 11x margin under `2.0%`. |
| IR sampling source | `NgfRefinedVertices` / `UncompensatedCoplanarOnly` | `IrSamplingSource::IrNativeMesh` | Live HW coverage rises from `0/78` (NGF) and `0/23` UX5406S + `2/22` BRIO FP (homography) to `78/78` live with `0/78` false denies. |
| `flat_cross` abstention | Unconditional on known-rail cameras | Unknown-rail (`white_level == None`) only (`tight_bright_frac > 0.15`) | Eliminates `12/21` indoor BRIO false abstains and closes the unclipped matte-paper plateau bypass (`sat_frac = 0%`, `fc_bright = 18-29%`). |

## 4. Logitech BRIO `250` ISP Ceiling Audit

Across all 160 saved Logitech BRIO (`046d:085e`) trials:

- **Normal frontal and glasses live frames:** `0/30` exceed
  `IR_SATURATED_FRAC_MAX = 0.10` under the `250` ISP rail cap (zero false
  exposure refusals introduced).
- **Close-range washout stratum (`close_washout`):** `9/10` trials are now
  accurately detected as saturated (previously masked as `0.0%` saturation
  under a `255` ceiling).

## 5. Offline Gate Suite and Pre-Fix Capture Artifact Notes

- **`phase2_ablation --gate all`:** All 5 deterministic + offline corpus gates
  (`Gate 2.1` through `Gate 2.5`) pass (`exit 0`).
- **2026-12-28 BRIO bundle `HW-7` ROI-stamp note:** On the pre-fix 2026-12-28
  BRIO capture bundle, `phase2_hw_capture` stamped `roi_phase = PreSettle` on
  10 trials even though BRIO reported `roi_apply=Unsupported` (no post-settle
  was expected or captured). `evaluate_hw7_pass` in `phase2_hw_replay` is
  deliberately kept strict (not weakened) so genuine `DeadlineExpired`
  post-settle failures still fail `HW-7`; `phase2_hw_capture` is fixed in this
  PR to stamp `PreSettle` only after `RoiApplyOutcome::Applied` and record
  optional `roi_apply_outcome` in `TrialManifest`.
- **Single-subject HW vs multi-subject offline scope:** The 199 live raw
  strobe-burst hardware trials (`BRIO` + `UX5406S`) cover `n_subjects = 1`
  across 2 cameras; multi-subject generalization (`277` additional live humans
  and `2` unseen spoof subjects on a third active-IR camera) was validated on
  static and video active-IR corpora lacking alternating Lit/Dark strobe pairs.
- **Explicitly deferred (inactive in PR 2B):** Track 2.3 projective stereo
  (`HW-5`), `#358` unknown-rail `ExposureUnmeasurable` lift (`ADR-0031`),
  `HW-2` `CaptureStats` normalization, `FaceSensorPolicy::IrOnlyExperimental`,
  and `SecondaryStore` schema changes.
