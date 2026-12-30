# Phase 5B Report: Tier-2 Active Optics Remediation, Opt-In V4L2 Manual Lock, and Hardware Deferral Prerequisites

**Date:** 2026-12-30  
**Scope:** Synthetic ablation verification and hardware deferral record supporting
[ADR-0053](../architecture/adr/0053-phase5-tier2-remediation-v4l2-lock-and-hardware-prerequisites.md).  
**Privacy posture ([ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md)):**
Strictly scalar aggregate statistics. Zero images, frames, embeddings,
landmarks, device serial numbers, usernames, profile names, or host paths are
included.

---

## 1. Reconciled Default Stimulus Timing (`hold_steady_ms = 70`)

Derived directly from `StimulusTimingConfig::default_for_mode` with default
`ramp_ms = 40`, `settle_ms = 115`, `baseline_post_ms = 33`, and
`baseline_pre_ms in [66, 166]` (`100` ms default for `OpportunisticPlrStep`):

| Mode | Ramps | Holds | Active Modulation | 3-Run Active Total | Cumulative Cap | Max Flashes / 1 s |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SplitScreenClr` | `3 x 40 = 120 ms` | `2 x 185 = 370 ms` | `490 ms` | `1,470 ms` | `4,900 ms` | `2` |
| `SpecDiffWhite` | `2 x 40 = 80 ms` | `1 x 185 = 185 ms` | `265 ms` | `795 ms` | `4,900 ms` | `1` |
| `UnifiedClrAndSpecDiff` | `4 x 40 = 160 ms` | `3 x 185 = 555 ms` | `715 ms` | `2,145 ms` | `4,900 ms` | `2` |
| `OpportunisticPlrStep` | `2 x 40 = 80 ms` | `1 x 1,250 = 1,250 ms` | `1,330 ms` | `3,990 ms` | `4,900 ms` | `1` |

`UnifiedClrAndSpecDiff` records its second brightening transition at
`TransitionToB` (`b0 + 2*r + 2*hold + r/2`), and aborting earlier records only
the first flash (`b0 + r/2`). All four modes stay strictly below the
`4,900 ms` cumulative exposure ceiling and `2` flashes per rolling `1,000 ms`
window (`min_post_abort_cooldown_gap_ms = 2,525 ms >= 2,500 ms` across all four
modes under `15,000 ms` retry hammering).

---

## 2. Release Synthetic Ablation Results (`phase5_ablation --gate all --synthetic`)

Executed in release profile with Rust `1.88.0`, deterministic seed
`0x5a00202612280001`. Result: **`all_pass = true` (`5/5` gates passed)**.

| Gate | Status | Key Measured Scalars |
| :--- | :--- | :--- |
| `5.1_safety_fsm` | PASS | Chromaticity `2/2` allowed, `7/7` rejected; `max_flashes_in_any_1s = 2`; `max_3run_active_exposure_ms = 3,990 <= 4,900`; `opt_in_default_disabled = true`; `reduced_motion_blocked = true`; all 4 modes pass `15,000 ms` abort hammering (`abort_cumulative_ms = 75`, `abort_runs = 3`). |
| `5.2_clr` | PASS | `synthetic_passed = true`; `ae_gain_pump_abstain = true`; `bright_ambient_abstain = true`; `MST-1..5` `100%` live / `0%` false spoof; `MST-6..8` `98% / 99% / 96%` live (`2% / 1% / 3%` false spoof); `MST-9..10` `100/100` fail-safe low-SNR abstain (`0%` false spoof). |
| `5.3_specdiff` | PASS | `synthetic_passed = true`; `ae_rescue_passed = 3/3`; `ae_pump_rejected = 2/2`; `close_wall_spill_abstain = true`; `tight_crop_bg_unavailable = true`; `live_mild_15pct_fill` remains `live` (`baseline_slope_z = -0.2354`); frontal/side/overhead directional cases abstain `dir_amb`; `flat_print_isotropic` caught as `sd_flat`. |
| `5.4_iris_and_plr` | PASS | `synthetic_iris_validation_passed = true`; `center_glint_drop = 0.5983`; `edge_glint_drop = 0.4294`; `pedestal20_gain12_drift = 0.0036`; `gaze_shift_1_5px_err = 0.0319`; `static_false_live_count = 0/200` (`static_no_reflex_rate = 1.0`); `attacks_false_live = 0/5`; live anisocoria `bilateral_corr = 0.9995`, onset `266 ms`, peak `1,130 ms`. |
| `5.5_combiner_hygiene_latency` | PASS | `combiner_truth_table = 192/192`; `pathology_fuzz_matrix = 10/10` (`0` failures); `adr_0008_log_hygiene`: `96` lines, max `245 < 384` bytes, `0` violations; `phase5b_remediations`: `6/6` passed; `repo_invariants`: `auth_lib_tier2_shadow_prod_mentions = 1`, `rgb_ofiq_eligible_prod_calls = 3`, `vit_scores_clear_prod_calls = 1`, `irlume_core_cargo_has_subtle = false`, `tier2_telemetry_non_serde = true`, `phase5_modules_unsafe_count = 0`, `phase5_modules_prod_forbidden_count = 0`. |

### Release CPU Latency (`640x480`, 14 RGB + 11 NIR frames, `warmup = 40`, `measured = 1,000`)

| Metric | Median | p95 | Budget |
| :--- | :--- | :--- | :--- |
| Per-frame incremental | `1.071 ms` | `1.092 ms` | `< 3.0 ms` |
| Full challenge (`UnifiedClrAndSpecDiff` + `OpportunisticPlrStep`) | `1.706 ms` | `1.752 ms` | `< 5.0 ms` |
| `validate_iris_geometry` | `0.371 us` | N/A | N/A |
| `evaluate_split_screen_clr` | `484.896 us` | N/A | N/A |
| `evaluate_specdiff_flash` | `533.251 us` | N/A | N/A |
| `measure_nir_pupil_dark_flux` | `48.181 us` | N/A | N/A |
| Core PLR + combine + log | `3.745 us` | N/A | N/A |

---

## 3. Targeted Test Results

All suites passed with Rust `1.88.0`, zero warnings under
`clippy --lib -- -D warnings`, `clippy --all-targets -- -D warnings` (default,
`irlume-auth/ir-only-evaluation`, and `irlume-vision/litert-backend` matrices),
and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`:

- `irlume-common --lib tier2_challenge`: `1 passed; 0 failed`
- `irlume-core --lib tier2_challenge`: `10 passed; 0 failed`
- `irlume-vision --lib tier2_photometry`: `8 passed; 0 failed`
- `irlume-camera --lib`: `1818 passed; 0 failed; 44 ignored` (re-verified
  `--lib manual`: `2 passed; 0 failed` after review fixes)
- `irlume-auth --lib tier2_shadow`: `10 passed; 0 failed`
- `irlume-auth --example phase5_ablation`: `7 passed; 0 failed`

---

## 4. Phase 5B Remediation Verification Matrix

| Remediation | Status |
| :--- | :--- |
| `IRLUME_PHASE5_TIER2` default-OFF opt-in via `secure_env` + `truthy` | PASS |
| Relative `delta_tb` (`.max(1.0)` floor) + cumulative `hold_anchor_luma` AE guard | PASS |
| `observe_frame_with_presentation_offset` raw-first, cap `250 ms`, monotonic `effective_dt` | PASS |
| `UnifiedClrAndSpecDiff` second flash recorded at `TransitionToB` | PASS |
| Scoped `complete_early` (`RampDown \| BaselinePost` only) | PASS |
| `PlrTraceAnalyzer` `baseline.len() >= 2`, `ambient_lux_known`, 2-pass endpoint + 3-point median filter, post-filter coverage | PASS |
| `combine_tier2_evidence` propagates `SpecDiff` abstain on `CueUnavailable` (`192/192` states) | PASS |
| Per-frame 478-pt corneal alignment (3 px saccade preserved, OOB abstains, closed eye abstains) | PASS |
| `DisplayGeometryCm` bounded (`abs() <= 100.0`) + clamped `(tx, ty)` translation | PASS |
| Symmetric `SpecDiff` Z-axis ambient guard, `BackgroundUnavailable` vs `AeGainPumpExceeded`, `EqualFluxNeutral` mirror floor | PASS |
| `tier2_shadow` threads `scheduler.timing()` into PLR onset + NIR pairwise monotonicity/gap checks | PASS |
| `phase5_ablation` tautological `100%` glare/small-iris predicates and zero-denom `1.0` fallbacks removed | PASS |
| Opt-in `V4L2_CID_GAIN` + pre-stream `ManualCaptureLockGuard` (`INACTIVE` ordering, `still_ours`, lease guard, `camera_text`; stream-bound quiescence verified on `restore_manual_capture_lock_with`) | PASS (camera-free unit tests) |

---

## 5. Hardware Prerequisites Before Any Future Activation

Active `C_LR`, `SpecDiff`, and NIR PLR authentication gating remain deferred
and disabled by default:

1. **Consenting desktop client:** Owns Wayland/compositor overlay rendering,
   `wp_presentation_feedback` delay reporting, Night Color bypass/refusal, and
   `org.freedesktop.portal.Settings` `reduced-motion` querying (`irlumed` stays
   headless).
2. **Real display-lit RGB qualification:** Attended captures on OLED and IPS
   panels across `10..1,000 lux`, `MST-1..10`, uncoated/AR glasses, and glossy
   / matte / display-replay spoofs, plus photodiode verification of WCAG 2.2
   SC 2.3.1 / ITU-R BT.1702-3 temporal ramps and flash counts.
3. **Real visible-step NIR PLR qualification:** Attended live-human `>= 60 Hz`
   or higher-resolution NIR traces establishing noise floor strictly below
   physiological constriction amplitude across age cohorts and eyewear.
4. **Hardware V4L2 lock qualification:** Wire stream-bound
   `capture_shutdown::Producer` quiescence into a dedicated opt-in stream
   session entry point, and run real UVC verification of
   `ManualCaptureLockGuard` (and evaluation of `V4L2_CID_AUTOGAIN`) across
   laptop and external cameras before enabling any automated capture lock.
