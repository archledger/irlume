# Phase 4B Qualification Report: Forensics, Relighting, Swap Guards, and Latency

**Date:** 2026-12-30  
**ADR:** [ADR-0052](../architecture/adr/0052-phase4-forensics-relight-swap-remediation-and-deferral.md)  
**Harness:** `crates/irlume-auth/examples/phase4_ablation.rs` (`--release --locked`, Rust `1.88.0`)  
**Seed:** `0x94a0202612280001`  
**Privacy note:** Scalar aggregate metrics only; no images, embeddings, landmarks, or usernames (`ADR-0008`).

## 1. Gate Summary

| Gate | Synthetic | Real-Corpus | Notes |
| --- | --- | --- | --- |
| 4.1 Forensics | PASS | FAIL (`1.7256x > 1.50x`) | Down `6.0x` from `10.2966x` unbounded; `mean_r = 1.0884`, `std_r = 1.3136`, zero clamp hits |
| 4.2 Relight | PASS | FAIL (`glintr100` 3/4 neg, bal `2.4500x`, WFLW `74.5%` vs `76.1%`) | `lfw_1155_routing_pass = true`, `agedb_30 = true`, `fairface_all_valid = 1.2732x`, `0.0` clean bypass regression |
| 4.3 Sensor | PASS | N/A (synthetic) | PRNU `10/10` matched (med PCE `7411.25`), `0/20` cross-camera `> 60`, NLF AUC `1.0`, PWM `8/8` + `11/11` |
| 4.4 AE | PASS | N/A (synthetic) | `0/432` lag-mismatch failures, Hasinoff `+8.57 dB`, frozen latch frame `8`, `0` responsive false trips |
| 4.5 Tracking | PASS | N/A (synthetic) | 1-Euro jitter `-54.39%`; Kalman RMSE `-46.27%` (`16.7 ms`), `-57.80%` (`33.3 ms`), `10000/10000` SPD |
| 4.6 Swap + Latency | PASS | PASS (`oulu_casia_nir_ngf`) | `512/512` (`1/11/500`), `16/16` pathologies, `360x240` med `2.721 ms`, `1080p` med `2.965 ms` |

## 2. Gate 4.1: Passive RGB Forensics (`k = 0.10`, clamp `[0.25, 2.5]`)

Increasing the `blue_shadow_ratio` stabilization constant from `0.0` (`1e-4`)
through `0.05` (`1.7863x`) to `0.10` eliminated all `2.5` clamp saturation
across FairFace while improving every recognition-adjacent SPOOF metric:

- **FairFace 7-group `blue_shadow_ratio` (`k = 0.10`):** `mean_ratio = 1.0884`,
  `std_ratio = 1.3136`, `var_ratio = 1.7256` (at `k = 0.05`: `mean_ratio = 1.1110`,
  `std_ratio = 1.3365`, `var_ratio = 1.7863`).
  - `Black` (`n=167`): mean `1.0129`, var `0.03645`, std `0.1909`, IQR `0.1765`, p95 `1.3766`, max `2.0486`
  - `East_Asian` (`n=191`): mean `0.9548`, var `0.02539`, std `0.1594`, IQR `0.1547`, p95 `1.2734`, max `1.8862`
  - `Indian` (`n=166`): mean `1.0392`, var `0.03999`, std `0.2000`, IQR `0.2166`, p95 `1.3895`, max `2.2879`
  - `Latino_Hispanic` (`n=179`): mean `0.9833`, var `0.02899`, std `0.1703`, IQR `0.1392`, p95 `1.3505`, max `1.7928`
  - `Middle_Eastern` (`n=180`): mean `0.9807`, var `0.03314`, std `0.1820`, IQR `0.1558`, p95 `1.2738`, max `2.2204`
  - `Southeast_Asian` (`n=178`): mean `0.9756`, var `0.03470`, std `0.1863`, IQR `0.1985`, p95 `1.3045`, max `1.8308`
  - `White` (`n=177`): mean `0.9722`, var `0.04382`, std `0.2093`, IQR `0.1437`, p95 `1.3074`, max `2.2498`
  - Note: `White` has the 2nd-lowest IQR (`0.1437`) yet highest variance (`0.04382`)
    from cool-shadow outdoor outliers; the `1.50x` bound is kept unweakened.
- **FairFace `skin_chroma_eff_rank`:** `mean_ratio = 1.0961`, `std_ratio = 1.1095`, `var_ratio = 1.2309` (`<= 1.5x`).
- **OULU-NPU within-dataset AUC (`k = 0.10`):** `0.7884` (up from `0.7708` at `k = 0.05`, where print/screen splits were `0.6868` / `0.8445`; single-feature AUCs across the 7 forensics channels spanned `0.3451..0.6785`, with `blue_shadow_ratio` at `0.5589` and legacy moire at `0.5870`; test split: `103` live, `50` print, `57` screen).
- **CASIA-FASD within-dataset AUC (`k = 0.10`, excl. HR_1):** `0.8315` (up from `0.8301` at `k = 0.05`; legacy excl. HR_1 `0.5167`; test split: `60` live, `89` print, `45` screen, `15` HR_1 in spoof dir).
- **Cross-dataset transfer (`k = 0.10`):**
  - CASIA train -> OULU test all AUC: `0.7549` (print `0.7282`, screen `0.7784`)
  - OULU train -> CASIA test all-dir AUC: `0.8503`, excl. HR_1 AUC: `0.8622` (`cross_dataset_auc_pass = true`)

## 3. Gate 4.2: SH9 Relighting & `#1155` Noise Routing

- **AgeDB-30 chip-only passthrough:** `100` evaluated, `65` applied, `35` bypassed, `bypass_max_cos_diff = 0.0` (`pass = true`).
- **FairFace all-valid trigger parity:** `min = 0.6824` (`Southeast_Asian`), `max = 0.8688` (`Black`), `max_over_min = 1.2732`, `max_minus_min = 0.1864` (`hybrid_bound_pass = true`).
- **FairFace balanced-light subset (`ofiq >= 0.72`, `|pose| <= 20 deg`):** `min = 0.3571` (`Southeast_Asian`, `10/28`), `max = 0.8750` (`Black`, `21/24`), `max_over_min = 2.4500`, `max_minus_min = 0.5179` (`hybrid_bound_pass = false`). Across all 7 groups `trig_ofiq_count = 0` and `trig_under_exp_count = 0`; every trigger came from `sh_lateral_ratio` (`> 0.35`) or `c2/c0` (`< -0.10`).
- **WFLW illumination audit:** normal `137/180` (`76.11%`, `6` abstained) vs extreme `120/161` (`74.53%`, `9` abstained), `pass = false`.
- **Frozen `glintr100` directional cosine deltas (empirical basis for deferral):**
  - LFW (`100` IDs, `clean_bypass_fnmr_regression = 0.0`, `clean_bypass_max_cos_diff = 0.0`, `141` applied / `58` bypassed / `1` abstained): `harsh_bottom = -0.00077` (trigger `0.68`, improved `24%`), `side_45deg = -0.00012` (trigger `0.93`, improved `47%`).
  - CFP-W (`100` IDs, `clean_bypass_fnmr_regression = 0.0`, `clean_bypass_max_cos_diff = 0.0`, `131` applied / `67` bypassed / `2` abstained): `harsh_bottom = -0.00193` (trigger `0.58`, improved `19%`), `side_45deg = +0.00162` (trigger `0.98`, improved `47%`).
- **LFW `#1155` perturbation routing (`lfw_1155_routing_pass = true`):**
  - `base_0`: unrouted refusal `0.050`, Clean `1.00`, Clean-tier refusal `0.050`
  - `grain_3`: unrouted refusal `0.125`, Clean `1.00`, Clean-tier refusal `0.125`
  - `grain_6`: unrouted refusal `0.225`, Clean `1.00`, Clean-tier refusal `0.225`
  - `grain_10`: unrouted refusal `0.275`, Attenuate `1.00`, Clean-tier refusal `0.000`
  - `grain_15`: unrouted refusal `0.350`, Attenuate `1.00`, Clean-tier refusal `0.000`
  - `grain_20`: unrouted refusal `0.375`, Abstain `0.95` / Attenuate `0.05`, Clean-tier refusal `0.000`
  - `photon_0.10`: unrouted refusal `0.550`, Abstain `1.00`, Clean-tier refusal `0.000`
  - `photon_0.04`: unrouted refusal `0.675`, Abstain `1.00`, Clean-tier refusal `0.000`
  - `photon_0.02`: unrouted refusal `0.725`, Abstain `1.00`, Clean-tier refusal `0.000`

## 4. Gate 4.6: Cross-Spectral NGF, Swap Truth Table & CPU Latency

- **OULU-CASIA NIR NGF (`pass = true`, `39` sequences):** `728` matched pairs median `0.6484` (IQR `0.5797..0.7199`, median `1435` edges), `105` mismatched different-subject pairs median `0.5791` (AUC `0.6920`), `35` mismatched screen-pattern pairs median `0.4729` (AUC `0.9980`), `35/35` blank screens abstained, `4` isolated twin pairs (`P001/P043`) median `0.5208`.
- **Emitter-OFF guard:** `6/6` scenarios passed (`bayer_purple_nir = 2.7402`, `bayer_purple_gray = 0.0`, `glass_ngf_delta = 0.4639`, `bezel_step_ratio = 858.47`).
- **512-state truth table:** `512/512` exact (`1` Stationary, `11` SuspectedSingleChannel, `500` ConfirmedSwapResetRequired).
- **Pathology & PR 4B regressions:** `16/16` fail-closed pathologies passed; `6/6` PR 4B synthetic regressions passed (narrow flank FFT, smooth wall no-spray, sunlit halo washout, 25 deg pose cap, negative-`dt` + predicted-scale Kalman `R_k`, PRNU MCU alignment).
- **Source invariants:** `rgb_ofiq_eligible_prod_calls = 3`, `vit_scores_clear_prod_calls = 1`, `irlume_core_cargo_has_subtle = false`, `phase4_telemetry_non_serde = true`, `phase4_modules_unsafe_count = 0`.
- **Incremental Stage-B CPU latency (release):**
  - `360x240` (`M_raw = 128`): median `2.721 ms`, p95 `2.952 ms` (with relight applied: median `3.518 ms`, p95 `3.807 ms`; `< 4.0 ms` PASS).
  - `1920x1080` textured RGB (`bbox = [560, 140, 1360, 940]` into `analyze_rgb_forensics` + `compute_bayer_purple_excess`, plus `112x112` chip relight and `360x240`-class IR `evaluate_tightened_emitter_off_guard` with `<= 16,384` px ROI stride cap): before striding `analyze_chroma_face` and `estimate_rect_block_noise`, median was `11.710 ms` (p95 `11.987 ms`, FAIL). After deterministic `div_ceil` stride bounds (`specular_frac <= 16,384` px, `evaluate_tightened_emitter_off_guard <= 16,384` px, chroma grid `<= 6,400` sampled centers with native 4-px central differences, noise blocks `<= 512` blocks), median dropped to **`2.965 ms`** (p95 **`3.070 ms`**, `< 4.0 ms` PASS).

## 5. Disposition

All six live actuation gates remain explicitly deferred as recorded in
[ADR-0052](../architecture/adr/0052-phase4-forensics-relight-swap-remediation-and-deferral.md).
Only the strictly non-denying `Phase2ShadowTelemetry.tightened_emitter_off_verdict`
diagnostic field is enabled by default (disabled via `IRLUME_PHASE4_GUARDS=0`),
with zero live BPCER impact and zero changes to
`radiometry.emissive_display_anomaly` or Phase 3 shadow telemetry.
