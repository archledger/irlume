# Phase 3B Qualification Report: Multi-Corpus Sequential PAD, Cross-Cue Fusion, PSDA, and Drift Analysis

**Date:** 2026-12-29
**Scope:** Offline multi-corpus and attended hardware qualification supporting
[ADR-0051](../architecture/adr/0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md).
**Privacy posture ([ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md)):**
Strictly scalar aggregate statistics. Zero images, frames, embeddings,
landmarks, device serial numbers, usernames, profile names, or host paths are
included.

---

## 1. Evaluation Corpus Inventory

All runs executed production Rust `irlume-vision` models
(`face_detection_yunet_2023mar.onnx`, `liveness_vit.onnx`, `flir.onnx`,
`glintr100.onnx`, `face_landmarks_detector.tflite`, `measure_ofiq_quality`)
against `origin/main` (`323c12e0`):

- **PAD multi-corpus run (2,484 sequences / 16,094 frames across 9 corpora):**
  - `wmca_eval`: 767 sequences x 2 channels (1,534 total: synchronized 850 nm
    NIR `ch2` and grayscale `ch0` across 72 distinct live human subjects and 7
    attack species).
  - `zalo_liveness_2022`: 240 consecutive 32 fps mobile videos (`119/120` live
    and `114/120` spoof detected).
  - `msu_mfsd_frames`: 210 consecutive laptop/mobile videos (`70/70` live and
    `140/140` spoof detected, subject-disjoint split).
  - `tdp_indian_2d_masks` (106 videos), `tdp_lighting_attacks` (54 videos),
    `trainingdatapro_printout` (52 videos), `unidpro_{african,asian,latino}_pad`
    (84 videos), SHA-256-deduplicated `axon_*` (125 L1/L2/IR videos), and
    Logitech BRIO raw IR multi-frame bursts (79 trials including 16-21 frame
    `ae_sync` and 9-19 frame `moving` sequences).
  - *Methodology note:* Portrait smartphone `.mp4` clips in `tdp_indian` and
    `axon_l1` had reduced YuNet detection rates in the offline feeder due to
    rotation metadata scaling. All core multi-frame temporal metrics use the
    95-100% detected video corpora (`zalo_2022`, `msu_mfsd`, `wmca_nir`, and
    attended hardware).
- **Attended paired RGB+IR hardware trials (199 trials, 1 live subject):**
  - Logitech BRIO (`046d:085e`): 160 trials (8 live strata = 100 trials,
    cold-start `ae_sync` = 20 trials, `phone_oled` = 20 trials, `vinyl_flat` +
    `vinyl_tilt` = 20 trials).
  - ASUS UX5406S (`3277:0059`): 39 trials (3 live strata = 29 trials,
    `vinyl_flat` = 10 trials).
  - Replayed via `phase2_hw_replay --pad-vit liveness_vit.onnx --pad-ir flir.onnx`
    (1-shot representative RGB frame per trial alongside Track 2.2 photometry).
- **Recognition & OFIQ demographic audit (13,177 embeddings across 6 corpora):**
  `fairface` (1,303 detected across 7 racial strata, 120,666 within-stratum
  impostor pairs), `lfw` multi-image (100 subjects >= 10 images), `cbsr_nir`
  (197 subjects / 3,940 images), `oulu_casia_nir` (80 subjects x 3 lightings in
  `NI` and `VL`), `aligned_fr_bundle` (AgeDB-30, CPLFW, CALFW), and attended
  hardware live pools.

---

## 2. Experiment A: 30 fps Temporal Dependence & Exact 3-of-5 Early-Spoof Stopping

Across **521 qualified `>= 5`-frame consecutive RGB video sequences** (217 live,
304 spoof; 208 live passing 5-vote median `< 0.55`, 170 spoofs caught by
5-vote median `>= 0.55`):

- **Measured autocorrelation:**
  - Live videos: lag-1 `rho_1 = 0.9760`, `ICC = 0.9694`, `N_eff(5) = 1.03`.
  - Spoof videos: lag-1 `rho_1 = 0.9868`, `ICC = 0.9840`, `N_eff(5) = 1.01`.
  - Confirms that consecutive 30 fps frames share one latent presentation state
    (`N_eff -> 1 / rho`), invalidating naive frame-product e-processes for
    early live acceptance (`t < 5`).
- **Early-spoof stopping comparison on uninterrupted 5-vote windows:**

| Rule | Added Live FP (Uninterrupted 5-Vote Windows) | Spoof TP | Caught Spoofs Stopping Early (`t < 5`) | Stop Distribution (170 Caught Spoofs) | Mean Frames (Caught Spoofs) | Mean Frames (All 304 Spoofs) |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: |
| Baseline 5-vote median (`>= 0.55`) | `0 / 217` (ref) | `170 / 304` | `0 / 170` (`0.0%`) | `t=5: 170` | `5.000` | `5.000` |
| **Exact Algebraic 3-of-5 Short-Circuit** (`count(>= 0.55) >= 3`) | **`0 / 217` (`0.00%` exact)** | **`170 / 304`** | **`166 / 170` (`97.6%`)** | **`t=3: 159, t=4: 7, t=5: 4`** | **`3.088` (`-38.2%`)** | **`3.931`** |
| Algebraic 3-of-5 + 2-frame `>= 0.65` (rejected) | `0 / 217` (empirical) | `170 / 304` | `166 / 170` (`97.6%`) | `t=2: 55, t=3: 104, t=4: 7, t=5: 4` | `2.765` | `3.750` |

**Decision:** Activate Exact Algebraic 3-of-5 Short-Circuit behind
`IRLUME_PHASE3_PAD=0` ([ADR-0051](../architecture/adr/0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md));
reject probabilistic 2-frame stopping and forward early-live acceptance.

---

## 3. Experiment B: Cross-Cue Correlations, WMCA NIR `flir`, & Why Active Multi-Cue Fusion Is Deferred

1. **Cross-cue live correlations on attended hardware (1 subject):**
   - BRIO live: `corr(vit, flir) = -0.028` (`n=91`), `corr(vit, dq) = -0.026`
     (`n=54`), `corr(flir, dq) = -0.225` (`n=54`).
   - UX5406S live: `corr(vit, flir) = +0.032` (`n=20`), `corr(vit, dq) = +0.519`
     (`n=14`), `corr(flir, dq) = +0.374` (`n=14`).
2. **WMCA 850 nm NIR (`flir.onnx`, 72 live humans / 347 sequences, 7 PAIs / 420
   sequences):**
   - Live: `p50 = 0.0001`, `p95 = 0.0039`, `p99 = 0.0463`, `max = 0.0879`
     (`0/347 = 0.00%` BPCER at `0.90` and `0.50`).
   - Attacks @ `0.90`: `replay` `25/60` (`47/60` @ `0.50`), `print` `10/60`,
     `glasses_disguise` `2/60`, `fake_head` `0/60`, `paper_mask` `0/60`,
     `flexible_silicone` `0/60` (`p50 = 0.0001`), `rigid_mask` `0/60`
     (`p50 = 0.0001`). Worst-case ISO/IEC 30107-3 `max_PAI APCER = 100.0%`.
   - `axon_ir` active-IR attacks: `15/16` (`93.8%`) caught by `flir.onnx` @
     `0.90`.
   - Confirms strict non-compensation: positive `flir` scores on 3D silicone
     and rigid masks are indistinguishable from live and must never rescue weak
     RGB or photometry cues.
3. **Why active multi-cue PAD fusion is deferred in PR 3B:**
   - **Zero incremental catches on default-on paired hardware and WMCA `med5`:**
     On BRIO (`6/6` paired vinyl) and UX5406S (`9/9` paired vinyl), every
     multi-cue denial overlapped existing default-on ViT + FLIR + Track 2.2
     catches (`0` incremental over default-on gates; `+1` on BRIO
     `vinyl_flat t=3` only if Track 2.2 abstains or is disabled). On WMCA
     paired 5-frame median (`med5`), multi-cue added `0` incremental catches
     (`+2` on 1-shot frame 0 on grayscale `ch0`).
   - **Proven false-deny risk on committed multi-subject live tails:**
     - [2026-12-29-phase2b-photometry-qualification.md](2026-12-29-phase2b-photometry-qualification.md)
       recorded 15 genuine CBSR/OULU-CASIA glare frames (277 subjects) with
       `delta_r2_quad` down to `-1.352` and `huber` in `0.413..0.439`; relaxing
       the Huber ceiling above `0.42` for multi-cue fusion false-denies those
       frames when paired with barely-elevated `flir` (`>= 0.387`) or `vit`
       (`>= 0.493`).
     - [ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md) and
       [LIMITATIONS.md](../reference/LIMITATIONS.md) record genuine five-vote
       `vit` medians up to `0.502` (Zenbook) and `0.507` (ThinkPad T480),
       `16.69%` of LFW genuine images `>= 0.50`, genuine `flir` up to `0.702`,
       and BRIO cold-start `ae_sync` `flir` transients `0.810..0.970`. Joint
       thresholds low enough to catch double-borderline spoofs collide with
       those genuine live tails.
     - Attended paired RGB+IR+photometry hardware currently covers only 1 live
       subject; activating joint multi-cue PAD fusion is deferred until
       multi-subject (`>= 10` subjects) multi-camera live calibration is
       collected.

---

## 4. Experiments C & D: PSDA Identity & Conformal Drift Deferral Evidence

- **PSDA vMF identity matcher (deferred):**
  - `glintr100.onnx` intrinsic dimensionality `d_eff = 1 / Var(cos_imp)` shifts
    3x across cameras and spectra: `239.5` (`lfw`), `115.4` (`cbsr_nir`),
    `114.9` (`oulu_ni`), `83.3` (`oulu_vl`) vs nominal `512`.
  - Across `lfw`, `oulu_ni`, and `oulu_vl`, `psda_nu{32,64,255}` delivered
    `0.00%` `FNMR@1e-3` gain over Phase 1B Q15 `max_cos` while exhibiting
    multi-template threshold collapse (`+20.79` at `N=1` to `-19.60` at `N=20`
    for `nu=255`; `+2.71` to `-2.50` at `nu=32`).
  - **ISO/IEC 19795-10 FairFace audit (120,666 within-stratum pairs):**
    Within-group impostor FMR at `0.55` spans 20x (`East_Asian 0.1238%`,
    `p999 = 0.5817`; `Southeast_Asian 0.0729%`; `Middle_Eastern 0.0460%`;
    `White 0.0121%`, `p999 = 0.4189`; `Black 0.0114%`; `Latino 0.0109%`;
    `Indian 0.0060%`).
  - **OFIQ skin-tone audit on `measure_ofiq_quality`:** `luminance_mean_q`
    exhibits a `-10.90` pt penalty on `Black` (`82.00`) vs `White` (`92.90`),
    whereas Irlume's PSDA map uses `illumination_uniformity_q`, which stays
    within a `2.54` pt band across all 7 strata (`75.96..78.50`), and
    `pre_norm` shows no dark-skin penalty (`Black 21.45` vs `White 20.64`).
- **Conformal drift monitoring (diagnostic shadow only; `reset()` added):**
  - On WMCA 850 nm NIR (36/36 client-disjoint split), frozen-reference CTM
    achieved `0` live false alarms (`max_log_e = 1.87` across 135 live
    sessions) and detected 5/7 PAIs in 21 to 41 sessions (`replay` 21, `print`
    23, `paper_mask` 24, `fake_head` 34, `glasses_disguise` 41), but exhibited
    Conformal Blindness on `flexible_silicone` (`max_log_e = 0.73`) and
    `rigid_mask` (`1.09`). Online ACI remains permanently rejected under
    [ADR-0017](../architecture/adr/0017-no-adaptive-enrollment.md).
