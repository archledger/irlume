# Third-party PAD candidate evaluations

Scripts and score summaries behind
[`docs/pad-results/2026-07-17-third-party-pad-candidates.md`](../../docs/pad-results/2026-07-17-third-party-pad-candidates.md).
Raw captures contain the operator's face and are never committed; these scripts
regenerate scores from your own captures.

## Model artifacts (download from the publisher, verify the hash)

| Model | URL | sha256 |
|---|---|---|
| FLIR (MIT) | `https://modelscope.cn/api/v1/models/damo/cv_manual_face-liveness_flir/repo?FilePath=model.onnx&Revision=master` | `df80cea7228b92562692e56aac965d35766c77399159798c552fb3c77b410c72` |
| anti-spoof-mn3 (Apache-2.0) | `https://storage.openvinotoolkit.org/repositories/open_model_zoo/public/2022.1/anti-spoof-mn3/anti-spoof-mn3.onnx` | `c4c99af04603b62d7e44f6f4daeb33e0daeccc696008c0b1d62f6f5cebbb3262` |
| FLXC (MIT) | `https://modelscope.cn/api/v1/models/iic/cv_manual_face-liveness_flxc/repo?FilePath=model.onnx` | `2efcdfeec34a474eaf94b425410635ae9b6b0ba7183dfdcdbd4c573daabbac2e` |
| ViT liveness (MIT, Adedev-W/LivenessModels-ONNX; Google Drive artifact) | repo `Example/ONNX-python.py` + drive link in README | `c7f8a6f3054b11f9719f5e24d37ec227721608fff8b90373c6c3e7659864161c` |

## Scripts

- `flir_eval.py <model.onnx> <out.json>`: scores a directory tree of IR PGM
  bursts with the FLIR model; replicates ModelScope's `FaceLivenessIrPipeline`
  preprocessing (bbox + 16/112 padding, square 127-fill, 128 resize, center-112
  crop, (x-127.5)/128). FLIR outputs raw logits; softmax applied once here.
- `mn3_eval.py <model.onnx> <out.json>` / `mn3_eval2.py`: mn3 scoring per
  Intel's OMZ README (mean/scale normalization, author-demo bbox crop).
  `mn3_eval2.py` adds the crop-margin sweep and uses the corrected scoring:
  mn3's ONNX already outputs probabilities; do NOT softmax again (a ~0.731
  median is the double-softmax fingerprint).
- `live-flir-test.sh <name> [ir-device]`: one-shot live capture + score:
  a 36-frame IR strobe burst via the `landmark_dump` example, each lit frame
  scored immediately. Needs `ORT_DYLIB_PATH` and the shipped YuNet model.
- `flxc_live_score.py <corpus-root> <out.csv>`: scores the 2026-08-12 flrgb
  live-session corpora (genuine-desk / genuine-lowlight / attack-print ppm
  trees) with the FLXC color-flash PAD model in its degenerate single-image
  mode (4x channel replication, both the shipped landmark-warp and the card's
  96/112 bbox-pad routes). Verdict and analysis:
  `docs/research/2026-08-21-flxc-colorflash-pad-evaluation.md` (rejected).
- `flxc_lfw_score.py <lfw-root> <out.csv>`: the FLXC at-scale control — all
  13,233 LFW crops / 5,749 ids through the degenerate mode; genuine mass
  smears 0–1 with 35% above 0.5.
- `flir_public_nir_score.py <cbsr-img-dir> <tufts-nir-dir> <suncal-root> <out.json>`:
  FLIR revalidation at scale — CBSR 850nm (197 ids), Tufts NIR (110 ids,
  mismatch arm), and the local NexiGo IR attack bursts through the qualified
  preprocessing. Result: qualification holds on physics-matched NIR
  (`docs/research/2026-08-21-flir-public-nir-revalidation.md`); attack bursts
  show no detectable IR face (non-response).
- `vit_liveness_score.py <corpus-root> <out.csv>` / `vit_lfw_score.py <lfw-root> <out.csv>`:
  the Adedev-W ViT liveness RGB PAD candidate — margin sweep (tight/m25/m96)
  on the 2026-08-12 live corpus, plus the LFW at-scale control. Offline: an
  operating window existed (m96 @ 0.60, 5-frame voting; window [0.56,
  0.604]). **Live qualification (2026-08-22) DECLINED it**: phone at login
  distance scored 0.455 (REAL-side) on the deployment camera — see
  `docs/research/2026-08-22-vit-live-qualification.md`. The companion
  `docs/research/2026-08-21-faceid-review.md` records the FaceID repo check
  (application, nothing adoptable).
- `vit_live_session.py` / `vit_live_cap.sh`: the 2026-08-22 live-session
  capture + scoring harness (m96 crop, 5-frame-median voting, AE-settle
  drop), reusable as the replay baseline for the next RGB PAD candidate.
- [`dim-room/`](dim-room/): the 2026-10-21 dim-room sensitivity harness for
  the shipped ViT cue (#1155): darkening, grain, JPEG, blur, contrast and
  photon-noise arms on LFW through the scorer contract, with the per-frame
  scores and a check against the recorded 2026-08-21 LFW scores
  (`docs/research/2026-10-21-vit-dim-room-cue-evaluation.md`).
- `quantize_liveness_vit_selective.py --src <fp32.onnx> --out <out.onnx> [--mode hybrid-nbits8|skip-fc2-fp32]`:
  reproducible post-GELU-exempt selective quantization builder for
  `liveness_vit.onnx` (ADR-0013 amendment 2026-12-23). Quantizes the 60
  non-`fc2` transformer `MatMul` projections with dynamic per-channel `QInt8`
  and `reduce_range=True` (bit-exact across non-VNNI AVX2 and AVX-VNNI CPUs),
  while keeping the 12 outlier-heavy post-GELU `fc2` projections out of INT8
  activation quantization (`hybrid-nbits8`: 8-bit `MatMulNBits` `block_size=128`
  `accuracy_level=4`, `85.81 MiB`; `skip-fc2-fp32`: FP32 `fc2`, `165.97 MiB`).
  Requires `onnx`, `onnx-ir`, and `onnxruntime` (`1.32.0` used for the recorded
  qualification artifact).

Python deps: `numpy`, `opencv-python` (>= 4.6 for `FaceDetectorYN`),
`onnxruntime`. Detection uses irlume's shipped YuNet file.

- `flir-live-session-scores.txt` / `mn3-session-scores.txt`: the recorded score
  summaries from the 2026-07-17 sessions, verbatim.
