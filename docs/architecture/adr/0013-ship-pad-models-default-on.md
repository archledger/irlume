# ADR-0013: Ship both PAD models default-on (ViT RGB + FLIR IR)

**Status:** Accepted
**Date:** 2026-08-22
**Amended by:** [ADR-0019](0019-fail-closed-pad-availability.md), which makes
required PAD availability fail closed while keeping the daemon available;
[ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md)
(2026-12-29), which activates exact algebraic 3-of-5 early-spoof
short-circuiting on the five-frame ViT vote window while keeping the `0.55`
threshold and five-vote requirement for genuine grants unchanged
**Implementation:** Complete with this PR. `liveness_vit.onnx` (Adedev-W
LivenessModels-ONNX, MIT, sha256 `c7f8a6f3…`) and `flir.onnx` (Alibaba DAMO
ModelScope `cv_manual_face-liveness_flir`, MIT, sha256 `df80cea7…`) are
shipped as release assets, installed by every distribution lane,
checksum-checked against `models/SHA256SUMS` at startup when enabled and present
([clarified below](#amendment-2026-11-17-startup-checks-and-required-pad)),
and consulted DENY-ONLY at their measured operating points.
Kill switches: `IRLUME_PAD_VIT=0` / `pad_vit=0` and
`IRLUME_PAD_IR=0` / `pad_ir=0`.

## Context

ADR-0001 set the bar for SHIPPED weights: licenses on the weights and
warrantable training data. That bar exists because a shipped model is
trusted by default and its failures are silent. The opt-in third-party lane
(`irlume models enable`, `irlume_common::thirdparty`) was created for
measured models that fail that bar — FLIR was its first (and until now only)
qualified entry, which meant the single measured defence against the
life-size print attack (the 2026-06-30 breach species, 98.6% APCER against
the physics gate) required an enablement step almost nobody would run.

The 2026-08-21/-22 PAD evaluation campaign changed the evidence base:

- Seven software cues were measured against a labeled 480-frame deployment
  corpus (`docs/research/2026-08-22-screen-attack-pad-survey.md` part 2):
  the shipped moiré cue, 1D/2D banding, MiniFASNet, instrument-rectangle
  detection, POS rPPG, and landmark micro-motion. **None separates a phone
  at login distance from a genuine face** on this camera class, and every
  failure now has a measured physics reason.
- The Adedev-W ViT classifier is the one measured exception for the
  **print/banner species**: 100% detection across every presentation in two
  independent sessions, 0 false-fire frames in 180 genuine frames including
  dim and close regimes and glasses. Its phone coverage is honestly
  incomplete (see Consequences).
- The industry survey confirms no shipping system does passive RGB-only
  screen defense; IR is the answer for screens (which is irlume's
  architecture), and the print species is the RGB gap that remains.

The user decision (2026-08-22): both models ship DEFAULT-ON. This ADR
records why that is sound and what it costs.

## Decision

1. **Both models ship in every package** as release assets on `models-v1`,
   installed to `/usr/share/irlume/models/`, pinned in
   `models/SHA256SUMS`, checksum-checked at startup, fetched by
   `scripts/fetch-models.sh` for dev/CI trees. Verification follows the
   shipped-model house policy, not the opt-in lane's: `IRLUME_MODELS_STRICT=1`
   refuses a present-but-tampered cue; in the default non-strict mode a
   mismatched file warns and the cue still loads from the path (the same
   warn-first policy det/mesh/blaze follow — tampering a deny-only cue is
   capability-equivalent to its kill switch, which root can set anyway).

   Clarified 2026-11-17: the kill-switch equivalence above no longer holds
   under ADR-0019; see the
   [startup amendment](#amendment-2026-11-17-startup-checks-and-required-pad).

2. **DENY-ONLY wiring, unchanged from the opt-in lane's contract.** Each cue
   can downgrade a Live verdict to Spoof and NOTHING else. A false fire
   costs the password; an absent or wrong cue can never cause a grant. This
   asymmetry is the entire safety argument for default-on.

3. **ADR-0001 is amended, not overridden, for deny-only cues:** a PAD cue
   whose worst case is a password fallback may ship default-on with MIT
   weights and UNDOCUMENTED training data, provided (a) it is measured on
   deployment hardware against the published attack species with the
   measurement committed, (b) the provenance gap is disclosed in
   `models/README.md` and the startup line, and (c) a kill switch exists.
   Grant-capable models (recognition, detection) keep the full ADR-0001
   bar unchanged. The bar for shipped models is now tiered by blast radius,
   which is the property ADR-0001 was protecting all along.

4. **Operating points are the measured ones, pinned by tests:**
   - ViT: m96 crop, **0.55** with a 5-frame-median vote per authentication.
     0.60 was the single-camera (Zenbook) qualification number; fleet
     validation measured the NexiGo banner at presentation-medians 0.55–0.60,
     which 0.60 misses entirely. At 0.55: every login-distance banner
     presentation on both cameras measured 0.594–0.656 (caught), every
     genuine presentation on both cameras (desk/dim/close/glasses) measured
     0.27–0.465 (margin 0.085), and 0 of 531 sampled LFW all-genuine
     presentations fire (0.50 would fire 7.3% — rejected). The vote is part
     of the measurement (it is what holds the genuine side at zero).
     (Amended 2026-10-21, below: no committed record shows which LFW
     images, grouped how, produced the figures at 0.55 and 0.50; on the
     committed scores, 4 of 1,072 per-identity groups of five LFW images,
     every group of one identity, reach 0.55, and 131 reach 0.50.)
     (Amended 2026-10-22, below: 0.594 and 0.656 are the Zenbook
     qualification's banner medians, close and at login distance; the
     NexiGo banner was recorded only as one score per assessment call, so
     no NexiGo presentation median is on record.)
     (Amended 2026-12-29 by [ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md):
     the `0.55` threshold, `vit_vote_denies`, and five-vote requirement for
     genuine grants remain unchanged, while an in-progress `< 5` finite vote
     window now short-circuits as `Spoof` once 3 scores reach `0.55` unless
     disabled with `IRLUME_PHASE3_PAD=0` or suppressed by an ADR-0019 required
     IR PAD execution failure.)
   - FLIR: 0.9 on lit-phase IR frames, the 2026-07-27 re-measured window
     (genuine max 0.702, attack floor 0.941).

5. **Kill switches** are first-class: env (`IRLUME_PAD_VIT` /
   `IRLUME_PAD_IR`) and settings.conf (`pad_vit` / `pad_ir`). A
   kill-switched cue skips startup verification entirely and its absence is
   named in the startup log. ADR-0019 changes their runtime consequence from
   an uncovered face path to password-only for face grants requiring that cue.

## Consequences

- **Accepted, disclosed: the ViT does NOT stop a phone at login distance.**
  The 2026-08-22 live session measured that species at P(spoof) 0.455 —
  inside the genuine band — twice, bistably (docs/research/
  2026-08-22-vit-live-qualification.md). The startup line states this. The
  phone species remains IR's job (screens present no face at 850 nm); a
  phone attack against a dual-camera host never reaches RGB matching with a
  Live verdict. On RGB-only convenience hosts the phone gap remains open —
  unchanged from before this ADR, because no measured cue closes it, and
  that tier never releases credentials.
- **Accepted: +345 MB payload** (343 MB ViT + 2 MB FLIR) across all
  distribution lanes and CI model fetches.
- **Accepted: latency.** The ViT scores only frames the gate verdicted Live
  (no cost on denying frames): 59 ms on a 5700G, 268 ms on the N100 fleet
  floor. First grants on the weakest host pay up to ~1.3 s of extra scoring
  until the 5-vote window fills; measured on the fleet before release.
- **The narrow window (0.04) is a standing risk:** a new camera or print
  landing inside [0.56, 0.604] produces false denials. The kill switch and
  the `pad-vit: p_spoof` journal line exist so an operator can diagnose and
  switch face authentication to password-only in one step. Re-qualification is required (and this ADR's
  Implementation status must change) if either threshold moves.
- **The opt-in catalog keeps both entries' provenance records** and remains
  the path for future PAD candidates; `flir` stays listed so existing
  `settings.conf` selections keep working (the daemon treats an explicit
  opt-in selection of a shipped cue as redundant, not an error).
- Four-host fleet validation gates the merge per the camera-change rule.

## Evidence

- Offline + at-scale: `docs/research/2026-08-21-vit-liveness-pad-evaluation.md`
- Live qualification (the phone finding): `docs/research/2026-08-22-vit-live-qualification.md`
- FLIR qualification + threshold addendum:
  `docs/pad-results/2026-07-17-third-party-pad-candidates.md`
- FLIR at 197 identities: `docs/research/2026-08-21-flir-public-nir-revalidation.md`
- The seven-cue survey: `docs/research/2026-08-22-screen-attack-pad-survey.md`

## Amendment 2026-10-21: the LFW figures behind 0.55

Section 4 and the `VIT_PAD_THRESHOLD` comment cite 0 of 531 sampled LFW
all-genuine presentations firing at 0.55 and 7.3% firing at 0.50, and the
vote test's comment added 1.3% at 0.52. All three first appear in the
2026-08-22 threshold change of #516, and the two percentages give no count
(#1166). The 531 comes from [the 2026-08-21
evaluation](../../research/2026-08-21-vit-liveness-pad-evaluation.md) (#515),
which reports a "5-frame-median presentation simulation" on LFW with 0 of
531 at or above 0.60, as #516 first did and as the `VIT_PAD_VOTE_N` and
`vit_pad_votes_deny` comments still did. The per-frame scores behind that
evaluation are committed; which images formed the 531 groups, how they
were drawn and the code that drew them are not. None of these figures can
be rerun, so they no longer support this decision.

The reproducible figures come from the committed per-frame scores
([`2026-08-21-vit-lfw-scores.csv`](../../research/2026-08-21-vit-lfw-scores.csv),
13,233 m96 scores of 5,749 identities), printed by `python3 summarize.py
--recorded ../../../docs/research/2026-08-21-vit-lfw-scores.csv` run in
`benchmarks/pad-candidates/dim-room/`. LFW holds still photographs, not
camera presentations, so two reference cases stand in for the five-score
median: each identity's images taken in fives in file order (1,072 groups
from the 423 identities with five or more images, different photos of one
person), and five scores drawn independently from those same 5,360
images, computed exactly (the median of five reaches the line when three
or more scores do). A camera presentation's frames covary in ways neither
case captures, so its refusal rate need not fall between them.

| Deny line | All images | Grouped images | Per-identity groups | Identities with such a group | Five independent draws, exact (3 significant figures) |
|---|---|---|---|---|---|
| 0.50 | 16.69% | 18.68% | 131 of 1,072 | 83 of 423 | 4.83% |
| 0.52 | 7.36% | 7.69% | 24 of 1,072 | 19 of 423 | 0.403% |
| 0.55 | 1.86% | 1.74% | 4 of 1,072 | 1 of 423 | 0.00509% |
| 0.60 | 0.29% | 0.15% | 0 of 1,072 | 0 of 423 | 0.00000332% |

The decision is unchanged: 0.55 with the five-score median, pinned by the
same tests. At 0.55 the four groups are every group of one identity.
Section 4 says the vote holds the genuine side at zero. On these
reference cases it does not: 4 of the 1,072 group medians (0.37%) reach
0.55, against 1.74% of the images in those groups.

## Amendment 2026-10-22: the banner figures behind 0.55

Section 4, the `VIT_PAD_THRESHOLD` comment, the two vote tests and the
models/README.md ViT row say every login-distance banner presentation on
both cameras measured 0.594 to 0.656. Section 4, the threshold comment and
the first vote test also say the NexiGo banner measured presentation
medians of 0.55 to 0.60 (#1169). The records give these figures:

| Camera | Record | Banner presentation | Statistic | P(spoof) |
|---|---|---|---|---|
| Zenbook | [2026-08-22 qualification](../../research/2026-08-22-vit-live-qualification.md), A1 | flat, login distance | median of 48 frame scores | 0.656 |
| Zenbook | 2026-08-22 qualification, A2 | close | median of 48 frame scores | 0.594 |
| Zenbook | #516 fleet run | distance not recorded | one score per call | 0.653 to 0.742 |
| NexiGo | #516 fleet run | login distance | one score per call | 0.576 to 0.607 |
| NexiGo | #516 fleet run | close | one score per call | 0.516 to 0.603 |

So 0.594 to 0.656 spans the qualification's two banner presentations on
one camera, and 0.594 is the close one. #516 ran its fleet validation
through `assess_probe`, which calls `Engine::assess` once per probe
iteration (six by default). Each call scores the ViT once, on the
per-pixel median of a five-frame RGB burst. At every #516 commit the only
ViT value the code logs is that score (`pad-vit: p_spoof`, or
`pad-vit(rgb-only): p_spoof` on the RGB-only tier the run used); the
vote's deny line carries the threshold, not the median, and the probe
prints only the verdict and its reason. From 715dc399 on, each call also
clears the vote ring first, so the vote cannot fill inside the probe.
Every #516 figure is therefore one score per call, and no five-score
median was recorded on either camera in that run. The NexiGo
"presentation-medians 0.55-0.60" rest on those scores.

The committed qualification scores
([`2026-08-22-vit-live-session-scores.csv`](../../research/2026-08-22-vit-live-session-scores.csv),
`p_spoof_m96`) reproduce both medians, and every five-frame window of
both banner presentations has a median at or above 0.55: 44 of 44 each,
lowest window medians 0.582 (close) and 0.583 (login distance). On the
NexiGo the lowest login-distance score was 0.576, 0.026 above the line,
and close-range scores went as low as 0.516, below it; no five-score
median of either presentation was recorded. The genuine side of section
4 mixes the same two statistics: 0.368 to 0.465 are the qualification's
desk, glasses, dim and close medians, 0.27 to 0.428 the #516 per-call
scores on four hosts, and the 0.085 margin is taken from the 0.465
median. None of the qualification's 143 genuine five-frame windows
reaches 0.55 (highest window median 0.502).

The decision is unchanged: 0.55 with the five-score median. The vote
tests keep 0.594 as their banner pin, now named as the Zenbook
banner-close median. It is the lowest banner presentation median on
record and the same statistic as the genuine pin (0.465, the Zenbook
dim-marginal median). The NexiGo figures are per-call scores and cannot
stand in for a presentation median; a NexiGo banner pin needs that
camera's presentation medians, recorded with their scores.

The 2026-08-21 evaluation also reports "Identity-median ≥ 0.60:
7/2,280". On its committed per-frame scores (13,233 images of 5,749
identities), 26 identity medians reach 0.60, every one of an identity
with a single image, and none of the 1,680 identities with two or more
images; no count of identities by number of images gives 2,280. The
dated evaluation keeps the figure with a pointer here; this decision
does not rest on it.

## Amendment 2026-11-17: startup checks and required PAD

The startup checks in the Implementation summary and Decision 1 are
warn-first by default. Unrecognized PAD weights can load if the loader
accepts them. Strict mode rejects those weights as `load-failed` while
keeping the daemon available, as ADR-0019 requires. Disabled cues skip
checksum checking and loading; missing cues remain unavailable.

Decision 1's equivalence between substituted weights and a kill switch
predates ADR-0019. A kill switch now removes required evidence and prevents
the affected face grants; a loaded substitute can still supply scores.
The historical rationale is retained but no longer describes that
consequence. ViT is required for RGB-only grants, both cues for RGB+IR
grants, and FLIR for dark and experimental IR-only grants. Other identity,
liveness and policy gates still apply.

This clarifies existing startup and availability behavior. It changes no
defaults, operating points, recorded measurements or runtime policy.

## Amendment 2026-12-23: selective post-GELU-exempt INT8 quantization qualification

Offline and live hardware qualification evaluated 16 CPU quantization schemes
derived strictly from the shipped `models-v1` `liveness_vit.onnx` (`327.53 MiB`,
SHA-256 `c7f8a6f3054b11f9719f5e24d37ec227721608fff8b90373c6c3e7659864161c`)
across four x86-64 CPUs (`Ryzen 7 5700G` non-VNNI AVX2, `Core Ultra 7 258V`
AVX-VNNI, `Core i5-1335U` AVX-VNNI, `Intel N100` AVX-VNNI), `5,816` strictly
held-out offline face images scored through production `irlume_vision::{Detector,
PadVit}`, and `105` owner-attended live webcam frames (`21` five-frame ADR-0013
windows across three cameras).

Rejected schemes (NO-GO):
- Static QDQ (`U8S8`): ViT activation collapse (`mean|d| = 0.056-0.087`,
  `max|d| = 0.165`, `100%` APCER on the 50-frame OULU-NPU pilot).
- All-72 dynamic INT8 (`dyn_qint8_mm_rr`): systematic `-0.0064` downward
  `p_spoof` bias (`+30` extra missed spoofs, `+12` prints, `-0.0190` ROC-AUC on
  `OULU-NPU`; `-0.0131` ROC-AUC and `+33` genuine denials on `CASIA-FASD test`).
  Activation profiling isolated the root cause to `27-160 sigma` post-GELU
  positive outliers entering the 12 MLP `fc2` down-projections (peaking at
  `+46.16` with `std = 0.289` in `layer.6`), which causes per-tensor
  `DynamicQuantizeLinear` to compress `99.9%` of activations into ~10 integer
  levels.
- Universal `QInt8` with `reduce_range=False`: measured up to `0.0244`
  cross-ISA `p_spoof` divergence between non-VNNI AVX2 (`5700G`) and AVX-VNNI
  (`258V`) from 16-bit `VPMADDUBSW` saturation. `reduce_range=True` produced
  bit-exact (`0.0000000` delta) outputs across both ISAs on ONNX Runtime
  `1.32.0`.
- `QUInt8` weights and 4-bit / `accuracy_level=1` `MatMulNBits`: `QUInt8` drops
  to `1.16x` on Alder/Raptor Lake AVX-VNNI (`U8S8` native `VPDPBUSD`); 8-bit
  `accuracy_level=1` runs slower than FP32 (`0.64-0.82x`); 4-bit regresses
  fidelity without meaningful speedup (`0.94-1.16x`).

Qualified candidate (`hybrid_qint8_60_nbits8_12fc2`, reproducible via
`benchmarks/pad-candidates/quantize_liveness_vit_selective.py --mode hybrid-nbits8`):
- Structure: 60 non-`fc2` transformer `MatMul` ops in dynamic per-channel
  `QInt8` (`reduce_range=True`), 12 post-GELU `fc2` `MatMul` ops in weight-only
  8-bit `MatMulNBits` (`block_size=128`, `accuracy_level=4`, FP32 activations),
  and patch `Conv`, attention `QK^T`/`AV`, `LayerNorm`, `Softmax`, `GELU`, and
  `/classifier/Gemm` kept in FP32.
- Footprint and speed (ADR-0047 prepacked on ONNX Runtime `1.32.0`): `85.81 MiB`
  raw (`-73.8%` vs `327.53 MiB`), `168.5 MiB` prepacked `.onnx.data` (`-74.1%`
  vs `651.4 MiB`), `402.5 MiB` peak single-session RSS on `258V` (vs
  `1,491.8 MiB` FP32), `3.1-4.6x` faster warm prepack load, and `1.44-1.73x`
  interleaved p50 speedup (`52.9 ms` `258V`, `67.8-72.1 ms` `5700G`,
  `90.0-138.9 ms` `1335U`, `169.8-189.2 ms` `N100`).
- Offline `0.55` parity (`5,816` held-out frames):
  - `OULU-NPU` (`1,701` full-res frames: `343` genuine, `642` print, `716`
    display): `0` extra missed spoofs (`-22` additional spoofs caught; print
    APCER `73.68% -> 72.27%`), `0.00%` genuine BPCER, `ROC-AUC 0.8860` vs
    `0.8883` FP32, `Pearson r = 0.9982`.
  - `LFW` (`2,115` frames across all `423` identities with >= 5 images):
    five-frame median BPCER `1.42%` (`6/423`) vs `0.95%` (`4/423`) FP32; the
    `+2` flipped identities had FP32 medians of `0.54993` and `0.54547`, with
    zero flips below `0.545`.
  - `CASIA-FASD test` (`2,000` held-out tight crops): APCER `46.20% -> 45.30%`
    (`+2` missed / `-11` gained), `ROC-AUC 0.6173 -> 0.6215`.
- Live webcam side-by-side qualification (`7` runs, `105` frames, `21`
  five-frame windows across Logitech BRIO `800x600`, ASUS FHD `640x480`, and
  ThinkPad Integrated `640x480`): `105/105` (`100%`) per-frame parity and
  `21/21` (`100%`) five-frame window parity at `0.55` (`12/12` genuine windows
  PASS, max genuine frame `0.4745`; `9/9` phone-screen spoof windows DENY,
  minimum spoof five-frame median `0.5927` vs `0.5901` FP32; overall
  `mean|d| = 0.00414`, `max|d| = 0.01348`; live inference speedup
  `1.39-1.78x`). Live physical paper-print spoofs were not re-run in this pass
  (offline `OULU-NPU` covered `642` print frames with `0` additional misses
  relative to FP32, print APCER `73.68% -> 72.27%`).

Decision: the `0.55` threshold and five-frame median rule remain unchanged.
`models-v1` remains immutable. The qualified `hybrid_qint8_60_nbits8_12fc2`
artifact (SHA-256
`bd97ec01fc990f22b825f51005c883a5f073cdd6c78bcd2a688b3493cf261cbd`) is cleared
for immutable `models-v2` release publication once the ADR-0047 prepack safety
gates (amendment 2026-12-23) are merged.

