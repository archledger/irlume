# ADR-0001: Single-frame IR-physics PAD; no multi-frame biological liveness

**Status:** Accepted (V1.0)
**Date:** 2026-06-28

> **Current disposition (updated 2026-09-18):** The dated PAD evidence and
> threshold conclusions below remain authoritative. User-performed eye
> mechanisms are retired by [ADR-0009](0009-head-gesture-only-consent.md),
> and head-gesture consent itself was removed outright in 0.12.0
> ([HEAD-GESTURE-REMOVAL.md](../HEAD-GESTURE-REMOVAL.md)); privileged intent
> now uses conventional PAM keyboard confirmation
> ([ADR-0010](0010-conventional-face-intent-confirmation.md)). The opt-in
> model offer/lane described in the 2026-08-04 update below was removed by
> [ADR-0015](0015-remove-thirdparty-model-lane.md); the shipped cues are
> default-on per [ADR-0013](0013-ship-pad-models-default-on.md).

> **Shipped-cue amendment (2026-08-22):** [ADR-0013](0013-ship-pad-models-default-on.md)
> tiers the shipped-weights bar by blast radius: DENY-ONLY PAD cues may ship
> default-on with MIT weights and disclosed-undocumented training data; the
> warrantable-training-data requirement below still governs grant-capable
> models unchanged.

> **Amended by ADR-0050 (2026-12-29):** [ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md)
> activates pure-Rust, zero-weights Phase 2 Track 2.2 near-field 3D-mesh NIR
> photometry (`IrNativeMesh`, deny-only) alongside the existing built-in IR
> liveness gate and shipped PAD models, closing the large-format flat and
> curved glossy print bypass without adding ML weights. See the dated amendment
> below.

> **Amended by ADR-0052 (2026-12-30):** [ADR-0052](0052-phase4-forensics-relight-swap-remediation-and-deferral.md)
> remediates Phase 4A defects and shadow-wiring seams, adds shared
> `secure_env`-backed controls (`IRLUME_PHASE4_GUARDS`,
> `IRLUME_PHASE4_SHADOW_TELEMETRY`), activates only the strictly non-denying
> `tightened_emitter_off_verdict` diagnostic field (enabled by default;
> disabled by `IRLUME_PHASE4_GUARDS=0`), and formally defers all live Phase 4
> actuation gates. See the dated amendment below.

## Context

Presentation Attack Detection (PAD) can be approached two ways: single-frame
**IR physics** (cross-spectrum co-location, shape-from-shading depth gradient,
corneal glint) or multi-frame **biological liveness** (remote photoplethysmography
[rPPG], respiratory/parallax motion, learned PAD CNNs). A proposal was raised to
add a low-latency (<500 ms, ~5-frame) biological-liveness layer using rPPG and a
distilled model such as MiniFASNet, to harden against 3D masks and active spoofs.

## Decision

irlume V1.0 relies **strictly on single-frame IR physics** for PAD and does **not**
add multi-frame biological liveness. The existing hard gate (face present in RGB
*and* IR, co-located; IR skin-reflectance; `ir_center_edge_ratio ≥ 1.03`; glint)
stands as the PAD mechanism.

## Reasoning

1. **The physics/latency paradox.** Reliable rPPG (heart rate ~1 Hz) or
   respiratory parallax (~0.3 Hz) requires observing multiple physiological
   cycles. The literature minimum for rPPG heart-rate is ~10 s, with ~60 s for
   reliability. A low-latency window (<500 ms) captures a small fraction of a
   single cycle and yields **no measurable biological signal**; it degrades to
   plain motion detection, which the IR depth gradient already subsumes for 2D
   attacks. "Low-latency rPPG" is self-contradictory.

2. **The clean-BOM block.** Bypassing the latency paradox with a learned PAD CNN
   runs into licensing: for the state-of-the-art models (MiniFASNet /
   Silent-Face) the training data is undocumented, and whether the
   repository's Apache-2.0 license was intended to cover the released
   weights is not resolvable from the repository text, which makes the
   grant too ambiguous for a clean bill of materials (checked 2026-08-07
   against the Minivision repository. An earlier revision of this ADR
   attributed CelebA-Spoof training to these models, which no public
   source supports). Integrating them reintroduces exactly the provenance problem the project removed
   elsewhere (see `FAIRNESS.md` and the model-licensing notes). No
   commercially-clean PAD dataset/model currently exists.

## Consequences: accepted residual risk

Without a temporal or learned PAD layer, irlume is vulnerable to **3D physical
replicas** (silicone masks with IR-approximating reflectance) and **active
IR-emitting spoofs** that satisfy the single-frame physics gate. These are
explicitly **out of scope for the V1.0 threat model**.

**This residual risk is *not* covered by the PAM fallback.** Face is configured
`auth sufficient` (single-factor) in every path (sudo, lockscreen, login), so the
non-biometric fallback engages only on biometric *failure* (a convenience path).
A spoof that *passes* the gate yields a full unlock with no fallback in the way.
Genuine mitigation of a successful spoof would require either (a) making the
biometric a non-sufficient factor combined with a second factor, (b) cryptographic
camera attestation, or (c) a clean-licensed PAD model, none of which are V1.0.
The accepted posture for V1.0 is: the IR-physics gate defeats 2D screen/print
(validated) and userspace injection (device pinning); 3D-mask and active-IR
spoofs are documented, accepted gaps for a future release.

## Revisit when

- A commercially-clean PAD dataset/model becomes available, **or**
- own-IR-rig data is collected to train a license-clean PAD model (the path noted
  in `THREAT_MODEL.md`), **or**
- the deployment moves to a higher-assurance posture requiring iBeta L2, at which
  point biometric-as-sole-factor should be reconsidered.

## Validation update (2026-06-30): residual risk demonstrated

The ISO/IEC 30107-3 self-test ([`../PAD_SELFTEST.md`](../../security/PAD_SELFTEST.md)) was run
against this gate (results:
[`../pad-results/2026-06-30-ir-liveness-selftest.md`](../../pad-results/2026-06-30-ir-liveness-selftest.md)).
Phone/laptop screen replays and a **matte paper** print were all rejected 0% APCER
(caught at `face_in_ir`). A **life-size glossy vinyl print** (a graduation banner)
**breached the gate at 98.6% APCER** (69/70 accepted as live).

Two consequences for this ADR:

1. **The residual risk is now demonstrated, not theoretical**, and the instrument
   is a cheap large-format **glossy print**, not an exotic 3D mask. Vinyl reflects
   850 nm (defeating `face_in_ir`), and on a **2D-IR camera** the brightness-ratio
   "depth" cue is mimicked by a large flat surface's illumination falloff (banner
   depth ranged 1.02–1.58, *overlapping and exceeding* the genuine 1.37–1.40 range,
   so **no depth threshold separates them**; threshold tuning is not a fix).
2. **The reasoning's premise that "the IR depth gradient subsumes 2D attacks" is
   falsified** for IR-reflective large-format prints.

**Direction (for a follow-up ADR):** the durable mitigation is **challenge-response /
temporal liveness**: a static print cannot blink or turn on command, so lightweight
motion/blink verification defeats this class without rPPG. The `require-eyes-open` +
IR-glint eyes scaffolding is the starting point. Reason (1) of this ADR (the rPPG
latency paradox) still stands; reason (2) does not, so temporal liveness should be
reconsidered, not for heart-rate rPPG, but for **static-artifact motion challenge**.

## Update (2026-07-16): acceptance bar for a learned PAD model

Issue #4 asked whether algorithmic-only PAD is permanent policy. It is not. The
bar is the clean-BOM standard the rest of the model stack already meets (YuNet,
BlazeFace, FaceMesh, and AuraFace are all learned models). A learned PAD model
is acceptable when all four criteria hold:

1. **Permissive license** on weights and inference code, compatible with
   GPL-3.0 redistribution.
2. **Training-data provenance:** licensed or consented data, not scraped.
   MiniFASNet / Silent-Face fail this criterion because their publisher does
   not identify the training dataset or document its license or consent
   basis.
3. **Reproducible training:** the pipeline from dataset to weights can be
   re-run, so the shipped weights are auditable rather than opaque.
4. **Inversion-risk assessment:** a model trained on real face/IR data can leak
   that data through model inversion, which conflicts with the
   raw-frames-never-leave-the-daemon stance. A spoof/live texture classifier
   trained on consented captures carries less identity information than a
   recognition model, but a candidate still owes an explicit assessment.

Criterion 4 was contributed by issue #4.

## Update (2026-08-04): the model is offered during setup, and still not shipped

Measurement changed the balance. The algorithmic gate contributes nothing
against the demonstrated print: it returned `Live` for all 24 presentations in
#235, and again for every presentation of an enhanced attack on 2026-08-04, a
black cotton patch over the print's chin. That enhancement was measured twice.

With the model disabled, six presentations through `padcapture` carried the
centre/edge ratio to **1.31-1.53**
(`docs/pad-results/2026-08-04-occluder-gate.jsonl`), overlapping and exceeding
the committed genuine population of 1.26-1.49
(`docs/pad-results/2026-08-02-center-edge-corpus.jsonl`), so no floor that
accepts those genuine samples rejects this attack. The same material defeats a
floor-style implementation of the landmark-relief candidate (#25) by making an
absorbed chin return an unbounded ratio.

With the model enabled, six runs through the daemon's authentication path
(`docs/pad-results/2026-08-04-flir-vs-occluder.jsonl`) show the native gate
returning `Live` every time, at 1.06 bare and **1.32-1.44** occluded, while
`flir` refused all six: p_fake **0.988-1.000** on the two bare runs and
**0.998-0.999** on the four occluded ones, against a 0.9 threshold. Across
2026-07-17, 2026-07-27 and 2026-08-04 it has not failed to deny this attack.

So the default posture, where a printed photograph of an enrolled user passes,
is no longer defensible when a cue that stops it is one command away and most
users will never run that command.

**Decision.** `irlume setup` offers the model as a numbered step, with the
license and provenance on screen and the answer defaulting to yes. Declining is
one keystroke and the consequence is stated.

**What deliberately did not change:**

- The weights are **not** shipped in irlume's packages. Distributing weights
  whose training data the publisher does not document is the criterion-2 problem
  restated as a redistribution problem, and it is the same thing that blocks
  commercial use of the model stack.
- Nothing is fetched without consent. The daemon does not download on first
  start; setup asks, and `models enable` keeps its stricter type-the-name gate
  for anyone reaching that command without context.
- The cue stays **deny-only**. It can refuse a presentation the built-in gate
  accepted; it can never approve one the built-in gate rejected.
- `flir` still fails criteria 2 and 3, and irlume still does not warrant it.
  Offering a model is not certifying it, and the four criteria remain the bar
  for anything irlume would ship rather than fetch.

**The cost, stated plainly.** The operating window is narrow and thinly
measured: the highest genuine score recorded is 0.702 and the lowest attack
score 0.941, both from one subject on one camera, with the threshold at 0.9.
Genuine-side failures are mapped rather than absent, in dim strobe frames and
direct sun, and a blown frame drops p_fake into an abstain band (#237). More
users now inherit that false-rejection risk; every such failure falls back to
the password, which is why the trade is acceptable, and widening the evidence
beyond one subject remains the thing that would justify shipping rather than
offering.

## Amendment 2026-12-29: Phase 2 Track 2.2 pure-physics near-field 3D-mesh NIR photometry

Amended by [ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md).

The historical 2026-06-30 bypass (`69/70 = 98.6%` APCER on a life-size glossy
vinyl banner) stemmed from evaluating IR shading with a single scalar
center/edge brightness ratio that a large planar near-field reflector can
reproduce. [ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md)
activates a pure-Rust, zero-ML-weights deny-only physical liveness layer
(Phase 2 Track 2.2): linearized strobe lock-in radiometry (`PowerGamma(2.2)`
for 8-bit UVC IR, `Linear` for `Grey16`) coupled with near-field 3D canonical
skull-mesh Lambertian vs 2D quadratic shading regression over native IR
`FaceMesh` landmarks (`IrSamplingSource::IrNativeMesh`), denying flat and
curved surfaces only when squared-error and robust Huber fits jointly agree
(`delta_r2_quad < -0.45 && huber_loss_ratio_quad_over_3d < 0.42`) while keeping
every abstention strictly fail-neutral.

Across 5 independent active-IR cameras (568 evaluated live frames across 278
humans and 90 flat/tilted/curved/on-actor 2D spoof attempts, of which 76
reached Track 2.2 after 14 upstream BRIO `face_in_ir` rejections: 72
non-abstaining evaluations and 4 fail-neutral abstentions; see
[`2026-12-29-phase2b-photometry-qualification.md`](../../pad-results/2026-12-29-phase2b-photometry-qualification.md)),
the unified gate achieved `1/568` (`0.18%` BPCER, 95% CI `[0.00%, 0.98%]`)
while catching `71/76` (`93.4%`, 95% CI `[85.31%, 97.83%]`) of all Track
2.2-eligible 2D/curved prints (counting the 4 fail-neutral abstentions as
uncaught: `9/10` on ASUS UX5406S vinyl with `1` abstention and `2/6` on
Logitech BRIO vinyl with `3` abstentions; `71/72 = 98.6%`, 95% CI
`[92.50%, 99.96%]` conditional on non-abstention; `85/90 = 94.4%`, 95% CI
`[87.51%, 98.17%]` overall when including the 14 upstream BRIO `face_in_ir`
rejections). Rollback uses `IRLUME_PHASE2_PHOTOMETRY=0` via a systemd override
and `irlumed` restart, with no enrollment or schema changes.

## Amendment 2026-12-29: Exact algebraic 3-of-5 RGB ViT early-spoof short-circuit

Amended by [ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md).

[ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md)
activates exact algebraic 3-of-5 early-spoof short-circuiting on the shipped
RGB ViT PAD vote ring (`vit_vote_early_spoof_guaranteed`, halting as `Spoof`
once 3 of the first `< 5` finite scores reach `0.55` while keeping genuine
grants strictly at 5 votes and deferring to [ADR-0019](0019-fail-closed-pad-availability.md)
`RuntimeUnavailable` on required IR PAD execution failures), paired with
targeted Phase 3A shadow fixes and `ParallelDriftGuardrail::reset()`, while
deferring active multi-cue PAD fusion, PSDA identity scoring, forward
early-live acceptance, and active CTM drift blocking based on multi-corpus and
hardware qualification
([`2026-12-29-phase3b-pad-fusion-and-sequential-qualification.md`](../../pad-results/2026-12-29-phase3b-pad-fusion-and-sequential-qualification.md)).
Rollback uses `IRLUME_PHASE3_PAD=0` via a systemd override and `irlumed`
restart, with no enrollment or schema changes.

## Amendment 2026-12-30: Phase 4 remediation, bounded diagnostic guard, and deferral record

Amended by [ADR-0052](0052-phase4-forensics-relight-swap-remediation-and-deferral.md).

[ADR-0052](0052-phase4-forensics-relight-swap-remediation-and-deferral.md)
remediates Phase 4A defects across `irlume-core`, `irlume-vision`, and
`irlume-auth`, adds shared `secure_env`-backed controls
(`IRLUME_PHASE4_GUARDS` default ON, `IRLUME_PHASE4_SHADOW_TELEMETRY` default
OFF), isolates Phase 4 shadow telemetry from enrollment (`ADR-0017`), activates
only the strictly non-denying `Phase2ShadowTelemetry.tightened_emitter_off_verdict`
diagnostic field (leaving `radiometry.emissive_display_anomaly` and all live
decisions untouched), and formally defers live SH9 relighting, passive RGB
forensics denial, `#1155` SecureDark routing, live swap auto-reset, active
V4L2 Smith-predictor AE writes, and active OLED PWM/PRNU bursts based on the
real-corpus qualification in
[`2026-12-30-phase4b-forensics-relight-and-swap-qualification.md`](../../pad-results/2026-12-30-phase4b-forensics-relight-and-swap-qualification.md).
Rollback uses `IRLUME_PHASE4_GUARDS=0` with no enrollment or schema changes.

**Retained residual risks:** 3D physical masks (including 3D cutouts with a
live actor's nose protruding, caught at only `5/20 = 25.0%`), extreme direct
sunlight washout (where Track 2.1/2.2 abstains fail-neutral), and active
IR-emitting spoofs remain documented residual risks outside single-emitter
near-field shading. Clean-BOM rules for grant-capable models and shipped PAD
models ([ADR-0013](0013-ship-pad-models-default-on.md)) remain unchanged.

## Amendment 2026-12-30: Phase 5 Tier-2 remediation, opt-in V4L2 lock, and deferral

Amended by [ADR-0053](0053-phase5-tier2-remediation-v4l2-lock-and-hardware-prerequisites.md).

[ADR-0053](0053-phase5-tier2-remediation-v4l2-lock-and-hardware-prerequisites.md)
remediates the Phase 5A Tier-2 active optics math, scheduler, PLR, and ablation
harness defects, adds the default-OFF `IRLUME_PHASE5_TIER2` opt-in valve
(`irlume_common::config::tier2_challenge_enabled()`), and adds an opt-in
non-clobbering RAII V4L2 manual AE/AWB/gain lock primitive
(`ManualCaptureLockGuard` in `crates/irlume-camera/src/lib.rs`) without
altering default capture or authentication behavior. Headless-daemon display
rendering, `Request::Tier2StepUp` IPC, and active `C_LR`, `SpecDiff`, and
full-face NIR PLR auth gating remain formally deferred pending a consenting
desktop client and attended hardware qualification
([`2026-12-30-phase5b-tier2-remediation-and-hardware-prerequisites.md`](../../pad-results/2026-12-30-phase5b-tier2-remediation-and-hardware-prerequisites.md)).
