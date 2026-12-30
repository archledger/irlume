# ADR-0020: Service concurrent camera queues while collecting PAD evidence

**Status:** Accepted and implemented in 0.12.0; bounded ASUS validation complete,
without a general latency or hardware-qualification claim
**Date:** 2026-09-11
**Related:** [ADR-0013](0013-ship-pad-models-default-on.md),
[ADR-0014](0014-schedule-aware-pairing-budget.md),
[ADR-0019](0019-fail-closed-pad-availability.md)

## Context

RGB PAD requires five fresh scores before its median can support admission.
Ordinary concurrent authentication opens new streams and establishes their
delivery rate for each retry. In the September 11 ASUS experiment, individual
rate establishment intervals were about 3.13 seconds. Neither tested ordinary
concurrent revision completed the required evidence within its request budget.
Deferring unnecessary identity work alone did not establish a login speedup.

Holding streaming sessions across inference avoids repeated startup work only
if their queues continue to be consumed. Idle queues can overflow and invalidate
delivery evidence. Alternating blocking reads can also throttle the faster
camera behind its slower companion. Sequential grouped authentication has a
different capture schedule and admission policy, so its evaluator cannot simply
be applied to concurrent frames.

## Decision

Keep transport servicing in `irlume-camera` and the bounded evidence collection
policy in `irlume-auth`. A paired processing operation borrows both held stream
owners, services each independently on a scoped thread, and runs inference on
the calling thread. Its transport result contains the processing result; model
errors do not become camera-degradation events. Every servicing worker joins
before a result can escape, including after failure or unwinding.

An eligible concurrent login operation opens one pair and establishes its full
existing rate window. It captures and processes at most five fresh pairs. The
collector continues only for Live evidence with an eligible RGB face whose PAD
state is pending. Every sample is qualified once. Any other result ends that
collection under ordinary outcome precedence. Only the final admissible sample
is used for identity; the collector does not try later samples for a better
identity score. (Amended 2026-12-19: see the amendment below. Amended
2026-12-29 by [ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md):
once 3 of the first `< 5` finite ViT scores reach `0.55` without a required IR
PAD execution failure, the collector terminates early at Vote 3 or 4 with
`Spoof`, skipping Votes 4 and 5 capture, Vote-4 speculative ArcFace, and Vote-5
Track 2.2 FaceMesh, withholding IR renewal because `PairWindows::complete_vote`
returns `false`, while genuine live grants still require all five pairs;
disable with `IRLUME_PHASE3_PAD=0`.)

Eligibility requires the live runtime pair contract, enabled IR and both PAD
models, non-demoted concurrent authority, and the existing login/lock operation
and grace-window scope. (Amended 2026-09-26: the privileged prompts join that
scope under `privileged_grouped_pad_evidence`; see the amendment below.) Stored measured concurrent qualification permits
automatic selection. The existing explicit concurrent override can exercise
this path under the same runtime validation without changing stored
qualification. Grouped sequential, IR-only, RGB-only, enrollment and support
operations retain their separate capture paths.

Identity deferral is confined to this managed collector. Ordinary RGB+IR
attempts, including sequential fallback and operations outside the eligibility
scope, retain eager identity materialization before PAD qualification. They
keep their existing identity-error precedence and retry-cost behavior. The
earlier experiment that deferred ordinary attempts is not part of this scope.

Amended 2026-11-17: the
[required-failure retry exception](#amendment-2026-11-17-required-execution-failure-stops-retry)
qualifies ordinary outcome precedence without moving identity preparation.

Every analyzed pair must satisfy the existing runtime contract and concurrent
pairing rules. Successive acquisition windows must advance without overlap or
replay; intervening validated discarded frames need not become PAD samples.
Evidence cannot cross recovery, fallback or requests. Any transport failure,
including a failure during the final dequeue after successful processing,
invalidates the prepared result and clears the collection's votes.

Streaming owners are released before final admission. (Amended by ADR-0027,
2026-09-22: the final release of a request happens after the decision has
been handed to the connection thread; the inter-round releases of the retry
loop and everything the decision depends on are unchanged.) The original
request deadline applies throughout. The retry estimator measures the complete
collection, including inference and cleanup, and retains the existing
sequential fallback cost floor. The rate window, PAD operating points,
concurrent skew limit and identity thresholds do not change.

## Consequences

- Startup validation may be paid once for several PAD samples, but successful
  authentication and refusal latency must be measured before claiming a gain.
- Independent servicing adds two temporary scoped workers during processing.
  It avoids detached workers and retained queues between requests.
- A processing callback can mutate pending evidence before a tail failure is
  known. Authentication must discard that state as well as the returned value;
  dropping the value alone is insufficient.
- Cancellation remains cooperative at driver and inference boundaries. Joining
  workers guarantees ownership cleanup, not forced termination of a blocking
  model call or a hard cancellation-latency bound.
- Deterministic transport, provenance, policy and cleanup tests complement
  attended hardware comparisons. They do not establish camera stability or
  additional spoof resistance on their own.

## Amendment 2026-09-26: privileged prompts

`sudo`, `su`, `doas` and polkit prompts may use this collector on a pair whose
stored qualification is qualified concurrent, under the same owner setting
that already admits them to the grouped sequential collector,
`privileged_grouped_pad_evidence`, which now defaults on (`0` turns it off for
both collectors). Such a request reserves the login grace window through the
same metadata-only hint the grouped route uses, now reading either conclusive
verdict from the stored record, because the collector keeps its
`window >= GRACE_WINDOW_MS` gate. Credential release keeps the local login and
lock scope.

The default changes for the grouped sequential collector as well. Since 0.13
the setting was an owner opt-in; from this amendment a machine without the key
admits its privileged prompts to whichever collector its pair's stored
qualification selects. `0`, any value that is not an on spelling (an empty
`key=` included) and an unreadable settings file keep the ordinary short-window
path, where one attempt casts one ViT vote.

Measured on the NexiGo N930W pair on archhost (maintainer present): the lock
screen granted in 6.7 and 8.1 s through this collector, while `sudo`, left on
the ordinary path with one ViT vote per attempt, timed out three times inside
the old 5-second privileged window and was refused as liveness twice inside a
10-second one, each attempt paying about 4 s of rate establishment. The
privileged prompts ask for a typed `yes` before any scan (ADR-0010), so the
longer reservation is spent only after the person at the prompt chose face.

Nothing downstream moves: the rate window, the five-sample bound, PAD
operating points, the skew limit and identity thresholds are the lock
screen's, and every other rule of this ADR applies unchanged.

## Amendment 2026-11-17: required execution failure stops retry

Ordinary eager identity materialization and its error precedence remain.
Managed non-Live/dark preparation also stays eager (amended 2026-12-18 below
for pure presence-retryable refusals with no recorded PAD execution failure).
The managed collector's visible-Live optimization, pending-evidence collection
and stopping rules do not change.

Final shared admission first selects the existing decision, including
authority checks and terminal refusals. Only an otherwise-presence-retryable
denial is replaced by a recorded required execution failure, as clarified
in [ADR-0019](0019-fail-closed-pad-availability.md#amendment-2026-11-17-execution-failures-before-retries).
The outer grace loop therefore does not capture again for that failure.
The full PAD policy is not moved ahead of liveness, and normal absence or
inapplicability is not converted into an execution failure.

Existing terminal ordinary diagnostics keep their order. A dark template
refusal remains prior where reached; a lit-scene retry can be replaced
before that later check. Grouped terminal diagnostic priority remains
separate, rather than becoming the ordinary policy wholesale.

Transport/tail-drain validity, stale-pair qualification, request windows,
modality requirements, identity thresholds, PAD operating points, finite
score settlement and teardown ordering remain unchanged. The request keeps
its reserved durable charge and uses the existing `RuntimeUnavailable`
short-strike policy.

## Amendment 2026-12-12: presence retries reuse the held concurrent pair

Before this amendment, any non-Live sample (including a transient `NoFace`,
framing `Uncertain`, or `SpoofNoIrFace` while a user leaned into frame)
ended the managed collection, tore down both healthy concurrent streams, and
forced the outer grace loop to re-arm and re-establish both streams from
scratch (measured at +1.7 s on Logitech BRIO 4K and +4.8 s on #1399's
laptop).

The managed concurrent collector may now continue on the same armed,
rate-established, actively-drained pair when a sample yields a pure
presence-retryable refusal (`NoFace`, framing `Uncertain`, or
`SpoofNoIrFace`) and enough time remains in the request deadline for another
sample (`remaining >= costliest_sample`, capped by a defensive upper bound):

- Partial RGB PAD votes are cleared (`vit_scores.clear()`) and the pending
  sample counter resets to zero before the next sample, so interrupted
  presentations never share votes (ADR-0013).
- `Live` outcomes, dark-IR candidates (`!has_rgb && has_ir`, ADR-0016),
  non-`NoIrFace` `Spoof` verdicts, `ExposureUnmeasurable`, required PAD
  execution failures (ADR-0019 / amendment 2026-11-17), and transport or
  contract faults all exit immediately under existing precedence.
- Every retried sample still passes `process_pair_while_draining`, live
  runtime-contract checks, and strictly advancing disjoint `PairWindows`.
  No threshold, vote count, retry ceiling, or teardown ordering changes.

## Amendment 2026-12-18: presence retries defer identity materialization

In `v0.18.0` field traces (#1399), pure presence-retryable `Uncertain` samples
inside the managed concurrent collector still ran eager ArcFace identity
inference (`904.8 ms` cold on the first attempt and `568.8 ms` across two warm
retries on the second) even though those embeddings were discarded immediately
on retry or final liveness refusal.

The managed concurrent collector now skips identity materialization for samples
that satisfy the tightened held-pair presence-retry predicate (framing, washout,
or missing-face `Uncertain`, or lit `SpoofNoIrFace`, with no recorded PAD
execution failure including non-finite scores, and not a dark-IR candidate):

- Partial RGB PAD votes still clear (`vit_scores.clear()`) and attempt facts
  still update before retrying or settling.
- If the collector settles on a deferred presence refusal (budget or retry
  ceiling reached), final admission still checks pinned enrollment and split
  boundaries (`attempt_boundary_refusal`) before returning the exact liveness
  refusal without running identity inference.
- Dark-IR candidates (`!has_rgb && has_ir`), terminal `Spoof` verdicts,
  faceless `SpoofNoIrFace`, `ExposureUnmeasurable`, any sample carrying a
  recorded PAD execution failure (`Unavailable`, `InferenceFailed`, or
  non-finite score), and all ordinary attempts outside the managed concurrent
  collector retain eager identity materialization and its existing error
  precedence.

## Amendment 2026-12-19: overlap Vote-4 identity inference across Vote-5 capture

Amends the rule that only the final admissible sample (Vote 5) supplies identity
embeddings: inside the managed concurrent collector, once Vote 4 clears every
single-frame admissibility and PAD gate, Vote 4's ArcFace identity inference
(`glintr100`, ~140-185 ms) may run on a scoped worker thread concurrently with
Vote 5's `capture_pair_with` V4L2 I/O wait (`IR_BURST` = 10 frames, ~333-667 ms)
and join strictly before Vote 5's detection, `FLIR`, and `ViT #5` run (zero
`heavy_pool()` CPU core contention). This applies uniformly across `Verify`,
`CredentialRelease`, and `AppConsent` under eight mandatory invariants:

1. **Request-local scope only:** The stashed Vote-4 candidate lives strictly as
   a local variable inside `managed_concurrent_attempt` and is never stored on
   `Engine` across requests.
2. **Full single-frame Vote-4 admissibility:** Vote 4 may stash ONLY when
   `vit_scores.len() == VIT_PAD_VOTE_N - 1`, `verdict == Verdict::Live`,
   `!sequential_posture()` (ADR-0014 tight pairing), both RGB and IR faces are
   present, Vote 4's own `rgb_pad` score is finite and strictly below
   `VIT_PAD_THRESHOLD` (preventing a high-spoof Vote-4 frame from masking behind
   a 5-frame median), `ir_pad` is finite and strictly below `IR_PAD_THRESHOLD`,
   and `ir_center_edge_ratio` meets `enrollment.ir_center_edge_ratio_floor()`
   when calibrated.
3. **Single-use consumption and invalidation:** Vote 5 takes the candidate once;
   any presence retry, washout ROI application, or `vit_scores.clear()` clears
   it unconditionally.
4. **Unchanged Vote-5 PAD admission:** Vote 5 still completes full capture,
   runtime contract validation, strictly advancing `PairWindows`, cross-spectrum
   liveness, `FLIR`, `ViT #5`, and 5-frame median admission before consuming any
   embedding.
5. **Cross-frame face continuity guard:** Vote 5 consumes Vote 4's embeddings
   only when Vote 5 is `Verdict::Live`, `!sequential_posture()`, both RGB and IR
   faces are present, and both normalized bounding-box IoUs between Vote 4 and
   Vote 5 are `>= 0.35`. Otherwise Vote 5 discards the speculative result and
   falls back seamlessly to Vote-5 `materialize_pair_identity`.
6. **Terminal and error precedence:** On any non-Live Vote 5 (`Spoof`,
   `PresenceRefused`, `Dark-IR`, `ExposureUnmeasurable`, or PAD failure), the
   speculative result (including any error) is discarded so it can never mask
   Vote 5's terminal verdict. On a Live Vote 5 whose speculative pass returned an
   error, active cancellation/deadline propagates first, otherwise Vote 5 falls
   back to Vote-5 `materialize_pair_identity`.
7. **Exact cancellation parity:** The scoped worker checks only
   `request_cancelled` and `authentication_deadline` (matching
   `Engine::check_request_active()`; never aborting on `stop_requested`).
8. **Diagnostics and rollback:** Consuming a speculative result emits
   `TraceStage::IdentityInference` with the worker's measured `elapsed_us` at
   Vote 5's materialization boundary; discarding on refusal/retry emits no
   spurious `IdentityInference` event. `IRLUME_SPECULATIVE_IDENTITY=0` disables
   overlapped speculative identity unconditionally.
