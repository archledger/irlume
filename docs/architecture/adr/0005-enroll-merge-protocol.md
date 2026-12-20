# ADR-0005: One face is one profile; the enroll protocol reports the merge

**Status:** Accepted and DONE. The engine already enforced the identity model;
this ADR records it and fixes the two things sitting on top of it that
contradicted it (issue #15): the TUI's non-merge-aware split protocol, which
crashed, and the copy that told users to make a second profile for glasses.
Implemented 2026-07-18 (`Response::Enrolled`, the merge-aware `enroll_worker`
plus a confirm modal, and the copy corrections).

**Date:** 2026-07-18

## Context

A profile is one identity. `MAX_PROFILES = 3` people, each holding up to
`MAX_SCANS_PER_PROFILE = 30` scans of that one person (glasses, lighting, angle,
beard; see Amendment 2026-12-19 below for explicit primary-profile generational
refresh at the 30-scan cap). A face can never own two profiles: `Engine::enroll_profile`
(`crates/irlume-auth/src/lib.rs`) probes the capture, and if it matches an
existing profile above `RGB_MATCH_THRESHOLD` it merges the scans into that
profile and returns `EnrollOutcome::Merged`; `add_scan` carries the same
`colliding_profile` guard. So enrollment auto-routes: a matching face strengthens
its existing profile, a novel face creates a new one (or is refused at 3).

Two things on top of that model disagreed with it.

The TUI drives enrollment as separate daemon calls for per-scan framing: scan 1
is `Request::Enroll` (create), scans 2..N are `Request::AddScan` (append). Both
`New` and `Merged` collapsed to `Response::Ok(String)` in the daemon, so
`enroll_worker` could not tell them apart. For an already-enrolled face, scan 1
merged into the existing profile, the worker read it as an ordinary success, and
scan 2's `AddScan` targeted a profile that was never created, failing with
`no face profile '<name>'`. Net: one orphaned scan on the old profile and a
confusing error (issue #15).

The Profiles-tab tip, the README FAQ, and the SETUP guide told users to enroll a
second profile named `glasses`, which the identity model forbids.

## Decision

Carry the resolved profile in the protocol, and make the TUI honor the merge
instead of fighting it.

- `Response::Enrolled { profile, created, added, total, added_scans }` replaces
  the stringly `Ok` for enroll results. `created` distinguishes a new profile
  from a merge; `added_scans` names the scans this call appended so a caller can
  undo a merge precisely. `EnrollOutcome::Merged` gained the same
  `added_scans`.
- `enroll_worker` reads scan 1's `Enrolled`. On a merge it stops and hands off
  to the UI, which shows a confirm: "this face is already enrolled as X; add
  these scans to it?". On yes it captures the rest via `AddScan` against the
  resolved profile (capped at the 30-scan budget); on no it deletes the one
  merged scan so the profile is left exactly as it was. The CLI enroll paths
  print the same friendly result.
- The copy now matches the model everywhere: variants of one person are extra
  scans added with Improve Recognition (`[a]`), not a second profile (Profiles
  tip, merge modal, README, SETUP, the `MAX_PROFILES` comment).

The confirm is explicit rather than silent because the user asked for a new
profile and gets told they already have one; a modal makes that visible and
reversible instead of surprising.

## Consequences

| Enroll scenario | Result |
| --- | --- |
| New person, a slot free | New profile created |
| New person, already 3 profiles | Refused: "at the max of 3 profiles" |
| Already-enrolled face, TUI new-profile | Confirm modal; yes adds scans to the matched profile, no leaves it unchanged. No crash, no orphan |
| Same person, glasses that still match | Merge, strengthening recognition |
| Same person, look drifts below threshold | A new profile, the one seam below |

The identity check is threshold-based on the face embedding, so "new person"
means "matches no existing profile above `RGB_MATCH_THRESHOLD`". The one place
the model can misfire is the same person whose look drifts so far it drops below
threshold (heavy disguise, drastic lighting): it reads as a stranger and eats a
profile slot. This is inherent to any threshold identity check and is not a
policy change here. Making that auto-created profile visible and offering a
"merge into" action to fold it back is left as a follow-up (issue to file), not
part of this fix.

Nothing here touches the identity policy or auth security; it is protocol, UI,
and copy.

## Amendment 2026-12-19: Generational scan budgeting for explicit primary-profile refresh

An account's primary face profile (`enr.profiles[0]`) can reach the
`MAX_SCANS_PER_PROFILE = 30` cap in the loaded recognizer space over long-term
use (new glasses, facial hair, lighting shifts) without needing a full
`--reset` that discards the baseline enrollment.

- **Primary profile only:** Generational refresh is scoped strictly to the
  account's primary profile (`idx == 0` in the primary enrollment store).
  Secondary/additional profiles (`idx > 0`), cross-user merges, and ADR-0024
  secondary camera groups are never pruned and are refused cleanly before
  emitter preflight or camera open.
- **Unchanged FAR and baseline guarantees:** `MAX_SCANS_PER_PROFILE = 30`,
  `DEFAULT_ENROLL_SCANS = 10`, and `scaled_threshold` FAR scaling remain
  untouched. `FaceScan` gains an optional additive field
  `generation: Option<u32>` (`None` or `Some(0)` = baseline generation 0;
  omitted when `None` so legacy and pre-refresh enrollments re-serialize byte
  for byte). The first `DEFAULT_ENROLL_SCANS` (10) gen-0 scans in the loaded
  recognizer space are permanently protected and never evicted. Scans from
  other recognizer spaces are never evicted.
- **Strict ADR-0017 preservation:** Authentication never adapts, evicts, or
  rewrites templates. Pruning runs only when the user explicitly opts in via
  `irlume enroll --improve --refresh` or `irlume profiles add-scan --refresh`,
  sending the dedicated `Request::RefreshScan` (and
  `BackendProfileMutation::RefreshScan`) variant under the same privilege
  posture, active-seat gate, and PolicyKit approval as `AddScan`. Leaving
  `BackendProfileMutation::AddScan` strictly untouched preserves wire
  compatibility under `#[serde(deny_unknown_fields)]`, while older daemons
  refuse `RefreshScan` with `Error("bad request")`. Plain `AddScan` on a full
  profile keeps the exact existing refusal.
- **Decaying generational budget and fail-closed commit order:** When the
  primary profile has `room == 0` in the loaded recognizer space and
  `RefreshScan` (`allow_generational_prune == true`) is dispatched:
  - `next_gen = max_gen_in_space.saturating_add(1)`
  - `budget = (MAX_SCANS_PER_PROFILE / (next_gen.saturating_add(1)).min(10)).max(1)`
    (gen 1: 15, gen 2: 10, gen 3: 7, gen 4: 6, gen 5: 5, gen 6: 4, gen >= 7: 3).
  - Eligible scans in the loaded recognizer space are all `gen >= 1` scans plus
    any legacy gen-0 scans beyond the first 10 baseline gen-0 scans, ordered
    oldest-first by `(generation, scan_index)`.
  - Capture target is clamped to `count.clamp(1, evictable.min(budget))`.
  - A delete confirmation identifies a scan by its profile and name.
    The first replacement starts a separate `Face Scan R1`, `Face Scan R2`,
    ... sequence. Reserve the batch before eviction. Skip labels in use
    across all profiles and recognizers. Only the stored counter advances
    the sequence; a user-chosen label can occupy a name but cannot set the
    counter. Later additions, merges and refreshes continue from the optional
    `Enrollment::last_scan_number` even after a rename or deletion. An
    enrollment without a replacement keeps first-free `Face Scan N` numbering
    and omits the field. Explicit renames, deleting the entire enrollment
    and a full reset remain outside this automatic numbering guarantee.
  - Capture, short-capture refusal, anti-mixing (`foreign_owner_in_capture`),
    cancellation (`observer.check`), preemption (`should_stop`), and
    camera-binding continuity (`captured_binding` / `resolve_commit_binding`)
    all succeed before evicting `captured.len()` oldest eligible scans,
    inserting the new scans stamped `generation: Some(next_gen)`, preserving
    `scans_in_space <= MAX_SCANS_PER_PROFILE`, and refitting per-profile IR
    calibration (`refit_profile_calib`).

### Rollback after a replacement

Only generation-aware writers are supported after the first replacement.
On rollback, keep the primary enrollment read-only until a daemon that
supports `RefreshScan` is running again. This is an operational restriction:
the previous daemon reads the enrollment but drops both the generation and
the reserved scan number on any rewrite, even a profile rename. A normal
load leaves the enrollment alone. A template-key reseal updates the separate
key file. Both refresh commands warn before dispatch. Scan names and capture
dates cannot reconstruct a lost cohort.

For example, after round 1 a generation-aware rename preserves the next
limit of 10. An older writer drops the history, so a subsequent upgrade
sees generation 0 and a limit of 15. The first 10 baseline scans and the
30-scan cap still apply. Avoid further refreshes after an unsupported write
until the owner has reviewed the enrollment and accepts a fresh budget.
