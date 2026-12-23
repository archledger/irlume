# ADR-0029: Camera selection follows the enrollment; cameras are shown by name

## Status

Proposed 2026-09-23, revised the same day after two design reviews.
Implements the automatic-selection policy that ADR-0024 §5 reserved and
changes its default; supersedes ADR-0028 §1's "explicitly configured pair"
rule for automatic mode only (item 5); amends nothing in ADR-0024's
authorization model or in ADR-0007's rule that identity is the USB
descriptor, never a name. Motivated by the "System → Cameras" page
as it stands on 2026-09-22 and by the reference desk (a Logitech BRIO as the
enrolled primary, a NexiGo N930W as an added camera, a built-in pair nobody
enrolled).

## Context

The Cameras page lists a pair as `video0+video2 · built-in · [3277:0059]`. The
node numbers are the one thing about a camera the user has no reason to know,
and they are not even stable across reboots; the `vid:pid` is meaningful to a
maintainer with the hardware table open and to nobody else. The page mixes
this list with the IR-emitter, tuning and unit-listing tools, which act on a
camera but are not about choosing one.

Choosing is manual. `set-cameras` writes `/etc/irlume/cameras.conf` with the
pair's nodes and identities; at daemon start `select_pair` prefers the
`IRLUME_RGB_DEVICE`/`IRLUME_IR_DEVICE` override, then the saved pair
re-anchored by identity (`resolve_saved_pair`, so a renumbered node is found
again), then a rank over the discovered pairs (`IRLUME_CAMERA_PIN` allowlist,
built-in first). Nothing re-selects while the daemon runs: docking a laptop
that was enrolled on its lid camera and a desk camera means opening the TUI
and picking again, in both directions.

Meanwhile the account already knows its cameras. The primary enrollment
carries the pair it was captured on (`camera_binding`, ADR-0024 §1) and the
secondary store carries every added camera's pair by identity (§2). The dual
path resolves the live pair against exactly these (`resolve_attempt_enrollment`)
and ADR-0028 made the IR-only path do the same (`resolve_ir_only_scope_at`).
What is missing is the step before that: choosing which connected pair to
open for this account, instead of assuming the pinned one. ADR-0024 §5 wrote
it down — "an explicitly enabled automatic-selection policy chooses a complete
eligible pair in a stable documented order: active legacy primary first, then
a canonical order of enrolled pair identities" — and it was never built, so it
has no setting, no order in code and no UI.

Two constraints shape the design. The bindings live inside the enrollment,
which on a TPM host is sealed: the daemon cannot rank pairs "for whoever will
log in next" without unsealing every account's key, so selection cannot be a
daemon-wide background decision. And a human-readable camera name is
available for free (`/sys/class/video4linux/videoN/name`, already read by the
IR target code, and the USB `product` string) but is explicitly not trusted
for identification (ADR-0007; `uvc_descriptor.rs` distrusts the `card` string):
a name may be shown, never matched on.

## Decision

Amended by [ADR-0032](0032-cross-device-pairing-by-administrator-pin.md)
(2026-09-28): `SplitPair` is a separate, explicitly authorized cross-device
candidate class, usable for enrollment/authentication only after that ADR's
activation gate is satisfied. `ConnectedPair` retains the one-physical-camera
invariant. Existing account-scoped ranking and the implemented `NotApplicable`
behavior for incomplete legacy bindings are preserved; that fallback does not
authorize a split pair. ADR-0032 also extends section 6's coherent-publication
requirement to updates that both authorize and select a split pair.

1. **Selection is per request, from the requesting account's enrollment,
   before any device is opened.** (Amended 2026-12-19 for bounded TPM-unseal
   overlap on fixed/pinned ordinary paths and single-candidate automatic
   ordinary paths; see the amendment of that date below.) The order of an authentication request
   in `automatic` mode is: enumerate the connected candidates **camera-
   free** from the daemon's passive inventory — the lifecycle supervisor
   classifies each node's role (RGB / IR) when the device appears, on the
   camera worker, and the request reads that cached classification plus
   the sysfs identity, so a candidate is a pair only when both role nodes
   of one identity are present (an identity with its RGB node alone is not
   a connected pair); load the enrollment (the key is then held once,
   ADR-0025); select; take the camera lease; **re-check both selected
   identities under the lease immediately before opening** (a device that
   left and another that took its node in between refuses with "camera
   changed", as the IR target revalidation already does); then open. This
   reorders the dual path's current lease-then-join sequence; a test
   asserts no open before selection and a refusal on a swapped node.
   Candidates are ranked among the account's enrolled pairs only:
   1. the primary binding when **both** its sides are bound and both match
      a connected pair (`vid:pid[:serial]` on each side). A legacy binding
      with one side unbound is not a complete pair (ADR-0024 §2). As clarified
      by ADR-0032 (2026-09-28), when the primary binding is missing or
      incomplete and no eligible complete secondary pair is chosen, selection
      returns `NotApplicable` and retains the standing ordinary pair under
      the existing authentication checks. This preserves the implemented
      legacy behavior; it never authorizes a split pair. Pinned mode keeps
      today's behavior for such records;
   2. otherwise the account's active secondary groups whose pair matches a
      connected pair by strict both-side equality (ADR-0028 §1), in the
      canonical order of ADR-0024 §5 — sorted by the pair identity
      (`rgb`, then `ir`), never by store position, so removing and re-adding
      a group cannot change which of two connected cameras is chosen;
   3. two or more groups with the same exact pair are **ambiguous**: they
      are skipped and the status reports the ambiguity, exactly as the
      IR-only resolver refuses them (ADR-0028); store order never decides;
   4. **eligibility for the requested mode** is part of selection, not a
      fallback: a candidate is eligible when its camera-scoped view can
      serve the mode — for IR-only, when it holds compatible IR templates
      for the live recognizer (the camera-free readiness check ADR-0028
      already runs). The primary keeps precedence among eligible
      candidates; an ineligible primary beside an eligible group selects
      the group. This is the pre-capture choice ADR-0024 §5 describes,
      distinct from the forbidden movement after a biometric or PAD
      refusal;
   5. with a complete primary binding, nothing eligible connected → the
      request refuses to the password with
      the existing vocabulary and the camera-free status names the cause
      (`no enrolled camera is connected`, `ambiguous secondary groups`).
      The incomplete-primary `NotApplicable` case follows item 1 above;
      automatic selection otherwise never chooses an unenrolled pair.
   The chosen pair is pinned for the attempt through the lease and the
   decision (ADR-0024 §5); hotplug during an attempt changes nothing. The
   engine's standing pair follows the last selection. **Background capture
   requalification** (which opens cameras and fires the emitter) runs only
   for the pinned pair or for a pair selected for an account, and
   re-checks that authority immediately before it takes the camera: a
   group removed or made inactive in the meantime cancels the probe. In
   automatic mode before any selection nothing is probed.
   **Account-less capture** — root's cross-account `Identify`, a
   diagnostic that searches every enrollment — has no account to select
   from: it uses the environment or pinned pair when one exists, else the
   enrollment-candidate rule of item 3, and reports which camera it used;
   it grants nothing, so no authorization is implied by the choice.

2. **`pinned` keeps today's behaviour.** `mode=pinned` in `cameras.conf`
   means the pair saved there is the only pair authentication opens; if it
   is not connected the request refuses to the password and the status
   says so. The TUI calls this "Always use: <camera>". The
   `IRLUME_RGB_DEVICE` + `IRLUME_IR_DEVICE` environment pair remains an
   overriding pin in **both** modes, as today; the status reports the
   source (`environment`, `pinned`, `automatic`).

3. **Enrollment and the first pair.** A credential operation (`enroll`,
   `--add-camera`) never has its camera chosen by the account's
   authorization — there is none yet, or the point is to add a new one. It
   captures on an explicitly chosen pair carried **in the operation**:
   new request variants `EnrollOn { pair, .. }` and `AddCameraGroupOn {
   pair, .. }` name the RGB and IR nodes, which the daemon resolves to
   identities and re-checks under the lease as in item 1; the pair is
   scoped to that capture and never touches `cameras.conf`, so an
   automatic-mode account adds a camera without pinning the machine. An
   older daemon rejects the unknown variant, so a mixed-version client
   fails visibly rather than capturing on a different camera. The
   authorization is the operation's own (ADR-0024 §4). A bare `enroll` on
   a host with no pinned pair uses the documented **enrollment candidate**
   rule — the existing discovery ranking (allowlist, built-in
   first) — and prints which camera it is about to use before capturing,
   so first enrollment on a fresh install works without a settings step;
   the enrolled pair becomes the primary binding. A test covers the fresh
   install path.

4. **Default and upgrade.** A fresh install (no `cameras.conf`, or one that
   parses and holds no complete non-blank `rgb`/`ir` pair — the file may
   hold only legacy `capture_mode.*` keys, docs/SETUP.md) runs
   `automatic`. A `cameras.conf` holding a complete saved pair and no
   `mode` line is read as `pinned`, so no upgraded host with a chosen pair
   changes camera on its own; switching is an owner action. A file that
   exists but cannot be read or parsed is a third state, `unreadable`:
   selection refuses to the password and the status names the cause; it
   is never treated as fresh, so an I/O or permission error cannot move a
   pinned host to another camera. This replaces ADR-0024 §5's
   "explicitly enabled" wording for new installs only.

5. **IR-only.** This ADR supersedes ADR-0028 §1's "explicitly configured
   pair" rule for automatic mode: the IR-only target is the pair item 1
   selects, resolved from the account's binding or group identity to the
   connected nodes through sysfs, still without opening a device. The
   preflight (`FaceSensorStatus`) and the authentication path use the same
   resolution, so the preflight names the same camera the attempt would
   open. Pinned mode and the environment pair keep ADR-0028 §1 as written.

6. **Configuration and the wire.** `cameras.conf` gains
   `mode=automatic|pinned` (absent = item 4) and keeps `rgb`, `ir`,
   `rgb_id`, `ir_id` as the pinned pair. Mode, pair and comments are
   written as **one locked atomic publication** (the existing
   `write_camera_pin` lock and single rename, extended), so no reader can
   observe a mode with a pair it was never requested with, and a crash
   leaves either the old or the new file. The writer adds one comment
   line per side with the product name for the person reading the file,
   with control characters, CR and LF removed and the text bounded, so a
   device-supplied name can never become a key line; comments carry no
   authority. The mode is changed through a **new** request,
   `SetCameraSelection { mode }`, which an older daemon does not know and
   therefore answers with an error rather than a silent success; the
   client confirms the resulting mode through `CameraSelectionStatus`
   before reporting success. `forbid_external_cameras` filters candidates
   in both modes.

   Amended by [ADR-0032](0032-cross-device-pairing-by-administrator-pin.md)
   (2026-10-02): `cameras.conf` gains three optional split-selection
   keys: `split_generation` and `split_digest` come together, and
   `split_pair` is valid only alongside them. `split_generation` names
   the decimal authorization generation in use; `split_digest` carries
   `sha256:` plus 64 lowercase hex digits over that generation file's
   bytes; `split_pair` carries the canonical text of the selected split
   pair key (ADR-0032 §4.1). A missing half of the generation pair, a
   `split_pair` without them, a malformed value, or a `split_pair`
   missing from the referenced generation makes split selection
   Malformed and refuses the operation: it never falls back to the
   ordinary pin or another pair. `read_camera_pin` and its four keys
   parse unchanged. A file carrying no split key at all keeps the
   ordinary pin's existing meaning, and so does a file that references a
   generation without `split_pair`: that is a live authorization
   collection with no split selection, which neither selects nor
   enrolls anything. In `pinned` mode a valid split reference selects
   that authorized pair, with no fallback to the ordinary pin or another
   pair when it cannot resolve. In `automatic`
   mode a retained pin does not override account-scoped selection, and
   adding an authorization neither selects nor enrolls it; split-aware
   automatic selection is ADR-0032 step 5. Environment selection keeps
   its precedence and cannot authorize a cross-device relationship. The
   known-key list grows by these three keys; anything else unknown stays
   an ignored line.

7. **Names, identities and roles on the wire, display only.**
   `CameraPairInfo` gains optional `name` (sysfs node name, then USB
   `product`, control characters removed), `identity` (the full binding
   identity `vid:pid[:serial]`, so the client can tell two serial-bearing
   units apart; `id` keeps its `vid:pid` meaning; the raw value is what
   matching compares, and every rendering of it blanks control characters
   and bounds its length, since a serial is device-supplied text too),
   `serial_present`, and `usb_port_chain: Vec<u8>` — the device's position
   in the USB topology, the same share-safe field the support snapshot's
   `SanitizedCameraContext` carries, which tells two connected units of one
   model apart while they stay plugged in and identifies nothing once
   unplugged (ADR-0030 uses it for attempt history). The **role** is not a daemon
   field: it is derived by the client from the account-scoped enrollment
   reply — `ListProfiles { user }` gains the primary binding
   (`primary_camera`) beside the groups it already carries — so a
   `sudo irlume tui` session labels cameras for the target account, not
   for the root peer. A camera-free `CameraSelectionStatus { user }`
   reports the mode and its source, the pair automatic would choose now
   (or the cause), and the pinned pair's connection state. New fields are
   `serde(default)`.

8. **The Cameras page.** As ADR-0030 §2 and phase A: names, roles,
   status, selection mode above the list, details on Enter (or in the
   wide-terminal column), per-camera actions.

9. **Not changed.** Identity is `vid:pid[:serial]` from the descriptor; a
   name is never compared. No movement to another pair after a refusal,
   no pooling, no auto-rebind of an inactive store (ADR-0024 §5, §6;
   ADR-0028 §3). Selection never opens a device that is not going to be
   used for the attempt (subject to the bounded 2026-12-19 TPM-unseal overlap
   amendment below, which admits speculative startup only on a single
   unambiguous ordinary pair and still forbids any frame admission,
   detection, PAD, or matching before enrollment authorization completes).

## Consequences

- A person with an enrolled desk camera and an enrolled lid camera stops
  visiting the Cameras page: the account's own authorization decides, in the
  order it was written down in 2026-09-19's ADR.
- One more read on the automatic path when the primary pair is not
  connected: the secondary store, under the key the request already holds
  (ADR-0025). The primary-connected case costs a pair-identity comparison.
  Capture qualification (ADR-0023, keyed by runtime context) is per pair, so
  a pair used for the first time on this host runs the conservative schedule
  until measured, as it does after a manual switch today.
- Upgraded hosts keep their pin until the owner switches; the page tells
  them the alternative exists.
- The name comes from the device and is shown as given; a camera that
  reports nothing useful ("USB Camera") is shown as that plus its
  built-in/external tag, and two same-model units without serials are shown
  twice with a warning rather than merged.

## Phasing

- A (display, additive): `name`, `identity`, `serial_present` on
  `CameraPairInfo`; `primary_camera` on the enrollment reply; the Cameras
  page redesign with the details panel; the "not fetched yet" wording;
  docs. No behaviour change to selection.
- B (automatic mode): `mode` in `cameras.conf` with the atomic writer and
  the `unreadable` state; candidate discovery from the passive inventory
  and the reordered request (select, lease, re-check identities, open);
  `EnrollOn` / `AddCameraGroupOn`; the account-less identify rule;
  selection with the order, canonical sort, ambiguity and eligibility of
  item 1; the IR-only target resolution of item 5; the enrollment candidate
  rule of item 3; background requalification gated on a selected pair;
  `SetCameraSelection` and `CameraSelectionStatus`; the mode control in the
  TUI; `set-cameras --automatic`; the defaults of item 4.
- C: add/remove actions on the Cameras page; KCM parity with the same wire
  fields.

## Acceptance tests

- Selection order (pure): complete primary connected and eligible →
  primary; missing or incomplete primary with no eligible complete secondary
  chosen → `NotApplicable`, retaining the standing ordinary pair under
  existing authentication checks, never a split pair; primary absent or
  ineligible for the mode, one eligible group connected → that group; two
  eligible groups connected → the lower pair identity, unchanged after the
  store is rewritten in another order; two groups with the same pair →
  ambiguous, skipped and reported; group in an inactive store → skipped;
  complete primary with nothing eligible connected → refusal naming the
  cause; automatic selection never chooses an unenrolled pair.
- Ordering: with automatic mode the camera lease and the open happen after
  selection; a test with a spy backend asserts no node is opened before the
  selection ran, and none at all when selection returns `Refused`.
  `NotApplicable` preserves the standing ordinary-pair path under its existing
  authentication checks.
- Enrollment candidate: a fresh install with no `cameras.conf` enrolls on
  the ranked candidate and prints it; the enrolled pair becomes the
  primary binding.
- Pinning: a pair chosen for an attempt stays the attempt's pair when the
  inventory changes mid-attempt; the next request re-selects.
- `pinned` mode: the pinned pair absent → refusal, the status says "not
  connected", no other pair is opened; the environment pair overrides in
  both modes and the status names `environment` as the source; an
  unreadable or malformed `cameras.conf` refuses with `unreadable` and is
  never read as fresh.
- Candidates: an identity whose IR node is absent from the passive
  inventory is not a candidate even though its RGB node is; a swapped node
  between selection and open refuses with "camera changed".
- Enrollment on an explicit pair: `EnrollOn` / `AddCameraGroupOn` capture
  on the named pair without writing `cameras.conf`; an older daemon
  rejects the variant. Root `Identify` in automatic mode with no pinned
  pair uses the candidate rule and reports the camera.
- Probing: a requalification scheduled for a group that is removed before
  it runs never opens the camera.
- Default: no `cameras.conf`, or one without a complete `rgb`/`ir` pair →
  automatic; a `cameras.conf` with a complete pair and no `mode` → pinned;
  `set-cameras <rgb> <ir>` pins; `SetCameraSelection { automatic }` to an
  older daemon fails visibly, never as a silent success.
- The comment lines: a product string with CR, LF or control characters
  never produces a key line the reader would consume; mode, pair and
  comments land in one rename.
- Wire: a frozen copy of today's `CameraPairInfo` decodes a new daemon's
  listing; `name`, `identity` and `primary_camera` absent from an old daemon
  leave the TUI showing the node row and no role.
- Names: a node whose sysfs name is empty falls back to the USB product,
  then to the identity; the name is never used by any matching path (a test
  changes the name and asserts selection and the boundary are unaffected).
- Hardware: on the reference desk, automatic mode chooses the BRIO with both
  connected and the NexiGo with the BRIO unplugged, in the dual and IR-only
  policies, each attended attempt recorded on the shared ledger.
- Bounded TPM-unseal stream-startup overlap (2026-12-19 amendment):
  - When `IRLUME_OVERLAP_TPM_UNSEAL != "0"`, `inspect_primary_precheck(user)`
    returns `PrimaryPrecheck::Encrypted`, `LidState != Closed` for built-in
    cameras, and either `!routes_accounts` (no pending pin or installed split
    key), `routes_accounts` with exactly 1 Current ordinary candidate pair and
    0 split candidates (and permitted by external-camera policy), or
    `routes_accounts` on a standing automatic RGB-only camera (`!ir_available`)
    present in the same Current supervisor inventory with 0 ordinary pairs, 0
    unclassified cameras, and 0 split candidates (and permitted by
    external-camera policy), `open_pair` plus managed concurrent
    `arm_pair_transactionally` and `establish_pair_rate` (or `open_rgb` plus
    grouped RGB-only `warm_up_rgb_until_ready`) may run concurrently with
    `PendingEnrollmentLoad` on attempt 1; `PendingEnrollmentLoad` joins and
    runs all authorization, binding, and policy gates strictly before
    `calibrated_registration_for_live_pair`, frame admission, detection, PAD,
    or matching.
  - Multi-candidate automatic routing (`>= 2` Current ordinary pairs),
    0-camera/unplugged or unclassified-camera inventories, any split-candidate
    or `pending_pin` configuration, forbidden external cameras,
    `IRLUME_OVERLAP_TPM_UNSEAL=0`, non-encrypted or unreadable/missing-key
    prechecks, and closed built-in lids remain strictly serial with zero
    camera opens before enrollment selection.
  - Single-candidate `routes_accounts` binds the sole candidate pair's tier
    and devices onto `Engine` under an RAII revert guard before calling
    `admission(self, request_window)` so Convenience-on-privileged refuses
    before opening `/dev/video*` and restores standing engine camera state on
    any refusal, error, or panic unwind.
  - When the background enrollment loader fails (`NotEnrolled`, unseal error,
    or worker panic) during overlapped `arm_pair_transactionally` or
    `establish_pair_rate`, the scoped abort `CaptureControl` aborts startup
    early without emitting `PairArmFailure` or `PairRateEstablishmentFailure`
    degradation, keeps `held_pair_failed == false` (no spurious sequential
    fallback), drops RGB and IR sessions cleanly, joins the loader, and
    returns the loader's real refusal or error.
  - The post-load join and authorization run while both queues stay
    serviced with validated discards that retain nothing. A refusal or loader
    failure there ends the request ahead of a coincident camera fault or
    exhaustion. After a successful authorization a genuine fault keeps the
    enrollment for the sequential fallback, with no second unseal.
  - When the post-establish startup wait, or the post-load service that
    follows it, reaches the shared drain bound before the enrollment is
    ready, attempt 1 ends with the typed
    `EnrollmentWaitExhausted` setup error (cause `SetupUnavailable`), with no
    degradation, no sequential fallback, no collection and no join of a
    still-pending loader while the cameras are held. Its structured reply
    code, `enrollment-wait-exhausted`, stops a PAM verification `wait` loop
    (not `wait unseal`); other setup failures keep retrying. During startup a
    stream, privacy or lease fault keeps its camera classification unless a
    loader failure is already visible when it is classified; the loader's own
    result then wins and no degradation is recorded, and user cancellation
    and expiry take priority over the loader's result and the exhaustion
    result. After the post-load join, user cancellation still comes first,
    and expiry is checked before a fault or exhaustion is classified. The
    managed service passes on a refusal or loader result that the join
    returned even if the request expires afterwards.
  - Grace-window retries (`attempt >= 2`) and sequential fallbacks reuse the
    single unsealed enrollment from attempt 1 with zero second TPM unseal
    (ADR-0025), and cancellation or expiry during overlapped stream startup
    drops sessions, handles, and the camera lease strictly before
    `PendingEnrollmentLoad::drop` drains the worker thread.

## Amendment 2026-10-05: guarded ordinary operation choices

`EnrollOn` and `AddCameraGroupOn` carry a closed `EnrollmentCameraChoice`
containing role-labelled `rgb` and `ir` endpoints plus the existing bounded
`CameraSelection` connection guard. The guard is copied before confirmation
and OS approval, not refreshed afterward. It supplies no classification or
trust: camera code resolves one unique Current ordinary pair under the same
inventory lock that checks the displayed supervisor, candidate, generation and
complete endpoint set. Split, ambiguous, wrong-role and stale choices refuse.
Existing closed candidate and reply shapes remain unchanged.

The variants retain their corresponding root-or-account capture posture and
credential-management approval. Approval binds the complete original request.
The daemon prepares the choice after authorization and account ownership,
before summary invalidation, probe or preflight. Invalid or unreadable coherent
configuration and unresolved split references still refuse before any explicit
choice. A proven ordinary operation choice may override valid configured
selection, with both external-camera policy gates applied.

The Engine retains an expected ordinary lease request across preflight, probe
and enrollment acquisition. It checks continuity before opens and at publication
after blocking storage/key preparation, before the atomic write or first intent,
and restores standing endpoints and IR availability on return, cancellation,
error or unwind. Current classified pair facts establish IR availability while
the existing forced-IR-off override wins. The scope never persists a machine
selection and never uses authentication's standing-choice retention.

Non-reset operation-scoped enrollment on a store with a binding or scans requires
the same complete primary binding. An empty, unbound store may start enrollment
on the chosen pair. A different or incomplete primary needs an
explicit reset or a separately authorized camera-group addition; new scans are
not assigned to a foreign primary. Add-camera approval and publication use the
same retained whole ordinary binding. Ordinary qualification helpers reject
split leases before any backend open and retain existing fd/context checks.

The CLI exposes this slice through `enroll --camera-choice JSON`, including
`--reset` and `--add-camera`. Old daemons reject the new request variants; the
client reports unsupported choice without falling back to another operation.
Legacy requests retain their encodings and behavior. Guided choice, fresh-install
ranked selection, the proposed handle-facing interface in ADR-0030 and complete
split request/capture integration remain later slices. Split activation stays
closed and hardware acceptance is not established by the synthetic tests.

## Amendment 2026-10-18: roles are classified when a camera appears

Item 1 has the lifecycle supervisor classify each node's role when the device
appears. It did not. The passive coordinator never opens a node
(`crates/irlume-camera/src/lifecycle.rs`), and the role cache is held in
memory, keyed by each camera's connection generation, so a daemon start and
every udev change for a camera left it unclassified. Only a scan recorded
roles: the startup device selection under the Dual policy, after the model
load, and the classifying `ListCameras` a client sends. Until one ran, account
routing found no enrolled camera and refused to the password with
`NoEnrolledCameraConnected`, and the split listing named no candidates (#887).

The daemon now classifies a camera when it appears, on the camera worker.
Once the worker runs, a classifier reads the passive publication in memory
every 2 seconds. While the Current publication lists a camera as
unclassified, the capture nodes of the cameras due a try, and no others, are
classified as discovery does: each is opened for its capabilities and formats
under a diagnostics lease, with no stream started and no emitter fired. The
scan is the worker's own background camera work: the arbiter refuses it while
an authentication is pending, it waits behind every queued request, and an
authentication arriving during it stops it before the next node, without
counting as a try. A camera generation that stays unclassified is tried
again after 5, 30, 120 and 600 seconds and then left alone until it changes.
A camera that comes back unclassified after each scan, as a camera that
answered an open with a udev change would, is scanned ever less often, down
to once every 10 minutes, so it is never reopened every few seconds; other
cameras keep their own pace.
(Amended 2026-11-11: the spacing counts only a camera seen unclassified
again, or still, within 30 seconds, and starts with the fifth scan of a run;
see the amendment of that date.)
The classifier runs only under the face sensor policy that permits background
requalification (Dual), so the IR-only policy's camera discovery stays off.

The coordinator stays camera-free. The classifier lives in the daemon, so a
CLI process that starts a supervisor opens nothing in the background.
Authentication, selection and the split listing stay camera-free reads of the
recorded roles, as item 1 and ADR-0032 require.

## Amendment 2026-11-11: a run of scans ends once the roles held

The 2026-10-18 amendment spaces the scans of a camera that comes back
unclassified after each scan. The rule counted every scan at a camera's port
that came within 15 minutes of the previous one, whatever had made the camera
unclassified again, and the scan at the daemon's start counted as the first.
Any kernel event for a camera's video nodes starts a new connection
generation and drops its recorded roles. Events from outside within that
time were therefore spaced as if the camera had answered each scan: after the
start scan, the second such event waited up to 10 seconds for its scan, the
third up to 60, the fourth up to 300 and later ones up to 600. Until its
scan, account routing found no classified pair and refused to the password
with `NoEnrolledCameraConnected`, as before #887.

Measured on 2026-11-11 on an Arch Linux machine (systemd 262, Plasma 6.8, a
Logitech BRIO): each switch of the seat's active console emitted one burst of
synthetic `change` events for every video4linux node, and a scan that the
spacing did not hold back followed one to two seconds later. Earlier on that
machine a switch to a text console, a login there, the logout and the switch
back, all within four minutes of a daemon start, were followed by scans 10,
60 and 300 seconds apart, so the camera most likely had no roles for about
five minutes.

Two rules change.

A run now ends at the first poll of a Current publication that comes 30
seconds or more after its camera was last seen unclassified (at the last
scan at its port, or at a later such poll that listed it); in that time the
camera had its roles or was gone. Its next new generation starts a new run
and is classified at the next poll. A camera seen unclassified again, or
still, before then keeps its run, whether it had its roles or was gone in
between. A poll of a publication that is not Current ends no run and counts
as no sighting; the next Current one decides.

The first scans of a run are no longer spaced. The second, third and fourth
scan follow at the poll interval, the fifth waits 10 seconds after the
fourth, and the waits of 60, 300 and 600 seconds start with the sixth. The
notice that scans are being spaced is written at the fifth scan of a run.

Limits. Changes that each come within 30 seconds of the last time the camera
was seen unclassified still count as one run: the fifth scan of such a run,
the scan at the daemon's start included, writes the notice, and the sixth
waits up to 60 seconds. A camera whose change after each scan was first seen
30 seconds or more after it (the change itself up to one poll earlier), or
that left the bus for that long each time, would not be spaced: it would be
scanned once per change, as often as every 30 seconds (about 120 scans an
hour against 6 at the cap), and no notice would be written; none is known. A
camera replaced by another at the same port within 30 seconds inherits the
run. Each new generation still leaves the camera unclassified until the scan
at the next poll has run (up to 2 seconds and the scan, longer behind queued
camera requests), and an authentication that account routing serves in that
time is refused to the password. Keeping a camera's roles across a `change`
event whose rescan finds the same device would remove that window; it changes
how item 1 keys the roles and is not decided here.

## Amendment 2026-12-19: bounded TPM-unseal overlap with stream startup

Hardware TPM 2.0 template-key unseal takes roughly 400 to 424 ms per
authentication request (ADR-0025 single unseal), and cold UVC stream arming
plus delivered-rate establishment (`arm_pair_transactionally` and
`establish_pair_rate`) takes comparable time on ordinary RGB+IR pairs. Running
them strictly back to back adds the full unseal latency to the critical path
even when only one ordinary camera pair can be used.

This amendment amends item 1, item 9, and the Acceptance tests to permit
speculative `open_pair` plus managed concurrent `arm_pair_transactionally` and
`establish_pair_rate` overlap with `PendingEnrollmentLoad` on attempt 1 of an
active authorized dual-policy authentication request **only** when all six
conditions hold:

1. `IRLUME_OVERLAP_TPM_UNSEAL` is not set to `"0"` (enabled by default;
   setting `"0"` restores strictly serial load-before-open on both pinned and
   automatic paths).
2. `EnrollmentStore::inspect_primary_precheck(user)` returned
   `PrimaryPrecheck::Encrypted` (ensuring `NotFound`, wrong-uid stores,
   `EACCES`, symlinks, invalid account names, malformed envelopes, missing or
   corrupt sealed keys, and plaintext stores never speculatively open
   `/dev/video*` or fire IR emitters, preserving `#603` and `#1030`).
3. `LidState != Closed` for built-in cameras (checked against the standing
   pair for `!routes_accounts`, or against the sole candidate pair for
   single-candidate `routes_accounts`; forbidden external single candidates
   also remain strictly serial).
4. Either `!routes_accounts` (pinned `cameras.conf` or `IRLUME_RGB_DEVICE` +
   `IRLUME_IR_DEVICE` override, with `pending_pin().is_none()` and
   `installed_split_key().is_none()`), `routes_accounts` with exactly 1 Current
   ordinary candidate pair and 0 split candidates (and no `pending_pin`),
   **or** `routes_accounts` on a standing automatic RGB-only camera
   (`!ir_available`) whose endpoint is uniquely present in the same Current
   supervisor inventory with 0 ordinary pairs, 0 unclassified cameras, and 0
   split candidates (and permitted by external-camera policy). Multi-candidate
   automatic routing (`>= 2` ordinary pairs), 0-camera/unplugged or
   unclassified inventories, and all split routes remain permanently serial.
5. For single-candidate `routes_accounts`, the sole candidate pair's tier and
   devices are bound onto `Engine` under an RAII revert guard (saving prior
   engine and selection state and restoring on any refusal, error, or panic
   unwind unless post-join authorization commits the pair) **before** calling
   `admission(self, request_window)`, so admission evaluates the candidate
   pair's real tier, `rgb_device()`, and `authentication_deadline` and refuses
   Convenience-on-privileged before opening `/dev/video*`.
6. `PendingEnrollmentLoad` is joined and all authorization, binding, and
   policy gates (`validate_camera_request`, single-unseal
   `request_key().adopt`, `legacy_eye_policy`,
   `select_account_classified_with_lid` verifying exact candidate match or
   `resolve_attempt_snapshot` verifying `camera_binding`,
   `pre_open_account_refusal`, and `check_request_active`) complete **strictly
   before** `calibrated_registration_for_live_pair`, frame admission, face
   detection, PAD, or matching. If `select_account_classified_with_lid` returns
   `ClassifiedChoice::Legacy` (an incomplete or unbound legacy enrollment) and
   the speculatively opened single candidate differs from the prior standing
   camera, the request fails closed without capturing and restores the prior
   standing camera state.

Non-overlapped routes (grouped dual, sequential, eager RGB-only, and
`open_pair`/`open_rgb` failure) continue to join `PendingEnrollmentLoad` before
`emit_capture_context` and before any `STREAMON`. On managed concurrent and
grouped RGB-only attempt 1, `emit_capture_context` and `emit_attempt_schedule`
are likewise deferred until post-establish/post-warmup authorization succeeds
so aborted or refused attempts never publish capture context or schedule
markers.

If the loader is still running after rate establishment, discard frames from
both queues until it finishes. Clear retained startup frames before draining.
The existing drain bound, cancellation, privacy and lease checks apply.
Only the subsequent join and authorization can allow collection. Each discard
dequeues one validated frame and spends one unit of the bound. On the RGB
queue a pending stale-ROI reset runs first, but the AE warm-up discards do
not: the frames discarded during the wait count toward them, and the first
burst discards only what remains.

Post-load service: the join and authorization then run on the request thread
while two scoped workers keep both queues serviced, so authorization never
leaves the queues idle. Each readiness poll uses a 10 ms timeout, and a
worker discards only a frame that is already readable, so a finished
authorization does not wait for a new frame. The timeout is not a bound on the
join: a discard already in progress, a blocking driver call or scheduling
delay can extend it. The poll is not shorter because, when the IR stream must
keep its privacy shutter released, each readiness check reads the privacy
control, which can cost a device call. Discards pass the same
validation, rate, continuity, control, lease and IR privacy checks as the
startup wait and retain nothing. The RGB discard skips the lazy AE warm-up,
which can block on several frames; the first burst still runs it after any
ROI reset. A discard invalidates retained startup frames; when nothing was
discarded they stay eligible for the first burst, and a frame that only
becomes readable as authorization finishes stays queued for it. No frame is
admitted, detected or matched before authorization succeeds. The service
spends what the startup wait left of the same per-queue bound of 128 discards;
it does not start a new one.

If a queue reaches that bound while the loader or its authorization is still
running and neither stream has failed, the wait returns a typed exhaustion
result. Attempt 1 then ends with `Error::EnrollmentWaitExhausted`, a setup
failure with the `SetupUnavailable` cause, and the user enters their password.
The attempt records no degradation, does not fall back to sequential capture,
publishes no capture schedule and does not join a pending loader while the
cameras are held. The streams, handles and lease are released first, and the
reply still waits for the loader to finish.

Terminal reply: a client that asked for structured errors receives
`OperationErrorCode::EnrollmentWaitExhausted` (`enrollment-wait-exhausted`,
cause `setup-unavailable`, not retryable). A PAM verification `wait` loop
(`try_verify`) stops on it and falls to the password, because its next request
would repeat the same slow load while holding the cameras. Other setup
failures keep the generic `operation-failed` code and keep retrying. Legacy
replies, including `UnsealPassword`'s, keep the prose `enrollment was not
ready before the camera wait ran out; use your password`, and the machine API
publishes the code as `operation-failed`. Version limits: a PAM module built
before this change keeps retrying until its 20-second wait budget, as before.
Releases up to v0.18.0 do not request structured errors and receive the prose.
A module that requests structured errors but predates this code decodes it as
`Unknown`. A `wait unseal` line also keeps retrying, because `UnsealPassword`
replies carry no structured errors.

Coincident failures: a stream, privacy or lease failure from either queue
keeps its camera classification, with degradation and a sequential fallback
request, while the loader has not failed. The loader is still joined before
any fallback capture, so a loader refusal there ends the request. If a loader
failure is already visible when a startup failure or an exhausted wait is
classified, the attempt returns the loader's own result and records no
degradation, even when a camera fault happened at the same time. User
cancellation and request expiry take priority over the loader's result and
the exhaustion result.

During the post-load service, an authorization refusal or a loader failure
returned by the join ends the request ahead of a coincident service fault or
exhaustion, with no degradation. After a successful authorization, a genuine
service fault records its degradation and requests the sequential fallback,
which reuses the authorized enrollment without a second unseal. User
cancellation stays first, and request expiry is checked before a fault or
exhaustion is classified. The managed service passes on a refusal or loader
result that the join already returned even if the request expires afterwards;
the attempt loop's completion check can still report an error result as an
expired deadline.

Early cancellation and degradation isolation: the loader worker publishes a
shared `loader_failed` flag (`Ordering::Release`, including on `Ok(None)`,
`Err(_)`, and thread panic before resuming unwind) wired into a scoped
`CaptureControl` during attempt-1 `arm_pair_transactionally` and
`establish_pair_rate` (and during post-resume open backoff). If startup fails
while `loader_failed` is set, including with a genuine stream, privacy or
lease fault, the managed concurrent path intercepts the failure strictly
before `concurrent_setup_error` and
`finish_pair_authentication`, suppresses `PairArmFailure` and
`PairRateEstablishmentFailure` degradation telemetry and runtime capture-health
tripping, leaves `held_pair_failed == false` (no spurious sequential fallback),
drops RGB and IR sessions cleanly, joins the loader, and returns the loader's
real refusal or error. Genuine user cancellation (`request_cancelled`) and
`DeadlineExpired` always take precedence over `loader_failed`, preserving
cancellation semantics and `AttemptSituation::TimedOut` reporting.

Resource lifetime and single unseal: `PendingEnrollmentLoad` stays declared
before the camera operation lease and camera handles (borrowed in place, never
moved into an inner scope), so any cancellation, expiry, refusal, or unwind
releases streaming sessions, handles, and the camera lease strictly before
`PendingEnrollmentLoad::drop` drains the loader thread. Once attempt 1
authorizes and stores the unsealed `Enrollment`, subsequent grace-window
retries (`attempt >= 2`) and any later sequential fallback reuse that
enrollment with zero second TPM unseal (ADR-0025).

Standing automatic RGB-only and grouped RGB-only warm-up overlap: an automatic
RGB-only request (`!ir_available`) whose standing RGB endpoint is uniquely
present in the same `Current` supervisor inventory with zero ordinary pairs,
zero unclassified cameras, zero split pairs, no pending/installed split,
external-camera policy satisfied, and an open lid for built-in cameras also
qualifies for bounded TPM-unseal overlap without altering devices or tier.
When the grouped RGB-only route (`authenticate_grouped_rgb_only_once`) is
eligible, the overlapped load may continue across `RgbSession` `STREAMON`, AE
warm-up, and full delivered-rate window establishment (`warm_up_rgb_until_ready`
-> `establish_rate_window`), servicing the queue (`serve_rgb_while_authorizing`)
while joining and running `select_account_classified_with_lid` and all
policy/binding gates strictly before Sample 1 capture. Any loader failure,
exhaustion, or refusal drops the RGB session immediately with zero biometric
frames captured and zero deferred capture context or schedule markers
published; user cancellation retains strict precedence over post-load refusals
and loader errors.
