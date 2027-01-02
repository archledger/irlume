# Logs, pipeline tracing, and deep diagnostics

This reference documents daemon journal messages, `irlume-gkr-unlock` delivery logs, per-stage pipeline tracing (schemas 1 through 9), persistent debug logging, local PAM testing, SELinux/KWallet checks, camera role classification, YUYV-IR descriptor rules, cue tuning variables, and developer benchmarks.

For symptom-first fixes, start with [Troubleshooting](../user/DEBUGGING.md). All traces record numbers and status lines only, never camera frames, embeddings, credentials, or reusable biometric data.

## Daemon journal reference

`irlume logs` filters the system journal for matching daemon, PAM audit, and keyring lines (plain `pam_unix` failures may not appear in this filtered view):

```sh
irlume logs                     # this boot (add sudo if the system journal is restricted)
irlume logs -f                  # live stream while testing a login
irlume logs --since "20 min ago"
```

| Journal line | Meaning |
|---|---|
| `irlumed: UnsealPassword: attempt for 'x'` | Greeter or lock screen requested a face login (camera starts). |
| `irlumed: UnsealPassword: OK for 'x' (score 0.8800), <kind> unsealed` | Face matched and TPM released the secret (`login password`, `KDE wallet key`, or `GNOME keyring token`). |
| `...face matched ... but TPM unseal FAILED` | Face matched, but TPM PCR drift kept the keyring locked. Run `irlume diag`, then `irlume reseal`. |
| `irlumed: face auth 'x': no decision: <error>` | Attempt ended before a decision (camera, window, or engine error). Logged on convenience tier or under `IRLUME_LOG=debug`. |
| `irlumed: face auth 'x': grant withdrawn at the completion boundary (<error>)` | Face matched, but the window expired, a binding check failed, or retry state could not be written before delivery (same suffix after `UnsealPassword: 'x':` at notice level). |
| `irlumed: face auth 'x': refused by the retry accounting (<reason>)` | `too many recent face attempts` (cooldown or 50-request ceiling), `face retry state unavailable`, or `face retry state is busy` (temporary lock contention, not damaged files; see [Retry accounting](RETRY-ACCOUNTING.md)). Rate-limited to once a minute per account. |
| `... grant not delivered (<reason>)` | Grant decided, but response preparation, final admission, socket write, or queue delivery failed. Does not establish whether partial bytes were sent or final admission ran. |
| `irlumed: Identify failed: <error>` (or `IdentifyFor`) | Identification failed before a decision (no account or score logged; rate-limited to once per peer per minute unless `IRLUME_LOG=debug`). |
| `irlumed: <Request> for 'x' failed: <error>` | Camera-worker request (enrollment, scan, profile edit, split pair, `ir-setup`, self-test, recovery, keyring seal) failed. Pre-worker refusals (busy, starting, unauthorized, dismissed polkit, status, `retry`) are not journaled here. |
| `audit ... grantors=pam_irlume` | PAM audit record confirming the grant came from face authentication. |
| `pam_unix(<svc>:auth): authentication failure` | Password check failed. An absent daemon line does not establish which route applied or whether PAM reached `irlumed`. |
| `plasma-kwallet-pam` / `pam_gnome_keyring` | Keyring module receiving the unsealed secret. |
| `irlume-gkr-unlock[pid]: ...` | GNOME keyring helper activity. Read directly with `journalctl -b -t irlume-gkr-unlock`. |
| `pam_irlume(<svc>:session): GNOME keyring token hand-off failed: ...` | Session line failed to pass the credential to `irlume-gkr-unlock` (or helper exited nonzero). Check `journalctl -b -t irlume-gkr-unlock` for the helper's reason. |

## GNOME keyring delivery (`irlume-gkr-unlock`)

On GNOME keyring sessions, the login session line invokes `irlume-gkr-unlock` (passing either the GNOME keyring token or `--password` for a login-password arm; failures log as `GNOME keyring token hand-off failed` for both). The helper logs under tag `irlume-gkr-unlock` (`authpriv` facility) with numbers and PIDs only, never secrets or lengths:

```sh
journalctl -b -t irlume-gkr-unlock
```

| Helper line | Level | Meaning |
|---|---|---|
| `waiting up to 120 s for gnome-keyring to initialize (uid U)` | info | `gnome-keyring` was not ready yet (normal on Fedora 43/44 `--login` sessions); waiter is monitoring. |
| `credential delivered N ms after the session line (gnome-keyring pid P)` | info | Login keyring unlocked (~2000 ms typical on Fedora 44 GNOME; sub-second with socket activation). |
| `the login keyring is not keyed to the supplied credential ...` | warning | Sealed copy and keyring are out of step; password still opens a password-keyed keyring. Re-run `irlume keyring arm` (token disarm via `forget` is unavailable). |
| `gnome-keyring had no reachable owner within 120 s (not a GNOME session?); delivery not confirmed before timeout` | notice | Nothing claimed `org.gnome.keyring` in time (for example Plasma or an unstarted socket unit; waiter never starts `gnome-keyring`). |
| `gnome-keyring answered N delivery attempt(s) without unlocking within 120 s; delivery not confirmed before timeout` | notice | A verified `gnome-keyring` answered attempts without unlocking before the timeout. |
| `control-socket reply was not received on N attempt(s) within 120 s; delivery not confirmed before timeout` | notice | Control-socket writes did not receive a confirmed reply before the timeout. |
| `no gnome-keyring in this session ...` | notice | Neither `gnome-keyring` nor its control socket appeared within 15 s (for example Fedora 45 `oo7`; postpone upgrading while token disarm is unavailable). |
| `the org.gnome.keyring owner (pid A) does not match this user's control socket (listener pid B); not sent` | warning | Bus owner PID did not match socket listener PID; credential withheld and waiter keeps watching. |
| `the org.gnome.keyring owner (pid A) does not serve this user's control directory; not sent` | warning | Socket-activated listener mismatch against owner control directory; credential withheld. |
| `no user bus; polling the control socket instead` | notice | `/run/user/<uid>/bus` unavailable after 5 s; helper polls the control socket every 250 ms (unlocks keyring, cannot dismiss an already-open prompt). |
| `the login keyring was removed while waiting; nothing was sent` | warning | `login.keyring` disappeared during wait; sending was skipped to avoid creating a token-keyed replacement. |
| `stopped by a signal before delivery; nothing was sent` | notice | `SIGTERM`/`SIGHUP` or the 150 s hard cap stopped the wait before initialization. |

On a token-armed account, `gnome-keyring`'s own `failed to unlock login keyring on startup` message after a typed-password login is expected: it tries the typed password first before the token arrives.

## Per-stage pipeline tracing

Use `irlume trace` to inspect exact per-stage timings and decisions without leaving persistent debug logging enabled:

```sh
sudo irlume trace --duration 60s --output ./irlume-trace.jsonl
# reproduce the issue while recording, then render a share-safe summary for issues:
sudo irlume trace summary ./irlume-trace.jsonl
# or inspect full local detail (privileged: do not paste trace explain publicly):
sudo irlume trace explain ./irlume-trace.jsonl
sudo irlume trace analyze ./irlume-trace.jsonl
```

### Share-safe summary vs `explain` and `analyze`

| Command | Intended audience | What it renders |
|---|---|---|
| `irlume trace summary FILE.jsonl [--output FILE.txt]` | Public issues (inspect first) | Chronological per-operation summary of capture schedule, stream contracts, rate establishment, segmented delivered rates and drops, per-stage timings, emitter outcomes, IR Face-AE ROI outcomes, speculative identity outcomes, detection counts, refusal categories, and fixed categorical IR washout prose. Structurally omits all `Decision` scores, thresholds, metric names, verdicts, and raw `OperationId` hex values. Works on schemas 1 through 9. |
| `irlume trace explain FILE.jsonl [--output FILE.txt]` | Local privileged inspection only | Complete validated event timeline, including exact `Decision` liveness scores, match cosines, and thresholds. Never paste publicly ([ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md)). |
| `irlume trace analyze FILE.jsonl [--output FILE.txt]` | Local or issue timing triage | Merged wall-clock stage intervals (`span_us`, `stage_union_us`, `residual_us`, blocks, gaps, sequential envelope, `Finalization` pairing; requires schema 5+). |

`trace summary` rejects traces with non-monotonic timestamps inside an operation (exit `1`). When backpressure dropped events before recording (`EventsDropped > 0`), it still prints observed capture schedule, stream contracts, rate establishment, and refusals (exit `0`), but fails closed by omitting computed timing envelopes and replacing negative IR washout claims with `inconclusive (events dropped before recording)` unless above-limit clipping was affirmatively observed. `--output FILE.txt` writes a mode-`0600` file via no-replace atomic publication inside a private local directory.

### Recorder limits and storage safety

- Authorized via `SO_PEERCRED`, one subscriber at a time, capped at 5 minutes, 50,000 events, and 16 MiB.
- Emission uses a bounded non-blocking channel: a slow reader emits an explicit `events_dropped` record and never delays authentication, capture, fallback, or emitter restore.
- Trace files contain exact liveness and match measurements, never frames, crops, landmarks, embeddings, credentials, account/profile names, or raw emitter payloads.
- Output files are created as regular mode-`0600` files owned by their creator inside a private, searchable local directory (for example mode `0700`). Known network filesystems (NFS, SMB/CIFS) are refused before subscribing ([ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md), amendment 2026-10-20). `support-report --json` to stdout is unaffected.
- `--duration` bounds new observations on the daemon's monotonic clock (not when a slow reader consumes each line). `irlumed` admits one collecting trace and can drain an expired trace while its replacement collects. Previously admitted records and terminal controls share a 15-second server-side delivery budget after the window ends; closing only the client's write side does not cancel reading. A clean terminal record publishes the final `.jsonl` file; interruptions leave a clearly named partial file.

### Trace schema versions (1 through 9)

The current recorder requests schema 9 without retrying an older schema on refusal, and each stream uses one fixed schema throughout (omitting `trace_schema` on the wire defaults to schema 1):

- **Mixed-version directionality:** A `v0.21.0` daemon accepts at most schema 8, whereas a current daemon accepts schemas 1 through 9 (filtering schema-9 events out cleanly for schema-8 and older subscribers). Upgrading the CLI before restarting into a matching daemon therefore prevents recording until `irlumed` is upgraded and restarted, while a `v0.21.0` recorder can still subscribe to a newer daemon at schema 8. Keep the CLI and running daemon on matching versions when recording traces.
- **Offline tool schema ranges:** `irlume trace summary` and `irlume trace explain` validate complete traces across schemas 1 through 9; `irlume trace analyze` requires schema 5 or newer.

#### Schema 4: `capture_setup` and `finalization`

- `capture_setup`: ends when the first capture route begins arming streams. On the serial path it starts after enrollment loading. When loading overlaps camera acquisition, it starts just before the loader launches. `enrollment_load` reports worker time, so the two intervals can overlap. Its record is emitted at the join, which can come after the worker finished, so `trace analyze` places that interval ending at the join: read it as a duration, not as when the load ran.
- `finalization`: runs from streaming session release (`stream_owner_release`) to engine return (final matching, camera handle close, lease release). Reported only when a route owned and released streaming sessions.
- Stages nest (for example `camera_open` lies inside `capture_setup`), so do not sum stage durations; neither represents desktop-unlock latency.

#### Schema 5: grouped sequential capture stages

On pairs measured as sequential by `irlume camera-tune` when both PAD models are loaded, login and lock screens run one RGB session for 5 samples, release it, then run one IR session for 5 samples:

- `sequential_rgb_start`: RGB session setup on the open camera (stream setup, buffers, backlight write).
- `sequential_rgb_sample`: one denoised RGB sample. The first sample includes stream start, auto-exposure warm-up, and delivered-rate fill.
- `sequential_rgb_release`: stream stop, buffer release, and backlight restore.
- `sequential_ir_start`: IR buffers, metadata queue, emitter enable, stream start/warm-up, and delivered-rate fill (split further by `[capture-stage] ir-arm` debug lines).
- `sequential_ir_sample`: one IR burst and gate frame.
- `sequential_ir_release`: stream stop, metadata close, buffer release, and emitter restore.
- `grouped_evaluation`: evaluation of collected samples (detection, liveness/PAD, final identity), reported once per group on paired and RGB-only grouped routes.

Overlap note on the grouped sequential pair route (excluding split and eager routes): RGB detection and ViT RGB PAD run on a worker while the IR session captures, so their `detection` and `liveness` records appear during the IR phase (and possibly slightly after for the in-flight call). `grouped_evaluation` then holds IR detection, remaining liveness/IR PAD records (without re-counting ViT time), any unreached samples, and rescue detection. `[assessment-stage] grouped-capture` logs total batch time and `deferred-ir-release=true`. Under [ADR-0027](../architecture/adr/0027-decision-before-stream-teardown.md#amendment-2026-12-24-deliver-the-decision-before-releasing-the-grouped-sequential-ir-session), the ordinary grouped sequential pair route delivers its final decision before releasing the batch's `IrSession`, so `sequential_ir_release` runs after `grouped_evaluation` and `finalization` starts after `sequential_ir_release`; split sequential and grouped RGB-only routes still release sessions before returning so their `finalization` includes `grouped_evaluation`. Eager sequential routes report `rgb_capture` and `ir_capture` per pair; concurrent routes emit none of these seven records.

#### Schema 6: concurrent `rate_evidence`

Emitted once per stream after concurrent `rate_establishment` ([ADR-0021](../architecture/adr/0021-rate-evidence-amortization.md)). Telemetry only; no capture or admission decision reads it, and sequential routes emit none.

- `decision` values: `full_window` (first session after start, node change, or prior fault), `stale_full_window` (last completion older than 24 h), `disabled_full_window` (`IRLUME_RATE_AMORTIZATION=0`), `probe_admitted` (5-delta continuity probe, widened up to 15 deltas, succeeded), or `probe_missed` (probe failed, revoked, followed by full window).
- `deltas` and `probe_deltas`: window width that established the session and deltas collected before a missed probe.
- `offset_us` and `elapsed_us`: start offset from pair fill (after startup flush) and collection duration. Two small offsets with overlapping durations show simultaneous collection; a second offset matching the first duration shows sequential fills. Setting aside a faulty startup buffer adds preparation time to both offsets without preventing valid probes. `deltas / elapsed_us` is the delivered stream rate.

After a successful verification, a full IR window collected during the
scan can refresh the daemon's IR rate record independently. A later
request can therefore report `stale_full_window` for RGB and
`probe_admitted` for IR. Each record describes that request's startup.

#### Schema 7: parked startup buffers on `rate_evidence`

Schema 7 extends `rate_evidence` with an optional `parked_startup_buffers` count (1 through 64; omitted when zero) reporting how many corrupt or short V4L2 buffers that stream set aside during startup flushing before delivered-rate collection began. `irlume trace summary` appends `, parked N` to that stream's rate-evidence line only when nonzero.

- **Backward compatibility:** Schema-6 subscribers still receive `rate_evidence` with `parked_startup_buffers` stripped before backpressure accounting, while schema-5 and older subscribers continue to omit `rate_evidence`. Offline readers refuse `parked_startup_buffers` in files labeled schema 6 or older.
- **Cancellation vs timeout outcomes:** In-flight client cancellation or preemption records `outcome: cancelled` in `OperationFinished` (visible in `trace summary`, `trace explain`, and `support-report`). `Finished` is the trace terminal and reports `outcome: completed` when the trace observation window ends normally, even if an operation inside that window was cancelled. Authentication timeouts emit `AuthenticationRefusal { reason: deadline_expired }` (including timeouts during setup or rate establishment before assessment) alongside `outcome: failed`. Completed biometric verdicts and worker faults never downgrade to `cancelled`.

#### Schema 8: ADR-0048 Face-AE ROI outcome and settle timing

Schema 8 adds one stage timing (`ir_face_roi_settle`) and one share-safe event (`ir_face_roi`) covering washout-triggered native-IR UVC 1.50 Face-AE ROI steering ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md)):

- `ir_face_roi_settle`: wall-clock duration of `drain_pair_for_roi_settle` after an `Applied` ROI write or a post-proactive `SettleExisting` settle drain on concurrent authentication or enrollment paths, emitted whether the drain completes or exits early on error or cancellation.
- `ir_face_roi`: closed `outcome` enum (`applied`, `disabled`, `unsupported`, `rejected`, `contended`, `circuit_broken`) recorded for each `apply_face_roi` attempt and for a post-proactive `SettleExisting` settle drain (which emits a reactive `applied` event carrying settle counts without issuing a second V4L2 write, so up to 3 `applied` events can appear across a 2-write attempt; `circuit_broken` reports hardware/store breaker outcomes returned by `apply_face_roi`, not session-level optical no-op skips in `IrWashoutRoiSession`), an optional `proactive: true` flag (omitted when false) for fire-and-forget Round-1 proactive writes that intentionally skip settling ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)), and optional settle frame counts (`settle_ir_frames`, `settle_lit_frames`, `settle_rgb_frames`, populated together on every non-error `drain_pair_for_roi_settle` return for reactive `applied` events, including drains bounded by the settle deadline or 28-frame ceiling, and omitted on proactive events or when a reactive settle exits via error, cancellation, or unwind). Carries zero face coordinates, brightness readings, or biometric scores. `irlume trace summary` renders an `ir-face-roi:` line when present (`Applied (proactive)` or `<Outcome> (proactive)` for proactive attempts, and `Applied (settle incomplete)` when reactive settle counts are omitted).
- **Backward compatibility:** Schema-7 and older subscribers omit both `ir_face_roi_settle` and `ir_face_roi` before backpressure accounting while preserving contiguous sequence numbers. Offline readers refuse both in files labeled schema 7 or older.

#### Schema 9: speculative Vote-4 identity timing and outcome

Schema 9 adds one stage timing (`speculative_identity_inference`) and one share-safe event (`speculative_identity`) so Vote-4 speculative pair-identity worker execution is attributed at worker completion rather than misplaced at Vote-5 consumption time:

- `speculative_identity_inference`: wall-clock duration emitted immediately when the Vote-4 speculative identity worker completes, preserving monotonic sequence timestamps without colliding with or duplicating Vote-5 `identity_inference`.
- `speculative_identity`: closed `outcome` enum (`consumed` or `discarded`) emitted when Vote-5 preparation accepts or rejects the completed speculative result, or via an RAII drop guard when an early exit (cancellation, deadline, capture/drain fault, contract violation, or assessment error) drops a completed worker result before Vote-5 preparation. `irlume trace summary` renders a `speculative-identity:` line (`Consumed` or `Discarded`) when present.
- **Backward compatibility:** Schema-8 and older subscribers omit both `speculative_identity_inference` and `speculative_identity` before queue, drop, and sequence accounting while preserving contiguous sequence numbers. Offline readers refuse both in files labeled schema 8 or older.

## Persistent debug logging (`irlume logs debug`)

For workflows that need continuous journal debug lines instead of bounded `irlume trace`:

```sh
sudo irlume logs debug on
irlume logs -f
sudo irlume logs debug off
sudo irlume logs debug status
```

> [!WARNING]
> **Treat debug logging as a temporary session, not a permanent setting.** While debug logging is on, denied attempts log exact scores next to thresholds. Anyone who can read the system journal (root or `systemd-journal`) could use that as a tuning oracle, especially with face-`sudo` enabled. Turn it on, reproduce, turn it off, and verify with `irlume logs debug status`.

Measurement visibility differs by surface:

- **CLI (`irlume identify`):** prints your own account's exact score and reason directly in the terminal (checks all accounts as root).
- **TUI (`irlume tui`):** deliberately excludes or redacts exact scores, thresholds, and cue measurements across Overview, Auth Test, and the Logs drawer ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §5).
- **System journal (`irlumed`):** with debug logging off (default), denied journal lines quantize scores to one decimal (`score ~0.4`) and redact cue numbers, while granted lines still log the score to the system journal (readable by root and `adm`, `wheel`, or `systemd-journal`). With debug logging on (`IRLUME_LOG=debug`), denied attempts log exact scores next to thresholds.
- **Raw diagnostic trace (`irlume trace` / `trace explain`):** root-only local file holding exact liveness and match measurements; share only reviewed `irlume trace summary` output publicly.

Operational details:

- `on` and `off` manage a systemd drop-in, reload systemd, restart an active daemon (which may interrupt an in-flight request), and wait up to 45 seconds after `systemctl` for readiness. Inactive daemons pick up the setting on next start.
- After `sudo irlume logs debug off`, run `irlume logs debug status` (or `sudo irlume logs debug status` if the drop-in is unreadable) and verify both `[logs] managed drop-in (...): absent` and `[logs] running daemon effective state: inactive` (or `daemon not running`). Exit code `0` confirms only that the drop-in was readable, not that the running daemon is confirmed off: if the runtime line reports `active` or `unknown`, check `systemctl cat irlumed` and restart or verify socket access.
- Unreadable drop-ins report `unknown` and exit nonzero (never reported as off); inspect with `sudo irlume logs debug status`.
- Current status reflects only the present observation and never certifies earlier journal entries: lines logged while debug logging was on still contain exact measurements and remain non-shareable even after disabling debug logging.
- Sample granted IR-path lines:

```text
irlume[debug]: assess: rgb 1280x720 in 412ms, faces=1 top-det=0.93
irlume[debug]: assess: ir 640x360 in 388ms, faces=1 top-det=0.91
irlume[debug]: liveness(cross-spectrum): Live (...); ir_bright=142 rgb_bright=142 ir_center_edge_ratio=1.31 glint=0.42 ambient=41 yaw_asym=0.08 pitch=0.51
irlume[debug]: gate(per-user IR center/edge floor): live 1.31 vs floor 1.12
irlume[debug]: match(rgb): best 0.912 vs thr 0.574 (3 scans, best profile 'Face Profile 1')
irlume[debug]: verify 'x' total 1843ms
```

- Dim/dark routes add `match(fusion)`, `match(ir-fallback)`, `liveness(ir-only/dark)`, and `match(ir/dark)`.
- Set `IRLUME_SEQUENTIAL_CAPTURE=1` on `irlumed` to force RGB-then-IR capture order while isolating a camera issue regardless of stored capture qualification.
- Presence grace retries (`grace:` lines) run up to 15 s for login/lock and 10 s for short privileged services (promoted to 15 s when `privileged_grouped_pad_evidence` runs grouped or concurrent PAD). Override with `IRLUME_GRACE_MS` or `grace_ms` in `/etc/irlume/settings.conf` (`IRLUME_GRACE_MS` > `settings.conf` `grace_ms` > defaults; `0` to `60000` ms, where `0` is one-shot and also disables the first-frame startup watchdog; out-of-range or unparseable values fall back to built-in per-service defaults). Only presence-class issues retry; hard spoof and below-threshold rejections settle immediately.
- Grouped expiry or incomplete RGB PAD vote expiry reports `timed out` ("authentication timed out; use your password") while retaining measurements on the debug `attempt:` line. Missing/failed required PAD evidence or unmeasurable IR exposure reports `unavailable` ("face authentication unavailable; use your password"). Failed RGB+IR or RGB-only frames softened by dim-room ISP denoising (`sharp < 50`, when not already an operational/framing failure, `IR source`, `high backlighting` on `Uncertain`, or `too dark`) report `soft lighting` ("lighting is too dim or soft; add light on your face or use your password") without disclosing PAD or match outcomes. Grouped expiry and unavailable outcomes count as terminal refusals.
- When Round-1 proactive native-IR Face-AE ROI ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)) is enabled and skips a `Live` pair under `IRLUME_LOG=debug`, `irlumed` logs `ir-roi(proactive): skipped reason=<tag>` (or `ir-roi(proactive): full-frame recheck skipped reason=<tag>` after ROI-crop full-frame verification) using closed measurement-free tags (`stale_pair`, `ir_ceiling_unknown`, `no_rgb_face`, `rgb_pad_unavailable`, `rgb_pad_not_passing`, `ir_pad_failed`, `ir_pad_not_passing`, `ambiguous_blaze_rescue`, `ir_face_count`, `face_frac_out_of_range`, `ir_saturated_frac_missing`, `ir_saturated_frac_out_of_range`, `invalid_raw_brightness`, `invalid_bbox`; disabling proactive ROI via `IRLUME_IR_FACE_ROI_PROACTIVE=0` or `IRLUME_IR_FACE_ROI=0` skips the Round-1 slot before assessment, so `disabled` only logs if toggled mid-round).

## Exercising PAM locally (`pamtester`)

Use `pamtester` only on an already-wired local desktop login or lock service in on-demand mode (check with `irlume login status`). This runs live authentication and can open the camera and spend a face attempt.

```sh
sudo pamtester SERVICE "$USER" authenticate
```

| Action at prompt | Expected on an empty-Enter on-demand stack |
|---|---|
| Wait without pressing Enter | PAM does not contact `irlumed`. |
| Submit an empty password | Requests face; refusal falls through to password. |
| Type a password | Uses password provider without opening the camera. |

Caveats: even under `sudo`, a shell does not reproduce a greeter's prompt, credentials, security label, or mount namespace. Do not use `pamtester` to test LightDM (cannot reproduce [LightDM's private PAM view](../security/THREAT_MODEL.md#remote-sessions)). See [Desktop authentication](../user/DESKTOP-AUTH.md#existing-desktop-flow) for COSMIC (`yes`) and other prompt differences.

## SELinux audit correlation and KWallet checks

- **SELinux (Fedora):** `irlume selinux status` reporting `loaded` reflects only the visible `irlume_runtime_t` socket label in the caller's namespace, not enforcing state or greeter reachability. Correlate actual denials in audit logs by matching the failed attempt, process domain, and target object (a PAM worker denied `/run/irlume.sock` differs from `irlumed` denied `/dev/video*`). Never widen socket or camera permissions based on a shell probe alone.
- **KWallet status false alarm:** `busctl call org.kde.kwalletd6 ... isOpen` can return `false` even when your wallet is open because it activates an empty legacy daemon. Query the active Secret Service collection instead:

```sh
busctl --user get-property org.freedesktop.secrets \
  /org/freedesktop/secrets/collection/kdewallet \
  org.freedesktop.Secret.Collection Locked
```

(`b false` means unlocked.)

## Camera role journal lines

`irlumed` tracks RGB and IR node roles per camera connection. A daemon start, USB replug, or kernel `change` event starts a new connection; under the Dual sensor policy, `irlumed` re-scans on its 2-second poll:

```text
irlumed: classified the capture nodes of 1 connected camera(s) that had no roles yet (ADR-0029 §1)
```

- One line at startup, login, or VT switch (on desktops emitting `change` events) is normal.
- While a camera lacks classified roles, automatic selection returns `no eligible enrolled camera is connected (NoEnrolledCameraConnected)` (`UnsealPassword: denied` when releasing a keyring secret; `Authenticate` logged under convenience tier or `IRLUME_LOG=debug`). Pinned pairs, `IRLUME_RGB_DEVICE`/`IRLUME_IR_DEVICE`, and unbound legacy enrollments keep using their standing pair.
- **Thrash backoff:** If a camera becomes unclassified within 30 s across 4 consecutive scans, `irlumed` spaces further scans to 60 s, 300 s, and 600 s (or 5 s, 30 s, 120 s, 600 s for unreadable nodes, stopping after 5 tries with `is still unclassified after 5 tries`). Spacing clears after 30 s stable or 15 minutes idle. Opening the TUI Cameras page classifies immediately; inspect storms with:

```sh
udevadm monitor --kernel --subsystem-match=video4linux --subsystem-match=usb
```

## YUYV IR camera listed as UVC RGB

A node advertising only YUYV defaults to `UVC RGB camera`. irlume classifies a YUYV-only node as an IR sensor only when its USB descriptor meets every requirement of [ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) section 1 (`irlume camera census` and `irlume doctor` print `IR by USB descriptor: ...` or `not IR by USB descriptor: <reason>`):

```sh
sudo lsusb -v -d <vid:pid> | grep -E 'bInCollection|baInterfaceNr|PROCESSING_UNIT|bmControls|guidExtensionCode|bNumControl'
```

| Descriptor field | Required value |
|---|---|
| VideoControl `HEADER` `bInCollection` | `1` (single streaming interface owned by this function) |
| `guidExtensionCode` `{0f3f95dc-2632-4c4e-92c9-a04782f43bc8}` | Exactly one Microsoft camera-control extension unit on the VideoControl interface |
| Extension unit `bNumControl` and `bmControls( 0)` | Bit `0x20` set (selector `0x06`, face authentication), with no more bits set than `bNumControl` |
| Each `PROCESSING_UNIT` `bmControls` | No hue, saturation, white balance, or auto variants (bits `0x38cc` clear) |

Reference examples: ThinkPad T480 IR (`5986:1141`) shows `bInCollection 1`, unit 8 (`bNumControl 2`, `bmControls 0x22 0x00`), Processing Unit `0x00000000`. Its color camera (`5986:2113`) has no Microsoft unit and `bmControls 0x0000157f`. Cameras offering MJPG beside YUYV (such as Chicony `04f2:b613`) stay RGB. Include the census line, the `lsusb -v` excerpt, and `base64 -w0 /sys/bus/usb/devices/<device>/descriptors` in hardware reports.

### YUYV IR authentication and access rules

- Classification sets the IR frame size to the smallest advertised size >= 340x340.
- Authentication accepts a YUYV IR burst only when the open format, frames, and burst emitter alternation qualify ([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) section 4); otherwise it refuses as "IR exposure unmeasurable".
- Under `IRLUME_LOG=debug`, `irlumed` logs `YUYV clipping ceiling 235 for this burst` or `no YUYV clipping ceiling for this burst: <reason>`, plus `no illumination records; this burst's proven alternation marks its bright frames active IR` when no illumination metadata exists.
- YUYV IR bursts are judged only on a split pair under the experimental opt-in or on an access-hardened IR node (`72-irlume-ir-nodes.rules` closes seat-user access on plug/boot; check `irlume doctor`'s `ir-node-access` row, [#1069](https://github.com/archledger/irlume/issues/1069)).
- With no configured emitter control, a device reporting its alternating mode logs `face authentication holds its device-default D1 value (read only)`; otherwise bursts log `the emitter is not active for this stream`.
- Separate-USB-device IR cameras pair only as an experimental split pair ([Honest limitations](LIMITATIONS.md)). `sudo irlume ir-setup --dry-run` returns `no camera found` until the pair is pinned via `set-cameras` or `IRLUME_IR_DEVICE`; inspect units with `lsusb -v` instead and never write blindly to vendor extension units.

## Per-camera cue tuning and IR debug variables

Set these on `irlumed.service` without rebuilding. Out-of-range or unparseable values are ignored with a journal notice naming the variable and reason.

| Variable | Effect | Default |
|---|---|---|
| `IRLUME_RGB_MOIRE_MAX` | Screen-replay moire ceiling (also listed in [Configuration reference](CONFIGURATION.md)) | `28` |
| `IRLUME_NO_ILLUM_META=1` | Disables both the UVCM illumination reader and the UVCH timing fallback to isolate metadata-node issues | off |
| `IRLUME_DEBUG_IR` | Any value logs per-frame IR burst ambient-subtraction decisions | off |
| `IRLUME_PHASE2_SHADOW_TELEMETRY` | Truthy (`1`, `true`, `yes`, `on`, case-insensitive) retains bounded in-memory IR strobe burst frames (`CaptureStats.strobe_burst`) and raw IR snapshots (`raw_frame_snapshot`) during capture for non-serialized Phase 2 shadow radiometry, 3D-mesh photometry, and RGB+IR stereo telemetry (emitted only under `IRLUME_LOG=debug`; never persisted or used to alter PAD/auth verdicts). Active authentication and identification deadlines suppress optional OFIQ and Phase 2 shadow telemetry computation, so it runs only on non-deadline paths (such as direct `Engine::assess` or offline/diagnostic runs) | off |
| `IRLUME_PHASE3_SHADOW_TELEMETRY` | Truthy (`1`, `true`, `yes`, `on`, case-insensitive) evaluates in-memory Phase 3 shadow telemetry (PSDA vMF LLR, calibrated 3-class LLR fusion, RI/AR(1) sequential e-processes, and optional 4-channel CTM drift guardrail) on qualified authentication assessments and emits scalar-only `phase3(shadow):` debug lines under `IRLUME_LOG=debug`. The telemetry object stays strictly in memory and is never persisted to enrollment or state files, while scalar values emitted under `IRLUME_LOG=debug` may persist in the daemon journal. Active authentication, identification, and grouped deadlines suppress Phase 3 shadow telemetry computation so it runs only on non-deadline paths (such as `IRLUME_GRACE_MS=0` or offline/diagnostic runs) and never alters live authentication or PAD verdicts | off |
| `IRLUME_PHASE4_SHADOW_TELEMETRY` | Truthy (`1`, `true`, `yes`, `on`, case-insensitive; read through `secure_env`, empty/unrecognized/non-UTF-8 fail closed to off) retains bounded in-memory IR strobe burst frames and raw IR snapshots during capture (matching `IRLUME_PHASE2_SHADOW_TELEMETRY`), evaluates two-stage in-memory Phase 4 shadow telemetry (Stage A per-vote non-actuating Smith-predictor AE and 1-Euro/Kalman strobe tracking; Stage B materialized passive RGB forensics, 9D SH relight diagnostics, emitter-off/cross-spectral NGF/Bayer purple swap guards, and 4-channel Huber-CUSUM/DSM-BOCD changepoint state), and emits scalar-only `phase4(shadow):` debug lines under `IRLUME_LOG=debug`. The telemetry object stays strictly in memory and is never persisted to enrollment or state files, while scalar values emitted under `IRLUME_LOG=debug` may persist in the daemon journal. Enrollment (`Engine::in_enrollment`, ADR-0017) and active authentication, identification, and grouped deadlines suppress Phase 4 shadow telemetry computation so it runs only on non-deadline, non-enrollment paths and never alters live authentication or PAD verdicts ([ADR-0052](../architecture/adr/0052-phase4-forensics-relight-swap-remediation-and-deferral.md)) | off |
| `IRLUME_DATASETS_DIR` | Default dataset root directory for the offline `phase2_ablation`, `phase3_ablation`, `phase4_ablation`, and `phase5_ablation` example harnesses (`crates/irlume-auth/examples/phase2_ablation.rs`, `phase3_ablation.rs`, `phase4_ablation.rs`, `phase5_ablation.rs`); overridden when `--datasets DIR` is passed explicitly | `datasets` |
| `IRLUME_IR_MJPG` | Set `1` to opt in to the IR Phase A lab capture gate for bounded `mjpg_to_luma` decoding on descriptor-attested MJPEG-only IR nodes and on `GREY`/`MJPG` IR nodes falling back to `MJPG` without MJPG descriptor attestation when `GREY` is rejected; set `IRLUME_IR_MJPG=1` for `irlume camera census` too (not only on `irlumed.service`) so census includes MJPG descriptor evidence. Credential release remains refused as exposure unmeasurable until IR Phase B hardware PAD qualification ([ADR-0045](../architecture/adr/0045-bounded-rgb-mjpg-decode.md) §5, amended 2026-12-17) | off |

With `IRLUME_LOG=debug`, an IR metadata stream that observed timing samples
reports a `UVCM clock telemetry` or `UVCH clock telemetry` summary at teardown.
It includes frame counts, device and transport delay estimates, clock ratio,
and frame ID changes. UVCH supplies timing only, and each drain takes at most
one UVCH buffer per negotiated metadata buffer so the fallback cannot hold up
capture. These measurements do not replace capture timestamps or determine
authentication results.

## Developer tools, capture overlap, and stream failures

Developer subcommands are gated behind `IRLUME_DEV=1` (they open cameras directly outside `irlumed` for measurement only; pair with `IRLUME_LOG=debug`):

| Tool (`IRLUME_DEV=1 irlume ...`) | Purpose |
|---|---|
| `verify` | Foreground authentication pipeline run |
| `liveness` | Live liveness-gate probe with cue readouts |
| `selftest`, `selftest align` | Liveness and alignment self-tests |
| `capture`, `calcapture` | Save frames or run a calibrated capture campaign |
| `eval`, `irbench`, `genuine` | Accuracy benchmarks over captured datasets ([Verification](../security/VERIFY.md)) |
| `normprobe` | Embedding-norm probe (`meshprobe` is retired) |
| `padcapture`, `padreport` | ISO/IEC 30107-3 presentation-attack capture and report ([PAD self-test](../security/PAD_SELFTEST.md)) |

### Measuring capture overlap

```sh
sudo irlume logs debug on
# run several lock/unlock cycles or `irlume identify`
journalctl -u irlumed --since -10min > /tmp/irlume.log
scripts/timing-report.py /tmp/irlume.log
sudo irlume logs debug off
```

`timing-report.py` compares overlapped RGB+IR cost (`max`) against sequential cost (`sum`). On the ASUS Zenbook reference laptop, overlap cuts capture time from ~1.46 s to ~1.0 s.

### Kernel stream failures and runtime degradation

`EINVAL`, `EIO`, and `ENOSPC` share one userspace error mapper across open, format selection, stream setup, dequeue, and controls. Always check `dmesg` for the kernel cause:

- `No fast enough alt setting for requested bandwidth` (`EIO` from `uvcvideo`): USB endpoint bandwidth limit.
- xHCI bandwidth admission failures: often `ENOSPC`.
- UVC `PROBE`/`COMMIT` transfer errors: usually `EIO`.
- Unsupported or malformed format/frame descriptors: `EINVAL`.

For bandwidth limits, lowering resolution or frame rate, using MJPEG, moving off a shared USB hub, or loading `uvcvideo` with `quirks=0x80` can change the result.

Run `sudo irlume camera-tune` to measure the daemon-owned pair and store capture qualification (driver-accepted contracts, USB connection, delivered rates, continuity, active-IR provenance, trailing sequential control, signal retention). `irlume camera-mode` and `irlume doctor` query the daemon resolver directly (`unqualified_context_changed` and `unreadable` fail closed to RGB-then-IR).

If a qualified concurrent pair fails mid-request, `irlumed` discards both streams, releases both handles, retries fresh RGB-then-IR once, and applies process-local runtime degradation to sequential for that camera incarnation (cleared by a successful explicit `camera-tune`).
