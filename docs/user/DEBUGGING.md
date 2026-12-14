# Debugging & scrutiny guide

Everything here is for reading irlume's decisions: diagnosing
"face login didn't work", timing a slow verify, or auditing that the system
does what the docs claim. Nothing in this guide can weaken auth: traces log
**numbers only** (scores, thresholds, cue values, timings), never camera
frames, embeddings, passwords, or anything reusable.

## Reading the journal with `irlume logs`

`irlume logs` filters the system journal for matching daemon, PAM audit and
keyring messages. A plain `pam_unix` failure need not appear in this view.

```sh
irlume logs                     # this boot (sudo if the system journal is hidden)
irlume logs -f                  # live: watch while you test a login
irlume logs --since "20 min ago"
```

How to read the key lines:

| Line | Meaning |
|---|---|
| `irlumed: UnsealPassword: attempt for 'x'` | a greeter/lock asked for a face login (camera fires now) |
| `irlumed: UnsealPassword: OK for 'x' (score 0.8800), login password unsealed` | face matched AND the TPM released the sealed secret; the trailing words name which kind it was (`login password`, `KDE wallet key`, `GNOME keyring token`) |
| `…face matched … but TPM unseal FAILED` | face was fine; PCR drift kept the keyring locked → `irlume diag`, then `sudo irlume reseal` |
| `irlumed: face auth 'x': no decision: <error>` | an authentication ended without a decision: the camera, the window or the engine failed before one was reached. Journaled where decisions are (convenience tier, or `IRLUME_LOG=debug`) |
| `irlumed: face auth 'x': grant withdrawn at the completion boundary (<error>)`, `… refused by the retry accounting (<reason>)` | the face was decided, but the reply is not that decision: the window closed or a binding failed before a grant was delivered, or the retry state could not be written. Journaled where decisions are; for a credential release the same text follows `irlumed: UnsealPassword: 'x':` at notice level |
| `irlumed: face auth 'x': refused by the retry accounting (<reason>)` | `too many recent face attempts` means a short cooldown or the ceiling of 50 unsuccessful requests blocked face work before any camera opened. `face retry state unavailable` means the retry state could not be safely used; `face retry state is busy` means a nonblocking retry-state operation could not complete, not a diagnosis of damaged records (see [Persistent retry records](DISABLE.md#persistent-retry-records)). On every tier at notice level, at most once a minute per account; `irlume retry status` shows the budget. The same text follows `irlumed: UnsealPassword: 'x':` for a credential release |
| `… grant not delivered (<reason>)` after a `face auth` or `UnsealPassword` prefix | a grant was decided, but the daemon did not complete a successful grant response: response preparation failed (serialization, allocation or fixed-size encoding), final admission refused it, writing failed (possibly after partial bytes), or a queued reply was discarded. A timed-out waiter may already have sent `request did not complete`; this line does not mean the connection received no bytes or that final admission ran |
| `irlumed: Identify failed: <error>` (or `IdentifyFor`) | an identification failed before a decision: the camera or the engine. It names no account and no score; at most one per peer a minute, repeats under `IRLUME_LOG=debug` |
| `irlumed: <Request> for 'x' failed: <error>` | a request the camera worker ran (an enrollment, a scan, a profile change, a split pair, `ir-setup`, a self-test, recovery, keyring sealing) ended in an error; each such request ends with this line, after any line its handler wrote; at most one per request and account a minute, repeats under `IRLUME_LOG=debug`. Refusals answered before a request reaches the worker are not journaled: daemon busy, still starting, not authorized, a dismissed polkit prompt, the status requests and `irlume retry` |
| `audit … grantors=pam_irlume` | PAM's own record that the grant came from face, not password fallthrough |
| `pam_unix(<svc>:auth): authentication failure` in the system journal | the password check failed. A missing matching daemon line does not establish which route or policy applied, or whether the PAM worker reached the daemon |
| `plasma-kwallet-pam` / `pam_gnome_keyring` lines | the unsealed secret reaching your wallet/keyring |
| `irlume-gkr-unlock[pid]: …` | a GNOME keyring token on its way to gnome-keyring. Most of these lines do not contain the word irlume, so `irlume logs` leaves them out; read them with `journalctl -t irlume-gkr-unlock` (below) |
| `pam_irlume(<svc>:session): GNOME keyring token hand-off failed: …` | the session line could not hand the GNOME keyring token to `irlume-gkr-unlock`, or the helper reported a failure, so a token-armed login keyring stays locked; the end of the line says how, for example `exited with code 1`, and for a failure the waiter saw, its own `irlume-gkr-unlock` line (below) gives the reason |

### Enrollment approval on AppArmor

If enrollment or recovery setup shows no authentication dialog and reports
`operation requires OS authorization`, check the system journal as well as
the installed polkit action and desktop authentication agent:

```sh
sudo journalctl -b --grep='apparmor="DENIED".*(CheckAuthorization|CancelCheckAuthorization)'
```

If the system keeps these records only in its audit log, inspect
`/var/log/audit/audit.log` as an administrator instead.

Version 0.15.0 sends these calls to polkit's unique bus name, which does not
match the well-known name allowed by the shipped AppArmor profile (#1207).
A denial naming `label="irlumed"`, one of these methods and a unique
destination such as `name=":1.8"` identifies that confinement failure.
Use a build containing the #1207 fix; do not disable
AppArmor or broaden its D-Bus rule.

Until then, an administrator can use `sudo irlume enroll --user USER` and
`sudo irlume recovery setup --user USER` for the intended account. Root skips
the per-request polkit approval, so success through sudo does not test the
non-root approval path. These commands capture enrollment or change recovery
state; run them only when those changes are intended.

### GNOME keyring token: `irlume-gkr-unlock`

On an account armed with a GNOME keyring token, the login's session line
hands the token to `irlume-gkr-unlock`, which waits (at most 120 s) until
gnome-keyring is initialized and then delivers it. An account armed with the
login password goes through the same helper on a gnome-keyring session, with
the password and `--password` in place of the token; a hand-off that fails is
journaled as `GNOME keyring token hand-off failed` for either. The helper
writes one or two lines under the identifier `irlume-gkr-unlock` (facility
authpriv), with numbers and pids only, never the token, its length or a
password:

```sh
journalctl -b -t irlume-gkr-unlock
```

| Line | Level | Meaning |
|---|---|---|
| `waiting up to 120 s for gnome-keyring to initialize (uid U)` | info | gnome-keyring was not ready at the session line (Fedora 43 and 44, where `pam_gnome_keyring` starts it with `--login`); the waiter watches for it |
| `credential delivered N ms after the session line (gnome-keyring pid P)` | info | the login keyring is unlocked. About 2000 ms is normal on Fedora 44 GNOME; where gnome-keyring runs from a socket unit, it is as soon as something in the login starts it, usually well under a second |
| `the login keyring is not keyed to the supplied credential …` | warning | gnome-keyring refused the token or password it was given, so irlume's sealed copy and the keyring are out of step. Nothing was sent that gnome-keyring would remember, and the password still opens the keyring if it is keyed to it. Run `irlume keyring arm` as the user; token disarm is unavailable, so `irlume keyring forget` cannot remove the token |
| `gnome-keyring was not initialized within 120 s (not a GNOME session?)` | notice | nothing claimed `org.gnome.keyring` in time: a `--login` gnome-keyring that nothing initialized, as in a Plasma session, or a socket-unit gnome-keyring that nothing started (the waiter never starts one itself); the keyring stays locked |
| `no gnome-keyring in this session …` | notice | after 15 s there was neither a gnome-keyring nor its control socket, as on Fedora 45, where oo7 replaces it: a token arm does not carry over, so retain the token and postpone that upgrade while token disarm is unavailable |
| `the org.gnome.keyring owner (pid A) does not match this user's control socket (listener pid B); not sent` | warning | the process that claimed gnome-keyring's bus name is not the one listening on the control socket, so the token was not sent; the waiter goes on waiting, and logs this once |
| `the org.gnome.keyring owner (pid A) does not serve this user's control directory; not sent` | warning | the same, where another process listens on the control socket (the user's systemd manager, for a socket-activated socket) and the owner reports another control directory, or none |
| `no user bus; polling the control socket instead` | notice | `/run/user/<uid>/bus` did not accept a connection within 5 s, or dropped it; the waiter retries the control socket every 250 ms instead, which unlocks the keyring but cannot stop a prompt already on screen |
| `the login keyring was removed while waiting; nothing was sent` | warning | `login.keyring` disappeared; sending would have created a new one keyed to the token |
| `stopped by a signal before delivery; nothing was sent` | notice | SIGTERM or SIGHUP (for example the session or the system shutting down) or the 150 s hard cap ended the wait before gnome-keyring was initialized |

gnome-keyring's own `failed to unlock login keyring on startup` after a
typed-password login is expected with a token arm: gnome-keyring tries the
typed password before the token arrives.

## Per-stage pipeline tracing

The outcome line tells you *what* was decided; tracing tells you *why* and *how
long each stage took*:

```sh
sudo irlume trace --duration 60s --output ./irlume-trace.jsonl
# reproduce the failure while the recorder is running, then:
irlume trace explain ./irlume-trace.jsonl
```

The daemon authorizes the recorder with `SO_PEERCRED`, permits one subscriber,
and caps it at five minutes, 50,000 events, and 16 MiB. Emission uses a bounded
non-blocking channel: a slow reader produces an explicit `events_dropped`
record but cannot delay authentication, camera capture, fallback, or emitter
restoration. The final mode-0600 `.jsonl` name appears only after a clean
terminal record; a disconnect or interruption leaves a clearly named partial
for recovery and never publishes a truncated final file. Trace records may
contain exact liveness and match measurements, but never frames, crops,
landmarks, embeddings, credentials, account/profile names, or raw emitter
payloads.

Diagnostic output files require private storage. Known unqualified network
filesystems (including NFS and SMB/CIFS) are refused before data is written;
mode bits alone do not establish private access on such mounts. The opened file
must remain creator-owned with mode 0600. Choose a private local directory if
storage is refused. Recording checks that destination before subscribing to the
daemon. This does not change `support-report --json` on stdout (ADR-0008,
amendment 2026-10-20).

`--duration` bounds new observations on the daemon's monotonic clock. A slow
reader cannot extend collection. Previously admitted records and final controls
share a fixed server-side delivery budget ending 15 seconds after that window;
shorter per-write timeouts still apply. Delivery failure leaves an incomplete
partial, not a published complete trace. Bytes already buffered by the kernel
may be read later. Full disconnect releases the collector; closing only the
client's write side does not cancel its read side (ADR-0008 lifetime amendment
2026-10-20).

The recorder requests trace schema 6. A current daemon honors explicit schema
1 through 6; a request without `trace_schema` retains schema 1 for older
recorders. An older daemon ignores the optional request field and continues
producing schema 1, which the current reader also accepts. Each stream uses one
schema throughout; unsupported versions, version changes within a stream and
newer-tier events marked with an older schema are rejected.

Schema 4 adds two stage timings that close the gaps between the schema 3
stages. `capture_setup` runs from the completed enrollment load until the
first capture route begins arming its streams: attempt enrollment resolution,
including the secondary-camera store loads and unseals a non-primary camera
pair requires, camera lease and open, schedule dispatch and per-attempt
admission. It is reported once per request by that route, whether or not its
arming then succeeds, and is absent when the request refused before any
capture route began. `finalization` runs from the release of the owned
streaming sessions (`stream_owner_release`) to the engine return: final
matching, camera handle close and lease release. It is reported only when a
route armed and released a streaming owner (the managed and fresh-pair
routes), or completed a capture that opened and released its own sessions
(the grouped and one-shot routes); a route that failed before owning any
session reports none. Neither is a first-frame or desktop-unlock latency, and
stages nest (`camera_open` lies inside `capture_setup`), so they are not
summed. Schema 3 and older subscribers omit both records before queue,
sequence and drop accounting.

Schema 5 divides the capture batch of the grouped sequential route: the route
a pair that `irlume camera-tune` measured as sequential takes at login and
lock screens when both PAD models are loaded. The batch opens one RGB session
for all five samples and releases it before one IR session takes all five.
`sequential_rgb_start` is the RGB session start on the open camera (stream
setup, buffers, backlight write). Each `sequential_rgb_sample` is one denoised
RGB sample; the first of a session also starts the stream, waits out the
auto-exposure warm-up and fills the delivered-rate window, so its excess over
the later samples is that warm-up and fill. `sequential_rgb_release` is the
stream stop, buffer release and backlight restore. `sequential_ir_start`
covers buffers, the metadata queue, emitter enable, stream start and warm-up,
and the delivered-rate fill; the `[capture-stage] ir-arm` debug line splits it
further. Each `sequential_ir_sample` is one IR burst and its gate frame, and
`sequential_ir_release` is the stream stop, metadata close, buffer release and
emitter restore. Each phase is reported when it ends, whether or not it
succeeded, and every started session reports its release unless a capture
panicked. `grouped_evaluation` is the evaluation of the collected samples
(detection, liveness and PAD for each, identity for the final admissible one),
reported once per group whatever its result, on the pair and the RGB-only
grouped routes. On the grouped sequential pair route (not the split or the
eager one) the RGB face detection and the ViT RGB PAD score of each sample run
while the IR session captures, since they depend on the RGB frame alone: their `detection` and
`liveness` records lie inside the IR phase, the last of them possibly just after
it for the call in flight when the phase ends (the union counts that time once),
and `grouped_evaluation` then holds the IR detection, a `liveness` record per
sample for the liveness gates, the IR PAD cue and the ViT answer it was handed,
and identity. A sample the worker scored and the evaluation reached therefore
has two `liveness` records, the evaluation's without the ViT time. That work stops when the IR phase ends,
after the call in flight; a sample it did not reach is computed inside
`grouped_evaluation` as before, and so is the rescue detector and its ViT score
for an RGB frame the face detector found empty. Some of the worker's records
can be for samples the evaluation then does not use (a refusal earlier in the
group, or a verdict that is not live). The `[assessment-stage] grouped-capture`
debug line reports the batch's time and, as `after-ir-release`, how much of it
followed the IR release. The
batch releases its sessions before it returns, so on a
grouped route `finalization` contains the last group's `grouped_evaluation`,
and the rest of it is the final matching, camera handle close and lease
release. The eager sequential route still reports one `rgb_capture` and one
`ir_capture` per pair, and the concurrent routes report none of these stages.
Schema 4 and older subscribers omit all seven records before queue, sequence
and drop accounting.

Schema 6 adds `rate_evidence`, one record per stream after the concurrent
routes' `rate_establishment`, which times a pair's delivered-rate fill as one
block (ADR-0021). `decision` says how the stream's window was established:
`full_window` (no earlier completion for this node and role: the first
session after a daemon start, a changed node, or an earlier fault),
`stale_full_window` (the last completion is over 24 hours old),
`disabled_full_window` (`IRLUME_RATE_AMORTIZATION=0`), `probe_admitted` (the
5-delta continuity probe, widened to at most 15 deltas, admitted the
session) or `probe_missed` (the probe missed, the completion was revoked and
the full window followed). `deltas` is the width of the window that
established the session and `probe_deltas` the deltas a missed probe had
collected. `offset_us` is the time from the start of the pair fill to the
start of this stream's own window collection, after its startup flush, and
`elapsed_us` how long that collection took: two small offsets with
overlapping durations mean both windows were collected at once, and a second
offset about equal to the first duration means one followed the other.
If Irlume sets aside a faulty buffer during paired rate establishment,
both offsets include that preparation time. Each stream can still use a fresh
probe if its earlier full measurement is valid. Neither the offset nor
`full_window` alone tells you whether Irlume set a buffer aside.
`deltas` over `elapsed_us` is the rate the stream delivered while its window
was collected. The records are telemetry: no capture, admission or fallback
decision reads them, and the sequential routes, whose fills sit inside their
own capture stages, emit none. Schema 5 and older subscribers omit the
records the same way. `irlume trace analyze` reads schema 5 and 6 traces; the
records are not stage timings and take no part in the envelope.

For a public issue, start with `irlume support-report`. Its default action is
read-only and camera-free, and its `.txt` output is structurally share-safe and
meant to be inspected before sharing. `support-report --probe` is a separate
root-only action because it may activate the camera and known IR emitter.

The older persistent journal switch remains compatible for existing workflows:

```sh
sudo irlume logs debug on
irlume logs -f
sudo irlume logs debug off
```

Unlike `irlume trace`, that switch installs a systemd drop-in, restarts the
daemon, and stays enabled until explicitly turned off.

`irlume logs debug status` reports whether the drop-in is present. If the
caller cannot inspect it, the command reports `unknown` and exits nonzero;
use `sudo irlume logs debug status` to inspect it with elevated permissions.
An unreadable setting is not reported as off.

Both toggle commands reapply the setting to a running daemon, including an
`off` retry after the drop-in was already removed. They can interrupt an
active request. A daemon that systemd reports as inactive is not pinged; the
saved setting applies on its next start instead.

If reloading, restarting, inspecting the unit state or confirming readiness
fails, the command exits nonzero and names the same command to retry. The
drop-in change is retained, but runtime tracing is not reported as confirmed.
The 45-second readiness budget starts after the systemctl commands; it is
not an end-to-end deadline for the toggle.

A granted IR-path attempt looks like:

```
irlume[debug]: assess: rgb 1280x720 in 412ms, faces=1 top-det=0.93
irlume[debug]: assess: ir 640x360 in 388ms, faces=1 top-det=0.91
irlume[debug]: liveness(cross-spectrum): Live (…); ir_bright=142 ir_center_edge_ratio=1.31 glint=0.42 ambient=41 yaw_asym=0.08 pitch=0.51
irlume[debug]: gate(per-user IR center/edge floor): live 1.31 vs floor 1.12
irlume[debug]: match(rgb): best 0.912 vs thr 0.574 (3 scans, best profile 'Face Profile 1')
irlume[debug]: verify 'x' total 1843ms
```

Every gate that can reject prints its measured value next to the threshold it
was compared against, **on pass as well as fail**. A genuine user skating
just above a floor is visible here long before it becomes a false reject. The
dim/dark paths add `match(fusion)`, `match(ir-fallback)`,
`liveness(ir-only/dark)`, and `match(ir/dark)` lines with the same shape. Most
wall-clock time goes to camera I/O; the `assess:` lines show it, which helps
when chasing a slow login. When the exact-context v2 qualification is concurrent
(`irlume camera-tune`; an unmeasured or changed pair captures one stream at a
time), the RGB and IR captures run overlapped on the IR path, so
those two times overlap rather than sum; setting
`IRLUME_SEQUENTIAL_CAPTURE=1` on the daemon forces back-to-back order
when isolating a camera problem, whatever the stored mode says.

The same switch works per-run for CLI dev tools: `IRLUME_LOG=debug IRLUME_DEV=1
irlume verify`.

Authentication also has a presence grace window. On privileged services it
starts after PAM confirmation. Capture attempts repeat while no usable face is in frame,
so walking up or settling into position still works (`grace:` debug lines show
the attempts).
The window is per-service: ~15 seconds for login and lock screens (you may be
walking up), ~10 seconds for `sudo`, `su`, `doas` and polkit (you typed `yes` at
the prompt, so a refusal drops to the password prompt sooner). Only presence-class failures retry (no
face, off-angle, or the transient "RGB face / no IR face" a user makes while
settling); a below-threshold match or a real spoof verdict settles immediately.
`IRLUME_GRACE_MS` on the daemon accepts 0–60,000 milliseconds and overrides
both windows; `0` restores the old one-shot behavior. Malformed or out-of-range
values use the normal service window, so an accidental excessive value cannot
indefinitely postpone password fallback.

When grouped authentication expires before complete evidence is accepted, its
final situation is `timed out`. PAM says "authentication timed out; use your
password". The same holds when one-shot attempts end their window with the
RGB PAD vote still incomplete (`collecting RGB PAD evidence`), whether the
window expired or no further attempt fits in it; its `attempt:` line reads
`timed out` with the measurements. The detailed refusal reason remains in the daemon reply and journal;
the debug `attempt:` line retains the available framing measurements alongside
the timeout label. Those measurements describe the captured evidence, but do
not replace the deadline as the reason for this refusal. Other denials retain
their existing situation labels and retry rules. Grouped expiry still counts
as one completed refusal for the account throttle. An ordinary grace-window
expiry retains its last outcome and existing accounting.

Required PAD evidence that is unavailable, fails inference or was not evaluated,
and IR formats that cannot measure exposure, report `unavailable` when they are
the deciding refusal. PAM says "face authentication unavailable; use your
password" instead of deriving framing advice from incomplete evidence. These
remain terminal, counted refusals. Existing spoof, consent and camera-binding
precedence, optional modalities and ordinary retryable quality failures keep
their behavior; the label does not classify every camera or engine error.

**Security note: treat tracing as a diagnostic session, not a resident
setting.** While tracing is on, *denied* attempts log their exact match score
next to the threshold. To anyone who can read the system journal (root or the
`systemd-journal` group) that is an oracle: present a spoof, read how close it
got, adjust, repeat. This is most relevant if you enabled face-`sudo`, where a
compromised user session would be the one reading the journal. Both halves are
privileged (enabling tracing needs root; reading the system journal needs
root/`systemd-journal`), so this does not weaken a default setup, but the
habit that keeps it irrelevant is: turn tracing on, reproduce your problem,
turn it off. With tracing **off** (the default), the journal's denied-attempt
lines are deliberately coarsened: scores quantize to one decimal
(`score ~0.4`) and measured cue values are redacted (`IR too flat
(center/edge …)`). The categorical reason (which gate fired) stays; the
per-attempt gradient goes. The **exact** numbers still reach the one place a
genuine user is being coached through a false reject: the TUI/CLI in their
own session (the IPC reply), which a greeter-side attacker never sees; the
PAM module ignores the reason text entirely. Nothing else changes while
tracing is on: gates, thresholds, and what the daemon will or will not
release are identical.

## Health & config at a glance

```sh
irlume doctor          # platform, TPM, Secure Boot, cameras, models, install origin
irlume login status    # per-service wiring + face trigger mode (on-demand / face-first)
irlume diag            # both TPM seals + PCR drift (sudo for detail)
irlume status          # daemon + enrollment state
```

For a face attempt that falls back to the password, distinguish two paths:

1. The process running `pam_irlume.so` must connect to the daemon's Unix
   socket (normally `/run/irlume.sock`). Check which process runs PAM and
   whether it can see and access that socket in its own mount namespace.
2. After the daemon admits a capture request, its worker must be able to open
   the selected camera using the daemon's own view of `/dev`, device access
   rules and security context. A greeter does not need permission to open
   the camera.

`irlume doctor` classifies and probes camera nodes in the CLI's own context.
Its separate capture-mode check asks the daemon. A successful result for
a pair means the daemon opened its selected RGB and IR nodes for diagnostics,
without streaming. The daemon's `Health` reply is passive and does not open
a camera. None of these checks proves that the greeter can connect to the
daemon or that a live login works.

## Exercising PAM without logging out

Use this example only for an already-wired local desktop login or lock
service in on-demand mode. Check the wiring and mode with `irlume login status`
and replace `SERVICE` with that service name. This is live authentication:
it can open the camera and spend a face attempt. Other stacks, such as
face-first, can request face without typed input.

Even under `sudo`, the shell does not reproduce the greeter's prompt,
credentials, security label or mount namespace. Do not use this example for
LightDM: the shell cannot reproduce
[LightDM's private PAM view and remote-seat policy](../security/THREAT_MODEL.md#remote-sessions).
See [desktop face selection](DESKTOP-AUTH.md#existing-desktop-flow) for COSMIC
and other prompt differences.

```sh
sudo pamtester SERVICE "$USER" authenticate
```

Expected for an on-demand stack configured for empty-Enter face selection:

| You do | Expect |
|---|---|
| wait at the prompt | the PAM call does not request face |
| submit an empty password | requests face; a refusal goes on to the password |
| type a password | uses the password path rather than requesting face |

## Platform checks

- **SELinux (Fedora):** `irlume selinux status` can report `loaded` from the
  visible `irlume_runtime_t` socket label alone. The label describes the
  socket file in the observer's namespace. Neither the label nor a module
  listing proves SELinux is enforcing or that the PAM worker can connect
  to the listening socket. In existing audit records, match an
  enforced denial to the failed attempt, the process and the object involved:
  a PAM worker denied access to the socket is different from `irlumed`
  denied access to a camera node. If evidence is missing, unreadable or
  cannot be matched to the attempt, access is unknown. An empty search does
  not prove access. Keep confinement and the password fallback in place;
  do not widen socket or camera permissions based on a shell check.
- **KWallet false alarm:** `busctl call org.kde.kwalletd6 … isOpen` can report
  `false` even when your wallet is open; it activates an empty legacy
  `kwalletd6`, the wrong daemon. Query the real one instead:
  `busctl --user get-property org.freedesktop.secrets
  /org/freedesktop/secrets/collection/kdewallet org.freedesktop.Secret.Collection Locked`
  (`b false` = unlocked).

## Cameras: check the kernel first

Most "my camera misbehaves" reports have a kernel-level explanation visible
in uvcvideo's per-USB-ID quirk table, in
[`drivers/media/usb/uvc/uvc_driver.c`](https://elixir.bootlin.com/linux/latest/source/drivers/media/usb/uvc/uvc_driver.c)
in the kernel source. Checking it is a two-minute step and belongs before
any capture-code debugging:

1. Get your camera's USB identity: `irlume camera census` prints it on every
   node row (`USB 046d:085e` in the evidence), or `lsusb | grep -i cam`.
2. Search that `vid:pid` in the quirk table link above.
3. If your ID is there, the quirk name tells you what the kernel already
   knows. The common ones, as they look from userspace:

| Quirk | What you see |
|---|---|
| `PROBE_MINMAX` | probe/commit answers lie about limits: format or rate negotiation errors that make no sense against the advertised formats |
| `FIX_BANDWIDTH` | bandwidth miscounting on dual-camera hosts: the second stream fails to start while the first works |
| `FORCE_Y8` | a module that sends packed 8-bit grey inside a YUYV format: the driver lists that format as GREY at twice the width, so `irlume camera census` classifies the node as a UVC IR sensor. A camera whose YUYV frames carry real chroma is a different case; see [YUYV IR camera listed as UVC RGB](#yuyv-ir-camera-listed-as-uvc-rgb) |
| `NO_RESET_RESUME` | suspend or reset, pick one: the camera is dead after resume until replugged |
| `RESTRICT_FRAME_RATE` | advertised frame rates are not all real: delivered-rate floors fail or qualification measures less than the menu promised |
| `RESTORE_CTRLS_ON_INIT` | controls are reset on every open: IR emitter state surprises across processes |
| `INVALID_DEVICE_SOF` | bogus USB start-of-frame numbers: timestamp and pairing-skew anomalies, exactly what capture qualification keys on |
| `MJPEG_NO_EOF` | missing MJPEG end-of-frame markers: capture errors on MJPG streams only |

A quirk hit means the behavior is the kernel's documented accommodation for
your exact hardware, not an irlume bug; link the table entry in any report
about it.

**After a kernel upgrade, re-qualify.** Upstream uvcvideo is actively
changing hardware timestamping and metadata delivery (clock-interpolation
relaxation, SOF filtering fixes, and the partial-metadata-buffer fix that
reached stable in the 6.12.97 era). irlume's pairing-skew measurement and
capture qualification depend on frame timing, so after a major kernel
upgrade run `sudo irlume camera-tune` and one capture qualification, and
watch the skew in `irlume camera diagnostics --json` for drift. This has
been fleet practice since the capture-path program landed, for exactly that
reason.

## Camera role lines in the journal

irlumed records which capture node of a camera is RGB and which is IR, for
the camera's current connection. A daemon start, a replug and any kernel
event for the camera's video nodes or its USB device start a new connection,
and under the Dual face sensor policy the daemon scans the nodes again at
its next poll, every 2 seconds:

```text
irlumed: classified the capture nodes of 1 connected camera(s) that had no roles yet (ADR-0029 §1)
```

The line says a scan of the camera's nodes ran. One at the daemon's start is
normal, and so is one at a login or a switch of the active console on
desktops where that emits `change` events for the video nodes. Until the
camera has roles again (after this line, when the scan could read the nodes,
or once the TUI's Cameras page lists the cameras), automatic camera
selection finds no classified pair for an account when none of its enrolled
cameras has roles, and the face attempt is refused to the password: `no
eligible enrolled camera is connected (NoEnrolledCameraConnected)`. Where
the greeter releases a sealed keyring secret (after `irlume keyring arm`),
its refusal is journaled as `irlumed: UnsealPassword: denied for ...`. At a
greeter without one, at the lock screen and at sudo the attempt is an
`Authenticate` request, and the reason is journaled only where face
decisions are (the convenience tier, or `IRLUME_LOG=debug`). A pinned pair,
the `IRLUME_RGB_DEVICE`/`IRLUME_IR_DEVICE` pair and an enrollment without a
complete camera binding keep using the standing pair.

```text
irlumed: a camera was unclassified again, or still, within 30 s of each of 4 scans in a row (a udev change each time, or nodes that could not be read); its next scans are spaced up to 600 s apart
```

The camera was seen unclassified again, or still, within 30 seconds of each
of four scans in a row, so the daemon opens it less often: while it keeps
changing, each next scan comes at least 60, 300 and then 600 seconds after
the previous one. A camera whose nodes cannot be read follows its retries
instead (5, 30, 120 and 600 seconds); the notice then comes with its fifth
try, after which it is left alone with `irlumed: camera ... is still
unclassified after 5 tries`. Session changes in quick succession, each
within 30 seconds of the scan that served the one before, write the notice
at the fifth scan too; the scan at the daemon's start counts as the first
only when the first change comes within 30 seconds of it. The spacing ends
once the camera has not been seen unclassified for 30 seconds (its roles
held, or it was unplugged), or after 15 minutes without a scan. A camera
whose change is first seen 30 seconds or more after each scan, or that
leaves the bus for that long, is not spaced and gets no notice: the
`classified the capture nodes` line then repeats every 30 seconds or more.
The TUI's Cameras page classifies the cameras at once. `udevadm monitor
--kernel --subsystem-match=video4linux --subsystem-match=usb` shows the
events that keep changing the camera.

## YUYV IR camera listed as UVC RGB

By its formats, a camera node that offers only YUYV is an RGB camera: most
YUYV-only webcams are colour cameras. irlume lists such a node as an IR
sensor only when its USB video function says it is one
([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) §1): the function
has one streaming interface, exactly one Microsoft camera-control extension
unit `{0f3f95dc-2632-4c4e-92c9-a04782f43bc8}` that advertises the
face-authentication control (selector 0x06), and no Processing Unit colour
controls. `irlume camera census` and `irlume doctor` print the answer on
every YUYV-only camera row, as `IR by USB descriptor: ...` or
`not IR by USB descriptor: <reason>`; a v4l2loopback or other dummy node
has no USB descriptor and carries no such line.

When an IR camera still reads as `UVC RGB camera`, check the fields the rule
reads. They come from the same sysfs `descriptors` file irlume reads:

```sh
sudo lsusb -v -d <vid:pid> | grep -E 'bInCollection|baInterfaceNr|PROCESSING_UNIT|bmControls|guidExtensionCode|bNumControl'
```

| Field | What the rule needs |
|---|---|
| `bInCollection` in the VideoControl `HEADER` | `1`: one streaming interface, so the function's claim belongs to this node |
| `guidExtensionCode` `{0f3f95dc-2632-4c4e-92c9-a04782f43bc8}` | exactly one such unit on the node's VideoControl interface |
| that unit's `bNumControl` and `bmControls( 0)` | bit `0x20` of the first byte set (selector 0x06, face authentication), with no more bits set than `bNumControl` |
| `bmControls` of each `PROCESSING_UNIT` | none of hue, saturation, white balance or their automatic variants (bits `0x38cc`) |

On the ThinkPad T480 IR camera (USB 5986:1141) these read `bInCollection 1`,
the Microsoft unit 8 with `bNumControl 2` and `bmControls` `0x22 0x00`, and a
Processing Unit with `bmControls 0x00000000`. The T480's colour camera
(5986:2113) has no Microsoft unit, and its Processing Unit advertises
`0x0000157f`. A report about a camera this rule misreads should carry the
census line, the output above, and
`base64 -w0 /sys/bus/usb/devices/<device>/descriptors` (the descriptor holds
string indices, not the serial). A camera that offers MJPG beside YUYV, such
as the Chicony 04f2:b613 module some T480s carry, is outside the rule and
stays RGB.

Classification changes the listing and the IR frame size (the smallest
advertised size of at least 340x340), not what authentication accepts. A
YUYV IR burst has an exposure ceiling only when the format read from the
open camera, the session's frames and the burst's own emitter alternation
qualify (ADR-0031 §4, amendment 2026-10-13); otherwise face authentication
refuses it as "IR exposure unmeasurable". With `IRLUME_LOG=debug` irlumed
logs, for each burst, `YUYV clipping ceiling 235 for this burst` or `no YUYV
clipping ceiling for this burst:` and the reason, and a latched frame
violation once per session. A qualified burst from a camera with no
illumination records also logs `no illumination records; this burst's proven
alternation marks its bright frames active IR` (amendment 2026-10-14).
Outside a split pair under the experimental opt-in and outside an IR node
closed to the seat user, every YUYV burst logs
`no YUYV clipping ceiling for this burst: YUYV IR bursts are judged only on
a split pair under the experimental opt-in or on an access-hardened IR node`.
For a camera with no illumination records the packaged
`72-irlume-ir-nodes.rules` closes its node to the seat user at the next plug
or boot, and `irlume doctor`'s `ir-node-access` row reports the node's
current state (amendment 2026-10-17, #1069). When
no emitter control is configured, such a session logs `face authentication
holds its device-default D1 value (read only)` at open if the camera's own
control reports its alternating mode, which counts as an active emitter for
the burst judgment; without that line or a configured control, bursts log
`the emitter is not active for this stream`. An IR camera on a different USB device from the
RGB camera pairs only as an experimental split pair
([LIMITATIONS.md](../reference/LIMITATIONS.md)). `sudo irlume ir-setup --dry-run` lists,
without writing, the extension units of the IR node irlumed has selected.
When the RGB and IR cameras are two USB devices, no IR node is selected
unless the pair is pinned with `set-cameras` or `IRLUME_IR_DEVICE`, so the
dry run fails with `no camera found`. That does not mean the camera is
missing: the `lsusb -v` output above shows the same units. Avoid tools
that write to vendor extension units on these modules.

## Fingerprint reader stopped responding

The most common cause is a stale fprintd device claim, and the most common
trigger is suspend/resume: fprintd can hold the reader claimed across a sleep
cycle, after which `pam_fprintd` fails silently and the finger prompt never
appears again (upstream fprintd issues #192 and #216 track this). Symptoms and
checks:

- `irlume doctor` prints a stale-claim warning when it detects the wedge.
- `irlume fingerprint status` reports the listing failure instead of
  pretending no finger is enrolled.
- The fix is always the same: `sudo systemctl restart fprintd`, which releases
  the claim. Enrollment and verification work again immediately.

Two related traps doctor also checks for:

- **pam_faillock in the same stack as pam_fprintd** (Fedora default layout): a
  touch-sensor misread can burn all fingerprint retries in under two seconds
  and every one counts toward the account lockout. Recover with
  `faillock --user <you> --reset`.
- **pam_fprintd reachable from `sudo` plus a running SSH server:** `sudo` typed
  inside an SSH session stalls for the full fingerprint timeout (up to 30
  seconds) waiting on a reader the remote user cannot touch.

`irlume fingerprint reset` deletes every print fprintd holds for the user and
re-enrolls. Use it when fingers list fine but never verify: that is template
desync between the sensor's on-chip storage and the host database, typical
after enrolling in Windows on a dual-boot machine, reinstalling the OS, or a
BIOS "clear fingerprints".

## Per-camera cue tuning

The liveness cues carry per-camera-calibrated thresholds (set on the ASUS and
NexiGo reference hardware). A camera with a different frame rate, noise floor,
or bbox jitter can override them on the daemon unit without a rebuild:

| Variable | Cue | Default |
|---|---|---|
| `IRLUME_RGB_MOIRE_MAX` | screen-replay moiré ceiling (also listed in [SETUP.md](SETUP.md)) | 28 |
| `IRLUME_NO_ILLUM_META=1` | disable the IR illumination-metadata reader entirely, for isolating whether the metadata node itself is what a camera trips over | off |

A value that does not parse, is not finite, or sits outside the range its
setting accepts is ignored: the default above stays in force and irlumed prints
one line to the journal naming the variable and the reason. Check for that line
before concluding a tuned threshold took effect.

`IRLUME_DEBUG_IR` (any value) additionally logs the IR burst's
ambient-subtraction decisions frame by frame.

## Developer / benchmark tools

Gated behind `IRLUME_DEV=1` because they open the camera directly (bypassing
the daemon); they measure, and hold no privileged path:

| Tool | What it does |
|---|---|
| `verify` | one full auth pipeline run in the foreground (pairs well with `IRLUME_LOG=debug`) |
| `liveness` | live liveness-gate probe with cue readout |
| `selftest` | liveness self-test; `selftest align` for the aligner |
| `capture` / `calcapture` | save frames / run a calibrated capture campaign |
| `eval` / `irbench` / `genuine` | accuracy benchmarks over captured sets (see [VERIFY.md](../security/VERIFY.md)) |
| `normprobe` | embedding-norm probe (`meshprobe` is retired; it answers "unknown command" even with `IRLUME_DEV=1`) |
| `padcapture` / `padreport` | presentation-attack (spoof) capture + report (see [PAD_SELFTEST.md](../security/PAD_SELFTEST.md)) |

### Measuring capture overlap

The daemon logs per-side capture timings when tracing is on. To measure what
the concurrent RGB+IR capture saves on your hardware:

```bash
sudo irlume logs debug on
# run a few verifies (lock and unlock, or: irlume identify)
journalctl -u irlumed --since -10min > /tmp/irlume.log
scripts/timing-report.py /tmp/irlume.log
sudo irlume logs debug off
```

The report prints per-side capture times and the average overlapped cost (max
of each rgb+ir pair) against the sequential cost (sum). On the ASUS Zenbook
reference hardware the overlap cuts the capture stage from about 1.46s to
about 1.0s per verify.

### Stream failures

`EINVAL`, `EIO`, and `ENOSPC` are useful search keys, but they do not uniquely
identify the failing component. irlume uses the same error mapper for device
open, format selection, stream setup, frame dequeue, and control operations.

Check the matching kernel log line:

- `No fast enough alt setting for requested bandwidth` is returned as `EIO` by
  uvcvideo and identifies failure to find a suitable endpoint alternate
  setting.
- xHCI bandwidth-admission failures can return `ENOSPC`.
- UVC PROBE/COMMIT transfer failures are normally reported as `EIO`.
- `EINVAL` is also used for unsupported or malformed format/frame descriptors.

Do not infer camera firmware or the USB bus from the userspace errno alone;
the kernel log line decides. When the kernel names bandwidth, a lower
resolution, a lower frame rate, MJPEG, moving a camera off a shared hub, or
the uvcvideo module parameter `quirks=0x80` can change the outcome; when
`sudo irlume camera-tune` measures the daemon-owned pair under one camera
operation. It records the driver-accepted contracts, connection, delivered
rates, continuity, active-IR provenance, failures, trailing sequential control,
and signal retention. `irlume camera-mode` and `irlume doctor` query that same
daemon resolver; they do not infer active policy from `cameras.conf`.
`camera-mode` also prints the v2 resolution reason, exact requested/accepted
stream tuples, USB connection context, and any generation-scoped runtime
breaker cause. `unqualified_context_changed` means the stored measurement no
longer licenses the live tuple or connection; `unreadable` means the store
could not be trusted. Both fail closed to RGB-then-IR.

If a qualified concurrent pair later fails, irlume discards both sides, drops
both streams and camera handles, retries fresh RGB then IR once, and marks only
that process-local camera incarnation sequential. A successful explicit tune
clears the process-local breaker. When a controlled tune proves a pair cannot
sustain both streams, it stores one-at-a-time capture whatever the mechanism.

Reproducing the published accuracy/anti-spoof claims end-to-end is covered in
[VERIFY.md](../security/VERIFY.md).
