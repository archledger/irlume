# Command reference

Every irlume command on one page. `irlume help` prints the short synopsis in the terminal; this page adds flags, `sudo` requirements, and command-specific rules.

## Global conventions

- **Account scope:** Commands act on the current user by default (under `sudo`, the invoking `$SUDO_USER` is preferred over `root`). `--user U` targets another account (requires root).
- **Short flags:** `-h` = `--help`; `update -n` = `--check`; `uninstall -y` = `--yes`.
- **Exit codes & confirmations:** `irlume doctor --check` returns `1` for warnings or `2` for failures. `irlume fingerprint reset --yes` skips the reset confirmation.
- **Privileges:** Commands modifying PAM wiring, SELinux, camera config, or daemon settings require `sudo` (marked in the tables below).
- **Active local seat for camera commands:** `enroll`, `profiles add-scan`, `identify`, `auth test`, `camera diagnostics`, and the TUI framing guide / recognition test run as your normal user only from the active session on a local seat. From SSH or an inactive session, `irlumed` refuses them (run from the active local session or with `sudo`); if `logind` seat state cannot be read, only root can open cameras. Status, listing, and settings commands are unaffected.
- **TUI fallback:** `irlume tui` covers enrollment, profiles, PAM wiring, keyring, recovery, and fingerprint interactively.
- **Machine output:** Commands marked `--json` follow the versioned [Machine API](MACHINE-API.md). Integrations declare their contract with `--contract N` (omitted means `1`; unimplemented versions refuse before running).

## Setup and status

| Command | What it does |
|---|---|
| `irlume tui [--page P] [--new] [--high-contrast]` | Guided setup and live dashboard (`--page`: `overview`, `diagnostics`, `cameras`, `camera-controls`, `faces`, `wallet`, `recovery`, `fingerprint`, `login`, `settings`; `--new` skips the single-instance guard; `--high-contrast` uses bold/underlined monochrome focus styling). |
| `irlume setup` | Guided onboarding across six numbered steps: preflight (daemon readiness and camera check), face enrollment (Y/n when unenrolled, y/N to re-enroll), keyring unlock (Y/n), and explicit manual follow-up steps for recovery passphrase (`irlume recovery setup`), optional fingerprint (`irlume fingerprint`), and PAM login wiring (desktop-aware guidance; check `irlume login status` for the active trigger mode). Piped stdin applies each prompt's documented default. Exits non-zero immediately with an error if preflight fails (no summary), or exits non-zero after printing a partial-completion summary if any requested action fails. |
| `irlume status [--json]` | Health dashboard covering daemon, enrollment, keyring, preferences, and cameras (`--json` uses [Machine API](MACHINE-API.md)). |
| `irlume detect` | Script-friendly probe: exit `0` ready, `10` partial, `20` absent. |
| `irlume doctor [--check]` / `irlume doctor --json` | Full platform audit: TPM endorsement/firmware/DA-lockout/key-retirement, Secure Boot PCR 7 & 2023 certs, cameras, models, polkit app prompts, login keyring lock/provider (`ksecretd`/`kwalletd`/`gnome-keyring`/`oo7-daemon`) and Fedora 43/44 token-upgrade notice, PAM reconcile guard, `pam_faillock` tally (root-only), dm-crypt + PCR 4 sealed-storage posture, camera groups, and install hygiene. Warnings/failures print where to report problems; `--check` sets scriptable exit codes (`1` warnings, `2` failures) on the human report; `--json` uses [Machine API](MACHINE-API.md) and does not combine with `--check`. |
| `irlume deps` | Verify runtime dependencies (`onnxruntime`, models, TPM). |
| `irlume version [--json]` | Print installed version (`--version` / `-V` also work; `--json` uses [Machine API](MACHINE-API.md)). |
| `irlume auth sensor <status\|preflight [user]\|dual\|ir-only --yes>` | Inspect or set the face sensor policy. `ir-only --yes` is a root-only experimental opt-in; `dual` restores default. `preflight` is camera-free and checks prerequisites only ([EXPERIMENTAL-MODES.md](EXPERIMENTAL-MODES.md)). |
| `irlume auth consent <status\|required\|hands-free --yes>` | Privileged-prompt consent policy ([ADR-0018](../architecture/adr/0018-owner-opt-in-privileged-consent-waiver.md)): `required` (default) asks for `yes` on `sudo`/polkit; `hands-free --yes` is the root-only opt-out ([SUDO.md](../user/SUDO.md)). |
| `irlume config list [--section <all\|camera\|settings>] [--json]` | List registered `/etc/irlume/settings.conf` keys with effective values, sources, apply modes, and `IRLUME_*` overrides; queries `irlumed` first (camera-free, non-secret, non-root) and falls back to local observation (`--json` uses [Machine API](MACHINE-API.md), `config-list-json` capability; see [CONFIGURATION.md](CONFIGURATION.md#managing-settings-with-irlume-config)). |
| `irlume config get <key> [--json]` | Show detailed provenance, saved file value, built-in default, accepted values, env override, and apply mode for one registered setting (`--json` uses [Machine API](MACHINE-API.md), `config-get-json` capability; see [CONFIGURATION.md](CONFIGURATION.md#managing-settings-with-irlume-config)). |
| `sudo irlume config set <key> <value> [--yes]` | Validate, canonicalize, and atomically write one registered setting to `/etc/irlume/settings.conf`. Requires `--yes` for security-impacting changes, shares `auth sensor` safety gates for `face_sensor_policy`, refuses declarative NixOS/read-only symlinks, and warns on active env overrides or required daemon restarts. |
| `sudo irlume config reset [<key> \| --section <camera\|settings> \| --all] [--yes]` | Atomically remove saved setting line(s) from `/etc/irlume/settings.conf` to restore built-in defaults while preserving `#` comments and unrelated keys (`split_camera_pairs`, `pad_vit`, `pad_ir`). Requires `--yes` for hardening keys and bulk `--section` / `--all` resets. |
| `irlume auth backend status` | Passive check of configured backend, active engine confirmation, and system LiteRT tier without starting `irlumed` or taking package locks (see [Inference backend](#inference-backend)). |
| `sudo irlume auth backend preflight litert` | Check capable base package, units, and LiteRT payload on admitted systems (Debian 12 + LightDM, or Arch + Plasma Login / LightDM). Read-only: no cameras, selector writes, or unit changes. |
| `sudo irlume auth backend set litert --yes` | Select LiteRT machine-wide after preflight. Verify password sign-in and admin recovery first; existing Hybrid enrollments stay stored but cannot authenticate under LiteRT. |
| `sudo irlume auth backend set hybrid --yes` | Restore the default Hybrid backend (ONNX Runtime + TFLite) by removing the selector, even if LiteRT cannot start. Keeps enrollments for both backends. Needs a proven stop, identifiable `/etc/os-release`, and on pacman hosts a trusted `/etc/pacman.conf` (root-owned, no `Include` in `[options]`) + `pacman-conf`, without needing a LiteRT payload or receipt. |

### Inference backend

LiteRT commands require the matching capable base package for an admitted system and the optional payload; they do not make the payload publicly available ([LITERT_OPT_IN_QUALIFICATION.md](../security/LITERT_OPT_IN_QUALIFICATION.md)). [TUI Preferences](TUI.md#inference-backend) shows the same passive status and runs the matching CLI's `auth backend set <target> --yes` after administrator confirmation.

Operational rules:

- **Version match & recovery:** Use the CLI version matching `irlumed` (on an older daemon, missing or mismatched replies do not confirm the active backend; engine readiness is not authentication qualification). If the TUI cannot read or switch backends, run `irlume auth backend status` and use the explicit CLI command. `set hybrid --yes` works even when LiteRT is unresponsive. Use password sign-in while the engine is unconfirmed or until enrolled under the active backend.
- **Units & durability:** Backend switches never alter PAM or unit enablement; stopped, disabled, or masked units stay stopped. If selector removal cannot verify an automatic restart, the command reports the reason and current unit observations; inspect/start units manually. A saved selection without a verified ready reply is not a confirmation of face sign-in. If durability is uncertain, the command reports what it read back (or that readback failed) without retrying or starting units.
- **Package locks:** If a switch or preflight fails to release the package manager lock it acquired, it reports whether the operation completed, prints the recovery line last, and exits `1` (even when the switch itself succeeded).
- **LightDM private PAM view:** Preflight verifies a running LightDM has mounted the prepared private PAM view and its source directories. Updating disk files does not update a running LightDM (save work before restarting LightDM, since restarting ends active sessions). Switching back to Hybrid skips this check.

`auth backend status` reports the LiteRT tier decided from distro family, systemd major version, and display manager (non-root):

| Tier output | Meaning |
|---|---|
| `Tier: admitted, not yet live-qualified on this system` | Performed admission checks passed; stays admitted if any root-only checks were skipped (`Not checked here (needs root): <check> (<file>)`). Run preflight as root to verify skipped checks. |
| `Tier: qualified` | Record under `/usr/share/irlume/` matches row, daemon, receipt/payload checksums, and PAM stack with zero skipped checks. LightDM rows use a private PAM view and stay admitted until its digest is specified. |
| `Tier: not admitted on this system (<property>: <detail>)` | Admission refused and names the mismatch (including unreadable `/etc/os-release`). |
| `Tier: unconfirmed (the system manager is busy: <property>: <detail>)` | Systemd had a queued job or timed out; re-run `status`. |

Distros outside the table print no tier. The tier is a label: selection still requires preflight. Status does not check package-manager locks (preflight takes the lock and refuses as busy if held) and does not require service and socket to run simultaneously (`Active` reports restarting/failed state).

### Doctor TPM transport

The root-only `tpm-endorsement` check in `irlume doctor` and `doctor --json` classifies the TPM answering on `irlumed`'s transport as `hardware`, `software`, or `unknown`. `hardware` requires both a passing [ADR-0036 endorsement check](../architecture/adr/0036-tpm-endorsement-evidence-offline.md) and usable TPM properties (a device node can point to a software TPM, and self-reported properties alone do not prove hardware). `irlumed` logs the classification alongside the endorsement result when it runs the check.

For a recognized software TPM, `doctor` warns in the check detail without changing the endorsement verdict or `--check` exit status: unencrypted software-TPM state on the same disk gives no offline-disk protection, and software PCRs do not prove measured boot. Older daemons, unreadable properties, or inconclusive evidence leave classification `unknown`. The check never alters authentication or sealing.

## Enrollment and profiles

| Command | What it does |
|---|---|
| `irlume enroll [--name N] [--scans K] [--reset] [--add-camera] [--camera-choice JSON] [--split-camera-choice JSON]` | Capture a face profile. `--reset` replaces profiles and camera binding after capture succeeds (keeping template key and recovery setup). `--add-camera` ([ADR-0024](../architecture/adr/0024-multi-camera-enrollment.md)) enrolls a secondary camera group in its own store (measuring unmeasured ordinary pairs first). `--camera-choice` / `--split-camera-choice` ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md)) pick a guarded pair for this call without changing `cameras.conf`. |
| `irlume enroll --improve [--profile P] [--scans K] [--refresh]` | Show current pose and lighting bucket coverage and suggested next conditions, then add scans (default `5`) to existing profile `P` (auto-selected when only one profile exists). With `--refresh` ([ADR-0005](../architecture/adr/0005-enroll-merge-protocol.md) amendment 2026-12-19), a full primary profile replaces oldest eligible scans within a decaying generational budget while permanently keeping the first `10` baseline scans (primary profile only; `--refresh` requires `--improve`). Cannot combine with `--reset`, `--add-camera`, `--name`, `--camera-choice`, or `--split-camera-choice`. |
| `irlume profiles` (or `profiles list [--json]`) | List profiles and scans (`--json` uses [Machine API](MACHINE-API.md)). |
| `irlume profiles add-scan --profile P [--scans N] [--refresh]` | Add scans to profile `P` for new lighting/angles or a newly loaded recognizer (existing scans from other models stay preserved). `--refresh` opts into decaying generational replacement on a full primary profile while preserving the first `10` baseline scans (refused on secondary profiles). |
| `irlume profiles remove-camera --group ID` | Delete one secondary camera group (find `ID` in `profiles list`); primary and other groups stay intact. |
| `irlume profiles rename --profile P [--scan S] --name N` | Rename a profile, or one scan inside it. |
| `irlume profiles delete --profile P [--scan S]` | Delete a profile, or one scan inside it. |
| `irlume profiles delete --all` | Remove this account's face data from both backend stores. |
| `irlume profiles forget-model <model>` | Remove one recognizer's scans and calibrations (`shipped` or `embed:<sha256>` from `profiles list`, [ADR-0015](../architecture/adr/0015-remove-thirdparty-model-lane.md)); empties delete the profile. |
| `irlume profiles eyes-open off` | One-release migration command clearing a stored legacy eyes-open blocker (cannot be enabled). |
| `irlume identify` | RGB recognition test, including on IR-only systems. Checks all users as root, otherwise only your account. Capture has a 15-second budget with five seconds for each stream to start. |

Refreshing scans rewrites the primary enrollment. Secondary camera groups
bound to the previous enrollment become inactive. Run `irlume profiles list`
to find their IDs. Before adding any camera, remove **all inactive groups**
with `irlume profiles remove-camera --group ID` for each one. Then re-add
the cameras you use ([ADR-0024, section 1.1](../architecture/adr/0024-multi-camera-enrollment.md),
[ADR-0028, decision 3](../architecture/adr/0028-ir-only-secondary-cameras.md)).

**After a refresh, use a daemon that supports `--refresh` for all enrollment
edits.** If you roll back, keep the enrollment read-only until you upgrade
again. Even a rename by an older daemon drops the refresh history and last
issued scan number for the whole enrollment. If that happened, the next
refresh starts at the first round's limit. Dismiss pending confirmations
and review your scans before requesting another replacement.

The first replacement starts a new sequence of automatic names (`Face Scan R1`,
`Face Scan R2`, and so on) across profiles and recognizers. The daemon skips
names already in use. To select a profile or scan whose
name starts with `--`, use `--profile=NAME` or `--scan=NAME`.

On a standard installation with no activation receipt, profile edits use the stock route once the client confirms no backend selector exists (if the config directory is unreadable, it skips the stock route). A capable base requires a trusted selector path, and an explicit selection requires a matching profile listing generation.

Coverage lines printed by `irlume enroll`, `irlume enroll --improve`, `irlume profiles list`, and `irlume profiles add-scan` append `| pose spread yaw N/6 [b0,b1,b2,b3,b4,b5] pitch N/6 [b0,b1,b2,b3,b4,b5]` when six-bin pose histograms are available (`yaw` ordered user-frame far-left through far-right; `pitch` ordered high/up through low/down around profile neutral). Both arrays are uncalibrated heuristic 2D landmark-ratio spreads across the frontal enrollment envelope rather than degree-calibrated Euler angles, and each histogram (or the whole `pose spread` suffix) is omitted when no valid samples exist or when an older daemon does not report the fields.

## Keyring, TPM, and recovery

| Command | What it does |
|---|---|
| `irlume keyring <arm\|status\|forget> [--force]` | TPM-seal the desktop-appropriate secret (login password, KDE wallet key, or random GNOME keyring token; `status` names which). `arm` refuses a GNOME token before sealing when login PAM lacks an irlume session line or autologin is active; `forget` erases password/KDE seals and refuses GNOME tokens even with `--force`. On Fedora 43/44, `arm` and `status` warn token holders to postpone upgrading to Fedora 45. On NixOS, only login-password sealing is allowed ([KEYRING.md](../user/KEYRING.md), [NIXOS.md](../user/NIXOS.md)). |
| `irlume reseal` | Re-bind a password or KDE wallet-key seal to current PCRs after firmware/kernel updates (prompts for password; safe to re-run). On GNOME token arms, reports that the token self-rebinds on the next password login and does nothing. On NixOS, re-binds login passwords only ([NIXOS.md](../user/NIXOS.md)). |
| `irlume recovery <status\|setup\|restore\|forget>` | Manage the 12+ character recovery passphrase wrapping the TPM template key. |
| `irlume retry <status\|reset> [--user U]` | Inspect or clear the face-attempt failure budget and cooldown (and reset-password budget). Root can pass `--user`. Does not touch OS `pam_faillock` (see [RETRY-ACCOUNTING.md](RETRY-ACCOUNTING.md)). |
| `irlume diag` | Separate keyring-credential and face-template-key seal/PCR-drift diagnostics; run with `sudo` for full detail. |

## System integration

| Command | Sudo | What it does |
|---|---|---|
| `irlume login status [--json]` | no | Show detected login manager, SELinux module state, and PAM wiring/trigger status for every known surface (unreadable or non-UTF-8 files are reported explicitly; works on NixOS to report module-managed status). `--json` uses [Machine API](MACHINE-API.md). |
| `irlume login <enable\|disable> [--with-sudo] [--with-polkit] [--force] [--adjust-jumps]` | no (sudo if PAM files are unreadable) | Dry-run preview of greeter and lock-screen PAM changes (`--with-sudo` adds `sudo`, `--with-polkit` adds `polkit-1`; see [APP-INTEGRATION.md](../user/APP-INTEGRATION.md)); writes nothing and takes no PAM lock. Lists admin-edited vendor copies that `--force` would rebuild, previews `--adjust-jumps` numeric-jump recalculations, and keeps face/fingerprint off LightDM while XDMCP/VNC is active (leaving only the keyring hand-off). Refuses on NixOS (exit `1`; see [NIXOS.md](../user/NIXOS.md)). |
| `sudo irlume login <enable\|disable> --apply [--with-sudo] [--with-polkit] [--force] [--adjust-jumps]` | yes | Apply PAM wiring or removal under the PAM lock (`--force` rebuilds admin-edited vendor copies with `<file>.pre-irlume` backups, refusing if a differing `.pre-irlume` exists, or bypasses the GNOME token disable guard; `--adjust-jumps` safely recalculates custom bracketed PAM jumps). Exits `1` if requested opt-in services cannot wire or if a file is kept due to unsupported PAM syntax or unsafe jumps. Refuses on NixOS (exit `1`; see [PAM-WIRING.md](PAM-WIRING.md), [NIXOS.md](../user/NIXOS.md)). |
| `sudo irlume login reconcile` | yes | Apply PAM maintenance immediately (no `--apply` flag; not a dry run) under the PAM lock, as invoked by `irlume-reconcile.service`: removes blocked LightDM remote-seat auth lines first, then adopts or reapplies recorded wiring and maintains vendor overrides after distro PAM updates. On NixOS, prints a notice and exits `0` without changing PAM ([PAM-WIRING.md](PAM-WIRING.md#reconcile-units), [NIXOS.md](../user/NIXOS.md)). |
| `irlume logs [-f] [--since T]` | sometimes | Unified face-auth journal view (daemon, PAM, keyring); `-f` follows live, `--since "10 min ago"` widens the window. |
| `irlume support-report [--output FILE.txt] [--since 10m] [--probe] [--json]` | only for `--probe` | Write a mode-`0600`, no-replace, share-safe diagnostic report (read-only by default; `--probe` performs one bounded capture). Prints the path (`~/...` inside home when non-root) and reporting instructions. `--json` (accepting `--since DURATION` or `--since=DURATION`, and `--contract 1`) emits the same object to stdout (`support-report-json` capability; redirect to a new file under `umask 077` if saving; cannot combine with `--output` or `--probe`). |
| `sudo irlume trace [record] [--duration 60s] [--output FILE.jsonl]` | yes | Record one root-authorized, non-persistent typed diagnostic stream at schema 9 (default `60s`; cap `5m`, 50,000 events, 16 MiB; one subscriber; no frames, embeddings, credentials, identities, or raw emitter payloads; publishes final file only on clean terminal record). Requires a matching daemon (`v0.21.0` daemons accept at most schema 8 and refuse schema 9 without retrying; see [TRACING.md](TRACING.md#trace-schema-versions-1-through-9)). |
| `irlume trace summary FILE.jsonl [--output FILE.txt]` | no | Validate a complete trace offline (schemas 1 through 9) and render a structurally share-safe per-operation summary: capture schedule, stream contracts, rate establishment (including parked startup buffers), segmented delivered rates and drops, per-stage timings (including ADR-0048 Face-AE ROI settle), emitter outcomes, IR Face-AE ROI outcomes, speculative identity outcomes, detection counts, refusal categories, and fixed categorical IR washout prose, with zero decision scores, thresholds, metric names, verdicts, or raw operation IDs. |
| `irlume trace explain FILE.jsonl [--output FILE.txt]` | no | Validate a complete trace offline (schemas 1 through 9) and render its full privileged per-operation timeline (contains exact liveness and match scores; inspect locally and do not paste publicly). Malformed, oversized, sequence-gapped, or truncated traces are refused. |
| `irlume trace analyze FILE.jsonl [--output FILE.txt]` | no | Validate a complete trace offline (requires schema 5 or newer) and render per-operation timing envelopes: stage interval union (nested stages never double-count), span, named residual gaps, sequential-capture envelope, and `Finalization` stage pairing (`#856`). |
| `irlume logs debug [status]` | no (sudo if drop-in unreadable) | Read-only check reporting both the managed debug drop-in and the running daemon's effective `IRLUME_LOG=debug` state. |
| `irlume logs debug <on\|off>` | yes | Legacy persistent journal tracing (restarts an active daemon). Prefer bounded `irlume trace` so `irlumed` is not restarted and debug logging cannot stay enabled; after `off`, verify with `irlume logs debug status`. |
| `irlume fingerprint <status\|add\|verify\|reset\|enable\|disable> [--fingerprint-only]` | for wiring | `fprintd` companion: `enable` allows face OR fingerprint; `--fingerprint-only` stands face down. |
| `irlume bitwarden <status\|setup> [--apply]` | for setup | Install Bitwarden's biometric-unlock polkit action (flavor-aware for Flatpak/native/snap/ostree; see [APP-INTEGRATION.md](../user/APP-INTEGRATION.md)). |
| `irlume selinux <status\|load>` | for load | Load the Fedora SELinux policy module for login greeters. |
| `sudo irlume biopolicy <on\|off\|status>` | for on/off | Opt-in operation-class enforcement for IR verification (off by default). Independently, RGB-only cameras stay restricted to live-session screen unlock ([PLATFORMS.md](../user/PLATFORMS.md#v0140-behavior-and-support-boundaries)). |
| `irlume ir-setup [--dry-run]` | yes | Configure an IR emitter (rarely needed; writes to the camera, read [CONFIGURATION.md](CONFIGURATION.md#ir-emitter-configuration) first). `--dry-run` lists extension units without writing. |
| `irlume set-cameras <rgb> <ir>` | yes | Persist an explicit RGB+IR pair (for example `/dev/video0 /dev/video2`); the TUI camera picker runs this. |
| `irlume camera-tune [--rounds N] [--emit-record FILE \| --verify-record FILE]` | yes | Qualify the daemon's exact RGB+IR pair, stream contracts, USB link, delivered rates, continuity, illumination provenance, and concurrent signal retention; clears generation-scoped runtime degradation on success. `--emit-record` writes share-safe measurement evidence ([ADR-0023](../architecture/adr/0023-camera-profile-layer.md)); `--verify-record` checks a record against the machine (mutually exclusive). |
| `irlume camera-mode` | no | Query the daemon's active capture schedule (`qualified_concurrent`, `measured_sequential` + reason, no authority, changed/unreadable context, env override, or runtime degradation) and exact v2 stream/USB context. RGB-only hosts report `no_ir_pair` without opening IR; never reads legacy `capture_mode.*` keys or opens cameras directly. |
| `irlume camera census [--json]` | no | Classify all camera-like nodes (UVC RGB/IR pairs, metadata-only, Y8-only, dummies, MIPI/IPU pipelines, unreadable nodes, driverless USB cameras) with classification evidence (`#575`). `--json` is used in hardware reports. |
| `irlume camera diagnostics [--concurrent] [--rgb-format <auto\|yuyv\|nv12\|mjpg>] [--compare-formats] [--json]` | no | Delivered-rate, negotiated format/geometry, skew, and MS-XU illumination diagnostics for the configured pair (human summary by default, or Contract 1 JSON with `--json`). `--concurrent` streams RGB and IR simultaneously under one paired Diagnostics lease (refused on RGB-only or ADR-0032 split pairs); `--rgb-format` tests one explicit advertised decodable RGB format; `--compare-formats` measures every advertised decodable RGB format (`YUYV`, `NV12`, `MJPG`) in order without altering saved ADR-0007 qualifications or ADR-0021 amortization caches. Under-rate streams return a measured `fail` object ([MACHINE-API.md](MACHINE-API.md)). |
| `irlume models list --json` | no | Surviving machine model listing ([ADR-0015](../architecture/adr/0015-remove-thirdparty-model-lane.md)); other `models` subcommands print a removal notice. Check installed weights with `irlume doctor`. |
| `irlume update [--check]` | for install | Update via the detected install channel (Copr/PPA runs directly; `.deb`/AUR/source prints steps); nightly lanes ([ADR-0037](../architecture/adr/0037-nightly-channel.md)) stay on nightly and show how to return to releases. `--check` reports only. |
| `irlume uninstall [--keep-data] [--yes]` | yes | Unwire PAM first (lockout-safe order), stop daemon, remove socket/units/timer/AppArmor profile/per-user XDG state, wipe data unless `--keep-data`, evict eligible TPM SRK and DA-exempt keys via `irlumed`'s `IRLUME_TCTI` and `IRLUME_SRK_HANDLE` (reporting any remaining persisted original, DA-exempt, or superseded keys with handle, TPM name, and manual `tpm2_evictcontrol` commands, including `-T` when an explicit `IRLUME_TCTI` transport is set, [ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md)), note any Bitwarden polkit file, and remove the package ([UNINSTALL-RECOVERY.md](UNINSTALL-RECOVERY.md)). |

### Notes on PAM recipes, traces, and `camera-tune` records

`camera-tune` allows 60 seconds including queue time, with five seconds for each
stream to start. The daemon checks for cancellation between driver calls and
before publishing a measurement. Closing the client requests cancellation.
Driver calls and cleanup can still take longer. If the camera light stays on,
disconnect the camera and see [Troubleshooting](../user/DEBUGGING.md).

- **PAM recipe record errors:** If `login enable`, `login disable`, or `login reconcile` cannot update the PAM recipe record during `--apply`, it exits `1` while leaving already-applied PAM edits intact; shared-stack LiteRT admission may refuse until the recipe record is repaired.
- **`trace summary` share-safety and drop behavior:** Omits all `Decision` scores, thresholds, metric names, verdicts, and raw `OperationId` values (emitting only fixed categorical `ir-washout:` prose). Rejects traces whose timestamps move backward within an operation (exit `1`). When backpressure dropped events before recording (`EventsDropped > 0`), it still exits `0` to show observed schedule, contracts, rate establishment, and refusals, while omitting computed timing envelopes and negative IR washout claims (`inconclusive (events dropped before recording)` unless above-limit saturation was affirmatively observed).
- **`trace explain` washout summaries:** Compares recorded IR face-region clipping fractions against their recorded limits for usable comparisons only (a recorded zero does not prove the region was sampled, and rate/illumination metadata alone are insufficient). Omitted when an operation ID spans classes or has post-completion records (timeline stays unchanged); never identifies a light source or tests exposure response. Under `--output`, if the annotated output exceeds 16 MiB, summaries are dropped and the timeline is saved if it fits; if the timeline itself exceeds 16 MiB, no file is written.
- **`trace analyze` schedule availability:** Reports `sequential_union_us=unavailable` when a generic RGB/IR capture segment lacks schedule/fallback evidence (later attempts never classify earlier captures); operations that never reach capture keep a zero sequential envelope (`#1150`).
- **Trace lifetime & private artifact rules:** Diagnostic outputs (`support-report`, `trace`, `camera-tune --emit-record`) must be creator-owned regular mode-`0600` files in a private local directory; known network filesystems (NFS, SMB/CIFS) are refused before writing (`support-report --json` writes to stdout and is unaffected; [ADR-0008](../architecture/adr/0008-privacy-bounded-diagnostics.md), amendment 2026-10-20). `--duration` bounds new observations on the daemon clock (the daemon admits one collecting trace and can drain an expired one while its replacement collects); previously admitted records and terminal controls share a 15-second server-side delivery budget after expiry, and timeouts leave a recoverable partial file rather than a final file.
- **`camera-tune --verify-record` & `--emit-record`:**
  - `--verify-record` compares reference and fresh records per capture arm and role, validating the reference once before tuning (missing, malformed, or inconsistent reference exits `2` without tuning; invalid fresh evidence after tuning exits `1` without rolling back saved qualification or retrying). Drift reports keep stored refusals as `false` (including refusals from additional producer checks); claimed success is `true` only with an empty failure list and passing policy evaluation (otherwise `inconsistent`, never certifying or qualifying hardware). Missing max inter-frame gap prints `n/a`; observed zero prints `0`.
  - Fresh verification output uses a private directory under `/var/lib/irlume` (caller-owned, ancestors owned by root or caller and not writable by others; daemon writes a mode-`0600` file and cleans up empty dirs on normal completion, retaining unexpected contents with an error; forced termination can leave the directory behind; custom `IRLUME_STATE_DIR` must resolve identically in both namespaces; `/tmp` and `/var/tmp` are refused because the packaged daemon uses private temp dirs).
  - `--emit-record` resolves relative paths from the caller's working directory, requires an existing parent and absent final filename, and cannot combine with `--verify-record`. Reference and fresh JSON inputs are capped at 16 MiB.
  - The daemon stages evidence in a private `.partial` file and publishes it without replacing an existing file. A permission or sync failure can leave the partial behind. In that case `--verify-record` reports the retained directory for inspection. A published evidence file can remain even if the separate capture qualification fails to save.

## Split camera authorizations

`irlume split --help` prints full syntax without contacting `irlumed`. These commands manage the authorization store in [ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md); they do not enable split-pair enrollment or authentication on their own.

### Experimental opt-in

Split enrollment and authentication stay disabled until the machine owner opts in ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md), amendment 2026-10-13):

```sh
irlume split experimental                  # saved and running state
sudo irlume split experimental on --yes    # save split_camera_pairs=experimental
sudo irlume split experimental off         # save split_camera_pairs=off
sudo systemctl restart irlumed             # irlumed reads the setting at startup
```

- Without `--yes`, `on` prints the warning and changes nothing; malformed or unreadable `split_camera_pairs` stays disabled and is never overwritten.
- While opted in, an authorized, selected split pair can enroll (`irlume enroll --split-camera-choice`) and authenticate sequentially on an IR identity match. YUYV-only IR cameras (such as ThinkPad T480) release credentials only on bursts earning a clipping ceiling ([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) §4); packaged `72-irlume-ir-nodes.rules` hardens those IR nodes on next plug/boot (`irlume doctor` `ir-node-access`).
- Both sides must report `removable: fixed` unless `allow_external_split_cameras=1` is set in `/etc/irlume/settings.conf` (otherwise fails with `split camera pairs use built-in cameras; this choice has an external side (allow_external_split_cameras=1 allows it)`); `forbid_external_cameras=1` still blocks every external camera.

### Two different refusals

Ordinary-only entry points and split-capable authentication emit distinct refusals before opening any camera and never fall back to another camera:

1. **Ordinary-path refusal:**
   ```text
   policy: this request uses the ordinary camera path, which never opens a split camera pair; explicit split enrollment uses `irlume enroll --split-camera-choice`
   ```
   - Applies with a saved split selection and no explicit ordinary override to `enroll` (without `--split-camera-choice`), `profiles add-scan`, `identify`, positioning, and the support probe, and to dual-sensor auth with a proven ordinary override whose primary is split-bound.
   - Setting both `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` or passing an explicit ordinary enrollment choice can select a unique Current ordinary pair instead (subject to external-camera policy; invalid/unreadable saved selections refuse first; non-unique ordinary overrides report `ordinary camera override is not a unique Current ordinary pair`).
   - Experimental IR-only auth keeps its own exceptions: ordinary overrides use target readiness/binding checks (`BindingMismatch` for split-bound primaries), while admitted split choices refuse with `split camera IR-only authentication is not supported; use your password` ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md) D9). Without a saved selected split, `profiles add-scan` carries no split-primary binding gate.
   - Note that the trailing clause names the split-enrollment entry point, not a remedy for `identify`, `profiles add-scan`, or positioning (which have no split counterpart yet) or for `irlume split` store commands.

2. **Activation refusal:**
   ```text
   policy: split enrollment and authentication are not enabled
   ```
   - Applies to `enroll --split-camera-choice`, `enroll --add-camera --split-camera-choice`, automatic or saved-pin authentication against split input, declared split entries, retained-pin gates, and withdrawn admission whenever the owner has not opted in (see [Experimental opt-in](#experimental-opt-in)). `irlume split` commands are unaffected.

### Split commands and JSON guard format

| Command | Sudo | What it does |
|---|---|---|
| `irlume split list` | for full facts | List saved authorizations and role-classified candidate sides (including when empty). Root listings include canonical `key` for `select`/`remove`; non-root listings omit keys and raw paths/identities. |
| `irlume split status` | yes | Report store state, record count, generation, and selection resolution (digest failures still name their generation). |
| `irlume split setup` | yes | Guided interactive authorization over the live `SplitMutationGuard` RPC: displays standalone RGB + IR candidate pairs and the exact guard, requires explicit terminal confirmation, and submits one authorization request without silently refreshing stale guards (refuses non-TTY, zero candidates, and already-configured pairs). |
| `irlume split add --guard JSON --rgb JSON --ir JSON` | yes | Add or replace an authorization using exact displayed publication and per-side guards. |
| `irlume split remove 'PAIRKEY'` | yes | Remove an authorization even when its cameras are disconnected. |
| `irlume split select 'PAIRKEY' --guard JSON` | yes | Select an authorized pair after verifying displayed incarnations and facts. |
| `irlume split select --clear --guard JSON` | yes | Clear the selection using the displayed guard. |
| `irlume split experimental [status]` | for saved value | Show saved `split_camera_pairs` and the running daemon's latched state. |
| `irlume split experimental on --yes` | yes | Save `split_camera_pairs=experimental` (applies after `systemctl restart irlumed`). |
| `irlume split experimental off` | yes | Save `split_camera_pairs=off` (applies after daemon restart). |

For interactive authorization, run `sudo irlume split setup` in a terminal to review live standalone RGB and IR candidates and confirm the exact guard before submitting one authorization request. For scripted or manual authorization, start with `sudo irlume split list` (1 MiB bounded reply envelope covering the 64 KiB generation store). Copy the exact `guard` values from `candidates` into `--guard`, and each side's `facts.Root` object into `--rgb` / `--ir`:

```json
{"supervisor_id":"<displayed supervisor>","revision":7,"rgb":{"instance_id":"<displayed RGB instance>","generation":1,"endpoint":"/dev/video0"},"ir":{"instance_id":"<displayed IR instance>","generation":2,"endpoint":"/dev/video1"}}
```

```json
{"identity":"5986:2113:serial,with,commas","path":"/dev/video0","controller":"0000:00:14.0","domain":"usb2","ports":[8]}
```

Use live listing values (not the examples), shell-quote JSON and pair keys (JSON preserves commas, quotes, and Unicode in serials; both `--name VALUE` and `--name=VALUE` work), and if a stale guard refuses, obtain a fresh listing and confirm again rather than silently refreshing a previously confirmed guard. `irlume split` refuses on older daemons, never substitutes `set-cameras`, and rejects `--json` / `--contract` before sending a request.

## TUI access

Open **Irlume** from your application menu or run `irlume tui` (starts as your normal account in your desktop terminal; admin prompts attach per action). Key shortcuts: **Ctrl+K** opens the Command Palette across all settings, **Camera Controls**, and screens, **F2** searches additional CLI tasks with option preview, **F3** switches sections, **F4** opens Current observations (source age/availability), **F6** focuses page actions, and **Shift+L** opens session history.

Enrollment shows one instruction, a no-video [framing guide](TUI.md#enrollment-framing-guide) (kept visible through results when terminal space allows, plus a text-only fallback), and the accepted scan count. See [TUI.md](TUI.md) for the full screen-by-screen workflow and multi-person profiles.

## Developer and benchmark tools

Hidden unless `IRLUME_DEV=1` is set because most open cameras directly and bypass `irlumed` (`backendcapture` reads systemd only and opens no camera). Not needed for normal use:

`capture`, `eval`, `irbench`, `genuine`, `calcapture`, `normprobe`, `liveness`, `selftest align`, `padcapture`, `padreport`, `verify`, `enrolldev`, `suncal`, `backendcapture`

- **`backendcapture --label TEXT --output FILE.json`:** Read-only, non-root fixture recorder needing both `irlumed.socket` and `irlumed.service` running. Reads unit properties via `busctl`, package manager architecture (and pacman `DBPath`), unit/daemon paths, and the kernel socket table without starting/stopping units or taking locks, writing a new mode-`0644` file (existing path refused). Filters ignored env entries, fails on disallowed env keys, non-stock unit/drop-in/command/condition/assert settings, non-empty restricted service properties (`User`, `Group`, `WorkingDirectory`, `RootDirectory`, `RootImage`, env files, passed/unset vars, binds, path lists, runtime/state/cache/logs dirs), or missing pacman `DBPath`; other stderr becomes `<stderr not recorded>`.
- **`padcapture` / `padreport`:** ISO/IEC 30107-3 presentation-attack self-test tools ([PAD_SELFTEST.md](../security/PAD_SELFTEST.md)).
- **`suncal`:** Outdoor/sunlight calibration analyzer reading full-scale 8-bit binary P5 PGM bursts with matching positive dimensions (malformed/truncated/mismatched bursts are skipped; raster-leading whitespace is pixel data; trailing bytes after the raster are ignored).
- **Not dev-gated:** `irlume selftest liveness` (runs through `irlumed`; available in TUI under Diagnostics -> Test Infrared Camera) and `irlume detect`.

## Where to go next

- First-time setup, step by step: [SETUP.md](../user/SETUP.md)
- Versioned JSON for desktop integrations: [MACHINE-API.md](MACHINE-API.md)
- Reading scores, gate reasons, and PAM decisions: [TRACING.md](TRACING.md) (symptom fixes: [DEBUGGING.md](../user/DEBUGGING.md))
- NixOS module instead of imperative wiring: [NIXOS.md](../user/NIXOS.md)

## Terminal help

This section uses the same synopsis as `irlume help`. The sections above cover
command-specific details that do not fit in terminal help.

<!-- cli-help:start -->
<!-- parser option inventory sha256: 9c5ab2916c128eff95ffe411d0bb5e8042272fdf889d122af69f82361601e429 -->

```text
irlume - local face authentication

USAGE: irlume <command> [options]   (default user = $SUDO_USER under sudo, else $USER; override with --user U)

SETUP & STATUS
  tui [--user U] [--page P] [--new] [--high-contrast]
                        guided setup + live dashboard (enroll & configure here);
                        --page starts on a named screen (overview, diagnostics,
                        cameras, camera-controls, faces, wallet, recovery,
                        fingerprint, login, settings); --new skips the
                        single-instance guard; --high-contrast uses
                        bold/underline without hue
  setup                 scripted onboarding (enroll, keyring, recovery, wiring)
  status                health dashboard (daemon, enrollment, keyring, cameras)
  detect                script probe; exit 0=ready / 10=partial / 20=absent
  doctor [--check]      platform / TPM / Secure Boot / camera / model checks
                        (--check exits 1 on warnings, 2 on failures)
  support-report [--output FILE.txt] [--since 10m] [--probe]
                        create a private 0600 report; default is read-only and
                        camera-free, while --probe is explicit and root-only
                        (--json writes to stdout; --output is for text reports)
  trace [record] [--duration 60s] [--output FILE.jsonl]
  trace summary FILE.jsonl [--output FILE.txt]
                        share-safe offline summary (no scores, verdicts, or IDs)
  trace explain FILE.jsonl [--output FILE.txt]
  trace analyze FILE.jsonl [--output FILE.txt]
  deps                  verify runtime dependencies (onnxruntime, models, TPM)
  split <list|status|setup|add|remove|select|experimental>
                        split camera authorizations and experimental opt-in
                        (`setup` is guided and interactive; `split --help`
                        gives JSON guard/side syntax). Changes and full
                        status require root.

ENROLLMENT & AUTH
  enroll [--name N] [--scans K] [--reset] [--add-camera]
         [--camera-choice JSON] [--split-camera-choice JSON]
                        capture a face profile (or a second camera group:
                        ADR-0024); a choice flag names a guarded ordinary
                        or authorized split pair for this operation only
                        (split requires split_camera_pairs=experimental)
  enroll --improve [--profile P] [--scans K] [--refresh]
                        add coverage scans to an existing profile (default 5;
                        --refresh replaces oldest eligible scans on a full
                        primary profile while keeping the 10-scan baseline)
  profiles [list|add-scan|remove-camera|rename|delete|forget-model|eyes-open off]   manage profiles
                        (one-release migration only: clears the retired gate;
                        it cannot be turned on, see issue #386)
  profiles delete --all [--user U]            remove both face enrollment stores for one account
  profiles add-scan --profile P [--scans N] [--refresh]
                        add scans to P (--refresh replaces oldest eligible scans
                        on a full primary profile while keeping the 10-scan baseline)
  identify              1:N "who is this?" (all users as root; else scoped to you)
KEYRING / TPM
  keyring <arm|status|forget>     TPM-sealed secret so a login opens your wallet
                        (GNOME token disarm is unavailable; --force does not erase tokens)
  reseal                re-bind a password or KDE wallet-key seal to current
                        PCRs (after a firmware/kernel update; prompts for
                        password); GNOME tokens self-rebind on password login
  recovery <status|setup|restore|forget>   recovery passphrase + encryption
  retry <status|reset> [--user U]         inspect/reset face retry state
                        reset verifies your local password; root is an admin override
  diag                  TPM seal + PCR-drift diagnostics (run with sudo for detail)

SYSTEM INTEGRATION
  login <status|enable|disable|reconcile> [--with-sudo] [--with-polkit] [--apply] [--force]
        [--adjust-jumps]
                        PAM wiring: greeters, lock screen, sudo, and app prompts
                        (--with-polkit lets your face approve Bitwarden/pkexec);
                        reconcile re-applies it after a distro PAM regeneration and
                        applies immediately (no --apply; the self-heal unit runs it);
                        enable --force rebuilds irlume's /etc copies of vendor PAM
                        files that have lines of yours, keeping each as .pre-irlume;
                        --adjust-jumps changes the value of a numeric jump of yours
                        in such a copy that irlume's lines would move, so it skips
                        the same lines of yours and lands on the same line (a
                        fingerprint's success: on irlume's pam_permit.so landing;
                        where irlume's lines come out and it landed on one: the
                        first line after them)
  logs [-f] [--since T]           the face-auth journal in one view (daemon, PAM, keyring)
  logs debug [status]             check managed debug drop-in and running daemon state (read-only)
  logs debug <on|off>             toggle legacy persistent journal debug logging (sudo)
  fingerprint <status|add|verify|reset|enable|disable> [--fingerprint-only]
                        fprintd companion; enable = face OR fingerprint (both),
                        --fingerprint-only replaces face with fingerprint
  bitwarden <status|setup> [--apply]
                        install Bitwarden's biometric-unlock polkit action
                        (flatpak/native; snap is handled by snapd already)
  selinux <status|load>           SELinux module for the login greeter
  ir-setup [--dry-run]            configure the IR emitter (sudo; rarely needed,
                        and only ever run when you ask; it writes to the
                        camera, so --dry-run first)
  set-cameras <rgb> <ir>          persist the RGB+IR camera pair (sudo; the TUI
                        camera picker runs this for you)
  camera-tune [--rounds N] [--emit-record FILE | --verify-record FILE]
                        qualify concurrent vs sequential capture for this pair
                        and store the result (sudo); --emit-record writes a
                        share-safe measurement record, --verify-record checks
                        a reference record against a fresh run (mutually exclusive)
  camera-mode                     report the capture mode in force for the
                        auto-selected pair, and where that verdict came from
  camera census [--json]          classify every camera-like device on the
                        machine, printing the evidence each classification
                        keyed on (#575; the hardware-report attachment)
  camera diagnostics [--concurrent] [--rgb-format <auto|yuyv|nv12|mjpg>] [--compare-formats] [--json]
                        measure delivered RGB/IR frame rates, pixel format,
                        and skew; optionally stream concurrently or compare
                        advertised decodable RGB formats
  models list --json           machine model listing; all other models
                        subcommands are removed (ADR-0015) and answer with a notice
  auth consent [status]         show privileged face-confirmation policy
  auth backend status           show configured and confirmed active inference
  auth backend preflight litert check LiteRT without changing units (root)
  auth backend set litert --yes select LiteRT for every account (root)
  auth backend set hybrid --yes restore the default backend (root)
  auth sensor status            show the saved/daemon-observed face sensor policy
  auth sensor preflight [--user U]  camera-free experimental IR prerequisites
  auth sensor dual              restore dual sensors (sudo; no PAM changes)
  auth sensor ir-only --yes      select EXPERIMENTAL IR-only (sudo; not qualified)
  auth consent required         require confirmation (default; sudo)
  auth consent hands-free --yes skip the keyword at privileged prompts (sudo;
                        machine-wide opt-in). Login/lock behavior is separate.
  config list [--section <all|camera|settings>] [--json]
                        list registered settings.conf keys, effective values,
                        sources, and env overrides (queries irlumed first)
  config get <key> [--json]
                        show one setting's value, source, default, and apply mode
  config set <key> <value> [--yes]
                        save one validated setting to settings.conf (sudo;
                        --yes required for security-impacting changes)
  config reset [<key> | --section <camera|settings> | --all] [--yes]
                        remove saved setting(s) from settings.conf to restore
                        built-in defaults (sudo; --yes for hardening/bulk reset)
  biopolicy <on|off|status>       opt-in operation-class gate: restrict which
                        services a face may satisfy (advanced; password unaffected)
  update [--check|-n]             update via the channel this was installed from
                        (Copr/PPA: runs it; .deb/pkg/source: shows the steps)
  uninstall [--keep-data] [--yes|-y]
                        un-wire PAM, stop the daemon, wipe enrolled
                        data, then remove the package through its own manager
                        (sudo)
  version                         print the installed irlume version

MACHINE-READABLE OUTPUT (for desktop integrations; see docs/reference/INTEGRATION.md)
  --json                on version, status, doctor, support-report, config list, config get <key>,
                        profiles list, models list, camera census, camera diagnostics, login status,
                        login plan/apply/verify/rollback: one line of JSON on stdout, stable check
                        ids and error codes, nothing else printed
  auth test --events=jsonl [--guidance | --guidance=detailed] [--user USER]
                        streams one JSON document per line once started;
                        a refusal before streaming is one JSON error document
  --contract N          declare the contract version you implement; omitted
                        always means 1, and an unimplemented one is refused
                        before anything runs

  (developer/benchmark tools are hidden; set IRLUME_DEV=1 to enable them)
```

<!-- cli-help:end -->

## Authorization before enrollment

`--camera-choice` is a low-level ordinary-pair socket option (ADR-0029 section 3).
Its JSON contains `rgb`, `ir` and `expected`, where `expected` is the unchanged
`CameraSelection` guard copied from one displayed `LiveStatus` candidate:

```json
{"rgb":"/dev/video0","ir":"/dev/video1","expected":{"supervisor_id":"11111111111111111111111111111111","candidate":{"instance_id":"22222222222222222222222222222222","generation":7,"endpoint_paths":["/dev/video0","/dev/video1"]}}}
```

Use actual displayed IDs, generation and endpoints, not these example values.
The daemon verifies current roles, ordinary class and external-camera policy
before probe, preflight or capture. A stale or wrong-role choice refuses; it
does not select another camera. Quote the JSON in the shell. Missing, repeated
or malformed values are usage errors before a request is sent.

For an existing enrollment, non-reset capture requires the same complete
primary binding. To use a different camera, explicitly add a camera group or
reset after authorization. The old commands without this option retain their
behavior. An older daemon reports that operation-scoped choice needs an upgrade;
the client does not retry a legacy enrollment or persist a camera pin. Guided
session choices remain separate work. This option does not extend the public
machine `--json` contract.

`--split-camera-choice` is the split-pair counterpart (ADR-0032). Its JSON has
two members. `expected` is the same `{supervisor_id, revision, rgb, ir}` object
that `split add --guard` takes, described under [Split camera
authorizations](#split-camera-authorizations): `supervisor_id` and `revision`
come from the top level of one `irlume split list` reply, and `rgb` and `ir`
from the `guard` of the `rgb` and `ir` candidates whose `facts` equal the `rgb`
and `ir` sides of the saved record you enroll on (records carry no guard).
`authorization` is the same listing's top-level `authorization` object:

```json
{"expected":{"supervisor_id":"<displayed supervisor>","revision":7,"rgb":{"instance_id":"<displayed RGB instance>","generation":1,"endpoint":"<displayed RGB endpoint>"},"ir":{"instance_id":"<displayed IR instance>","generation":2,"endpoint":"<displayed IR endpoint>"}},"authorization":{"generation":3,"token":"<displayed token>"}}
```

Use the actual listing values, not these example values, and quote the JSON in
the shell. Run `irlume split list` as the account that runs `enroll`: a root
listing shows node paths, which a non-root `enroll` refuses, and a non-root
listing shows endpoint tokens instead. The proof and the endpoint tokens come
from the running irlumed and change when it restarts; the proof also changes
after any `split add`, `select` or `remove`; and the guards in `expected`
change whenever any camera is plugged in, unplugged or renumbered, so list and
enroll back to back. If a side of the pair itself comes back under another
node path or USB port, its saved record no longer resolves and a fresh listing
gives the same refusal; add the pair again with `split add`
(ADR-0032 section 2). A stale choice is refused with "list and confirm the
pair again"; the same text means the saved record does not resolve to a
current pair. The client never resolves tokens or refreshes guards. The proof
is the same for every caller and grants nothing by itself. As with
`--camera-choice`, a non-reset `enroll` (not `--add-camera`) for an existing
enrollment requires the same complete primary binding; missing, repeated or
malformed values are usage errors before a request is sent; and an older
daemon reports that split enrollment needs an upgrade, with no retry as
another operation. The two choice flags cannot be combined. The daemon refuses
split enrollment unless the owner has opted in (`split_camera_pairs=experimental`;
see [Experimental opt-in](#experimental-opt-in)), and the client prints its
reply as is. An ordinary `enroll` against a saved split selection, without an
explicit ordinary override, refuses for the ordinary-path reason described
under [Two different refusals](#two-different-refusals). This flag names the
explicit split-enrollment entry point, which still refuses while experimental
split pairs are disabled.

Adding or replacing trusted faces requires OS authorization for a non-root account owner. This covers `enroll`, `enroll --reset`, and `profiles add-scan`, including the guided TUI and direct socket clients. Each request needs its own authorization; root retains administrative access. A successful replacement preserves the existing template key and recovery setup, and failed capture preserves the old enrollment.

Removing a whole profile (`profiles delete --profile ...` without `--scan`) or
a recognizer's face data (`profiles forget-model`) also requires the
`org.irlume.enroll` approval, including the TUI and direct socket clients.
Removing the final profile also removes the added cameras' store
(`cameras/<user>.json`, ADR-0024) and retires the template key and recovery
passphrase.
Denied or cancelled approval leaves the enrollment and recovery files unchanged.
Deleting individual scans and renaming profiles/scans keep their existing behavior;
a profile's final scan cannot be deleted individually. Root retains administrative
access. These approval checks require the updated daemon; an older daemon does not
enforce them even when called by a newer client.

Use `irlume profiles delete --all` to remove both face stores for the selected
account, including their camera groups, template keys and recovery envelopes.
The command cannot be combined with `--profile` or `--scan`. It requires a
running daemon that supports the request and the same OS approval as whole-profile
removal for a non-root account owner. It does not change keyring or retry state.
If the daemon reports an interruption after removal began, correct the reported
problem and repeat this same authorized command. Neither face store can be used
while the removal is pending.

Setting, replacing or erasing a recovery passphrase (`recovery setup` and
`recovery forget`) also requires OS authorization for non-root users, including
TUI and direct socket requests. The dialog identifies the account and operation;
no recovery passphrase is sent to polkit. Root retains administrative access.
The separate `org.irlume.recovery-manage` action ships with the package. If the
action is missing, repair the Irlume policy installation; terminal users can
register a `pkttyagent` when no desktop agent is available. Administrator polkit
rules can override the shipped authentication requirement.

`recovery restore` still verifies the existing recovery passphrase and reseals
the template key without a new OS approval requirement. It does not reset retry
history or override other face-authentication checks. OS authorization for
recovery management does not attest which authentication factor was used.
Older clients can use the new daemon with an available authorization agent;
older daemons, including after a binary rollback, do not enforce this new gate.
Rollback leaves recovery envelopes and retry records intact.

Install polkit and run a desktop authentication agent. For terminal sessions, register `pkttyagent` for the requesting process/session before enrollment or profile/model removal. Missing authority or agent, denial, cancellation and expired approval refuse the operation. The dialog uses configured OS authentication, which may include an existing face or fingerprint. The shipped policy does not retain approvals; administrator policy overrides remain authoritative.

The daemon enforces this rule. Restart into the updated daemon after upgrading; a new client with an older running daemon does not provide this protection. Older clients can meet the new dialog but retain their shorter reply timeout.
