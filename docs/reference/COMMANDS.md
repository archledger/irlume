# Command reference

Every irlume command on one page. `irlume help` prints the short version of
this list in the terminal; this page adds the flags and the sudo requirements.

Conventions that apply everywhere:

- Commands act on the current user by default. `--user U` overrides that
  (managing another account needs root).
- `-h` is short for `--help`. For `update`, `-n` is short for `--check`.
  For `uninstall`, `-y` is short for `--yes`.
- `irlume doctor --check` returns 1 for warnings or 2 for failures.
- `irlume fingerprint reset --yes` skips the reset confirmation.
- Commands that change system state (PAM wiring, SELinux, camera config,
  the daemon) need `sudo`; the tables below mark them. Everything else runs
  as your own user.
- Commands that turn the camera on (`enroll`, `profiles add-scan`,
  `identify`, `auth test`, `camera diagnostics`, and the TUI's framing guide
  and recognition test) run as your own user only from the session that is
  active on a seat: the desktop or text console you are logged in at, as
  for the camera device itself. From an SSH login, or a session that is not
  the active one on its seat, irlumed refuses them; run them from the active
  session, or with `sudo`. When irlumed cannot read logind's seat state, only
  root can turn the camera on. Status, listing and settings commands are not
  affected.
- `irlume tui` wraps most of these in a guided interface. If you forget a
  command, the TUI is the fallback: enrollment, profiles, wiring, keyring,
  recovery, and fingerprint are all reachable from it.
- Several commands take `--json` for machine-readable output (marked per row
  below). Integrations also declare the contract version they implement with
  `--contract N` anywhere in the invocation; omitted always means 1, and an
  unimplemented one is refused before anything runs. The stable shapes are
  specified in [MACHINE-API.md](MACHINE-API.md).

## Setup and status

| Command | What it does |
|---|---|
| `irlume tui` | guided setup + live dashboard; enroll and configure here. `--page P` starts on a named screen (`overview`, `diagnostics`, `cameras`, `faces`, `wallet`, `recovery`, `fingerprint`, `login`, `settings`); `--new` skips the single-instance guard |
| `irlume setup` | scripted onboarding: enroll, keyring, recovery, PAM wiring, each step prompted y/N |
| `irlume status` | health dashboard: daemon, enrollment, keyring, cameras; `status --json` uses the read-only public [machine API](MACHINE-API.md) |
| `irlume detect` | script-friendly probe; exit `0` = ready, `10` = partial, `20` = absent |
| `irlume doctor` | platform checks in one pass: TPM (its maker and firmware version, flagging a version with a published advisory, whether the SHA-256 PCR bank can carry a seal, and its dictionary-attack lockout state, warning when a lockout blocks irlume's storage key, whether irlume's original storage key is retired or what its retirement at irlumed's start waits for, and whether the TPM is the one its endorsement key certificate names, verified offline against the vendor CAs irlume ships), Secure Boot (whether Microsoft's 2023 certificates are enrolled, since enrolling them changes PCR 7, whether shim's validation is disabled, which leaves PCR 7 binding no boot chain, and what PCR 7 bound in this boot, from the firmware event log), camera, models, polkit app prompts, login-keyring lock state + provider (ksecretd/kwalletd/gnome-keyring/oo7-daemon), the authselect/pam-auth-update regeneration guard, the pam_faillock tally for the target account (root-only; warns above the threshold with the reset remedy), a GNOME keyring token armed on a release whose next upgrade does not carry it over (Fedora 43 or 44, before Fedora 45), what protects the account's sealed keyring secret and template key at rest (whether irlume's state directory is on dm-crypt encryption, and whether a sealed secret's policy covers the boot loader, PCR 4), camera-group health, and install hygiene (leftover backup files next to the managed binaries, hand-installed builds overlaying the packaged ones); human output that has a warning or failure ends with where to report a problem; `doctor --json` uses the read-only public [machine API](MACHINE-API.md) |
| `irlume deps` | verify runtime dependencies (onnxruntime, models, TPM) |
| `irlume version` | print the installed version (`--version` / `-V` also work); `version --json` uses the public [machine API](MACHINE-API.md) |
| `irlume auth sensor <status\|preflight [user]\|dual\|ir-only --yes>` | inspect or select the machine-wide face sensor policy. `ir-only --yes` is a root-only experimental opt-in; `dual` restores the default. `preflight` is camera-free and reports prerequisites only, never capture success, login readiness, or qualification |
| `irlume auth consent <status\|required\|hands-free --yes>` | privileged-prompt consent policy (ADR-0018): `required` (default) asks for the literal `yes` before a face attempt on sudo/polkit-class services; `hands-free --yes` is the root-only owner opt-out that waives it |
| `irlume auth backend status` | show the configured inference backend and confirm the active engine only if the passive status reply matches, then the LiteRT tier of this system, or that it is unconfirmed while the system manager is busy (see [Inference backend](#inference-backend)). Any user can run it; it never starts the daemon and takes no package lock. Readiness is not authentication qualification |
| `sudo irlume auth backend preflight litert` | check the installed base package, effective units and LiteRT payload on an admitted system: Debian 12 with LightDM, or Arch with Plasma Login or LightDM. No cameras, selector writes or unit actions |
| `sudo irlume auth backend set litert --yes` | select LiteRT for every account after preflight. Verify password sign-in and administrator recovery first. Existing Hybrid enrollments are kept but cannot be used by LiteRT |
| `sudo irlume auth backend set hybrid --yes` | restore the default ONNX Runtime and TFLite backend by removing the selector, even if LiteRT cannot start. Keeps enrollments for both backends. Requires a proven stop before removal and an identifiable `/etc/os-release`, and on a pacman family a trusted `/etc/pacman.conf` (root-owned, with no `Include` in its `[options]`) and `pacman-conf`, but no LiteRT payload or receipt |

### Inference backend

The LiteRT commands require the matching capable base package for an
admitted system and the optional payload for selection. They do not make the payload publicly available.
See [qualification and downgrade checks](../security/LITERT_OPT_IN_QUALIFICATION.md).

[TUI Preferences](TUI.md#inference-backend) shows the same passive status
and runs the matching CLI's fixed `auth backend set <target> --yes` after
administrator confirmation. Use the CLI from the same Irlume version as the
installed daemon. On an older daemon, a missing or mismatched reply does not
confirm the active backend. If the TUI cannot read the selection or offer
the change, run `irlume auth backend status` and choose an explicit admin
command from the table. `set hybrid --yes` does not need a responsive LiteRT
engine. Use password sign-in while the engine is unconfirmed or until the
account has a valid profile for the selected backend.

Backend changes do not alter PAM or unit enablement. If the units were
stopped, the command saves the selection and leaves them stopped. Hybrid
recovery leaves masked or disabled units stopped. If the selector was
removed but an automatic restart could not be verified, the command reports
the reason and the current unit observations. Inspect or repair the units
and start the known service and socket through the system manager. A saved
selection without a verified ready reply is not a confirmation of face sign-in.
If durability is uncertain, the command reports the backend and generation
it reads back, or that readback failed. It does not start the units or retry.

A switch or preflight that holds the package manager's lock lets it go when
it is done. If a lock could not be released as it was taken, the command
says whether the switch or preflight itself completed, prints the recovery
line last and exits 1, also when the switch or preflight succeeded.

`auth backend status` ends with the LiteRT tier of this system, which the
same admission preflight runs decides for the distribution family, its
systemd major and its display manager together, read without root:

- `Tier: admitted, not yet live-qualified on this system`: the admission
  checks status performed passed. If any were skipped, the tier stays
  admitted even if a matching qualification record exists. Run preflight
  as root to perform checks marked `Not checked here (needs root)`.
- `Tier: qualified`: a record under `/usr/share/irlume/` names this row, the
  installed daemon, receipt and payload checksums, and the PAM stack the row
  was qualified with, and status skipped no admission checks. A LightDM
  row uses a private PAM view and stays admitted until a digest of that view
  is specified.
- `Tier: not admitted on this system (<property>: <detail>)`: admission
  refused, and names what it saw. An unreadable `os-release` is reported
  this way.
- `Tier: unconfirmed (the system manager is busy: <property>: <detail>)`:
  a systemd job was queued or the manager did not answer in time, so
  admission decided nothing; run status again.

A distribution that is not in the table prints no tier. The tier is a
label: selection still requires preflight. Status does not require the
service and socket to be running together, as preflight does: a daemon
that is restarting or failed shows on the `Active` line, not as a tier.
After an admitted or qualified tier, status says that it does not check the
package manager's lock, which preflight takes and refuses as busy while another process holds it, and
names each check it could not perform because its file needs root
(`Not checked here (needs root): <check> (<file>)`); preflight, run by
root, performs those.

For LightDM, preflight confirms that the running login manager has mounted
the prepared private PAM view and its source directories. Preparing the view
on disk does not update an already running LightDM. If preflight asks you
to restart LightDM, save your work first: the restart ends active graphical
sessions. When LightDM is stopped, preflight checks the prepared view for
the next start. Switching back to Hybrid does not require this check.

### Doctor TPM transport

The root-only `tpm-endorsement` check in `irlume doctor` and `irlume doctor
--json` names the TPM answering on irlumed's transport: hardware, software
or unknown. Hardware requires a passing [ADR-0036 endorsement
check](../architecture/adr/0036-tpm-endorsement-evidence-offline.md) as well
as usable TPM properties. A device node can also lead to a software TPM,
and self-reported vendor properties alone cannot prove hardware.

When the properties identify a known software TPM, doctor warns in the
check's detail without changing the endorsement verdict or `--check` exit
status. If the software TPM's unencrypted state is on the same disk,
sealing does not protect against offline access to that disk. Software TPM
PCRs alone do not prove measured boot. Irlumed logs the classification
alongside the endorsement result when it runs the check. An older daemon,
unreadable properties or inconclusive evidence can leave the classification
unknown. The check does not change authentication or sealing.

## Enrollment and profiles

| Command | What it does |
|---|---|
| `irlume enroll [--name N] [--scans K] [--reset] [--add-camera] [--camera-choice JSON] [--split-camera-choice JSON]` | capture a face profile; `--reset` replaces profiles and camera binding after successful capture, keeping the template key and recovery setup. `--add-camera` (ADR-0024) enrolls a SECOND camera as its own group with a separate store: the daemon measures an unmeasured ordinary pair first, and the existing enrollment is untouched. `--camera-choice` uses an explicitly guarded ordinary pair for this operation, `--split-camera-choice` an authorized split pair (ADR-0032; the daemon refuses it until split activation), each preserving the standing pair and `cameras.conf` |
| `irlume profiles` (or `profiles list`) | list profiles and their scans; `profiles list --json` uses the read-only public [machine API](MACHINE-API.md) |
| `irlume profiles add-scan --profile P [--scans N]` | add scans to profile P: improves recognition in new conditions, and adds templates for a second recognizer without re-enrolling as a new person (scans belong to the recognizer the daemon has loaded). If authentication reports no scans for the current recognition model, add scans to an existing profile; retained scans from other models are preserved |
| `irlume profiles remove-camera --group ID` | remove one enrolled camera group (its store and scans); the primary enrollment and other groups are untouched. Find the group ID in `profiles list`, which shows every enrolled camera |
| `irlume profiles rename --profile P [--scan S] --name N` | rename a profile, or one scan inside it |
| `irlume profiles delete --profile P [--scan S]` | delete a profile, or one scan inside it |
| `irlume profiles delete --all` | remove this account's face data from both backend stores |
| `irlume profiles forget-model <model>` | remove one recognizer's scans (and the calibrations fitted from them) from every profile of a user. `<model>` is `shipped` or an `embed:<sha256>` tag as `profiles list` prints it (used to clean scans left by the removed third-party lane, ADR-0015). A profile left with no scans is deleted with them |
| `irlume profiles eyes-open off` | one-release migration command: clear a stored legacy eyes-open blocker. It cannot be turned on |
| `irlume identify` | 1:N "who is this?"; as root it checks all users, otherwise scoped to you |

On a standard installation with no activation receipt, profile changes use
the stock route when the client can confirm there is no selector. If the
client cannot search the configuration directory, it cannot tell whether a
selector exists and does not use that route. A capable base still requires
a trusted selector path, and an explicit selection needs a matching profile
listing generation.

## Keyring, TPM, and recovery

| Command | What it does |
|---|---|
| `irlume keyring <arm\|status\|forget>` | TPM-sealed secret so a login also unlocks the wallet/keyring. What is sealed depends on the backend: the login password, the KDE wallet key, or a random token this re-keys a GNOME keyring to. `status` names which. On Fedora 43 or 44, `arm` and `status` tell a token arm to retain the sealed token and postpone upgrading to Fedora 45, since GNOME token disarm is unavailable and neither `forget` nor `--force` removes it. `forget` erases a login password or KDE wallet key; on a GNOME token it is refused and the envelope is kept. `--force` is accepted and changes nothing. `arm` refuses a token, before sealing, when the active login screen's PAM stack has no irlume session line (run `login enable --apply` first) or the account logs in automatically. On NixOS only the login password is sealed, and `arm` refuses an account that has or would get either other kind ([NIXOS.md](../user/NIXOS.md)) |
| `irlume reseal` | re-bind the sealed secret to the current PCRs after a firmware or kernel update; prompts for the password, safe to re-run. It re-binds the kind that is armed (a login password or a KDE wallet key). A GNOME keyring token re-binds itself on the next password login, so this reports that and does nothing. On NixOS it re-binds only a login password and refuses a KDE wallet key or a GNOME keyring token, as `keyring arm` does ([NIXOS.md](../user/NIXOS.md)) |
| `irlume recovery <status\|setup\|restore\|forget>` | recovery passphrase + profile encryption |
| `irlume retry <status\|reset> [--user U]` | face-attempt retry throttle: `status` shows the failure budget and cooldown state (and the separate reset-password budget); `reset` clears the tally for your own account (root can pass `--user` for any account). Does not touch the pam_faillock OS counter; `irlume doctor` reports that one |
| `irlume diag` | Separate keyring-credential and face-template-key seal/PCR-drift diagnostics; run with `sudo` for full detail |

## System integration

| Command | Sudo | What it does |
|---|---|---|
| `irlume login <status\|enable\|disable\|reconcile> [--with-sudo] [--with-polkit] [--apply] [--force] [--adjust-jumps]` | yes | PAM wiring for the greeter and lock screen; `--with-sudo` adds face-`sudo`, `--with-polkit` adds app prompts (Bitwarden unlock, pkexec; see docs/user/APP-INTEGRATION.md); `reconcile` re-applies the wiring after a distro PAM regeneration and keeps irlume's `/etc/pam.d` copies of vendor PAM files in step with them (also run by the `irlume-reconcile.path` unit and timer); without `--apply` it previews; `enable --force` rebuilds those copies from the vendor file even when they have lines irlume did not write, keeping each previous file as `<file>.pre-irlume` (the preview lists them, and a different `.pre-irlume` already there stops it); `enable` keeps face and fingerprint off LightDM, leaving only the keyring hand-off, while its XDMCP or VNC server is on, since those serve login screens to remote users; `disable`, and an `enable` that would unwire a login screen delivering it, refuse while an account's GNOME keyring is keyed to an irlume token, since the session line they remove delivers that token, and `--force` goes ahead anyway; `enable` exits 1 when a service asked for with `--with-sudo` or `--with-polkit` is missing or has no line irlume can wire next to, or when irlume's lines in one of those copies are left as they were (or not added) because that would move a numeric jump or cross a line you added, and `enable` and `disable` exit 1 when they keep a PAM file as it is because it has a line irlume does not read as PAM does, which they name ([PAM-WIRING.md](PAM-WIRING.md)); when only a numeric jump of yours in such a copy is in the way, such as `[success=1 default=ignore] pam_fprintd.so` right above the password substack, it says how `--adjust-jumps` would change that line, naming it by its number and quoting no line, so that each jump skips the same lines of yours and lands on the same line (the success of a `pam_fprintd.so` line: on irlume's `pam_permit.so` landing, here `success=2`), and `enable --adjust-jumps` writes it with irlume's lines; where a run takes irlume's lines out of such a copy (`disable`, or an `enable` on a login or lock screen its configuration no longer wants wired) and a numeric jump of yours counts them or lands on one of them, it leaves inactive lines in their places and prints what the same command with `--adjust-jumps` does instead: remove them, lowering a jump that counts them, or moving a landing off a line of irlume's it takes out to the first line after them; where irlume cannot show that the jumps keep their landings (a jump across an `include`, an `include` above irlume's lines whose stack has a jump that could land past its end or on the auth line irlume adds right after it, or a `substack` whose file irlume cannot read as PAM does), the flag keeps the file or the inactive lines, as without it; over the inactive lines a `disable` without the flag left, `enable` says to run `disable --adjust-jumps` and then `enable --adjust-jumps`, or why that disable would keep them too; `login status --json` uses the read-only public [machine API](MACHINE-API.md). On NixOS `enable` and `disable` refuse and `reconcile` does nothing: the module owns PAM ([NIXOS.md](../user/NIXOS.md)) |
| `irlume logs [-f] [--since T]` | sometimes | the face-auth journal in one view (daemon, PAM, keyring); `-f` follows live, `--since "10 min ago"` widens the window |
| `irlume support-report [--output FILE.txt] [--since 10m] [--probe]` | only for `--probe` | create a mode-0600, no-replace, inspect-before-sharing report from structurally share-safe facts. The default is read-only and never opens a camera; `--probe` explicitly performs one bounded daemon-owned capture. After writing the report it prints the path (an absolute one inside your home as `~/...`, unless run as root) and ends with where to report a problem. `support-report --json [--since N] [--contract 1]` emits the same privacy-bounded object as the machine API (`support-report-json` capability) instead of writing a file; `--json` does not combine with `--output`/`--probe` |
| `sudo irlume trace [record] [--duration 60s] [--output FILE.jsonl]` | yes | record one root-authorized, non-persistent typed diagnostic stream (default 60s; cap 5m/50,000 events/16 MiB). One subscriber; no frames, embeddings, credentials, identities, or raw emitter payloads. A final file is published only after a clean terminal record |
| `irlume trace explain FILE.jsonl [--output FILE.txt]` | no | validate a complete trace offline and render its typed timeline grouped by daemon-generated operation ID; malformed, oversized, sequence-gapped, or truncated traces are refused |
| `irlume trace analyze FILE.jsonl [--output FILE.txt]` | no | validate a complete trace offline and render its timing envelope per operation: the interval union of every stage (a nested stage never double counts), the span and the residual gap list named by the stages bordering each gap, the sequential-capture envelope, and every `Finalization` paired with the stages it contains (#856) |
| `irlume logs debug <on\|off>` | yes | legacy persistent journal tracing. Still compatible, but new investigations should use bounded `irlume trace` so the daemon is not restarted and tracing cannot be left enabled |
| `irlume fingerprint <status\|add\|verify\|reset\|enable\|disable> [--fingerprint-only]` | for wiring | fprintd companion; `enable` = unlock with face OR fingerprint (both), `--fingerprint-only` replaces face |
| `irlume bitwarden <status\|setup> [--apply]` | for setup | install Bitwarden's biometric-unlock polkit action, flavor-aware (flatpak/native install it; snap is snapd's job; ostree gets the layering steps); see docs/user/APP-INTEGRATION.md |
| `irlume selinux <status\|load>` | for load | SELinux module for the login greeter (Fedora) |
| `sudo irlume biopolicy <on\|off\|status>` | for on/off | opt-in operation-class enforcement for IR verification; off by default. Independently, RGB-only face is always limited to recognized live-session screen unlock: login, sudo, polkit and credential release refuse. See [support boundaries](../user/PLATFORMS.md#v0140-behavior-and-support-boundaries) |
| `irlume ir-setup [--dry-run]` | yes | configure the IR emitter; rarely needed, and only ever run when you ask. Writes to the camera, so read the warning in [CONFIGURATION.md](CONFIGURATION.md#ir-emitter-configuration). `--dry-run` lists the camera's extension units and writes nothing |
| `irlume set-cameras <rgb> <ir>` | yes | persist the RGB+IR camera pair, e.g. `/dev/video0 /dev/video2`; the TUI camera picker runs this for you |
| `irlume camera-tune [--rounds N] [--emit-record FILE] [--verify-record FILE]` | yes | qualify the daemon's exact RGB+IR pair, accepted stream contracts, USB connection, delivered rates, continuity, illumination provenance, and concurrent signal retention. The versioned record selects concurrent only for that exact context; missing or changed evidence stays sequential. A successful explicit tune also clears this daemon generation's runtime degradation breaker. `--emit-record FILE` writes the share-safe measurement evidence (not a camera profile; ADR-0023), `--verify-record FILE` checks a record against the machine |
| `irlume camera-mode` | no | ask the daemon which schedule is active for its exact open pair. Reports qualified concurrent, measured sequential and its reason, no authority, changed/unreadable context, an environment override, or generation-scoped runtime degradation and its cause. It also prints the exact requested/accepted stream and USB context used by v2. RGB-only hosts report `no_ir_pair` without trying to open IR. The CLI does not read legacy `capture_mode.*` entries from `cameras.conf` or open cameras itself |
| `irlume camera census [--json]` | no | classify every camera-like device on the machine (UVC RGB/IR pairs, metadata-only nodes, Y8-only sensors, dummies, MIPI pipelines and bridges, unreadable nodes, USB camera-class devices with no driver), printing the evidence each classification keyed on (#575). `--json` is the machine API document; the hardware-report template asks for it |
| `irlume camera diagnostics --json` | no | machine-readable delivered-rate evidence for the configured pair: exact requested/accepted/delivered rationals per role, sequence gaps and drops, timestamp clock/source, RGB/IR skew, and the MS-XU illumination stream state (node present/absent, frames classified/lit, ambient observed). An under-rate stream is a measured `fail` object, never prose. See [MACHINE-API.md](MACHINE-API.md) |
| `irlume models list --json` | no | the one surviving models subcommand (ADR-0015): the machine model listing. All other models subcommands are removed and answer with a notice. Check installed weights with `irlume doctor` |
| `irlume update [--check]` | for install | update via the channel irlume was installed from (Copr/PPA: runs it; .deb/pkg/source: shows the steps); on a nightly lane ([ADR-0037](../architecture/adr/0037-nightly-channel.md)) it upgrades through that lane whatever the latest release (the nightly Copr or PPA: runs it; `irlume-git`: shows the AUR steps) and says how to return to releases; `--check` only reports |
| `irlume uninstall [--keep-data] [--yes]` | yes | un-wire PAM first (lockout-safe order), stop the daemon, sweep the stale socket, the `/etc/systemd/system` unit copies and enabled timer, the kernel-loaded AppArmor profile, and per-user XDG state; wipe enrolled data unless `--keep-data`, evict the persisted TPM storage root key, and irlume's DA-exempt storage key (ADR-0034 §3) at any owner handle, after a fully completed wipe (kept with `--keep-data` or an incomplete wipe; a key that irlume's template does not derive is never touched), through the TPM transport and original-key handle irlumed's unit sets (`IRLUME_TCTI`, `IRLUME_SRK_HANDLE`), which it reports, then report each storage key irlumed's record keeps (its original key, its DA-exempt key, a key that one superseded) that is still persisted, with its handle, TPM name and the manual `tpm2_evictcontrol` command, passing irlumed's `IRLUME_TCTI` with `-T` (ADR-0034, Phase 3 amendment), name the Bitwarden polkit leave-behind if present, then print the package-removal command |

If `login enable`, `login disable` or `login reconcile` cannot update the
PAM recipe record during apply, it exits 1 and reports the error. PAM
changes already applied remain in place. LiteRT admission for a shared
login stack may refuse until the recipe record is repaired.

`trace explain` summarizes IR face-region washout by comparing recorded
clipping fractions with their own recorded limits. "Recorded clipping values
did not exceed their recorded limits" refers only to usable comparisons, not
all frames. A recorded zero does not prove the region was sampled. Rate and
illumination metadata alone are insufficient. The summary is omitted
when the operation ID spans classes or records follow
its completion; the timeline is unchanged. The summary does not identify
a light source, diagnose camera health, or test exposure response.
With `--output`, if the explanation would exceed the 16 MiB file limit,
the command omits the summaries and saves the unchanged timeline if it
fits. If the timeline itself is too large, no output file is created.

`camera-tune --verify-record` compares the reference and fresh records per
capture arm and role. The drift report keeps stored refusals as `false`,
including refusals from additional producer checks. A claimed success is
`true` only when its stored failure list is empty and evaluation against its
recorded policy succeeds and accepts it; otherwise it is `inconsistent`.
This consistency check does not certify the artifact or qualify the camera.
A missing maximum inter-frame gap prints `n/a`; an observed zero prints `0`.

Verification reads and validates the reference once, before requesting tuning.
Missing, malformed or internally inconsistent references return exit code 2
without tuning. Fresh evidence is validated after tuning; missing or invalid
output returns exit code 1. These failures do not roll back any qualification
the daemon already saved. Verification never automatically retries a tune.

Fresh output uses a new private directory under the shared state directory
(normally `/var/lib/irlume`). The directory and its ancestors must be controlled
by root or the invoking user, not writable by other accounts; the state directory
itself must be owned by the caller. The daemon creates a mode-0600 file inside
the directory. Ordinary completion removes only that file and the empty directory;
unexpected contents or changed identities are retained with an error. Forced
termination can leave the directory behind. A custom `IRLUME_STATE_DIR` must be
visible at the same path in both namespaces; an absolute path alone does not
prove that. Paths under `/tmp` and `/var/tmp` are refused because the packaged
daemon has private temporary directories.

`--emit-record` resolves relative paths from the invoking directory and requires
an existing parent and absent final filename. It cannot be combined with
`--verify-record`. Both reference and fresh JSON inputs are limited to 16 MiB.

Diagnostic output files are private artifacts: the opened file must be a
creator-owned regular file with mode 0600. Known unqualified network
destinations, including NFS and SMB/CIFS, are refused before data is written.
Use a private local directory instead. `support-report --json` still writes its
share-safe document to stdout without creating a file (ADR-0008, amendment
2026-10-20).

Trace duration bounds collection, not when a slow reader consumes each line.
The daemon admits one collecting trace and can drain an expired one while its
replacement collects. Previously admitted records and terminal controls have
one server-side delivery budget ending 15 seconds after observation expiry;
timeouts can leave a recoverable partial instead of a final file (ADR-0008,
lifetime amendment 2026-10-20).

`trace analyze` reports `sequential_union_us=unavailable` when a generic
RGB/IR capture's own segment has no schedule or fallback evidence. A later
attempt's schedule does not classify earlier captures. Operations that never
reach capture keep a zero sequential envelope (#1150).

## Split camera authorizations

`irlume split --help` prints the full syntax without contacting the daemon.
These commands manage the authorization store described by ADR-0032; they
do not enable split-pair enrollment or authentication.

### Experimental opt-in

Split enrollment and authentication are disabled unless the machine owner opts
in (ADR-0032, amendment 2026-10-13):

```sh
irlume split experimental                  # saved and running state
sudo irlume split experimental on --yes    # save split_camera_pairs=experimental
sudo irlume split experimental off         # save split_camera_pairs=off
sudo systemctl restart irlumed             # irlumed reads the setting at startup
```

Without `--yes`, `on` prints the warning and changes nothing. A malformed or
unreadable `split_camera_pairs` setting keeps split pairs disabled and is not
overwritten. While opted in, the activation message below no longer applies:
an authorized, selected split pair can enroll (`irlume enroll
--split-camera-choice`) and authenticate through the account route. Split
evidence stays sequential and grants only on an IR identity match. A YUYV-only
IR side, such as the T480's, releases credentials only on a burst that earns
its clipping ceiling (ADR-0031 section 4, amendment 2026-10-13); other bursts
refuse as IR exposure unmeasurable. On a host whose package carried
`72-irlume-ir-nodes.rules`, such a camera's IR node is closed to the seat
user at the next plug or boot, which completes the burst proof without the
opt-in's residual (ADR-0031, amendment 2026-10-17); `irlume doctor` reports
the node's state as `ir-node-access`.

Like a Windows Hello sensor group, a split pair uses built-in cameras: both
sides must report `removable: fixed`, or the choice refuses with `split camera
pairs use built-in cameras; this choice has an external side
(allow_external_split_cameras=1 allows it)`. Set
`allow_external_split_cameras=1` in `/etc/irlume/settings.conf` only for a
deliberate external rig; `forbid_external_cameras=1` still refuses every
external camera.

### Two different refusals

Ordinary-only requests and split-capable authentication have different refusal
reasons. A valid saved split selection is refused by an ordinary-only entry
when it has no explicit ordinary override. Account-routed authentication
can use a split pair after admission, so its closed refusal names activation.
Each refusal occurs before camera work and never falls back to another camera.

```
policy: this request uses the ordinary camera path, which never opens a split camera pair; explicit split enrollment uses `irlume enroll --split-camera-choice`
```

With a saved split selection and no explicit ordinary override, the
ordinary-path refusal covers `enroll` without a split choice, `profiles add-scan`,
`identify`, positioning and the support probe. A dual-sensor authentication
request with a proven ordinary override also uses this reason if its primary
is split-bound:
that explicit ordinary context cannot route a split, even after activation.

Both `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE`, or an explicit ordinary
enrollment choice, can select a unique Current ordinary pair instead. The
combined external-camera policy still applies. An invalid or unreadable saved
selection refuses before considering an override. A valid saved split selection
alone therefore does not guarantee refusal when such an override is present.
An explicit override that cannot prove a unique ordinary pair reports
`ordinary camera override is not a unique Current ordinary pair`; a forbidden
external override reports its own policy error. Neither uses the ordinary-path
split refusal shown above.

IR-only experimental authentication keeps its existing exceptions. Ordinary
overrides use the configured-target readiness and binding checks, including
`BindingMismatch` for a split-bound primary once the target is available, rather
than the dual-sensor ordinary-path message. An admitted automatic or pinned split
choice refuses with `split camera IR-only authentication is not supported; use
your password` before installation or camera acquisition (ADR-0032 D9).

These statements describe request configuration and authentication binding
checks. They do not promise a split-primary binding gate for every ordinary
command. In particular, without a saved selected split, `profiles add-scan` does
not have that binding refusal. This wording change adds no gate to add-scan.

```
policy: split enrollment and authentication are not enabled
```

That is the activation message. It covers `enroll --split-camera-choice`,
`enroll --add-camera --split-camera-choice`, automatic or saved-pin authentication
against split input, and the declared split entries. These contexts can use a
split pair when the appropriate trust kind is admitted; admission stays closed
unless the machine owner opted in (see "Experimental opt-in" above). Retained-pin gates and withdrawn admission also keep this
activation message. `irlume split` commands are unaffected by either refusal;
they report the authorization store.

The trailing clause of the ordinary-path refusal names the explicit
split-enrollment entry point; it is not a remedy for the refused operation.
`identify`, `profiles add-scan` and positioning have no split counterpart yet,
and the `irlume split` subcommands below manage authorization only, so they are
not a remedy for any of these refusals either. The enrollment entry point is
itself refused while split activation is closed, and then reports the
activation message above:

```
$ irlume enroll --split-camera-choice '<listing JSON>'
policy: split enrollment and authentication are not enabled
```

| Command | Sudo | What it does |
|---|---|---|
| `irlume split list` | for full facts | list saved authorizations and current role-classified candidate sides, including when the store is empty |
| `irlume split status` | yes | report store state, record count, referenced generation and selection resolution; a digest failure still names its generation |
| `irlume split add --guard JSON --rgb JSON --ir JSON` | yes | add or replace an authorization using the exact displayed publication and per-side guards |
| `irlume split remove 'PAIRKEY'` | yes | remove an authorization without requiring its cameras to remain connected |
| `irlume split select 'PAIRKEY' --guard JSON` | yes | select an authorized pair after checking its displayed incarnations and facts |
| `irlume split select --clear --guard JSON` | yes | clear the selection using the displayed guard |
| `irlume split experimental [status]` | for the saved value | show the saved `split_camera_pairs` setting and what the running daemon latched |
| `irlume split experimental on --yes` | yes | opt in to experimental split enrollment and authentication; applies after `systemctl restart irlumed` |
| `irlume split experimental off` | yes | save `split_camera_pairs=off`; applies after a daemon restart |

Root listings include each saved record's canonical `key` for `select` and
`remove`; non-root listings omit it. Split listings use a bounded 1 MiB socket
reply envelope to accommodate JSON escaping of the 64 KiB generation store.

Start with `sudo irlume split list`. Its `candidates` entries carry `role`,
`guard` and `facts.Root`. Copy the RGB and IR guards, unchanged, into:

```json
{"supervisor_id":"<displayed supervisor>","revision":7,"rgb":{"instance_id":"<displayed RGB instance>","generation":1,"endpoint":"/dev/video0"},"ir":{"instance_id":"<displayed IR instance>","generation":2,"endpoint":"/dev/video1"}}
```

Pass each side's `facts.Root` object as `--rgb` or `--ir`:

```json
{"identity":"5986:2113:serial,with,commas","path":"/dev/video0","controller":"0000:00:14.0","domain":"usb2","ports":[8]}
```

Use the actual listing values, not the example IDs or revisions. Quote JSON
and canonical pair keys in the shell. JSON preserves commas, quotes and
Unicode in serials. Both `--name VALUE` and `--name=VALUE` work. A stale
listing refuses; obtain a fresh listing and confirm again rather than
silently refreshing a previously confirmed guard. Non-root listings contain
endpoint tokens and projections, not raw paths or binding identities.

The commands refuse on an older daemon; they never substitute `set-cameras`.
`split` does not expose the versioned machine API: `--json` and `--contract`
are rejected before sending a request.

## TUI access

Open **Irlume** from your desktop's application menu or run `irlume tui`. The desktop
entry uses your desktop's terminal launcher and starts as your account.
F3 chooses a section, F4 opens Current observations, F6 focuses page actions,
and Shift+L opens detailed session history. The observations panel shows each
source's age and availability; session history records earlier activity.
Administrator access remains attached to the individual action.

Face enrollment shows one instruction, a no-video
[framing guide](TUI.md#enrollment-framing-guide), and the accepted scan
count. The guide stays in place through the result when the terminal has
room. The text-only guide remains available.

Press **F2** in the TUI to search additional CLI tasks, fill their options, and
review the account and effects before running them. See the [workflow and parity
reference](TUI.md), including multi-person profiles and appearance scans.

## Developer and benchmark tools

Hidden unless `IRLUME_DEV=1` is set, because most of them open the camera
directly and bypass the daemon; `backendcapture` reads systemd and opens no
camera. Not needed for normal use.

`capture`, `eval`, `irbench`, `genuine`, `calcapture`, `normprobe`,
`liveness`, `selftest align`, `padcapture`, `padreport`, `verify`,
`enrolldev`, `suncal`, `backendcapture`

Each prints its own usage line when run without arguments.
`backendcapture --label TEXT --output FILE.json` opens no camera: it records
what the inference-backend switch reads of the systemd manager as a test
fixture, and needs both `irlumed.socket` and `irlumed.service` running. It is
read-only and needs no root: it asks the manager for unit properties through
`busctl`, the package manager for its architecture (and pacman for its
`DBPath`), the identity of the unit files and daemon it names, and the
kernel's socket table, starts or stops nothing, takes no
lock, and writes only `FILE.json`, a new file of mode 0644 (an existing path
is refused). The file holds the properties the switch reads, each only as
the stock unit has it: environment entries the switch ignores are left out,
an entry it refuses fails the capture by its key, and other standard error
text reads `<stderr not recorded>`. A unit file other than the packaged one
or its `/lib` alias, a drop-in other than the packaged one, a command other
than the stock unit's, a condition or an assert fails the capture by its
property, as does any value in a service property the switch requires empty
(an environment file, passed or unset variables, `User`, `Group`,
`WorkingDirectory`, `RootDirectory`, `RootImage`, a bind, read-write,
read-only or inaccessible path list, or a runtime, state, cache or logs
directory) and a pacman `DBPath` query that names no directory. The label is
written as given. `padcapture` /
`padreport` are the presentation-attack self-test pair documented in
[PAD_SELFTEST.md](../security/PAD_SELFTEST.md); `suncal` is the outdoor/sunlight
calibration analyzer. It reads full-scale 8-bit binary P5 frames with positive,
matching dimensions within each burst. Malformed, truncated or unsupported
PGM files, or mixed frame dimensions, cause the whole burst to be skipped.
Raster-leading whitespace is pixel data; bytes after the required raster are
ignored.

Two diagnostics are NOT dev-gated: `irlume selftest liveness` (goes through
the daemon; the TUI ships it as Diagnostics -> Test Infrared Camera) and the
`irlume detect` probe above.

## Where to go next

- First-time setup, step by step: [SETUP.md](../user/SETUP.md)
- Versioned JSON for desktop integrations: [MACHINE-API.md](MACHINE-API.md)
- Reading scores, gate reasons, and PAM decisions: [TRACING.md](TRACING.md) (symptom fixes: [DEBUGGING.md](../user/DEBUGGING.md))
- NixOS module instead of imperative wiring: [NIXOS.md](../user/NIXOS.md)

## Terminal help

This section uses the same synopsis as `irlume help`. The sections above cover
command-specific details that do not fit in terminal help.

<!-- cli-help:start -->
<!-- parser option inventory sha256: 97796ab412456f3ee380dd14edaf563d46014c67c8776f91a3afd1946d026fd0 -->

```text
irlume - local face authentication

USAGE: irlume <command> [options]   (default user = $USER; override with --user U)

SETUP & STATUS
  tui [--user U] [--page P] [--new]
                        guided setup + live dashboard (enroll & configure here);
                        --page starts on a named screen (overview, diagnostics,
                        cameras, faces, wallet, recovery, fingerprint, login,
                        settings); --new skips the single-instance guard
  setup                 scripted onboarding (enroll, keyring, recovery, wiring)
  status                health dashboard (daemon, enrollment, keyring, cameras)
  detect                script probe; exit 0=ready / 10=partial / 20=absent
  doctor                platform / TPM / Secure Boot / camera / model checks
  support-report [--output FILE.txt] [--since 10m] [--probe]
                        create a private 0600 report; default is read-only and
                        camera-free, while --probe is explicit and root-only
  trace [record] [--duration 60s] [--output FILE.jsonl]
  trace explain FILE.jsonl [--output FILE.txt]
  trace analyze FILE.jsonl [--output FILE.txt]
  deps                  verify runtime dependencies (onnxruntime, models, TPM)
  split <list|status|add|remove|select>
                        split camera authorizations; split --help gives JSON
                        guard/side syntax. Status and changes require root.

ENROLLMENT & AUTH
  enroll [--name N] [--scans K] [--reset] [--add-camera]
         [--camera-choice JSON] [--split-camera-choice JSON]
                        capture a face profile (or a second camera group:
                        ADR-0024); a choice flag names a guarded ordinary
                        or authorized split pair for this operation only
                        (split stays refused until activation)
  profiles [list|add-scan|remove-camera|rename|delete|forget-model|eyes-open off]   manage profiles
                        (one-release migration only: clears the retired gate;
                        it cannot be turned on, see issue #386)
  profiles delete --all [--user U]            remove both face enrollment stores for one account
  identify              1:N "who is this?" (all users as root; else scoped to you)
KEYRING / TPM
  keyring <arm|status|forget>     TPM-sealed secret so a login opens your wallet
                        (GNOME token disarm is unavailable; --force does not erase tokens)
  reseal                re-bind the sealed secret to current PCRs (after a
                        firmware/kernel update); safe, re-enters the password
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
  logs debug <on|off>             per-stage pipeline tracing in the daemon (sudo)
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
  camera-tune [--rounds N]        measure whether this camera can stream RGB and
                        IR at once without dimming, and store the answer (sudo)
  camera-mode                     report the capture mode in force for the
                        auto-selected pair, and where that verdict came from
  camera census [--json]          classify every camera-like device on the
                        machine, printing the evidence each classification
                        keyed on (#575; the hardware-report attachment)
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
  --json                on version, status, doctor, support-report, profiles list, models list,
                        camera census, camera diagnostics, login status, login plan/apply/
                        verify/rollback: one line of JSON on stdout, stable check ids and error
                        codes, nothing else printed
  auth test --events=jsonl [--user USER]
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
split enrollment until activation, and the client prints its reply as is. An
ordinary `enroll` against a saved split selection, without an explicit
ordinary override, refuses for the ordinary-path reason described under
[Two different refusals](#two-different-refusals). This flag names the explicit
split-enrollment entry point, which still refuses while activation is closed.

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
