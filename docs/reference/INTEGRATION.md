# Integrating with irlume

For people writing a settings panel, an installer, a status widget, or anything
else that drives irlume from another program. It covers how to call the engine,
what it promises, what it deliberately does not offer, and how to develop and
test without a face and a camera in the loop.

The contract itself, field by field, is [MACHINE-API.md](MACHINE-API.md). This
document is how to work with it.

## Call the machine API, never the human output

Every command has a human form and, where a machine needs it, a `--json` form.
The human form is written for a person reading a terminal: wording, column
widths and glyphs change when they read better. A consumer that greps it works
until the day it silently does not, and the failure looks like "irlume broke"
rather than "we parsed prose".

```sh
irlume status --json --contract 1
```

- Standard output carries exactly one JSON document, on one line.
- Diagnostics go to standard error. In machine mode it is normally empty.
- Exit 0 on success, 2 for a usage error or an unsupported contract, nonzero for
  a failed operation. The document says which; the exit code is for shells.

## The handshake

Call `irlume version --json` once at startup:

```json
{ "contract_version": 1, "engine_version": "0.13.0", "command": "version", "ok": true,
  "data": { "capabilities": ["version-json", "profiles-list-json", "status-json",
                             "doctor-json", "login-status-json", "auth-test-events",
                             "login-plan-json", "login-transactions", "models-list-json",
                             "camera-diagnostics", "camera-census", "support-report-json"],
            "contract_versions": { "min": 1, "max": 1 },
            "limits": { "max_profiles": 3 } } }
```

1. Pick a contract version inside `contract_versions` that your code implements,
   and pass it as `--contract N` on every later call. The engine refuses a
   version it does not implement before contacting the daemon and before any
   command with side effects begins.
2. Enable behaviour on the `capabilities` you recognize. Ignore names you do not
   know: the list grows, and an unknown name is a newer engine rather than a
   problem.
3. Ignore `engine_version` when deciding what to do. It is for support reports.

### Do not gate on the engine version

The tempting shortcut is a version test: match `0.6.x`, refuse anything else,
and be sure you are talking to something you tested. It fails on the first
release that changes nothing you use. The engine ships 0.7.0, your regex stops
matching, and your panel tells the user their working installation is
unsupported, entirely because someone else incremented a number.

Gate on `contract_versions` and `capabilities`. Both are promises about
behaviour. The version string is not.

## What contract 1 offers

Sixteen capability strings: fourteen command capabilities and two streaming
guidance extensions (`auth-test-guidance` and `auth-test-detailed-guidance`).
Eleven command capabilities are read-only: they never enroll, wire PAM, write
to the system, or start a capture stream. In `status --json`, camera facts come
from `irlumed`'s `Health` reply (`camera.known: true`), or from checking
whether configured device paths exist when the daemon did not answer
(`camera.known: false`), without opening camera nodes. (`camera census --json`
performs a read-only V4L2/sysfs classification without streaming; `config list
--json` and `config get <key> --json` query `irlumed` first and report their
provenance in `origin` alongside `file_state`, falling back to local
observation when the daemon is unreachable or predates `SettingsStatus`.)

The three command capabilities with capture or write effects that a consumer
should know before invoking them: `auth test --events=jsonl` and
`camera diagnostics --json` each open the camera for a bounded, gated capture,
and `login apply` (with `login rollback --apply`) rewrites the PAM stack.
(`support-report --json` itself is read-only, camera-free, and accepts only
`--since`; the human `--probe` capture flag and `--output` are rejected in JSON
mode.)

### Command capabilities

| Command | Capability | Answers |
|---|---|---|
| `irlume version --json` | `version-json` | capabilities, contract range, limits |
| `irlume status --json [--user U]` | `status-json` | daemon reachability, enrollment counts, keyring arming, recovery and TPM readiness, camera capability |
| `irlume doctor --json` | `doctor-json` | readiness checks as ids and states (always-on plus documented conditional checks) |
| `irlume profiles list --json [--user U]` | `profiles-list-json` | profile and scan display names, per-user liveness flags |
| `irlume login status --json` | `login-status-json` | login manager identity, SELinux module state, and which PAM surfaces carry face auth |
| `irlume models list --json` | `models-list-json` | every pipeline stage's model candidate (all stages closed to third-party models since ADR-0015) |
| `irlume camera census --json` | `camera-census` | read-only V4L2/sysfs classification of camera hardware, privacy shutters, and listing errors |
| `irlume camera diagnostics --json` | `camera-diagnostics` | bounded, gated daemon camera capture diagnostics; opens the camera via `irlumed` |
| `irlume support-report --json [--since D]` | `support-report-json` | share-safe, camera-free diagnostic snapshot; emits one document and creates no file |
| `irlume config list [--section S] --json` | `config-list-json` | registered settings with effective values, provenance (`origin`), `file_state`, env overrides, and apply modes |
| `irlume config get <key> --json` | `config-get-json` | provenance (`origin`), `file_state`, saved value, default, env override, and apply mode for one setting |
| `irlume auth test --events=jsonl` | `auth-test-events` | does the caller's live face match its own enrolment, as a stream of events; captures from the camera, releases nothing |
| `irlume login plan --action A --json` | `login-plan-json` | what `login enable` or `disable` would change, without changing anything |
| `irlume login apply` / `verify` / `rollback` | `login-transactions` | carry out, check, and undo a planned PAM change; `apply` and `rollback --apply` write to the system and need root, `verify` only reads |

### Streaming extensions

| Extension capability | Applies to | Adds |
|---|---|---|
| `auth-test-guidance` | `irlume auth test --events=jsonl` | non-terminal categorical framing guidance events during live verification |
| `auth-test-detailed-guidance` | `irlume auth test --events=jsonl` | finer-grained categorical coaching hints (`coaching`) alongside `hint` |

Three rules run through all of them:

**Unknown is not zero, and unknown is not failure.** Anything derived from the
daemon carries `known`, and when it is false the counts are absent rather than
`0`. A consumer that renders "could not find out" as "nothing enrolled" tells
users to enroll a face they already have. `doctor` states work the same way:
`unknown` means the check could not run, not that it found a problem. Similarly,
`config list --json` and `config get --json` report `origin` (`daemon` vs local
fallback states) and `file_state` (`readable`, `absent`, `unreadable`,
`unknown`) so a consumer never confuses an unreadable or local fallback view
with confirmed live daemon settings.

**Lists are complete for always-on entries.** Every always-on doctor check
reports on every run, and every PAM surface irlume can wire appears in
`login status` even when the service does not exist on that machine. Four
doctor checks are explicitly conditional (`camera-groups`, `pam-faillock`,
`capture-blocked`, and `model-cache`; see the conditional list in
[MACHINE-API.md](MACHINE-API.md#irlume-doctor---json)): an absent conditional
id means its emission condition was not met (or the caller lacked root), and
never proves either a pass or an unsupported engine. For always-on ids, an id
you know about and cannot find means this engine version does not have it, not
that it is fine.

**`detail` and display names are not identifiers.** `detail` is English for a
support report, and it changes. Profile display names are whatever the user
typed. Key off `id`, `state`, and the booleans.

## What contract 1 does not offer, and what to do instead

- **One mutation, and only that one.** `login apply` and `login rollback
  --apply` (capability `login-transactions`) rewrite the PAM stack, and only
  after re-deriving a plan the consumer displayed. No machine command enrolls,
  deletes a profile, or changes any other configuration; those actions run
  through the human CLI, where the user sees what is being changed. Launch it,
  or tell the user the command.
- **No push.** `auth test --events=jsonl` streams events, but only to the
  invocation that asked for them; nothing in contract 1 pushes state changes
  to an idle consumer. Poll `status --json` when your window is visible.
- **No cancellation.** Terminating the process is the cancellation mechanism for
  this contract version.
- **No D-Bus service and no client library.** The CLI plus JSON keeps a frontend
  defect out of both the root daemon and the PAM-loaded process, and it works
  the same from C++, Rust, Python or a shell script. Spawning a subprocess and
  validating one JSON document is a small amount of code in any of them.

If you need one of these, open an issue describing the interaction, not the
mechanism. What a frontend actually needs decides whether the answer is a new
capability, a new contract, or a different transport.

## Authorization

The daemon authorizes every operation from the connecting process's credentials,
not from anything the caller claims. An operation is permitted for `root` or for
the user that owns the records. `--user` names which account to act on; it grants
nothing.

Do not pre-check whether the user may do something. Call the command and read the
error: `not-authorized` says nothing about whether the named account exists, so
this path cannot be used to enumerate accounts either.

Do not run irlume as root to "make it work". A settings panel calling as the
logged-in user is the intended shape.

## Validating what you receive

irlume publishes a JSON Schema (2020-12) for contract 1:

- in the source tree: `schemas/machine-api-v1.schema.json`
- on an installed system: `/usr/share/irlume/schemas/machine-api-v1.schema.json`

Validate against the copy the installed engine shipped. **Do not reject unknown
properties.** Fields may be added within a contract version, so a strict
validator turns a permitted engine update into a broken panel.

`scripts/machine-api-conformance.py` checks a build the way a consumer would:
envelope rules, every advertised capability actually answering, and the refusals
behaving. Point it at whichever irlume versions you claim to support, in your own
CI:

```sh
python3 scripts/machine-api-conformance.py --irlume /usr/bin/irlume
```

It needs Python 3 and `jsonschema` (Fedora and Debian `python3-jsonschema`, Arch
`python-jsonschema`). Without the validator it still runs the structural checks
and tells you which checks it skipped. Pass `--strict` in a pipeline: it refuses
to run at all without a validator, so a missing dependency fails the job instead
of turning into a green run that checked less than you think.

## Developing without a camera, a TPM, or a face

`schemas/fixtures/v1/` holds documents captured from a real engine, including the
daemon-unreachable and refusal cases. Build your rendering and error paths
against those: they are what irlume writes, which hand-written fixtures reliably
are not.

Environment overrides redirect the daemon socket and enrollment, keyring,
recovery, and template-key stores, not every privileged path. The full override
table is in
[DEVELOPMENT.md](https://github.com/archledger/irlume/blob/main/docs/architecture/DEVELOPMENT.md#sandbox-environment-overrides):

```sh
export IRLUME_SOCKET=$XDG_RUNTIME_DIR/irlume-dev.sock
export IRLUME_STATE_DIR=$PWD/dev/state
export IRLUME_KEYRING_DIR=$PWD/dev/keyring
export IRLUME_RECOVERY_DIR=$PWD/dev/recovery
export IRLUME_TEMPLATE_KEY_DIR=$PWD/dev/template-keys
```

**These overrides alone do not isolate a live daemon on a host that already has
irlume installed.** Two production paths stay fixed regardless of environment
variables:

- **Retry accounting (`crates/irlume-daemon/src/retry_throttle.rs`):**
  production builds always read and write `/var/lib/irlume/retry/<uid>.json`
  under `/var/lib/irlume` (only unit-test builds honor `IRLUME_STATE_DIR`; see
  [RETRY-ACCOUNTING.md](RETRY-ACCOUNTING.md#persistent-retry-records)).
- **Passive backend status (`crates/irlume-common/src/backend_status.rs`):**
  queries always target the fixed `/run/irlume-backend-status-v1.sock` endpoint,
  and backend selection uses fixed paths regardless of `IRLUME_SOCKET`.

Run live integration exercises inside a disposable isolated root (for example a
Bubblewrap mount namespace as in `scripts/test-machine-api-isolated.sh`) or a
disposable VM rather than relying on environment exports alone on a host with
an installed daemon. Cameras can be v4l2loopback devices fed by ffmpeg, and the
TPM can be swtpm via `IRLUME_TCTI`; DEVELOPMENT.md carries both recipes, and
irlume's own CI runs that way.

**Point these at your own isolated daemon instance only.** The
camera-substitution knobs are safe because the production daemon's environment
is set by its systemd unit, which an unprivileged user cannot change, and every
use is logged loudly. Setting them for a process that authenticates real logins
removes that property. An isolated disposable root or VM running a sandbox
daemon on its own socket is the supported shape; a test knob aimed at
`/run/irlume.sock` or sharing a live host's `/var/lib/irlume` and `/run` is not.

## Reporting a problem

Include the output of `irlume doctor --json` and `irlume version --json`, run as
your own user. Neither contains camera frames, embeddings, templates, passwords
or TPM secrets. The `detail` texts of `doctor --json` are English elaboration.
They name no account and no camera device path, with the exceptions
[MACHINE-API.md](MACHINE-API.md#security-and-privacy) lists: run as root, three
TPM checks name the accounts whose sealed envelopes they concern, and a path you
configured, such as a library, a model, or a camera path outside `/dev/video*`
and `/dev/v4l/`, is shown as you set it and can lie under your home directory.
Read the output before you attach it to a public issue; you may replace the
names. A security problem goes to the private route in
[SECURITY.md](https://github.com/archledger/irlume/blob/main/.github/SECURITY.md), never into a public issue.

## PAM credential-release retries

Update the daemon and PAM module together. For `unseal ondemand` and
`unseal facefirst`, an identity-only fallback is allowed only after the daemon
returns `UnsealUnavailable`. This means credential release was refused before
face authentication because the peer cannot unseal, the device is RGB-only,
or no keyring secret is armed. The subsequent `Authenticate` request still
enforces its own authorization and policy.

A failed face attempt, incomplete PAD evidence, throttling, transport error,
or failed secret delivery falls through to the password without starting a
second verification. A new PAM module paired with an older daemon also falls
back to the password on generic errors; it cannot safely infer permission to
retry from old error text. An older module retains its old retry behavior
until it is upgraded.

Cold credential release can use grouped sequential evidence collection for a
recognized local greeter or lock-screen service. It requires an exact measured
camera contract, both PAD models, and the normal authentication budget. The
five-sample evidence requirement, final identity and liveness checks, and
deadline remain enforced. Unknown services and privileged application or
elevation prompts do not gain access to this optimization for release.
