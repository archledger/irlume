# Machine API schemas and fixtures

`machine-api-v1.schema.json` describes every document an irlume machine-mode
command (`--json`) writes under contract version 1. It is JSON Schema 2020-12.
Packaged builds install it at `/usr/share/irlume/schemas/`, so the schema and
the engine that implements it are never a version apart on a user's machine.

Validate against the copy your engine shipped, not against a copy from a
different release.

The [generated reference](../docs/reference/SCHEMAS.md) summarizes the schema
shapes. Refresh it with `python3 -B scripts/ci/sync-docs.py` from the repo
root after changing a schema. The [Machine API](../docs/reference/MACHINE-API.md)
documents how to interpret the fields and lists the doctor check IDs.

## The schema allows properties it does not describe

Fields may be added within a contract version, so the schema does not close its
objects. A consumer that rejects unknown properties will break on an engine
update the contract explicitly permits. Removing a field or changing its meaning
is what requires a new contract version, and a new contract gets its own schema
file beside this one.

`scripts/machine-api-conformance.py --strict` closes the objects for irlume's own
CI, where an undescribed property should be a decision rather than a surprise.
`--strict` also refuses to run without a validator, so a missing dependency
cannot turn into a green run that validated nothing.

## Fixtures

`fixtures/v1/` currently holds documents captured from a real engine across
eight historical command families (version, status - including one with the
daemon unreachable -, doctor, profiles.list with and without IR scans,
login.status, models.list, camera.census, and the auth.test NDJSON event
stream) plus the three refusals (`daemon-unavailable`, `unsupported-contract`,
`usage-error`), and `scripts/capture-machine-fixtures.py` extends release
candidate captures with representative non-root `doctor`, `config.list`,
`config.get`, and sanitized `support-report`. They exist so a consumer can
build against documents irlume actually wrote rather than documents someone
imagined, which is a mistake that has already reached a downstream project.

The `status-observations-*.json` fixtures were captured with 0.12.0 and cover
the additive `camera.known` and `fingerprint_known` fields. The older status
fixtures remain to verify that these fields are optional within contract 1.
`camera-census.json` was captured on the same engine with physical video nodes,
covering the census's documented device paths even on camera-free CI runners.

The `*-0.15.0.json` fixtures were captured as root from the installed 0.15.0
candidate in a disposable Ubuntu 24.04 guest, after its upgrade/rollback trial.
That guest has no camera, enrollment, graphical login manager or armed wallet.
The version suffix preserves the earlier populated-profile, wired-login and
hardware snapshots as additional compatibility cases. These files keep the
capture script's bytes, including the reported engine version, apart from the
sealed-storage account name listed below.

The `*-0.16.0.json` fixtures were captured the same way from the installed
0.16.0 candidate: as root, in a disposable Ubuntu 24.04 guest, after its
upgrade/rollback trial. That guest has an emulated TPM and no camera,
enrollment, graphical login manager or armed wallet, so `doctor-0.16.0.json`
carries the checks 0.16.0 adds (TPM, boot chain, IR node access) with that
guest's values, and the same one deliberate substitution applies to their
bytes.

The `*-0.17.0.json` fixtures were captured the same way from the installed
0.17.0 candidate: as root, in a disposable Ubuntu 24.04 guest, right after a
clean install (no upgrade trial ran in that guest). That guest has an emulated
TPM and no camera, enrollment, graphical login manager or armed wallet. The
set differs from the 0.16.0 one in `engine_version` and in two `doctor` checks:
`tpm-endorsement`, which now reports the software TPM, and `sealed-storage`,
whose text now names no account, so these files needed no substitution, unlike
the 0.16.0 ones.

The `*-0.17.1.json` fixtures were captured the same way from the installed
0.17.1 candidate (`1f5d4b72`) in a disposable Ubuntu 24.04 guest right after a
clean install. The set differs from the 0.17.0 one only in `engine_version`
and in `doctor`'s `onnxruntime` check (`1.28.1` to `1.32.0`, ADR-0044).

The `*-0.18.0.json` fixtures were captured the same way from the installed
0.18.0 candidate (`b9227d15`) in a disposable Ubuntu 24.04 guest right after a
clean install. The set differs from the 0.17.1 one only in `engine_version`,
in `doctor`'s new `model-cache` check (ADR-0047), and in `version`'s additive
`auth-test-guidance` and `auth-test-detailed-guidance` capabilities.

The `*-0.19.0.json` fixtures were captured the same way from the installed
0.19.0 candidate (`f52259a5` / `a7ba0e12`) in a disposable Ubuntu 24.04 guest
right after a clean install. The set differs from the 0.18.0 one only in
`engine_version`, in `doctor`'s new `rgb-usb-streaming` check, and in
`status-daemon-running`'s additive `camera.capture_blocked` field.

The `*-0.19.1.json` fixtures were captured the same way from the installed
0.19.1 candidate (`8a9cb744` / `0dbab36e`) in a disposable Ubuntu 24.04 guest
right after a clean install. The set differs from the 0.19.0 one only in
`engine_version`.

The `*-0.20.0.json` fixtures were captured the same way from the installed
0.20.0 candidate (`dcd87ccf` / `f1ddd214`) in a disposable Ubuntu 24.04 guest
right after a clean install. The set differs from the 0.19.1 one only in
`engine_version` and `doctor`'s `model-cache` size (`949 MiB` -> `466 MiB`
with the quantized `models-v2` ViT PAD).

The `*-0.21.0.json` fixtures were captured the same way from the installed
0.21.0 candidate (`b5ce3861`) in a disposable Ubuntu 26.10 guest with an
emulated TPM (`swtpm 0.10.2`) right after a clean install. The set differs
from the 0.20.0 one in `engine_version`, `version`'s additive
`config-list-json` and `config-get-json` capabilities, `doctor`'s new
`camera-profiles` check (`0 loaded`) and no-camera `capture-mode` wording,
and `login-status` reflecting the guest's present unwired `sddm` and `kde`
PAM services.

The `*-0.22.0.json` fixtures were captured the same way from the installed
0.22.0 candidate (`2b39f408`) in a disposable Ubuntu 24.04 guest with an
emulated TPM (`swtpm`) and enforcing AppArmor right after a clean install,
using `--non-root-user` for the representative unprivileged captures. The
set adds four newly captured fixtures (`config-get`, `config-list`,
`doctor-nonroot` exercising `requires_admin`, and user-scoped
`support-report`), and differs from the 0.21.0 set in `engine_version`,
`status-daemon-running`'s additive `recovery.recovery_setup_available` and
`recovery.tpm_present` fields, `doctor`'s `info` state for unenrolled
`recovery-passphrase` and `templates` checks plus ASCII-hyphen
`stage-*-model` details and local `.deb` `install-origin` wording, and
`login-status` reflecting the guest's absent `sddm` and `kde` PAM services
(leaving only `sudo` and `polkit-1` present and unwired).

Three things are not verbatim, and all are deliberate:

- the account name in the sealed-storage detail is replaced with `user`,
  because it names the capturing machine's account, not engine text. The
  capture script redacts it before a fixture is written, and the conformance
  suite rejects a fixture that names any other account there;
- profile and scan display names are replaced with placeholders, because they
  are user text and the maintainer capturing a fixture should not have to
  publish their own. Counts, ordering and every other field are as captured;
- the host facts are one machine's. The older `login-status.json` shows a Fedora KDE box
  with plasmalogin wired, and `doctor.json` reports the checks a Fedora 44
  machine with the Copr package and an ordinary desktop user had on 0.16.0.
  Read them as shapes, not as expected values.

Regenerate before a release in an authorized disposable installation (never
from a personal host with private history), retaining historical `-0.22.0`
and earlier fixtures so contract checks continue validating both absence and
presence of additive optional fields (`tpm_present`,
`recovery_setup_available`, `requires_admin`, `event_query`, `readiness`,
`environment`, `roles_sampled`, `capture_blocked`), and read the diff:

```sh
sudo scripts/capture-machine-fixtures.py \
  --irlume /usr/bin/irlume \
  --version-suffix X.Y.Z \
  --non-root-user <disposable-user>
scripts/machine-api-conformance.py --irlume /usr/bin/irlume --strict
```

Run the capture command from a root shell (or with `sudo`) when passing
`--non-root-user`; `--non-root-user` exits `2` when invoked unprivileged
because an ordinary run already captures non-root `doctor` and user-scoped
`support-report`. Use `--version-suffix X.Y.Z` so candidate captures (`status`, root and
representative non-root `doctor`, `config-list`, `config-get`, and sanitized
`support-report`) land beside the retained `-0.22.0` fixtures without
overwriting them. Passing `--non-root-user` when capturing as root also
produces a representative non-root `doctor` fixture exercising
`reason: "requires_admin"` and captures `support-report --json` under that
ordinary user (`effective_privilege: "user"`, `account_scope: "own_and_daemon"`).
`--probe` is rejected by JSON mode and is never passed by the capture script;
probe-only evidence stays synthetic in `scripts/test-machine-api-conformance.py`.
Review every captured `support-report` fixture before committing to confirm it
contains no private host history or account evidence; never hand-edit captured
fixtures.

A fixture that no longer validates is either a schema that fell behind or an
output that changed without a contract decision. Both are worth stopping for.
