# Restricted nightly IR capture

`irlume-ci-capture.py` is an administrator-installed helper for a self-hosted
runner without general sudo. The workflow uses it when
`/usr/local/libexec/irlume-ci-capture` exists. Otherwise it uses the existing
noninteractive-sudo capture route. Both paths require exactly one positive emitter proof, the minimum frame
count and brightness-spread gates.

The helper accepts exactly the checked-out Git source-tree ID and IR device. It
runs a separately approved, root-owned capture ELF for six frames, with a clean
environment and a 45-second timeout. It executes the same inode whose SHA256 it
verified. Capture files stay in a root-private temporary directory, are streamed
as a bounded archive into the workflow's temporary directory, and are removed
by both sides' cleanup. It accepts no command, executable path, output path,
frame count or environment overrides. The helper does not grant authentication
or return enrolled biometric data.

## Two positive outcomes

The trace-enabled capture emits one of two exact diagnostic lines:

- `irlume: capture emitter write completed`: this capture actually changed the
  emitter control. Existing configured and known-device write paths keep this
  requirement; a failed write or `AlreadyHeld` cannot use the default proof.
- `irlume: capture emitter device default verified`: no write action was planned,
  recovery was checked without a restore write, and the open camera advertised
  a Microsoft Face Authentication control whose current value equals its own
  validated D1 default. The capability/default validator is shared with setup;
  a second current-value read rejects a change during validation. The capture
  retains its stream lock but owns no control change to restore.

The default path makes only control reads and exists only with emitter tracing
requested. It does not alter normal authentication behavior, save a config,
replay a payload, or manufacture a write. Missing, partial, repeated or mixed
positive markers fail. Both outcomes still require frame delivery and brightness
spread. These checks establish reported control state, frame delivery, and a non-flat
brightness range;
they do not establish that a host write caused an optical change. In particular,
BRIO may operate in D1 by default while NexiGo requires an actual transition.

## Raw IR rate refusals

`burst_dump` reports a delivered-rate refusal on stderr with the rejected
window, rate floor and continuity counters, then exits 3. The nightly
preserves that first failure and collects its failure diagnostics. It
does not retry a failed capture.

The burst's stream starts the way the product's fixed IR session starts.
On the measured NexiGo profile (GREY 640x360 at 1/30 on its recorded USB
endpoint), a first rate window that misses the floor gets the product's one
startup recheck (#1409): three further frames, then the next full window is
judged as usual. `burst_dump` reports each window on stderr as soon as it
is judged: the replaced window, as `irlume: burst first window refused:`,
then the window that admitted the first frame after the recheck, as
`irlume: burst rate accepted after one startup recheck:`. A rate refusal
right after the first line means the window after the recheck missed too;
a refusal after both lines means a later window missed. Either is a refusal
like any other: exit 3. The floor, the window and the single attempt are
unchanged, and the nightly adds a warning, not a retry, whenever the recheck
ran, whether the capture then passed or failed. The first session after the
camera enumerates is the measured case; a stream that stays below its floor
still fails.

The restricted route forwards the diagnostic when its approved capture
binary includes it. The helper's nonzero exit still fails the step
regardless of which diagnostic it relays.

The control contract is [Microsoft UVC Face Authentication](https://learn.microsoft.com/en-us/windows-hardware/drivers/stream/uvc-extensions-1-5#2226-face-authentication-control).
Do not infer default readiness from VID:PID, successful face unlock, absence of
errors, an already-held non-default value, or brightness alone.

## Installation and approval

Installation is an administrator operation, separate from a runner job. Do not
promote an existing runner-owned executable by merely copying and hashing it.
Build `cargo build --locked -p irlume-camera --example burst_dump` from the exact
reviewed source tree in a trusted build environment, record the toolchain and
build result, and verify that tree against the approved signed commit. Verify
the ELF interpreter, DT_NEEDED, RPATH/RUNPATH and the target host's resolved
libraries; no loader/search path or dependency may be runner-writable. The
source tree must match the checkout that the hardware workflow will test. A
merge with the identical tree can reuse approval; a changed tree cannot.

Install the following paths with root ownership and no group/other write access:

| Path | Mode | Content |
|---|---|---|
| `/usr/local/libexec/irlume-ci-capture` | `0755` | Exact reviewed helper; preserve its `python3 -I` shebang |
| `/usr/local/lib/irlume-ci` | `0755` | Approved-artifact directory |
| `/usr/local/lib/irlume-ci/burst_dump` | `0755` | Trusted capture ELF |
| `/usr/local/lib/irlume-ci/capture.json` | `0644` | Manifest below |
| `/var/lib/irlume-ci` | `0700` | Private temporary capture storage |

Every ancestor must be a real root-owned directory without group/other write
access. The helper refuses symlinks, unsafe ownership/modes, mismatched tree,
wrong device or changed executable digest before capture.

Manifest (replace placeholders with verified values):

```json
{"schema": 1, "source_tree": "<40-character Git tree ID>", "sha256": "<64-character ELF SHA256>", "device": "/dev/video2"}
```

For the runner account (`<runner-user>` below), the only required sudoers
command rule is:

```sudoers
<runner-user> ALL=(root) NOPASSWD: /usr/local/libexec/irlume-ci-capture
```

The helper itself validates its two arguments. Do not grant `env`, a shell,
`SETENV`, a runner-writable binary, or `ALL`. Keep `env_reset` enabled. Stage the
rule privately, validate it with `visudo -cf`, install it root-owned `0440`, and
validate the complete sudo policy. Confirm ordinary `sudo -n true` and an
unapproved helper source tree remain denied. Do not change runner labels to
conceal a missing privilege prerequisite.

## Qualification and maintenance

Run `test-irlume-ci-capture.py` and `../test-nightly-ir-capture.py` without root;
they do not operate hardware. Before deployment, also exercise actual root
execution with a synthetic ELF in an isolated root-owned staging directory:
valid capture/archive, environment isolation, rejected tree/device, writable or
changed ELF, missing marker, symlink output, insufficient frames, timeout and
cleanup. These integration fixtures must never use a physical camera.

After installing an approved artifact, perform a separately authorized bounded
hardware check and verify camera release and product-daemon health. Fixture
success is not physical-camera acceptance. The normal nightly remains restricted
to main and covers the complete build, tests, real TPM, camera and coverage flow.
The helper's executable is an independently built artifact of that exact source
tree; it is not claimed to be byte-identical to the runner's local build.

A new source tree intentionally requires a new trusted build and administrator
promotion. Prepare the new ELF and manifest together, keep the previous pair,
and verify the new pair before enabling it. A mismatched pair fails closed.
Do not silently approve whatever the runner has built to make CI green.

The nightly reads the world-readable manifest before it calls the helper; the
helper stays the authority. It captures the device the manifest names, which
doctor must classify as an IR node (the first IR node doctor lists is used only
on the noninteractive-sudo route). Every merge changes the source tree, so when
the manifest names another tree the capture step warns and skips the capture
until seven days after the manifest was written, and the build, tests, real
TPM and coverage still run. From then on the step fails, also on nights the
camera is away. A doctor regression, an unreadable manifest or an approved
device that is no longer an IR node fails at once, on any tree.

Before initial installation, retain a root-private manifest of created paths and
any pre-existing files. Rollback removes only the newly introduced sudoers rule
and helper/artifact paths after identity checks, or restores the previous
approved pair. It does not change product packages, enrollment, PAM, runner
services or runner labels. Keep failed qualification evidence and report the
remaining hardware gate accurately.


## Coverage prerequisites (nightly and hosted lane)

Both nightly jobs first import `elftools` and `jsonschema`, then run
`test-isolated-cli.py` before downloads, builds or hardware work. Provision
bubblewrap, a C compiler, pax-utils `lddtree`, and both Python modules in the
runner's service environment. Installing `lddtree` alone is insufficient:
`isolated-cli.py` runs it with its own Python interpreter, which must import
`elftools`. On NixOS, give the runner a `python3.withPackages` environment with
`pyelftools` and `jsonschema`, plus `pax-utils` on its service PATH. The check
exercises an empty-root sandbox with synthetic programs only; it neither
installs tools nor falls back to running the CLI on the host.

The coverage job prepares its own `cargo-llvm-cov` **0.9.1** using
`setup-coverage-tools.sh` before model fetch or loopback-camera producers start.
It builds with `cargo install --locked` into a unique directory under
`RUNNER_TEMP`, verifies the installed version, and exports its absolute path as
`IRLUME_COVERAGE_BIN`. Every coverage lane invokes that program directly so a
missing or older runner-user installation cannot change the tool used. The
runner cleans the temporary directory after the job; setup requires no sudo and
does not replace tools in the runner's Cargo home.

The hosted coverage lane (`.github/workflows/coverage.yml`) calls the same
script with one argument, `setup-coverage-tools.sh rustup`: its rustc comes
from a rustup-managed MSRV toolchain carrying the `llvm-tools-preview`
component, so the profile readers are resolved from the active toolchain's
sysroot (`<sysroot>/lib/rustlib/<host>/bin`) instead of `command -v`, and
their LLVM major versions are checked against `rustc -vV` exactly like the
system path. A missing component or a version mismatch fails setup before
any test capture; the default argumentless invocation keeps the system-Rust
behavior the nightly depends on. `test-setup-coverage-tools.py` covers both
modes with executable fixtures, including a fake rustup toolchain layout in
a temporary directory, the exported paths, and every refusal case. The
hosted lane's own shape (clean before the first `--no-report` run in each
parallel shard, a guard on every instrumented invocation, shard packing and
merging via `coverage-shards.py`, the report floor, the artifact upload, and the
aggregator shard-status check) is pinned by `test-hosted-coverage-contract.py`
and `test-coverage-shards.py`, which run in ci.yml's required `units` job beside
the nightly contract.

`coverage-shards.py` packs each hosted shard's raw profiles (merged into a
per-shard `.profdata`) and workspace executable objects (tarred with zstd to
preserve Unix execute permissions and deduplicated in favor of `deps/`), and
later validates and merges the required shards into
`target/llvm-cov-target/<workspace>.profdata` while extracting each shard's
unique objects into a shard-scoped subdirectory (`debug/shards/<shard>`) so
unhashed targets such as `deps/libpam_irlume.so` built with different feature
sets never overwrite one another for `cargo llvm-cov report` in the final
`coverage (hosted, line floor)` job.

The nightly uses an empty directory under `RUNNER_TEMP` for both
`CARGO_LLVM_COV_TARGET_DIR` and `CARGO_LLVM_COV_BUILD_DIR`. All `--no-report`
lanes and the final report share it within that job. The report scans both
Cargo artifact layouts; `clean --workspace` left instrumented binaries from
the previous layout after the runner's Rust upgrade (#1396). A fresh directory
keeps old profiles and binaries out of the measurement without deleting the
runner's shared build cache. Instrumented dependencies rebuild each night.

The eligible runner uses distribution Rust: its runner `.env` and `.path` list
`/usr/bin` before `~/.cargo/bin`, so a rustup default toolchain cannot shadow
it. Setup locates system `llvm-cov` and `llvm-profdata`, checks that their
LLVM major versions match `rustc -vV`,
and exports `LLVM_COV` and `LLVM_PROFDATA`. Missing tools, an incompatible LLVM,
a failed install, or an unexpected coverage-tool version fails setup before
any test capture. The version check is a prerequisite check; actual profile
compatibility and the existing 75% line floor are still verified by coverage.
See the [pinned tool's upstream environment contract](https://github.com/taiki-e/cargo-llvm-cov/tree/v0.9.1#environment-variables).

`python3 scripts/ci/test-setup-coverage-tools.py` exercises fresh and previously
provisioned runners, incompatible/missing LLVM, failed installation and wrong
tool versions using executable fixtures. It neither installs real tools nor
opens hardware. For a version update, also run a real tiny instrumented Rust
test and `report --summary-only --fail-under-lines 75` as the runner account
with the exact new setup, before qualifying the full nightly again. Keep the
shared capability selectors, named-test guards and coverage threshold intact.


The CLI capture coverage lane requires all six supported command scenarios by
name. The former seventh scenario exercised `meshprobe`, intentionally removed
with eye challenges in PR #502; its stale numeric minimum survived that removal.
`python3 scripts/ci/test-nightly-coverage-contract.py` executes the actual
workflow guard: all supported scenarios must pass, and seven unrelated or
substituted successes cannot hide any missing required scenario. It also checks
zero selection and propagation of a failed test command. Retiring a supported
command requires an explicit review of this named contract and its fixtures.

## CI health alert

`ci-alert.py` is the logic of `.github/workflows/ci-alert.yml`. It watches every
workflow file with an `on.schedule` trigger, except its own, and reads the
schedules itself, so a new scheduled workflow needs no edit here. It accepts
only the block style the workflows use (`schedule:` then `- cron:` lines) and
reports any other form as an alert rather than skipping the file. Finding no
scheduled workflow at all (a wrong path, a sparse checkout) exits 2 and changes
no issue.

A workflow alerts when its latest completed run on main did not succeed, or
when its latest success is older than the longest gap between its cron firings
plus one day (48 h daily, 8 d weekly, 32 d monthly). Pull request runs are not
runs on main, even from a fork's branch named main. Skipped runs, and cancelled
runs that a newer run replaced, give no verdict; a cancelled run with no newer
run does.

`python3 scripts/ci/test-ci-alert.py` runs the workflow's step as written
against a fake `gh` and the repository's real workflow files, including the
2026-09-15 to 09-24 advisory audit failures and a runner that stays offline. It
needs `jq`, and compares the schedule reader with PyYAML: locally the
comparison is skipped when PyYAML is missing, under Actions the test fails.

## Auto-label

`auto-label.py` is the logic of `.github/workflows/auto-label.yml` (issue and
pull request events) and `auto-label-sweep.yml` (hourly sweep, manual sweep or
backfill), and `.github/labels.toml` holds every label of the repository with
the rules that apply it: changed paths for pull requests (any file, or every
file for the labels a change is only sometimes about, such as tests, CI and
docs), the words of a conventional title prefix, a pattern searched in an
issue's title, and the bug report's Area answer. Issue bodies are not read,
since pasted `irlume doctor` output names every subsystem. A label added to
the file is created on the next run; editing one on GitHub is not undone, and
a run that finds a label another run just created carries on. To change what
gets labeled, edit the file and extend the cases in the test.

The bot only adds labels, and does not add back one that anybody removed from
that issue or pull request. The event workflow runs the script and rules of
the default branch, so a pull request that changes them takes effect only
once merged. Same-repository pull requests and every issue are labeled when
opened or edited, judged as they are when the run starts (an event's own
copy may be older); a fork's or Dependabot's pull request runs `pull_request`
with a read-only token, so the sweep labels it instead. Each sweep covers
every open item plus everything updated in the last 3 hours, so a late or
missed sweep loses nothing, and as the only scheduled half it is what
`ci-alert.yml` judges. A manual run sweeps, or backfills every issue and pull
request from oldest, as a dry run unless told otherwise. A backfill paces
itself at 5 s per request (720 an hour, leaving the other workflows part of
the token's shared 1,000), reading lists a page of 100 at a time, waits out a
spent allowance until it resets, and names its resume point (`from`), the
first failed item if any. GitHub lists at most 3,000 files of a pull request;
past that, the labels any listed file earns are added and no every-file rule
is applied.

`python3 scripts/ci/test-auto-label.py` runs both workflows' steps as written
against a fake `gh` that pages like GitHub, the real rules file and the real
issue form, with titles and paths of real issues and pull requests. It also
pins the workflows' shape: no `pull_request_target` or `workflow_run`
trigger, the event workflow on the default branch's code, only the sweep
scheduled, least-privilege permissions, and no expression inside `run:`.
The step and shape cases need PyYAML: they skip locally without it and fail
under Actions.

## Static website (`irlume.org`)

`check-site.py` validates `site/` and stages the deployable output for
Cloudflare Pages (`python3 -B scripts/ci/check-site.py --build _site`).
`--check` verifies that every HTML page under `site/` and `site/app.js` match
`Cargo.toml`'s version (including JSON-LD `softwareVersion`) and release
download paths, list every measured USB ID in `docs/hardware/fleet-evidence.json`
on both `/` and `/hardware/`, reference only existing local assets, internal
links, and repository docs, carry a strict `'self'`-only Content Security
Policy without executable inline scripts/styles or external CDNs, keep
`robots.txt`, `sitemap.xml`, and Cloudflare Pages `_headers` valid and in sync,
and contain no Unicode em dashes. `--build <dir>` refuses symlinks,
repo-overlapping paths, and existing non-empty directories (remove `_site`
explicitly before rebuilding locally), then copies `site/` plus the shared
`docs/assets/irlume-demo.gif` into `<dir>` and verifies every referenced asset
and internal link is present in the staged tree.

`python3 -B scripts/ci/test-check-site.py` runs `check-site.py` against the
real repository and mutation fixtures (stale version, missing camera ID,
external script, inline script/style, invalid JSON-LD, query-only link
resolution, broken doc/internal link, robots/sitemap/headers drift, and em
dash).

`notify-indexnow.py` (invoked by `.github/workflows/indexnow.yml` on `main`
pushes touching `site/**` and manual dispatch) reads the public key file and
canonical `(<loc>, <lastmod>)` entries from `site/sitemap.xml`, waits for the
commit's `Cloudflare Pages` check run (`cloudflare-workers-and-pages`) to
succeed and for live `https://irlume.org/sitemap.xml` plus the key file to
match the expected entries, and submits the batch to IndexNow.
`python3 -B scripts/ci/test-notify-indexnow.py` verifies key discovery,
canonical entry parsing, payload construction, deploy check polling, and
metadata-aware live sitemap polling offline.
