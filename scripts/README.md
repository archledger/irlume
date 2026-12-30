# scripts/

Grouped by **who runs them**, because that is what decides whether a path can
move. Anything CI, a packaging lane, or a user calls stays at the top level:
`run-tests-guarded.sh` has about 40 references and `fetch-models.sh` about 30,
and **`install.sh`'s URL is published** in the README and on the Copr and PPA
pages, so it must never move.

## Release and packaging

| Script | What it does |
|---|---|
| `install.sh` | The one-step installer users run via a published `curl` URL. Detects the distro, installs from Copr, the PPA, the AUR or a checksum-verified `.deb`, and wires nothing into PAM. |
| `test-install-script.sh` | Tests the channel `install.sh` chooses on Ubuntu, Debian and a derivative, and what it prints and its exit status: a success on Ubuntu and Debian, failures there and on Fedora and Arch, the verification failures, where to report a problem, a daemon that is not active, and what a run leaves in its temporary directory. Stand-ins on `PATH`: no network and no root. |
| `install-host.sh` | Installs a locally built checkout onto this host: binaries, models, systemd service and socket units, tmpfiles, polkit, desktop integration, camera profiles, conditional AppArmor policy, LightDM integration, and the retry-reset PAM service if missing, then enables or restarts services. Does not enable face auth on existing login PAM stacks. For developers, not users. |
| `fetch-models.sh` | Fetches the ONNX weights from the `models-v2` release and verifies each sha256. Replaces `git lfs pull` for local checkouts and Debian/PPA builds (Arch `PKGBUILD` and `nix/package.nix` fetch weights independently). |
| `build-ppa-source.sh` | Builds the Ubuntu PPA **source** package. Launchpad's builders have no network, so the orig tarball carries vendored crates and the bundled runtime. |
| `verify-ppa-publish.py` | Waits until a PPA upload is actually installable. `dput` saying "Successfully uploaded" only means Launchpad accepted it; build and publication happen after, and fail silently. |
| `build-tflite-runtime.sh` | Builds the bundled TFLite C runtime from a pinned TensorFlow tag (`--check-floors <library>` runs the fail-closed symbol-floor gate standalone). Google publishes no stable Linux C-API artifact. |
| `update-tpm-ek-anchors.py` | Refreshes the TPM vendor CA certificates irlume ships for the `tpm-endorsement` check (ADR-0036) from the vendors' own HTTPS PKI pages, verifies every intermediate chains to a listed root, and rewrites `crates/irlume-core/tpm-ek-anchors/` and the generated `shipped.rs`, keeping (as retained) any certificate its URL stops serving; `--check` verifies offline. Run before each release; CI runs `--check` and `test-update-tpm-ek-anchors.py`. |
| `build-tflite-runtime-container.sh` | Runs `build-tflite-runtime.sh` inside `ubuntu:22.04`, the oldest system the universal `.deb` advertises, so the glibc and libstdc++ floors hold. |
| `build-ort-runtime.sh` | Builds the bundled ONNX Runtime for Linux x64 from the unmodified upstream source at a pinned tag and commit, with upstream's own flags and `--no_telemetry`, and puts the gate on the packed archive before it is done. Its output is not claimed to be bit-reproducible; the recipe, the published digest and the gate on the published file are the trust chain (ADR-0044). |
| `build-ort-runtime-container.sh` | Runs the above inside `ubuntu:22.04` pinned by digest, as an ordinary user. The wrapper downloads nothing and mounts the model weights, which must already be there; the build inside needs the network. `ort-runtime-smoke.c` beside it loads the archive's runtime by its path, as irlume does and after the telemetry switch is set, and runs one inference through API level 24; a library that gives no API table or version is refused. The build runs it on its own archive. |

## Checks that CI runs

| Script | What it does |
|---|---|
| `run-tests-guarded.sh` | Runs a test command and fails if it selected no tests. `cargo test <name>` exits 0 when the filter matches nothing, which reads as a pass. |
| `fetch-ort.sh` | Fetches the ONNX Runtime tarball CI loads through `ORT_DYLIB_PATH`, checks its pinned sha256, and only then unpacks it. Every CI job that needs the runtime calls it; `test-fetch-ort.sh` covers it without the network on every PR. |
| `check-ort-runtime.sh` | Proves on the file that a bundled ONNX Runtime carries no telemetry: seven checks on every ELF file of the tree, at any depth, of its archive, of a directory unpacked from it or of one library; the path given is never a link, non-regular entries other than directories and links fail, every ELF must be ELF64 little-endian x86-64, what it cannot read fails, a link in the tree must lead to a file in it, and `lib/libonnxruntime.so` has to lead to the file that exports `OrtGetApiBase`. The build runs it on what it packs, before and after packing. `test-check-ort-runtime.sh` covers each check with a compiled fixture that breaks only that one; `test-build-ort-runtime.sh` covers the build scripts' argument check, model check, source pin, the checks that the source and its submodules are what they claim, and the floors; neither needs a network. |
| `test-build-tflite-runtime.sh` | Covers `build-tflite-runtime.sh`'s `--check-floors` fail-closed symbol checks (real `objdump`, compiled ELF fixtures and stand-in `objdump`), CLI argument handling and backward-compatible invocation without a build or network. |
| `check-packaging-parity.sh` | Every systemd unit and AppArmor rule must ship in every lane, every lane must agree on the version, and CI, the lanes and the developer guide must check the same ONNX Runtime sha256. |
| `test-systemd-boot-order.py` | Pins the packaged daemon/reconciliation startup order without changing services, preserving boot activation and disabled-daemon behavior. |
| `check-action-pins.sh` | Enforces SHA-pinning on every GitHub Action `uses:` reference; no exceptions. |
| `check-agents-md.py` | Fails when an `AGENTS.md` cites a path git no longer lists, has a broken relative link or an unclosed code fence, or lists a gate command the `check` job in `ci.yml` no longer runs. Needs PyYAML (`python3-yaml`); `test-check-agents-md.py` covers it. |
| `gkr-token-waiter-check.sh` | Drives the release `irlume-gkr-unlock` against a real `gnome-keyring-daemon --login` in a throwaway home and private bus: the token must arrive only once gnome-keyring is initialized, with no unlock prompt, and never to an impostor. One case sends a login password with `--password` to a keyring keyed to it. A missing tool fails it. |
| `ir-node-from-doctor.sh` | Names the IR capture node from `irlume doctor` output, so the nightly hardware suite can point `burst_dump` at it; given a node (the capture approval's device), it requires that node to be classified IR. Separates "no camera" from "no IR camera" from "this no longer parses", which the inline version it replaces could not. `--self-test` runs on every PR. |
| `machine-api-conformance.py` | Checks a build answers contract 1 the way `docs/reference/MACHINE-API.md` says. Written for consumers, so it needs only Python 3 and an irlume binary. |
| `capture-machine-fixtures.py` | Regenerates `schemas/fixtures/` from a real engine, so consumers develop against documents irlume actually emitted. |

## Diagnosing one machine

Run by a maintainer against a specific box, usually while chasing a report.

| Script | What it does |
|---|---|
| `diagnose-missing-camera.sh` | Read-only evidence collection for a camera that stopped appearing after irlume wrote to its UVC extension units (#159). Changes nothing. |
| `gkr-token-check.sh` | Proves the GNOME keyring token handoff against a real `gnome-keyring-daemon` without touching the caller's own login keyring. |
| `kwallet-handoff-check.sh` | Proves a key irlume derives opens a wallet a real `ksecretd` guards, handed over by the helper irlume ships. |
| `login-transaction-container-test.sh` | Exercises `login apply` / `verify` / `rollback` against a throwaway PAM tree in a container. |
| `tpm-pcr-race-swtpm.sh` | Reproduces `TPM2_RC_PCR_CHANGED` in a software TPM and proves the retry rescues it. |
| `timing-report.py` | Summarises camera capture timings from daemon debug logs. |
| `deploy-keyring-unlock.sh` | Stages a rebuilt daemon, PAM module and CLI onto a test box, loads the SELinux policy the greeter needs, edits the `plasmalogin` greeter and KDE lock-screen PAM stacks (`--revert` restores them), and restarts the daemon. |

## `hardware/`: attended hardware procedures and companion tests

Most scripts here are manual procedures run by hand on a machine with real
camera hardware. CI runs `test-run-slice4-hardware.py` and
`test-validate-slice4-hardware.py` against local fixtures, and
`wait-camera-ready-test.sh` is a standalone local regression test that needs
no hardware.

| Script | What it does |
|---|---|
| `emitter-capture-evidence-test.sh` | Records what ADR-0031 §4 requires before the built-in emitter table gains a camera: the capture path's D1 write, its read-back, the bursts' D1 proof and the restore, in one face authentication. Writes nothing to the camera itself. Lists the ThinkPad T480 IR camera (#887). |
| `emitter-journal-hardware-test.sh` | Hardware validation for the IR emitter undo record (#181). |
| `emitter-journal-container-test.sh` | The same undo record against a throwaway state directory, no camera needed. |
| `emitter-journal-strace-test.sh` | Proves from syscalls that the undo record is durable **before** the camera is written to. |
| `emitter-journal-powerloss-test.sh` | Does the record survive a real power loss? Uses `sysrq-trigger` for an immediate reboot: no sync, no unmount. |
| `emitter-journal-portmove-1-leave-record.sh` | Stage 1: leave an unresolved undo record at one USB port. |
| `emitter-journal-portmove-2-at-other-port.sh` | Stage 2: same camera at a different path. Byte-for-byte what a *second unit* of the same model looks like, which is the case that must be refused. |
| `emitter-journal-portmove-3-back-home.sh` | Stage 3: back at the original address, where the promise made in stage 2 must be honoured. |
| `emitter-journal-two-cameras-test.sh` | Two IR cameras on one machine: does either one's setup destroy the other's undo data? |
| `emitter-override-per-stream-test.sh` | Does an `IRLUME_IR_EMITTER` override reach the camera on every stream, or only the first after a daemon start? (#168) |
| `emitter-selfclear-test.sh` | Does a control set once before streaming stay set for a whole capture window? (#168) |
| `emitter-stream-record-hardware-test.sh` | The per-stream emitter record, on real hardware. |
| `wait-camera-ready-test.sh` | Standalone local regression test for `wait-camera-ready.sh` (sourced by `emitter-stream-record-hardware-test.sh`) using a fake CLI and socket, no hardware needed. |
| `test-run-slice4-hardware.py`, `test-validate-slice4-hardware.py` | Local fixture tests for the Slice 4 hardware runner and validator; CI executes both in `ci.yml`. |

## `research/`: the instruments behind the published numbers

Each is referenced from the write-up whose figures it produced, so start from the
document in `docs/pad-results/` or `docs/recognition-results/`, not from here.

| Script | What it does |
|---|---|
| `analyze-landmark-relief.py` | Recomputes every number in the landmark-relief report from the corpus, so an edited figure fails. |
| `check-occluder-report.py` | The same idea for the occluder report, whose corpora the script above cannot consume. |
| `landmark-relief-corpus.py` | Derives the committed corpus from landmark CSVs. The raw frames are infrared images of the operator's face and are deliberately not committed. |
| `mp-face-detector-bench.py` | Runs Google's MediaPipe FaceDetector over the stage-3 corpus, so no hand-rolled decode can flatter itself. |
| `capture-stage3-segment.sh` | Captures one stage-3 corpus segment: positioning lead-in, then paired RGB and IR frames. |

## `ir-evaluation/`: attended, non-granting IR-only evaluation

The [contributor harness](ir-evaluation/README.md) validates an explicit Linux host
configuration, performs camera-free preflight and supervises one attended scan.
It retains categorical outcomes, stage timings and descriptor-release evidence in
a durable local ledger. It does not enable IR-only login or issue a qualification
verdict. Its offline tests use synthetic records and harmless subprocesses.
