# Changelog

All notable changes to irlume are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `irlume auth test --events=jsonl --guidance` can suggest looking toward
  the camera during repeated framing misses. It reuses the verifier's
  detections and never delays a match to wait for centering (ADR-0020,
  presence retries, #1554).

- `IrCaptureStats::ambient_partner_frame` and `strobe_differential_in_bbox`
  record debug-only (`IRLUME_LOG=debug`) D1 active-strobe differential
  contrast (`mean`/`std`/`keep` of `lit - dark` inside the detected IR face
  box) when the camera's illumination metadata confirms an adjacent
  emitter-off partner frame. Telemetry only (no threshold or grant change),
  laying the empirical groundwork for an active-strobe defense against
  emissive NIR display spoofs (CVE-2025-26644).

### Changed

- On a later unlock, Irlume can use a short IR rate check even when RGB
  needs a full measurement. A delivered verification can refresh the IR
  record from 30 fresh frame intervals collected during the scan
  (ADR-0021 amendment 2026-12-14).

- The Hybrid backend checks each model against the release checksums for
  its role and loads the bytes it checked at startup and after a worker
  panic. A mismatch warns by default. Strict mode rejects mismatched core
  models and keeps affected face paths password-only for a rejected PAD
  model (ADR-0019, #346).

- Tighten `docs/reference/COMMANDS.md`, `docs/reference/TUI.md`, and
  `docs/reference/LIMITATIONS.md` into scannable tables and focused sections,
  document content-type routing rules in `AGENTS.md` and
  `.github/CONTRIBUTING.md`, and enforce zero em dashes and canonical
  terminology in curated docs through `scripts/ci/sync-docs.py --check`.

- Restructure `docs/security/THREAT_MODEL.md`, `docs/security/SECURITY_AT_REST.md`,
  and `.github/SECURITY.md` with top "At a glance" summary tables and scannable
  subsections while preserving all audit measurements, CVEs, ADR references,
  residual gaps, and inbound anchors.

- Reorganize user-facing documentation into focused quickstart, how-to,
  troubleshooting, and reference guides: split `docs/user/SETUP.md`,
  `docs/user/DISABLE.md`, and `docs/user/DEBUGGING.md` into `docs/user/KEYRING.md`,
  `docs/user/SUDO.md`, and six `docs/reference/` pages (`CONFIGURATION.md`,
  `PAM-WIRING.md`, `RETRY-ACCOUNTING.md`, `UNINSTALL-RECOVERY.md`,
  `EXPERIMENTAL-MODES.md`, `TRACING.md`), reconcile `docs/user/PLATFORMS.md` and
  sibling user guides against current behavior, refresh `README.md` and
  `docs/README.md`, and register the split pages in `scripts/ci/sync-docs.py`
  (#1558).

- `irlumed` notices when a verification client such as `irlume auth test`
  disconnects without waiting for the next 250 ms check. It removes that
  client's queued request or asks the running worker to stop at its next
  safe boundary (ADR-0027, ADR-0030 §5).

- On repeat unlocks, Irlume can check five fresh frame intervals per
  eligible stream after setting aside a faulty startup buffer instead of
  measuring 30 on both. Slow delivery still extends the check to at most
  15 intervals, then triggers a full measurement if needed (ADR-0021
  amendment 2026-12-12, #1399).

- Managed concurrent authentication now reuses the already-armed, actively
  drained camera pair across transient presence retries (`NoFace`, framing
  `Uncertain`, and `SpoofNoIrFace`) inside the grace window instead of
  tearing down and re-establishing both streams per retry (ADR-0020
  amendment 2026-12-12). Partial RGB PAD votes are cleared on every
  presence retry; Live, dark-IR, non-retryable Spoof, unmeasurable
  exposure, and required PAD execution failures still exit immediately.

- RGB capture sessions now temporarily disable `V4L2_CID_EXPOSURE_AUTO_PRIORITY`
  (dynamic frame-rate drop) when supported and active, confirming the write and
  restoring the displaced value on teardown (`IRLUME_RGB_FIXED_FRAMERATE=0`
  disables this), preventing indoor frame-rate halving (measured 15.06 fps ->
  29.76 fps on Logitech BRIO 4K, halving RGB burst and cold rate-fill time).
  Five-frame and three-frame RGB temporal median reduction also uses a
  bit-identical branchless sorting network.

- Paired RGB and IR identity inference now runs the RGB chip, its horizontal
  mirror, and the IR chip in a single `[3, 3, 112, 112]` ONNX Runtime pass
  (and standalone RGB test-time augmentation in a single `[2, 3, 112, 112]`
  pass), producing bit-identical embeddings while trimming CPU identity
  latency (~26 ms on an 8-core Ryzen 7 5700G). LiteRT keeps its single-chip
  calls.

- GitHub Discussions is re-enabled with category forms under
  `.github/DISCUSSION_TEMPLATE/` (`q-a.yml`, `hardware-distros.yml`, and
  `ideas-feedback.yml`), each opening with private security reporting and
  biometric privacy warnings. The issue chooser
  (`.github/ISSUE_TEMPLATE/config.yml`, keeping the private security contact
  link first), `.github/SUPPORT.md`, `.github/CONTRIBUTING.md`,
  `.github/GOVERNANCE.md`, and `README.md` route setup questions, working
  hardware notes, and proposals to Discussions while keeping confirmed bugs in
  Issues, and `scripts/ci/test-github-hygiene.py` now checks Wiki as the
  turned-off feature and validates discussion category forms.

### Fixed

- IR capture statistics and debug logs report the number of frames
  captured when the burst ends early, instead of always reporting the
  ten-frame limit (#739).

- Computing the five-frame RGB median no longer adds a sixth frame wait
  when it finishes during a 2 ms check and the queue is empty. Ready frames
  still go through the usual checks, and a slow median still drains the
  queue (ADR-0020, #1144, #1399).

- `irlume camera-tune` names why a probe stored no verdict: missing
  capture provenance (with each arm's failed facts) or a changed stream
  contract is no longer reported as "the probe ran in a dim scene".

- Frame illumination metadata no longer requires Microsoft metadata items
  to be a multiple of eight bytes long. On a camera that sends an item of
  another size, for example the ASUS Zenbook 14 UX3404VA (3277:0033) with
  a 12-byte vendor item before every FrameIllumination record, no frame
  was classified, `irlume camera diagnostics` reported 0 classified frames
  and `irlume camera-tune` always ended `MissingProvenance`, keeping
  capture sequential.

## [0.17.1] - 2026-12-11

### Changed

- The bundled ONNX Runtime is 1.32.0, built by irlume from the unmodified
  upstream source with Microsoft's telemetry provider left out and gated in
  the build, in CI and in every lane that bundles it. Its `LICENSE`,
  `ThirdPartyNotices.txt` and `PROVENANCE` ship in the Debian, PPA and Fedora
  packages beside the library and in the Nix package under
  `share/onnxruntime/` (ADR-0044 §2).

- No irlume program enables telemetry in an ONNX Runtime, whichever
  runtime it loads. irlume's loader commits the runtime's environment
  with telemetry disabled, and `irlume`, `irlumed` and the tests of the
  vision, auth and daemon crates set `ORT_DISABLE_TELEMETRY=1` before
  the library can initialize; the pinned `ort` binding enabled the
  provider's events by default (ADR-0044 §1).

### Fixed

- Logitech BRIO 4K (`046d:085e`) over USB 3 now requests its concurrent-capable
  `YUYV 800x600` RGB mode (with 14-frame AE warm-up for its black startup
  frames) instead of `640x480` when fd-derived USB 3 link speed is readable and
  the driver accepts `800x600` (otherwise falling back to `640x480` with 6
  warm-up frames), allowing `irlume camera-tune` to qualify concurrent RGB+IR
  capture and cutting end-to-end authentication latency.

- Standalone `irlume identify` now routes concurrent dual-camera capture through
  the same coordinated fresh-pair setup (`arm_pair_transactionally` and
  `establish_pair_rate`, with handle release before sequential fallback) as
  authentication and enrollment, preventing single-VideoControl-interface
  startup races on cameras such as the Logitech BRIO 4K.

- Concurrent RGB+IR startup no longer discards redundant RGB AE warm-up frames
  already drained during `establish_pair_rate`, and ends the parked-buffer
  preparation pass as soon as both streams have observed a sound frame before
  revoking both admissions and running the full post-park 30-delta fill (saving
  redundant startup frames on slow-RGB pairs and cold-start cameras; ADR-0021
  amendment 2026-12-11, #1399).

- `packaging/arch/build-arch-container.sh` builds the Arch release packages
  (`irlume` and `irlume-kcm`) from `packaging/arch/PKGBUILD` inside a clean,
  digest-pinned `archlinux:base-devel` container under `/build`, with a real
  `packager` and only the recipe's dependencies installed, so published Arch
  `.BUILDINFO` metadata no longer records the build account's `/home/` path,
  `Unknown Packager`, or the build host's installed package list (#1525).

- The Arch recipes (`packaging/arch/PKGBUILD` and the generated
  `irlume-git` recipe) map the home directory and the source checkout to
  `/build` with rustc's `--remap-path-prefix`, so `irlume`, `irlumed`, the
  PAM module and the keyring helpers no longer embed the build account's
  path in the source paths rustc stores for panic locations. The flags
  already passed in `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS` or
  `CARGO_BUILD_RUSTFLAGS` are kept, the two mappings are added, and the
  whole goes to cargo in `CARGO_ENCODED_RUSTFLAGS`, where a path with a
  space in it stays one flag. One behaviour changes for builds of these
  recipes: `rustflags` set in a `config.toml` (`build.rustflags`,
  `target.*.rustflags`) and a `CARGO_TARGET_*_RUSTFLAGS` variable are no
  longer read, because cargo takes its flags from the first of its
  sources and an environment variable comes first; such flags go in
  `RUSTFLAGS` (#1524).

- Release builds of `irlume` omit the compile-time `CARGO_MANIFEST_DIR`
  source-tree fallback from SELinux policy (`irlume.pp`) lookup in both
  `irlume selinux load` and `irlume login enable`, so packaged binaries
  no longer embed the build tree through that lookup, while keeping
  debug-build lookup and refusing CWD-relative policy paths (#1509).
  Source paths rustc stores for panic locations are not changed here; the
  Arch recipes map them to `/build` (the entry above). When
  `selinux load` finds no module, a release build now says to install
  `irlume-selinux` or to pass the module with `IRLUME_SELINUX_PP`; a
  debug build still says to build it in the source tree.

### Removed

- The separate Arch KCM native-dependency SBOM release asset
  (`irlume-<version>-sbom-kcm-arch.cdx.json`), which had no in-tree generator
  and recorded build-host package versions for distribution-provided Qt 6 and
  KDE Frameworks 6 libraries (#1510). Future releases ship only the per-crate
  Rust CycloneDX 1.3 SBOMs and the OpenVEX document; historical v0.14.0
  through v0.17.0 releases retain their published assets as shipped, and
  `scripts/verify-release-assets.py` continues to validate them.

## [0.17.0] - 2026-12-08

### Added

- LiteRT admission accepts Arch on systemd 262 with Plasma Login or
  LightDM. With the nightly `packaging/arch-git/PKGBUILD`,
  `IRLUME_LITERT_CAPABLE=1 makepkg` builds a local capable base that
  provides its receipt capability and payload ABI version. The signed
  `v0.16.0` release recipe refuses this opt-in.
  `build-litert-backend.sh --format archlinux` builds the matching payload
  from the one nFPM manifest, checked by
  `packaging/arch/test-litert-packages.py`. Nothing is published, the
  LightDM row was not captured live, and Arch with SDDM is not admitted
  (ADR-0043; LiteRT cross-distro design §5.5, §5.6).

- The enrollment guide gives a left or right instruction when a fresh
  position makes the direction clear. Four fixed corner marks keep all
  three marker sizes readable, and one count shows accepted scans
  throughout enrollment (#1435 follow-up).

- The TUI centers the enrollment cue and countdown above a live framing
  guide and scan progress. The guide stays through approval, capture,
  and the result. A fresh mirrored position and distance marker comes
  from frames the daemon already assesses, without sending webcam
  images or facial landmarks.

- Stage a private optional Debian LiteRT payload tied to the exact capable
  base receipt. Standard packages ship Hybrid without the receipt. The legacy
  downgrade check refuses unconfirmed Hybrid, retained LiteRT state, or
  pending account-wide removal (ADR-0043 §4, §7).

- TUI Preferences shows the configured and confirmed active inference
  backend and lets an administrator select LiteRT or restore Hybrid after
  machine-wide confirmation (ADR-0043 §6, §8).

- `irlume auth backend preflight litert` checks the supported Debian 12
  install and LiteRT payload without using a camera or changing units.
  `irlume auth backend set litert --yes` selects LiteRT for every account;
  `set hybrid --yes` restores the default without deleting either backend's
  enrollments (ADR-0043 §6, §7).

- `irlume auth backend status` shows the configured inference backend and
  confirms an active engine only when the running daemon reports a matching
  selection. Reading status never starts the daemon (ADR-0043 §8). The
  private LiteRT-capable base requires the trusted selector path and, where
  the configuration directory exists, a shared engine lease even when the
  selector is absent. Ordinary packages with no selector keep the stock
  start-up (ADR-0043 §2, §3).

- `irlume profiles delete --all` removes both face enrollment stores for one
  account with whole-profile approval, without changing retry or wallet state.
  Named profile and scan operations keep their single-store scope (ADR-0024).

- `irlume trace explain` summarizes recorded IR face-region clipping,
  distinguishing above-limit saturation, measurements within the limit,
  and insufficient evidence. It does not test exposure controls
  (ADR-0008, diagnostic trace contract; #1399).

- The reproducibility claim has a recorded scope,
  [ADR-0040](docs/architecture/adr/0040-reproducibility-scope.md): every input of a
  lane the repository controls is pinned and digest-verified, the PPA
  orig tarball is packed deterministically, and no lane is certified
  bit-for-bit reproducible. A [build reproducibility
  guide](docs/security/REPRODUCIBILITY.md) documents what every lane pins
  (compiler, crates, model weights, ONNX Runtime, container base
  images), how the PPA orig tarball is packed deterministically from
  the release tag's commit date, what is not claimed (no released
  binary has a bit-for-bit rebuild comparison; the PPA orig tarball has
  a published two-host one), and how a third party rebuilds each
  channel and what to compare (ADR-0040 §1, #1366).

- Diagnostic trace schema 6 reports how each stream's delivered-rate
  window was established after a concurrent pair's `rate_establishment`:
  one `rate_evidence` record per stream with the decision (`full_window`,
  `stale_full_window`, `disabled_full_window`, `probe_admitted` or
  `probe_missed`), the deltas the window held, the deltas a missed probe
  had collected, and when the stream's own collection began and how long
  it took relative to the pair fill (ADR-0021). `irlume trace explain`
  prints the records, so one trace shows whether a slow first attempt paid
  the full window because the daemon had just started, because the last
  completion was over 24 hours old or because the continuity probe
  missed, and whether both windows were collected at once (#1399).
  Schema 5 and older subscribers omit the records; the recorder now
  requests schema 6, which a daemon started before the upgrade refuses as
  an unsupported schema until it restarts. `irlume trace analyze` still
  reads schema 5 traces. Capture, decisions and the sequential routes'
  records are unchanged.

### Changed

- Update `edgefirst-tflite` and `edgefirst-tflite-sys` from `0.11.1` to
  `0.11.2` and `flate2` from `1.1.10` to `1.1.11`, refresh the tracked
  per-crate CycloneDX SBOMs to match `Cargo.lock`, and preserve the exact
  registry pin, checksum guards, `zip >= 9.0.5` floor, and pinned CPU
  TFLite runtime integration (#1103, #1339,
  `docs/research/tflite-0.11.2-audit.md`).

- LiteRT admission on Debian 12 with LightDM checks the loaded unit's
  required properties and verifies Irlume's drop-in and
  `pam_irlume_view.so` against their package records. It validates the
  generated private PAM view separately and checks that running LightDM
  has mounted it and its source directories. Prepare a missing view for
  stopped LightDM with `sudo irlume login lightdm-prestart lightdm.service`.
  If preflight calls for a LightDM restart, save your work first: the
  restart ends active graphical sessions. Admission also
  refuses a host whose libc or libstdc++ defines symbol versions below the
  payload runtime's floor, read from `/usr/lib`, so a Debian 12 host
  without merged `/usr` is refused for LiteRT. Hybrid reads neither (ADR-0043;
  LiteRT cross-distro design §5.6).

- The LiteRT backend admission reads one table of distribution families,
  systemd majors and display-manager rows. `irlume auth backend status` and
  TUI Preferences show the tier that admission gives this system, read
  without root or a package lock: Debian 12 with LightDM shows "admitted,
  not yet live-qualified", and stays at that tier even when a qualification
  record exists, because it is a LightDM private-view row and its
  view-aware digest is not specified yet (ADR-0043 amendment 2026-12-01;
  LiteRT cross-distro design §5.1, §5.2).

- The raw IR burst (`burst_dump`, the nightly's camera stage) starts the
  way the product's fixed IR session starts: on the measured NexiGo
  profile, a first rate window that misses its floor gets the product's
  one startup recheck (#1409). Each window is reported as soon as it is
  judged (`irlume: burst first window refused:`, then `irlume: burst rate
  accepted after one startup recheck:` when the first frame after the
  recheck is delivered), so a later window's refusal is told apart from
  the recheck window's; either still exits 3. The floor, the window and
  the single attempt are unchanged; the nightly adds a warning whenever
  the recheck ran, also when the capture then fails, and still does not
  retry a failed capture (#1430). The `burst_dump` summary's delivered
  rate now spans the delivered frames; it counted the startup dequeues.

- Login & Apps shows IR-backed face and consent guidance only when fresh
  daemon and camera observations confirm the configured RGB+IR pair.
  Missing or stale observations keep the password fallback guidance
  without changing wiring or authentication (ADR-0030 §1, #1413).

- Face setup and login-wiring reviews explain the lower assurance of an
  observed webcam-only configuration and limit it to supported lock screens
  after sign-in. Password fallback and authentication policy are unchanged.
  (ADR-0030 §1, #967)

- Paired face-authentication requests stop grace retries on a recorded
  required IR PAD execution failure, with earlier password fallback and an
  unavailable situation instead of framing or no-IR-face retry advice.
  These failures add the existing short strike and keep their reserved
  request charge; existing terminal refusals retain precedence (ADR-0019
  and ADR-0020, amendment
  2026-11-17).

- The PPA container route builds with a pinned Rust toolchain: instead
  of the Ubuntu archive's `cargo`/`rustc`, the container installs
  rustup-pinned `RUST_VER` (1.88.0, the same pin the universal `.deb`
  lane uses) from a checksum-verified `rustup-init` (`RUSTUP_VER`, both
  container lanes) beside its digest-pinned base image; the archive
  packages stay installed only to satisfy the source package's
  Build-Depends, which Launchpad's own builders re-check, and `RUST_VER`
  is passed through by both callers when set. `--no-modify-path` keeps
  the installer from writing an rc file into the source tree, which the
  first published comparison carried inside the orig by mistake. For
  tag v0.16.0, two runs of the route on two machines (podman rootless
  and Docker rootful, same image and toolchain pins,
  `SOURCE_DATE_EPOCH` from the tag) produced a byte-identical
  `irlume_0.16.0.orig.tar.gz`, and docs/REPRODUCIBILITY.md publishes
  the comparison (ADR-0040 amendments of 2026-11-14, #1366).

- Release provenance comes from GitHub artifact attestations
  (`actions/attest-build-provenance`, SHA-pinned) instead of the
  unmaintained `slsa-github-generator` reusable workflow, which had to be
  referenced by a version tag and was the repository's last unpinned
  workflow reference. Releases still attach the signed bundle as the
  `multiple.intoto.jsonl` asset, covering every `SHA256SUMS` entry (packages
  plus the SBOM and VEX documents, as before). Verify releases with
  `gh attestation verify <package> --repo archledger/irlume` (add `--bundle
  multiple.intoto.jsonl` for offline checks); releases up to and including
  v0.16.0 still verify with slsa-verifier.

- The tracked CycloneDX SBOM documents in `crates/` are refreshed to the
  current tree by the new `scripts/refresh-tracked-sboms.py`: components now
  carry version 0.16.0, `irlume-core` and `irlume-liveness` no longer list
  the removed `irlume-vision` dependency, and no local checkout paths remain
  in bom-refs or package URLs (#1346).

- CI parses the issue chooser's `.github/ISSUE_TEMPLATE/config.yml` and
  checks the shape GitHub documents for it (a boolean
  `blank_issues_enabled`, and contact links that each carry a name, an
  http(s) URL and about text), and checks that the curated documents
  (`README.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `SECURITY.md`,
  `docs/*.md` and the issue templates) link no repository feature that
  is turned off, so a YAML mistake in the chooser, or a link to
  Discussions, turned off with #1347, fails a check instead of shipping
  quietly. The `vision` label's description in `.github/labels.toml`
  now matches the label's text on GitHub, which changes nothing there:
  the file sets a description only when it creates a label (#1346).

- The name of a process holding a camera is shown the way irlume shows
  text a camera reports: on one line, with control characters, line
  separators and the zero-width and text-direction formatting characters
  as spaces, and at most 64 characters. A name that is not valid UTF-8,
  as when the kernel's 15-byte limit for a process name ends inside a
  character, keeps its readable part, with U+FFFD in place of the rest.
  This covers the camera-busy texts, the `irlume camera census` and
  `irlume doctor` rows, the `detail` of `irlume doctor --json`, the
  evidence of `irlume camera census --json`, the System Settings
  module's Diagnostics and Cameras pages, and the journal line irlumed
  writes when it leaves an IR emitter alone because another application
  holds that camera. These are texts for people; no JSON shape changes.

- The System Settings module shows the detail line of each check on the
  Diagnostics page, the evidence line of each device on the Cameras page
  and its other secondary lines as plain text, so characters such as `<`
  and `&` in them appear as written.

- The release-RPM fallback of `scripts/install.sh` takes `VERSION_ID`
  from `/etc/os-release` only when it is all digits, as a Fedora release
  number and the N of a release RPM's `.fcN` are. Any other value, such
  as a RHEL-family `9.4`, stops the fallback before it fetches
  anything, with a message that names `VERSION_ID`. The release lane
  also downloads an asset only when the name its `SHA256SUMS` line
  gives is a plain file name, not `.` or `..` and without a slash;
  every name `scripts/verify-release-assets.py` accepts is one.

- The issue chooser's link for questions and setup help, which went to
  GitHub Discussions, is now a link to the private report form for a
  security problem, or one the reporter is not sure about, and says
  that a problem that is not a security problem and may not be a bug
  can go in a blank issue, in the reporter's own words. CONTRIBUTING.md
  and GOVERNANCE.md name issues as the place for questions, proposals and
  design discussion, and README.md and docs/VERIFY.md no longer link
  Discussions.

- The camera-busy text for a holder irlume cannot see (its scan cannot
  read every process, #207) gives a step for each holder
  `sudo fuser -v` may name: close another app and retry, wait for
  irlumed to finish and retry, or, if irlumed keeps holding the camera,
  report it (`irlume support-report` says where). It ended with "Close
  that app and retry", with no step for irlumed. The text also shows in
  the `detail` of the `capture-mode` and stream checks in
  `irlume doctor --json` and on the System Settings module's Diagnostics
  page; it is text for people, and no JSON shape changes (#1338).

- `irlume-core` and `irlume-liveness` no longer depend on
  `irlume-vision`, which neither uses; Cargo 1.100 reports both as
  unused dependencies. The fuzz workspace reached `irlume-vision` only
  through `irlume-core`, so `fuzz/Cargo.lock` no longer carries `ort`,
  `edgefirst-tflite`, `edgefirst-tflite-sys` or the `zip` build
  dependency, and `Cargo.lock` loses only the two edges. The graph tests
  in `irlume-vision` keep the reviewed-release and `zip` floor checks on
  `Cargo.lock` and now fail if `fuzz/Cargo.lock` resolves
  `irlume-vision`, either tflite crate or `zip` (#1339).

- SUPPORT.md says where to report a problem, in the same lines that
  end `irlume support-report` and human `irlume doctor` output with a
  warning or failure, with both addresses as links, and lists what the
  maintainer never asks for: your password, recovery passphrase,
  keyring token, template files or photos of you. Its sentence on the
  password fallback reads as the CLI's does. README.md links the page
  as "Problems?" (ADR-0008, support report contract, #1329).

- The documents that say what to send agree with the issue forms.
  docs/HARDWARE.md points to the Hardware report form and names what it
  asks for, no longer `irlume status`,
  `irlume camera diagnostics --json` or `sudo irlume doctor --probe`,
  a flag doctor does not read. docs/INTEGRATION.md no longer says that
  `doctor --json` holds no device paths or user names. CONTRIBUTING.md
  and AGENTS.md ask for names replaced and scores deleted in journal
  lines posted to a pull request, and docs/COMMANDS.md and
  docs/PLATFORMS.md follow the forms (ADR-0008, support report
  contract, #1329).

- "Report it privately" now gives the address of the private report
  form itself,
  `https://github.com/archledger/irlume/security/advisories/new`, in
  the lines that end `irlume support-report` and human `irlume doctor`
  output with a warning or failure, in `scripts/install.sh`, in the
  Arch, Debian and PPA package scripts and in the two issue forms. It
  gave the repository's Security page, where a reporter first had to
  find the "Report a vulnerability" button (#1329).

- The camera-busy texts for a camera only irlume holds, and irlumed's
  journal lines for a caught panic, point to `irlume support-report`
  instead of `irlume doctor` output or a backtrace that release builds
  do not print. The new camera wording also shows in the stream checks'
  `detail` in `irlume doctor --json`, in `irlume camera census --json`
  evidence and on the System Settings module's Diagnostics and Cameras
  pages; both JSON values are text for people, not for matching, and no
  JSON shape changes. The panic lines ask for the file
  `irlume support-report` writes and, only if asked, the 'panicked at'
  line without its date, host name or home folder (#1329).

- A failed `scripts/install.sh` run, whichever step failed, ends with
  where to report a problem, the private route first. A missing or
  failed signature, a key that cannot be imported and a checksum
  mismatch also say not to override verification and to report
  privately; the missing-signature message no longer names the
  override variable, which a comment in the script still documents.
  The Arch, Debian and PPA packages print where to report on first
  install, and the Debian and PPA AppArmor warnings link the issue
  chooser (#1329).

- `irlume support-report`, the TUI's Create Support Report, and human
  `irlume doctor` output that has a warning or failure, also with
  `--check`, end with where to report a problem: a security problem, or
  one you are not sure about, privately through GitHub's private
  reporting or the e-mail address in SECURITY.md, and anything else
  through the issue chooser. The lines after a report say which file to
  attach. A report made as your own user is that file. A report made
  as root can be read by root only and can list every account's
  events, so it asks for one made as your own user; with `--probe`,
  which needs root, it asks for that file or one made as your own
  user. A report made as your own user while an irlumed older than
  this irlume is still running, which does not keep other accounts'
  events out of it, says so and asks for a new one made after irlumed
  is restarted (`sudo systemctl restart irlumed`) or the upgrade is
  finished. An absolute report path inside your home prints as
  `~/...`, except for a report made as root. Doctor's closing lines
  say that doctor output shows your account name and an added
  camera's serial number, and the TUI's doctor entry that it shows
  your account name. `irlume enroll` and the TUI's enrollment say
  where to see why face sign-in stops working, and doctor's line for
  an unknown display manager asks for its name instead of linking the
  issue list. The report file, `doctor --json` and
  `support-report --json` are unchanged (ADR-0008, support report
  contract and TUI surface, #1329).

- A support report keys its qualification and runtime context tokens with a
  key drawn for that report alone and not kept: the camera rows and the
  capture section of one report still carry matching values, and two reports
  carry unrelated ones. This covers the text report, the TUI's report and
  `support-report --json`; the descriptor token, the daemon and the report
  format are unchanged (ADR-0008, amendment 2026-11-12).

- The bug and hardware issue forms open with where a security problem,
  or one the reporter is not sure about, goes: GitHub's private
  reporting or the e-mail address in SECURITY.md, not a public issue.
  They say what each output they ask for holds: the support report file
  (no frames, templates, credentials, user names, camera serial numbers,
  raw device paths, journal text or scores; it lists when the account
  recently used irlume and how each attempt ended, every account's
  when it is made as root or with irlume or a running irlumed older
  than 0.15.0, the kernel version and how the cameras connect),
  `irlume doctor` output (the account name and, once a second camera
  was added, that camera's serial number) and journal lines (user and
  computer names, and possibly profile names and face-match scores).
  They ask for the report to be made as the reporter's own user, and
  no longer call it "sanitized and safe to share" (ADR-0008, support
  report contract, #1329).

### Fixed

- The upgrade validation procedure asks for the old reader's observed
  behaviour after a downgrade instead of an expected refusal for every
  release pair, and names the release its sealed-state finding was
  established for (0.16.0 against 0.15.0). What a downgraded 0.16.0
  daemon can still open after 0.17.0 is recorded with the release
  evidence (`docs/architecture/UPGRADE-VALIDATION.md`).

- LiteRT status stays admitted when it skips an admission check, even if a
  matching qualification record exists. Login wiring exits with an error
  if it cannot save or remove the PAM recipe record and says that applied
  PAM changes remain in place (ADR-0043 §6).

- LiteRT preflight verifies that a running LightDM has mounted the prepared
  private PAM view and its source directories. It asks for a LightDM restart
  when those mounts cannot be verified. Switching back to Hybrid is unchanged
  (ADR-0043 §6).

- LiteRT admission checks the PAM services and remote-seat settings of the
  running LightDM launch against its private view. The check uses the stock
  managed-start hooks and their configuration-read rules. On Arch, mount
  dependencies must also match mount units systemd loaded from files
  (ADR-0043 §6).

- `irlume doctor` and the journal name known software TPMs behind
  irlumed's transport. Hardware needs the offline endorsement check
  to pass; a device node alone proves neither kind. The classification
  is advisory (ADR-0036, #1461).

- An enrollment or added-camera store that does not parse is named by the
  kind of failure, with its line and column when the parser reports them,
  for example "protocol: the enrollment file does not parse: its contents
  do not match the format", instead of the parser's message, which quoted
  a value from the file. `ListProfiles` and the other requests that return
  the storage error as it came no longer put that value in their reply or
  journal line. When these two stores' loaders find an encrypted payload
  that is not base64, they no longer name the rejected byte (#1457).

- `irlume diag`, `irlume deps` and the support report's `tpm_present` read
  irlumed's TPM as `irlume doctor` does, so a host whose TPM only irlumed
  can reach, through `IRLUME_TCTI` for example, no longer reports no TPM.
  A device node the CLI sees answers as before. Without one, a TPM
  irlumed read passes, irlumed reporting none or a TPM it could not read
  fails, and a TPM irlumed has configured that only root can verify is
  marked unverified. When irlumed gives no TPM answer, `diag` and the
  support report say unknown instead of none, and `deps` keeps its
  missing TPM row and says so. `irlume doctor`'s TPM line with no device
  node names irlumed as the reader without saying it used `IRLUME_TCTI`,
  which the CLI cannot see; its pass, fail and unknown are unchanged
  (#1460).

- Template keys seal and load through an explicit `IRLUME_TCTI` transport,
  as wallet secrets already did, on a host with no TPM device node too.
  Such a host wrote every enrollment as root-only plaintext and sealed no
  template key, so `irlume recovery setup` had nothing to wrap. With the
  transport set but unreachable, an enrollment write fails with the TPM
  error instead of writing plaintext; plaintext enrollments already on
  disk keep loading and are encrypted at the next save or by recovery
  setup. irlumed notes in the journal at start that the transport is
  configured. With no device node, `irlume doctor`'s TPM check passes
  only when irlumed reports that it read the TPM through the transport,
  fails with irlumed's reason when it could not, and is unknown for a
  caller that cannot ask. A TPM that cannot be opened through the
  transport is reported as such, naming `IRLUME_TCTI` but not its value
  (#1458).

- `irlume recovery setup` reports why it could not seal a template key for
  templates that are still plaintext: an enrollment it cannot read, or no
  TPM device for irlume to seal with, instead of skipping the step without a word and
  answering only "no template key sealed". Templates sealed under a key
  whose file is gone get the remedy `irlume status` gives
  (`irlume recovery restore`, or a re-enrollment), and nothing is
  written. A parse error is named in the reply and the journal without
  quoting the file. When irlume finds no TPM on the host,
  `irlume status` and `irlume doctor` no longer point plaintext templates
  at that command (#1455).

- `irlume auth backend set` names a malformed writer or engine lock file
  and gives the removal repair, as the daemon does; contention and an
  untrusted directory give none (ADR-0043 §3.1, #1449).

- Class an equivalent spelling of the stock socket path, such as
  `/run/./irlume.sock` or `//run/irlume.sock`, as the stock socket when
  `irlumed` inherits no listener, so a root daemon serving it takes the
  engine lease and reads the selector. A path with `..` stays private
  (ADR-0043 §2, #1453).

- Advise removing the engine lock file only when that file itself is
  malformed (another type, owner, link count or mode). An untrusted
  configuration directory still names the lock file but no longer gives the
  removal repair, which would not fix it (ADR-0043 §3.1, #1449).

- Create a missing backend lock file unnamed with `O_TMPFILE`, set its mode
  to 0600 and only then link it into place, so an owner-masking umask no
  longer publishes a mode-0000 file that a concurrent or later start refuses
  as malformed. Filesystems without `O_TMPFILE`, and hosts where a
  confinement profile refuses that link, among them the shipped AppArmor
  profile, keep the previous create-then-chmod path (ADR-0043 §3.3 and its
  amendment "a missing lock file is published with its final mode", #1449).

- A Hybrid restore that stopped a listening socket whose service was
  idle starts only the socket again, after a refusal and after the
  selection is saved, and leaves the service to socket activation. The
  reply then says the selection is saved and not confirmed active
  (ADR-0043 §6.6, §6.7 and the amendment "each unit resumes its own
  state", #1448).

- LiteRT admission refuses a unit with a `Condition*=` or `Assert*=`
  setting, or with a reverse edge that carries a stop to another unit
  (`ConsistsOf`, `RequiredBy`, `BoundBy`, `RequisiteOf`,
  `PropagatesStopTo`), and every recheck reads them again. The same pins
  apply to the restart check of a Hybrid switch: such a unit leaves the
  record removed and both units stopped
  (ADR-0043 §6.3, §7 and the amendment "conditions, asserts and reverse
  stop edges are pinned", #1448).

- Count the backend status in the TUI Preferences header's observation age:
  a stale or unavailable backend read now shows "some observations
  unavailable", and F4 lists Backend status (ADR-0030 §1.9, #1451).

- Open the TUI's new-profile name prompt after a daemon start only once the
  restarted daemon's face profile list loads, so the enrollment carries that
  listing's generation instead of being refused; a failed load drops the
  paused enrollment (ADR-0043 §2, #1450).

- Let `irlume profiles delete --all` remove an added-camera store, or its
  interrupted-publication journal, that decrypts with the account's template
  key after a legacy writer changed the primary enrollment; a plaintext store
  that names only the account is still refused (ADR-0024 amendment
  2026-11-30, #1450).

- A face-mesh crop so large that its samples pass the 32-bit pixel range
  no longer panics a debug build, and its landmarks are refused because
  those samples no longer represent the frame (#1452).

- Keep stock CLI and TUI profile changes available on ordinary installations
  with a symlinked or group-writable configuration directory when no
  activation receipt is installed and no selector entry is found
  (ADR-0043 §2).

- Leave RGB backlight compensation unchanged when the camera does not
  advertise Irlume's optional tuning value.

- IR liveness refusals suggest moving away from strong infrared light only
  when the camera observed a lit/dark pair for the selected frame. An
  unconfirmed bright reading suggests using the password without diagnosing
  the lighting. Authentication decisions are unchanged.

- Camera diagnostics say irlume cannot use Intel MIPI pipelines and
  media-controller or multi-planar-only nodes without claiming Linux does not
  expose their IR sensors. Camera admission and loopback refusal stay
  unchanged (ADR-0041 §1, #1379).

- The fixed IR startup path for the measured NexiGo N930W (`3443:c803`)
  profile can advance a below-floor startup window once before delivering
  a frame. It still requires 30 intervals at the same delivered-rate
  floor. Healthy sessions, other profiles, continuity probes and paired
  startup keep their existing behavior (ADR-0021 Decision, #1396).

- Clarify warn-first model checksum checks, strict core-model startup
  refusals and PAD cue rejection without daemon exit. Disabling required
  PAD prevents affected face grants (ADR-0013, amendment 2026-11-17; ADR-0019).

- Qualify concurrent-camera teardown documentation: cleanup attempts do not
  guarantee physical shutdown or emitter restoration. Unconfirmed stops
  retain owners and refuse further capture (ADR-0027, amendment 2026-11-17).

- Face requests report nonblocking retry-state contention as busy rather
  than suggesting administrator repair. Password fallback, account locks
  and retry accounting stay unchanged (ADR-0034 §1).

- Request replies use a pre-sized zeroizing output buffer without growing
  it during serialization. The complete JSON line still precedes final
  admission and every socket write (ADR-0027 §2).

- Unreceived worker replies now file cancelled grants and emit their
  withheld journal line once, even if the channel accepted the reply.
  Other decisions retain their recorded result and retry accounting
  stays unchanged (ADR-0030 §5).

- Early face-reply handoff retains completion data for the ordinary
  fallback path. This internal hardening keeps final admission and retry
  delivery accounting attached to unsent replies; a failed production
  handoff still has no receiver (ADR-0027 §2).

- irlumed abandons ordinary requests when their reply wait expires, just
  as it does for interactive sessions. Expired queued work cannot start,
  and cancellation asks only that request's running job to stop. Live
  status reports the stop request, not proof that work has stopped
  (ADR-0030 §5).

- irlumed detects client write shutdown even when unread input remains.
  Waiting connections stop only their own jobs, pending OS approvals are
  cancelled, and the final face-grant check withholds the reply without
  changing retry policy (ADR-0027 §2).

- Busy-camera advice no longer treats every observed non-self PID as an
  app to close: when it may be irlumed, the text says to let it finish
  and retry, otherwise close that app, and to report a persistent hold.
  Holder messages put the close, wait and report steps before a long
  device path, so irlumed's 240-character journal line keeps those steps
  and the `irlume support-report` pointer even when the path is elided.
  Unseen-holder `sudo fuser -v` advice uses the resolved camera node, not
  the pinned serial-bearing alias, and is included only when the complete
  command fits that line, never with a truncated argument (#1338).

- `scripts/install.sh` routes a hangup, interrupt or termination signal
  through cleanup that owns a verified download before its worker starts.
  An active fetch and its current download are cancelled and reaped before
  the temporary directory is removed. Package execution preserves the
  caller's input for conffile prompts, remains interruptible without
  removing the package an outstanding job may read, and cleans up before
  launch, after reaping or on ordinary failure. Completion and job-report
  files stay inside the private download directory, outside the reach of
  other users of a shared temporary directory (#1338).

- `scripts/fetch-models.sh` removes the partial `<name>.tmp` it was
  writing and prints one message naming the model when curl itself
  fails, the way a checksum mismatch already did. Before, a curl
  failure aborted the script under `set -e` and left the partial
  file behind, with no message for that model (#1346).

- `scripts/machine-api-conformance.py` refuses `/dev/v4l/` device paths in
  machine output, the spelling of a camera node by-id link, as it already
  refused `/dev/video` paths, and no longer skips the `camera-diagnostics`
  capability as one it does not know: the command operates the camera through
  the daemon, so the script now checks that its refusals (an unsupported
  contract, a usage error) arrive as one machine document, as it does for
  `auth-test-events` (#1346).

- `irlume login` and, on Omarchy, `irlume fingerprint enable` and
  `disable` keep their `.pre-irlume` copies of PAM files the same way
  and under the same names: `irlume login` keeps one before it wires
  a file in place and before `--force` rebuilds an override that has
  lines irlume did not write, and the fingerprint edits keep one of
  an existing `sudo` or `polkit-1` before they change it.
  `irlume login disable` and `irlume uninstall` move a matching copy
  back over the file. Each copy is created readable and writable by
  its owner only, then takes the owner and then the mode (set-ID and
  sticky bits included) of the file it copies, both read from the
  open file its bytes come from, and is published by a hard link, so
  it appears complete or not at all and replaces nothing. Before
  `irlume login` copies a file, it checks the file as the write that
  follows does: a symlink or a file with a second hard link, which
  that write refuses to replace, is refused before any copy is made.
  The fingerprint edits keep a copy that is already there as it is;
  when the copy cannot be made, or a symlink, a directory or a file
  with a second hard link is at the copy's name, the file is left as
  it is and the command fails with the method unchanged. They hold
  the lock `irlume login` and its reconcile unit hold while they
  change PAM, and wait while another irlume command holds it. An
  `irlume login` write whose mode and owner are known creates its
  scratch file readable and writable by its owner only.

- `irlume doctor --json` names no account and no camera device path
  (`/dev/video*` or a `/dev/v4l/` link) in a check's `detail`, as
  docs/MACHINE-API.md says of machine output. `sealed-storage` and
  `keyring-os-upgrade` named the account asked about, and
  `ir-node-access`, `capture-mode` and the two stream checks could name
  a camera device path. The account now reads "this account",
  `ir-node-access` names the camera by its USB identity, and any other
  camera device path reads `<camera node>`; the System Settings
  module's Diagnostics page, which displays `detail`, shows the same
  text. The human `irlume doctor` report still names both. Run as
  root, the `tpm-firmware`, `tpm-lockout` and `tpm-storage-keys`
  details still name the accounts whose envelopes they concern
  (ADR-0034 section 4, amendment 2026-10-16). The Security and privacy
  section of docs/MACHINE-API.md now says so, names the `node` field
  of `camera census --json`, and says that a path reported as
  configured can lie under a home directory; docs/INTEGRATION.md lists
  the same exceptions. `detail` is text for people, and no JSON shape
  changes (#1338).

- A busy camera's row in `irlume camera census`, `irlume doctor` and the
  System Settings module's Cameras page no longer ends with "Close that
  app and retry" when the holder is irlume itself, which the same row
  calls a bug to report, and no longer says another app is using the
  camera when the holder could not be seen; it gives the steps of the
  camera-busy text instead. The node scan keeps the kind of holder it
  found, not only its name. `irlume camera census --json` changes only
  in that evidence string (#1338).

- `scripts/install.sh` removes the directory it downloads a release
  package into after a download that is refused or breaks off, a
  signature or checksum that does not verify, a hangup, interrupt or
  termination signal to the installer's process group (a closed
  terminal or Ctrl-C sends one) during the download or its
  verification, a package version that does not parse, or a package
  command that fails. The directory stayed in the temporary directory
  with what had been downloaded so far, up to the whole package
  (591 MB for the 0.16.0 universal .deb). A temporary directory that
  cannot be created now stops the release lane at once, with its own
  message (#1338).

- `scripts/install.sh` says the machine side is ready only when
  `irlumed.service` is active. For any other state it gives the state
  on one line, how to see why and where to report, and still exits 0;
  it used to print "ready" for a stopped or failed daemon, with the
  state split over two lines (#1329).

- On the release-RPM fallback of `scripts/install.sh`, a download or
  verification that fails is no longer followed by a line saying the
  latest release has no RPM for that Fedora release; the line now says
  no verified RPM was found and points to the reason above it (#1329).

- An unseal that the TPM refuses on its policy reads the PCRs for its
  diagnosis on the TPM conversation that is already open, instead of
  opening a second one beside it (ADR-0026, #1320). On the raw device the
  second open failed with EBUSY: the TSS library logged three TCTI error
  lines ahead of irlume's own message, and the read went through the
  resource manager. Where no second transport could be opened
  (`IRLUME_TCTI` naming the raw device, or no usable `/dev/tpmrm0`), a
  moved PCR was reported as a plain TPM error; it is now named there too,
  with the daemon's PCR-drift hint. The message that names the moved PCR
  is unchanged, and the TSS library still logs the refused command itself.

### Security

- Move `rsa` from 0.10.0-rc.22 to 0.10.0 in both the application and fuzz
  lockfiles, with `crypto-bigint` 0.7.11, which it requires. 0.10.0 is the
  first `rsa` release outside the range of RUSTSEC-2023-0071, so
  `deny.toml` no longer carries an exception for it and the release VEX
  document records a clean scan. The requirement is now `0.10`, which no
  release candidate satisfies. irlume still uses `rsa` for public-key
  operations only: endorsement-certificate signatures and the RSA-OAEP
  encryption of MakeCredential (ADR-0036 section 6, amendment 2026-11-11,
  #1112).

## [0.16.0] - 2026-11-11

### Removed

- NPU inference, which no tagged release carried (ADR-0039, #1244). The
  runtime, certification table, loading admission, provider and device
  selection and the `npu` feature are gone, with the `openvino` crates. Every
  model runs on the CPU, as every release's default build has.
  `recognizer_device`, `npu`, `npu_library` and their `IRLUME_` variables are
  no longer read, so a line left behind does nothing. A scan's
  `embed_producer` from a nightly build still loads and is dropped on the next
  write. The `recognizer` status object and the `recognizer-device`,
  `recognizer-selection`, `npu-platform`, `npu-runtime` and
  `npu-qualification` doctor ids leave contract 1, and those ids are never
  reused. The AppArmor profiles, unit and Nix module lose their NPU cache,
  device and library rules.

- GPU inference by device selection, which no tagged release carried
  (ADR-0038, #1053). A nightly build's `gpu` key, `IRLUME_GPU` and
  `recognizer_device=gpu` are no longer read, so a line left behind does
  nothing. The `gpu` selection word, the `accelerator`, `gpu_platform`,
  `gpu_runtime_available` and `gpu_qualified` status fields and the
  `gpu-platform`, `gpu-runtime` and `gpu-qualification` doctor ids leave
  contract 1, and those ids are never reused. The AppArmor profiles lose their
  render-node, OpenCL and compute-runtime rules, and the units lose the GPU
  launch environment. The recognizer ranking API goes with them.

- The `irlume-vision` features `cuda`, `openvino`, `coreml` and `tensorrt`,
  which custom builds of 0.15.0 could enable (ADR-0038 section 2).

- The private measurement tooling built for the GPU campaign, which no tagged
  release carried (ADR-0038, amendment 2026-10-30): the `irlume_hw_evidence`
  build, measurement profiles and fixtures, `native-metadata`, its fuzz
  targets and the contained-job scripts. The `elf` dependency goes with it.

### Added

- The NexiGo HelloCam N930W 60fps (`3443:930d`) has a built-in emitter
  control (unit 4, selector 6, D1 on interface 3): the value that
  `irlume ir-setup` 0.15.0 built from the camera's own reports, wrote,
  read back, restored and applied again after its D1 check on one unit
  at bcdDevice 0.06, whose descriptor is now a test fixture (#1311,
  #449). irlume writes it when an IR stream opens on a
  one-configuration device with that ID whose node's own function
  carries that unit advertising the selector; `IRLUME_IR_EMITTER` (an
  override or `off`) and a control saved by `ir-setup` come first. No
  capture, enrollment or authentication with the built-in entry is on
  record for this camera. Thanks to @VIGO-VI for the entry and the
  hardware record.

- `DisarmKeyring` daemon request, used by `irlume keyring forget`: irlumed
  reads the envelope's kind when the request runs and decides from that,
  whatever kind the client read earlier. It erases a sealed login password
  or KDE wallet key and keeps a GNOME keyring token; `ForgetPassword` runs
  the same code. A daemon without this request answers `bad request`, and
  the CLI stops there and asks for an irlumed restart; it never sends
  `ForgetPassword` in its place (ADR-0003, amendment 2026-11-10).

- A developer-only [IR verification-request evaluator](docs/security/IR_REQUEST_EVALUATION.md)
  reuses the production engine's retries, PAD, identity and final binding checks.
  It reports non-granting measurements, refuses protected state requiring repair,
  and keeps the experimental policy and thresholds unchanged.

- The ThinkPad T480 Bison IR camera (`5986:1141`) has a built-in emitter
  control (unit 8, selector 6, D1 on interface 1), validated by maurerr's
  capture-path write, read-back, optical proof and restore run (#887,
  ADR-0031 section 4, amendment 2026-10-20). It no longer needs a manual
  `IRLUME_IR_EMITTER` override. Split-pair authorization, the experimental
  opt-in and all per-burst checks remain unchanged.

- `irlume trace analyze FILE.jsonl [--output FILE.txt]` renders a trace's
  timing envelope per operation for the sequential capture path (#856): the
  interval union of every stage (a nested stage such as GroupedEvaluation
  inside Finalization never double counts), the operation span with the
  residual attributed to gaps named by their bordering stages, the
  sequential-capture envelope, and each Finalization paired with the stages
  it contains.

- A hardware evidence run for the ThinkPad T480's built-in emitter table
  entry (#887, ADR-0031 section 4):
  `scripts/hardware/emitter-capture-evidence-test.sh` records, during one
  face authentication on the packaged irlumed, the capture path's write of
  the camera's D1 value, the camera reading it back, each burst's D1 proof
  and the restore, on the node under test only. It writes nothing to the
  camera itself. For it, `IRLUME_LOG_EMITTER_WRITES=1` now names the camera
  node on each extension-unit read and write line, prints each read with the
  bytes the camera returned, or why it returned none, and says after each
  write whether the camera accepted it; `IRLUME_DEBUG_IR_FRAMES` prints each
  frame's raw sequence number and, per burst, an `[ir_d1]` line with the D1
  proof's numbers and verdict. The debug journal is unchanged.

- IR camera node hardening for the cameras whose active-IR evidence is a
  burst's own proven alternation (#1069, ADR-0031 section 4, amendment
  2026-10-17; ADR-0032, amendment 2026-10-17): the descriptor-attested YUYV
  IR cameras without per-frame illumination records (the
  `NO_RECORDS_YUYV_IR` table, today the ThinkPad T480's 5986:1141 module)
  ship `72-irlume-ir-nodes.rules`, which removes the seat-user `uaccess`
  tag and assigns root-only (0600) nodes, so no non-root program can
  reach the emitter control between irlumed's reads around a burst. The rule sorts between `70-uaccess.rules` and
  `73-seat-late.rules` and applies at the next plug or boot. On a node
  that reads closed, the capture path admits the burst proof without the
  experimental split opt-in's confinement, measured on the node's real
  state per burst rather than the rule's presence, so a node whose seat
  ACL is still stale keeps the confinement until it is actually closed.
  `irlume doctor` reports each such node's access state
  (`ir-node-access`), and the TUI runs the same doctor; a hardened node the
  seat user cannot open still counts as IR capability in the camera-nodes
  check, since the daemon opens it as root. Nothing changes for
  cameras with illumination records, and the experimental split opt-in
  itself is unchanged. (The T480's built-in emitter entry is unaffected, and
  its broader qualification stays open in #887.)

- The nightly channel's Ubuntu lane, `ppa:archledger/irlume-nightly`
  (ADR-0037 section 3; docs/PLATFORMS.md "Nightly channel"):
  `scripts/ppa-nightly.py`, run once a day by a user timer on the
  maintainer's machine (`packaging/ppa/nightly/`), builds `main` when it
  moved, with the release's container script and image, signs it through
  gpg-agent's extra socket, uploads it and follows it on Launchpad. A
  failed or rejected upload retries with the next PPA revision, up to
  `-0ppa5`, while `main` is unchanged, and a new commit supersedes a pending
  one.

- A nightly channel builds `main` for trying a fix before the next release
  (ADR-0037; docs/PLATFORMS.md "Nightly channel"): on Fedora the Copr
  project `archledger/irlume-nightly`, built by Packit on every push to
  `main`, and on Arch the AUR's `irlume-git` with `irlume-kcm-git`, whose
  recipe is generated from the release recipe and checked by CI. Nightly
  versions sort after the release they follow and before the next. Builds
  are unreleased: no release checks, SBOM, VEX or provenance, and a build
  can break face login on a given machine; the password always works.
  Release lanes are unchanged. A daily workflow raises an alert when the
  AUR's copy of the recipe falls behind `main`'s.

- `irlume doctor` gains a `tpm-endorsement` check (ADR-0036): whether the TPM
  is the one its endorsement key (EK) certificate names. irlumed's new
  root-only `TpmEndorsement` request reads the EK certificates the TCG EK
  Credential Profile assigns, and the certificate chain indices, verifies each
  chain offline against the vendor root and intermediate CAs irlume now ships
  (Infineon, STMicroelectronics with GlobalSign, Nuvoton, Intel and AMD, each
  pinned by SHA-256 and refreshed by `scripts/update-tpm-ek-anchors.py`), and
  asks the TPM to release a credential irlume made for its storage key
  through the certified EK (TPM2_ActivateCredential), which only the TPM
  holding both keys can do. `pass` names the TPM's manufacturer, model and
  firmware version as the certificate states them; `warn` a certificate that
  is not for this TPM's EK, a failing signature, CA constraint or EK profile
  on a path to a pinned CA, or a credential the TPM refuses, each pointing at
  a swapped device, an emulator or the wrong `IRLUME_TCTI`; `info` a TPM
  that stores no EK certificate irlume can test (common on firmware TPMs),
  since irlume does not fetch one; `unknown` a chain irlume cannot complete, which never means
  the TPM is not genuine, and a check that could not run. Nothing is fetched,
  written or kept, and no EK public key, serial or fingerprint is shown;
  certificate text is shown as visible ASCII. A client waits up to 60
  seconds, and irlumed starts no TPM command that does work later than 45
  seconds after the request reached it. The TUI's doctor readout runs the same
  check, and its Diagnostics page gains Full Diagnostics as Administrator, the
  TUI's route to `sudo irlume doctor`, since the TPM checks need root.

- `irlume uninstall` reports the storage keys irlumed's record keeps that
  are still persisted after its evictions (ADR-0034, Phase 3 amendment,
  "Uninstall"): the original key when a start's derivation matched it, the
  recorded DA-exempt key, and each key it superseded, such as a weak
  DA-exempt key a replacement left. It reads the record before the wipe
  removes it, from every state root irlumed may use (the unit's first,
  even under an account's home), and after the evictions checks each key
  by handle and TPM name on the TPM they went through. A key still there
  gets one `TPM storage key left` line with its handle, its TPM name and
  the manual `tpm2_evictcontrol` command, with the check to run first and
  the warning not to clear the whole TPM; the commands pass the transport
  irlumed's unit sets with `-T`, quoted, since tpm2-tools does not read
  `IRLUME_TCTI`. The
  record is advisory: it chooses what is reported, never what is evicted,
  and a key no derivation gives is never evicted. A record or a TPM that
  cannot be read is named with the way to list the handles by hand. The
  TUI's uninstall runs the same command.

- `irlume doctor`'s `tpm-firmware` check reads every storage key irlume
  knows of for the ROCA fingerprint (ADR-0034, Phase 3 amendment; #1073
  item 2). irlumed's root-only `TpmReadiness` reply gains a per-key list
  (role, handle, TPM name, check, and the envelopes that name each key) and
  the replacement state, as optional fields an older client ignores. doctor
  reports two more cases:
  - a weak DA-exempt key, with why it is not replaced yet (update the TPM
    firmware first, or the replacement was refused and when irlumed tries
    again) or that irlumed's next start replaces it (while no envelope is
    stored, the first start after one is);
  - a weak key that DA-exempt key superseded, with the envelopes still
    under it.

  Once no envelope has named a superseded key since a start in an earlier
  boot (each start now counts them), doctor names the manual
  `tpm2_evictcontrol` command, with its warning, since irlume never evicts
  a key no derivation gives. When irlumed could not check those keys, the
  check reads `unknown` rather than clean for them. The TUI's doctor
  readout runs the same check.

- irlumed replaces a weak DA-exempt storage key by moving its envelopes
  first (ADR-0034, Phase 3 amendment; #1073 item 2). When the key at its
  recorded handle carries the ROCA fingerprint (CVE-2017-15361) and
  today's derivation of its template does not, as after a TPM firmware
  update that fixed key generation, irlumed's start does three things:
  - it adopts that derivation by its TPM name if an earlier start
    persisted it, or persists it at the next free owner handle;
  - it records it as the DA-exempt key, and keeps the weak key as
    superseded;
  - it moves a template key under the weak key onto the new one at that
    start; a keyring secret moves at the next login's reseal.

  New seals go under the new key. The weak key is never evicted, since no
  derivation gives it now, and a lockout spares irlume through either key.
  When today's derivation is weak too, nothing is replaced, the firmware
  version is recorded, and no start derives for it again until the TPM
  reports another version. A replacement that cannot be persisted (no room,
  no free handle, an owner authorization) is recorded with the boot and
  tried again by the rules for the DA-exempt key itself; the weak key stays
  in use meanwhile. irlumed's journal says which of these happened.

- `irlume doctor` gains a `tpm-storage-keys` check (ADR-0034, Phase 3
  amendment; #1073). It reports whether irlume's original storage key is
  retired, and otherwise names the key's handle and TPM name and what its
  retirement at irlumed's start waits for:
  - envelopes still under it, or a move off it in this boot not yet shown
    durable, both named by account and kind;
  - a count at irlumed's next start, a start in a later boot, or the next
    start;
  - the DA-exempt storage key;
  - a retirement that failed, with the error and when irlumed tries again.
    No eviction command is offered for that, since only a derivation shows
    the key is irlume's.

  A key today's derivation does not give is reported with the manual
  `tpm2_evictcontrol` command and its warning once no envelope is under it.
  irlumed adds the report to its root-only `TpmReadiness` reply as an
  optional field, so an older client reads the rest as before. The TUI's
  doctor readout runs the same check.

- irlumed retires irlume's original storage key itself, at its start, once
  nothing needs it (ADR-0034, Phase 3 amendment; #1073): the key no
  longer holds an owner persistent handle that a TPM lockout makes useless.
  The start evicts it after its template key moves when all of these hold:
  - no envelope has been under it since a start in an earlier boot;
  - irlume's DA-exempt key is at its recorded handle with its recorded name;
  - the key at the original handle is the one the record kept as matching
    today's derivation;
  - a fresh derivation at this start gives the same key.

  A start that already derived an RSA-2048 key does not, so no start pays
  for two. A key today's derivation does not give is never evicted and is
  not derived for again; the journal names the manual command, to run once
  no envelope is under it and nothing else uses it. A derivation or
  eviction that fails, as with an owner authorization set since, is
  recorded with the boot and tried again only at the first start in a
  later boot. A template key that comes back under the retired key moves
  onto the DA-exempt key at the next start, as before.

- irlumed keeps an account of the original storage key's use for its
  retirement (ADR-0034, Phase 3 amendment, condition 1; #1073).
  After its template key moves, irlumed's start counts the envelopes still
  under that key, and an envelope it cannot read counts as one. While none
  is found, the record keeps the boot of the start that first found none.
  Every write that moves an envelope off the key first records that move,
  with its boot, and clears that mark; the entry goes once the envelope's
  write is durable. A move whose write was visible but not durable keeps
  its entry, so a start in that boot marks nothing, whatever other moves
  in the boot did. A record write that fails, or is not durable, stops the
  move. This happens only once irlumed has recorded the DA-exempt key.

- irlumed records the TPM name of irlume's original storage key once
  today's derivation of the original template gives that key (ADR-0034
  §3.4), for the later eviction of that key (#1073). It checks at a start
  that derives nothing else, so no start pays for two derivations of an
  RSA-2048 key, and not again while the key at that handle keeps its name;
  a host with no envelope left is checked too, since the key can outlive
  the last one.
  A key there that the derivation does not give is kept as checked but not
  recorded. The record is in the state directory, so it is advisory and
  never by itself authorizes evicting a key.

- At irlumed's start, a template key whose recorded storage key handle no
  longer holds that key, as when another stack took the handle after the
  key left it, records instead the handle where a key with its recorded TPM
  name is persisted (ADR-0034 §3.3). It runs after the start-up step has
  persisted irlume's DA-exempt key again, so the key is found there. Only
  the handle in the envelope changes; nothing is unsealed or sealed, and an
  authentication never does this. A keyring envelope is not rewritten at
  start: it loads through irlumed's record of the same key, and the next
  login's reseal seals it again if it does not. An envelope whose key is
  persisted nowhere is logged with its remedy: `irlume recovery restore` or
  a re-enrollment for a template key, the next login's reseal or `irlume
  keyring arm` for a keyring secret.

- `irlume doctor`'s `tpm-lockout` names, in lockout, each account and
  envelope kind still on irlume's original storage key and what the lockout
  blocks for it: a template key, that account's face login; a keyring
  secret, its credential release after a face or fingerprint login
  (ADR-0034 §4). Envelopes on the DA-exempt key are not named. The warning
  for a refused persist of that key names the envelopes that stay on the
  original key. irlumed reports at most 32 envelopes, each under an account
  name it accepts, with a count of all of them, and doctor shows 12.

- Envelopes sealed under the original storage key move to irlume's
  DA-exempt key once irlumed has persisted it (ADR-0034 §3.3), so a TPM
  lockout stops them no longer: a template key at irlumed's start, and on
  the non-authentication loads and writes that already moved a key to a
  stronger policy, and a keyring secret at the next login that runs
  pam_irlume's `reseal` line. An authentication never moves an envelope
  (ADR-0025). Every move, also one to a stronger policy, unseals its new
  envelope and compares the secret before it replaces the old one, a move
  whose directory sync fails counts as made since the new envelope is
  visible, and no move takes an envelope from a DA-exempt key to the
  original key. irlumed persists the DA-exempt key before the template keys
  move, so they move in the same start. A moved envelope needs this
  release, as one sealed under the new key does.

- New seals go under irlume's DA-exempt storage key once irlumed has
  persisted it, and each envelope records that key's handle and TPM name
  (ADR-0034 §3.3). A load uses only the key the envelope records, so a TPM in
  dictionary-attack lockout no longer blocks face login or the release of a
  keyring secret sealed this way; older envelopes move to the DA-exempt key as
  the entry on moved envelopes says. A seal checks the recorded key's name and
  the DA-exempt template's shape at its handle and otherwise uses the original
  key; it never derives the new key. A downgrade to a release before this one
  cannot open an envelope sealed under the new key: a keyring secret reseals
  under the original key at the next login that runs pam_irlume's `reseal`
  line, and a template key needs `irlume recovery restore` or a re-enrollment.

- irlumed persists irlume's DA-exempt storage key at start while any
  envelope exists (ADR-0034 §3.2). It goes to the owner
  handle after the original key's, or the next free one; a copy an earlier
  start persisted is found by its TPM name, so a power loss before the
  record never leaves two. A refused persist is recorded with the boot: the
  same boot derives nothing again unless the refusal was for lack of room
  and the TPM now reports room, or was for an `IRLUME_SRK_HANDLE` that has
  since been corrected. `irlume doctor`'s `tpm-lockout` warns with the
  reason (no room, no free handle, an owner authorization, or a refused
  `IRLUME_SRK_HANDLE`) (#1083).

- `irlume doctor` reports, as `tpm-lockout`, the TPM's dictionary-attack
  lockout state: whether a lockout authorization is set, whether the TPM is in
  lockout, and its failure counter, maximum and recovery interval, read by
  irlumed without changing anything. The counter is shared by everything that
  uses the TPM, so a lockout another user caused (wrong disk unlock PINs, a
  Windows Hello PIN) also blocks irlume's original storage key: in lockout
  the check warns that what an envelope still on that key protects uses the
  password until it ends, and says how an administrator clears it. With no
  lockout authorization set it notes that any process with TPM access can
  reset the lockout. THREAT_MODEL.md,
  DISABLE.md and SECURITY_AT_REST.md now say that the TPM does not count face
  attempts, which configurations narrow the rollback of a retry record, and
  that a verified root does not protect the writable state directory
  (ADR-0034 §4, §5).

- `irlume doctor` reports, as `pcr7-binding`, what PCR 7 bound in this boot,
  read from the firmware's TCG event log once the log's SHA-256 digests
  replay to the value PCR 7 holds and each event it reads matches its digest,
  and judged against the PCR 7 measurements Microsoft's BitLocker guidance
  lists. It warns when the firmware recorded UEFI debug mode or disabled
  pre-boot DMA protection in PCR 7, when Secure Boot was measured as off, when
  SecureBoot, PK, KEK, db and dbx (under their UEFI vendor GUIDs) were not
  measured first, in that order with nothing in between, or one of the first
  three held no data, when shim measured its validation as disabled
  (`MokSBState`), or when no authority that verifies an image was measured
  (shim's SBAT level is policy). It otherwise names the authorities
  (Microsoft's certificates by hash, also one `db` holds as a bare RSA
  key). When a 2011 Microsoft CA signed the boot loader it notes that one
  signed by the 2023 replacement, as distributions ship after the 2011 CAs'
  expiry, changes PCR 7 (#1080).

- `irlume doctor` warns, as `shim-validation`, when shim's Secure Boot
  validation is disabled (`mokutil --disable-validation`). shim then loads
  images without checking them and measures no authority into PCR 7, so a
  seal bound to PCR 7 binds no boot chain. The check names
  `sudo mokutil --enable-validation` and, since that changes PCR 7, setting a
  recovery passphrase first. It passes when the boot went through shim with
  validation on (#1076).

- Issues and pull requests are labeled automatically from their titles, the
  files a pull request changes and the bug report's new Area field, with
  twelve new area and kind labels (daemon, cli, auth, vision, enrollment,
  keyring, fingerprint, desktop, tests, maintenance, release, design). Labels
  are only added, and one removed by hand stays removed. Labels and rules
  live in `.github/labels.toml` (#1074).

- `irlume doctor` reports three TPM and Secure Boot checks.
  - `secure-boot-certificates` says whether Microsoft's 2023 Secure Boot
    certificates replace the 2011 ones, which expire in 2026. Enrolling them,
    for example with `fwupdmgr update` (fwupd 2.0.8 or later) or a firmware
    update, changes PCR 7. Until then the check warns that a seal bound to
    PCR 7 will stop opening, and to set a recovery passphrase first. A KEK
    held as a bare RSA key is recognized by Microsoft's published key, and a
    machine with only the 2023 certificates counts as updated.
  - `tpm-firmware` names the TPM's maker and firmware version. It warns for an
    Infineon version listed under CVE-2017-15361 (ROCA), since irlume's
    storage key is an RSA key the TPM generated, and whenever that key
    carries the ROCA fingerprint, which a later firmware update does not
    remove. It notes a version listed under CVE-2019-16863 (TPM-FAIL), which
    affects signing irlume does not do.
  - `tpm-pcr-bank` fails when the SHA-256 PCR bank has no value for a PCR
    irlumed is configured for, since sealing then refuses, and warns when a
    firmware-measured PCR was never extended.

  The TPM checks come from irlumed's new root-only `TpmReadiness` request,
  answered from its worker with its own settings; the CLI never opens the
  TPM. The Secure Boot check reads efivarfs.

- Attested YUYV-only IR cameras, such as the ThinkPad T480's (5986:1141),
  can now release credentials as the IR side of a split pair under the
  experimental opt-in: a burst gets a clipping ceiling of 235 on raw luma
  when the format read from the open camera is limited range, no frame
  of the session broke the footroom or flat-chroma bounds, and the burst's
  own frames show the emitter alternating. Such a camera reports no
  per-frame illumination, so that burst's alternation also marks its lit
  frames for pairing. Any other burst still refuses as IR exposure
  unmeasurable. Broader qualification on the T480 stays open (ADR-0031 §4,
  amendments 2026-10-13, 2026-10-14 and 2026-10-20; #887).

- Experimental split camera pairs as a machine-owner opt-in:
  `sudo irlume split experimental on --yes` saves
  `split_camera_pairs=experimental`, and after `systemctl restart irlumed`
  an authorized, selected split pair (an RGB camera and an IR camera on two
  USB devices) can enroll and authenticate. irlumed reads the setting once at
  startup; any other value, a malformed line or an unreadable settings.conf
  keeps split pairs disabled with a startup warning. Split evidence stays
  sequential and grants only on an IR identity match, and a YUYV-only IR
  side releases credentials only on a burst that earns its ceiling (#887).
  Where a greeter, lock screen or opted-in
  privileged prompt would collect a grouped PAD vote, a split attempt
  collects all five samples from one RGB session and one IR session under
  its one split operation, so the vote fits the 15-second window that one
  sample per attempt could not. `irlume split experimental`, `irlume status`
  and `irlume doctor` show the saved and the running state. On a host whose
  cameras form only a split pair, sudo, su, doas and polkit offer face once
  the daemon reports the opt-in in `Health`; the PAM module no longer takes
  that host's RGB-only standing tier as final. Supported activation still
  needs the acceptance matrix in #1030 (ADR-0032 amendment 2026-10-13).
  Thanks to @maurerr for the report in #1061.

- `irlume enroll --split-camera-choice JSON` asks irlumed to enroll, with or
  without `--reset`, on an authorized split pair for this operation only,
  and `enroll --add-camera --split-camera-choice JSON` to add that pair as a
  camera group. The choice carries the side guards and opaque authorization
  proof built from `irlume split list` and goes unchanged in one
  `EnrollSplitOn` or `AddSplitCameraGroupOn` request. Malformed, repeated
  or combined choices fail before sending; the client reports an older
  daemon's `bad request` as unsupported and does not fall back to an
  ordinary request, and it prints any other refusal as is. Split
  enrollment runs only under the experimental owner opt-in (ADR-0032,
  guarded split operation-choice amendment; #1030).

- The liveness self-test (`irlume selftest liveness`, the TUI's infrared camera
  test) runs on a selected split camera pair, both sides in one diagnostic
  operation, instead of refusing it; it grants and releases nothing, and an
  unplugged pair or IR forced off refuses before any camera opens (ADR-0032,
  split liveness self-test amendment; #995).

- Split-camera enrollment, camera-group addition and authentication run end to
  end behind the camera trust predicate, which only the experimental owner
  opt-in opens (`split_camera_pairs=experimental`). One split lease covers
  both original sides and capture runs RGB then IR; a pinned or automatic
  split routes once per request with no ordinary, legacy or standing
  fallback; split evidence never grants through the RGB-primary or fusion
  arms; IR-only requests refuse a split choice before any lease; and a split
  denial releases no credential and keeps its retry charge (ADR-0032,
  retained split runtime amendment; #995).

- Guarded split enrollment and add-camera operation requests retain both
  displayed camera guards and an opaque machine-publication proof through
  approval and camera-free preparation. Whole-pair publication revalidation
  preserves ordinary device claims and saved selection. Split enrollment and
  add-camera run only under the experimental owner opt-in (ADR-0032, guarded
  split operation-choice amendment; #995).

- LightDM runs against a private, read-only PAM view when irlume's LightDM
  units are installed. A preparation unit ordered before every LightDM start
  reads the prospective configuration with `lightdm --show-config` and, while
  XDMCP or VNC is enabled, publishes include copies in which `pam_fprintd`
  and irlume's own credential rules become inert, jump-preserving slots. The
  shared host stacks are never rewritten, other services and desktop sessions
  keep fingerprint, and a failed preparation or view check prevents an
  unprotected LightDM start (#859).

- The LightDM preparation hook ships in every packaging lane (Fedora, Arch,
  Debian/nfpm, PPA, NixOS and the source installer) through a
  `lightdm.service.d` drop-in (on NixOS, the irlume module's settings for
  the `display-manager` service), and a path unit watching the PAM directories
  with `PathModified` (which replacement by rename cannot escape) refreshes
  the view of a running LightDM, so a `sed -i` configuration change can no
  longer leave face lines served until the reconcile timer fires (#859).

- Split-camera diagnostics capture RGB then IR under one retained two-device
  operation and return an operation-bound complete-pair receipt. Assessment
  carries split sequential posture at every skew. Native opens validate the
  selected descriptor before configuration; owned cleanup can restore a
  surviving camera after peer loss. Split enrollment and authentication need
  the experimental opt-in (ADR-0032, sequential capture amendment; #995).

- Ordinary enrollment and add-camera requests accept an operation-scoped camera
  choice through `--camera-choice JSON`. The daemon validates the displayed
  connection guard and roles before camera work, retains the exact pair through
  probe and capture, and restores the standing selection afterward. Non-reset
  additions require the existing primary binding
  (ADR-0029, guarded ordinary operation-choice amendment; #995).

- Automatic face authentication selects an eligible enrolled whole pair before
  capture, pins secondary selection to the same loaded store, and acquires the
  exact selected camera incarnation. IR authentication and readiness resolve
  the chosen pair. Daemon admission uses its tier and the clipped original
  window, retaining admitted retry charges; request cleanup clears authority
  while retaining an automatic standing choice (ADR-0032, automatic account
  routing amendment; #995).

- Camera-backed request entries share a validated configuration-gate snapshot
  through daemon enrollment probes and nested Engine calls. Invalid selection
  refuses before environment precedence; of these entries, only account-routed
  authentication under the experimental opt-in follows a selected split pair.
  An ordinary override needs a unique Current ordinary pair and both external
  policy gates. Scope mutation or retained-pair inventory drift refuses before
  nested capture, and cleanup restores standing devices (ADR-0032, request
  configuration-gate amendment; #995).

- Split-pair account foundations retain complete class-aware primary and
  secondary bindings, scoped approval and grant-boundary checks, and typed
  primary-first camera ranking. Ordinary stored forms and partial-primary
  behavior stay compatible; split strings refuse legacy struct readers.
  Split enrollment and authentication need the experimental opt-in
  (ADR-0032, 2026-10-04 account-binding amendment; #995).

- Split-pair authorization storage and management (ADR-0032 Step 3): immutable
  generation files under `/etc/irlume/split-pairs/`, the coherent publication
  protocol behind the `split_generation` / `split_digest` / `split_pair` keys
  of `cameras.conf`, and root-only `irlume split add|remove|select|status`
  commands with a share-safe `irlume split list`. Capture-side split support
  (paired leases, incarnation revalidation and the unconditional sequential
  admission posture) lands internally too. Split enrollment and
  authentication stay refused unless the machine owner opts in with
  `sudo irlume split experimental on --yes` and restarts irlumed.

### Changed

- The TUI's keyring arm prompt says before a password is typed that a GNOME
  keyring token arm cannot be undone in this release, as `irlume keyring arm`
  and the `irlume setup` question do.

- GNOME keyring token disarm is unavailable in this release.
  `irlume keyring forget` refuses a token with no prompt and no disarm
  request, and the envelope and keyring unlock stay armed; `--force` is
  accepted and changes nothing. It refuses the same way when irlumed does
  not report the envelope's kind or cannot read the envelope. Forgetting a
  sealed login password or KDE wallet key erases the envelope. The TUI's
  F2 row "Forget wallet secret without rekeying" is removed; Password
  Wallet's Forget runs `irlume keyring forget`. `irlume uninstall` refuses
  while an account has a token envelope, and reads the stores again after
  irlumed has stopped and before any envelope, enrollment or state tree is
  removed; a refusal at that point leaves PAM un-wired, irlumed stopped and
  the data in place. No supported path removes a token envelope, including
  one recorded for another uid after an account name is reused. A
  typed-password login on a screen wired with irlume's re-seal repairs a
  password change or a firmware or Secure Boot change, one at a time; after
  both, the token is not delivered until the earlier boot state or the
  earlier password is back and such a login is made. An older `irlume` CLI
  running `keyring forget` against this irlumed re-keys the keyring to the
  password and is then refused: the envelope stays armed. Where irlumed can
  check the login password, a later `irlume keyring arm` re-keys the keyring
  to the same token; where it cannot, that arm is refused and the keyring
  stays on the password. On Fedora 43 and 44, `irlume keyring arm`, `irlume
  keyring status` and the `keyring-os-upgrade` doctor check say to retain
  the token and postpone the Fedora 45 keyring migration (ADR-0003,
  amendment 2026-11-10; [docs/SETUP.md](docs/user/SETUP.md) "Keyring unlock").

- `irlume recovery restore` requires the recovered key to open the stored
  enrollment and the added-camera store before it reseals. A store that
  does not read or authenticate under that key, or that names another
  account, refuses the restore, and the refusal names the store and its
  path. With neither store present, the check passes. A recovery file over
  4096 bytes, a stored enrollment over 64 MiB or an added-camera store over
  8 MiB is refused, and only the Argon2id costs every irlume release has
  written are accepted, so existing recovery files stay valid.

- `irlume-kwallet-init` closes every inherited descriptor except stdio and
  its three handoff descriptors before it starts the wallet daemon, using
  `close_range` (Linux 5.9 or later). Where that call is unavailable or
  blocked, the helper refuses the launch; there is no partial fallback. A
  new optional `--strict-runtime` argument lets a caller rely on exit 4
  meaning only an absent runtime directory; helpers from 0.12.0 through 0.15.0
  reject it, and earlier ones ignore it and have no exit 4.

- TPM sealing runs `TPM2_Create` in an HMAC session salted to the parent
  key, with AES-128-CFB parameter encryption. A secret over 256 bytes, the
  TSS buffer size, is rejected before any TPM command. This change adds no
  policy and no envelope field.

- A GNOME keyring token held between authentication and session opening is
  bound to the PAM user and service that stored it, like a deferred KDE
  wallet key. A PAM handle delivers at most once per authentication
  attempt: a second session open neither asks irlumed again nor starts
  another helper.

- First-time enrollment on an ordinary camera pair collects its scans in one
  pass, avoiding a second RGB PAD warm-up when no existing profile can require
  merge confirmation. The full five-score vote, saved scan count, first-scan
  and remaining-scan attempt limits, and publication checks are retained.

- `rsa` returns to the dependency graph, at 0.10.0-rc.22, for
  endorsement-certificate verification and MakeCredential (ADR-0036); 0.14.0
  had removed it. The certificate verifier accepts RSA keys of 2048 to 4096
  bits, and direct MakeCredential calls reject RSA keys below 1024 bits.
  `deny.toml` carries an exception for RUSTSEC-2023-0071, which has no
  patched release. The advisory concerns RSA private-key operations, and
  irlume holds no RSA private key and makes no private-key operation (#1112).

- Upgrade-validation tools require the 0.15.0 -> 0.16.0 -> 0.15.0 -> 0.16.0
  package sequence. Rollback guidance distinguishes preserved files from
  usable migrated TPM envelopes and requires separate sealed-state recovery
  acceptance; see `docs/UPGRADE-VALIDATION.md`.

- Use published `edgefirst-tflite` and `edgefirst-tflite-sys` 0.11.1 in place
  of 0.10.2, which moves the sys crate's `zip` dependency from 8.6.0 to 9.2.2
  (#1103). Graph tests in `irlume-vision` require both lockfiles to keep each
  crate's reviewed registry version, source and checksum, and every `zip` at
  or above 9.0.5. The explicit runtime path, CPU/XNNPACK backend, model pins
  and buffer-lifetime checks are unchanged; no custom delegate is enabled. See
  `docs/research/tflite-0.11.1-audit.md`.

- Update ctutils to 0.4.8 in the application and fuzz lockfiles.
  `crypto-bigint`, which enters the dependency graph in this release with
  the EK certificate verifier (ADR-0036), resolves to 0.7.10, newer than
  the 0.7.6 release that fixes
  [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).
  The minimum supported Rust version is unchanged.

- Correct the Tufts evidence behind the dark recognition threshold
  (ADR-0016, amendment 2026-10-22, #1164): the shipped lambda-0.5
  best-of-N arms measured FAR 6.10e-5 and 6.60e-5 at a flat 0.635, not
  the previously attributed 4.9e-5. The record distinguishes the control,
  separate centroid arms and the full scaled production decision. No
  threshold, calibration parameter or authentication behavior changes.

- The irlume-core threshold comments now give LFW's identity-grouped impostor
  rate (2e-5 at 0.55), label the 2.0e-3 all-pairs figure an upper bound,
  replace the SFHQ figure that could not be reproduced (9.8e-5 at 0.50) with
  the committed re-run (4.71e-4 at 0.50, 1.43e-4 at 0.55), no longer say 0.55
  holds 1e-4 in every FairFace group, cite the 2026-08-05 record's anchor runs
  for the live floor instead of restating it, and no longer call the CBSR
  OR-arm deployment-shaped (#1164). docs/VERIFY.md names the copy behind each
  LFW figure and drops the `--lfw` flag that `irbench` refuses with
  `--impostor-only`, and benchmarks/README.md names the Tufts copy
  (docs/research/2026-10-22-certification-extent.md). No threshold or code
  path changes.

- On the grouped sequential route each sample's RGB face detection and ViT
  RGB PAD score now run while the IR session captures, instead of after both
  sessions are released (#1174). They depend on the RGB frame alone. The
  evaluation uses them where it made the same calls, only for the same frame
  and the bit-identical face box, and computes whatever that work had not
  reached when the IR phase ended, so every check, vote and log line keeps
  its order on the same inputs. Only timing moves: near the authentication
  deadline an attempt can reach a decision the serial order would have
  expired, or expire while the call in flight finishes where it would have
  been refused or granted, and an expiry draws a retry strike where an
  uncertain or faceless refusal does not. Identity still runs only for the final
  admissible sample after both streams are released, RGB is still released
  before IR starts, and no stream is held longer. In a trace the worker's
  `detection` and `liveness` records lie inside the IR phase (the last
  possibly just after it), so a sample the evaluation reaches after the
  worker scored it has two `liveness` records. On the BRIO a warm grant
  spent 275 instead of 746 ms in the evaluation after both releases (#1173
  alone; 1385 ms before it) while the IR phase took as long as before
  (docs/research/2026-10-22-grouped-rgb-overlap.md).

- The ViT RGB PAD cue and the recognizer run with one intra-op thread per
  physical core the daemon may use, between two and sixteen, instead of two
  (#1173). Where cores have SMT siblings, every thread beyond the caller's
  may use only the first CPU of each core; elsewhere the pool is unpinned.
  One grouped evaluation's model work (five ViT runs, three recognizer runs)
  took a median of 561 instead of 1228 ms on a Ryzen 7 5700G, 613 instead of
  1090 ms on an i5-1335U, 2026 instead of 3077 ms on an N100 and 847 instead
  of 1733 ms on a Core Ultra 7 258V, with the same output bits on all of them
  (docs/research/2026-10-22-heavy-model-pools.md); on the BRIO a warm grant
  spent 746 instead of 1385 ms in the grouped evaluation. A new test holds
  both models bit-identical at every pool size production can pick on every
  CI runner. The pool reads its CPU mask without opening a file, and the
  AppArmor profiles let the daemon read its unit's `cpu.max`, so a
  `CPUQuota=` bounds the pool under confinement too. A pool that fails to
  build loads at two threads with a warning, and the smaller models keep two
  threads.

- ADR-0013 restates the shipped ViT RGB PAD cue's banner evidence
  (ADR-0013 §4, amendment 2026-10-22, #1169). The 0.594 to 0.656 range is
  the Zenbook qualification's two banner presentation medians, 0.594 close
  and 0.656 at login distance, not login-distance medians on two cameras.
  The NexiGo banner was recorded in #516 only as one score per assessment
  call, 0.576 to 0.607 at login distance and 0.516 to 0.603 close, with no
  five-score median. The threshold and vote test comments and the
  models/README.md ViT row now say so, and the 2026-08-21 evaluation's
  identity-median figure, which does not reproduce from its committed
  scores, points to the amendment. The threshold, the five-frame vote and
  the tests' pinned values are unchanged.

- ADR-0013 restates the shipped ViT RGB PAD cue's LFW evidence with figures
  that reproduce from the committed per-frame scores (ADR-0013 §4, amendment
  2026-10-21, #1166). Taking each LFW identity's images in fives, 4 of 1,072
  groups reach the 0.55 line, every group of one identity, and 131 reach
  0.50; the earlier "0 of 531 sampled presentations" at 0.55 and "7.3% at
  0.50" have no recorded images, grouping or code behind them. The
  models/README.md ViT row and the threshold and vote comments cite the
  amendment. The threshold, the five-frame vote and their tests are
  unchanged.

- docs/LIMITATIONS.md records that a dim room can make the shipped ViT RGB
  PAD cue refuse a genuine face (ADR-0013 §4, #1155). The cue denies when
  the median of the last five scores reaches 0.55. Single genuine frames
  already reach that line (desk-light maximum 0.551, LFW q99 0.565); the
  five-frame median suppresses most of that tail, and ADR-0013 measures its
  0.085 genuine margin on those presentation medians. A reported T480
  split-pair attempt in a dim room was refused at a median of 0.578 while
  the cross-spectrum cues stayed live, and granted with the light on. The
  refusal names the cue and fails closed; the remedy is light on the face or
  the password. The offline measurement is in
  docs/research/2026-10-21-vit-dim-room-cue-evaluation.md with its harness
  and scores in benchmarks/pad-candidates/dim-room/; the mechanism on that
  unit stays open. Thanks to @maurerr for the report and the dim and lit
  measurements.

- docs/LIMITATIONS.md records that the NexiGo HelloCam N930W measured
  here (`3443:c803`) streams IR at 14.73 to 14.79 fps, about 1.2 to 1.7%
  above the 14.55 fps delivered-rate floor, so an occasional capture
  refuses with `delivered rate below floor` (#1063). An authentication then
  falls back to the password, and an enrollment ends with the error and
  saves nothing; the next capture usually passes. The 97%
  tolerance stays: it is already fitted to this camera.

- irlumed journals requests that end in an error. An authentication that
  ends without a decision gets `irlumed: face auth '<user>': no decision:
  <error>` wherever its decision would be journaled (the convenience tier,
  or `IRLUME_LOG=debug`), as the first split capture after a replug showed
  (#1063). So does a decided attempt whose reply is not that decision: a
  grant withdrawn at the completion boundary, or a refusal of the retry
  accounting, which a credential release journals at notice level. An
  identification that fails before a decision journals
  `irlumed: Identify failed: <error>` (`IdentifyFor` for the TUI's
  account-scoped request), with no account or score, at most once a minute
  per request and peer. Every other request that runs on the camera worker
  (enrollment, scans, profiles, camera groups, split pairs, `ir-setup`,
  self-tests, diagnostics, recovery, keyring sealing) ends with one notice
  line, `irlumed: <Request> for '<user>' failed: <error>`, also after a line
  its handler wrote; it names the account only when the request's privilege
  checked it, and comes at most once a minute per request, peer and
  account, with repeats in the debug log. The face requests and
  `UnsealKeyring` keep their own lines, and refusals answered before a
  request reaches the worker are not journaled. Every line's prose loses its
  numbers unless tracing is on, as a deny reason does (a failure can quote a
  match score), drops invisible Unicode formatting and is put on one line. A
  support probe that caught its capture failure is a failed request too, and
  a grant the last admission check withholds says it was not delivered.

- `irlume doctor`'s `pcr7-binding` check reads the firmware event log
  strictly (#1081). The check came after 0.15.0. It judges these cases:
  - A separator that records a measurement error (its digest is that of
    the value 1, whatever its event data) is a `warn`; one that is neither
    that nor a 4-byte 0 or all ones is malformed.
  - An image or driver load measured into PCR 7, extraneous under
    Microsoft's PCR 7 guidance, is a `warn`.
  - A PCR 7 event of a type doctor does not read, such as SPDM device
    policy or authority, is `unknown`, named by type.
  - A Spec ID header must give version 2.0 or later, a UINTN size of 1 or
    2, and at least one algorithm, each once.
  - Every event must carry one digest per declared algorithm, in any
    order, as the kernel also requires.
  - SecureBoot must be one byte, 0 or 1; one measured with no data, as
    EDK2 measures an absent variable, reads as off.

- Once irlumed has persisted irlume's DA-exempt storage key, only irlumed's
  start derives the original storage key to unseal through it (ADR-0034,
  Phase 3 amendment). An unseal under the original key that finds it away
  from its handle, freed or taken by another stack's key, now fails instead of
  deriving it, so irlume falls back to the password. Before, it derived the
  key on every call while another key held the handle (seconds on slow
  TPMs), and with the handle free it persisted the key there again, which
  would undo a retirement of that key (#1073). irlumed's start still moves
  a template key there onto the DA-exempt key, through a transient
  derivation that persists nothing. A keyring secret is sealed again under
  the DA-exempt key at the next password login, with no derivation. With no
  persisted irlume key at all, an unseal derives and persists the original
  key as before.

- `irlume uninstall` also evicts irlume's DA-exempt storage key (ADR-0034
  §3), which it finds by scanning the owner persistent handles, and names
  the handles in a `DA-exempt TPM storage key` line. A key counts as irlume's
  only when its modulus equals a fresh derivation of the template, and the
  template now carries an irlume label in `unique` (ADR-0034, amendment
  2026-10-15), so another stack's storage key built from the TCG template,
  such as systemd's RSA key at 0x81000001, never matches it.

- When irlume's storage key carries the ROCA fingerprint, `irlume doctor`'s
  `tpm-firmware` check derives the key irlume's template gives and
  compares the two. It names the eviction command when they match, and when
  the TPM now derives a key without the fingerprint, as it does after a
  firmware update fixed its key generation. A key with irlume's template that
  irlume did not derive, on firmware that still generates affected keys, may
  have been placed at the handle by another tool and gets a warning to find
  what uses it first (#1073). The check came after 0.15.0.

- `irlume doctor`'s `secure-boot-certificates` check recognizes Microsoft's
  Secure Boot certificates by their SHA-256 hashes, as published in
  microsoft/secureboot_objects, not by subject name, which any certificate
  can carry. A `db` certificate that firmware holds as a bare RSA-2048 key
  counts too, as Microsoft's key guidance allows for every one of them
  (#1073). The check came after 0.15.0.

- An enrollment capture (`irlume enroll`, a guided enrollment from its
  framing guide on, more scans, an added camera, a split pair) is refused
  before any camera opens when it would seal a new template key under the
  literal PCR policy and the TPM's SHA-256 PCR bank has no value for a
  configured PCR, or when irlumed's `IRLUME_PCRS` names a PCR no seal can
  bind (17 to 22, or above 23). That seal would refuse, and until now that
  showed only after the scans. These do not refuse, and the seal still
  reports what it finds (#1071, #1077):
  - a sealed key the account keeps (one not recorded for another uid);
  - a pcrlock policy that seals on this boot: its NV index defined, and a
    policy session that replays it against the live PCRs passing
    `PolicyAuthorizeNV`, checked without sealing anything;
  - a bank that cannot be read.

  More scans or an added camera for an account with no enrollment get that
  request's "not enrolled" instead.

- Split camera pairs use built-in cameras: both sides must report
  `removable: fixed`, as a Windows Hello sensor group requires, or the
  choice refuses before any camera opens. `allow_external_split_cameras=1`
  in settings.conf allows a deliberate external rig, and
  `forbid_external_cameras=1` still refuses every external camera
  (ADR-0032 amendment 2026-10-13 section 3, #1030).

- Every ONNX session registers the runtime's exact default CPU execution
  provider and refuses providers a host registered on the process environment
  (ADR-0038 section 2). This names the reference CPU provider and suppresses the
  crate's armed NPU-preferring automatic device selection, so a runtime with
  built-in accelerators cannot auto-place or substitute these models.

- Ordinary-only requests with a saved split selection and no explicit ordinary
  override report the ordinary camera path's limitation. Dual-sensor
  authentication with a proven ordinary override uses that reason for a
  split-bound primary too.
  Without the experimental opt-in, automatic and saved-pin split
  authentication retain the activation refusal. Admitted IR-only split
  choices retain their unsupported-path refusal.
  The ordinary reason names the explicit split-enrollment entry point without
  presenting it as a remedy for every operation (ADR-0032 refusal-context
  amendment 2026-10-08; #1030).

- An attested YUYV IR camera freezes its raw format from the open device
  once negotiation is final, including the Y'CbCr encoding the v4l crate
  drops, after reading the device's whole format list and re-checking its
  USB descriptor. A capture then refuses as stream state drift if any of it
  changes at a buffer claim, the first frame or a recovery (ADR-0031 §4,
  fd-bound format evidence amendment; #887).

- Refresh both Cargo lockfiles to current compatible transitive releases,
  including `libc` 0.2.191 and `spki` 0.8.1. `aes` goes to 0.9.2 and no
  further, because its newer releases declare Rust 1.89 while the workspace
  MSRV remains 1.88; `uuid` goes to 1.26.0.

### Fixed

- `irlume doctor` no longer lists `pam_irlume_view.so` under stray files.
  The module, which #1010 added to the packages after 0.15.0, is installed
  beside `pam_irlume.so`, and the install-hygiene check knew only the
  first name. A package that owns the file kept it off the list on Fedora
  and Arch; on Debian and Ubuntu, where `dpkg -S` does not match the
  `/lib` alias of the `/usr/lib` path the package records, and on a source
  install, the check reported the installed module as a leftover that was
  safe to remove and `install-hygiene` read `warn`. Both names are now
  managed; a backup copy of either is still reported, and a hand-installed
  build over the packaged `pam_irlume_view.so` is reported like one over
  `pam_irlume.so`.

- The release SBOM set includes `irlume-pam-view`:
  `scripts/generate-release-sbom.sh` writes a document for the crate
  behind `pam_irlume_view.so`, which #1010 added to the packages after
  0.15.0, so the set again has one SBOM per crate that builds a shipped
  binary (docs/RELEASING.md). A test compares the list with the
  artifacts the packaging recipes install.

- Cold-boot face login can defer a KDE wallet key until the session creates
  its runtime directory. The login stacks irlume wires carry `defer_wallet`
  on the face line and open their auth chain with
  `pam_irlume.so begin reseal service=NAME`. A separate lock-screen service,
  the NixOS module's rules and a hand-written stack without the argument do
  not defer: there, a key the helper cannot deliver falls back to the
  password. `irlume login reconcile` brings a wired login stack to this
  recipe. With irlume's reconcile units enabled, as the packages enable
  them at install, it runs at boot, from its timer three minutes after boot
  and every 30 minutes, when a watched PAM file changes, and on a package
  upgrade. A stack the writer declines to change keeps its lines and is
  examined again on each run. A deferred key stays in zeroizing,
  user/service-bound PAM memory and is delivered once, without another
  credential request (ADR-0003, amendment 2026-11-08).

- A GNOME keyring token arm that fails after sealing keeps its envelope and
  says so. The envelope counts as a token for `irlume keyring forget`,
  `irlume uninstall` and the login wiring guards, whether or not the
  keyring was re-keyed. A later `irlume keyring arm`, run in the account's
  own graphical session, completes the re-key where irlumed can check the
  login password; where it cannot, that arm is refused. Every keyring
  forget in the TUI runs `irlume keyring forget`, so irlumed decides from
  the envelope stored at that moment.

- A sealed login password that holds a space or a non-ASCII byte reaches
  gnome-keyring at session opening. `pam_irlume` hands it to
  `irlume-gkr-unlock --password`, which accepts 1 to 4096 non-NUL bytes
  without trimming. In both modes the helper's journal lines read
  `credential delivered` and `not keyed to the supplied credential`; these
  replace `token delivered` and `not keyed to irlume's token`.

- Test-runner guards recognize leading terminal-control sequences before
  libtest results, avoiding false missing-test failures in TUI checks while
  retaining exact test-name and pass-count requirements.

- Boot-time PAM reconciliation waits for the daemon's start job without making
  the daemon wait for the target that contains reconciliation. Disabled-daemon
  choices, readiness checks and password fallback remain unchanged.

- Camera capability enumeration accepts repeated discrete frame intervals,
  including equivalent fractions, without failing camera operations (#1294).
  The canonical interval list remains unique; malformed responses and the
  raw enumeration limit are still checked.

- Managed concurrent capture reports each role's timing at its callback
  endpoint, including returned cancellation and deadline errors, instead of
  shifting or losing events after the pair finishes (ADR-0008).

- Native continuity evidence validation uses the producer's discard counts:
  RGB warm-up stays inside single-stream fills and IR pays a five-frame
  startup flush. Concurrent validation also includes RGB warm-up and IR's
  extra joint fill after session startup (ADR-0021).

- Camera census reports an unreadable privacy control as unknown (`null`),
  not as a released shutter. Confirmed absent controls remain `false`;
  capture and setup policy are unchanged (ADR-0031).

- Rate-probe escalation counts every dequeue attempt against its existing
  fill budget, so corrupt buffers cannot extend single or paired probes
  without bound. Rate floors and full-fill fallback are unchanged (ADR-0021).

- Stream restoration confirms the displaced control value after an
  acknowledged write. Failed or mismatched readback keeps the recovery
  record claimable instead of marking restoration complete (#188).

- `camera-tune --verify-record` validates and retains its reference before
  tuning, rejects inconsistent fresh evidence, and uses a private output
  directory shared with the daemon instead of its private temporary area.
  Explicit exports resolve their parent directory and never overwrite a
  target. Combined emit/verify options are rejected before tuning (ADR-0023).

- Pair-measurement records refuse acceptance when either camera role has no
  recorded rounds, without inventing missing observations. Aggregated
  continuity-error counts saturate instead of overflowing (ADR-0023).

- The TUI marks clipped recognition results, hides consent toggles controlled
  by local or daemon overrides, and describes fingerprint enabling without
  promising face availability. Setup observations and successful wallet
  sealing no longer claim authentication or wallet-delivery readiness
  (ADR-0030).

- `suncal` rejects malformed or unsupported PGM headers without panicking
  and skips bursts whose frames have different dimensions, rather than
  analyzing them with the last frame's dimensions.

- `camera-tune --verify-record` marks a claimed success as `inconsistent`
  when stored failures or the record's policy evaluation contradict it, or
  evaluation fails. Stored refusals remain `false`, including additional
  producer checks. Missing frame-gap measurements print `n/a`, not zero
  (ADR-0023).

- PAD Markdown reports include the bona-fide non-response rate and sample
  count. Explicit Markdown export failures return a nonzero status instead
  of reporting command success.

- PAD reports leave ACER unavailable when no bona-fide baseline was measured,
  rather than treating the missing error rate as zero. Reports with both
  attack and bona-fide presentations keep the existing calculation.

- `padcapture` stops prompted capture on input EOF and returns failure on an
  input read error, rather than treating either as permission to take another
  sample. Previously appended records are kept; `--no-prompt` remains explicit.

- PAD report export refuses an output that aliases its input corpus, including
  symbolic and hard links, instead of replacing the JSONL with Markdown.
  Distinct existing reports can still be replaced (PAD self-test reporting).

- Debug-log status reports an unreadable setting as unknown, not off, and
  names the elevated status check instead of offering to enable tracing
  (ADR-0008, existing debug mode).

- Debug-log toggles report application failures instead of success, retain
  the saved setting with retry guidance, and reapply an explicit disable even
  when its drop-in is already absent. A daemon reported inactive is not pinged
  through its activation socket (ADR-0008, existing debug mode).

- Enrollment stops guidance and skips new capture requests when cancellation
  arrives during framing or the countdown, including the older-daemon fallback.
  Cancellable enrollment requests recheck cancellation before writing to the
  daemon; work already dispatched may still complete (ADR-0030 section 1.2).

- Cameras marks truncated list rows with an ellipsis at the actual content
  width, preserving status colours and the full Enter details
  (ADR-0030 section 1.7).

- Login & Apps offers Bitwarden setup in its action rows, help and keyboard
  focus only when the background observation reports that setup is needed
  (ADR-0030 section 1.4).

- Diagnostics checks face-authentication wiring and current enrollment before
  reporting face and fingerprint coexistence. Keyring-only rules do not count
  as face wiring, vendor-only stacks are read from their actual source, and
  unknown observations do not become setup advice
  (ADR-0030 section 1.6).

- Diagnostics retains an observed fingerprint-reader claim error and its
  confirmed restart action when enrollment cannot be listed. Unknown enrollment
  stays unknown, and the restart warning names its effect on active sessions
  (ADR-0030 section 1.6).

- TUI shortcuts ask for confirmation before writes or administrator commands,
  including login wiring, fingerprint setup, policy changes and diagnostics.
  Cancelling daemon startup also cancels its queued enrollment (ADR-0030 §1.1).

- Fingerprint coverage and the `--fingerprint-only` guard read PAM type and
  control fields with the shared parser, including case-insensitive and
  bracketed forms. Sudo fingerprint warnings follow only authentication
  includes, not session-only paths.

- PAM wiring reports derive modes from authentication rules and their own
  options, so session-only and reseal-only lines no longer claim face wiring
  or change another rule's reported mode.

- Machine sessions refuse stale lock files after a concurrent legacy-lock
  upgrade, keeping one session per user instead of admitting two callers
  holding different locks.

- Adding a secondary camera refuses publication when enrollment is cancelled
  or asked to yield after its final capture, including during publication
  preparation. The existing camera and account checks still apply
  (ADR-0024 section 4).

- Machine commands keep startup account-existence notes off standard error,
  preserving their structured replies for missing or malformed `--user` values.

- Camera rate diagnostics retain measured below-floor failures and their
  evidence instead of reporting them as unknown. Capture admission is unchanged.

- `irlume login enable` declines new wiring when a referenced auth stack uses
  syntax it cannot safely read, including continued lines and CRLF endings.
  The same check now applies throughout nested auth references.

- LightDM managed-start evidence checks the directories traversed through
  symbolic links before treating configuration as readable by both root and
  unprivileged clients. Supported public symlinks remain valid. LightDM
  managed-start evidence came after 0.15.0.

- LightDM preparation allows cold reads on slow storage. Its former
  three-second service limit and half-second observation limits could stop
  the greeter from starting even before face login was configured. The
  private-view units now allow 90 seconds and each observation 60 seconds;
  a failed or masked preparation still blocks an unprotected start. LightDM
  preparation came after 0.15.0.

- Removing the universal Debian package reloads systemd after the LightDM
  drop-in is gone, so later LightDM starts do not depend on the removed
  irlume executable. Removal stops the private-view refresh units without
  stopping the running greeter; upgrades leave those units alone. The
  LightDM drop-in came after 0.15.0.

- `irlume login enable` wires GDM and SDDM on a stock Fedora again. The check for jumps in
  included stacks (#934) also refused irlume's session line right after `session include
  password-auth`, whose crond jump lands there, so neither greeter could be wired on a machine
  using authselect's `local` profile. That line is `optional` and decides nothing, and a jump
  that lands on it goes on to the line it landed on before. The check came after 0.15.0.

- `irlume uninstall` and `irlume update` now read a deb822 `.sources` stanza
  the way apt does: one disabled by `Enabled: no` (in any zero spelling apt
  reads) is not a source apt lists, so a release `.deb` cleanup leaves that
  PPA alone and update does not call it a stray to clean up. A URI needs its
  scheme, repeated fields count once (the last), a
  whitespace-only line continues its stanza, and a file apt would refuse
  contributes nothing; comments, disabled entries and unrelated sources keep
  their bytes. The parts directory is walked with apt's own file-name rules
  (`GetListOfFilesInDir`): hidden, spaced or otherwise run-parts-invalid
  names (a `.irlume.list` rename, an `irlume copy.sources` backup) are files
  apt never reads, so they do not count as an active PPA lane either. And
  when a `.sources` file mixes the PPA with a repository that is not
  irlume's, `irlume uninstall` refuses the automatic removal and `irlume
  update` recommends an edit instead of it: on software-properties with
  deb822 PPA handling (verified against 0.99.49.4's own
  `add-apt-repository --remove`, which loads every `*.sources` name and
  deletes a matched stanza whole, formatting of other files included) that
  command would take the unrelated repository with it. The refusal runs no
  command and changes nothing; it says how to remove only the irlume URI
  value by hand.

- Keep the PPA lane when its index answers with a transient HTTP 429/500/503:
  the install script demotes an Ubuntu series to the release `.deb` only when
  the index is missing (a reported 404) or lists no irlume, or, defensively,
  when curl reports an HTTP error with no code. `irlume update`'s own probe
  treats an outage the same way, as no proof the PPA serves a series nothing:
  on such an outage it no longer calls the release `.deb` that series' update
  channel, and it does not advise removing the PPA. The install script's
  PPA probe came after 0.15.0.

- `scripts/install.sh` adds the PPA only on an Ubuntu release it serves. It added it on every
  release and fell back to the `.deb`, so on 22.04 every later `apt update` failed with
  `does not have a Release file`. `irlume uninstall` now removes such an entry, and `irlume
  update` says how; by hand, `sudo add-apt-repository --remove ppa:archledger/irlume`.
  Every release-`.deb` path now refreshes the machine's existing repositories first, so the
  package's dependencies (for example `libtss2-tctildr0`) resolve on a machine with empty or
  stale package lists.

- irlumed can open cameras and the TPM on systemd before 252, Ubuntu 22.04 and its
  derivatives among them. `ProtectClock=yes` closes the device list on those versions, so
  every open failed with EPERM: the daemon reported no camera, and nothing could be sealed.
  The unit now sets `DeviceAllow=char-* rw`, which also refuses block devices everywhere.
  Measured with a software TPM and the `vivid` test driver, not with a real camera.

- PPA packages preserve AppArmor parser diagnostics and warn when profile
  loading fails, while keeping installation non-fatal and service ordering
  unchanged.

- Add `attach_disconnected` to the local-bin AppArmor profile so the daemon
  can write replies through the systemd socket-activation listener, which
  binds outside the daemon's mount namespace (#1213). Matches the usr-bin
  profile's existing flag; residual disconnected-name exposures (Kerberos
  ticket read, nameservice pipe rw) documented in the profile comment.

- Debian package upgrades preserve reconciliation timer enablement and stopped
  state when switching from a package lane without the migration marker.
  Fresh installs and upgrades from before 0.7.0 still arm the timer.

- Secure the single systemd activation listener against exec inheritance and
  refuse startup if securing it fails (#1213).

- Enrollment, scan addition, profile removal and recovery management address
  polkit by the well-known name allowed by the shipped AppArmor profiles
  (#1207). Reply-sender, request and process checks remain unchanged. Root
  capture commands no longer ask for a system authentication dialog they
  do not request.

- `doctor --json` keeps read-only systemctl probe output out of its JSON
  and stderr, including when the system bus is unavailable. SSH-service
  detection and the PAM-regeneration guard still use the probe exit status.

- Apply the mirror policy to every APT-using job in the CI and sanitizer
  workflows, including stable Rust, unit-policy checks, fuzzing and ASan
  (#1184). The regression discovers those jobs and requires mirror selection
  before their first package command. Fuzz durations, job timeouts and test
  gates are unchanged.

- The required CI job removes the known slow Azure APT mirror before
  installing packages, retaining the runner's HTTPS Ubuntu archive and
  security fallbacks (#1184). A missing expected fallback is an early
  error. Package signature checks, virtual-camera setup and all test
  gates remain unchanged.

- Diagnostic trace segment attribution (#1150): `trace analyze` reports an
  unavailable sequential envelope if any generic capture's segment lacks
  schedule or fallback evidence, even when a later attempt has a schedule.
  Capture-less operations retain their sentinel and zero envelope. A
  self-heal recapture's closing marker re-emits the retained selection's
  source rather than naming runtime health unconditionally. Authentication
  decisions and capture policy are unchanged.

- CI virtual-camera setup checks that `videodev` loads before requiring a
  module package. It tries the running kernel's core modules before the
  older extra-module layout, so Azure 7.0's unavailable `-extra` package
  no longer blocks an already usable driver (#1157). Module loading,
  pinned loopback build, frame readiness and camera test gates stay required.

- Diagnostic trace collection expires under producer contention and socket
  backpressure, idle full disconnects release the collector, and startup
  precedes producer publication. Queued delivery and terminal records share
  one fixed 15-second grace after observation expiry; trickling readers cannot
  restart it. Write-half-closed readers and complete drain within grace stay
  compatible (ADR-0008, lifetime amendment 2026-10-20).

- Diagnostic report, trace and offline-export files require verified
  creator ownership and mode 0600 on the opened file; changed permissions
  refuse further writes or publication. Known unqualified network
  destinations are refused before artifact data is written rather than
  trusting successful chmod or a durability warning. The recorder checks
  storage before subscribing and removes its empty preflight partial if
  subscription setup fails (ADR-0008, amendment 2026-10-20).

- `irlume trace explain` bounds each record read before buffering it, using
  the smaller of the line limit and the remaining total-byte budget
  (ADR-0008). An oversized record is rejected without reading it in full,
  even without a newline. Inputs exactly at the limits remain accepted.

- irlumed's start-up notice for a template key moved onto the DA-exempt
  storage key now states the downgrade consequence and the restore paths:
  a release from before the DA-exempt storage key cannot open the moved
  envelope, and `irlume recovery restore` or a re-enrollment reseals it
  (ADR-0034 §3.3 and Consequences). Previously the notice read as a benign
  improvement, so an operator running a newer irlumed once - a diagnostic
  run or a test install - did not learn the one-way door had closed until
  the older daemon refused every load with TPM_RC_INTEGRITY (#1148). The
  DA-exempt storage key came after 0.15.0. A StrongerPolicy move stays on
  the same storage key and keeps the plain notice: an older release can
  still open that envelope.

- A split camera pair no longer refuses every batch with "split frame does
  not match its retained capture contract" when the RGB median is slow
  (#1144). The RGB session computed each sample's temporal median on its
  capture thread while the camera kept streaming; once that outlasted the
  queue's spare buffers, the driver dropped frames before the next
  sample's burst, and that sample's own continuity check refused it. Seen
  on a ThinkPad T480. The median now runs while the capture thread keeps
  consuming the stream, on every path that denoises from a held session
  (split, sequential, RGB-only and concurrent captures, and the
  `camera-tune` concurrent probe). The refusal also names the frame's role
  and the failing condition, for example `(RGB: continuity, buffers dropped
  within the aggregate)`.

- `irlume support-report`'s `platform_supported` check warns on a
  distribution outside the Debian, Fedora and Arch families and NixOS, as
  it was written to. It compared the family's display text,
  `other/unknown`, with `"other"`, which never matched, so every platform
  reported `pass`. The check and the report's `platform` text read the
  system's os-release once, falling back to `/usr/lib/os-release` when
  `/etc/os-release` is absent; `IRLUME_OS_RELEASE` does not change them.

- irlumed's background-requalification journal lines ("camera context
  changed since the last qualification", "background requalification
  failed") and the engine's proactive-degradation debug line no longer
  print a literal backslash, a line break and indentation in the middle of
  the message. A test now fails on any Rust source line in the workspace
  that ends in an escaped backslash.

- A face request the retry ceiling refuses before it starts is journaled
  (#1136): `irlumed: face auth '<user>': refused by the retry accounting
  (<reason>)`, or the same after `irlumed: UnsealPassword: '<user>':`, when
  the account reached its 50 unsuccessful requests or its retry state could
  not be read. A lock screen that fell back to the password with no camera
  now says why. It is a policy refusal, not a decision about a face, so it
  is journaled on every tier at notice level, at most once a minute per
  request, peer and account.

- The first split-pair authentication after the IR camera is replugged no
  longer ends at once with `operation-failed` when the camera's metadata
  stream, just opened, names none of the burst's IR frames (ADR-0032,
  amendment 2026-10-18; #1063). The split frame contract still refuses such
  a frame, now as a typed error, and the attempt loop captures once more
  within the window when another attempt fits, at most once per request. If
  it does not fit or fails again, the error is reported as retryable to
  clients that asked for structured errors. irlumed's debug log also says
  when an illumination metadata ring retires after an ERROR-marked buffer.

- Face authentication works again right after irlumed starts, a reboot
  or a package upgrade, and after a camera is replugged, without opening
  the TUI's Cameras page first (ADR-0029 item 1, #887). Account routing
  and split pairs read each camera's RGB/IR role, recorded when its nodes
  were last classified, but nothing classified a camera when it appeared:
  only the startup device selection, after the model load, and a client's
  camera listing did. Until then authentication refused to the password
  with `NoEnrolledCameraConnected`, and `irlume split list` named no
  candidates. irlumed now classifies a camera's roles as it appears,
  under the Dual face sensor policy: the camera worker scans only that
  camera's capture nodes, as discovery does (no stream, no emitter),
  behind any queued request and never while an authentication is
  pending. A camera that stays unclassified is tried again with a
  backoff, and one that is unclassified again within 30 seconds of each
  scan is scanned ever less often, down to once every 10 minutes. The
  first four scans of such a series follow at the 2-second poll, and a
  change that comes after the roles held for 30 seconds, such as a
  switch to a text console and back, is classified at the next poll
  (ADR-0029, amendment 2026-11-11).

- The PPA container build no longer copies its source tree into itself.
  It staged into `/work/ppa-build`, inside the tree
  `scripts/build-ppa-source.sh` copies with rsync, and rsync reads
  directories while it copies, so a large tree could be copied again one
  level deeper each time until the disk filled (a nightly dry run reached
  50 GB). The build root is now a mount of its own, `/out`, so rebuilding
  an older tag is safe too, and `build-ppa-source.sh` leaves a build root
  inside the tree out of the copy.

- On Arch, removing only `irlume-kcm` no longer stops irlumed. The
  recipe set its install script (and `backup`, `optdepends`) before the
  package functions, so the KCM package carried irlume's hooks too, and
  `pacman -R irlume-kcm` ran `pre_remove`, which disables and stops
  `irlumed.socket`, `irlumed.service` and the reconcile units while irlume
  stays installed. They are now `irlume`'s alone, as on the other lanes,
  and the AUR's `irlume-git` recipe follows (ADR-0037).

- `irlume uninstall` on Arch removes `irlume-kcm` in the same pacman
  transaction as `irlume` when it is installed: pacman refuses to remove
  `irlume` alone while `irlume-kcm`, which depends on it, stays. It removes
  the packages under the names they are installed as, which is how it also
  removes the AUR's `irlume-git` and `irlume-kcm-git` of the nightly channel
  (ADR-0037), and on a nightly lane it removes the nightly Copr repository
  or PPA, never the release one in its place. `irlume doctor`'s
  `install-origin` and `irlume update` name the three nightly lanes, and
  `update` on one upgrades through it whatever the latest release; version
  comparisons read the nightly snapshot versions as the release they
  follow. The machine API schema and MACHINE-API.md now describe
  `irlume support-report --json`'s document, including its `install_channel`
  values `fedora_copr_nightly`, `ubuntu_ppa_nightly` and `arch_git`, and the
  conformance script checks it.

- `irlume uninstall` evicts irlume's storage keys through the TPM irlumed
  uses: the `IRLUME_TCTI` and `IRLUME_SRK_HANDLE` that irlumed's unit sets,
  checked against the running daemon as its store directories are, not
  whatever the uninstall process carries (#1088). Where those were set only
  on irlumed, uninstall looked at another TPM or another handle, reported
  the original key as already clean, and left both keys holding persistent
  TPM capacity. The report now names the transport and handle it used. A
  daemon whose running values differ from its unit, or a manager
  environment that sets either, refuses the teardown as for the store
  directories.

- `irlume-gkr-unlock` sends the GNOME keyring token as soon as the control
  socket's listener is the owner of `org.gnome.keyring` itself, as for the
  `--login` daemon, without first asking gnome-keyring for its control
  directory (#850). gnome-keyring answers that only once INITIALIZE has
  returned to its main loop, by when a session's first Secret Service client
  may have queued `Unlock` and `Prompt`, so a client that prompts at once
  could still see an unlock prompt. A socket-activated socket, whose
  listener is the user's systemd manager, still gets the token only after
  the owner reports this user's control directory.

- The AppArmor profile for a source install's `/usr/local/bin/irlumed`
  (`packaging/apparmor/usr.local.bin.irlumed`, loaded by hand) now has the
  two rules the packaged profile gained in #530 and #535: the `rwk` lock on
  the template-key flocks, without which an enforcing profile fails every
  enrollment read with "lock state transaction ... Permission denied", and
  `/dev/media[0-9]* r`, without which camera classification falls back to
  opening video nodes. The packaging parity check now requires both rules
  in both profiles.

- A literal PCR seal now computes the policy it commits to from the PCR
  values it reads, by TCG Part 3 §23.7, instead of asking the TPM in a trial
  session. The STMicroelectronics TPM in a ThinkPad T480 left the PCR values
  out of that trial policy, so every seal there failed its unseal check with
  `TPM2_RC_POLICY_FAIL` (0x99d) and enrollment could not finish. The policy
  is unchanged on every TPM that already worked, so existing envelopes keep
  unsealing. The PCR values are read as one snapshot, and a PCR with no
  SHA-256 value now refuses the seal rather than being left out of it
  (#1067). Thanks to @maurerr for the report and
  diagnosis.

- When one-shot face attempts end their window with the RGB PAD vote still
  incomplete, the prompt now says "authentication timed out; use your
  password", as grouped expiry already did, instead of advice read from the
  last capture: a dim face had produced "it is too dark to see your face;
  add light" although the IR path matched in that light (#1063).

- `irlume camera census` no longer calls a camera an administrator
  deauthorized (`authorized` 0) a kernel or firmware problem: the row names
  the deauthorized interfaces, or the device when it was deauthorized whole
  (it was missing from the census before), and how to re-enable them. A
  device that also has an authorized interface with no driver keeps the
  fault warning for it (#1063).

- A wrapper format drift, an interval drift or a failed format or interval
  read seen at a stream's first dequeue ends warm-up on that dequeue with
  the boundary's own error, as the raw ADR-0031 §4 evidence already did,
  instead of spending the eight-try budget and reporting the drift as an
  unavailable camera (#1035).

- A held concurrent pair no longer recovers a broken stream in place before
  the mandatory sequential fallback. A held-side capture fault fails over at
  once with that side's original error (message, typed payload and class
  preserved, ADR-0030 §5; when both sides fault the most specific class
  wins), the failover reports `concurrent_capture_failure` instead of
  `stream_recovery`, and the faulted role's ADR-0021 rate-evidence entry is
  invalidated explicitly on every capture fault the capture call itself
  returns other than a cancellation or deadline expiry (ADR-0021 amendment
  2026-10-09; #1033).

- Concurrent pair capture no longer renews ADR-0021 rate-evidence reuse
  from a probe-admitted partial window, and a continuity probe on either
  fill path never admits below the full five deltas, so a run of
  error-marked dequeues can no longer pass the floor check on an empty
  window. A held pair re-pays the full 30-delta fill at least once every
  24 hours of daemon uptime, as the bound promises (ADR-0021, #1034).

- `irlume camera diagnostics --json` measures the selected split camera pair,
  both sides in one diagnostic operation, instead of the RGB camera the daemon
  falls back to on a split-only machine, which reported the pair's IR as
  missing. A selected pair that is not connected reports both roles missing
  and opens nothing (ADR-0032, selection-aware diagnostics amendment; #995).

- The ViT RGB PAD input matches the recorded m96 scorer preprocessing
  exactly (ADR-0013 §4, #795): the crop is the scorer's integer ROI
  (float32 box width/height reconstruction, 96/112 expansion, truncation
  toward zero, half-open clip to the frame) and the resize is OpenCV's RGB8
  fixed-point `INTER_LINEAR` (exact 2x downsample uses the matching area
  average), quantized to bytes before `(px/255 - 0.5)/0.5`. The previous
  fractional crop clamped the extent one pixel short and a float bilinear
  sampler fed unquantized samples to the model. Fixtures generated from the
  scorer and OpenCV pin the crop bounds and every tensor element for 14
  frames, including 300x260, 521x463 and 640x480 crops resized to 224. The
  0.55 threshold, the five-frame median, mandatory PAD and the IR cues are
  unchanged. Qualification plan:
  `docs/research/2026-10-06-pad-preprocessing-qualification-plan.md`.

- The LightDM restart gate proves which configuration the running LightDM
  loaded by content, not by comparing a wall-clock change time with its
  start, and without reading `/proc`. irlume's drop-in records a digest of
  every file LightDM reads before it starts and checks it again once
  LightDM has loaded its configuration and taken its bus name, then
  publishes a receipt bound to that launch's invocation, main process and
  monotonic start. `login plan` and `login apply` compare that receipt with
  the current configuration, so a clock step can no longer hide a change,
  and an unprivileged plan under `hidepid` reaches the same answer as root.
  A LightDM started without the drop-in keeps the previous rule (#859).

- Secondary camera-group publication rechecks exact primary and secondary source
  state, account authority and fresh time after key preparation under the account
  lock. Prepared encrypted payloads retain their key-envelope context; drift
  refuses before the first intent write, with existing recovery and publication
  receipts preserved (ADR-0032, guarded publication boundary; #995).

- A failed finger or password no longer releases the sealed keyring secret.
  The fingerprint lane's `keyring` auth line made its release request from
  the auth phase, where a PAM stack keeps running `optional` lines after a
  failed `required` anchor or substack, so a wrong finger or a timeout
  unsealed the secret into a login that was about to fail. The line now
  requests nothing; the release happens in the `reseal` session line, which
  PAM runs only after authentication succeeded, once per login, with a login
  password delivered to the keyring's control socket and a wallet key to
  `irlume-kwallet-init`. The session query reports a password only when the
  daemon accepted one for resealing or a wallet already runs, so a cached
  typo no longer suppresses the release. For a module from before this
  change, irlumed still withholds an auth-phase release while the account has
  a live local desktop or its state cannot be read, as in 0.15.0 (#863, #864)
  (ADR-0003, 2026-10-06 amendment; #859).

- The SDDM and Plasma Login autologin readers order each `conf.d` layer the
  way the login manager reads it, Qt's `QDir::LocaleAware` collation, so
  drop-ins whose names differ in case (`Z.conf`, `a.conf`) set conflicting
  `[Autologin] User=` values to the account the manager actually autologs
  in. Names outside the modeled collation keep the earlier unknown answer
  (#859).

- Paired startup consumes bounded native Parked returns before admission while
  keeping ERROR buffers unviewed and unrequeued. A handled startup park revokes
  both streams' cached admission and requires fresh clean full paired windows;
  other capture and authority failures retain their refusals (ADR-0021,
  parked-buffer amendment; #995).

- Authentication rechecks retained account stores after preparation admission
  and lease contention, before opening cameras. IR readiness refuses pending
  secondary journals without recovery, while no-candidate IR requests preserve
  the configured-target guard before protected loading (ADR-0032, automatic
  account routing amendment; #995).

- Dual authentication resolves its exact primary snapshot and protected key
  before camera acquisition. Secondary pinning borrows that request key and
  uses the same parsed primary bytes, retaining ordinary partial bindings.
  Protected-load failure, retired primary policy or split primary refusal
  performs no camera work; inventory drift during the load refuses before
  acquisition (ADR-0032, pre-open snapshot amendment; #995).

- Camera-selection reads retain ordinary mode and pin alongside verified
  split authorization through the bounded publication retry. A valid moved
  generation cannot repair malformed camera selection, and an unchanged
  missing reference is not read twice when its selected pair becomes
  malformed (ADR-0032, 2026-10-04 coherent-reader amendment; #995).

- GNOME token arm and re-arm hold the PAM writer lock from the authoritative
  delivery check through durable envelope publication. A private root CLI
  helper transfers the primary and legacy lock descriptions to irlumed;
  missing, older or untrusted helpers refuse token sealing. Ordinary disable
  then either removes delivery before the check, making arm refuse, or sees
  the published token and refuses removal (ADR-0003, 2026-10-03 amendment; #859).

- GDM token-arm checks select Debian's or Ubuntu's configuration from the
  installed package owning the selected executable, excluding the other
  packaging's stale file. Removed packages, ambiguous ownership, replaced
  executables and changing metadata refuse selection. Runtime settings
  override the selected custom file per key (#859).

- Login reconciliation deactivates LightDM's existing `pam_irlume` face and
  credential-release rules before querying daemon capabilities when remote
  seats are blocked. It preserves PAM jump slots and existing reseal lines;
  adding or restoring rules still requires established capabilities (#859).

- Daemon account lookups use a deadline-bounded NSS subprocess instead of
  blocking the authentication worker inside an account provider. Registered
  UID holds still bind records, fresh ownership checks remain fresh, and
  failed lookups remain unknown. Helper admission includes pending reaps, so
  stalled providers cannot accumulate unbounded cleanup threads (#859).

- Uninstall and login guards read irlumed's environment files and ordered
  environment resets, refusing unreadable or ambiguous settings. Uninstall
  carries one daemon-generation snapshot through stop and custom-store cleanup,
  retains installation configuration when cleanup fails, and keeps the TPM
  storage key for moved state trees or surviving envelopes. A durable retention
  record refuses destructive retries after an incomplete uninstall or retained
  data until earlier stores have been reconciled. Successful `--keep-data` and
  intentional override keeps prominently report that future refusal and link
  the manual-only recovery protocol. Unit numeric escapes require exact ASCII
  digits; sign-prefixed forms such as `\u+0e9` refuse rather than selecting a
  different store (#859).

- LightDM configuration checks retain deletion evidence for symlink targets
  without counting changes beside intact targets. Explicit `-c`/`--config`
  invocations keep irlume's authentication lines out of the greeter. Bounded
  reads pin and type-check files before opening them for data, and unrelated
  non-UTF-8 process names do not invalidate the process check. A LightDM
  launch without a managed-start receipt, such as one started without
  irlume's drop-in, keeps the timestamp-based restart rule (#859).

- GNOME keyring token arming requires a provably reached `reseal` session
  rule, following PAM includes, substacks and numeric jumps. Unreadable or
  unsupported stacks refuse the arm. GDM's fingerprint stack must also
  deliver the token, including while an enrolled reader is disconnected.
  This check does not query or activate fprintd. PAM reads reject special
  files and bound bytes and include expansion before further reads (#859).

- Login-manager checks follow manager-specific hash and quote rules and
  refuse malformed GDM/LightDM files or unsupported Plasma Login syntax.
  Token arming refuses when the autologin result depends on the read order of
  a drop-in directory that holds a name outside the modeled Qt collation, or
  on the Plasma parser version. Ordinary higher-priority settings override
  supported alternatives; unreadable or potentially immutable files still
  refuse (#859).

- TPM policy upgrades rank pcrlock envelopes against the current prediction
  for their NV index. A policy re-provisioned over OS-only PCRs can move to
  literal PCR 7 at template-key startup migration or a password-verified
  keyring reseal. Unreadable, invalid or unrelated predictions leave the
  existing envelope in place (#859).

- Queued keyring releases whose account did not resolve at registration
  refuse before retrying NSS on the authentication worker. They cannot
  borrow a later request's account binding; a new request can retry after
  account resolution recovers (#859).

- For a LightDM launch without a managed-start receipt, such as one started
  without irlume's drop-in, the timestamp-based restart rule checks `/etc`
  when `/etc/lightdm` is missing, so removing the configuration directory
  does not restore irlume's authentication lines while the running daemon
  may still serve remote login screens. Unrelated `/etc` changes stay
  excluded while `/etc/lightdm` exists (#859).

- Privileged PAM prompts skip the face invitation when the daemon reports
  the RGB-only convenience tier, leaving the first input to the password
  provider even when it is `yes`. Camera-free status reads preserve the
  explicit IR-only policy and existing daemon authorization (#967).

- A failed account-home lookup no longer skips the GNOME keyring token
  delivery check before `irlume keyring arm`. The CLI treats an unknown home
  as a possible token because irlumed resolves the account independently
  (#859).

- Enrollment requests that later refuse a write leave the template key's TPM
  policy untouched during their preliminary read. Recovery refusals offer
  `irlume recovery forget` for removable sockets, FIFOs and symbolic links;
  recovery reads reject special nodes without blocking. Startup attempt
  records use one account uid for classification and filing
  (#920).

- PAM no-anchor cleanup now removes old irlume lines byte-exactly from
  unreadable or safely continued stacks and edited overrides when no jump
  counts them and no unreadable auth rule may still be an anchor. A changed
  vendor override is rebuilt if its new recipe can land. Reconcile avoids
  repeated attempts on an active greeter whose recipe cannot land, retries
  when its anchor returns, and removes LightDM's reseal-only lines if their
  anchor disappears on a remote seat (#959).

- PAM wiring does not place a face-success line before an authentication
  `include`, `substack` or Debian `@include` whose shared stack, or a stack
  it references, cannot be loaded; it also unwires an active face line if
  such a stack later becomes unreadable (#935).

- NixOS PAM placement refuses a password substack where a required
  `pam_unix.so` is followed by a required or requisite `pam_deny.so`,
  because that chain denies password login even after the verifier
  succeeds. A sufficient verifier inside a nested `substack` cannot skip
  a later parent denial. The checks use exact PAM module basenames and
  validate the shape of irlume lines tolerated in a delegated service's
  rendered text, so a lookalike module or forged comment cannot hide a
  rule from placement checks (#958).

- PAM wiring checks jumps in readable stacks brought in by `include` or
  `@include` when they reach into later lines of the parent stack. An edited
  override or in-place stack keeps the counted lines in their places instead
  of moving the jump; a disable can still remove irlume's lines when that
  restores the included jump's vendor landing (#934).

- `irlume login enable` and reconcile take irlume's lines out of a stack
  they find no anchor in when an earlier release wired it (ly and
  cinnamon-screensaver's `auth include login`, whose included stack starts
  with `pam_nologin.so`, stopped qualifying in 0.15.0), as `login disable`
  takes them out, with the same checks for the numeric jumps that count
  them, and report both facts. This covers a stack irlume edits in place,
  where a matching backup is restored as a disable restores it, and an
  irlume-created override, which nobody edited is removed with the vendor
  copy restored; `login enable --force` takes the lines out the same way
  when its rebuild cannot land. Reconcile no longer fast-paths over such a
  stack: an anchor its recipe can no longer land on counts as a regression,
  so the self-heal performs the removal. A remote-seat greeter whose edited
  override already holds the right lines keeps them, a wanted surface whose
  lines come out this way counts as dropping for the GNOME keyring token
  guard, and an opt-in `--with-sudo` or `--with-polkit` surface that comes
  to nothing this way, override included, still fails the run (#932).

- The NixOS module renders its login-profile PAM wiring against current
  nixpkgs, where SDDM's authentication `substack`s the `login` service
  instead of listing the module chain. The face line now sits immediately
  before that substack with a `pam_permit.so` landing immediately after
  it, mirroring the block `irlume login enable` writes on FHS distros, so
  an empty-Enter face attempt at the greeter completes the login instead
  of failing after the daemon already matched the face and unsealed the
  password. Flat login chains place the face line immediately before the
  password prompt and render no landing, and a password chain reached
  through an `include` takes the `sufficient` form instead, because libpam
  expands an include inline and a jump would skip only its first expanded
  rule. Greeter face lines carry the `kr` keyring-continue arg: after a
  cold login's face match sets the login password, the face line returns
  `PAM_IGNORE`, so the password stack and its keyring module still run.
  The face line anchors only on a known password stack
  (password-auth, system-auth, common-auth, login), and evaluation fails
  on any layout the placement cannot prove safe: no or ambiguous password
  delegation, an occupied or shared order slot, a numeric jump in the
  outer chain or an include expansion (libpam counts flattened lines, so
  such a jump can land outside its own file; a substack's internal jumps
  are atomic and stay allowed), a required gate inside or behind the
  skipped stack (the password verifier pam_unix and the terminator
  pam_deny are not gates, though a required or requisite
  pam_deny must sit after a sufficient verifier, not before it or
  alone), a module that is neither password, keyring
  nor denial inside the skipped stack (a face grant would silently skip
  its policy), a required or requisite pam_unix or pam_deny above the
  anchor, directly or inside a preceding delegation, where the
  empty-Enter arm could never complete, and for an include anchor any
  required, requisite or bracketed control after it, direct or inside a
  delegation after it (the sufficient form returns at the face line), an
  extended control or unresolvable delegation (including one into a service
  whose text was overridden, since the inspected rules no longer
  describe the file libpam runs), or, for substack anchors, a password
  stack with no required rule at all. Controls are compared case-insensitively
  with surrounding whitespace trimmed, as libpam reads them. Found in live
  NixOS 26.05 acceptance: the lock screen worked, the greeter fell back to
  the password after a 0.93-score match (#955).

- PAM wiring accepts vertical tabs, form feeds and carriage returns inside
  closed bracketed controls that Linux-PAM parses. A line such as
  `auth [success=1<VT>default=ignore] pam_unix.so` keeps its bytes and is
  treated as it is with a space there by enable, disable, reconcile,
  doctor and `--adjust-jumps`. An embedded carriage return in a control
  or comment no longer makes an enable rewrite an already-correct override
  while claiming its comments were changed. These characters outside
  comments and valid bracketed controls, and CRLF line endings outside
  comments, remain refused (#931).

### Security

- Move the build-only `zip` dependency of `edgefirst-tflite-sys` from 8.6.0
  to 9.2.2 in both the application and fuzz lockfiles, through the
  published `edgefirst-tflite`/`edgefirst-tflite-sys` 0.11.1 (#1103).
  `zip` 8.6.0, which RUSTSEC-2026-0367/0368/0369 and RUSTSEC-2026-0429
  cover, is out of both graphs, and `deny.toml` carries no exception for
  them. A lockfile graph guard in `irlume-vision` keeps every zip at or
  above the 9.0.5 advisory floor and both tflite crates on their reviewed
  registry version, source and checksum. The upstream review is in
  `docs/research/tflite-0.11.1-audit.md`; the earlier zip-9 qualification
  is in `docs/research/tflite-zip9-pin.md`.

## [0.15.0] - 2026-09-29

### Added

- `irlume login enable --adjust-jumps` adds irlume's lines to an `/etc`
  copy of a vendor PAM file whose only obstacle is a numeric jump in a
  line you added, such as `[success=1 default=ignore] pam_fprintd.so`
  right above the password substack of a Fedora plasmalogin, by changing
  the jump's value. Each adjusted jump skips the same lines of yours as
  before, and irlume's lines among them, and lands on the same line, with
  one exception: the success of a `pam_fprintd.so` line lands on irlume's
  `pam_permit.so` landing when irlume puts that line right after what the
  jump skips. Here `success=1` becomes `success=2`: the verified
  fingerprint's success is recorded, and irlume's keyring and reseal lines
  run after it as before. Any other action, a failure or the success of a
  `pam_succeed_if.so` group check among them, skips irlume's lines up to
  the line it landed on. Only the jump's digits change, so a control
  written `[success = 1 default=ignore]` keeps its blanks.
  `login disable --adjust-jumps` takes irlume's lines out rather than
  leave inactive lines in their places: it lowers a jump that counts them,
  or moves a landing off a line of irlume's it takes out to the first line
  after them. `login enable --adjust-jumps` does the same on a login or lock
  screen the configuration no longer wants wired. Without the flag an
  enable keeps the file and fails as before, and a disable keeps inactive
  lines; the preview and the refusal name each line the flag would change
  by its number, with its jump values before and after, and where its
  jumps would land, never quoting a line. A jump of the vendor copy that
  irlume's lines had moved when the copy was made is left as the vendor
  wrote it, since taking irlume's lines out gives it back its vendor
  landing, and the output names the line it lands on now. The flag applies to irlume's `/etc` copies of vendor PAM files
  only: a stack irlume edits in place, such as `sudo` on Debian, keeps
  inactive lines on a disable, as without it. Where it cannot show that the
  jumps keep their landings, the flag changes no jump and the run goes as
  without it: a jump across an `include` or past the end of the stack, a
  disable that would land a jump on the end of the stack, an `include`
  above irlume's lines whose stack has a numeric jump that could land past
  its end, a control not in brackets, or a `substack` whose file
  irlume cannot read where PAM finds it, or cannot read as PAM does, since
  PAM counts a substack it cannot load as two modules. A file with a line
  continued with `\` or a line irlume does not read as PAM does is handled
  as without the flag. Over the inactive lines a disable without the flag
  left, an enable that would move such a jump says to run
  `login disable --adjust-jumps`, then `login enable --adjust-jumps`, or
  why that disable would keep them too. The `login plan --json` changes
  carry `jumps_adjustable` for a surface the flag would handle
  differently; the machine API never changes such a line (#875).

- Diagnostic trace schema 5 times the grouped sequential route's capture
  batch phase by phase: `sequential_rgb_start`, one
  `sequential_rgb_sample` per sample, `sequential_rgb_release`, then the
  same three for IR, so a traced run divides the batch that took about
  5.2 s of an 8.1 s BRIO grant into session start, samples and release for
  each camera (#856). The first RGB sample includes the warm-up and
  delivered-rate fill; the IR start includes emitter enable, warm-up and
  rate fill; the IR release includes the emitter restore. A new
  `grouped_evaluation` stage times each grouped route's evaluation of its
  collected samples, which lies inside `finalization`. Schema 4 and older
  subscribers omit all seven records; the recorder now requests schema 5,
  which a daemon started before the upgrade refuses as an unsupported
  schema until it restarts. Capture, decisions and the concurrent routes'
  records are unchanged.

- Keyring arms seal the login password where oo7 keeps the login
  keyring, as on Fedora 45 GNOME, whose login screen hands the password
  to `oo7-daemon` through `pam_oo7`: oo7 opens the keyring with that
  password and cannot open one keyed to a GNOME keyring token. irlumed
  looks for oo7's files in the default keyring directory
  (`~/.local/share/keyrings/v1/`, or the `login.keyring.migrated` stamp
  oo7 leaves after copying a gnome-keyring file), and `keyring arm`,
  `reseal`, `setup` and the TUI, run in the user's own session, also
  ask which program provides the Secret Service. Such an arm keeps a
  GNOME keyring token that is already armed: it refuses and names
  `irlume keyring forget`, which re-keys the keyring back to the
  password through gnome-keyring. `irlume doctor` names `pam_oo7` as
  the module that unlocks `oo7-daemon`, and `irlume login status`
  counts pam_oo7's auth and session lines as a keyring hand-off.

- **With a GNOME keyring token armed on Fedora 43 or 44, run
  `irlume keyring forget` before upgrading to Fedora 45.** On Fedora 45
  the login screen unlocks the login keyring through oo7, which migrates
  it with the login password, so a keyring keyed to a token does not
  carry over. After the first login on Fedora 45, `irlume keyring arm`
  seals the login password, which oo7 accepts.
  `irlume doctor` (new check `keyring-os-upgrade`),
  `irlume keyring status`, `irlume keyring arm` and the TUI's Password
  Wallet page and Diagnostics give this step on Fedora 43 and 44.

- Camera selection order as a pure function (ADR-0029 §1, §3). For
  one account it picks the connected camera to use when camera
  selection is automatic: the primary camera when both of its sides
  are bound and it is connected, otherwise the account's added
  cameras in the order of their camera identities, never the order
  they were added in; a primary that cannot serve the requested mode
  gives way to an added camera that can. Two added cameras that share
  one pair, two connected cameras that cannot be told apart (same
  model, no serial), an inactive added-camera store and an external
  camera under the external-camera prohibition are skipped and
  reported. A camera the account is not enrolled on is never chosen,
  and when nothing usable is connected the answer says why. An
  account whose primary camera binding is incomplete (enrolled before
  bindings existed, or on a camera without an IR node) is not
  refused: unless one of its added cameras is chosen, the answer is
  that automatic selection does not apply, and the account keeps the
  camera the daemon uses today. A second function ranks the cameras a
  first enrollment may use: the `IRLUME_CAMERA_PIN` allowlist, then
  built-in cameras, then the camera identity, never the `/dev/video`
  number. Nothing calls either function yet: camera selection is
  unchanged.
- Password Wallet and Recovery put their actions on one row (ADR-0030
  §2, §1.4, §1.6, §1.10, C2). Each action on the row is a click target
  only where its words are, F6 highlights only the focused one, and a
  window too narrow for every action continues the row below without
  splitting one; the Wallet's row follows the order F6 walks, so `p`
  now comes before `d`. The Wallet's binding row names the seal's tier,
  for example "Tier 2 · pcrlock", and no longer shows the pcrlock NV
  index: F4 lists the full seal policy under the wallet's observation
  age, and Diagnostics still shows it. A fact the daemon has not
  answered reads unknown with the reason ("daemon not answering",
  "daemon still starting", "this account may not connect to the
  daemon", "daemon did not report it" or "no answer yet"), and an
  action row under the facts, which F6 reaches ahead of the page's
  own actions, offers refresh and, while the daemon is down or
  refuses the account, Diagnostics; it replaces Recovery's
  "start irlumed from Diagnostics" sentence. The TPM row says whether
  system checks are pending, did not finish or are out of date, the PCR
  check reads "unknown (not checked yet)" until a check runs (opening
  the page, `r` or `d`), and an unarmed wallet's binding reads "not
  armed; tier decided at arm time" instead of "policy unreported by
  daemon". The pages' texts no longer name keys. What each key does is
  unchanged: `b` needs an armed seal, `p` a Tier 2 seal, `f` on a GNOME
  keyring token or an unreported seal kind still runs the CLI's re-key
  flow, and Recovery's passphrases stay masked and its forget still
  asks first.

- `irlumed` checks `cameras.conf` at start against the stricter
  grammar of ADR-0029 and logs a warning for a file it cannot read, a
  camera key set on more than one line or holding a line break or a
  control character, a line without `=`, and a key it does not
  recognize (legacy `capture_mode.*` lines stay silent). `set-cameras`
  also names a camera setting problem that remains after it saves the
  pair. This release still selects cameras exactly as before.

- Diagnostics expands the selected check in place (ADR-0030 §2, §1.7,
  §1.8, C2). Each check is one row whose diagnosis ends in an ellipsis
  when it does not fit. Enter, or a second click on the selected row,
  opens the full diagnosis under it, then the fix as an action row
  that says what the fix does, or what to do when there is no
  automatic repair; Enter again or Esc closes it, and the open row
  follows the selection. Opening a row never changes anything: `f`
  still runs the fix, and a fix that runs as root still asks first.
  At 120 columns or wider the selected check's diagnosis and fix also
  stand in a right-hand details column, the one Cameras already had,
  now drawn by one helper for both pages; a details column taller than
  the window ends in an ellipsis. The boxed "diagnosis" panel is gone:
  the counts lead the page, the TPM, Secure Boot and PCR policy facts
  follow the list, and the whole page scrolls with the mouse wheel,
  which no longer moves the selection there; moving the selection
  brings the selected check into view. Rows, hints and check texts no
  longer name keys: the action rows and the bottom bar do.

- Faces groups each profile's scans by the camera that captured them
  (ADR-0030 §2, C2). The profile's line counts its scans against the
  capture target ("12 scans · capture target met", "3 of 10 scans
  (capture target)") and says nothing about readiness or conditions. The
  primary camera's group stays collapsed until Enter or a second click
  on it or on its profile opens it; it then lists each scan with the
  local day it was captured, or "date not recorded" for older scans and
  older daemons. Each added camera the profile has scans on is one row
  with its count, calibration, capture dates and connection, and `d`
  removes that camera group after a confirmation; an added camera left
  behind by a renamed or deleted profile is listed after the profiles
  and can still be removed. The raw group id no longer appears, on the
  row or in Activity, and the "[x]" tip, which had no key behind it, is
  gone. When the added cameras cannot be read, Faces says so under the
  list, naming the kind of failure but never the store's detail. The
  Cameras page tells how to add a camera that is not enrolled for the
  account: enroll a face first, or make it the daemon's camera and run
  `irlume enroll --add-camera` (with `--name` when the account has
  several profiles). `i` runs the recognition test with `IdentifyFor`
  for the account the TUI shows, on any page, and stays on that page;
  once the profile list has been read and is empty, it says so and
  opens no camera. The result names the matching profile, or gives the
  outcome and cause in the Overview's words, never a score or a
  threshold, and shows in Activity, under the Faces list and on the
  Overview's last-attempt line. A test the daemon turns away unrun,
  such as for a busy camera, reads "did not complete" with the daemon's
  reason ("did not complete: the daemon was still starting" while it
  loads its models); a throttled test, or one where face unlock is not
  the configured method, reads "refused" as on the Overview, and an
  older daemon's refusal reads as needing a newer irlumed. The Test
  Recognition page is folded into `i`: it leaves the sidebar, so `v`
  now only lists Cameras before the daemon reports its camera
  inventory, and `irlume tui --page identify` still opens Faces for
  existing launchers while the usage text no longer lists it.

- The Overview leads with the account's last face attempt (ADR-0030 §2,
  C2). The TUI reads the attempt record with `LastAttempts` for the
  account it shows, on its own worker with a 4 s budget: on entering
  Overview (Esc and `h` included), after every action, on `r`, and every
  15 seconds while Overview is open and idle. A reply for another
  account or from before an invalidation (including a camera docking
  change) is dropped. The line names the surface ("Last unlock", "Last
  admin prompt", "Last recognition test" and so on), when, the camera by
  its recorded name (with "no longer connected", "different port" or
  "replaced unit" from the record and a current camera listing; Overview
  never requests the listing itself), the outcome, the cause in plain
  words from one closed table, and the elapsed time; after a recognition
  test the last authentication is reported beside it. It never shows a
  score or a threshold. An empty record, an older daemon, a peer that
  may not read the record and a daemon that does not answer each read as
  such. Dates older than two weeks use the zone offset in force at the
  attempt. When the attempt does not fit on one line, the outcome and
  cause keep the first line and the camera moves to its own line if a
  row is to spare, otherwise its name, then the elapsed time, then the
  camera give way; any Overview line still too wide ends in an ellipsis,
  and on a short window spacing gives way so the recommended action
  stays on screen.

- Daemon facts for the Overview and Faces pages (ADR-0030 §2, C2). A new
  `IdentifyFor { user }` request runs the 1:N recognition test against one
  account's enrollment only. It is root-or-target: the daemon refuses any
  other peer before the request is queued, so it never reaches the camera,
  the enrollment or the account's attempt record, and the refusal reads
  the same whether or not the account exists. It answers with the
  existing `Identified` reply and is filed as an `identify` attempt in
  that account's record, for root as well (root's account-less `Identify`
  still searches every account and files nothing). New scans record when
  they were captured (`captured_at`, unix seconds, omitted for older scans
  so an unchanged enrollment serializes exactly as before); the enrollment
  reply carries a per-scan `scan_captured_at` aligned with `scans` and a
  `first_captured_at`/`last_captured_at` pair per added-camera profile,
  all optional, so older daemons and older scans read as "date not
  recorded". Each camera bucket in the attempt record keeps the camera's
  display name as read at its latest attempt, so a client can name the
  camera of the last attempt without a listing that opens devices.

- The per-account attempt record (ADR-0030 §5, C2). The daemon files
  every face attempt in a root-only record under its state directory
  (`/var/lib/irlume/attempts/<uid>.json`): the latest attempt of each
  kind (`authenticate`, `identify`, kept apart so a recognition test never
  displaces the last real authentication) and the last five attempts per
  camera, bounded as a whole — at most eight camera buckets, the least
  recently used evicted, buckets idle for ninety days pruned on write.
  Each entry carries the time, the surface (login / lock / elevation /
  app / other, from the operation class resolved with a session state the
  daemon establishes for the *requesting login*: warm only when the PAM
  conversation's own process sits in a `user`-class logind session of the
  target account; anything unresolvable is cold), the outcome class, the
  cause, the elapsed time, and the camera as a share-safe location —
  model, USB port chain, descriptor token and, for a unit with a serial, a
  keyed per-account discriminator; never a score, threshold, reason prose,
  serial or node path. A new user-scoped `LastAttempts { user }` request
  (the account and root, also while the daemon is starting) returns it,
  camera-free, with each camera bucket marked `connected` — the same
  port, descriptor token and, for a serial-bearing unit, the same keyed
  discriminator, so a same-model replacement in the same port reads as
  replaced. `ListCameras` rows gain `port_chain` and `descriptor_token`
  so the record maps to a listed camera. The record is history: it is
  written off the reply path, a write failure is logged, and it never
  changes a reply. Packaged AppArmor profiles allow the record's lock
  and the session-state reads.

- Structured attempt causes (ADR-0030 §5, C2). Every refusal now names
  why from a closed vocabulary — `no-face`, `liveness-refused`,
  `below-threshold`, `privacy-shutter`, `camera-unavailable`,
  `not-enrolled-on-this-camera`, `setup-unavailable`, `cancelled`,
  `timed-out`, `method-not-available`, `policy`, `configuration`,
  `retry-throttled`, `daemon-starting`, `other` — decided where the
  result is decided and never inferred from prose: on the engine's
  outcome (defaulting to what its kind implies, overridden where the
  kind is coarser, such as a camera-binding mismatch), at the engine's
  error boundary (`Error::cause()` on the typed variant; the privacy
  boundary gains `Error::PrivacyShutter`, raised where the camera layer
  observes the shutter engaged), on identification results, and for the
  daemon's pre-camera refusals (method, policy, configuration, retry
  throttle). On the wire `AuthResult`, `Identified` and `OperationError`
  gain an optional `cause` (absent on a grant and from an older daemon;
  an unknown value decodes as `unknown`).

- The daemon correlates camera roles itself (ADR-0030 §4, first C2
  slice): every `ListCameras` row carries an opaque pair `handle` (a keyed
  digest of the pair's identity under a per-instance secret, so it names
  the unit without revealing the serial and means nothing off the
  machine), and the enrollment reply's `primary_camera` and each camera
  group carry `connected_handle`, the handle of the connected pair whose
  identity matches that binding, correlated from sysfs at reply time. The
  TUI labels rows by handle, so an ordinary account now sees `Primary
  camera` for its own serial-bearing built-in camera instead of `role
  unknown`; a same-model twin reads `not enrolled`, and after a docking
  event roles stay unknown until the re-issued enrollment reply lands. A
  client that opts in (`ListProfiles { handles: true }`) receives, as an
  ordinary peer, `vid:pid` binding sides and opaque group ids (which
  `RemoveCameraGroup` accepts) in place of the serial-bearing ones; root,
  and clients that do not opt in, keep exactly what they received before.
  Against an older daemon the TUI keeps its identity rule. A camera whose
  UVC node name repeats the product (`ASUS FHD webcam: ASUS FHD webca`)
  is shown once, and the details header says why a role is unknown.

- TUI interaction rules (ADR-0030, phase C1): `1`–`9` jump to a fixed
  section each (`1` Overview … `8` Preferences, `9` Fingerprint),
  `g`/`G` go to the first and last row, and the global letters (`r`
  refresh, `i` Test Recognition) keep one meaning on every page, so
  rename on Faces moved to `n`, reseal on Password Wallet to `b`, IR-only
  and its readiness check on Preferences to `o` and `c`, and the logs on
  Diagnostics to `w`. Enter opens and never changes state; Esc closes the
  innermost open panel before going home. Status lines use one five-glyph
  vocabulary (`●` `○` `◐` `✕` `⚠`) on every page, action rows lose their
  spacer lines, the daemon's state joins the page caption so the bottom
  bar carries the Activity log alone, the header's `advanced` marker names
  its key, Diagnostics clips long details with an ellipsis, and when the
  content area has room for both (about 135 terminal columns) the Cameras
  page shows the selected camera's details in a right-hand column. Esc no
  longer quits during a running task; `q` remains the escape hatch.

- The TUI's Cameras page lists each camera by its own name with its role
  for the account (`Primary camera`, `Added camera #N` or `not enrolled`)
  and whether it is ready, instead of `video0+video2` and a USB
  id (ADR-0029, phase A). Enter opens a details panel carrying the identity
  (with a warning when the descriptor has no serial), the nodes, the
  connection, the enrollment facts and the capture-schedule observation;
  `u` makes the selected pair the one the daemon uses. On the wire
  `ListCameras` rows gain optional `name` and `serial_present` for every
  peer and the full `identity` (with the serial) for a root peer only, and
  the enrollment reply gains the primary binding as `primary_camera`;
  older clients and daemons ignore or omit them. The capture-history line
  says "not fetched yet" until its first poll instead of blaming the daemon.

- The experimental IR-only policy resolves the configured camera pair against
  the account's added cameras as the dual path does (ADR-0028, Phase 1). A
  pair that matches an active secondary group by strict equality of both
  sides scores against that group's own IR scans and calibrations; account
  policy is checked on the real primary first, the primary keeps precedence,
  and an ambiguous or one-sided match is still a binding mismatch. Immediately
  before every IR-only grant the resolved store is re-read: the primary scope
  requires the digest pinned at load, the secondary scope the dual path's
  grant boundary under the request key, so a reset or removal during capture
  refuses. `irlume auth sensor preflight` names the resolved scope (primary,
  or an added camera by its position) and a new cause: the added camera's
  store is inactive because the primary changed (`secondary_inactive`).
  Validated on the reference machine before the route was enabled: the
  NexiGo N930W as the added camera grants IR-only in 4.8–5.0 s (6.3–6.5 s
  on the dual path, refused in 143 ms before), the Logitech BRIO primary is
  unchanged at 1.4 s, and the grant boundary refuses when the added camera's
  store is removed during a capture. On the wire `ir_readiness` keeps its old
  vocabulary for older clients and the precise cause travels in
  `ir_readiness_detail`; adding a camera into a store whose other groups are
  inactive is refused until those are removed, so one addition can never
  silently reactivate stale authorizations.

- `release_probe` example in `irlume-camera`: arms a paired RGB+IR session
  through the crate's real paths and times the two stream releases
  separately, in either order, with an optional idle pause between rounds.
  Used to attribute the NexiGo N930W's ~0.8 s `stream_owner_release`
  (#797): the camera stalls once per session cycle wherever the sequence
  hits it, so the order of the two stops moves the cost rather than
  removing it.
- Diagnostic trace schema 4 adds two stage timings: `capture_setup`, from the
  completed enrollment load to the first capture route starting to stream, and
  `finalization`, from the release of the owned streaming sessions to the
  engine return. They close the two uninstrumented gaps that accounted for
  about a third of a concurrent authentication's wall time on the NexiGo N930W
  (#797). Schema 3 and older subscribers omit both records; the recorder now
  requests schema 4 and an older daemon refuses it as before.

### Changed

- Messages about a numeric jump that irlume's lines would move, and about
  a line of yours that irlume's lines would move past, name each line by
  its number in the file, or in the vendor copy an override is made or
  rebuilt from, and irlume's own lines by what they are, never by their
  text: a module's arguments can hold a secret, and reconcile's messages
  reach the system journal. That covers the refusals and warnings of
  `irlume login enable` and `disable` and reconcile's log (#933).

- If RGB-only enrollment was made while irlume used a YUYV-only IR camera
  as its colour camera, as it could on a ThinkPad T480, enroll again: such
  a camera is now classified IR, so RGB-only operation selects the colour
  camera instead (ADR-0031 §1, #887).

- Face at `sudo`, `su`, `doas` and polkit prompts gets 10 seconds instead of
  5, and those prompts use the bounded PAD collections the greeter and lock
  screen use by default (`privileged_grouped_pad_evidence`, now on; `0` turns
  it off): grouped collection on a measured sequential pair, as before when
  opted in, and now also managed concurrent collection on a qualified
  concurrent pair (ADR-0020 amendment 2026-09-26), each reserving the login
  window. An ordinary attempt casts one of the five RGB PAD votes, so neither
  a sequential Logitech BRIO nor a concurrent NexiGo N930W (about 4 s of
  stream start-up per attempt) could finish at `sudo`; with the grouped
  collection the BRIO granted `sudo` 3 times out of 3 with the setting absent
  (6.5 to 8.7 s), and the NexiGo grants the lock screen through the managed
  collection in 6.7 to 8.1 s. Evidence requirements and thresholds do not
  change. A refused attempt now waits up to 10 s (15 s when a collection
  applies) before the password prompt. Maintainer decisions from the
  2026-09-26 hardware session.

### Fixed

- Make password-verified retry reset available on NixOS by staging its
  verifier in a private root-owned runtime directory and copying its
  dedicated PAM service into `/etc`. Keep the existing trusted-path checks
  and daemon privilege restrictions; no writable-store exception is added
  (#952).

- Release VEX generation requires a completed advisory scan before writing
  an artifact. It passes an actual temporary configuration file to
  `cargo-deny`, preserves other settings, and refuses scan errors,
  unreviewed findings or incomplete diagnostics.

- Update the transitive `chacha20` dependency to 0.10.2 so the RNG's SSE2
  fallback uses only SSE2 instructions. The previous 0.10.1 pin used an
  SSE4.1 intrinsic on that path and was yanked upstream
  ([RustCrypto/stream-ciphers#580](https://github.com/RustCrypto/stream-ciphers/pull/580)).

- Both AppArmor profiles allow ONNX Runtime to enumerate PCI devices while
  the daemon loads models, removing the startup denial for
  `/sys/bus/pci/devices/` (#925).

- irlume now wires a login or lock screen stack that names no shared
  password stack it knows next to the stack's first auth line only when
  that line is the password step, a `pam_unix.so`, `pam_unix2.so` or
  `pam_sss.so` rule that counts a correct password and whose failure fails
  the stack, or an `include` of a stack whose first line is such a step,
  which irlume reads where PAM finds it, and when no auth line below it can
  check a password. irlume's lines are designed to follow the password step
  and a line whose failure fails the stack. PAM puts an included stack's
  lines in the include's place and irlume's face line jumps over the first
  of them, so a face match stands in for the password step alone and every
  other line of the stack still runs, gates such as `pam_nologin.so`
  included. LightDM on openSUSE and on Alpine is wired that way; ly and
  cinnamon-screensaver on Arch, whose included `login` checks
  `pam_nologin.so` first, are no longer wired, and such a stack an earlier
  release wired keeps irlume's lines until `irlume login disable` takes
  them out. A Debian `@include` of `common-account` and the like below the
  first auth line is read where PAM finds it too, and its auth lines held
  to the same rule. Any other such stack is left as it is and reported as
  having no anchor to wire (#858). So is any stack with an auth line PAM
  runs as one that always fails (a type with no control, no module, or a
  control PAM rejects), since a face line above it could end the stack
  before that line fails.

- irlume now reads the lines of a PAM stack as libpam does and refuses to
  change a stack with a line it cannot read that way. A control is parsed
  as libpam parses it, blanks around `=` included, so
  `[success = 1 default=ignore]` is the same jump as
  `[success=1 default=ignore]`, and a control libpam rejects has no jump;
  a line with a type but no control counts in its stack; Debian's
  `@include`, the type and the `include` or `substack` keyword are read
  case-insensitively and as whole fields (the file a Debian `@include`
  names still counts as the password stack by how its name starts, as
  `common-auth-local` does); and a line continues on the next one only
  when it ends in `\`, spaces and tabs aside, outside a comment. So the
  check that keeps a numeric jump landing where it did sees every jump PAM
  sees (#858). A line whose type PAM does not know (a typo, or a line led
  by a no-break space, vertical tab or form feed), which PAM counts in the
  auth stack as a line that always fails, a blank other than a space or a
  tab between fields, a carriage return outside a comment (CRLF line
  endings, which PAM reads as part of each line), a NUL byte, an
  `@include` without a file, a `substack` without a stack or a module path
  PAM takes no module name from keeps the file as it is: `irlume login
  enable` names the line and exits 1, an override is not made from a
  vendor file with such a line, reconcile leaves the file and logs why,
  `irlume doctor`'s `login-overrides` check gives its line number, and the
  machine API reports the surface as `keep-edited-override` with `kept`.
  `irlume login disable` takes irlume's lines out of such a file and keeps
  every other byte, unless a numeric jump in it could count irlume's
  lines, a jump in a stack an `include` or `@include` above them names
  (read where PAM finds it) included, when it keeps the file, names the
  line and exits 1. A file with
  CRLF line endings is no longer rewritten with LF endings, which would
  change which lines PAM runs. Messages about such a line give its number
  and why, never its text, since a module's arguments can hold a secret
  and reconcile's messages reach the system journal. The fingerprint line
  irlume's keyring line follows, and the keyring modules it looks for, are
  told by a rule's module path, never by an argument that names one.

- Under irlumed's AppArmor profile in enforce mode, as Debian and Ubuntu
  load it, `irlume doctor`'s `sealed-storage` check and the guidance after
  a seal establish the storage under `/usr`, `/etc` and a btrfs mount
  instead of reporting it unknown, which gave encrypted installs a storage
  warning. Both packaged profiles let irlumed read the `/usr` and `/etc`
  directories, nothing beneath them, and the probe finds a mount's source
  device in sysfs without a stat of its `/dev` node, which the profiles do
  not grant: a `/dev/mapper/<name>` source by its device-mapper name,
  another `/dev` path by the device its links lead to (#900).

- At the end of its 60-second wait for the lock of earlier releases
  (`/run/lock/irlume-pam.lock`), a PAM operation reads `/proc/locks`
  until two consecutive readings list the same processes holding and
  waiting for that lock, at most 10 times, and otherwise judges every
  process any reading listed. The kernel produces that file a page or
  less per read, so one reading can leave out a line when other locks
  change meanwhile. A FIFO another account owns at that name is now
  opened without waiting for a writer, never read, and waited for within
  the same 60 seconds and with the same check at the end as a regular
  file, before it is replaced; a socket or device node there is still
  replaced at once (#903).

- `irlume login plan --json` marks each surface the apply will keep as it
  is and fail on (`kept`, as in `login apply`), and its `plan_id` covers
  it. A PAM file kept as it is was reported as `keep-edited-override`
  whether irlume's lines in it were right or could not be updated, so a
  plan did not show that the apply would fail (#859).

- A PAM file that another writer put in place just before irlume replaced
  it is no longer lost when irlume is killed during that replacement: the
  file taken out of the path now waits under a name the next run's cleanup
  of irlume's leftover files does not remove (#859).

- `irlume doctor`'s `sealed-storage` check and the guidance after a seal
  ask irlumed to probe its own keyring and template-key directories and
  the installed system. The daemon's directory settings take precedence
  over the CLI's, and links inside its private state directory are
  resolved by the daemon. An older or unreachable daemon uses the CLI
  probe, which now treats inaccessible directories as unknown. The
  guidance names each unresolved directory with its reason, giving a
  reason several directories share, such as a daemon error, once (#900).

- `irlume camera census` and `irlume doctor` classify a camera node that
  offers only YUYV as an IR sensor when its USB descriptor declares one:
  its video function has a single stream, the Microsoft
  face-authentication control and no colour controls (ADR-0031 §1). The
  ThinkPad T480 IR camera (USB 5986:1141) was listed as a colour camera,
  and RGB-only operation could select it instead of the RGB camera.
  YUYV-only colour webcams stay RGB, and every YUYV-only camera row now
  prints what its descriptor said (a loopback or other dummy node has no
  descriptor and prints nothing). Face authentication with such a camera
  still refuses: its YUYV frames have no measured exposure ceiling yet, and
  the T480's RGB and IR cameras are two USB devices, which irlume does not
  pair (#887). A descriptor whose VideoControl header states a length its
  terminals and units do not have, whose terminals and units name a source
  that is zero, missing, themselves, an output terminal or part of a loop,
  or whose unit has no input, is refused as malformed and keeps the node RGB
  (ADR-0031, #913).
  Thanks to @maurerr for the report and diagnosis, and for the USB
  descriptors and measurements these checks were built and tested on.

- IR capture from such a node requests the smallest advertised frame size
  of at least 340x340 instead of the size nearest 640x400, which on the
  T480 negotiated a 640x480 mode with near-black frames. `irlume doctor`'s
  stream check applies the same request, and the capture qualification
  records the size actually requested. GREY and Y16 IR cameras are
  unchanged (ADR-0031 §5, #887).

- Enrollment and authentication report that the RGB and IR nodes are on
  different USB devices, with the device count, instead of `camera endpoint
  is not in the supervisor inventory`, and `irlume set-cameras` warns when
  it saves such a pair (ADR-0031 §3, #887).

- Package upgrades leave the reconcile units (`irlume-reconcile.path`,
  `.timer`, `.service`) disabled or masked when an administrator turned
  them off: the Arch hook no longer enables them on every upgrade, or
  the timer on the first upgrade after an install, and the Arch, Debian
  and Fedora hooks start them only while they are enabled, since
  `systemctl start` also runs a disabled unit. A fresh install, or an
  Arch upgrade from before 0.6.1, still enables them, and an upgrade
  from before 0.7.0 still enables the timer that release added, once.
  DISABLE.md says how to turn the automatic re-apply off (#892).

- `irlume login enable` on a stack irlume edits in place (an `/etc` file
  with no vendor copy, such as `sudo` or `polkit-1` on Debian, Ubuntu and
  Arch) puts irlume's lines back where `login disable` left inactive
  lines for them because a numeric jump counts them, so the jump lands on
  the same module as before, instead of taking the inactive lines out and
  wiring the stack without them, which made the jump land one module
  further. A line the configuration no longer uses keeps an inactive line
  in its place; when irlume's lines do not fit those places, the stack is
  left as it is and `login enable` exits 1 (`login apply` reports the
  surface as kept). A stack whose irlume lines are already right in the
  places such a jump counts is reported as already wired and not
  rewritten (#859).

- `irlume doctor`'s `login-wiring` check and the TUI count a login screen
  left with only irlume's reseal lines (a LightDM serving remote login
  screens, #866) as not wired, as `irlume login status` does, instead of
  reporting face login wired because irlume's module is in its stack.
  Doctor's warning for that case names the login manager rather than
  suggesting `irlume login enable`, which leaves that stack as it is.
  Reconcile still counts such a stack as intact (#859).

- The enrollment camera guide shows why it could not start, such as
  `main camera stream stop is unconfirmed`, when the daemon's capture fails
  right after the guide starts, instead of `unsolicited framing replies`.
  The daemon writes the start reply and then that error; the client now
  returns the error whether it arrives with the start reply or after it,
  when the next command's write finds the connection closed, and still
  refuses any other second reply (#874).

- `irlume login reconcile` keeps irlume's overrides in step with their
  vendor files on the run that adopts a missing `login.wired` marker (an
  upgrade, or a state directory recovered without it), as a run with the
  marker does, instead of leaving that to the next reconcile (#873).

- `irlume login apply --json` names the surfaces a partial apply left
  behind: its failure document now carries `changes`, one entry per
  surface as on success, and every change in either document carries
  `kept`, true for a surface irlume left as it was rather than update
  it; the machine API schema now describes both documents. A surface is
  counted as kept only once its after-state could be read; a file made
  unreadable, replaced or removed meanwhile is reported as such and
  recorded as it stands (#873).

- A GNOME keyring token is no longer armed where no login delivers it, and
  `irlume login disable` no longer removes the line that delivers one. The
  token reaches the keyring only through irlume's session line in the login
  screen's PAM stack. Arming before `login enable` (the order `irlume setup`
  follows), arming for an account that logs in automatically, or disabling
  afterwards left the login keyring locked at every login, a typed password
  included, under a secret nobody had seen. `keyring arm`, `setup` and the
  TUI now refuse a token, before sealing, when the active login screen's
  stack has no irlume session line or its login manager logs the account in
  automatically. `login disable`, and a `login enable` or reconcile run
  that would unwire a login screen that delivers a token (after a method or
  camera change, say), refuse while an account holds one, unless run with
  `--force`; a machine-API apply, or a rollback that would restore a stack
  without that line, refuses as `keyring-token-armed` (#865).

- `irlume reseal` re-binds the kind of secret that is armed. It let
  irlumed choose as for a first arm, so a GNOME-only account armed with
  its login password was given a new GNOME keyring token: irlumed sealed
  it, the login keyring was never keyed to it, and `reseal` reported an
  unexpected response. A login password is now resealed as one (without a
  wallet salt), a KDE wallet key as one (and a missing wallet salt file is
  reported before the password prompt), and a GNOME keyring token still
  re-binds itself on the next password login (found in #851).

- A login is treated as cold unless the account has a live local graphical
  session. An SSH login or a text console counted as the live session a
  lock screen belongs to, so a graphical login by someone also logged in
  over SSH was taken for a lock-screen unlock and skipped unlocking the
  login keyring. irlume now asks logind for a user session that is active
  or online, of type x11, wayland or mir, and not remote (#862).

- `irlume login enable` and the reconcile unit no longer rebuild an
  `/etc/pam.d` file that irlume created from a vendor copy in
  `/usr/lib/pam.d` when it has lines irlume did not write. Before, a
  reconcile run for another service, for example after installing GDM,
  rebuilt such a file from the vendor copy and dropped a hand-added line
  without a message. Each file irlume creates now records, in a second
  header line, the SHA-256 of its vendor file and of every line in it
  except irlume's own, which irlume tells apart by their module path: a
  rule that names `pam_irlume.so` only in an argument, such as a
  `pam_exec.so` check, is not one of them. In a file with other lines
  irlume updates only its own, and keeps each of them on the same side of
  every line an administrator added (a faillock or group gate above
  irlume's `sudo` or `polkit-1` line stays above it); `login enable` shows
  how the file differs from the vendor copy, and only `login enable
  --apply --force` rebuilds it, keeping the previous file as
  `<file>.pre-irlume`, except when irlume's lines would move a numeric
  jump the vendor file has, which no rebuild does. `login disable` keeps
  such a file and removes irlume's lines from it; when a numeric jump in
  the other lines counts irlume's lines (an `[success=2 default=ignore]`
  or `[default=1]` written around them), it turns them into inactive
  `pam_permit.so` lines in the same places instead, so every jump still
  lands where it did, and it does the same when it could not tell where to
  put them back without them; a jump from the vendor file that irlume's
  lines had moved lands where the vendor file has it again. An update that
  only turns on or off lines such a jump counts is made in place: each of
  irlume's lines takes its own place, and a line the configuration no
  longer uses (face login on an RGB-only camera, say) stays as an inactive
  line, so the jump lands where it did and a disable followed by an enable
  after such a change wires the file again. An update of irlume's lines
  that would still move such a jump, or move one of irlume's lines past an
  administrator's line, is not made, and `login enable` then exits 1
  (`login apply` reports that surface as failed). A comment added to a
  vendor line, or a blank or comment line, is not counted as an
  administrator's line; a line the file has more often than its vendor
  copy is, in every copy. When irlume's lines are not in such a file,
  `login enable` puts them next to its password line, below every line
  above it, or leaves the file unwired and says why. A file nobody edited
  is rebuilt when its vendor copy changes, by the reconcile unit and
  without re-applying the wiring, so vendor updates reach files created
  from now on, except when irlume's lines would make a numeric jump in the
  new vendor copy land somewhere other than it does there; until it runs,
  the TUI's Diagnostics page shows a "Vendor PAM update" warning with the
  reconcile fix. A file an earlier release wrote gets the second line at
  the first reconcile when it still matches its vendor copy; one that no
  longer matches, such as a Fedora `plasmalogin` file written before the
  `pam_oo7` lines were added, is kept and reported by `irlume doctor` (new
  check `login-overrides`) and `irlume login status`, and `login enable
  --apply --force` rebuilds it. A file whose vendor copy is gone is
  treated as the service's only configuration: irlume updates its lines in
  place (in one nobody edited, where a rebuild would put them) and never
  deletes it, and `login rollback` refuses to (`login verify` reports it
  as `changed-since-apply`), also when a package removes the vendor copy
  while the rollback is removing the file. An override saved with CRLF
  line endings, which PAM does not read, is reported by `irlume doctor`
  and rewritten with LF endings by `login enable --apply`, header lines
  included. `login enable` and `login disable` leave a file with a line
  that ends in `\`, which PAM joins with the next line into one rule, as
  it is and exit 1: taking out or rewriting one physical line of it can
  change the rule before it. A write or removal of one of these files
  never replaces or deletes a file another program put there after irlume
  read it, including one created where irlume read none, and never reverts
  a mode or owner set after irlume read it, an override is deleted only
  while its vendor copy is still there as a regular file PAM can read, and
  one made from a vendor copy stays in place only while that copy is still
  the one it was made from. On a filesystem that cannot swap two files in
  one step (`RENAME_EXCHANGE`), irlume refuses a checked replacement (of
  one of these files, or by a rollback) rather than risk overwriting a
  change made at the same moment. A jump whose type is written in brackets
  (`[auth]`) is counted like any other, a jump onto the first of two
  identical rules is told from one onto the second, and a jump that runs
  past the lines left into an include is followed too. `login plan` counts
  a vendor file change between plan and apply as a change to the machine,
  so existing plan ids change once. New change ids `rewire-override` and
  `keep-edited-override` (follows up #847).

- `irlume login rollback` no longer writes a file the transaction did not
  change. A surface `login apply` left alone (a symlink, a file with a
  second name, or one whose file or vendor copy changed after the plan)
  keeps its file, mode and links through a rollback; before, the rollback
  rewrote it, and at a symlink or a second name it stopped on every retry
  although `login verify` reported it available. A file another program
  put in place while apply was writing, which apply then left alone, is
  kept by a rollback too, where it used to be deleted or overwritten with
  the file apply had read. A rollback now also removes the `.pre-irlume`
  backup that wiring a file in place created, and keeps one another
  program put there while apply was running. A rollback of a confirmed
  transaction replaces or removes a file only while it still holds what
  the transaction left, checked in the same step as the change, so a file
  a package or an editor put there after the rollback's own check is kept.

- The cleanup of scratch files a killed irlume left in `/etc/pam.d`
  removes only the names irlume gives them
  (`.<service>.irlume-new.<pid>.<n>.tmp`, and `-bak` for a backup).
  Before, it deleted any hidden file there whose name contained `.irlume-`
  and ended in `.tmp`.

- The System Settings module keeps each page's rows in order and its
  buttons outside the lists, fits narrow windows, shows the Diagnostics
  severity headers with plain titles and state icons, explains checks
  that need administrator rights, collapses metadata-only camera nodes
  into one line, names the keyring sealing tier in words instead of the
  raw policy, reports missing template keys and unreachable daemons as
  problems, explains refused requests (offering Retry when the refusal
  is retryable), and no longer crashes System Settings when the irlume
  command is killed.

- `irlume keyring forget` re-keys a GNOME keyring token back to the
  password where the login screen started gnome-keyring and nothing in
  the session has initialized it yet (`pam_gnome_keyring` with no socket
  unit, as on Fedora 43 and 44). Such a gnome-keyring refuses every
  re-key until then, so forget failed and kept the token. Now, when the
  change back is refused, the process behind the control socket is a
  `gnome-keyring-daemon --login`, `org.gnome.keyring` has no owner and no
  other Secret Service provider owns `org.freedesktop.secrets`, forget
  has the session bus start `org.gnome.keyring` once, as a GNOME
  session's first keyring client does, and tries again. Beside another
  provider, such as KDE's, it starts nothing and says to run forget from
  a GNOME session. `irlume keyring arm`, `irlume setup` and the TUI's
  Password Wallet no longer arm a token in such a session, for example a
  Plasma session on an account whose only keyring is GNOME's: the token
  would never be delivered there. They refuse before sealing, say this
  is not a GNOME session, and change nothing (#250).

- A GNOME keyring token armed on Fedora 43 or 44 is delivered even when
  gnome-keyring answers the first attempt with a timeout or a failure:
  the waiter asks for the keyring daemon again after half a second and
  tries it until its 120 s bound, instead of waiting for a daemon change
  that a daemon which keeps running never makes (#250).

- `pam_irlume` logs one warning when it cannot hand the GNOME keyring
  token on at login: `irlume-gkr-unlock` is missing, cannot be started,
  exits with an error or is ended by a signal, or is still running after
  15 s and is killed. The line goes to the authpriv journal through
  `pam_syslog`, for example `pam_irlume(gdm-password:session): GNOME
  keyring token hand-off failed: irlume-gkr-unlock exited with code 1`,
  and `irlume logs` shows it. It carries fixed text and the exit code or
  signal only, never the token, its length or a password. A token handed
  to the helper's waiter writes nothing here; the waiter logs its own
  outcome under `irlume-gkr-unlock`. Until now a failure before that
  hand-off left the login keyring locked with no trace, since the module
  discards the helper's own error output (#250).

- A login keyring armed with a GNOME keyring token now unlocks at login on
  Fedora 43 and 44 GNOME, and wherever `pam_gnome_keyring` starts
  gnome-keyring with `--login` and no socket unit. That gnome-keyring
  refuses every unlock until the session's first Secret Service client
  initializes it, seconds after the login, so the token irlume sent from
  the session line was always refused and the keyring stayed locked after
  every login, typed, face or fingerprint. `irlume-gkr-unlock` now returns
  to the login within about a second and leaves a waiter behind, which
  sends the token once gnome-keyring claims `org.gnome.keyring` on the
  session bus and is checked to be the user's own, before an application's
  unlock prompt can appear. It sends `CHANGE(token, token)` first, which
  gnome-keyring does not remember when it refuses, so a token that no
  longer matches is never recorded. The outcome is in the journal under
  `irlume-gkr-unlock` (docs/DEBUGGING.md), and a second session open on
  the same PAM handle no longer hands the token on again. Armed accounts
  need only the update (#250).

- On NixOS, where the flake module owns the PAM stacks, `irlume login
  enable` and `irlume login disable` now refuse with or without
  `--apply` and point to `services.irlume.pam.services`, `irlume login
  reconcile` does nothing, and `irlume login status` and `irlume doctor`
  name that option instead of `irlume login enable`. `irlume keyring
  arm`, `irlume reseal`, the keyring step of `irlume setup` and the
  TUI's Password Wallet seal only the login password there, the kind the
  module's PAM rules were written for: an account that has or would get
  a KDE wallet key or a GNOME keyring token is refused and nothing is
  sealed, and a login password already armed stays one. docs/NIXOS.md
  marks its display manager matrix unverified and login password only
  (#5, #253, #256).

- `irlume login enable` now wires greetd on Fedora 45 and `sudo` on
  openSUSE Tumbleweed, which ship their PAM service only in
  `/usr/lib/pam.d`: it writes an `/etc/pam.d` override from that copy, and
  `login disable` removes it. Both were reported as not installed and
  skipped, so greetd on Fedora 45 got no face line and `--with-sudo` wired
  nothing on Tumbleweed. An upgrade from Fedora 44 can leave
  `/etc/pam.d/greetd.rpmsave` and `/etc/pam.d/greetd.pre-irlume` from the
  earlier wiring; PAM reads neither, and both can be deleted.
  `login enable --with-sudo` and `--with-polkit` now exit with status 1
  when that service is missing or has no auth line to wire, instead of
  reporting success (#847).

- A first GNOME keyring token arm (`irlume keyring arm`, `irlume setup`
  and the TUI's Password Wallet) whose re-key cannot be verified now
  keeps the new token instead of erasing it. gnome-keyring changes the
  keyring before it answers, so a lost answer can follow a re-key that
  took effect, and erasing the token then left the login keyring keyed
  to a secret that no longer existed. The token is erased only when
  gnome-keyring refused the re-key or never received it, or when the
  keyring still opens with the password; otherwise the arm says the
  token was kept and how to finish. An arm against a gnome-keyring
  running as another uid now sends it nothing and rolls back, naming
  both uids. `irlume keyring forget` erases such a kept token without
  `--force` when the login keyring already opens with the password
  (#250, #846).

- `keyring arm` no longer replaces an armed GNOME keyring token with
  another kind, or arms over a sealed secret irlumed cannot read, even
  when the password passes the login-hash check. The arm picks the kind
  again each time: with a KDE wallet beside the GNOME keyring, or a
  keyring irlumed could not see, it sealed a login password or KDE wallet
  key over the token the login keyring was re-keyed to. A sealed secret
  it could not read, such as one written by a newer irlume, counted as
  nothing armed. Both arms now refuse and change nothing. Over a token,
  run `irlume keyring forget` first, as the user with gnome-keyring
  running: it re-keys the keyring back to the password. A sealed secret
  irlumed cannot read stays as it is, and the error names its file under
  `/var/lib/irlume/keyring`; keep it, since a newer irlume that wrote it
  can still read it. Re-arming a token as a token, and a login password
  or KDE wallet key as any kind, works as before (#845).

- The GNOME keyring unlock helper wipes every copy it makes of the
  keyring token, and the control packets it and `keyring arm` send to
  gnome-keyring are held in locked memory that is wiped after use (#250,
  #841).

- The re-seal after login is now accepted only from root: its one sender
  is the `reseal` session line, which runs in the login stack's root
  process on every stack irlume wires. `keyring arm`, `reseal` and that
  re-seal refuse a password containing a NUL byte. Where irlumed can read
  the account's login hash, it now checks the re-seal's password as
  `keyring arm`'s already was: a re-seal whose password does not match is
  refused and the sealed secret stays as it was, so a mistyped password
  followed by a fingerprint login no longer replaces a working seal.
  Where it cannot (LDAP and SSSD accounts, and the AppArmor profile that
  the Debian, Ubuntu, Mint and Arch packages install, which keeps irlumed
  out of `/etc/shadow`), `keyring arm` no longer re-arms over a GNOME
  keyring token that is already armed, whoever runs it, and changes
  nothing. A first arm and the re-seal after login work as before there,
  so a typed login still moves the token's password wrap after a
  password change and re-binds the seal after a firmware update. To arm
  again anyway, log in once by typing your password, then run
  `irlume keyring forget` with it and arm again (docs/SETUP.md, "Keyring
  unlock"). `irlume setup` and `irlume reseal` print a refusal as text.

- The PAM module wipes every temporary copy it makes of a released login
  password.

- A face listing served from the daemon's cache no longer unseals the
  account's template key. For an account with an added camera, the
  cached rows were refreshed by opening the camera store, which is
  encrypted on hosts with a TPM, so each cached `irlume profiles`,
  `irlume profiles list --json` and `irlume status --json` (the KDE
  module's overview) and each TUI refresh ran a TPM unseal on the
  connection thread, outside the worker that serializes TPM use. The
  rows are now refreshed from the store file's digest and the facts the
  worker published with them; a store changed since then, or one whose
  key the worker could not unseal, sends the listing to the worker,
  which reloads it.

- On KDE, the first fingerprint login after a cold boot now opens the
  wallet. The wallet key was released during auth, before logind creates
  `/run/user/<uid>`, so `irlume-kwallet-init` refused, nothing was
  logged and the wallet stayed locked unless the user manager was
  lingering. The helper now exits with a dedicated status for that case,
  and the `keyring` line stashes the key for irlume's `reseal` session
  line to hand over once the directory exists, the same handoff the
  GNOME keyring token already uses. A login where the directory exists
  still starts the wallet during auth. irlume also leaves a wallet
  daemon alone when `PAM_KWALLET5_LOGIN` already names one, as
  `pam_kwallet5` does, instead of starting a second, and after a face
  login that started the wallet the `keyring` line no longer has irlumed
  unseal the key again. A stack without irlume's session line keeps the
  previous cold boot behaviour. Face `unseal` logins never defer the
  key, so the NixOS module, which wires only the face path, is
  unaffected.

- `set-cameras` no longer rebuilds `/etc/irlume/cameras.conf` from
  nothing when the file exists but cannot be read. A file holding bytes
  that are not UTF-8, or one whose read failed with an I/O error, was
  replaced by the new pair alone, which dropped every other line,
  comments included. Any read failure, including an SELinux denial, a
  directory in the file's place or a symbolic link to a missing file,
  now stops `set-cameras` before it changes the camera in use, names the
  cause and leaves the file as it was. Writes to `settings.conf` go
  through the same check.

- `set-cameras` refuses a camera whose USB serial contains a line
  break or a control character, before it changes the camera in use,
  instead of saving the serial to `cameras.conf`, where its second
  half could have been read as a setting line of its own. Camera paths
  with a Unicode line separator or longer than 4096 bytes are refused
  the same way. Every config write refuses a key or value that would
  not read back as the same single line (keys up to 1024 bytes, values
  up to 4096).

- An engine rebuilt after a caught request panic keeps the camera pair
  the daemon was using. The rebuild bound the pair chosen at startup, so
  after a runtime camera switch (`set-cameras`, which the TUI's camera
  picker runs) one panic silently moved face authentication, and the
  camera and tier that `Health` reports, back to the startup pair while
  `cameras.conf` still named the new one. The fresh engine now takes the
  old engine's pair, with the tier recomputed from that pair's IR node,
  before it serves a request or is reported. Model verification and the
  refusal of the request that panicked are unchanged.

- On the concurrent capture path the authentication decision is handed to
  the connection thread before the two camera streams are torn down
  (ADR-0027). The teardown costs 1.0–1.2 s on the NexiGo N930W after the
  identity decision, and reordering the two stops only moved that cost
  (`release_probe`); now it runs after the reply. The camera LED and the IR
  emitter therefore turn off about a second later than before after a
  decision. Nothing about the decision's inputs, the admission checks or the
  camera lease changes; the pair is still released before the next request.
- The TPM is reached through the raw device (`/dev/tpm0`) first, with the
  kernel resource manager (`/dev/tpmrm0`) as the per-call fallback (ADR-0026).
  The manager saves and flushes every session and object after every command,
  which on AMD firmware TPMs made the one remaining template-key unseal cost
  1.5 s per authentication (`enrollment_load` in the schema 4 trace); the same
  commands over the raw device take about 80 ms. Policies, PCR binding and key
  lifetime are unchanged; `IRLUME_TCTI=device:/dev/tpmrm0` pins the previous
  transport. Each raw-device conversation records the handles already loaded
  in a tmpfs marker and removes it on exit, so a conversation that died
  mid-way is recovered at the next open by flushing exactly its own leaked
  handles, never another raw client's; the Tier 1 unseal now holds one
  transient object at a time.
- Delivered-rate evidence stays reusable for 24 hours instead of 5 minutes
  (ADR-0021 amendment). An unlock after more than five minutes away used to
  re-pay the full 30-delta rate fill, about 1.5 s more than a back-to-back
  attempt on a NexiGo N930W pair; the session is still admitted only by its
  own continuity probe and per-frame judgment, and every invalidating event
  and a daemon restart still clear the cached evidence.

- An authentication request unseals the account template key at most once
  (ADR-0025). A secondary camera pair used to unseal the same key four times
  (enrollment load, the secondary store and the primary re-load in the pin,
  the secondary store again at the grant boundary), about 6 s of a 13 s grant
  on the reference machine; the pin and the boundary now borrow the key the
  request already holds, or unseal once on the request's first encrypted
  read. Every store read and check is unchanged, the key is never copied,
  and it is cleared when the request returns. Primary-pair requests and
  plaintext stores are unaffected.

- Capture tolerates a bounded number of ERROR-marked buffers that arrive before
  a stream's first sound frame. A Logitech BRIO marks the first IR frame after
  its RGB sensor was used as ERROR, and uvcvideo copies that flag onto the
  paired metadata buffer, so every sequential RGB-then-IR authentication capture
  retired its ring before a decision. At most two such start-up buffers per
  stream are parked: never mapped, read or requeued, and released with the ring
  at teardown, leaving the driver at least one buffer. Any ERROR after a
  delivered frame, or beyond the bound, still retires the ring.

- Illumination metadata capture requests 1 MiB UVCM buffers instead of the
  driver's 10 KiB default. uvcvideo collects every payload header sent during
  sensor start-up into the first metadata buffer (54 KiB on a Logitech BRIO, up
  to 68 KiB on a NexiGo N930W), and BRIO steady-state frames also exceed
  10 KiB, so the overflowed buffer was ERROR-marked and no frame was classified
  as actively lit. Linux 7.1 and later honour the request; older kernels keep
  their fixed size and behave as before. ERROR-marked metadata is still never
  parsed, and the original format and size are restored after capture.

- COSMIC on-demand PAM requests now offer an explicit hidden password-or-`yes`
  choice, because its frontend ignores empty Enter. Cached passwords never count
  as fresh face consent, and the choice is cleared before a face request so
  refusal can ask for a fresh password. Other frontends and daemon authorization
  are unchanged. Vendor-only COSMIC PAM files also use the existing reversible
  `/etc` override path. Live COSMIC face-grant qualification remains pending.

- Camera warm-up retries raw `EIO`/`ENODEV` from pending poll/dequeue operations
  within the existing budget while the endpoint remains valid. Failed queue
  writes, stream starts and retired rings stop immediately instead of consuming
  retries based on their error kind. Lease/privacy refusal, cancellation and
  deadlines remain authoritative; errno-based diagnostics are preserved.

- PCR-signing public keys are decoded from complete DER containers after PEM
  label validation. Keys hidden inside the algorithm identifier, trailing DER
  fields and non-byte-aligned key bits are rejected. Valid RSA keys with NULL
  or absent algorithm parameters retain their existing interpretation.

- Camera warm-up can retry a dequeue timeout without requeueing a buffer still
  owned by the kernel. Capture now tracks the last successfully dequeued buffer
  explicitly, preserving the existing retry budget, cancellation, deadlines and
  frame validation.

- Capture rejects error-marked buffers before creating mapped references and
  retires the affected ring. IR cleanup stops the image producer while holding
  its allocation, then closes metadata before releasing the image ring and
  restoring the emitter. If producer shutdown is unconfirmed, kernel-facing
  owners are retained for the process lifetime, emitter/backlight restoration
  is withheld, and further capture in that process is refused. Diagnostic I/O
  failure cannot unwind this retention transition. This containment depends on
  normal driver completion for non-error buffers and cannot protect against
  kernel bugs during abrupt process termination.

- Illumination metadata fragments with conflicting frame IDs or headers after
  an observed end-of-frame marker are rejected. Same-frame fragments remain
  accepted with or without a final end-of-frame marker.

- Metadata capture restores both the observed format and buffer size, including
  when the node was already using UVCM. Failed initial reads and uncertain format
  writes cannot authorize a guessed restore. Cleanup checks the current format
  before restoring, releases the buffer ring first, and bounds capture allocations.

- USB extension-unit discovery now uses the active configuration instead of
  combining every configuration in sysfs. Descriptor-based restoration and
  capture qualification distinguish configurations, and UVC queries recheck
  that the opened interface still belongs to the active configuration. Existing
  single-configuration descriptor bytes and keys are preserved. Compiled emitter
  payloads are not extrapolated to multi-configuration devices. Legacy
  multi-configuration recovery records remain visible and block conflicting
  writes without authorizing a restore; live locks remain compatible across
  the identity change.

- RGB-only verification no longer treats a user's runtime directory as proof
  that a shared-greeter request unlocks an existing session. COSMIC requests
  require a live peer bound to the selected user's active local graphical
  logind session, rechecked before grant delivery. Ambiguous GDM and other
  greeter requests fall back to the password. Dedicated locker services retain
  their existing policy; IR-backed authentication is unchanged.

- Frame illumination metadata is assembled across USB payload headers before
  records are interpreted. Complete 16-byte illumination records are required;
  opaque custom payloads, incomplete streams, conflicting records and reported
  buffer errors cannot supply illumination evidence. Missing metadata keeps the
  existing frame-selection fallback.

- Microsoft Face Authentication payloads now use the specified eight-byte
  interface entries in both mode selection and readback evidence. Valid
  multi-interface controls are accepted; truncated or compact entries,
  reserved flag bits, duplicate interfaces and nonzero padding are refused.
  The measured single-interface nine-byte payload is unchanged.

- Public support guidance distinguishes shipped v0.14.0 behavior from dated
  hardware validation, frontend-dependent password/cancel behavior, and
  secondary-store migration on the next authorized write.

- Release SBOM generation now runs once in an isolated committed source tree,
  preserves versioned component and binary-target identities, rewrites dependency
  edges consistently, and removes local filesystem URLs. The release verifier
  rejects duplicate identifiers and dangling references even in signed metadata.
  Lockfile drift fails generation, and intermediate BOMs stay out of the checkout.

- The KCM design now records the v0.14.0 implementation and validation status,
  including the optional scope of future native controls and the default-off
  NixOS loading limitation.

### Security

- An enrollment write that replaces another uid's enrollment records
  durably what it replaces before it seals the new template key, in
  `/var/lib/irlume/template-keys/<user>.replacing`. If irlumed stops before
  the new enrollment is published, the next write or load of the account's
  enrollment or key puts the replaced key back; if it stops after, or the
  new enrollment may not survive a power loss, that operation finishes the
  replacement. A removal of the replaced recovery envelope, added-camera
  store or its commit journal that failed is tried again there instead of
  being left for removal by hand, and removes only files still as they
  were (SECURITY_AT_REST.md "Records belong to an account uid", #904).

- Camera work from an account other than root is refused while its live
  status shows another account's work, or that of an account that did
  not resolve, running or waiting, and that refusal and the one given
  while an authentication is pending now read the same: "camera busy:
  other work is in progress; retry in a moment". The state revision in
  live status that a reader other than root reads advances for its own
  account's changes, camera setup and qualification, any change to the
  capture schedule every account reads, and other daemon-wide work, and
  no longer for another account's; root's still counts every change.
  Such a reader sees a running operation's yield to a queued
  authentication only on its own work (ADR-0030 §5, amended 2026-09-27,
  #907).

- The daemon's recent-event history keeps each account's events,
  daemon-wide events and those of an account that did not resolve apart,
  the latest 256 of each for 30 minutes and for up to 32 accounts at
  once, so other accounts' activity no longer pushes an account's own
  events out of what it reads. A request root makes for an account acts
  for the uid the name resolved to when the request arrived, the uid its
  events and live status are shown to, instead of resolving the name
  again when the worker starts it. That lookup asks NSS and does not
  take a uid another request holds for the name. While one request holds
  a uid for a name, another request for that name that would act for a
  different uid is refused until the first ends. An attempt is filed for
  the uid its request acted for, and only while that uid still has the
  name. A keyring arm or reseal, which checks the password (and an arm
  the home directory) by name, is refused while the name resolves to
  another uid than the one the request acts for (ADR-0030 §5, amended
  2026-09-27, #907).

- An enrollment write that would reuse a template key recording no uid,
  under an enrollment that records none, is refused with nothing written
  or removed when the key's recovery envelope exists but cannot be read
  or parsed, since only that envelope's uid shows whose key it is; the
  message names `irlume recovery forget` when the envelope is a file, or
  a symbolic link whose target exists, which that command removes, and
  otherwise (a directory, for instance) says to move the path away. With
  no envelope the key is reused as before. Writes to the added-camera
  store (adding or removing a camera) check the template key as an
  enrollment write does: a key that opens an enrollment recorded for
  another uid, or whose recovery envelope records another uid while
  neither the key nor its enrollment records one, refuses the write with
  nothing written, and `irlume enroll` gives the account a key of its
  own. An enrollment write, an added-camera store write and
  `irlume recovery setup` now check the key on a load that writes
  nothing, and move it to a stronger TPM policy only once they keep it as
  the account's, so a refused write leaves the template key file as it
  was, and a key replaced as another account's is put back unchanged when
  the write fails (SECURITY_AT_REST.md "Records belong to an account
  uid", #904).

- The daemon's recent-event history (`SupportSnapshot`, which
  `irlume support-report` reads) and its live status (`LiveStatus`) show
  an account other than root only its own operations and daemon-wide
  work: other accounts' login, unlock, elevation, credential-release,
  enrollment, profile and wallet events, outcomes included, are left
  out, with recent events marked `not_authorized`, and another account's
  operation in progress reads as unknown work, whatever its kind, still
  busy, with a stop request shown only when its client left. Root's view
  is unchanged. Keyring arms and a disarm's token release, which check
  the password and may hand the keyring token out, are listed as
  authentications. A support report's privacy checklist
  says when it lists authentication times and outcomes, and whether they
  are every account's or the account's own (ADR-0030 §5, amended
  2026-09-27).

- Removing an account's last face profile, with `irlume profiles delete`,
  `profiles forget-model` or the TUI, also removes its added cameras'
  store, `/var/lib/irlume/cameras/<user>.json`, and that store's commit
  journal, under the account lock that covers the enrollment, the template
  key and the recovery passphrase, and before the enrollment, so a failed
  removal can be repeated. The reply names what was removed. A store an
  earlier release left behind goes the next time the account's last
  profile is removed (ADR-0024 §4.2). A profile listing, and any other
  read of that store, opens it with the account's existing template key
  only and no longer seals a new key for an account that has none; the
  store's first encrypted write still creates the key, now under the
  account lock (ADR-0024 §4.3). Reads that unseal the template key without
  persisting a TPM storage root key, these and authentication's among them,
  also work where another program's key holds irlume's storage root key
  handle (`IRLUME_SRK_HANDLE`): there they derive a transient storage root
  key for the read, as a seal already does, and still persist none.

- The face enrollment, the sealed template key, the keyring envelope and
  the recovery envelope record the uid of the account they were written
  for, and irlumed checks it against the account's current uid when it
  loads them. A record whose uid differs is not used: the account reads
  as not enrolled (`irlume enroll` enrolls again and replaces the
  enrollment and its key), a sealed secret is not released or re-sealed
  (`irlume keyring arm` arms again), and a recovery envelope restores
  nothing. That enrollment also replaces a key an earlier release sealed
  without a uid when the enrollment under it records another uid, or
  records none while the key's recovery envelope records another uid.
  `irlume recovery setup` and `irlume recovery restore` refuse a
  template key whose enrollment records another uid, and the setup keeps
  a recovery envelope recorded for another uid when neither the key nor
  its enrollment records one. A profile listing leaves out the
  added-camera store beside an enrollment recorded for another uid, and
  the enrollment that replaces it removes that store once saved. When
  the uid cannot be resolved, a record that carries one is not used and
  face falls back to the password, and a write that has no uid to record
  is refused. A write never changes the uid a record carries: a change
  to a stored record (adding scans, renaming a profile, a re-seal) is
  refused, with nothing written, when the name resolves to another uid
  or to no account by the time it is saved, also for an enrollment that
  records no uid yet, which is held to the uid the name resolved to when
  it was loaded. A root request that names an account holds the uid the
  name resolved to when irlumed began serving it until the request ends,
  so an enrollment captured, or a password checked, is saved or sealed
  for that uid. Nothing else is removed automatically. Records written
  by earlier releases carry no uid; they are accepted and record it on
  their next write, except that moving a template key to a stronger
  policy keeps it unbound. A keyring envelope records it at the first
  login whose verified password matches it, also when nothing else about
  it changes. Older releases ignore the new field (SECURITY_AT_REST.md
  "Records belong to an account uid").

- A reason about the capture rather than the match (no face, a liveness
  or PAD refusal, the pose) reaches a non-root caller of `Authenticate`,
  `Identify` or `IdentifyFor` with each measured value replaced by an
  ellipsis; root gets it exact, as `SelfTest` and tracing do, and the
  reason for a face judged live stays exact (THREAT_MODEL.md "Side
  channels").

- irlumed gives each connection 5 seconds from accept to deliver its
  whole request line, however many reads that takes, instead of 15
  seconds for each read, which let a line sent a byte at a time keep its
  connection until it reached the 64 KiB limit. A non-root uid may hold
  at most 12 of the 48 connections non-root accounts share, and one more
  is answered "daemon busy"; root keeps its 16 reserved connections.
  THREAT_MODEL.md "Intent, throttling, and privilege elevation" records
  the limit that remains.

- The Arch `PKGBUILD` builds the release tag only after makepkg has
  checked its signature (`?signed`, with `validpgpkeys` naming the key
  `scripts/install.sh` pins). Import that key before building (#895).

- The lock irlume holds while it changes PAM (`login enable` and
  `disable` with `--apply`, `login apply`, `login rollback --apply`, the
  reconcile unit and `irlume uninstall`) is `/run/irlume/pam.lock`, a
  0600 file in the root-owned 0700 directory root's session lock uses,
  so only root can open it; it was a 0644 file in `/run/lock`. It is
  opened without following a symlink and must be a regular file root
  owns, and an operation waiting for it names the process holding it.
  While a release that used the old lock may still be running, as
  during an upgrade, `/run/lock/irlume-pam.lock` is taken as well. It
  is created at 0600 when it is missing, so such a release reaching its
  lock later waits for the operation; a symlink or other special file
  root owns there stops the operation with the command that removes it,
  and the file loses its group and other permissions when root owns it.
  Whatever another account owns there is replaced, in one rename, by a
  new 0600 file of root's that the operation holds and leaves in place,
  since that account could otherwise rename or remove its own while the
  operation ran and let such a release lock a new file at the name. A
  regular file there is locked, unchanged, before it is replaced, so an
  operation that stops while waiting for it leaves it at the name; a
  file that took the name meanwhile is waited for too, and goes back to
  the name if the operation stops then. The operation stops when the
  rename cannot be made. A process holding the old lock is waited for
  at most 60 seconds; if a root process with the file open still holds
  it or waits for it then, or `/proc` cannot show which process holds
  it, the operation stops with an error, and otherwise, as for another
  account's process, it goes on without that lock. `irlume uninstall`
  leaves both lock files in place, since
  another operation may hold them; they are empty and on the `/run`
  tmpfs.
  `irlume-reconcile.service` now stops a run after 5 minutes
  (`TimeoutStartSec`), so a run that does not finish no longer keeps
  later triggers from starting it.

- `irlume doctor` reports `irlume logs debug on` (check `debug-tracing`,
  `warn` while its drop-in is in place) and `irlume status` names it:
  the drop-in survives reboots, and while it is there the daemon logs
  exact scores and liveness measurements to the system journal.
  THREAT_MODEL and AGENTS.md no longer call that journal root-only: the
  `adm`, `wheel` or `systemd-journal` group can read it too, depending on
  the distribution.

- THREAT_MODEL.md has a "Confinement" section that says what each
  mandatory access control policy does for irlumed: the AppArmor profile
  confines it in enforce mode, while on Fedora it runs as
  `unconfined_service_t` and the SELinux module only lets the greeter and
  polkit helper domains reach its socket, through a `connectto` grant
  that names the daemon's domain. It also says that the source install
  (`scripts/install-host.sh`) has neither the packaged unit's sandboxing
  nor a loaded profile. The unit, profile and module comments no longer
  describe the SELinux module as confining the daemon (#893).

- `irlume keyring arm` and a new doctor check, `sealed-storage`, say what
  protects the sealed secrets at rest. A TPM seal binds the boot chain it
  measures, not the root filesystem: where irlume's state directory is not
  on encrypted storage, an installed system changed offline and booted on
  the unchanged boot chain unseals the keyring secret and the template key
  under any policy, and under a policy that does not cover the boot loader
  code (PCR 4) another operating system signed with the same keys can also
  unseal them directly. That includes the literal PCR 7 policy (Tier 3), an
  `IRLUME_PCRS` set without PCR 4, a signed PCR 11 policy (Tier 1) and a
  pcrlock policy (Tier 2) that systemd-pcrlock made without PCR 4. What
  protects them is full-disk encryption unlocked by a passphrase or PIN, or
  a verified root (dm-verity) whose root hash is bound, with a pcrlock
  policy that covers PCR 4; such a pcrlock policy is worth having in
  addition to encryption, not instead of it, and the guidance gives the
  `/usr/lib/systemd/systemd-pcrlock` steps. The check reports `warn` when a
  keyring secret or a template key is sealed and no dm-crypt layer is found
  under a directory that holds it or under the installed system, or the
  storage cannot be established; `info` whenever it is on dm-crypt, since
  the storage does not show whether the volume asks for a passphrase,
  naming each sealed secret's policy another operating system may
  reproduce (a policy with PCR 4 included where the boot loader does not
  measure what it loads next, as on a GRUB boot) and saying that what the
  boot reads before the volume is unlocked (the EFI system partition, an
  unencrypted /boot) is not encrypted and can be changed offline; `info`
  when nothing is sealed; and `unknown` when irlumed does not say what is
  sealed. The directories probed are irlumed's keyring and template-key
  directories, each as systemd gives it to irlumed (`systemctl show` for
  the unit's `Environment=`, a source install's included, and `systemctl
  show-environment` for the manager's global environment), and `/`, `/usr`
  and `/etc`; the least protected one decides. Where the unit reads an
  `EnvironmentFile=` or passes the variable with `PassEnvironment=`, a
  value is relative, or systemd cannot be asked while irlumed's unit is
  installed, they count as unknown. `keyring arm`, `irlume setup`,
  `irlume keyring reseal` and the TUI's Password Wallet show the same
  guidance after a seal, also when irlumed then does not describe the new
  secret. An irlumed from before
  `KeyringMetadata` is asked `KeyringInfo` instead. The storage probe
  follows the state directory's block device through device-mapper
  (dm-crypt, LVM), md RAID and partitions, and every device of a btrfs
  filesystem; what it cannot establish counts as unencrypted, and it does
  not detect a drive's hardware encryption, a filesystem's own encryption
  or a verified root. With an `IRLUME_PCRS` override the guidance names the
  PCRs the keyring seal binds. docs/SECURITY_AT_REST.md, docs/SETUP.md and
  ADR-0003 (amendment 2026-09-27) say what a seal binds on the machine
  itself.

- irlumed turns a camera on for an account's own request only while that
  account holds the active local session on a seat, as udev's `uaccess`
  grants camera devices. This covers face authentication from a lock
  screen that runs PAM as the user, `irlume identify` and the TUI's
  recognition test, the framing guide, `irlume camera diagnostics` and
  enrollment. From an SSH login, or a session that is not the active one
  on its seat, these are refused before any camera work and without a
  charge to the retry budget; run them from the active session or as
  root. Root peers (greeters, `sudo`, the polkit helper) are unchanged,
  and seat state irlumed cannot read refuses (THREAT_MODEL.md "Camera
  use by local accounts").

- irlumed enforces the recovery passphrase minimum of 12 characters
  itself, so the TUI and every client get the same floor as
  `irlume recovery setup`. The TUI's Recovery page refuses a shorter
  passphrase before asking for its confirmation, in the CLI's words, and
  says the minimum in its prompt. Characters are counted as the CLI
  counts them, a new passphrase must be UTF-8 text (the CLI and TUI
  restore with text), and a recovery passphrase set earlier still
  restores.

- `irlume uninstall` reads and removes per-user irlume data only within
  each home. It opens `~/.local/share/irlume` without following a
  symbolic link at any step below the home, uses it only when it is a
  real directory owned by root or by that account, and removes it
  through the directory it checked, entry by entry without following a
  link, leaving in place what another account owns; anything else there
  is named in the output as left in place. Sealed envelopes are read
  only as regular files of at most 8 MiB, never through a symbolic link
  at their own name, and irlume no longer writes one larger than that.
  In an account's tree, an envelope that cannot be read and that root
  does not own is named against that account instead of stopping the
  uninstall; one root owns, or one whose owner cannot be read, still
  stops it, as before. A `keyring` link in that tree, or in one the
  uninstall skips, is followed only to a directory root owns, whose
  tokens then count like any root store's, for the uninstall and the
  login guards alike. A tree whose removal took a symbolic link is
  reported as possibly leaving data behind, so the TPM's storage key is
  kept. File names from an account's tree are printed with control
  characters escaped. `IRLUME_PCRS` names each PCR once.

- `irlume login disable` leaves a stack irlume edits in place (an `/etc`
  file with no vendor copy, such as `sudo` or `polkit-1` on Debian, Ubuntu
  and Arch) as it is, irlume's lines included, when a line in it ends in
  `\`, which PAM joins with the next line into one rule, and exits 1
  (`login apply` reports the surface as kept), as it does for an
  override, instead of removing irlume's lines from it: taking out one
  physical line of such a file can make the rule before it take in the
  next one. A stack that is its `.pre-irlume` backup plus irlume's lines
  is still restored from the backup. `login enable` leaves such a stack
  as it is too while irlume's lines are in it, a `\` at the end of one of
  them included. `irlume uninstall`, which runs the disable, counts
  `sudo` and `polkit-1` among the stacks that may still reference
  irlume, and while one does it leaves irlume installed and exits 1
  instead of removing the module that stack names.

- irlumed does not write core dumps, so a crash or a watchdog restart
  leaves no core file with its memory: it sets a zero core limit and
  clears its dumpable flag at startup, and `irlumed.service` and the NixOS module
  set `LimitCORE=0`. When the dumpable flag cannot be cleared, irlumed
  does not start (face authentication is unavailable, passwords still
  work); a core limit it cannot lower is logged.

- pam_irlume also stands down at `sudo`, `su`, `doas` and the other
  elevation services when the process running the transaction belongs to
  a remote login session, or to none it can resolve (a cron job or a
  system service), read from its cgroup and logind as for a polkit
  consent prompt, not only from the `SSH_CONNECTION` and `SSH_TTY`
  variables. A terminal the user's service manager runs, as KDE Plasma
  and GNOME start them, is judged by the user's display session, which
  must be local and the user's own.

- The session lock of `irlume auth test --events=jsonl` uses only the
  caller's own runtime directory: `$XDG_RUNTIME_DIR` when it is a
  directory, not a symlink, owned by the caller and not writable by group
  or others. Root without one, as under `sudo` or in the TUI's auth test
  under `sudo irlume tui`, uses the root-owned 0700 `/run/irlume`; other
  accounts get `operation-failed` instead of a directory under `/tmp`.
  The lock is opened without following a symlink and must be a regular
  file the caller owns.

- `login enable --with-sudo` and `--with-polkit` put irlume's line just
  above the password step (the password include or substack, or the
  `pam_unix.so` line) instead of above the first auth line, so a gate an
  administrator put above that step, such as a `requisite` group check,
  still runs first; a numeric jump that would count irlume's line keeps it
  higher, where nothing counts it. `login disable` on a stack irlume edits
  in place turns irlume's lines into inactive `pam_permit.so` lines in
  their places when removing them would make a numeric jump land
  elsewhere, as it already did for an override. Omarchy's lock lane keeps
  its placement (#872).

- pam_irlume stands down when `PAM_XDISPLAY`, or a `PAM_TTY` a display
  manager filled with its display, names an X display on another host
  (`host:N`), as a login screen served over XDMCP does while leaving
  `PAM_RHOST` unset. A TCP display on this machine (`localhost:10`)
  counts as remote too; `:N`, `unix:N`, `unix/:N` and a tty device do
  not. The pamsm fork gains the two item readers this needs (tag
  `irlume-0.5.5-patch.2`) (#871).

- TPM seals prefer the policies that bind the platform's boot state: a
  provisioned systemd-pcrlock policy covering one of PCRs 0 to 7 (Tier
  2), else literal PCR 7 (Tier 3), ranked in that order above systemd's
  signed PCR 11 policy (Tier 1), which binds only what the operating
  system measures itself and is no longer used for new seals. A pcrlock
  policy over OS-measured PCRs only is passed over for the literal seal.
  A Tier 1 envelope an earlier release wrote still unseals, and moves on
  its next verified reseal: the next password login for the keyring
  secret, also when that login re-wraps a GNOME keyring token after a
  password change, and irlumed's next start for the template key (the
  package update restarts it), never inside an authentication request,
  which unseals the key once (ADR-0025). Without a pcrlock policy
  covering one of PCRs 0 to 7, an `IRLUME_PCRS` naming none of them
  leaves Tier 1 envelopes as they are. `irlume diag`, `irlume doctor`
  and the TUI no longer present the signed policy as a sealing tier
  (#868, #870).

- pam_irlume stands down for a polkit consent prompt whose requesting
  agent is in a remote login session, or in one it cannot resolve.
  polkit's agent helper sets no `PAM_RHOST` and passes no ssh variables,
  so the module now reads the agent (the peer of the helper's socket, or
  the helper's parent), its logind session from its cgroup where logind
  places sessions, and that session's `UID` and `REMOTE` entries. A
  desktop's own agent, which runs under the user's service manager, is
  judged by the user's display session, as polkit does (#869).

- pam_irlume stands down for the `cockpit` and `remote` PAM services, which
  the daemon's service table already treats as remote, and
  `irlume login enable` and the reconcile unit keep irlume's face and
  fingerprint lines out of LightDM, leaving only the keyring hand-off,
  while its XDMCP or VNC server is on or the running LightDM started before
  its configuration last changed (`irlume doctor` warns). Both give a remote user a login screen whose
  PAM transaction looks local, so the camera at the machine could answer a
  remote login for whoever sat in front of it. docs/THREAT_MODEL.md gains a
  Remote sessions section with what the module cannot tell apart (#866).

- A fingerprint at the lock screen of a running desktop no longer releases
  the sealed keyring secret. The fingerprint `keyring` line asked irlumed
  for it although that desktop's own login had opened the keyring or
  wallet already, and the release re-opened a keyring its owner had locked
  by hand, or started the KDE wallet daemon. irlumed now refuses that
  auth-phase request while the account has a live local desktop, for every
  kind of secret: a user session that is active or online, of type x11,
  wayland or mir, and not remote counts, an SSH login or a text console
  does not. A cold login releases as before, and a typed-password login
  still receives its GNOME keyring token in the session phase (#863). When
  irlumed cannot read logind's session state or the account, it withholds
  the release as well (#864).


## [0.14.0] - 2026-09-19

### Added

- Secondary multi-camera stores are now encrypted at rest under the
  account template key (AES-256-GCM, owner-only files), closing the gap
  against ADR-0024 s1.2 that 0.13.0 shipped: 0.13.0-era plaintext
  `cameras/<user>.json` stores upgrade to encrypted on their next write,
  the commit journal carries only encrypted bytes, and an unavailable key
  fails closed instead of downgrading. Keyless (no-TPM) hosts keep the
  documented root-only plaintext behavior.

- A KDE Plasma System Settings module (KCM): read-only status, diagnostics,
  camera census and login-wiring pages rendered from the machine API, plus
  launch buttons that hand interactive work to the TUI (deep-linked when
  the session provides xdg-terminal-exec). Packaging: Fedora ships it as
  the `irlume-kcm` subpackage, Arch as a split package, the PPA as an
  `irlume-kcm` binary package (Ubuntu 26.04), and the Nix flake exposes
  `packages.irlume-kcm` plus a `services.irlume.kcm.enable` module option.
  The universal .deb does not carry it (its Debian 12 base has no KF6).
  The module holds no policy and performs no privileged action
  (docs/KCM.md).

- `irlume tui --page <name>` starts the TUI on a named screen (`overview`,
  `diagnostics`, `cameras`, `faces`, `identify`, `wallet`, `recovery`,
  `fingerprint`, `login`, `settings`); the System Settings module this
  repo's KCM design specifies uses it for deep links. Usage errors print
  the page list and exit 2.

- A single-instance guard for the TUI: launching `irlume tui` while
  another is running switches the running instance to the requested screen
  and exits instead of piling up terminals (kernel-held `flock` under
  `$XDG_RUNTIME_DIR/irlume`, navigate-only same-uid handoff channel;
  `--new` starts a parallel instance; the guard is off without a runtime
  directory and never blocks startup).

- Signed releases now carry per-binary CycloneDX SBOMs and an OpenVEX
  document: `scripts/generate-release-sbom.sh` and
  `scripts/generate-vex.py` produce them from the release tag,
  `scripts/verify-release-assets.py` validates their structure and
  coverage, and v0.13.0's release was updated to carry the full set.
  `SUPPORT.md` documents where to ask for help; `RELEASING.md` records the
  SBOM/VEX publication steps.

- `irlume uninstall` now evicts irlume's persisted TPM storage root key
  (owner-hierarchy handle `0x81010002`) after a fully completed data wipe,
  closing the residue gap the 2026-09-17 uninstall audit found: the key was
  live on every machine and only irlume could name it. The eviction is
  strictly conditional - kept when data was kept or the wipe was incomplete
  (sealed envelopes are children of that key), and a key that is not
  irlume's at the handle is never touched. The uninstall output also names
  the one deliberate leave-behind, the Bitwarden polkit action written by
  `irlume bitwarden setup --apply`.

### Changed

- The `rsa` crate is no longer a dependency (RUSTSEC-2023-0071): the
  PCR-signing public key is parsed with `der`/`spki`, validating the
  RSA encryption algorithm identifier before the modulus is read. The
  advisory ignore list in `deny.toml` is empty again and the VEX document
  records the clean scan.

- Documentation accuracy pass over the whole repo: encryption-at-rest
  claims describe the TPM requirement and upgrade-on-write migration for
  secondary stores; removed features (head gestures, the third-party model
  lane) are no longer described as live anywhere, ADR statuses match the
  shipped implementation, and stale counts, commands, and version
  references were corrected.

## [0.13.0] - 2026-09-17

### Added

- `irlume doctor` now reports the `pam_faillock` tally for the target
  account: once the deny threshold is tripped, every password (the correct
  one included) is refused until the unlock window passes, and the lock
  screen shows that as a plain failure - after failed face rounds push a
  user to the password, a couple of mistypes can escalate into what looks
  like a broken password. The check names the state and the remedy
  (`faillock --user <you> --reset`); root-only, silently omitted where
  pam_faillock is absent. Born from a live lockout incident during the
  2026-09-17 hardware audit.

### Fixed

- The template-retag progress marker under the state directory is now
  written 0600 like every other state file; a plain write left it 0644,
  which only mattered under a state-dir override into a looser directory
  (found by the 2026-09-17 keyring/recovery/template-encryption sandbox
  audit; the marker's content is a non-secret space tag).

- `irlume uninstall` coverage gaps found by the 2026-09-17 audit: the
  GNOME-keyring-token refusal guard and the per-user disarm now sweep EVERY
  state root on the host (the packaged `/var/lib/irlume` plus each human
  account's `~/.local/share/irlume`, where source installs keep state a root
  shell cannot see), so the wipe can no longer destroy a keyring token the
  guard never examined; the source/database-less removal now also removes the
  `irlume-password-verify` helper, the `irlume-retry-reset` PAM service, the
  `/usr/lib` systemd unit copies, the tmpfiles rule and the AppArmor profile
  file that outlive a lost package database; the tmpfiles-created
  `/run/lock/irlume` is removed with the daemon; and the automatic Arch
  removal uses `pacman -Rns` like the printed hint, so no `.pacsave` of the
  retry-reset file remains. Known, deliberately unchanged leave-behinds
  (persistent TPM SRK handle, the irlume-placed Bitwarden polkit action,
  journald) are documented in the audit.

### Added

- Convenience-tier (RGB-only) authentication now collects the whole
  five-sample ViT PAD vote from one armed camera session instead of one
  sample per grace attempt that each reopened the stream. Measured on the
  built-in RGB camera of a UX5406S (15 fps sensor): the eager loop needed
  ~3.3s per sample, so the vote never finished inside the default 15s
  presence window and screen unlock silently fell back to the password
  (raising the window to 30s completed the vote at ~19s per unlock). The
  grouped route completes in one session; per-sample liveness and PAD
  gates, the vote arithmetic, thresholds and the grant boundary are
  unchanged, and the eager path still serves every excluded shape
  (missing PAD cue, one-shot or short window, out-of-scope services).

- Latency workstream (measured on real hardware, live-verified per
  change): the IR gate burst stops on a decided plateau (the best
  clean camera-lit frame two unimproved frames behind the head)
  instead of always dequeuing ten; enrollment capture carries a
  wall-clock budget of fifteen seconds per desired scan so a
  stalling pair or a badly-positioned user can no longer spin the
  attempt cap for minutes; the ADR-0021 rate-evidence amortization
  now covers the CONCURRENT pair fill (probe admission plus
  completion recording - it previously never applied, so every
  concurrent attempt re-paid the ~2.4s cold fill), and a probe that
  misses at five deltas escalates to a fifteen-delta window through
  the same exact floor arithmetic before invalidating, absorbing
  the live-measured startup shapes (a one-shot queue-refill stall,
  an early-delivery slope) while a genuinely slow stream still
  falls back to the full fill. Probe misses now log their measured
  window. Net effect on the reference concurrent pair: warm
  authenticated attempts dropped from ~12.3s to ~10.3s; the IR
  startup flush shrank from ten frames to five from the fleet fine
  sweep.

- Camera-group reporting and management surface (ADR-0024 Phase 2):
  `irlume profiles` lists every enrolled camera group with its state
  (selected, connected/disconnected, stale-after-primary-change) and
  per-profile scan counts and calibration state; a secondary store that
  exists but cannot be summarized reports its diagnostic instead of
  silently listing nothing. `irlume enroll --add-camera` captures the
  current camera pair as a new group, `irlume profiles remove-camera
  --group ID` removes one, and `irlume doctor` gains a camera-groups
  check (warns on stale or disconnected groups). The TUI profiles screen
  shows the same group rows and removes a group from its line. Group
  removals now also invalidate the cached profile summary, which carries
  the group rows.

- Daemon camera-group surface (ADR-0024 Phase 2): the wire gains
  `AddCameraGroup` (enroll the CURRENT camera pair as a secondary group
  through the engine's attended capture; absent `scans` means the
  ten-scan add-camera target) and `RemoveCameraGroup`. Both are
  root-or-target gated, PolicyKit-approved enrollment operations whose
  daemon-side authorization is minted from the approved peer (uid) and
  scoped to the exact derived group and pair, revalidated by the engine
  at publication. Additions get the same one-time capture-mode
  measurement enroll gets; removals open no camera.

- Camera-group lifecycle in the engine (ADR-0024 Phase 2):
  `irlume enroll`-style attended capture can now enroll the CURRENT
  camera pair as a secondary group (`add_camera_group_observed`) - the
  captured face must match the named primary profile, the group starts
  from fresh-enrollment defaults with its own fitted calibration, and
  publication goes through the credential-management authorization and
  the intent-journal commit protocol with the primary re-validated
  byte-for-byte since capture. `remove_camera_group` revokes a group
  (generation bump; the grant boundary refuses in-flight pinned
  attempts) while leaving remaining groups' activation semantics
  untouched. Group ids derive stably from the pair's device identities.
  The pin now parses the primary through the real loader (legacy-format
  and TPM-sealed primaries work; an unsealable envelope refuses
  fail-closed) instead of a raw serde parse that silently broke
  secondary auth for every non-plaintext account.

- Secondary-camera authentication wiring in the matching engine (ADR-0024
  Phase 2): an attempt whose live camera pair does not match the primary
  binding now resolves through the secondary coordinator - an active group
  pins, and matching runs on exactly that group's scoped bridge (its
  complete pair as the anti-swap binding, its scans and calibrations as the
  only candidates), with the grant-decision boundary re-validating BOTH
  stores before any grant arm can fire. Primary-pair attempts are
  unchanged, a stale or absent secondary store keeps today's refusal UX,
  and a mid-attempt primary rewrite or revocation-by-publication refuses
  the grant. The IR-only experimental path remains primary-only.

- Multi-camera storage completion (ADR-0024 Phase 2): secondary groups
  carry their own per-recognizer IR calibrations (a group borrows no
  primary calibration), the secondary store has a fixed location outside
  the legacy enrollment namespace (`cameras/{user}.json`, never discovered
  by legacy per-user loaders), and a camera group's validated view can
  bridge into a scoped enrollment so the matching engine consumes exactly
  one group's data. Storage and views only: no authentication behavior
  changes yet.

- Evidence-grade measurement records for camera tuning (ADR-0023): a
  bounded, strictly parsed data model that keeps wall-clock fill duration,
  delivered delta count and timestamp span, and the production
  `meets_floor` verdict as three distinct facts, aggregates round-level
  rate distributions (nearest-rank percentiles, exact rational arithmetic,
  maximum inter-frame gaps, continuity errors), and evaluates acceptance
  against a versioned policy recorded with the evidence so thresholds
  cannot be relaxed after the fact. Data only: nothing here influences
  admission, amortization, or capture scheduling.

- The delivered-rate window now observes and exposes its largest
  inter-frame gap, carried through the frame provenance into ADR-0023
  measurement records. A window that holds its floor on average can no
  longer hide a single long stall; the v1 tune policy still declines to
  judge gaps, so no behavior changes.

- `irlume camera-tune --emit-record FILE` writes the completed arms'
  measurement records as a JSON evidence artifact (0600, never overwriting),
  for attaching to a camera-profile PR. Evidence only: nothing reads it
  back and no capture behavior changes.

- `irlume camera-tune --verify-record FILE` re-measures the camera and
  prints per-arm drift against a reference evidence artifact (p50 direction
  by exact rational comparison, max-gap change, rounds, and acceptance
  verdicts), using the reference's round count so both runs judge the same
  workload. The fresh artifact is temporary and removed after comparison;
  nothing is installed or persisted.

- The daemon now reads shipped per-camera profiles from
  /usr/share/irlume/cameras.d (ADR-0023): strictly parsed (unknown keys,
  noncanonical names, identity/filename disagreement, duplicates, symlinks
  and unsafe permissions each reject that one file with a journaled
  reason), evidence-only in schema v1 - no executable capture settings
  exist yet, so loading a profile changes no behavior. A missing
  directory is an empty set.

- Multi-camera secondary store (ADR-0024 Phase 1 foundation): a separate,
  versioned, strictly validated store for secondary camera groups -
  complete role-labelled pairs with immutable group ids, per-profile scan
  sets, account-wide bounds - whose activation is bound to a cryptographic
  digest of the exact primary enrollment bytes it was authorized against.
  Any primary change deactivates secondary groups (fail-closed); loading
  rejects the whole store on any invalid record; saving is durable (file
  and directory fsync). Data model only: nothing consumes it for
  authentication yet.

- Camera-scoped enrollment views (ADR-0024 Phase 1): composing the
  primary enrollment with an activated secondary store yields one
  validated view per camera group. Scoped pitch neutral, the personalized
  IR ratio floor, RGB/IR candidate selection, and readiness predicates
  (capture target, calibration-fit minimum, authentication-eligible
  compatible counts - kept distinct) are computed ONLY from that group's
  scans; foreign-group data cannot influence another group's derived
  state. An inactive secondary store contributes nothing while the
  primary view remains valid; an invalid secondary store refuses
  composition with a diagnostic.

### Fixed

- The one-shot assessment path (used by `irlume identify` and the legacy
  operationless authenticate fallback) now resolves its capture-mode selection
  through the stored camera qualification before capture, exactly like the
  main authenticate path. Previously it silently ran the sequential default,
  so a stored `qualified_concurrent` verdict from `irlume camera-tune`
  never applied to these captures (#719).

### Changed

- Sequential captures reuse delivered-rate evidence within bounds (ADR-0021):
  when the same camera node and role completed a full floor-passing
  30-delta window in this process within five minutes and no stream error,
  recovery or failed probe intervened, a new session may admit on a five
  delta continuity probe through the same exact floor arithmetic instead of
  re-paying the ~2 second observation window per stream. Per-frame sliding
  floor judgment over the whole burst is unchanged, probe failure falls
  back to the full fill, and `IRLUME_RATE_AMORTIZATION=0` restores the old
  behavior. Expected effect on the second and later sequential attempts:
  several seconds shorter authentication; the first attempt per process is
  unchanged.

- `irlume doctor --check` turns the health report into a scriptable verdict:
  exit 0 clean, 1 warnings only, 2 any failure. The default informational
  run is unchanged and still exits 0, and the human report closes with a
  warning/failure count when there is anything to act on. Dummy (software
  created) camera nodes no longer carry a formats claim in the census,
  because a probe answer about a device that does not exist was noise.

- The machine error envelope now carries one action line for every published
  failure code (previously only camera-busy had one), so a consumer can tell a
  user what to do next without interpreting prose, and a new
  `deadline-expired` code distinguishes an expired authentication budget from
  a failure. The daemon publishes it, and `not-authorized`, when the client
  asks for structured errors; older clients keep decoding unknown codes as
  `operation-failed`.

- Daemon journal lines now carry real syslog priorities: failures are logged
  at err, degradations and configuration fallbacks at warning, significant
  but expected events at notice, routine operation at info, and the opt-in
  `IRLUME_LOG=debug` trace lines at debug. Message texts are unchanged, so
  existing searches keep working; `journalctl -p err` and level filters now
  find the right lines. Priorities are emitted through the journald stream
  prefix protocol and only when stderr is the journal stream systemd
  connected (`JOURNAL_STREAM`), so terminal output stays byte-identical.

### Added

- Scheduled CI health alert: a daily check of the nightly hardware suite and
  the weekly install matrix that opens, comments and closes a single
  `ci-alert`-labeled tracking issue, so a red or stale watch never again waits
  for a release day to be noticed. Runner maintenance runbook added covering
  capture-helper promotion and runner restarts after host group changes.

## [0.12.1] - 2026-09-14

### Changed

- Update the audited native TFLite binding to 0.10.1. Reject offset-stored model
  buffers after SHA verification and before runtime loading, preserving the
  unchanged-buffer contract. Real-runtime regression tests observe the allocation
  passed to the C API and interpreter/model deletion order.

### Fixed

- Shared-interface IR targets retain all four nodes' evidence so replacement of
  the RGB metadata companion also invalidates the target before capture.

- Authentication reports typed liveness refusal causes and additional timing
  boundaries, including model-load failures (#700).

- IR capture reuses a validated warmup frame without reducing the delivered-rate
  observation window (#702). This is not a general login-speed improvement claim.

- Fedora Packit targets include the branched development release (#699).

- Experimental IR-only target resolution accepts the exact four-node
  shared-interface layout (RGB image at index 0, its same-name metadata at
  index 1, IR image at index 2, its same-name metadata at index 3), reported
  for the Logitech BRIO 046d:085e. Any other shared-interface member set,
  index assignment, or name pairing remains refused, and resolution still
  opens no device node (#704).

- Experimental IR-only preflight now distinguishes an unconfigured camera pair
  from unavailable endpoints, identity failures, changed targets and unsupported
  layouts. Missing-pair guidance names `set-cameras`; unsupported-layout guidance
  does not suggest an impossible reconfiguration. The optional diagnostic field
  preserves older wire readers and adds no discovery, capture or grant authority.

- Human camera census and doctor output clarify that paired-camera support does
  not establish experimental IR-only readiness.

- `privileged_grouped_pad_evidence=1` in `/etc/irlume/settings.conf` (or
  `IRLUME_PRIVILEGED_GROUPED_PAD=1`) lets `sudo`, `su`, `doas` and polkit use the
  bounded sequential PAD collection the greeter and lock screen already use, and
  reserves that collection's login grace window only after cheap eligibility
  checks and a matching stored sequential budget hint, without opening cameras.
  Live capture qualification remains mandatory. Default off, so privileged
  surfaces are unchanged without it. On a camera pair that cannot capture RGB and
  IR concurrently one attempt casts a single ViT vote, so filling the five-vote
  RGB PAD ring takes five observed-cost attempts: affordable for the ordinary
  retry loop only on a budget that fits them, which the privileged default is
  not, so those requests settled as `collecting RGB PAD evidence`. Grouped
  collection gathers the whole vote window at one attempt's cost instead.
  Credential release keeps its existing scope: a sealed secret still requires a
  recognized local login or lock service.

## [0.12.0] - 2026-09-11

### Added

- Application-menu launcher for the TUI, using the desktop's terminal as the
  normal user, across Fedora, Arch, Debian, PPA, Nix and source installs.

- TUI Sections chooser (F3), keyboard page controls (F6), theme-aware state
  badges, and bounded session Activity with timestamps and full wrapped history
  (Shift+L). First-run guidance and long dialogs support keyboard scrolling.

- An 80×24 minimum window size, with a resize-only notice and disabled hidden
  controls below either dimension. Resizing preserves the current page or dialog.

- Current observations (F4), with live daemon work, queued requests, automatic
  background qualification, and separate observation ages and failure states.

- Explicit experimental IR-only policy (`irlume auth sensor ir-only --yes`),
  with dual RGB+IR remaining the default. Requires enrollment-bound IR capture,
  fresh emitter evidence and IR PAD; it does not establish deployment qualification.

- CLI and TUI controls for the machine owner's optional privileged confirmation
  waiver. Typed `yes` remains the default; restoring it is
  `sudo irlume auth consent required`. This does not enable automatic desktop scans.

- Bound OS authorization for enrollment and recovery-credential management,
  with packaged polkit policies and a dedicated password-verification helper.

- Durable 50-request face failure limit and independently password-verified retry
  recovery. Cancellation and interruption retain their charge; password login
  stays available. See [upgrade and recovery requirements](docs/architecture/RELEASING.md).

### Removed

- Head nod/shake consent gestures. Retired settings no longer select a gesture;
  follow [the migration notes](docs/architecture/HEAD-GESTURE-REMOVAL.md) for stale configuration.

### Changed

- Bound routine status observations with a shared deadline, move TUI probes off
  the input thread, and use wallet metadata for routine status. Reuse verified
  model buffers and release serialized recognizer weights before auxiliary
  sessions are loaded.

- Use adaptive startup for validated, configured IR-only targets while
  preserving the full rate window, rate floor, continuity and exact metadata
  selection. Generic fixed and paired sessions retain their existing behavior.

- Collect complete PAD evidence in one serviced RGB/IR session for eligible
  concurrent login/lock requests, then prepare identity for the final admissible
  sample. Ordinary RGB+IR preparation remains eager; capture ownership,
  cancellation, deadlines and admission checks remain enforced.

- Read KDE wallet salts through the packaged helper after it permanently enters
  the target account, then pass the fixed-size value to the daemon's unchanged KDF.
  The daemon no longer opens that user path as root or falls back to doing so;
  envelopes and wallets need no migration. Upgrade the daemon, CLI, PAM module,
  and helper together and restart the daemon: an old client gets a clear refusal
  from a new daemon, while a new client alone cannot correct an old daemon.

- Collect complete sequential login PAD evidence in bounded RGB/IR groups and
  defer identity inference to the final eligible sample.

- Bound paired camera streaming to each assessment, coordinate paired startup,
  and service companion queues through burst completion.

### Fixed

- Preserve administrator-selected daemon/socket activity and enablement during
  package upgrades, including stopped services in the PPA hooks.

- Require recorded IR template provenance before using IR identity evidence.
  Faces and the CLI explain compatible, missing and unknown IR coverage without
  guessing provenance for old scans or removing existing RGB data.

- Avoid duplicate login scans except after an explicit pre-authentication
  unseal refusal, and report camera contention with actionable feedback.

- Correct package descriptions for removed head gestures and persistent face
  retry limits; password login remains available.

- Refresh TUI camera choices on device changes, reject a switch whose device
  changed during confirmation, and show failed or expired observations as
  unavailable. Live daemon worker status remains observable during TUI dialogs.

- Keep TUI enrollment instructions visible in supported terminal sizes, make Cancel and
  quit controls clickable, and preserve reading position when Activity reflows.

- Report TUI worker loss as stale state or an unknown outcome, disclose camera
  diagnostics capture, and avoid copying unexpected protocol payloads into
  activity messages. Unknown login wiring no longer appears ready.

- Make the emitter undo-record regression independent of root permission bypass,
  so the Arch container tests the same save-failure invariant as ordinary CI.

- Fail release verification on incomplete assets, verify Arch packages alongside
  Debian packages, and attest all signed packages. Manual provenance runs now
  upload to the requested tag and require a confirmed upload.

- Keep whole-image IR darkness in debug diagnostics without emitter-repair advice;
  a bright face against a dark background no longer triggers that warning (#677).
  Face-quality failures and direct shutter/saturation warnings remain visible.

- Report required PAD/runtime failures as unavailable with password guidance,
  without changing authentication admission or retry accounting.

- Report grouped authentication deadlines as a timeout with password guidance,
  while preserving retry accounting and captured diagnostic measurements.

- Clear previous authentication hints when a new request is refused during setup,
  so missing enrollment cannot prompt the user to look at the camera.

- Require the complete RGB PAD vote before authentication and enrollment admission.

## [0.11.3] - 2026-08-29

### Added

- **Capture mode in the TUI now shows the qualification state and reason.**
  The Cameras screen's capture row previously said just `sequential
  (source: default)`; it now carries the full picture including
  qualification state, reason, and degradation. A user whose qualification
  went stale after a kernel upgrade can see that from the TUI without
  running `camera-mode` or `doctor`.

- **Proactive concurrent degradation (#586 lesson).** A concurrent capture
  that succeeds but shows provenance warning signs (sequence gaps,
  timestamp discontinuity) trips runtime degradation immediately, so the
  next capture goes sequential instead of waiting for the hard failure
  the signs are building toward. The current auth completes normally.

- **Background auto-requalification after camera-context change.** When
  the daemon detects at startup that the stored qualification's context
  no longer matches (kernel upgrade, USB replug), it schedules a
  background requalification probe after a 60s settle: the same
  measurement camera-tune runs, stored atomically. No more silently
  falling to sequential-by-default after a kernel update.

- **`forbid_external_cameras`: refuse face authentication on removable
  cameras (#576).** A settings key (or `IRLUME_FORBID_EXTERNAL_CAMERAS=1`)
  mirroring Microsoft's post-CVE-2021-34466 ShouldForbidExternalCameras
  posture for policy-sensitive deployments. The daemon re-reads the switch
  before every capture, so a mid-session settings change takes effect on
  the next attempt. Unknown (unreadable `removable` attribute) fails closed
  to password. Off by default. Doctor and `login status --json` surface the
  state; SETUP.md and THREAT_MODEL.md document the policy.

- **Docs: the XFCE lock screen is recorded as unsupported for face unlock,
  with the measured reason.** xfce4-screensaver pre-starts its PAM
  conversation at lock-open and auto-answers module prompts, so a
  consent-gated module fires the camera with zero user action (any typed
  submit included, correct password among them), never displays prompt
  text, and refuses empty-field submits; the privacy rule cannot hold
  there, so no recipe ships for it. Every other XFCE surface works
  (LightDM greeter, sudo, polkit). Reported upstream; any prompt-based
  PAM module misfires the same way on this dialog.

- **Per-round continuity facts: a failing concurrent qualification now says
  WHICH condition fired (#586).** The round-continuity verdict is four
  nameable conditions (a within-round stream break on either sensor, and
  per-sensor cross-round cursor drift: stream epoch change, cumulative
  drops advancing, or the timestamp stalling), and until now all four
  collapsed into one aggregate counter that no diagnostic surface could
  split. Each failed round now names its fact in the journal (under
  `irlume logs debug on`), the arm counts per fact, and the camera-tune
  verdict lists them most-frequent-first ("4 of 6 concurrent rounds failed
  the frame-provenance bar (3x ir cumulative_drops advanced between
  rounds; 1x ...)"). Diagnostics only; the persisted qualification schema
  is untouched.

- **`irlume login status` now lists the lock screen** (and gets its mode
  right): the report had kept the static KDE row after the lock surface
  became environment-aware, so no desktop ever saw its lock listed, and
  the Omarchy lock's consent line reported as a keyring line. The lock
  row now follows the exact surface `login enable` wires, and the mode
  naming (verify / on-demand / keyring / face-first) is one pure, tested
  decision shared by the human report, `login status --json`, and the TUI.

- **Docs: the Mint/Cinnamon fingerprint detour and the PPA's release
  coverage.** The FAQ explains why typing anything at a Cinnamon lock
  reaches the fingerprint prompt first (stock Debian-lane ordering; the
  password is honored after the reader timeout) and that face there stays
  on the empty-field Enter. The README's PPA line now says which Ubuntu
  releases the PPA builds for and routes 22.04/24.04 derivatives (Mint,
  Pop!_OS, Zorin, elementary) to the universal .deb, instead of leaving
  them at "Unable to locate package".

- **Cinnamon lock screen support (Linux Mint and friends).** The Cinnamon
  screensaver's `cinnamon-screensaver` PAM service is now classified as a
  screen unlock and wired with the on-demand recipe: empty-field Enter arms
  the camera, exactly like KDE's lock, because live validation on Mint 22.3
  showed the Cinnamon dialog submits empty fields (the best lock UX irlume
  ships; no `yes` keyword needed). Typed input still never triggers the
  camera on any lock: on Mint it flows to the stock pam_fprintd-then-
  password order in common-auth. Surfaces on a fresh Mint install now cover
  greeter face (lightdm on-demand), lock face, lock fingerprint, polkit
  face, and sudo.

- **Omarchy: face authentication on the stock lock screen.** Omarchy boots
  with autologin by default, so the lock screen, not the greeter, is where
  a cold boot actually asks for credentials, and the stock lock's
  `omarchy-lock-password` PAM lane carried no pam_irlume (only the sddm,
  sudo, and polkit-1 lanes were wired): face worked at pkexec and the
  logout greeter but never at the lock. The lock surface is now
  environment-aware: on Omarchy, `irlume login enable` wires the stock lock
  lane with the same polkit-style consent line the polkit agent already
  carries (type `yes` in the lock's field to fire the camera; validated
  live on Omarchy 4.0.1), self-heal reconcile watches that file, and the
  service classifies as ScreenUnlock so biopolicy treats it as an unlock
  surface. Non-Omarchy machines keep the KDE lock lane and its on-demand
  shape byte-for-byte.

- **Omarchy: `irlume fingerprint enable` now wires the distro's own
  fingerprint layout.** Omarchy (Arch underneath) owns an opinionated
  fingerprint contract its lock and scripts depend on: a clamshell gate
  (skip the reader when the lid is shut) plus `sufficient pam_fprintd.so`
  in sudo and polkit-1, and a dedicated `omarchy-lock-fingerprint` PAM
  lane that exists exactly when fingers are enrolled. irlume's Arch arm
  previously punted ("no wiring tool on this distro"), so on a fresh
  Omarchy install pam_fprintd was wired nowhere and fingerprint was dead
  at pkexec, the lock screen, and the greeter. The new arm, active only
  when the omarchy package is detected (`/usr/share/omarchy`), wires
  byte-identical lines so `omarchy-apply-lock` and irlume converge instead
  of fighting; `disable` reverses all three idempotently. Stock Arch,
  Fedora, and Debian paths are untouched.

- **Camera triage docs: the kernel quirk table, first.** DEBUGGING.md gains
  a "Cameras: check the kernel first" section: the two-minute lookup of your
  USB ID in uvcvideo's per-device quirk table, a userspace-appearance table
  for the common quirks (PROBE_MINMAX through MJPEG_NO_EOF), and the
  after-a-kernel-upgrade requalification note (re-run camera-tune and one
  qualification, watch skew) reflecting upstream uvcvideo's active
  timestamping and metadata changes. The hardware-report template's intro
  points reporters at the check. (#569)

- **FAIRNESS.md and FAQ grounded in their primary sources.** A new "Against
  the Windows Hello bars" subsection states Microsoft's certified facial
  bars (FAR below 0.001 percent, TAR above 95 percent) and irlume's measured
  counterparts in identical terms, including the honest "No" on the FAR bar,
  plus the multi-user statement: irlume verifies one claimed identity per
  authentication so other enrollments never move a user's threshold, where
  Hello raises its threshold with multiple enrolled users. The FAQ's Howdy
  entry now cites the documented incident (howdy #822, a phone photo
  unlocking an Ubuntu 22.04 machine) and what irlume does differently, with
  the published ISO/IEC 30107-3 self-test linked. (#570)

- **TPM tiers mapped to the Windows ESS/SDEV vocabulary.**
  SECURITY_AT_REST.md gains a short comparison note: what corresponds
  (TPM-sealed secrets, measured-boot PCR policies versus SDEV-style firmware
  attestation of the sensor chain), what does not (no VBS-equivalent
  isolation on Linux; fail-closed design and TPM gating compensate), and
  the deliberate difference (the user-controlled recovery passphrase).
  Explicitly a vocabulary mapping, not an equivalence claim. (#571)

- **The camera-landscape research is in the repo.** The 2026-08-27 survey
  (Windows Hello deep dive, MS-XU protocol, ESS/SDEV, OEM camera taxonomy,
  ecosystem issue mining) is committed as
  docs/research/2026-08-27-camera-landscape-research.md; #570 and #571 cite
  its preserved copies of Microsoft pages that have since been retired.

- **The camera census: every camera-like device on the machine, classified
  once, each row printing the evidence it keyed on.** New
  `irlume camera census [--json]` (#575) and a doctor camera section rebuilt
  on the same rows. The census covers UVC RGB and IR sensors (with pairing
  and tier), unbranded Y8-only IR shapes, metadata-only nodes (informational,
  not cameras), v4l2loopback/vivid dummies (not hardware), Intel
  IPU3/IPU6/IPU7 and verified vendor MIPI bridges (unsupported class, named
  supported path), unreadable nodes (errno and holder as evidence), and a
  new walk listing USB camera-class devices with NO driver bound (a
  kernel/firmware problem, said so instead of reading as absent hardware).
  `--json` is a contract-1 machine document (`camera-census` capability,
  schema in MACHINE-API.md); doctor classifies each node exactly once and
  shares the scan with its capability check. Diagnostics only: no capture
  behavior changed. Fixture-tree tests cover the walks; the per-class
  hardware evidence rides in the PR.

- **MS-XU illumination metadata is a recorded, reportable, fuzzed pipeline
  capability.** Camera qualification measurements now record whether the IR
  node's Microsoft-metadata sibling was discoverable (a `TRY_FMT` probe;
  presence only, never the unstable `/dev/videoN` path). The fact lives as
  evidence on the qualification attempt, where it cannot invalidate stored
  authority: records written before this change keep authorizing the pairs
  they always did, and cameras without metadata nodes are unaffected.
  `irlume camera diagnostics --json` gains an `illumination` section (node
  present or absent, frames the camera classified, the subset it flagged
  lit, whether a real emitter-off frame was observed), harvested from the
  same bounded capture that measures delivered rate. The parser for those
  camera-supplied bytes is now a fuzz target (`uvc_illumination`): uvcvideo
  permitted partial first metadata buffers until the 6.12.97-era "Avoid
  partial metadata buffers" fix, so the records are untrusted input to a
  root daemon, replayed from checked-in seeds on every CI run.

- **`doctor` recognizes the IPU3 generation and the verified MIPI camera
  bridge class.** A cameraless machine now gets an honest explanation for
  two more classes instead of a bare "no camera": IPU3 CIO2 systems (the
  single mainline PCI ID 8086:9d32, driver `ipu3-cio2`), and laptops whose
  camera is a MIPI sensor behind a Synaptics SVP7500 "CVS" bridge (USB
  06cb:0701, vendor-class I2C tunnel, uvcvideo binds nothing). The bridge
  table is keyed on the exact vendor:product pair, never the vendor alone:
  06cb also covers Synaptics fingerprint readers with the same interface
  shape, and a vendor-only rule would have called the fleet thinkpad's
  fingerprint reader a camera. Entries carry their evidence (the fix-pack's
  author-verified machine); a second Dell Pro 14 bridge joins the table
  when its USB identity is published. The decision function, the PCI ID
  map, and the sysfs walk are all unit-tested, the walk against fixture
  trees replicating real sysfs layout (sibling interface entries) including
  the fingerprint-reader counter-case.

### Fixed

- **Security audit hardening batch (full report:
  `docs/research/2026-08-29-security-audit.md`).** A workspace-wide audit
  (context dossiers, adversarial verification, semgrep, 101M-execution fuzz
  campaigns) confirmed the standing threat model held; four discipline
  gaps it found are closed here. `write_pam_edit` is now an atomic
  temp+rename+fsync write that preserves the existing file mode instead of
  a truncate-in-place write that forced 0644 (a crash could truncate a PAM
  stack; a 0600 stack file came back world-readable). `set_method` writes
  `/etc/irlume/method` atomically (a truncated file parses as face-on,
  silently undoing an operator's fingerprint choice). Peer-supplied PAM
  service strings are sanitized (control characters replaced, length
  clamped) before reaching the journal, so a local peer can no longer
  forge `irlumed:` lines via embedded newlines. A failed socket `chmod` is
  now reported instead of silently discarded.

- **Code scanning no longer buries real alerts under test-fixture noise.**
  CodeQL's Rust extractor does not evaluate `cfg` attributes, so its two
  fixture-sensitive queries (`rust/cleartext-logging`,
  `rust/hard-coded-cryptographic-value`) fired on inline
  `#[cfg(test)] mod tests` code: 139 false-positive alerts in one run
  (test passwords like `b"correct horse battery staple"`, salt and
  key-length fixtures, a public NIST vector, and `panic!` messages
  printing enum Debug output), regenerating with new alert numbers every
  time test lines drift. The checked-in CodeQL workflow now applies two
  `query-filters` that exclude exactly those two queries while every
  other default-suite query keeps running for all three languages, and
  the 139 standing alerts were dismissed with per-alert reasoning. The
  rationale and the re-enable condition live in
  `.github/codeql/codeql-config.yml`.

- **`ir-setup` evidence names the accepted face-authentication mode (#572).**
  The undo record's evidence now states which D1/D2 mode the camera actually
  accepted (for example "D1 (alternative illumination)"), not just that a
  write happened, so a future restore and any support reader know exactly
  what the camera was set to.

- **`camera-tune` now reports the verdict it persisted, not the one the
  brightness arithmetic alone would pick (#586).** A concurrent arm can
  keep 100% of RGB and 102% of IR brightness and still fail the
  frame-provenance bar, and the summary used to say "capture mode
  concurrent" while the authoritative qualification on disk held
  sequential_required/invalid_provenance. The message is now phrased
  from the persisted outcome: sequential leads when sequential was
  stored, the reason is named (provenance continuity/contract counts,
  or delivered-rate floors), and a concurrent time saving is never
  advertised for a sequential verdict.

- **AppArmor: `camera-tune` could not persist any qualification on
  enforcing hosts.** The capture-qualification store serializes every
  save behind a lock file of its own, and the shipped `irlumed` profiles
  granted `rw` on it but not `flock`'s `k` (camera-tune runs its probe
  through the daemon), so every `sudo irlume camera-tune` ended in
  "lock ...: Permission denied" and the pair stayed unmeasured. Found by
  a 10-iteration tune stress run on the enforcing host; the emitter-stream
  locks had carried `rwk` all along while this lock, one directory deeper,
  never did. Both profile variants now carry it, the parity ratchet asserts
  it, and the fix is hardware-validated by re-running the full stress loop.

- **AppArmor: `set-cameras` could not persist the camera pair.** Config
  writes serialize on a lock file beside the config (`cameras.conf.lock`),
  and the shipped `irlumed` profiles granted the lock file's create and
  write but not `flock`'s `k`, so on an enforcing host `set-cameras`
  switched the running daemon live, reported success with a persist
  warning, and the next daemon restart silently reverted the pair. Both
  profile variants now carry `rwk` on `/etc/irlume/*.lock`, the packaging
  parity ratchet asserts the rule so the gap cannot re-ship, and the fix is
  hardware-validated (live patch on the enforcing Arch host completed a
  persisting `set-cameras` immediately after; issue #580).

- **AppArmor: `ir-setup` refused to write the emitter journal on enforcing
  hosts.** The durability walk opens and fsyncs every ancestor of the undo
  record, `/` included, and the shipped `irlumed` profiles granted directory
  read on `/dev`, `/sys/class`, and the state store but not on `/`, `/var`,
  or `/var/lib`, so the journal could not be made durable and discovery
  correctly refused to send anything to the camera (`fsync /: Permission
  denied`). Found enforcing on Arch (archhost fleet machine, 2026-08-27);
  SELinux and non-enforcing hosts were unaffected. Both executable-path
  profile variants now carry the three ancestor rules, and the packaging
  parity ratchet asserts them so the gap cannot re-ship.

## [0.11.2] - 2026-08-25

### Added

- **One page for turning irlume off (`docs/DISABLE.md`).** The disable
  tiers all existed but lived in different heads: `login status` and dry
  runs, full `login disable --apply` (which also removes the SELinux
  module and clears the self-heal marker), scoped re-enables with
  `--with-sudo` / `--with-polkit`, standing face down without touching
  PAM via `fingerprint enable --fingerprint-only`, the bounded scan
  windows and cancel paths per surface, rate-limit cooldowns, and the
  uninstall teardown order. Linked from the README docs table and the
  SETUP undo section.

### Fixed

- **irlume can now be installed on rpm-ostree systems.** The Fedora
  `%post` scriptlet wrote the reconcile-timer marker with `: >
  /var/lib/irlume/.reconcile-timer-armed`; rpm-ostree runs scriptlets in
  a sandbox with `/var` read-only, and a redirection failure on the
  POSIX special builtin `:` aborts the whole scriptlet, aborting the
  entire `rpm-ostree install` transaction. The marker is now written
  with `touch` (a failure `|| :` can actually catch) and the `mkdir` is
  guarded. Verified by layering a rebuilt 0.11.1 carrying this fix on a
  Fedora Silverblue 44 VM: install, boot, daemon, emitter, PAM wiring,
  `login disable`, and `rpm-ostree uninstall` all pass; see
  `docs/research/2026-08-25-item5-cosmic-silverblue.md`. The same
  survey item also verified Pop!_OS 24.04 COSMIC end to end (the
  greeter is auto-detected and wired; password login through the wired
  stack works; disable and removal are clean).

## [0.11.1] - 2026-08-24

### Fixed

- **Non-root camera tools can open the IR-emitter lock again (#542).** The
  daemon's systemd unit deliberately excludes `CAP_CHOWN`, so the lock it
  creates on a clean boot could not be re-grouped to the camera's group;
  the #534 tolerance then returned early, skipping the ACL copy and mode
  set as well, leaving the lock `root:root 0600` with no ACL, unopenable
  by `camera-tune`, user-context `ir-setup`, and the hardware stress
  runner on every host. Two halves fix it: the tolerated mirror failure
  now continues to the ACL and mode steps (which work under the daemon's
  bounding set), and the lock moves to a dedicated setgid
  `/run/lock/irlume` directory (tmpfiles.d, `root:video` 2751) so
  daemon-created locks inherit the camera group at creation. That is the
  only capability-free fix for hosts whose cameras carry no per-user ACL. When
  the group still cannot be corrected (a camera group no tmpfiles override
  covers), the mirror now strips every group-class grant from the lock
  instead of granting the wrong group, so the lock never opens to callers
  the camera itself would refuse. Authentication was never affected
  (fail-closed direction); upgrading from an older version and back again
  during one boot mixes lock paths for the transition window, disclosed
  here.

- **An unexaminable emitter journal no longer reports a phantom pending
  change.** With non-root tools reaching the journal read for the first
  time (they used to stop at the lock), a permission failure reading the
  root-owned store was reported as "an emitter control ... was left
  changed ... and has not been put back", asserting a record that was
  never observed. The store-read failure now reports "could not check"
  (same fail-closed refusal, honest wording), matching the lock-side
  #210 contract.

## [0.11.0] - 2026-08-23

### Security

- **SecureDark stage 1 (ADR-0016): the pure-dark (IR-only) path hardens.**
  The dark path now requires the scene to actually be dark: an RGB frame
  reading conclusively lit (>= the established 100.0 scene-brightness
  boundary) refuses IR-only authentication, closing the lit-room routing
  hole where a presentation crafted to reflect 850nm while absorbing
  visible light could choose the lowest-evidence path on purpose. The
  pure-dark match threshold rises 0.55 → 0.60 (CBSR NIR: FAR 1.3e-3 →
  2.7e-4 for +1.3% FRR), ending the inversion where the dim-light
  fallback (which verifies an RGB face first) demanded a stricter bar
  than pure darkness. Per-user IR calibration, FLIR PAD, IR physics, and
  the per-user center/edge floor are unchanged. **Stage 2 (2026-08-23):**
  the live dark session ran (30 true-dark auths, minihost NexiGo; genuine
  best-cosine min 0.884, FLIR p_fake <= 0.005) and the pre-written decision
  rule passed with 10x margin, so `IR_DARK_MATCH_THRESHOLD` rises
  0.60 → 0.635 (CBSR deployment-shaped OR-arm FAR 1.24e-4 / FRR 0.68%;
  Tufts calibrated ~4.9e-5). The session also MEASURED the disclosed
  residuals: the ASUS Shinetech module's firmware auto-engages its privacy
  shutter while streaming in darkness (dark auth is firmware-impossible on
  that host, failing closed), and an occluded RGB lens in a lit room reads
  ~18 and routes to the dark path (no in-stream discriminator exists; the
  occlusion attacker still faces the 0.635-effective IR identity bar, FLIR
  (whose lit-room-via-IR margin thins to p_fake 0.80), and the per-user
  floor). Multi-frame consistency stays gated on the next session's
  in-burst pair-cosine measurement.

### Removed

- **Third-party / bring-your-own model support (ADR-0015).** The opt-in model
  catalog, the `irlume models enable/disable/add` flow, third-party PAD /
  recognizer / rescue-detector engine wiring, the TUI's third-party
  Settings section, and the `third_party_*` Health fields are gone: irlume
  ships and supports exactly the models-v1 set it was validated with.
  Legacy `settings.conf` selections are ignored with a startup notice
  (an enrollment made under an external recognizer stays quarantined by its
  embedding-space tag; re-enroll to restore face auth, password fallback
  applies until then). `profiles forget-model` still accepts `shipped` and
  literal `embed:<64-hex>` spaces for cleaning legacy scans; the machine
  API's `models.list` keeps its contract-1 shape with every stage closed.

### Added

- **Two PAD models ship default-on (ADR-0013).** The Adedev-W ViT RGB
  liveness classifier (`liveness_vit.onnx`, MIT) and the DAMO FLIR IR
  liveness classifier (`flir.onnx`, MIT) install with every package, verify
  against `models/SHA256SUMS` at startup, and run DENY-ONLY at their
  measured operating points: ViT m96 crop, 0.55, 5-frame-median vote per
  authentication (catches the print/banner species at 100% across two
  qualification sessions, 0/180 genuine false-fires; does NOT stop a phone
  at login distance (disclosed in the startup line; IR covers that
  species); FLIR 0.9 on lit IR frames. Kill switches: `IRLUME_PAD_VIT=0` /
  `pad_vit=0` and `IRLUME_PAD_IR=0` / `pad_ir=0`. The opt-in catalog keeps
  both provenance records; `flir` selections in existing settings.conf keep
  working.

### Changed

- **Diagnostics finds AND fixes.** Rows can open the exact fixing flow
  in-TUI (`Fix::Goto`): no-face-enrolled and template-key-missing start
  enrollment, a missing recovery passphrase opens its prompt, a new
  keyring-not-armed check opens the arm flow, and the daemon-down row
  runs the sudo fix it used to merely describe. Diagnosis rows are
  click-to-select then click-to-fix; the IR-test and Support lines and
  every footer chip are click targets; the diagnosis box breathes with
  proper spacing.

- Eye-based user challenges are retired. Gesture-gated requests now use only
  repeated head nodding to approve and a head shake to decline. Existing
  per-service defaults are unchanged; passive PAD remains mandatory.

- **Capture-path latency and pairing (ADR-0014, PR #518).** The rate-gate
  startup flush is role-aware (IR 10 dequeues, RGB 0; was 30/30) from fleet
  measurement: lit authentication on sequential-schedule dual hosts drops
  from ~10.4 s to ~7.0 s. The cross-spectrum pairing budget is
  schedule-aware: concurrent captures keep the 3 s ceiling, sequential
  one-shot captures (and concurrent attempts that degraded to their
  sequential retry) pair within 8 s, ending the structural discard of paired
  RGB at the ~3.05 s machinery gap (this also un-breaks `irlume identify`
  and makes the ViT RGB PAD reachable on those hosts). Pairs admitted only
  under the sequential budget defer the lit path's RGB-primary and fusion
  grants to the IR-identity arms (IR fallback / calibrated centroid, which
  carry identity thresholds): the machinery gap is a physical swap window
  and the IR-side gates prove liveness, not identity. The delivered-rate
  tolerance widens 98%→97% (1.2% margin below
  the worst fleet IR node; fractional-rate deliveries still fail closed),
  grace-window retries and the sequential fallback are bounded by
  remaining-time vs costliest-attempt, and a read-only MSXU probe
  (`irlume-camera` examples) reports Microsoft face-auth XU capabilities
  without writing camera controls.

- Legacy `consent_gesture=closure` and `require_eyes_open=true` fail closed with
  migration instructions for one release. Contract-1 eye fields remain present
  and frozen at `false`.

### Added

- **Camera discovery and opens now cross one process-owned backend boundary.**
  The initial backend remains the existing direct V4L2/UVC implementation, so
  probing, pairing, negotiation, privacy, emitter, and capture behavior remain
  unchanged. A v1 evidence schema now fails closed on unknown versions and
  fields (#452).

- **The camera supervisor now owns process-scoped lifecycle identity.**
  Distinct CSPRNG physical-camera identifiers and a transactional inventory keep
  generations monotonic while continuity is proven; removal retires an incarnation
  permanently, and rediscovery starts a fresh identifier at generation one. Stale,
  forged, foreign-instance, duplicate, exhausted, and poisoned states fail closed.
  Capture and hardware-control behavior remain unchanged (#455).

- **Linux camera lifecycle changes now invalidate stale inventory tokens.**
  A monitor-before-scan libudev adapter coalesces UVC and USB-parent events, detects
  monitor socket errors, and rebuilds one authoritative sysfs snapshot without opening video
  nodes. Monitor loss, overflow, unstable scans, and continuity loss retire stale
  references before replacements become visible; capture and hardware-control behavior
  remain unchanged (#456).

- **Camera operations now share one descriptor-bound cooperative lease.**
  Authentication and enrollment acquire RGB+IR atomically by physical camera identity;
  diagnostics, preview, setup, raw controls, and legacy single-node opens use the same
  authority. Lifecycle invalidation makes held permits stale before the next dequeue or
  control, explicit operation scopes cross only opted-in worker threads, and drop/panic
 paths release leases without path-only identity fallbacks (#461).

### Fixed

- **Clean installs keep IR face authentication (P0).** The packaged daemon
  creates the emitter lock root-owned, then the #487 access-mirror rework
  hard-failed the group correction under the unit's deliberately
  CAP_CHOWN-less bounding set, so IR auth was dead on every clean install
  (existing hosts only worked via leftover dev-run locks, which /run
  clears at reboot). A lock owned by the process with no world bits is
  strictly tighter than the mirror target and now proceeds; a
  world-accessible uncorrectable lock still refuses.

- **AppArmor profile gaps (enforce-mode installs):** the deferred
  template-key loader's flocks and camera classification's media-graph
  reads were both denied under enforcement. The first broke every
  enrollment read, the second silently regressed the no-open
  classification to the privacy-LED open probe. Both rules added; a
  complain-mode audit across the full exercise battery confirmed no
  other denial class remains.

- **TUI could not be exited discoverably:** `q` was documented only in the
  `?` overlay and bare `Esc` exited the whole app without confirmation.
  Every screen's header now carries a clickable `✕ Exit (q)` chip; Esc
  returns to Overview instead of quitting (it remains the escape hatch
  during a stalled camera probe); the Cameras sudo action confirms
  before running.

- **`[s] Create Support Report` appeared broken:** the report ran silently
  during the terminal suspend, showing a blank screen. The outcome now
  prints with the absolute path on the suspended terminal (failure
  included), and the file lands findably in the TUI's working directory.

- **`sudo irlume` no longer writes user state into the invoking user's
  HOME** (a root-owned `~/.local/share/irlume/<user>.json` survived
  until now); privileged processes resolve to the system state dir
  whenever $HOME is foreign.

- **Uninstall leaves nothing behind:** the stale `/run/irlume.sock`, the
  kernel-loaded AppArmor profile, `systemctl enable`'s unit copies in
  `/etc/systemd/system/` (with a still-enabled timer), and per-user
  `~/.local/share/irlume` state are all swept.

- **install.sh:** verified channel fallbacks (Copr/PPA outage →
  checksum+signature-verified release packages, upgrade-only: no
  downgrades or lane flip-flop; `IRLUME_UPDATE=1` updates an installed
  system from the release lane when the distro lane is down;
  `IRLUME_RELEASE_PKG=1` opts Arch into the release package), plus
  audit fixes: the PPA purge no longer defeats the no-downgrade guard,
  asset matching is anchored with exactly-one-match, and the RPM path
  uses `dnf install` (upgrade cannot fresh-install). Tampered sums,
  stripped signatures, and reruns are container-verified fail-closed.

- **The universal .deb container build** installs `libudev-dev` and
  accepts docker as a podman fallback.

- **`irlume diag` reports the keyring and face-template seals separately.** A
  healthy keyring credential envelope can no longer hide a missing, unreadable,
  or PCR-drifted template-key envelope behind one generic seal status; each row
  now names the secret it protects and gives its own recovery action (#472).

- **CUDA and OpenVINO feature builds compile against pinned `ort` rc.13 again.**
  The dependency update removed deprecated execution-provider aliases while these
  two optional paths still referenced them. CI now compiles every supported ONNX
  execution provider independently and together so future API drift is caught
  before release (#454).

- **TPM unseal returns the sealed secret instead of mangled bytes.** Policy
  sessions are now salted against the SRK, so ESYS parameter encryption has a
  real session key instead of the empty key of an unsalted, unbound session.
  Enrollment and authentication secrets decrypt correctly on real hardware
  (#486). Thanks to @Magniquick for the fix.

## [0.10.0] - 2026-08-12

### Added

- **Per-service consent gestures, and a head shake that declines.** Each
  gated operation class now has its own `service_gesture.<service>` key in
  `settings.conf` (`sudo`, `su`, `doas`, `polkit-1`, and the special token
  `credential_release`), set from the TUI Settings tab or with
  `sudo irlume credential-release-challenge <service> <on|off|status>`.
  Elevation and polkit prompts require the gesture by default; turning one
  of those off asks for confirmation first. During the gesture window a
  head shake DECLINES the prompt instead of letting it time out; what the
  dialog does next is the desktop agent's call (the KDE agent re-prompts
  and closes after about three declined attempts) (#424).

- **The Repair tab reports the TFLite runtime** the way it reports ONNX:
  from the daemon's Health when it answers, and from a local path probe
  when it does not, with a set-but-missing `IRLUME_TFLITE_LIB` called out
  as its own failure. The mesh has run on this runtime since it became the
  production default, and its absence had no row anywhere.

- **`doctor` reports the capture mode a camera pair uses and why**
  (`capture-mode`), and the emitter's pending per-stream restore records
  (`emitter-stream-pending`) (#100, #429).

- **`status --json` reports a starting daemon as `"starting"`** instead of
  folding the model-loading window into `"unreachable"`.

- **A contention probe example** (`cargo run -p irlume-camera --example
  contention_probe`) measures two-opener behaviour on real hardware (#341).

### Changed

- **Metadata camera nodes classify without being opened.** Scanning used
  to open every `/dev/video*` node to enumerate formats; on kernels before
  6.16 each open powers the camera up (uvcvideo moved power-up into the
  ioctl dispatcher in 6.16), a privacy-LED blink per node per scan. The
  media graph now answers the capture-or-metadata question first, with no
  video-node open: `/dev/media*` opens are documented side-effect free, a
  capture entity owns pads, and the metadata sibling is registered
  padless, so scanning never opens half of a UVC camera's nodes (a
  session still opens the IR metadata node for the illumination log). Capture
  nodes keep the ENUM_FMT probe on purpose: a descriptor-derived format
  route was built and removed in review, because the blob cannot be
  attributed to one of a function's possibly several streaming
  interfaces, a userspace GUID table is a subset whose omissions change
  the answer, and uvcvideo's per-device quirks rewrite the list the node
  actually reports. On-hardware verification of the media-graph facts is
  in `docs/research/2026-08-12-camera-session-measurements.md` (#428).

- **The daemon reads and hashes the 260MB recognizer once per start instead
  of twice.** Startup checksummed it against the release manifest and then
  handed the loader a path, which read and sha256'd the same file again. The
  verified weights now travel to the engine with the digest they were checked
  under, so nothing is read or hashed twice, and the artifact that reaches the
  ONNX session is provably the one the checksum accepted. Measured on a
  Zenbook S 14 over 15 interleaved pairs of exec-to-serving: median 1284 ms
  before against 1044 ms after, 14 of 15 pairs faster; with the model files
  evicted from the page cache first, 1287 ms against 1015 ms over another 15
  pairs. Bytes read before the socket serves fall from 527.8 MB to 267.2 MB,
  which is one recognizer. Resident memory is unchanged, because the buffer is
  released as soon as the session owns its copy (#346).

- **An unmeasured camera pair now captures one stream at a time, and the
  first enrollment measures the real answer.** The old fallback assumed
  concurrent capture, which broke an enrollment outright on a module whose
  firmware refuses a second stream (#308) and dims others without any error;
  a wrong sequential fallback costs 0.7 to 1.3 seconds per capture and
  nothing else. Enrollment on a pair with no stored verdict now runs the
  `camera-tune` contention probe once, before the scans, and persists the
  result only when every requested round completed in both arms and the
  scene was bright enough to trust; anything thinner or dimmer leaves the
  pair unmeasured and says why. The automatic write re-checks under a
  cameras.conf writer lock, so it can only fill an empty verdict; explicit
  `camera-tune` keeps its overwrite semantics. Stored verdicts are
  untouched, in both directions, and keep deciding every capture (#340).

- **Capture-mode verdicts are keyed by the RGB+IR pairing, not the RGB
  camera alone.** Contention belongs to the pairing (the same RGB module
  that starves against its own IR sibling holds 99% of its brightness
  against another camera's IR), so swapping the IR camera now re-measures
  instead of reusing a stale verdict. A verdict stored by an earlier release
  carries only the RGB identity; it keeps deciding while both nodes belong
  to that one physical module and counts as unmeasured for any other
  pairing.

- **Capture errors treat the errno as a search key, not a verdict.** The
  kernel reuses EINVAL, EIO, and ENOSPC across negotiation, bandwidth, and
  descriptor paths, so the messages now say what each errno covers and point
  at the matching kernel log line instead of naming a culprit.

- **The daemon switches a failing concurrent pairing to sequential capture
  by itself.** When concurrent captures keep failing on a pair, the daemon
  records the verdict in `cameras.conf` under
  `capture_mode_origin.<rgb>+<ir>` (`auto-switch <unix-seconds>`) and stops
  asking the hardware for what it cannot do; any explicit `camera-tune`
  write clears the origin record. Captures on the affected pair become
  0.7 to 1.3 s slower and stop failing; `doctor`'s `capture-mode` row says
  which mode is active and why (#100).

- **The production landmark mesh is Google's published
  `face_landmarks_detector.tflite`**, run on a TFLite C runtime the FHS
  packages bundle at `/usr/share/irlume/tflite`, built from a pinned
  tensorflow tag. The ONNX conversion stays as a fallback artifact, and
  NixOS keeps it as production until a packaged runtime exists (#315).

### Fixed

- **The IR metadata queue pairs by stream order, not lowest node number.**
  On single-interface cameras (Logitech Brio: video0 RGB, video1 its
  metadata, video2 IR, video3 its metadata) the IR node was handed the RGB
  stream's metadata queue and classified nothing; measured 0/20 to 20/20
  frames classified on the Brio (#310).

- **An unusable ONNX Runtime is refused at load instead of parking the
  daemon forever** (#304).

- **One table decides what a PAM service name is.** The elevation set
  (`sudo`, `su`, `doas`, `sudo-i`, `su-l`, `runuser`, `runuser-l`) lives in
  `pam_service::classify`, and the surfaces that carried their own shorter
  lists now read it (#362).

- **Four places where an unrecognised or new value chose the permissive
  answer now choose the restrictive one** (#365).

- **The camera pin is published and read as one value**, so the writer and
  the reader can no longer disagree about what is pinned (#374).

- **`irlume login enable` refuses to run when nothing established the
  camera capabilities.** On a packaged install a dead daemon leaves the
  socket-activated `/run/irlume.sock` in place, so the capability query
  times out instead of being refused, and the wiring path read that as "no
  camera" and removed face auth from every greeter and the lock screen
  while reporting success. An enable now requires an established reading;
  a disable never needed one.

- **A face match no longer collides with its own consent watch.** The
  held-session rework passed session references down, so the release
  before the gesture capture dropped references while the sessions kept
  the buffer queue, and the watch's stream open failed with EBUSY against
  the daemon's own process: a successful match became a password prompt.
  The owning sessions are now released where the decision is made,
  verified against the camera by holding, colliding, releasing, and
  reopening (#346 follow-up).

- **The Repair tab's SELinux fix relabels the socket it claims to
  relabel.** Under socket activation a service restart never recreates
  `/run/irlume.sock`, so the old fix reported done while the label stayed
  wrong; `irlume selinux load` now runs the module load, the try-restart,
  and the `restorecon` as one sequence, and no longer prefers an
  `irlume.pp` from the caller's working directory over the packaged one.

- **A starting daemon is no longer reported as dead.** For the seconds
  models take to load, `status` said "NOT reachable" about a socket that
  had just answered and the Repair tab offered a restart that reopened the
  same window; both now say the daemon is starting and to retry, and
  EACCES renders as a permission problem instead of "not reachable".

- **The Settings tab no longer offers the require-eyes-open toggle the
  daemon refuses.** Enabling is declined by design (#386), so the row
  advertised an action whose only outcome was an error modal; the hint now
  appears only for a legacy ON, and three multi-line messages that
  rendered with embedded 20-plus-space runs are formed correctly.

- **The Cameras tab no longer claims "no camera hardware" when the daemon
  has not answered**; unknown renders as unknown, and "none" is reserved
  for a daemon that answered with no devices.

- **`irlume credential-release-challenge <service> status` works.** The
  usage line and three other surfaces taught the per-service status form
  while the parser accepted only `on|off`, so the exact command they
  recommended exited 2.

- **The backlight-compensation tuning no longer outlives the session onto
  other applications' pictures.** RGB sessions write
  `V4L2_CID_BACKLIGHT_COMPENSATION=2` so auto-exposure favors the face over
  a bright window (NexiGo N930W: face mean 49→124; ASUS FHD: center mean
  138.5→150.6), but control values persist across open and close by the
  V4L2 specification, and the old fire-and-forget write was measured still
  applied on a laptop hours after the session that wrote it, with the
  driver default being 0. A session now reads the control first, writes
  only when it holds something else, remembers what the write displaced,
  and puts that value back through a guard armed before the stream opens,
  so a failed open restores too. The emitter guard's rules apply: a
  control already holding the wanted value is another writer's state and
  is never adopted; the write is confirmed by read-back (drivers may
  clamp a set to the nearest valid value, and an unconfirmed write is
  undone on the spot); and the restore fires only while the control still
  reads as irlume's value at the restore's own read, V4L2 offering no
  compare-and-set to close the race beyond that. Both directions
  validated on hardware in the 2026-08-12 session measurements
  (`docs/research/2026-08-12-camera-session-measurements.md`)
  (#426).

- **An emitter control that healed by power-cycle no longer stays blocked
  forever, and the advice now says what actually clears one.** When the
  restore-attempt budget for a leftover emitter control ran out, the refusal
  fired before any read, so a control that a full power-off had already
  returned to its recorded original could never retire its record: the one
  recovery the situation calls for led to an emitter that never lit again.
  The spent arm now runs the read-only half of the recovery pass (never a
  write; the budget still gates every write forever) and retires a record
  whose control reads back at the recorded original. The out-of-attempts
  message and both doctor checks now say the recovery out loud: shut the
  machine down fully, since a reboot does not cut the camera's power.
  `doctor` also gains `emitter-stream-pending`, a read-only view of the
  per-stream emitter store, which could refuse new stream writes with no
  surface anywhere saying why the emitter stayed dark (#429).

- **A capture now verifies the device still holds the negotiated format once
  it claims the buffers.** The V4L2 format is per-device state gated only on
  buffer ownership, and ownership begins at REQBUFS, so between irlume's
  open-time S_FMT and a session's buffer claim another application could
  retarget the device and the capture would decode frames against stale
  assumptions. Every stream open (sessions, their recovery paths, the
  frozen-stream restarts, probes and emitter setup) now reads G_FMT back
  after claiming the queue, at which point the format can no longer move,
  and refuses when ANY negotiated field changed, naming it and, when
  visible, who holds the camera. Every field matters, not just geometry:
  quantization names the clipping ceiling the exposure refusal reads, and a
  changed stride decodes rows at the wrong offsets. Source audit:
  `docs/research/2026-08-12-camera-handling-audit.md`, Q3 (#427).

- **Media-controller video nodes no longer classify as cameras.** On Intel
  IPU6/IPU7 laptops the `isys` driver registers up to eight capture nodes per
  CSI-2 port that all enumerate YUYV from a static table regardless of the
  attached sensor, so every one of them classified as an RGB camera: scans
  reported a fleet of phantom cameras and an authentication that selected one
  failed at STREAMON. Classification now reads `VIDIOC_QUERYCAP` first and
  refuses nodes whose `device_caps` carry `V4L2_CAP_IO_MC` (the uAPI defines
  such nodes as MC-centric, where the format list describes the platform's
  image pipeline, not a camera) or that capture only through the multi-planar
  API (`ipu3-cio2`, `qcom-camss`, previously ignored by accident of the probe
  shape). `doctor` names these nodes and the stack behind them instead of
  listing them as cameras or omitting them. Source audit with the per-driver
  capability words: `docs/research/2026-08-12-camera-handling-audit.md`
  (#425).

- **The IR eye-glint cue recorded the sensor's ceiling as the strongest possible
  reading.** `eye_glint` returned the window maximum with no notion of a
  ceiling, so a peak that railed at the negotiated format's white level was
  stored as a measurement rather than as a reading that established nothing. A
  clipped sample says the true value was AT LEAST the ceiling and never what it
  was, and a maximum is exactly the statistic that destroys.

  Measured in the corpora already committed here. In
  `docs/pad-results/2026-08-04-occluder-gate.jsonl` all 8 records that recorded
  a glint are railed at exactly 255, and no record has `glint_present` with an
  unpegged peak, so "glint present" and "the peak railed" named the same set;
  the highest genuine reading in that file is 126, far under `GLINT_MIN` (180).
  In `docs/pad-results/2026-08-02-center-edge-corpus.jsonl` 16 of 104 are railed
  while 20 records carry a genuine sub-ceiling glint, so a real population does
  exist and marking the railed ones absent separates it rather than erasing it.
  This is the shape #222 named after measuring all three supported modules.

  #237's exposure gate mostly cannot catch it, because a specular blob inside a
  17x17 eye window is a rounding error against a whole face region. Of the 24
  railed records across both corpora, 22 clip 0.42% to 7.70% of the face, under
  `IR_SATURATED_FRAC_MAX` (0.10), and are judged normally. The other two are
  `live_close` captures clipping 30.5% and 54.7%, which that gate already
  refuses as `Uncertain` for whole-face blowout: a different failure from the
  one #222 names, and the reason this is a distinct defect rather than a
  duplicate. `Signals::ir_eye_glint` is now `Option<f32>`, `None` for a railed peak,
  a missing IR face, or the RGB-only path; the corpus writes `ir_glint: null`
  and a new `cues.glint_readable` separates "read and dim" from "not readable".
  No threshold moved: `GLINT_MIN` stays 180, and the ceiling comes from
  `clipping_white_level`, which was already plumbed to both call sites. A format
  that cannot name its ceiling (Grey16, NV12, YUYV) passes the peak through
  unchanged, matching the choice `eye_glint_of` and `both_eyes_open` make; on
  the authentication path that arm is unreachable, because #358's exposure
  refusal rejects a format naming no ceiling before any cue below it runs. It
  stays live for the PAD corpus tool and the dev probe.

  No authentication verdict changes: the cue reaches the PAD corpus and a dev
  probe print, and nothing else. Records written BEFORE this change keep the old
  semantics, so any future re-derivation of `GLINT_MIN` must treat the existing
  corpora as railed-contaminated.

### Security

- **The credential-release gesture default changed from ON to OFF.** Up to
  0.9.0, `credential_release_challenge` documented itself as fail-secure:
  an absent key, an empty value, or an unreadable file all left the gate
  ON, and releasing the TPM-sealed login-keyring password required the
  deliberate gesture. The default is now OFF: a greeter cold login and a
  logout release the keyring on the face match alone, on the reasoning
  that the gesture proves intent rather than being the anti-print layer.
  An operator who relied on the documented fail-secure default must now
  opt back in with `sudo irlume credential-release-challenge on` or the
  per-service key `service_gesture.credential_release=1`; nothing in the
  upgrade restores the old behaviour (#424).

- **The require-eyes-open gate granted with the eyes closed, behind glasses.**
  `both_eyes_open` took the maximum grey level in a window around each eye
  landmark and compared it against a fixed 200, with no notion of the sensor's
  ceiling. Its sibling `eye_glint_of` was made ceiling-aware for #222 and its
  doc already records why: the measurements committed here pin the eye peak at
  255 in all 30 frames with glasses on, where the window reads the lens specular
  rather than the cornea. This gate sampled the same statistic and never got the
  same treatment.

  Demonstrated on hardware 2026-08-08 on the ASUS FHD IR module, one variable at
  a time. Bare-eyed with the eyes OPEN it denied 5 of 5. With glasses on and the
  eyes CLOSED it granted 3 of 3. Eye-window peaks read 170 to 226 bare-eyed, 0 of
  10 railed, against 255 with glasses, 10 of 10 railed. The gate whose only
  purpose is refusing a sleeping or unconscious user was admitting exactly that
  case (#386).

  A railed eye window now establishes nothing, and since this gate is deny-only
  and answers a bool, nothing collapses to `false`. The call also moves to the
  RAW frame and the negotiated ceiling, the pair its two siblings already take:
  ambient subtraction moves a railed 255 to 254, so on a subtracted frame the
  refusal would never fire. A format that names no ceiling passes the peak
  through unchanged; on the authentication path #358's exposure refusal
  rejects such formats before this gate runs.

  This DENIES more than before, for profiles that opted in; the gate defaults
  off. The other half of #386 is not fixed here. A peak of 170 to 226 still fails
  a threshold of 200, so bare-eyed users are still denied, and no replacement
  threshold can be certified from what the repository holds:
  `ClosureCalibration` records the same subject's median open EAR at 0.109 under
  an ambient of 22-42 and 0.166 under an ambient of 1, a 52% shift, and states
  that no single calibration spans both sessions. A global constant on any of
  these statistics reproduces this defect in the other direction. That half stays
  open and wants the per-user `calibrate-closure` route.

- **The IR exposure gate was off, not lenient, on every IR camera that is not
  8-bit grey.** `exposure_refusal` read "could not measure" as "clean", so on a
  node negotiating `Y16`/`Y10`/`Y12`/`NV12`/`YUYV` the #237 gate never ran and
  every liveness cue below it judged a frame nobody had checked.
  `clipping_white_level` answers `None` for those formats, and `is_none_or`
  turned that into a pass. The gate now states its own precondition,
  `Signals::ir_ceiling_known`, defaulting to false, and a format that names no
  ceiling is refused rather than passed: a gate that could not run is not a
  gate that passed.

  The refusal is not presence-retryable on either evaluator. It is a property
  of the camera, identical on every frame, so retrying would spend the whole
  grace window reaching the same answer while advising something that cannot
  help; the message deliberately does not say "move back".

  Blast radius, measured: `IR_CANDIDATES` tries `GREY`/`Y8`/`Y800` first, so any
  module offering 8-bit grey is untouched. Every IR camera in the project's
  record negotiates GREY, including both user-reported ones, and no camera
  without a grey path has ever been reported. Such a camera can no longer
  enroll or authenticate, and `docs/PLATFORMS.md` now says so instead of
  listing it as untested.

- **One socket request reached the keyring with an unscreened username.**
  The daemon screens the account name in every request against path
  traversal before it builds a `<user>.json` path, but the guard read a
  hand-maintained list of the user-bearing variants that omitted
  `ReleaseTokenForDisarm` and ended in a catch-all, so neither the compiler
  nor the test written to enforce that list could see the omission. The
  release still required root or the account owner plus the account's login
  password, so this was the loss of a defence-in-depth layer rather than a
  way in. Privilege, account, and enrollment effect are now declared once
  per request in a table with no wildcard arm: a new request does not
  compile until its security posture is declared, and the traversal screen
  and the authorization check both read that one declaration (#344).

- **The startup path screened no username at all.** While the daemon loads
  its models it answers a keyring release itself, so a fingerprint login
  after a reboot unlocks the keyring instead of meeting a password prompt.
  That path ran neither check, so the same interpolated envelope path was
  reachable there with any name a root caller sent. It now passes the same
  gate as every other request before its handler runs, and the handler keeps
  its own root check as well (#349).

- **A refused request could still evict another account's cached enrollment
  summary.** The daemon dropped the cached summary before deciding whether
  the peer was allowed to change that enrollment, so any local account could
  make root's next `irlume list` reload from storage, TPM work included, by
  sending a deletion it was never permitted to perform. The cache is now
  dropped after the authorization decision and still before the mutation
  runs, so a concurrent read misses rather than reading something stale
  (#349).

### Upgrading from 0.9.0

- **Elevation prompts now expect a nod.** `sudo`, `su`, `doas` (and their
  `-i`/`-l`/`runuser` variants) demand the consent gesture by default. Turn
  one off with `sudo irlume credential-release-challenge sudo off` (it asks
  for confirmation).

- **The keyring-release gesture default flipped from ON to OFF.** A greeter
  cold login and a logout now release the TPM-sealed keyring password on the
  face match alone. Opt back in with
  `sudo irlume credential-release-challenge credential_release on`.

- **Anyone who enabled require-eyes-open should run
  `irlume profiles eyes-open off`.** Enabling is refused now (#386), but an
  existing `true` is still enforced by a gate measured to deny nearly every
  genuine frame.

- **`irlume profiles challenge on|off` is gone** with the retired blink gate
  (ADR-0002); a script calling it exits 2.

- **Check `grep consent_gesture /etc/irlume/settings.conf`.** A misspelled
  value now disables every gesture (loudly) instead of accepting either, and
  an unrecognized truthy spelling of `credential_release_challenge` (for
  example `enabled`) now reads as OFF where 0.9.0 read it as ON.

- **Machine-API consumers: re-pull the schema from the package.**
  `require_challenge` in `profiles.list` is frozen at `false` for contract 1
  and leaves with contract 2.

- **Close any running `irlume tui` before upgrading.** A 0.9.0 TUI cannot
  parse the new daemon's Enrollment reply (its `require_challenge` field had
  no serde default at 0.9.0) until it is restarted.

- **`/etc/irlume` is enforced to mode 0755 on every daemon start** by
  `ConfigurationDirectory=`; a directory tightened to 0700 is reset. The
  files inside stay 0600.

- The polkit PAM stanza migrates to the head-shake-capable `abort=die`
  control automatically: the packaging scriptlets run
  `irlume login reconcile`, which now treats the old `sufficient` shape as a
  regression and rewires it.

## [0.9.0] - 2026-08-05

### Security

- **A sandboxed run could delete live template keys, and it did.** The
  `IRLUME_STATE_DIR` override that the model tooling and the project's own
  testing procedure set moved the profile store, but the template-key,
  recovery-envelope, and keyring-seal directories were built from the bare
  path constant and ignored it. A sandboxed root command therefore reached
  through into `/var/lib/irlume`: on 2026-08-05 a sandboxed
  `profiles forget-model` emptied the real `template-keys/` and `recovery/`
  on a test machine, leaving an encrypted enrollment whose key existed
  nowhere, which no recovery path can open. All three directories now resolve
  through the override-aware accessor, and a test walks every crate to fail
  the build if a new state path is built from the constant again.

- **`recovery setup` accepted an empty passphrase when stdin was a pipe.**
  The 12-character floor and the confirmation prompt were both inside the
  interactive branch, so `irlume recovery setup </dev/null` wrapped the
  template key under an empty passphrase and reported success. That
  passphrase is the only barrier on the recovery envelope against someone
  holding the disk. The floor now applies to both paths; only the
  confirmation, which needs a second read, remains terminal-only.

### Added

- **A profile can hold templates for more than one recognizer, and the
  tooling manages that state.** Every scan records the model that produced
  it, the scan limit counts per recognizer rather than per profile, and
  `irlume profiles add-scan --profile P --scans N` captures a second model's
  templates in one session, refusing a short capture before anything is
  written. `profiles list` prints the per-recognizer breakdown when it says
  something the total does not, and names the add-scan command when none of
  a profile's scans belong to the loaded recognizer. `irlume profiles
  forget-model <model>` removes one recognizer's scans, and the calibrations
  fitted from them, from every profile of a user: the deliberate counterpart
  to `models disable`, which deletes weights and keeps templates so
  re-enabling needs no re-enrollment. A profile left with no scans is
  deleted with them. The machine API gains a per-profile `recognizers`
  array. Closes #288.

- **The recognition stage opens to a measured third-party model, starting
  with buffalo_l.** `sudo irlume models add buffalo <path>` installs
  InsightFace's `w600k_r50.onnx`, which irlume does not fetch because
  obtaining it is the user's licensing decision; the file is verified
  against the sha256 irlume measured and anything else is refused. Enabling
  it REPLACES the shipped recognizer for RGB matching at its measured 0.55
  threshold; IR matching, fusion, and dark login turn off because they are
  unmeasured for this model, and existing profiles need scans for it before
  it can match. An invalid selection in `settings.conf` stops the daemon
  from starting rather than silently substituting the shipped model, and
  PAM treats the unavailable daemon as password fallback. The measured
  basis is committed: LFW EER 3.9% against the shipped 4.2% through
  irlume's own pipeline, demographic spread 3.9x against 6.1x at the
  enabled threshold, live genuine floors on two cameras
  (docs/recognition-results/2026-08-05-buffalo-l.md).

- **Every catalog entry names its pipeline stage, and doctor reports each
  stage.** Only the PAD and recognition stages accept third-party entries;
  detection and landmarks refuse them at the models commands, the
  installer, and the daemon's settings wiring, because their failure modes
  are not equally safe. `irlume doctor` gains a pipeline-stages section and
  `irlume models list --json` is a new machine-API capability
  (`models-list-json`) reporting each stage's candidate model, tier, and
  weight state. `models disable [name]` clears exactly the selected entry.
  docs/THIRD-PARTY-MODELS.md documents what irlume measured, the threshold
  it measured, and why a publisher's default is never used.

- **A native TFLite runtime, bundled on every FHS lane, behind a stage
  gate that stays closed.** irlume builds `libtensorflowlite_c.so` from
  the pinned tensorflow v2.19.0 commit (Google publishes no prebuilt Linux
  C-API artifact at stable URLs), publishes it with signed checksums, and
  all four packaged lanes install it at `/usr/share/irlume/tflite/`, the
  first path the daemon's resolver probes; `IRLUME_TFLITE_LIB` overrides,
  absence is a recoverable answer, and Nix does not bundle it (a flake user
  sets the variable). On it runs a full-range BlazeFace decoder,
  parity-gated against the official runtime (mean IoU 0.9354 over 320
  frames) with an operating point of 0.55 measured through irlume's own
  pipeline, where an empty room on near-black IR reaches 0.5293, refuting
  the publisher's 0.5 floor. The detection stage does NOT open: the rescue
  slot is grant-capable and the end-to-end false-grant corpus does not
  exist yet, so the wiring lands dormant and the daemon and TUI report the
  loaded detector.

- **Setup offers the anti-spoof model as a recommended numbered step.**
  Default yes on a terminal, with the license and provenance on screen; a
  non-TTY run declines, because an unattended install must not fetch
  third-party weights unseen. The built-in gate accepts the measured print
  attack, so the step names the one command that closes it.

- **Doctor reports the negotiated camera streams against the Windows Hello
  minimums.** IR 340x340 at 15fps, RGB 480x480 at 7.5fps, probed through
  `VIDIOC_TRY_FMT` so doctor changes nothing on the camera; an unreported
  frame rate reads as cannot-say rather than a pass. Closes #223.

- **`calibrate-closure --measure-only` takes EAR readings without
  storing.** N rounds under an operator-supplied `--pose` label, reduced by
  the same median the calibration path stores, for measuring eye-closure
  distributions against one stored calibration. Part of #173.

- **The dark-frame diagnosis gains an inter-frame arm.** A bright frame the
  camera's own metadata flags emitter-lit vouches for the emitter and
  outranks the failed-LED guess; a bright frame flagged dark is what
  ambient light looks like and stays quiet. Part of #264.

### Fixed

- **The AppArmor profile blocked every Tier 2 TPM unseal.** The profile
  granted the two signed-policy artifacts but not
  `/var/lib/systemd/pcrlock.json`, which is the pcrlock tier's policy input,
  so on an AppArmor-enforcing install the keyring stopped opening at login
  and the error text sent the user to re-run `systemd-pcrlock make-policy`,
  which cannot help. Measured on a ThinkPad where 16 denials accumulated
  over two days without a single visible cause. Both attachment variants
  carry the rule and the packaging-parity script fails on a deleted line.

- **The TUI and CLI answered "off" to questions they could not read.** With
  the daemon unreachable the Profiles, Welcome, Repair, and Done screens
  reported "no profiles", "keyring not armed", and "templates plaintext at
  rest" for a machine whose templates are encrypted and enrolled, which
  invites a user to re-enroll over working data; the Recovery tab reported a
  security downgrade that had not happened. Unprivileged `models list`,
  `biopolicy status`, and `status` reported root-only settings as definitely
  off, so a user whose anti-spoof model was enabled read "none enabled".
  An unanswered question now renders as unknown everywhere, distinct from a
  definite no, which is what the machine API already did.

- **`irlume enroll --scans abc` captured at the default count.** The parse
  failure was swallowed and the enrollment proceeded, firing a biometric
  capture the user did not ask for. The rule was already written into
  `profiles add-scan`, which exits 2 on the same input; both now share one
  parser so they cannot drift apart again.

- **The CLI and TUI opened camera nodes behind the daemon's back.**
  Classifying a video node means opening it, so any of these racing the daemon
  is EBUSY on a strict UVC module, which fails the user's enrollment with
  nothing in the logs naming the cause. `irlume status` and `status --json`
  each opened /dev/video0 through video3 with the daemon running, and `setup`
  probed in its preflight and then enrolled seconds later on the nodes it had
  just touched. All of them now ask the daemon, which already holds the nodes
  and reports the pair it picked; the local probe survives only as the
  daemon-silent fallback, where nothing else holds the cameras. Measured with
  strace, four opens to zero. A source-property test pins the rule, and the two
  probes that remain deliberate (doctor inspecting hardware, the dev engine
  resolving the node it is about to open) carry the reason at the call site.

- **A scan budget the daemon did not report read as zero.** `room` defaulted
  to 0, which is what a genuinely full profile also reports, so a 0.9.0 client
  against a still-running 0.8.1 daemon offered no continuation scans: the user
  asked for ten and got the one merged scan with nothing saying why. That is
  the window every upgrade passes through, between the package swap and the
  daemon restart. The field is optional now, and unknown means ask for what
  the user requested and let the daemon refuse what it will.

- **Per-recognizer counts a daemon never sent were reported as none.**
  `profiles list --json` emitted `"recognizers": []` beside ten scans against
  a pre-0.9.0 daemon, which claims no recognizer can match this profile and
  would send a consumer to prompt for re-enrollment. The key is omitted when
  the answer is unknown; a profile that genuinely has no scans still reports
  an empty list.

- **The TUI chrome claimed state its own body had not established.** An
  enrolled user was told "New here? Press [e] to scan your face", an armed
  keyring was told to arm, a set recovery passphrase was told to set one, and
  the Done footer offered to wire a login that was already wired, where the
  key fires a real `sudo irlume login enable --apply`. The Profiles tips
  truncated mid-sentence at every terminal width, the Settings biopolicy row
  disagreed with the Done screen about the same root-only setting, and the
  `?` overlay was missing four keys it claims to list in full.

- **`irlume deps` told users to install onnxruntime on machines that have
  it.** Its path list had neither location the irlume packages use, and the
  packages hand `ORT_DYLIB_PATH` to the daemon through a unit drop-in that a
  bare CLI run never sees, so with irlumed stopped it reported the runtime
  missing. That is exactly when someone runs `deps`. The list now lives in one
  place that the vision crate shares.

- **`camera-tune --rounds` with a non-numeric value fired the IR emitter for
  a minute at the default count** instead of refusing, the same silent
  substitution `enroll --scans` had. Three usage errors also answered exit 1
  where every sibling answers 2 (`logs`, `selinux`, and bare `suncal`).

- **Packit could not build an SRPM, so tagging 0.9.0 would have produced no
  Copr package at all.** Publishing the TFLite runtime as a GitHub release
  added the tag `tflite-runtime-v2.19.0`, and Packit derives the version from
  the newest tag: "Unable to extract version from tflite-runtime-v2.19.0 using
  v{version}". Both rpm-build checks had been red on every PR since, read as
  background noise; the same code path runs on the release trigger, where
  Packit failures are silent. `.packit.yaml` now filters to release tags.

- **The AppArmor profiles are checked by CI, and stop asking for ptrace.**
  Nothing validated them before, and they are the only confinement on the
  Debian/Ubuntu lane: a profile that fails to parse does not confine. The
  camera-consumer scan's `sys_ptrace` request is now explicitly denied rather
  than left to log about 30 audit refusals per boot; granting it would let
  irlumed inspect any process on the machine, which is more than a diagnostic
  message is worth, and the scan already degrades and proceeds.

- **The TUI opened camera nodes behind the daemon's back.** Classifying a
  video node means opening it, and the TUI did that on every background
  refresh, including while the daemon was streaming the same nodes for an
  enrollment. Most UVC modules permit the second open and the collision is
  invisible; a module that answers EBUSY fails the enrollment, with nothing
  in the logs naming the cause. While the daemon runs it is now the only
  authority on cameras and answers over the socket. Measured with strace:
  1144 opens of `/dev/video*` in 16 seconds before, zero after. Closes #187.

- **Templates carry the recognizer that produced them, and every comparison
  filters by it.** Cosine similarity means nothing across embedding spaces:
  before the tag, changing the model compared fresh probes against vectors
  from a different space, free to land either side of the threshold as a
  silent grant or denial. Scans written before this release match only the
  shipped recognizer.

- **Calibrations are keyed by recognizer.** One slot per profile meant
  adding scans under model B replaced model A's calibration, and switching
  back applied B's numbers to A's templates. The on-disk shape is additive
  in both directions, so an enrollment written before this change keeps its
  calibration and an older irlume still finds the shipped model's value.

- **Dark login was unreachable.** The 0.8.0 exposure short-circuit (#238)
  denied every Uncertain verdict, including "no face in RGB" with an IR
  face present, which is the dark IR-only path's entry condition. The
  short-circuit now keys on the structural shape, and nothing is granted on
  the Uncertain that falls through: the dark branch derives its own verdict
  with the same exposure refusal. Six dark-room attempts on hardware
  granted at 0.816 to 0.888 against the 0.600 threshold. Closes #284.

- **Garbage landmark geometry abstains instead of scoring.** A NaN landmark
  saturated to pixel (0,0), so the eyes-open gate answered true from a
  bright frame corner, eye_glint scored 255 from landmarks that do not
  exist, and alignment returned an all-black chip as Ok. Detector output,
  the mesh's input and output, the glint cues, and alignment now refuse
  non-finite or implausible geometry with named reasons; the new gates
  refused none of 196 genuine detected frames in the live bench.

- **The engine derives IR availability from the device selection, not a
  one-shot load-time probe.** The probe could lose /dev enumeration to the
  platform's MAC policy or to the emitter setup holding the node, leaving
  the engine on convenience-tier policy while the daemon logged secure
  tier. `IRLUME_FORCE_NO_IR=1` still outranks the selection. Closes #281.

- **The AppArmor profile grants what the 0.8.x daemon does.** The emitter
  undo-journal lock in /run/lock, /dev directory enumeration, and the
  per-stream flock all postdate the 0.7 soak the profile was written
  against; every start logged refusal warnings. Both attachment variants
  now carry the rules (the /usr/local/bin variant claimed parity and had
  none of them), and the parity script fails on a deleted line. Closes
  #283.

- **A wedged kwallet helper can no longer hold a login.** The helper's
  stdout is read on a non-blocking pipe under the 15-second budget with a
  4096-byte cap, and every kill-then-wait is bounded at 200ms, so neither
  a stuck helper nor a leaked pipe write end blocks the PAM session phase.
  Closes #257.

- **`--fingerprint-only` requires a PAM surface that reaches
  pam_fprintd.** A package can ship a service file nothing invokes, so the
  old existence check could leave face down while every real prompt stayed
  password-only. Recording the method now requires a tracked surface whose
  stack reaches an active `pam_fprintd.so` line, modelling the one
  guaranteed exit (`requisite pam_deny.so`). Closes #234.

- **An all-error concurrent arm is a Sequential verdict.** camera-tune
  required both arms to complete a round, so a camera whose concurrent
  captures only error (the BRIO's EINVAL) reported nothing and the
  strongest evidence the probe can produce was discarded. The verdict
  stands only when a trailing one-at-a-time control proves the camera is
  still answering. The probe half of #192.

- **The consent gesture is judged on the completed take.** The in-loop
  check ran every six poses and never evaluated the finished series, so a
  nod completing in the trailing poses was refused with evidence that
  passes every gate. Hardware replay: nod releases 7 of 8 against the
  prior session's 6 of 8, stills 0 of 5, and zero false accepts over 17
  refused windows. Part of #101.

- **An unresolvable onnxruntime is an error, not a silent hang.** ort's
  load-dynamic failure parks the process in a futex with no output. The
  resolver now probes loadability with its own dlopen and an
  `OrtGetApiBase` check first, reports failures in the loader's own words
  in about 60 milliseconds, and keeps the successful handle for the life
  of the process. Closes #266.

### Changed

- **The relief and occluder record for the print attack is committed, and
  it is why setup now offers the model.** An infrared-absorbing cotton
  occluder moves the print past every committed genuine sample on the
  centre/edge cue, a window collapses the raw relief ratio below the face
  band (the emitter-off differential restores it), and no native cue
  survives both; the opt-in flir cue denies the same presentations at
  p_fake 0.988 to 1.000. The corpora, the `landmark_replay` offline
  instrument, and checkers that fail on an edited figure are in
  docs/pad-results/.

### Upgrading from 0.8.1

Enrollments written by 0.8.1 load unchanged: untagged scans count under the
shipped recognizer, and a calibration written before this release keeps
working. The upgrade was tested both ways with fixtures produced by real
0.8.1 code, including sealed template keys, and with every combination of
0.8.1 and 0.9.0 client and daemon. Three things are worth knowing.

- **Restart the daemon.** Between the package swap and the restart you are
  running a 0.9.0 CLI against an 0.8.1 daemon. Nothing breaks and no data is
  at risk, but that older daemon cannot answer the questions this release
  added, so a few surfaces read as unknown until it comes back. The RPM and
  Debian packages request the restart themselves.

- **A downgrade must be read-only.** 0.8.1 can READ a store written by 0.9.0,
  but if it WRITES one it drops what it does not understand: the per-scan
  recognizer tags and the per-recognizer calibrations. That only matters if
  you have enrolled scans under a third-party recognizer, and only if you go
  back to 0.8.1 and then enroll or edit a profile. Reading with 0.8.1 leaves
  the file untouched.

- **`enforce_biopolicy=TRUE` was never in effect.** Both daemons accept only
  `1`, `true`, `yes`, or `on`, all lowercase, so an uppercase value has always
  been off. 0.8.1's `status` displayed it as ENFORCING anyway; 0.9.0 shows what
  the daemon actually does. If you set it that way, lowercase it.

## [0.8.1] - 2026-08-04

### Security

- **A printed photograph of an enrolled face can pass the built-in liveness
  gate.** On a default installation the cross-spectrum gate is the only
  barrier, and it accepted a flat vinyl print of the enrolled face in 22 of 24
  measured presentations. The falloff cue that is supposed to reject it is a
  brightness ratio on a 2D infrared sensor, and a life-size print held at an
  angle produces the same falloff a face does: measured 1.02 to 1.58 over 70
  varied presentations on 2026-06-30 and 1.02 to 1.51 again on 2026-08-02,
  against 1.26 to 1.49 for the live user. The print's range extends above the
  genuine range, so no floor value accepts the user and rejects the print, and
  the cue cannot be repaired by tuning it. This release fixes the two
  amplifiers below rather than the attack. The mitigation is
  `sudo irlume models enable flir`, which denied the same print at `p_fake`
  0.999 and above. See the advisory for the full measurements and for what to
  do if a photograph of you should not open your machine.

- **A blown infrared frame is refused rather than judged.** A face region at
  the sensor ceiling measures nothing, and irlume was reading cues off it
  anyway. Against the same print, the optional PAD cue's `p_fake` decays with
  clipping: 1.000 at 0.3% of the face clipped, 0.998 at 5.3%, 0.963 at 8.8%,
  0.749 at 24.8% where it falls into its abstain band and says nothing, and
  below 0.13 at 42.7%. Past roughly 13% the print faced only cues it already
  cleared and was declared Live, so clipping silenced the one cue that denies
  it. The gate now refuses above 10% clipped, on both credential-releasing
  evaluators through one shared function, with the verdict Uncertain so a
  login's grace window retries rather than terminating. Clipping is measured
  on the raw gate frame, because ambient subtraction hides it. Closes #237.

- **Burst selection prefers a lit frame that is not clipped.** The brightest
  frame of a warming burst is the most likely to clip, and auto-exposure
  produced that clipping by itself on the first capture after a daemon restart
  at close range, which is how ordinary captures reached the regime above.
  Selection now prefers the brightest camera-flagged-lit frame clipping at
  most 5%, falling back to the least clipped lit frame; the no-metadata and
  unknown-ceiling paths keep the old brightest scan. Hardware A/B on the ASUS
  module: the gate frame clips 0.2 to 2.7% instead of 78.8%, ratios 1.50 to
  1.64 instead of 1.11, and the same print was denied 6 of 6. Closes #221.

- **The sealed envelope no longer holds the user's login password.** Releasing
  it for keyring unlock meant a leaked envelope was a root escalation, which
  is the mode Microsoft names "convenience PIN" and disrecommends. What is
  sealed now depends on the backend, and both leave the password out of it.
  On KDE, the 56-byte PBKDF2 key `ksecretd` opens the wallet with, which the
  wallet is already keyed to, so nothing is re-keyed and a typed password
  still opens it. On GNOME, whose credential is the string PAM hands it and so
  has no derived intermediate, a 32-byte random token that `keyring arm`
  re-keys the login keyring to through gnome-keyring's own control socket. A
  leaked envelope now yields a secret that opens one keyring and nothing else.
  Closes #250.

  Existing armed users are untouched until they re-arm. On GNOME, note that
  after re-arming the password alone no longer opens that keyring, since
  irlume releases the token on every login; `irlume keyring forget` re-keys it
  back. Because a random token cannot be re-derived, the envelope carries a
  second copy wrapped under an Argon2id key from the login password, so a
  broken TPM seal is recoverable. `irlume uninstall` refuses while any user is
  token-armed, rather than deleting the only copy.

### Added

- **The clipped fraction and the seating distance are recorded with the
  liveness cues.** `ir_saturated_frac` and `face_frac` ride in `Signals` and
  the liveness debug lines. The clipped fraction now also gates, as above;
  the distance signal gates nothing, and exists because several cues are
  absolute thresholds on quantities that may move across the framing guide's
  accepted 0.12 to 0.55 band, which #174 asks about before any of them is
  retuned. Both readings are absent rather than zero when they cannot be
  taken, so a corpus never mixes "no clipping" with "not measurable".

### Fixed

- **A fingerprint login after a reboot could meet a keyring prompt.** irlumed
  bound its own socket and was ordered after `multi-user.target` while
  greeters are ordered after `basic.target`: on a ThinkPad X13 the greeter
  authenticated a fingerprint eight seconds before the socket existed. The
  keyring line is optional and swallows failures by design, so the login
  succeeded, nothing was logged, and the prompt arrived later with nothing
  naming why. systemd now owns the socket, the per-boot enrollment sweep runs
  once per embedding space rather than every boot (asking whether a user needs
  a retag costs a TPM unseal, and the TPM serializes, so that work collided
  with the login it delayed), and the three parts are inseparable. Closes #244
  and #249.

- **A keyring unseal no longer costs seconds of login latency.** The pcrlock
  branch digests were derived with one trial TPM session per predicted branch,
  and this runs inside the PAM auth stack where the login waits on it. They
  are now computed in software, which TCG Part 3 defines as hash recurrences
  and which systemd computes the same way. Same-session A/B on a ThinkPad X13,
  swapping only the binary: 10.88s to 2.71s, and the Zenbook 0.36s to 0.20s.
  The memo and startup warm-up that existed to pay for the old cost are
  deleted with it. Closes #246 and #248.

- **A fast login after a reboot could meet a keyring prompt from a retryable
  TPM error.** `TPM2_PolicyPCR` records the TPM's global PCR update counter in
  the policy session, and any process extending any PCR invalidates it,
  whether or not that PCR is one irlume binds. systemd extends PCR 11 at each
  boot phase and PCR 15 when a user session starts, the second fired by the
  very login being served, so logging in promptly raced a measurement the
  login itself caused. The error says nothing about whether the policy is
  satisfiable, and it was treated as fatal. The unseal now retries, bounded by
  count and by time so a slow TPM cannot turn retries into a slow login.
  systemd closed the same gap in systemd/systemd#35657.

- **irlume no longer names itself as the application holding its own camera.**
  The `/proc` scan returned the first process holding the node, and irlume had
  just opened the device itself before `S_FMT` failed with EBUSY, so its own
  pid sorted first and the message read "camera busy, in use by irlumed". The
  scan now skips its own pid, and when nothing else is found it distinguishes
  three outcomes: name the application to close, admit the scan was blind
  without `CAP_SYS_PTRACE` and point at `fuser`, or report an irlume bug.

- **Enrolment no longer opens one camera twice.** The capture loop holds both
  cameras open, because re-opening per frame costs 1115ms of every attempt.
  When a session could not be started, the per-frame fallback re-opened both
  nodes while the held handles were still alive. Modules that permit a second
  open hide this; one that answers EBUSY makes it fatal. The fallback now runs
  after the handles are dropped, and the drop moves them, so a regression is a
  compile error. Both this and the message above are what #187 reported.

- **A status read can no longer make a login wait.** Every request used to
  execute on the single engine worker, so a `ListProfiles` (a TPM unseal of
  the template key, measured at 10.8 seconds on one laptop's TPM) made a
  concurrently arriving authentication wait behind it: a Ping issued during a
  listing measured 10.4 seconds. Read-only status requests now answer on the
  connection's own thread, never entering the worker queue. Mutating requests
  stay serialized on the worker, and the per-request authorization gates moved
  with the code unchanged. Closes #212.

### Changed

- **The centre/edge floor stays at 1.03, and the corpus says why.** An
  84-presentation corpus suggested it could rise to 1.25 and separate a flat
  print from a live face. Every attack presentation in it was held square to
  the camera; the same banner angled reaches 1.51, four of twenty passed the
  proposed floor, and a floor blocking those would reject all 58 genuine
  captures. The corpus now keeps the varied-angle species and a
  `PAD_SELFTEST` line so the next person does not rediscover it, and `suncal`
  formats the constant rather than a hardcoded 1.03 that contradicted its own
  counts. No behaviour change.

- **The absence of the third-party PAD cue is named as a gap, not a default.**
  `doctor`, the daemon banner and SETUP.md reported it neutrally, which reads
  as a choice the user already made. All three now say that the built-in gate
  does not stop a printed face and give the command that closes it. The cue
  stays opt-in because the reason it is not shipped is licensing (ADR-0001),
  not doubt about whether it works.

## [0.8.0] - 2026-08-02

### Fixed

- **The TUI never blocks on the machine.** Every observation (the fprintd and
  busctl chain, PAM file walks, LSM and TPM probes, V4L2 opens, the daemon
  polls, and the profile listing, which is a TPM unseal that measured 10.8
  seconds on one laptop's TPM) now lands as a background snapshot; drawing
  and the Repair checklist read memory only. On the machine that exposed it,
  screen entries went from about eight seconds to under twenty milliseconds,
  first frame in half a second, and the enrolled profile list actually
  appears, which the old 1.5-second poll budget never allowed there. The
  daemon-side costs are tracked separately (#211, #212). The TUI's PAM screen
  now shows the keyring hand-off advisory `login status` prints, and its
  Fingerprint screen shows the per-surface coverage table from `fingerprint
  status`.

- **The fingerprint-enable gate could pass on a comment.** `pam_fprintd_wired`
  matched raw lines, so a stack whose only `pam_fprintd.so` sat in a trailing
  comment counted as wired; libpam tokenizes nothing after the first `#`, so
  no fingerprint prompt exists there. Recording a method on that gate, with
  `--fingerprint-only`, stands face down on a box where no biometric answers
  any prompt: the precise outcome the gate exists to prevent. The scan (and
  `faillock_cohabits` and `fprintd_in_sudo`, which share it) now matches the
  directive part only, using the same shared semantics as the wiring.

- **`fingerprint enable` says which prompts a finger actually answers, instead
  of implying all of them.** The gate before recording the method asked only
  "does an active `pam_fprintd.so` line exist in some live stack". That is the right
  gate (face must not stand down while nothing drives a prompt) but the wrong
  report: on the issue-#155 Ubuntu box the only carrier was `gdm-fingerprint`,
  so the success message promised finger unlock on a machine whose sudo and
  console login had no fingerprint path at all. `enable` (and
  `fingerprint status`) now print per-surface coverage (login screens, lock
  screens, console login, sudo), resolved the way libpam actually evaluates a
  stack: `auth include`/`substack` chains followed transitively, the Debian
  `@include` form included, non-auth includes contributing nothing, and
  include targets opened by name even when dotted (each behaviour pinned by
  experiment against `pam_exec.so`; the authselect templates confirm Fedora's
  `with-fingerprint` lands in `system-auth`, which is why one line covers
  nearly everything there and one line covers almost nothing on the Ubuntu
  layout). The gate itself is unchanged, so the documented Arch flow (add the
  line to `system-local-login`, re-run) still enables, and now states that it
  covered console login and not sudo. When the line reaches none of the
  tracked surfaces, the report says that too. A file using backslash line
  continuations contributes nothing to coverage: libpam joins those lines
  before tokenizing, so a physical line that looks like an auth fingerprint
  line can be the tail of another directive's arguments (verified: the spliced
  line never ran), and under-reporting is the safe direction where
  over-reporting is the defect this exists to fix. Closes #155.

- **The wallet hand-off check was blind to the fingerprint path.** It anchored
  on the face `unseal` line, but the post-auth `keyring` line releases the same
  sealed password. On a fingerprint-only box the greeter carries ONLY that
  line, so a missing or mis-ordered wallet module after a fingerprint login was
  never reported: the wallet stayed locked with nothing naming why. The check
  now anchors on the first credential-releasing line of either mode, and its
  warning names both methods. Verified against the KDE sources while at it:
  Plasma's login greeter authenticates through the single `plasmalogin` stack
  (its PAM backend has no fingerprint service; kscreenlocker's `kde-fingerprint`
  triple is the lock screen only), so the greeter `keyring` line is exactly
  where the KDE cold-boot fingerprint→KWallet chain runs; new tests pin that
  the line lands above `pam_kwallet5.so` on every upstream plasmalogin layout.

- **A stack using backslash line continuations is refused, not corrupted.**
  libpam's line assembler joins a directive ending in `` with the next
  physical line before tokenizing (whitespace after the backslash does not
  defuse it; a backslash ending a comment does not continue; all three pinned
  by experiment against `pam_exec.so`). irlume edits stacks line-by-line, so
  on such a file every matcher reads a different unit than PAM evaluates, and
  inserting a stanza directly after a continued anchor would splice irlume's
  text into the middle of the neighbouring logical line, corrupting the auth
  stack on write. Continuations are now detected up front: the wiring
  transforms decline the whole file (staged, never written, the same contract
  as a missing anchor) and the keyring hand-off advisory stays silent rather
  than judging lines PAM does not see as written. No upstream `plasmalogin` or
  `gdm-password` stack uses continuations, so behaviour on real systems is
  unchanged; a test now pins that assumption too.

- **A module named only in a comment counted as configured.** libpam strips a
  trailing `#` comment before tokenizing a stack line, so `auth required
  pam_unix.so  # was pam_irlume.so` loads no irlume module at all. Every
  matcher compared against the raw line instead, and disagreed with the thing
  it configures. The consequences ran from cosmetic to silent: an invented
  anchor, a keyring consumer that does not exist, and, because
  `content_has_module` gates the whole wiring path, a stack whose comment
  merely mentioned `pam_irlume.so` reported as already wired, so `login
  enable` wrote nothing and said it succeeded. All ten matchers now compare
  against the directive, exactly what PAM tokenizes. The `# irlume-landing`
  and `# irlume-keyring` tags are still matched on the raw line, since being
  comments is the whole point of them.

- **A keyring module that stands down for the service was counted as if it
  worked.** `pam_gnome_keyring.so` takes `only_if=<comma,separated,services>`,
  and for any service outside that list every one of its entry points returns
  `PAM_SUCCESS` immediately: it reads no token, stashes nothing, unlocks
  nothing. The hand-off check matched the module name alone, so such a line
  counted as a working consumer, reporting a wallet that would open when
  nothing would, which is the one thing this check exists to prevent. It also
  suppressed the consumer irlume adds to a fingerprint stack, silently undoing
  that unlock. The list is now evaluated per service, matching whole
  comma-separated items the way gkr-pam's own `evaluate_inlist` does, so
  `only_if=gdm` no longer satisfies `gdm-fingerprint`. `pam_kwallet5.so` has no
  equivalent option, so only the GNOME case narrows.

- **Fingerprint keyring unlock never wired on GNOME, and could not have worked
  if it had.** Two defects in one stack. The wiring anchored on a literal
  `pam_fprintd.so` auth line, but GDM's `gdm-fingerprint.pam` never names the
  module (it delegates to `auth substack fingerprint-auth`), so the anchor
  search found nothing and the whole step became a silent no-op: `login enable`
  reported success and wrote nothing. And had it wired, the stack carries no
  keyring module at all, so the released password would have gone to a stack
  with no consumer. The anchor now recognizes a fingerprint substack or include
  as well as the literal module, and when the stack has no keyring consumer of
  its own the two `pam_gnome_keyring.so` halves it needs are added alongside.
  Those added lines are tagged so unwiring removes exactly ours and never a
  distro-shipped keyring line, and carry PAM's leading `-` so a machine without
  gnome-keyring installed is unaffected. Face login was never involved.

- **A renamed shared PAM stack no longer drops the face block onto the wrong
  line.** The greeter block anchored on a fixed list of stack names
  (`password-auth`, `system-auth`, …) and, failing that, on the first `auth`
  line, a guess that puts the `success=1` jump above whatever module happens to
  come first. GDM's development branch renames its shared stack to
  `gdm-password-auth-substack`, which no name matches; the guess would then have
  anchored above `pam_selinux_permit.so` and landed the jump *before* the
  password substack, which still runs. No released GDM ships that rename, so
  this was latent rather than live, but it would have arrived silently with an
  upgrade. Any `auth … substack …` line is now preferred over the guess,
  whatever the stack is called (a substack is atomic for jump counting, so the
  jump form stays correct), and the first-auth-line guess is kept strictly last.

- **openSUSE greeters anchored face auth on the wrong line, skipping the
  nologin gate.** openSUSE's `plasmalogin` routes the password through
  `auth substack common-auth`, a stack name the wiring did not recognize, so it
  fell back to the first `auth` line and inserted the `success=1` jump above
  `pam_nologin.so`. A face match then jumped over the nologin gate and landed
  *before* `substack common-auth`, which ran anyway: face auth that neither
  honoured nologin nor spared the user the password. The auth and session stack
  names are now kind-aware and include openSUSE's `common-auth` and
  `common-session`, so the jump anchors on the password substack (atomic for
  jump counting, so the jump form stays correct) and `pam_nologin.so` keeps
  running first. A bare `auth include common-auth` is treated as an include
  instead, taking the `sufficient` form a jump cannot skip.

### Added

- **`login status` says when face login releases a password nothing will use.**
  Wiring the greeter and arming the keyring is only half the KWallet path: the
  released password still has to be read by `pam_kwallet5.so` (KDE) or
  `pam_gnome_keyring.so` (GNOME), from an auth line BELOW irlume's, with a
  matching session line to start the wallet daemon. When that module is absent,
  or sits above ours where it runs before the token exists, the face login
  succeeds and the wallet prompts anyway, and every command still reported the
  greeter as `● wired`, so the one symptom the user could see pointed away from
  the cause. `login status` and `login enable --apply` now inspect each wired
  greeter and name which half is missing. Advisory only: it changes no stack and
  fails no command, because an absent wallet module is a packaging choice rather
  than a broken wiring.

- **`camera-tune` is reachable from the TUI.** The Cameras screen gains `[t]`,
  which routes to `sudo irlume camera-tune` like the other privileged
  one-shots, after saying up front that it holds the camera and fires the IR
  emitter for up to a minute and then persists the capture-mode verdict, since
  that materially changes how authentication captures frames afterwards. It
  was the one user-facing operation with no TUI route. Closes #170.

- **Debug-enabled consent watches report the #101 candidate discriminator.**
  `mean_step` (mean absolute pitch change per frame: |Δpitch|/Δidx over
  usable pairs at most one strobe apart, since IR modules light alternate
  frames; a longer, face-lost gap contributes nothing) now rides
  in the nod evidence, the opt-in consent debug line (`IRLUME_LOG=debug`, off
  by default; ordinary authentication runs still emit no diagnostic
  evidence), and `blinkcap replay`'s per-label summary. It gates nothing:
  #101 measured it separating a still head from a deliberate nod by 2.3x
  where the gating pitch range manages 1.44x, then deliberately declined to
  set a threshold on one user's single session, because this class of signal
  is known to drift between sessions. The blocker is cross-session data, and
  replay over recorded corpora is where that accumulates: replay now refuses
  a damaged or truncated pose recording loudly instead of measuring its
  fragments as a still head, accepts a single `.jsonl` file as documented
  rather than only a directory, exits successfully on a pose-only corpus,
  and captures are staged and renamed into place so a crash cannot leave a
  valid header over a partial body.

- **The emitter write honours the Windows exclusive-control model.** Windows
  permits many camera consumers but only one controlling instance; sharing
  consumers cannot change extended camera controls and inherit the controlling
  application's media type. irlume wrote the extension-unit control whenever
  it captured, relying on its capture failing busy afterwards anyway.
  `ir_emitter::enable` now stands down from the write when it sees another
  process holding the camera node, leaving that application's configuration
  untouched, the fail-safe direction, since an unlit emitter degrades one
  capture toward the password. The scan has a stated blind spot: reading
  another user's `/proc/<pid>/fd` is ptrace-gated and the packaged daemon does
  not hold `CAP_SYS_PTRACE`, so a cross-uid holder can go unseen. The scan
  reports that instead of hiding it, the daemon logs the degradation once and
  proceeds, and #207 tracks closing the blind spot.
  The threat model gains a sourced section on the whole Windows camera
  contract: the exclusive-control model, the certification tie between IR
  capture and visible indication (and irlume's position on it), why
  re-applying the control every capture is the deliberate answer to D3cold,
  and what Linux does not reproduce (DeviceMFT, Enhanced Sign-in Security) and
  irlume does not claim to. Closes #169.

- **A dark or blinded IR capture reports what its evidence supports.** A dark
  burst used to get one hint ("no active emitter; run `sudo irlume ir-setup`")
  even though shutters, covers, range, exposure and emitter failures all
  produce similar frames. The capture path now reports from the camera's
  per-frame illumination metadata, the privacy control, the emitter-control
  state and the frame's mean and spread (its pixel standard deviation): it
  names an engaged shutter,
  separates frames the camera marked illuminated from a requested mode it
  never reported as illuminated, and reserves `ir-setup` advice for the one
  case with no active emitter. Illumination metadata is never treated as
  proof of optical output: a failed LED and a subject out of range read the
  same, and the diagnosis says so. The most common measured cover case was
  not dark at all: an opaque cover under an active emitter produced a
  saturated, nearly constant frame (measured 252.8 to 255.0 on the two test
  cameras, against a standard deviation of 35 and up for every recorded real
  scene), so that
  signature is named too. And `IRLUME_IR_EMITTER=off` now silences this
  output, which the old hint's own text promised while printing anyway.
  Closes [#185] and [#197].

- **Emitter-mode crash recovery for recorded capture writes.** Before
  changing the camera's control, the capture path writes a per-camera stream
  record and confirms it once the camera accepts the write; a later daemon
  claims a confirmed leftover and finishes the interrupted restore, with
  claims counted and capped. The guard arms with the value the write actually
  displaced (one read, no window for another client's value to be lost in),
  and it holds the camera handle itself, so a restore cannot land on a
  descriptor number the kernel has recycled. The bookkeeping is deliberately
  best-effort: when its lock, record write or confirmation is unavailable,
  irlume warns and drives the emitter without crash recovery rather than
  turning a full disk into a failed login, so a kill in that degraded path
  can still strand the mode. Closes [#188], [#189] and [#190].

- **`doctor` names each camera node's backend.** `(uvcvideo, USB)` for the
  case irlume is built and tested for; the driver, the bus and a warning for
  anything else; and a visible "backend unknown" when the observation fails.
  Read from `VIDIOC_QUERYCAP`, the interface's own answer. This is the first
  question of every camera bug report ([#187] had to collect it by shell
  script), answered by the tool that should have known.

### Fixed

- **`ir-setup` refuses to write camera firmware while the privacy shutter is
  engaged.** With the shutter shut the sensor substitutes a blank frame, so
  discovery measured a constant, learned nothing from every exploratory write,
  and told the user their camera "advertises no usable emitter control". Setup
  now refuses up front when the shutter is engaged, and also when the privacy
  control cannot be read at all ("could not read the switch" is not "the
  switch is released"); it re-checks immediately before each exploratory
  write, because the operator can engage the shutter mid-run; and restores are
  never blocked. Closes [#186].

[#185]: https://github.com/archledger/irlume/issues/185
[#186]: https://github.com/archledger/irlume/issues/186
[#187]: https://github.com/archledger/irlume/issues/187
[#188]: https://github.com/archledger/irlume/issues/188
[#189]: https://github.com/archledger/irlume/issues/189
[#190]: https://github.com/archledger/irlume/issues/190
[#197]: https://github.com/archledger/irlume/issues/197

## [0.7.2] - 2026-07-30

Fixes a camera-firmware hazard present in 0.7.1. Please upgrade.

### Added

- **A login transaction the desktop can carry out, confirm and undo.**
  `irlume login plan|apply|verify|rollback --json` lets an integration make one
  specific PAM change, check it landed, and put back exactly what was there
  before. A record is written before the first PAM write and confirmed after, so
  a crash mid-apply leaves something that says how to get back; rollback restores
  only while every file is still exactly as apply left it, and refuses rather
  than reverting an edit the transaction never made. Every irlume path that
  changes PAM now holds one lock for the whole operation, writes durably, and
  refuses a PAM path that is a symlink or has more than one hard link. Closes
  [#108].

- **`auth-test-events`**: `irlume auth test --events=jsonl` streams whether the
  claimed account's live face matches its own enrolment, as newline-delimited
  JSON. Verification against one account, never identification, and it releases
  nothing.

- **`login-plan-json`**: what `login enable` or `login disable` would change,
  without changing anything.

### Fixed

- **`IRLUME_IR_EMITTER` wrote to the camera with none of the checks 0.7.1 added.**
  0.7.1 stopped irlume guessing its way around a camera's extension units, but
  left one path exempt: the override applied its bytes before irlume had read the
  camera's descriptor at all, so an arbitrary payload went to an arbitrary unit
  and selector on whichever device was open. No GUID, no check that the unit
  exists, no check that the selector is advertised, no `GET_INFO`, no length
  bound, no read-back. This is the same kind of unchecked write that preceded the
  camera in [#159] no longer enumerating on the USB bus, and it remained reachable
  in 0.7.1. Which payload or sequence caused that camera's permanent failure was
  never established, and nobody should establish it experimentally.

  Two things made it worse than a documented escape hatch. irlume advertised it:
  the hint that printed when infrared looked dark told the user to set it, which
  is precisely when someone is guessing. And it was not one write. `enable` runs
  every eighth frame of every capture, so an override in `irlumed`'s environment
  re-sent the payload for the life of the daemon; in #159 the writes continued
  after the device had stopped answering.

  The override still exists and may still name a vendor's unit rather than
  Microsoft's, because cameras with no Microsoft unit are the case it exists for.
  It is no longer exempt. The camera's descriptor must publish that unit and
  advertise that selector, `GET_INFO` must say the control accepts a write,
  `GET_LEN` must agree with the payload's length, and `GET_CUR` must answer;
  irlume refuses and says which check failed otherwise. It is applied at most once
  per camera per process, and not at all if the control already holds the value.
  Reported as [#179].

  A value that is set but unusable no longer reads as no value. Both a parse
  failure and a non-text value became "no override", which meant carrying on to
  the built-in table, so one mistyped byte in an override written to *replace*
  that payload made irlume write the payload instead, every eighth frame, and
  say nothing. A malformed value now drives nothing and prints what it could not
  read.

  The dark-infrared hint told users to run `linux-enable-ir-emitter configure`.
  That tool finds a control by writing invented payloads until the picture
  brightens, which is the search irlume removed from its own code after [#159].
  It now points at `sudo irlume ir-setup`, which works from what the camera
  publishes.

[#179]: https://github.com/archledger/irlume/issues/179

- **Infrared frames were called lit by guessing from brightness.** irlume averaged
  pixels against a fixed threshold of 40 out of 255. Measured on an ASUS Hello
  module across 2160 stationary frames, exactly one configuration makes that
  threshold correct: sitting close to the camera without glasses. At arm's length,
  or simply wearing glasses without moving, every emitter-off frame was
  misclassified. irlume now reads the camera's own illumination flag, the one
  Microsoft's UVC extension publishes per frame, instead of inferring it. Closes
  [#167].

- **Six checks reported success having checked nothing.** One theme in six places:
  a zero-match, zero-iteration or zero-sample case indistinguishable from a clean
  pass: a conformance run that attempted nothing and exited 0, a set comparison
  where no line carried the field, a `zip()` over an empty side. Each was proved
  by reproducing the failure first. Closes [#161], [#162], [#163], [#164], [#165]
  and [#166].

- **A CI lane could select tests by name and run none of them.** `cargo test
  <names>` exits 0 when the filter matches nothing, so a renamed test turned a
  lane into a green no-op, and the coverage jobs were vulnerable the same way.
  Closes [#158].

[#108]: https://github.com/archledger/irlume/issues/108
[#158]: https://github.com/archledger/irlume/issues/158
[#161]: https://github.com/archledger/irlume/issues/161
[#162]: https://github.com/archledger/irlume/issues/162
[#163]: https://github.com/archledger/irlume/issues/163
[#164]: https://github.com/archledger/irlume/issues/164
[#165]: https://github.com/archledger/irlume/issues/165
[#166]: https://github.com/archledger/irlume/issues/166
[#167]: https://github.com/archledger/irlume/issues/167

## [0.7.1] - 2026-07-29

Security release. Please upgrade.

### Fixed

- **irlume could permanently destroy a camera, and did.** Looking for the control
  that lights a Windows-Hello illuminator, irlume wrote guessed payloads to every
  UVC extension unit from 0 to 31 and every selector from 0 to 15 until the
  infrared image got brighter. On a Lenovo ThinkPad camera (USB `174f:11b4`)
  those writes reached an undocumented vendor unit, the camera stopped answering,
  and by the next boot it no longer enumerated on the USB bus at all. A full
  shutdown and the laptop's emergency reset hole did not bring it back. Reported
  as [#159].

  It ran without anyone asking for it. From 0.1.0, enrolling a face could start
  the search. From 0.3.0, so could every daemon start, meaning every boot. What
  triggered it was a dark infrared frame, which is also what an unlit room or an
  empty chair looks like, so the search could run on hardware that never needed
  it. Setting the documented `IRLUME_IR_EMITTER=off` did not prevent it, and on a
  camera irlume already knew how to drive it made the search more likely by
  leaving the picture dark.

  Nothing guesses any more. Discovery reads the camera's USB descriptor, which
  states which extension units exist, identifies each one by GUID, and lists
  exactly which selectors each implements. Only Microsoft's documented
  camera-control unit is addressed, only selectors that unit advertises are
  touched, `GET_INFO` must say the control accepts a write, and the value written comes
  from the camera's own answers. For IR Torch, which Microsoft specifies
  completely, that value is checked against the specification before it is
  written. Anything that cannot be put back afterwards is not written at all, and
  a change is only believed if it follows the control in both directions, and the
  first failed request ends the whole operation.

  Where a value has to be chosen rather than read, it is derived from what the
  camera advertises. Microsoft's Face Authentication control cannot use the
  device's default: the specification says an interface that is also usable for
  ordinary capture defaults to general-purpose mode, and both cameras this was
  validated against do exactly that. The mode is therefore taken from the
  camera's own `GET_MAX`, which states which face-authentication mode each of its
  interfaces supports, and every structural contradiction is a refusal. On both
  cameras that derivation produces the payload separately validated on each of
  them, byte for byte.

  Discovery now only happens when someone runs `irlume ir-setup`. It is not a
  side effect of starting the daemon or enrolling a face.

  `IRLUME_LOG_EMITTER_WRITES=1` prints every emitter write irlume makes, byte for
  byte. Every one goes through a single function, so none can escape it.

- **Upgrading stops the writes.** A control found by the old search was persisted
  and re-applied on every capture. Those files are refused: the persisted control
  now records which camera it was found on, files written before 0.7.1 carry no
  such record, and a control found by writing invented payloads cannot be assumed
  harmless because the current camera has something at the same numbers. Machines
  that relied on one either fall back to the built-in table or re-run
  `irlume ir-setup`. The second line of that file, a "brightness boost" found by
  writing `0xFF` across a control of unknown meaning, is no longer written or read.

- **A camera is identified by what the USB bus says it is.** The built-in table
  matched a substring of the V4L card name, so any camera whose name contained
  "ASUS" received nine bytes at unit 14, selector 6. It is keyed on
  `idVendor:idProduct`, and the descriptor is checked before the write either
  way. Identity is resolved from the file descriptor that will receive the write,
  so the descriptor that authorises a write always describes the device that
  gets it.

### Added

- **`scripts/diagnose-missing-camera.sh`** collects evidence from an affected
  machine and sends the camera nothing. There is no software recovery once a
  camera stops enumerating: every firmware path runs over USB control transfers,
  which need a device that answers. The script says so rather than offering false
  hope, and it lists what not to try.

[#159]: https://github.com/archledger/irlume/issues/159

## [0.7.0] - 2026-07-28

### Added

- **Camera arbitration.** An authentication is no longer queued behind preview
  or enrolment work. Connections are read on their own threads, authentication
  is taken first, and a running enrolment yields between whole captures rather
  than holding the camera to the end. Measured on the Zenbook's real IR pair:
  authentication under an eight-client flood 5.25s to 0.16s, and a lock-screen
  unlock under the same flood 14.39s to 4.27s. An enrolment displaced this way
  returns `preempted` and persists nothing.

- **`ly` display manager.** Detected even though `ly` registers no
  `display-manager.service` (its unit is templated and carries no alias), and
  wired through `/etc/pam.d/ly`. Validated on a real `ly` install.

- **Wedged-capture watchdog.** `WatchdogSec` in the unit, answered only while
  the camera worker reports progress, so a capture stuck inside a driver call
  ends as a bounded restart instead of an indefinite hang.

- **Per-uid refusal throttle.** A local process spinning on refused camera work
  no longer costs the daemon 161 points of CPU: measured 11,327 refusals/s down
  to 72/s, with unrelated requests answered throughout.

- **AddressSanitizer over the test suite, weekly and on pull requests that touch
  the code.** irlume is mostly safe Rust, so this is aimed at the places where it
  is not: NSS `getpwnam_r` buffer handling, the mlock and madvise page arithmetic
  that protects a decrypted secret, `secure_getenv`, a UVC control ioctl, and the
  daemon's `SO_PEERCRED` path. Clippy cannot see into any of them.

  Not a required check, on purpose: `-Zsanitizer` is unstable, and an unrelated
  nightly regression must not be able to block a pull request.

  Verified by planting a deliberate out-of-bounds read and confirming the job
  reported it with the right file and line, then removing it. A gate nobody has
  seen fire is a gate nobody should trust.

- **`docs/INTEGRATION.md`, a guide for people writing software that drives
  irlume.** How to call the machine API, the startup handshake, what contract 1
  offers, what it deliberately does not (no mutation, no event stream, no D-Bus
  service, no client library) and what to do instead, the authorization model,
  and how to develop against a sandbox daemon on your own socket rather than
  pointing test knobs at the one that authenticates real logins.

  It also names the version-gating mistake directly: matching `engine_version`
  against a version range turns an unrelated release into "unsupported" for the
  user. Gate on `contract_versions` and `capabilities`, which are promises about
  behaviour.

- **A JSON Schema for contract 1, with captured fixtures and a conformance
  script.** `schemas/machine-api-v1.schema.json` (JSON Schema 2020-12) describes
  every document the machine commands write, and packaged builds install it at
  `/usr/share/irlume/schemas/` so the schema and the engine implementing it are
  never a version apart on a user's machine.

  The schema does not close its objects, and consumers are told not to either:
  fields may be added within a contract version, so a validator that rejects
  unknown properties turns a permitted engine update into a broken panel.

  `schemas/fixtures/v1/` holds documents captured from a real engine, including
  the daemon-unreachable and the three refusal cases, so a consumer can build
  against what irlume actually writes rather than against invented examples.
  Profile and scan display names are replaced with placeholders, since they are
  user text.

  `scripts/machine-api-conformance.py` checks a build the way a consumer would:
  envelope rules, every advertised capability actually answering, the refusals
  refusing, and no device or PAM paths in the output. It runs in CI against the
  release binary, and a downstream can run it against whichever irlume versions
  it supports. The doctor check-id registry is now documented in
  MACHINE-API.md, and a test fails if an id ships undocumented or a documented
  id stops shipping.

- **`irlume login status --json`.** Which PAM surfaces carry face auth, as values
  instead of the report's glyphs and column spacing. Each surface reports its PAM
  service name, its role (`login-screen`, `login-screen-fingerprint`,
  `lock-screen`, `sudo`, `polkit`), whether the service exists here, whether it is
  wired, and how face fires on it (`face-first`, `on-demand`, `keyring`,
  `verify`). The active login manager is named alongside the PAM services it
  consults, so an integration can find the entry describing its own login screen
  without guessing from service names.

  The surface list is complete: a service absent from the machine still appears,
  with `present: false`. Service names are published rather than `/etc/pam.d`
  paths, on the same terms as the camera capability in `status --json`.

  The human `login status` is unchanged, byte for byte. Both outputs are built
  from one pass over the PAM files, so they can differ in wording but not in what
  they claim is wired.

  This completes the read-only machine API: `version`, `status`, `doctor`,
  `profiles list` and `login status` all answer in JSON, and none of the five
  commands a desktop integration needs requires parsing English.

- **`irlume doctor --json`.** Every readiness check as an identified result with
  a state of `pass`, `warn`, `fail`, `unknown` or `info`, so an integration can
  show a diagnostic list without matching English.

  The array is complete: every check reports on every run, including ones that do
  not apply to this machine. A consumer may therefore read an id it knows about
  and cannot find as "this engine version does not run that check" rather than as
  "it passed". One check previously went silent when `doctor` ran without a
  session bus, which under this rule would have read as a pass; it now reports
  `unknown`.

  Check ids are public API. The list may grow, but an id is never renamed or
  reused for a different meaning.

  The human `doctor` is unchanged, byte for byte. It is instrumented rather than
  rewritten: each check records its result beside the line that reports it, so
  one pass over the machine produces both outputs and they cannot drift.

- **`irlume status --json`.** The readiness summary a desktop integration needs,
  as values instead of prose. It reports the daemon state, auth method,
  enrollment counts, template protection, keyring arming, recovery passphrase,
  camera capability and fingerprint presence.

  Two deliberate narrowings against the human command: it reports whether an RGB
  and an IR camera resolved, never which device nodes, and it does not name the
  account, since the caller already knows which one it asked about.

  Anything that depends on the daemon carries a `known` flag, and when that is
  false the counts are absent rather than zero. A consumer must not be able to
  mistake "we could not find out" for "this account has nothing enrolled".

  This exists because the alternative is what a real consumer is doing today:
  matching English phrases and column spacing out of the human output, where a
  reworded line silently degrades its interface.

- **A consumer can state which contract it implements.** `--contract N` on any
  machine command makes the engine agree only to a version it actually speaks,
  and refuse anything else before the daemon is contacted or any side effect
  begins. `irlume version --json` advertises the supported range as
  `contract_versions`, and every response echoes the version in force.

  Omitting the flag always means contract 1 and always will. It deliberately
  does not mean "newest": a program written against contract 1 must keep getting
  contract 1 from an engine that has since learned contract 2, rather than
  having a response change meaning underneath it.

  This exists now, while the surface is read-only, because a capability string
  alone is a poor gate. A consumer that enables behaviour on seeing a capability
  name has no way to say which semantics it was built for, and the engine has no
  way to refuse. Contract negotiation is the part that has to be in place before
  any privileged or mutating command is added.

- **The machine API can tell a consumer why a request failed.** `profiles list
  --json` previously reported one opaque `operation-failed` whether the caller
  was not permitted to read that account or the engine genuinely broke, because
  the daemon reports both to the CLI as prose. It now reports `not-authorized`
  and `operation-failed` separately, so a desktop integration can show a
  permission message instead of a generic failure, or retry instead of giving up.

  `not-authorized` still says nothing about whether the named account exists. An
  ordinary caller is refused before the enrollment store is consulted, so a real
  account and an invented one give the identical answer, and the command cannot
  be used to enumerate accounts.

  The socket carries this without breaking an upgrade in either direction. A
  request opts in with a defaulted `structured_errors` field, and the daemon
  sends the typed response only to a request that asked for one, because a
  client that predates the new response variant cannot decode it. An older
  client omits the field and keeps receiving the prose it understands; a newer
  client meeting an older daemon has its unknown field ignored and falls back to
  the same prose. The human CLI and TUI keep the prose deliberately, since it is
  written to be read.

- **Desktop integrations now have a small, versioned JSON foundation.**
  `irlume version --json` advertises only implemented public capabilities, and
  `irlume profiles list --json` exposes the existing read-only enrollment
  summary without daemon prose or private socket access. The documented
  contract keeps stdout machine-only, uses stable error codes, and deliberately
  withholds mutation capabilities until the enrollment store owns opaque IDs.

- **`sudo irlume camera-tune` measures whether your camera can read both sensors
  at once.** Some Hello modules stop exposing their colour stream properly while
  their infrared sibling is streaming. On a NexiGo HelloCam N930W the colour
  frame parks near a brightness of 60 no matter the room: with the light behind
  the camera it measured 142.9 captured alone against 59.8 captured alongside
  infrared, 42% of the signal, while the infrared stream was untouched. The same
  colour sensor paired with a *different* camera's infrared node kept 99%, so it
  is the two interfaces of one module competing, not concurrency itself. An ASUS
  FHD built-in measured in the same light kept 102%.

  The command runs both capture orders a few times, compares them, and stores the
  answer per camera in `cameras.conf`; authentication then captures one sensor at
  a time on cameras that need it and keeps the faster overlapped path on cameras
  that do not. Overlapping saves 716ms per capture on the ASUS and 1410ms on the
  NexiGo, which is what it costs those cameras to switch.

  A dim room hides the fault, since a scene that genuinely reads ~60 looks the
  same either way. The command says so instead of reporting a clean result: below
  a sequential brightness of 100 it reports the measurement as inconclusive and
  asks for a re-run in normal light. A detected loss needs no such caveat.

- **Enrolling no longer re-opens the camera for every attempt.** The capture
  loop holds both streams open for its duration instead of paying the open,
  format negotiation, buffer mapping, stream start and auto-exposure warm-up per
  attempt. Measured on an ASUS FHD built-in, a colour+infrared capture pair costs
  1912ms through the per-call path and 797ms on a held stream, so 58% of every
  attempt was setup rather than frames. It also stops the capture light blinking
  once per attempt, which is what the old lifecycle looked like from the outside.

  Holding the stream is safe because the emitter does not go dark: after a single
  control write it stayed lit through 30 seconds of continuous streaming on both
  modules tested, and the control survives even closing the stream. Streams are
  still never held between requests, so an idle daemon keeps reserving nothing.

### Changed

- **Releasing your keyring password now asks for a gesture, by default.** On a
  face login that unlocks the login keyring, irlume waits for a deliberate nod
  (or a calibrated eye closure, if you set that up) after the face match before
  the TPM releases your stored password. The watch ends the instant the nod is
  seen; only a login where you never nod pays the whole watch window (120 frames,
  roughly 8 seconds) before the password prompt. Nothing else changes: login, the
  lock screen, `sudo` and app prompts behave exactly as before.

  Why only this operation: a session grant ends with the session, but a released
  keyring password is a reusable secret that also unlocks your password manager.
  irlume's own PAD self-test recorded the default single-frame IR gate accepting a
  life-size glossy vinyl print 69 times out of 70, an APCER of 98.6%
  ([2026-06-30](docs/pad-results/2026-06-30-ir-liveness-selftest.md)), against the
  15% ceiling FIDO's Level 1 biometric certification allows. A nod is something
  that print cannot produce, which is why the credential path no longer rests on
  the single-frame cues alone.

  Nothing here can lock you out. A missed gesture, a camera that is busy, no IR
  camera, or a FaceMesh model that is not deployed all fall back to typing your
  password, and your keyring then unlocks from what you typed exactly as it would
  have from a released password. A nod needs no calibration, so an existing
  enrollment keeps working with no re-enroll.

  Prefer the old behavior? `sudo irlume credential-release-challenge off` (it
  warns and asks first), the `[g]` key on the TUI's Settings page, or
  `credential_release_challenge=0` in `/etc/irlume/settings.conf`. `irlume
  doctor` reports the state, and flags the case where the gate is on but cannot
  run on this machine.

  What it was measured to do, on one camera with a seated user, 17 attempts
  against the real login stack: nodding continuously released the password 4
  times out of 4, and holding still with consent withheld released it once in 10.
  A single nod released it 0 times out of 3, which is why the prompt asks you to
  keep nodding rather than to nod. It has not been measured against a photo held
  in the hand, and the same detections show the detector responding to incidental
  movement, so treat this as raising the cost of a print attack rather than
  closing it. See docs/THREAT_MODEL.md and issue #101.

- **The IR "depth" cue is now called what it is: a center/edge brightness
  ratio.** Nothing in irlume measures range. The cue compares the middle of the
  IR face region to its rim, which a lit 3D face brightens and a flat matte print
  does not, and a glossy print defeats. Calling it depth oversold it. Renamed
  throughout: the `depth_ok` cue is `center_edge_ratio_ok`, `DEPTH_MIN_RATIO` is
  `MIN_CENTER_EDGE_RATIO`, the per-user floor accessor is
  `ir_center_edge_ratio_floor`, and the debug and doctor lines, the PAD self-test
  cue attribution (`depth` → `center_edge`), and the capture-dump JSON key follow.
  Stored enrollments are untouched: the on-disk key stays `ir_depth` so a
  downgrade still reads your fitted floor. The denial text now says the face
  region is flatter than your enrolled face instead of asserting you are a photo.

### Fixed

- The consent gesture's pitch threshold was raised from 0.070 to 0.075, the
  midpoint of the measured gap between deliberate nods (0.082-0.108) and
  sitting still or holding a print (0.021-0.069). The crossings count was
  deliberately left alone: measured, it does not separate the two.

- **A display manager irlume could name but not wire was reported as supported.**
  `doctor` recorded `display-manager: pass` whenever the active login manager had
  an entry in the PAM service mapping, without checking that anything wires the
  service that entry names. `ly` maps to a `ly` PAM service that no wiring recipe
  covers, so on an `ly` host `login enable` silently wired nothing while doctor
  said the machine was fine, and `login status --json` reported
  `recognized: true`.

  Being named and being wirable are now the same test, which is what
  `login status --json` already documented `recognized` to mean. An `ly` host now
  gets the warning that points at the issue tracker.

  The mapping became a table rather than a `match` so a test can walk every entry:
  adding a login manager without adding its wiring recipe now fails the suite.
  Wiring `ly` itself is now supported and was validated on a real `ly` host
  (#128, #144).

- **`mlock_refusal_warns_and_continues` failed under a sanitizer instead of
  saying why.** The sanitizer runtime defines its own `mlock`, so the call never
  reaches the kernel, `RLIMIT_MEMLOCK` refuses nothing, and the warning the test
  looks for is never printed. The test now detects that the lock was not enforced
  and reports which assertion it skipped, rather than reporting a bug that is not
  there or passing quietly as though it had checked.

- **Two `doctor` checks vanished from the machine document instead of reporting
  that they did not apply.** `polkit-helper-sandbox` was recorded only when
  polkit prompts were already wired, and `pam-regeneration-guard` only when the
  login stack was wired. On any machine where neither is true, both ids were
  simply absent, which under the completeness rule reads as "this engine version
  does not run that check" rather than "it did not apply here". Both now report
  `info`, so the array is 23 entries on a wired desktop and in a bare container
  alike. Found by running `doctor --json` in a container rather than by reading
  the code. The human report is unchanged, byte for byte.

- **Face unlock on the KDE lock screen works again, and `irlume detect` stops
  lying to unprivileged callers.** An earlier change in this development cycle
  had packaging create an `irlume` system group, which made the daemon restrict
  its control socket to `0660 root:irlume`. Nothing ever added a member to that
  group. `kscreenlocker_greet` is not setuid, so the lock screen's PAM
  conversation runs as you, its `connect()` to the socket returned EACCES, and
  face unlock silently fell through to the password along with the keyring
  unseal that rides on it. `irlume detect` exited 10 (partial) as a user and 0
  (ready) as root on the same healthy, enrolled machine, and `irlume status`
  reported "daemon NOT reachable" while the daemon was serving requests
  normally. `sudo`, the login greeter and polkit prompts were unaffected because
  all three run as root.

  The socket is now mode 0666 and the group is gone. Reachability was never the
  authorization boundary: `SO_PEERCRED` is, it is supplied by the kernel at
  connect time, and every request still requires either root or a target that
  matches the calling uid. This is the ordinary arrangement for a local system
  daemon. It is systemd's own documented default for filesystem sockets
  (`SocketMode=` in `systemd.socket(5)`), pcscd ships the same, and fprintd
  keeps its endpoint reachable and authorizes per operation. Group membership
  could not have fixed it either: supplementary groups are process credentials
  fixed at login, so adding your uid does not reach the desktop you are already
  in, and greeter account names differ across display managers.

  Requests remain bounded (64 KiB, read and write deadlines), each connection
  stays isolated behind `catch_unwind`, and the unauthenticated dry-run emitter
  probe now shares the per-uid camera interval that already covered `Identify`.
  On Fedora the SELinux module is still the mandatory-access layer.

- Connect failures now distinguish "nothing is listening" from "this uid may not
  connect". EACCES no longer prints "irlumed is not running" or points you at
  `systemctl status` for a healthy service, and it deliberately does not tell
  you to run `sudo` or change the socket mode, because both hide whatever set it.

- `irlume-reconcile.timer` is packaged on Fedora. It was installed into the
  buildroot but never listed in `%files`, which fails the rpm build on an
  unpackaged file, and it was missing from `%preun`/`%postun`, so an uninstall
  left it enabled.

- **The RGB and IR frames of one decision had no bound on how far apart they were
  taken.** The liveness gate treats them as one scene: the face must appear in
  the same place in both, and the colour frame's head pose judges a decision made
  largely on the infrared frame. Nothing enforced that they showed the same
  moment. The two captures race on separate threads, either one can retry alone,
  and the dimming self-heal recaptures colour after infrared has finished. Frames
  now carry the span of time their pixels came from, and a pair more than 3
  seconds apart is refused as an uncertain capture rather than judged. That is a
  retryable outcome, not a spoof accusation, so the grace window simply captures
  again; the normal paths sit far below the limit, since overlapped captures
  overlap and sequential ones run back to back.

- **A camera that failed to stop streaming could take the daemon down.** The v4l
  binding panics from its stream destructor on any STREAMOFF failure except a
  disconnected device, and a destructor panic during an existing panic aborts the
  process, which for the root daemon means every session's face auth, not one
  request. Teardown failures are now contained and logged; the frames are already
  captured by then and nothing depends on the stop succeeding.

- **16-bit infrared frames were rescaled one frame at a time.** The scale was
  derived from each frame's own brightest pixel, so a single hot pixel appearing
  or leaving changed the whole frame's values. The capture path then compares
  frame brightness to pick the emitter's lit phase and the ambient floor, which
  that rescaling makes meaningless. The scale is now fixed once per capture
  session. Cameras with 8-bit infrared, which is all of the ones tested, were
  never affected.

- **A short infrared sequence read as "you did not blink".** When frozen frames
  exhausted the capture's attempt budget, the blink check silently judged whatever
  short window arrived. The shortfall is now reported, so a camera fault is
  distinguishable from a still face in the logs.

- **Face `sudo` never worked on Debian and Ubuntu.** The wiring looked for a line
  starting with `auth` to place the stanza above, and Ubuntu's `/etc/pam.d/sudo`
  has none: it carries `session` lines and `@include common-auth`. The stanza was
  appended at the end of the file instead, after the password modules, where it
  can never grant. `sudo` now uses the same include-aware anchor as the polkit
  wiring. Run `sudo irlume login enable --with-sudo --apply` (or `irlume login
  reconcile`) to move an existing misplaced stanza; a file with no auth phase at
  all is now skipped and reported instead of appended to.

- **Fedora-layout greeters we have not validated for the on-demand probe lost the
  face entirely.** The `substack` wiring path emitted `pam_irlume.so unseal`
  without the `facefirst` argument that the `@include` path emits, so on those
  greeters the module waited on a password probe the greeter answers only after
  the user types, and the camera never ran. Affects GDM below the GNOME version
  gate and any unrecognized display manager; GNOME 46 and later, SDDM,
  plasmalogin, LightDM, greetd and COSMIC were unaffected.

## [0.6.1] - 2026-07-24

### Added

- **TUI feature parity: every CLI action is now reachable by keypress.** A
  parity audit found nine CLI features the TUI only mentioned as
  commands-to-type; since the TUI captures the mouse, those commands could
  not even be copied out. All are now actions: face-sudo and app-prompt
  wiring plus un-wire (Login wiring tab, un-wire behind a y/n confirm),
  eye-closure calibration, fingerprint verify/enable/disable/reset (reset
  confirmed), third-party model enable/disable (the license/provenance
  confirm still runs, hosted in the terminal), daemon debug-log toggle
  (Repair), the origin-aware updater (Done), and a Repair check + one-key
  fix for PAM wiring stripped by a distro regeneration. `[M]` releases
  mouse capture so terminal text selection works when copying is still
  wanted. Consecutive privileged actions share sudo's tty timestamp
  (5-minute default), so one authentication covers a TUI session's worth
  of changes; container-verified.

- **`irlume doctor` warns when the active display manager is not
  recognized.** biopolicy classifies an unmapped login or lock service as
  deny, and `login enable` cannot wire a display manager irlume has no PAM
  mapping for, so a display manager that is new or was renamed by an update
  drops face login back to the password with no signal. doctor now resolves
  the active `display-manager.service`; when there is no mapping for it, it
  names the DM and links the issue tracker. Silent on recognized DMs and on
  headless hosts. Validated on plasmalogin, sddm, and lightdm (no warning)
  and against an unmapped name (warning fires) on hardware and in a
  container.

### Fixed

- **Ctrl-C during any suspended TUI action no longer kills the TUI.** In the
  cooked terminal, SIGINT reaches the whole foreground group and the TUI had
  the default (fatal) disposition. A no-op SIGINT handler now shields the TUI
  around every suspended flow, including the in-place fingerprint, update, and
  doctor actions, not only the sudo ones; a caught signal resets to the default
  across exec, so a child (sudo, dnf, a prompt) still gets Ctrl-C. Found when
  Ctrl-C in the third-party-model license prompt took the whole TUI down.

- **Ctrl-modified letters no longer alias to plain-letter TUI actions.**
  Ctrl-C arrives as Char('c')+CONTROL and fired the calibrate binding;
  modifier-carrying letters are now ignored by the key dispatcher.

- **The TUI runs its own binary for privileged steps, even shell-wrapped
  ones.** The self-exe substitution only rewrote a bare `irlume` argument, so
  the `sh -c "irlume selinux load && ..."` action resolved `irlume` from root's
  PATH, a possibly older installed build. It now splices the running binary into
  the command, and falls back to the PATH name only when an in-session update has
  replaced the on-disk binary.

- **Packaged installs can re-load the SELinux module after `login
  disable`.** The pp lookup never searched
  `/usr/share/selinux/packages/irlume.pp`, the irlume-selinux rpm's
  install path, so a disable → enable cycle on a Copr install lost the
  module ("irlume.pp not found") until a package reinstall. The rpm's
  install-time module load had masked the gap. Found by hardware
  validation of the TUI un-wire/re-wire round trip.
  `IRLUME_SELINUX_PP` now also overrides the `selinux load` lookup.

- **`irlume bitwarden setup`: one command replaces the copy-paste Bitwarden
  polkit setup.** Detects how Bitwarden was installed and acts per flavor:
  flatpak and native installs get the action file written host-side (content
  ships inside irlume, byte-identical to bitwarden/clients' resource file, so
  nothing is downloaded at install time); snap is left to snapd, which
  installs the action itself on plug connect; ostree/immutable hosts get the
  rpm-layering steps instead of a doomed write to read-only /usr. Dry-run by
  default, `--apply` to act. An existing action file with different content
  is never overwritten (Bitwarden's own setup may have written a newer one),
  and after installing, the command confirms registration with polkit itself
  (`pkaction`), catching the mislabeled-file failures a file check misses.
  `irlume doctor` now points at the command when Bitwarden is installed with
  polkit wired but no action registered. docs/APP-INTEGRATION.md rewritten
  around it; the old manual wget flow also mislabeled snap as needing manual
  setup, which snapd has handled since Bitwarden 2025.3. Hardened for machines
  with more than one Bitwarden: when snapd already owns the polkit action,
  `setup` no longer writes a second file for the same action id (a snap next to
  a flatpak or native package), and doctor no longer tells that working snap
  install to run a command that would refuse. Per-user flatpak detection under
  `sudo` resolves the real home from `getent passwd` instead of assuming
  `/home/<name>`; the polkit confirmation polls up to a second so a correct
  install is not misreported as unregistered; and the file is written via a
  temp-then-rename so polkit never sees a half-written policy.

- **`irlume doctor` reports install-hygiene drift.** Two related checks, both
  report-only: stray irlume-named files next to the managed binaries and the
  PAM module that no package owns (the backups a manual branch install leaves
  behind: they outlive every later package update and a stale
  `pam_irlume.so.*` in the module directory muddies auth debugging), and a
  managed binary whose content no longer matches the installed package (a
  hand-installed build overlaying it, which the next package update will
  silently replace; doctor names the file and the reinstall command). Both
  checks stay silent when the install is clean. Content drift is detected via
  the package manager's own verify (`rpm -V` / `dpkg --verify` /
  `pacman -Qkk`), run in the C locale so a non-English `pacman` does not slip a
  drift past the English-token parser; mtime-only drift is ignored. A hand-built
  `/usr/local/bin/irlume` shadowing the packaged binary on `PATH` is also
  flagged, since the package verify only checks its own path.

- **Face-login self-heal survives an inactive watcher and an upgrade from a
  pre-marker install.** The 0.6.0 PAM-strip self-heal (`irlume-reconcile.path`)
  was edge-triggered inotify and gated on the `login.wired` marker that only
  `login enable` writes, so a strip during an offline `dnf`/`apt` run, or an
  upgrade from a version that predates the marker (0.5.0 and earlier), never
  re-applied the wiring. Two changes close that: `login reconcile` with no
  marker but login already wired now adopts the existing wiring into a marker
  (inferring the sudo and polkit flags from the live PAM files), and
  `irlume-reconcile.service` also runs at boot (`WantedBy=multi-user.target`,
  self-gating) to catch a strip that landed while the watcher was down.
  Packaging enables and starts it on install and upgrade across Fedora, Arch,
  and Debian/Ubuntu. Validated end to end on sddm (Arch) and lightdm (Debian):
  adopt, strip, re-apply byte-identical, and a clean boot run.

- **A pinned camera pair survives a `/dev/videoN` renumber.** A pair chosen in
  the TUI Cameras tab was stored in `cameras.conf` as bare `/dev/videoN` paths
  and only checked for existence, so a kernel or udev update that renumbered
  the video nodes could open a different sensor. `set-cameras` now records each
  node's stable device identity (`vid:pid:serial`), and `select_pair` keeps the
  saved path only while it still resolves to that identity, otherwise re-finds
  the node that now carries it. A pin with no recorded identity keeps the
  earlier path-exists behavior. Validated on a real NexiGo N930W: a stale path
  re-anchored to the right node by identity and role.

### Changed

- NixOS now appears in the packaged badge and the comparison table's "Runs on"
  row (the `nixosModules.irlume` flake target already shipped).

- The `irlume biopolicy <on|off|status>` operation-class toggle is now in
  docs/COMMANDS.md (it was reachable in the CLI and TUI but undocumented).

### Security

- The recovery passphrase now has a 12-character minimum at setup. It is the
  only barrier on the template-key envelope against an offline attacker with the
  disk, so a trivial passphrase is refused; the confirmation copy is zeroized
  rather than left in the heap as plaintext.

- `irlumed` warns loudly when no `irlume` group exists and it leaves the socket
  world-connectable, instead of falling back to 0666 silently. Privileged
  operations stay gated by the peer-credential check regardless.

- `cameras.conf` / `settings.conf` are created mode 0600 instead of
  written-then-chmod, closing the brief window where a new file was
  world-readable.

- A profile that opted into the passive-blink liveness challenge now fails
  closed to the password when the challenge cannot run (no IR camera, or the
  FaceMesh model is not deployed), instead of granting without it. The password
  always works, so this is a fallback, not a lockout; it was previously a silent
  skip-and-grant.

- The per-user IR depth floor (an anti-print 3D-structure check, fitted
  automatically at every IR enrollment and enforced on both IR paths) is now
  surfaced by doctor: on IR hardware, an enrollment made before the feature
  existed carries no recorded depth, so doctor nudges a re-enroll to activate it.

## [0.6.0] - 2026-07-23

### Added

- **Deliberate consent gesture for polkit prompts: head NOD or eye closure.**
  polkit agents start the PAM conversation with no user action, so a bare face
  match would approve a prompt the user never acknowledged; the daemon now
  requires a deliberate gesture for the polkit class (verify-only, never a
  credential release, IR tier only, fails closed to the password). Approve with
  a head NOD (the default: pose-defined, so it works at any head angle or
  lighting, including reclined/in bed, and needs no calibration) or, after a
  one-time `sudo irlume calibrate-closure`, by closing your eyes ~1s and
  reopening. One capture feeds both detectors and accepts EITHER, so the user
  does whichever suits their position; `consent_gesture=nod|closure` in
  settings.conf restricts to one. Both were tuned and validated offline against
  hardware capture campaigns (nod: zero false accepts across still / look-around,
  accepts reclined nods; closure: zero across squint / natural-blink / look-down
  / spoof, via a per-user absolute EAR threshold after the campaign showed a
  held squint is indistinguishable from a held closure). `pam_irlume` shows the
  gesture hint on the polkit dialog; `irlume doctor` reports the wiring and
  gesture state. New camera streaming core (`capture_ir_streaming`), pose/EAR
  capture, and a dev tool (`irlume blinkcap`, `IRLUME_DEV`) underpin the tuning.
  See docs/APP-INTEGRATION.md.

- **polkit app prompts can be face-approved (opt-in): `sudo irlume login
  enable --with-polkit --apply`.** Desktop apps ask polkit to verify the user
  (Bitwarden's "unlock with biometrics" is a polkit prompt, as are `pkexec`
  and GNOME Software); wiring `pam_irlume` into the `polkit-1` stack lets a
  face match answer them, password fallback unchanged. The polkit class is
  verify-only at the daemon (an always-on refusal guards the TPM-sealed
  credential, independent of tier or biopolicy config), requires the deliberate
  consent gesture above even without the per-enrollment opt-in (polkit agents
  start the PAM conversation with no user action, so the gesture is the intent
  signal), fails closed when the gesture cannot run, and is denied outright on
  RGB-only hardware. `irlume login status` gains a polkit row, `irlume doctor`
  flags a Bitwarden polkit action with no wiring, and the SELinux policy (1.1.0)
  grants the polkit helper domain socket access. See docs/APP-INTEGRATION.md.

- **Fingerprint coexistence: unlock with face OR fingerprint (`Method::Both`).**
  `sudo irlume fingerprint enable` now defaults to Both when a camera is present,
  keeping face on instead of standing it down; `--fingerprint-only` restores the
  old replace-face behavior. `irlume doctor` and the TUI report the coexistence
  as healthy rather than as a competing-modules warning.

- **Distro-update self-heal for PAM wiring.** A new `irlume login reconcile`
  subcommand plus `irlume-reconcile.path`/`.service` systemd units re-apply the
  greeter PAM wiring if `authselect apply` / `pam-auth-update` / a package
  upgrade strips it. `login enable` records the wiring scope in a marker; the
  watcher is a no-op until then and loop-safe once wired. `irlume doctor` gains a
  regeneration-guard advisory confirming the watcher is armed on managed hosts.

- **`irlume doctor` login-keyring probe.** Reports whether the login keyring is
  unlocked (what Bitwarden and other Secret Service apps read from) and names the
  provider (ksecretd on Plasma 6, kwalletd, gnome-keyring), pointing a locked
  keyring at the exact PAM module that unlocks it.

### Fixed

- **`irlume keyring arm` rejects a non-login password.** It now verifies the
  entered password is your actual login password before sealing, so a mistyped
  or wrong password can no longer be sealed and leave the wallet failing to
  unlock (the ksecretd `-9` failure class).

- **Bitwarden flatpak/snap setup documented.** The sandbox cannot register
  Bitwarden's polkit action and gives no in-product prompt; docs/APP-INTEGRATION.md
  now has the exact host commands (install the policy, Fedora SELinux label) plus
  the Settings toggle. Verified live: the polkit dialog appears and a head nod
  unlocks the vault on the 2026.6.1 flatpak.

- **The "test (stable)" CI job now actually tests on stable.** Its
  `dtolnay/rust-toolchain` step was pinned to the action's `1.88.0` version
  branch, which has no `toolchain` input, so `with: toolchain: stable` was
  silently ignored and the job installed 1.88.0 (a duplicate of the MSRV job).
  The stable, coverage, and fuzz jobs now pin `@master`, which declares the
  input and honors the requested toolchain. Found by a workflow audit.

- **The `install.sh` installer refuses to run without a verified signature.**
  It previously fell back to unsigned checksums with a warning when
  `SHA256SUMS.asc` or `gpg` was absent, so an attacker serving a modified
  release could strip the signature to disable enforcement. Signature
  verification is now mandatory (fail-closed); `IRLUME_INSECURE_NO_SIG=1` is
  the explicit, documented opt-out for installing without gpg.

### Security

- **`pam_irlume` no longer trusts `IRLUME_SOCKET` in a setuid context (local
  root fix).** The module is linked into setuid-root PAM stacks (`/etc/pam.d/sudo`
  under `--with-sudo`), which inherit the caller's environment. It resolved the
  daemon socket from `IRLUME_SOCKET` via `getenv`, so a local user could run
  `IRLUME_SOCKET=/tmp/evil.sock sudo …`, point the module at a fake daemon that
  always replies "granted", and gain root with no password or face. The override
  is now read through `secure_getenv`, which returns NULL under AT_SECURE, so the
  compiled socket path always wins in a setuid stack while the daemon and dev/test
  keep the override. Found by a pre-release security audit.

- **Self-heal marker hardened.** The `login.wired` reconcile marker is written
  0600 root-owned and trusted only when root-owned in production, so it cannot be
  planted by a non-root user to force `--with-sudo` wiring. reconcile also now
  checks the active display manager's own greeter (not any greeter), so a distro
  update that strips only the active greeter is actually repaired.

- **The self-hosted preflight runner no longer has any path to running fork
  code.** It triggered on `pull_request` behind a same-repo `if:` guard, but a
  `pull_request` run executes the fork's own copy of the workflow, so the guard
  text was attacker-editable and the real control was the fork-approval wall.
  Preflight now triggers on `push` instead, which a fork cannot fire against
  this repo at all, removing the untrusted-code path structurally. The
  self-hosted checkouts also set `persist-credentials: false`.

## [0.5.0] - 2026-07-21

Driven by a field-research campaign across 25+ sibling projects' issue
trackers (Howdy alone contributed 1,124 mined issues): the release fixes the
failure classes their users hit before irlume users can, hardens the
fingerprint path against everything the libfprint/fprintd corpus documents,
and stands up hardware-in-the-loop CI: a self-hosted runner with a real TPM
and IR camera that validates every change on silicon. That runner found and
fixed its first kernel-drift bug before this release shipped.

### Fixed

- **`fingerprint enable` no longer disables face auth with nothing wired on
  Arch-family distros.** On distros without authselect/pam-auth-update the
  command printed manual wiring instructions and then recorded
  `method=fingerprint` anyway, so the daemon stood face down while no module
  drove the fingerprint prompt: the box silently became password-only. The
  method now changes only after an active `pam_fprintd.so` line actually exists
  in `/etc/pam.d`; the same check guards the authselect/pam-auth-update paths,
  which can exit 0 without producing the line (e.g. a custom authselect profile
  lacking the feature).

- **Tier-1 signed-PCR sealing works.** irlume's strongest TPM tier (a
  `PolicyAuthorize` over systemd's PCR-signing key, the one that survives kernel
  updates without a reseal) never actually engaged. It loaded systemd's public
  key under the Null hierarchy, so the TPM rejected the resulting
  `PolicyAuthorize` ticket with `TPM_RC_VALUE`, and every UKI / systemd-boot
  host silently fell back to Tier-2 (pcrlock). Loading the key under the Owner
  hierarchy fixes it (the key's Name, which the sealed policy commits to, is
  hierarchy-independent, so the policy is unchanged). Verified on a real
  systemd-boot host, including a Tier-1 seal that unseals after a reboot.

- **The "irlumed is not running" guidance survives newer kernels.** Connecting
  to a stale daemon socket (daemon gone, file left behind) returns
  `ECONNRESET` instead of `ECONNREFUSED` on newer kernels (observed on
  7.1.4-zen by the self-hosted hardware runner); the client now maps both to
  the actionable start-the-daemon message instead of a raw errno.

### Added

- **Panic firewall in `pam_irlume.so`.** Every PAM entry point now runs behind
  `catch_unwind`; a panic anywhere in the module or a dependency maps to
  `PAM_IGNORE`, so the stack falls through to the password. Without it, a panic
  reaching the `extern "C"` boundary aborts the calling process (sudo or the
  greeter, since Rust 1.81), and the module's own dependency stack contains
  reachable panics. Crashing auth modules were the dominant lockout/fail-open
  class in the pre-2020 generation of face-PAM projects.

- **NIST known-answer test for the template envelope.** A CAVP AES-256-GCM
  vector (`gcmEncryptExtIV256.rsp`) is decrypted through the on-disk
  `nonce ‖ ciphertext ‖ tag` layout in the test suite, and the 28-byte framing
  overhead is pinned. An `aes-gcm` upgrade that changes the algorithm or the
  blob layout now fails CI instead of silently orphaning every encrypted
  enrollment (a sibling project nearly merged exactly that dependency bump).

- **Hardware-report issue template.** New GitHub issue form that asks for the
  machine/camera model, distro, and `irlume doctor` / `irlume detect` output up
  front, so camera and emitter quirks arrive with the data a fix needs.

- **`irlume fingerprint verify` and `irlume fingerprint reset`.** `verify` runs
  one interactive round against the enrolled prints and is offered
  automatically after every enrollment, catching the "enroll succeeds, verify
  never matches" sensor failure before the user relies on it at the greeter.
  `reset` deletes every print fprintd holds for the user (confirm-gated;
  `--yes` for scripts; refuses to delete without a terminal) and offers a fresh
  enrollment: the remedy for chip/host template desync after a Windows
  dual-boot enrollment, an OS reinstall, or a BIOS fingerprint wipe.

- **Fingerprint doctor checks.** `irlume doctor` now warns on: a stale fprintd
  device claim (the dominant post-suspend failure; finger prompts silently stop
  until `systemctl restart fprintd`), a vendor driver stack
  (open-fprintd/python-validity) owning the fprint bus name instead of stock
  fprintd, pam_faillock sharing a stack with pam_fprintd (a touch-sensor
  misread can burn every retry in seconds and lock the account), and
  pam_fprintd reachable from `sudo` while an SSH server runs (every remote
  `sudo` stalls up to 30s waiting on the local reader).

- **Real-hardware validation joins CI.** A self-hosted runner with a real TPM
  and a real IR camera now runs the TPM seal/unseal tests against silicon
  rather than a software TPM, and captures a live emitter strobe burst,
  nightly and on every maintainer pull request. The distinction matters: the
  Tier-1 sealing fix above is a bug class that passed software-TPM CI
  completely and only ever failed on real hardware. The universal `.deb` is
  also now installed and smoke-tested weekly on bare Debian 12/13 and
  Ubuntu 22.04/24.04/26.04 images, guarding the glibc floor the package
  promises.

- **IR capture negotiates beyond native GREY.** IR nodes that expose only the
  16-bit grey family (Y16/Y10/Y12) or only a packed colour container
  (NV12/YUYV) now work: 16-bit frames are converted with an effective-depth
  estimate (the V4L2 spec keeps sample data LSB-aligned and allows Y16 to
  carry as few as 10 real bits, so a fixed top-byte take reads such sensors as
  near-black), and NV12/YUYV nodes contribute their 8-bit luma plane. Y16-class
  nodes also classify as IR now instead of falling to Other, which silently
  demoted those machines to the RGB convenience tier. MJPEG-only IR nodes get
  an error naming what the camera offers. Validated against the reference IR
  camera (native GREY path unchanged, strobe capture intact).

### Changed (fingerprint plumbing)

- Every fprintd/busctl helper now runs under `LC_ALL=C`; the fprintd CLI tools
  are gettext-localized, so on a non-English locale the status parsing silently
  stopped working.

- Enrollment has a 120-second completion deadline (a wedged driver otherwise
  hangs the enroll forever), captures stderr, and maps each failure class to
  its own actionable message: reader claimed by another session, on-sensor
  storage full, reader disconnected mid-enroll, polkit refusal, no device.

- Listing enrolled fingers now distinguishes "no fingers enrolled" from "the
  listing failed" (stale claim, polkit refusal, readerless box;
  `fprintd-list` exits 0 in all of them). Found live: over SSH, polkit refuses
  the listing, and status/verify used to answer "no finger enrolled; run
  irlume fingerprint add", pointing exactly the wrong way.

- Stale-claim detection matches the D-Bus error names (never translated) in
  addition to the C-locale phrases, and multi-reader machines now report every
  reader's name instead of only the first.

### Changed

- **Existing seals climb to the strongest available tier automatically, with no
  re-arm.** After the fix above a machine that was sealed under a weaker tier
  upgrades on its own: the keyring seal on the next login, and the template key
  on the next face match. The upgrade fires only when a strictly stronger tier
  is available and the ladder round-trip-verifies it, so a machine already at
  its best tier does nothing. New enrollments seal at Tier-1 directly.

## [0.4.0] - 2026-07-21

Two batches: preempting camera and UX failure classes mined from other Linux
face-auth projects' issue trackers with research-grounded auth-policy hardening,
and a whole-codebase, CLI/TUI, and auth-pipeline audit. The matching and
liveness changes were confirmed on the KDE lock screen (face grants in a bright
room and in the dark) before release.

### Added

- **RGB pixel-format negotiation.** Capture now negotiates `NV12` in addition to
  `YUYV`, so cameras that expose only `NV12` work instead of failing at capture.
  A camera that offers neither (MJPEG-only) gets a clear up-front error and an
  `irlume doctor` diagnosis, in place of a cryptic "expected YUYV". `doctor`
  reports RGB decodability using the same format list capture actually decodes.

- **`irlume doctor` recognizes Intel IPU6/IPU7 cameras.** These expose no direct
  V4L2 node, so a bare "no camera" was misleading; doctor now names the sensor
  and points at the libcamera software relay, covering both IPU6 and IPU7 across
  the dkms and in-kernel drivers with a PCI-ID fallback. It also states the
  accurate limitation that the IR sensor is not exposed on Linux at all.

- **`irlume doctor` warns when a user is enrolled but no greeter is wired.**
  `authselect` / `pam-auth-update` can regenerate the PAM stacks and drop
  irlume; doctor now surfaces that state instead of leaving a silently
  face-less login.

- **Consecutive-failure throttle.** After a run of failed face attempts (5 by
  default, `IRLUME_RATE_LIMIT`) the daemon stops firing the camera on the
  gesture for a cooldown (30s, `IRLUME_RATE_COOLDOWN_SECS`) and PAM falls
  straight to the password; a grant resets it, and an empty frame (nobody
  present) never counts. A rejected real presentation counts, including a caught
  spoof, so an attacker cannot cheaply grind presentation attacks against the
  gate. This is a throttle, not the NIST SP 800-63B-4 §3.2.3 hard
  biometric-disable tier: the password is always the fallback and there is no
  account lockout. Applied on both the login/sudo and keyring-unseal paths.

- **Informed opt-in for the anti-spoof blink challenge at enrollment.** Every
  mainstream authenticator (Face ID, Android, Windows Hello) ships passive
  presentation-attack detection rather than an active challenge, so the blink
  challenge stays off by default; the enroll flow now surfaces the choice
  instead of leaving it a hidden flag. The TUI Settings screen toggles it in
  place with `[c]`, alongside the existing `[enter]` eyes-open toggle.

### Changed

- **First capture warms up and retries.** A suspend/resume can leave `uvcvideo`
  re-initializing when the first frame is requested; capture now warms the
  stream and retries so a resume does not fail the login outright.

- **`irlumed.service` stops promptly and runs sandboxed.** `TimeoutStopSec=10s`
  caps the stop wait so a package-upgrade restart cannot stall (the 90s-hang
  class seen elsewhere), guarded by a SIGTERM regression test. The unit also
  gains `NoNewPrivileges`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`,
  `ProtectSystem=full`, the `ProtectKernel*`/`ProtectControlGroups` set, and a
  `CapabilityBoundingSet` scoped to `CAP_CHOWN`/`CAP_DAC_OVERRIDE`/`CAP_FOWNER`
  (the caps it needs to own enrolled files to the user). `ProtectHome`,
  `PrivateDevices`, and `MemoryDenyWriteExecute` are deliberately left off
  (per-user `$HOME` state, camera and TPM access, the ONNX runtime's JIT).
  Validated live: the daemon starts, loads models, binds the socket, and raises
  no SELinux denials under the restrictions.

- **`docs/THREAT_MODEL.md`** documents that the on-demand empty-Enter gesture
  already supplies the deliberate intent (FIDO User Presence) a passive
  face-auth tool otherwise lacks for `sudo`, so privilege elevation needs no
  extra challenge beyond the gesture and the default liveness gate.

### Security

- **A remote (SSH) session no longer fires the local camera.** The camera is
  physically at the machine, so on an SSH login or an `sudo` inside an SSH
  shell, whoever is in front of the camera (not the remote user) would satisfy
  the face factor. The PAM module now checks `PAM_RHOST` (and the `SSH_*`
  environment markers) up front and returns `PAM_IGNORE` for a remote
  transaction, so the password or another factor authenticates instead. Always
  on, independent of how the stack is wired.

- **Stage-2 fusion weighs the RGB modality by its real brightness.** The
  cross-spectrum path passed a hardcoded RGB face brightness of 0 into fusion's
  quality weight, so fusion always treated RGB as if the room were pitch-dark
  and collapsed the fused score toward IR regardless of actual light. That
  weakened the "an impostor must fool both modalities at once" bound in bright
  rooms. `assess_full` now measures the real RGB face luma (as the RGB-only
  path already did); the liveness gate is unchanged.

- **The dark (IR-only) path enforces the per-user calibrated depth floor.** The
  RGB path already required the live frame to clear the user's enrolled
  3D-structure floor; the dark path used only the lenient global ratio, so a
  curved warm spoof sitting between the two could be rejected in lit conditions
  yet granted in the dark. The same floor now applies on both paths.

- **The daemon self-test is gated to root.** `SelfTest` fires the camera and
  returns raw liveness measurements (IR brightness, depth, glint), a
  spoof-tuning oracle; it now refuses a non-root peer like the other
  camera-bearing requests, which matters on the permissive-socket fallback.

- **Sealed key and recovery files are created at mode 0600 atomically.** They
  were written and then `chmod`-ed, leaving a brief window where the file
  existed under the default umask. The payload is TPM-sealed or
  passphrase-wrapped, so the window was low-value, but the file is now opened
  with the mode set so it is never momentarily wider.

### Fixed

- **The pcrlock PCR parser rejects malformed hex instead of panicking.** The
  same class already fixed in the PCR-signature parser existed in `tpm::hex32`,
  which sliced two bytes at a time with no guard: an odd-length or non-ASCII
  (multi-byte) value in `pcrlock.json` panicked the root daemon. It now rejects
  odd-length and non-ASCII input up front, mirroring `pcrsig::from_hex`.

- **A non-finite detector score can no longer hide the real face.** A NaN
  detection score passed the `< threshold` test (false for NaN) and then ranked
  highest under `total_cmp`, so a single NaN cell would win the top-face pick
  and shadow the genuine face, forcing a false reject. Non-finite scores are
  now dropped at decode.

- **A truncated IR frame degrades to a safe deny instead of panicking.**
  `mean_in_bbox` indexed the frame assuming `len == width * height`; a short or
  mismatched buffer from the camera would panic. It now length-checks once and
  returns 0 (read as "too dark") on a short frame.

- **A wrong-dimension stored template can no longer crash the daemon.** The
  cosine matcher assumed both embeddings were the same length (only a
  debug-time assertion), so a template whose dimension differs from the live
  probe (a swapped recognizer model, which the daemon allows with a warning, or
  a truncated file) indexed out of bounds and panicked the root daemon into a
  restart loop. Mismatched lengths now score a definitive non-match, so the
  account falls back to re-enrollment instead. The IR path already filtered by
  dimension; this covers the RGB and identify paths.

## [0.3.0] - 2026-07-19

### Added

- **`irlume uninstall` (CLI and TUI).** Removes irlume the way it was
  installed, in a lockout-safe order: it un-wires PAM and stops the daemon
  first so a box is never stranded mid-auth, disarms the keyring, wipes
  `/var/lib/irlume` and `/etc/irlume`, then removes the package through
  whatever installed it (`dnf remove`, `apt-get purge`, `pacman -R`, or
  deleting the source-installed files) and clears the residual repo files and
  systemd drop-in that a plain package remove leaves behind. The TUI requires
  a typed-word confirmation before it proceeds.

- **NixOS module.** `nixosModules.irlume` (in the flake, backed by
  `nix/module.nix`) wires the daemon, PAM, and per-greeter login and lock
  configuration declaratively; `docs/NIXOS.md` documents it.

- **Merge-aware enrollment in the TUI.** Enrolling a face the system already
  knows now adds the new scans to that profile instead of creating a second
  one; a face maps to exactly one profile. This brings the 0.2.1 CLI behavior
  to the TUI (issue #15), with a confirmation prompt before the merge.

- **`irlume models`: opt-in third-party liveness models** (the runtime shape
  of the issue #4 `nonfree-pad` idea). The catalog lists externally-trained
  models with real weight licenses that fail the shipped-stack provenance bar;
  irlume never ships or mirrors them. `sudo irlume models enable flir` shows
  the license, the provenance status, and the measured numbers, requires the
  model name typed back plus a y/N, downloads once from the publisher's
  origin, verifies the pinned sha256, and restarts the daemon; `disable`
  deletes the weights and reverts to the shipped stack. The daemon wires an
  enabled model as a deny-only cue on the lit IR frame: it can turn a Live
  verdict into Spoof, never anything else (unit-tested invariant), and it
  refuses weights whose checksum stops matching. First entry: the MIT-licensed
  DAMO FLIR IR model, which closes the vinyl-print gap above. `irlume doctor`
  reports the enabled model.

- Third-party PAD candidate evaluation (issue #4 follow-through):
  `docs/pad-results/2026-07-17-third-party-pad-candidates.md` measures the two
  externally-trained liveness models that carry real weight licenses on real
  deployment hardware. The MIT-licensed DAMO FLIR IR model catches the
  vinyl-print species that defeats the algorithmic gate (122/123 frames across
  two cameras vs the gate's 98.6% APCER) with a clean genuine side; Intel's
  CelebA-Spoof-trained `anti-spoof-mn3` saturates at "spoof" for genuine users
  under indoor lighting and is not listed. Eval scripts and score summaries in
  `benchmarks/pad-candidates/`.

- `docs/STANDARDS.md`: maps the biometric standards that apply to a device
  login system (ISO/IEC 30107-3, 19795-1, 24745, the Windows Hello bar,
  Android's biometric classes) onto irlume's committed evidence, states what
  is not claimed under each (no certification, no Hello-bar FAR, no 3D-mask
  resistance), and points every number at the artifact and reproduction path
  behind it.

- `landmark_dump` example (issue #4): captures a raw IR strobe burst and
  writes, per frame, the PGM plus a CSV of all 478 FaceMesh landmark
  coordinates and the IR brightness (3x3 patch mean) at each; the input a
  landmark-anchored relief prototype needs without writing capture/detect/mesh
  glue. Coordinates print at full f32 precision so offline re-sampling from
  the CSV reproduces the tool's own brightness values exactly (verified: 8604
  landmarks across 18 live frames, worst delta 0.0044 from decimal printing).

### Changed

- **Ambient-flooded IR scenes get an actionable rejection.** When the scene's
  own infrared is strong enough to starve the anti-spoof depth and reflectance
  cues (measured threshold: ambient 170 on the 0-255 scale; above it, 0/129
  genuine samples passed in the 2026-07-16 field session), the denial now says
  "too much IR light behind you (open sky, sun, or bright lamps); turn away
  from the light or use your password" instead of "looks 2D, not a 3D face".
  Same fail-closed verdict, honest reason. The sensor cannot tell what the
  source is, so the message names examples rather than guessing. The measured
  ambient level also joins the liveness debug traces.

- The daemon startup notice about stale IR templates fires only when dark/dim
  login is actually broken (no usable current-space templates), not forever
  after a completed re-enroll.

- README documents the measured outdoor operating envelope; packaging comments
  record the verified distro onnxruntime versions (Fedora and Ubuntu are all
  below irlume's 1.24 floor, so the bundle stays).

- ARCHITECTURE.md documents the IR strobe capture and the opt-in ambient
  subtraction path with its gates (previously only in this changelog);
  ADR-0001 gains the acceptance bar for a future learned PAD model, including
  the model-inversion criterion raised in issue #4.

- Every operator-facing knob is now documented: SETUP.md gains a configuration
  reference (the four `/etc/irlume` + `/var/lib/irlume` config files, camera
  selection precedence, and the daemon environment variables from
  `IRLUME_MODELS_STRICT` through the TPM overrides), DEVELOPMENT.md lists the
  sandbox path overrides and the nine cargo example harnesses, and
  DEBUGGING.md covers the per-camera liveness tuning thresholds. `irlume
  set-cameras` appears in `irlume help` (it was the TUI picker's hidden
  backing command, but it is also the only scriptable way to persist a camera
  pair).

### Fixed

- **On Arch, the IR emitter self-heals at daemon startup, and the PAM
  include-layout wiring is corrected.** The daemon re-applies the IR emitter
  enable on startup so a suspend/resume or a fresh boot does not leave the
  emitter dark, and the PAM include layout is wired the way Arch's stack
  expects.

- **The PCR-signature parser rejects non-ASCII hex instead of panicking.** A
  multi-byte UTF-8 character in a hex field split a byte boundary and panicked
  the root daemon's parser; it now rejects non-ASCII input up front. Found by
  fuzzing the signature parser.

- **TUI micro-audit fixes.** A full pass over the TUI produced deliberate
  `[y]`/`[n]` confirmations (a stray key no longer counts as "yes"), correct
  rendering of the merge and delete prompts, a static two-row footer with all
  live messages moved to a scrollable Activity panel, and scroll-handling
  fixes for the enroll and operation views.

- **The universal `.deb` works on Debian 12 (and now Ubuntu 22.04).** It was
  built on Ubuntu 24.04 (glibc 2.39), so on Debian 12 (glibc 2.36) dpkg
  installed it and then every binary failed to start with "GLIBC_2.39 not
  found"; the package declared no libc floor, so nothing refused. The build
  now runs on a debian:12 base (binaries reference GLIBC_2.35 symbols at
  most), the package declares `libc6 (>= 2.35)` so older systems get a clean
  dpkg refusal instead of a broken install, and `build-deb.sh` asserts the
  declared floor covers what the binaries actually reference so a future base
  bump cannot reintroduce this silently. Found by container-testing the
  install matrix on Debian proper. The v0.2.1 release asset was rebuilt and
  replaced in place (same source, same tag; only the build base changed).

- **`install.sh` GPG verification can actually fire.** The script verified
  `SHA256SUMS.asc` against a keyserver fetch of the pinned key, but no `.asc`
  was published with releases and the key was not on keys.openpgp.org, so
  every install silently fell back to HTTPS + SHA256. Releases now ship
  `SHA256SUMS.asc`, and the installer carries the pinned public key inline
  (same trust anchor as the already-pinned fingerprint), importing it into a
  throwaway GNUPGHOME, with no keyserver dependency, and the user's keyring is
  never touched.

- **The Arch PKGBUILD builds on a clean system.** `clang` joins
  `makedepends`: the V4L2 bindings are generated by bindgen, which needs
  libclang at build time, so `makepkg` on a machine without clang failed in
  `v4l2-sys-mit`. Found by a container dry run of the AUR install; dev boxes
  had clang installed and never hit it. (AUR updated as pkgrel 2.)

- **Arch update and install paths point at the AUR.** `irlume update` on a
  pacman install and the one-step `install.sh` both still referenced a
  `.pkg.tar.zst` release asset that stopped shipping after 0.1.x, so each
  ended at a missing download. Both now use the AUR package (live since
  0.2.0): the installer runs `yay`/`paru` when present and prints the
  `makepkg` steps otherwise, and `irlume update` shows the helper and
  helper-less routes.

## [0.2.1] - 2026-07-16

### Fixed

- **`irlume enroll` merges into the matching profile instead of refusing.** A
  face can never own two profiles, so when a capture matches an existing
  profile the only thing the old refusal ("this face is already enrolled
  as ...") accomplished was forcing the same scans through `add-scan` by hand.
  Now the captured scans are added to the matching profile (up to the 30-scan
  cap; a full profile still refuses), the per-enrollment IR calibration is
  refitted, and the reply says what happened. A novel face still creates a new
  profile, and a capture that matches two different profiles is still refused.
  This also makes `irlume enroll` work as the documented 0.2.0 upgrade remedy:
  the anti-mixing guard used to refuse upgraders, whose faces still match
  their old profile through the unchanged RGB path, exactly when they needed
  fresh current-space scans to revive dark/dim login. On 0.2.0 itself, the
  working paths are `irlume tui` (Profiles, improve) or `irlume enroll --reset`.

- **Enroll captures only what fits.** A one-scan probe decides whether the
  face merges into an existing profile and sizes the session from the free
  slots: a profile with 5 slots left gets a 5-scan top-up instead of a 10-scan
  session that discards half, and a full profile (30 scans) is refused after
  one scan instead of ten. A new face still gets the normal 10.

## [0.2.0] - 2026-07-15

> **⚠ Breaking: re-enroll needed for dark/dim login.** This release removes the
> IR adapter (see Removed). Face profiles enrolled under 0.1.x have IR templates
> in the old adapter's embedding space, which no longer matches. **Bright-light
> (RGB) face login keeps working**, and any mismatch falls back to your password
> as usual, but **dark/dim (IR) login stops until you re-enroll**: run
> `irlume enroll`. Nothing else is required and no data is lost.

### Added

- **Detection cascade: BlazeFace short-range rescue.** YuNet stays the primary
  detector; when it finds no face (measured on saturated outdoor-walking frames:
  76.9% detected), a BlazeFace short-range pass runs and FaceMesh refines its
  box into the 5 alignment points. The cascade detects 98.5% of those frames
  while never firing when YuNet succeeds, so easy detection is unchanged (LFW:
  0 rescues, identical accuracy). Both models are Apache-2.0.

- **FaceMesh upgraded to the 478-point FaceLandmarker mesh** (256px), converted
  from Google's Apache-2.0 `face_landmarker.task`. Measured 28% better eye
  accuracy on CBSR ground truth (NME 0.0378 → 0.0273). The loader auto-detects
  the input size and accepts either the 468 or 478 generation.

- **Per-enrollment IR calibration (ADR-0004).** A ridge-regularized linear map
  fitted on-device from each user's own consented scans, pulling IR embeddings
  toward their RGB space; it activates whenever no global adapter is loaded and
  ships no weights (no license surface). Replaces the research-only-trained
  `ir_adapter.onnx` (now removed, see below).

- **Presence grace window after the consent gesture.** After the blank-Enter
  gesture, capture retries while no usable face is in frame so walking up or
  settling still authenticates: ~15s for login/lock, ~5s for `sudo`/`su`
  (`IRLUME_GRACE_MS` overrides). Only presence-class failures retry, never a
  below-threshold match (FAR-neutral by construction).

- **IR-template embedding-space tagging** so a future adapter swap/removal fails
  loud ("re-enroll") instead of scoring across embedding spaces.

### Removed

- **`ir_adapter.onnx` dropped from the repo and every package (ADR-0004).** Both
  versions that ever shipped were trained on the CBSR NIR (OTCBVS dataset 07) and
  Oulu-CASIA NIR academic datasets, whose licenses cover research/education only;
  bundling them conflicted with the commercial freedom GPLv3 grants downstream, so
  the shipped stack is now MIT/Apache-2.0 only. The default IR path is raw AuraFace
  plus the per-enrollment calibration above, which the ADR's own measurements show
  is also the better default (the global adapter slightly *worsened* every unseen
  identity). The optional `--adapter` / `IRLUME_IR_ADAPTER` hook remains for a
  user-supplied clean-licensed adapter. **Upgrade note:** an enrollment made
  against the old adapter is tagged with its embedding space and must be
  re-enrolled after updating; the daemon refuses to match across spaces.

### Changed

- Enabled the cargo-deny license gate (`check licenses` in CI) with a curated
  permissive + GPL-compatible allowlist; no non-commercial or AGPL/SSPL license
  is permitted in the dependency tree.

- Dropped the unused `ndarray` dependency (the `ort` bridge only used the tuple
  tensor API), trimming the build; reduced per-match string allocation in the
  argmax path. No auth-decision, threshold, or model change.

- Added a Microsoft trademark disclaimer for the descriptive "Windows Hello"
  references.

## [0.1.5] - 2026-07-12

### Added

- **Tier 2 TPM sealing via systemd-pcrlock.** On a machine where the admin has
  run `systemd-pcrlock make-policy`, new seals bind to the pcrlock NV index
  (`TPM2_PolicyAuthorizeNV`). A firmware or Secure Boot update then needs one
  `make-policy` re-run instead of a re-arm, and the sealed password keeps
  releasing. Sealing tries Tier 1 (signed PCR policy), then Tier 2, then the
  literal PCR-7 seal, and round-trip-verifies each candidate before trusting
  it, so a policy that cannot unseal on the current boot never holds the
  secret. Existing envelopes are untouched until the next arm or reseal.

- `irlume status` and the TUI keyring panel now name the seal tier and warn
  when the bound PCRs have drifted since sealing. This uses a new daemon
  `KeyringInfo` request; against an older daemon both surfaces fall back to
  the previous armed yes/no display.

- `irlume diag` reports whether a pcrlock policy is provisioned and which NV
  index new seals would bind to.

- The daemon log names the exact remedy when a PCR drift locks face
  authentication (re-arm for a literal seal, `make-policy` for pcrlock).

- TPM fault-injection test hooks and ignored real-hardware tests covering
  pcrlock seal/unseal, drift, and the seal-tier ladder.

### Changed

- The `tss-esapi` dependency builds from the `irlume-patches` branch of our
  fork: tss-esapi 7.7.0 plus the `PolicyAuthorizeNV` wrapper (upstream merged
  it in 2024 but never shipped it in a 7.x release) and upstream PR #530's
  session-handle leak fix. `Cargo.lock` pins the exact commit.

- IR ambient subtraction (opt-in via `IRLUME_IR_AMBIENT_SUBTRACT=1`) reworked
  its gate against a real sunlight dataset. Under strong ambient IR the sensor
  saturates and a genuine strobe compresses to a gap of ~8-10, so the old
  fixed gap of 20 blocked subtraction in exactly the sunlit captures that
  needed it; the strobe threshold is now the sensor-noise floor (8). After
  subtracting, the result must retain enough mean signal (12) or the raw lit
  frame is kept, so a bright pedestal that collapses the subtracted frame can
  no longer hand a blank image downstream. On 33 genuine bursts this lifts the
  IR depth cue over its floor in 7 more cases with no regression to any that
  already passed. Still opt-in: enabling it by default needs flat-spoof
  captures under the same light and a re-enroll so the per-user floor matches.
  A new `IRLUME_DEV=1 irlume suncal <det> <dir>` tool scores such a dataset.

### Fixed

- TUI: the Activity-history scroll (PgUp/PgDn) now works during a running
  operation and mid-enrollment, and the Welcome screen's `[i]` identify key
  works in the default view; both were previously swallowed by the panel's
  key handling.

- A pcrlock policy that covers zero PCRs is refused at seal and unseal time;
  binding a secret to it would give no measured-boot protection.

## [0.1.4] - 2026-07-07

A distribution and self-update release: face authentication itself is
unchanged; this makes installing and updating irlume smooth on every distro.

### Changed

- **`irlume update` is fully adaptive.** It reports the version your package
  manager has installed, detects the exact channel it came from (Copr,
  PPA, the GitHub `.deb`, the pacman package, or a source build), matches the
  release asset for your CPU architecture, and only offers a download that
  exists: no more dead links or steering an Ubuntu derivative to a PPA
  that can't serve it.

- **Two Ubuntu lanes.** The PPA carries the current Ubuntu LTS (native,
  auto-updating); every derivative (Mint, Pop!_OS, Zorin, elementary) uses the
  universal `.deb` below: one binary that installs on Ubuntu 24.04 and newer.

- Declared minimum Rust is now 1.88 (the real floor, via the ONNX Runtime binding).

### Fixed

- Arch: `git lfs pull` fetches the model weights correctly under `makepkg`.

- PPA source builds pack a deterministic orig tarball.

### Downloads: which asset do I need?

Prefer your distro's repo (`dnf` / the PPA / the AUR-style package) so updates
arrive automatically; these assets are direct downloads for everyone else.

- **`irlume_0.1.4_amd64.deb`**: Debian and Ubuntu derivatives. Built on the
  oldest supported Ubuntu base, so this single file installs on Mint, Pop!_OS,
  Zorin, elementary, and any newer Ubuntu (`sudo apt install ./…`).

- **`irlume-0.1.4-1-x86_64.pkg.tar.zst`**: Arch Linux (`sudo pacman -U ./…`).

- **`irlume-0.1.4-1.fc44.x86_64.rpm`**: Fedora, the main package
  (`sudo dnf install ./…`). The [Copr](https://copr.fedorainfracloud.org/coprs/archledger/irlume)
  is the auto-updating Fedora channel and pulls the SELinux policy in for you.

- **`irlume-selinux-0.1.4-1.fc44.noarch.rpm`**: the SELinux policy companion for
  the Fedora RPM. Fedora enforces SELinux by default and the login greeter can't
  reach the daemon without this module. It's a *weak* dependency, so a local
  `dnf install ./main.rpm` won't pull it automatically; install it alongside the
  main RPM on an enforcing system. It's `noarch` because the policy is
  architecture-independent (that's also why it's a separate package, not baked
  into the `x86_64` RPM).

## [0.1.3] - 2026-07-07

Display-manager coverage, new diagnostics, security hardening, and a much
friendlier guided enrollment.

### Added

- **Every major login manager is now profiled** for consent-driven face auth:
  GDM (on-demand on GNOME ≥ 46, face-first below), SDDM, LightDM (gtk + slick),
  greetd, COSMIC's greeter, and KDE's Plasma Login Manager, each wired to the
  behaviour its greeter supports. Face is **on-demand** by default:
  leave the password empty and press Enter; typing a password never starts the
  camera.

- **`irlume logs`**: every face-auth journal line (daemon, PAM grantors, keyring
  modules) in one view, with `-f` / `--since`. **`irlume logs debug
  on|off`** toggles per-stage pipeline tracing (`IRLUME_LOG=debug`) for
  diagnosing a failed or slow login: capture timings, liveness cues vs
  thresholds, match scores. Numbers only; never frames, embeddings, or secrets.

- **Directional enrollment guidance**: the framing guide now tells you which way
  to turn ("Turn your head left") and tilt ("Lift your chin"), and **auto-
  calibrates the frontal pitch neutral per user/camera** so the coaching centres
  on wherever a level face reads on your hardware. Fresh enrollment now captures
  **5 scans** (was 3).

- A per-tab **hint bar** in the TUI so a first-time user always knows what a
  screen is for and which key to press. `docs/DEBUGGING.md` scrutineer's guide.

### Security

- **1:N `identify` and identity verification are peer-authenticated**: a
  non-root caller is scoped to its own account (root keeps the cross-user
  search), closing a similarity-score oracle on a world-connectable socket.

- **Journal deny lines are redacted** with tracing off: denied-attempt scores
  quantize to one decimal and cue measurements are stripped, so the system
  journal can't be used as a spoof-tuning oracle. Exact values still reach the
  session's own TUI/CLI for false-reject coaching.

### Fixed

- **Enrollment enforces frontal framing at capture, not just before the
  countdown**: drifting off-angle during the 3-2-1 re-frames instead of saving
  a bad-angle template.

## [0.1.2] - 2026-07-05

First-run smoothness release, driven by a screen-recorded fresh-install test
on Fedora: install → `irlume tui` → press `[e]` → enrolled → `[w]` → wired,
with no terminal detours.

### Fixed

- **Fresh installs work immediately**: the Fedora package now enables and
  starts `irlumed` at install (systemd preset + scriptlet), matching what the
  Arch and Debian packages already did. Previously the daemon shipped disabled
  and the first enrollment failed with a cryptic `os error 2`.

- **SELinux**: `dnf install irlume` now pulls the policy subpackage in by
  default (weak dependency), and both the subpackage scriptlet and
  `irlume login enable` restart the daemon after loading the module; the
  already-bound socket kept its pre-policy label, which silently blocked the
  confined greeter until the next reboot.

- `sudo irlume login disable --apply` now always unwires `/etc/pam.d/sudo`
  (the "undoes everything" promise was false unless `--with-sudo` was passed).

- Daemon-unreachable errors name the exact fix
  (`sudo systemctl enable --now irlumed`) instead of `os error 2`; the
  dry-run `login disable` no longer claims it removed the SELinux module.

- Security-audit hardening: enrollment saves are atomic (0600 temp + rename,
  no truncation on crash, no permissions window); the daemon zeroizes response
  buffers that may carry an unsealed credential; a cancelled sudo during the
  enroll fix no longer freezes the TUI; PAM-file restores keep admin edits
  made after wiring (strip-in-place unless the file is otherwise unchanged).

### Changed

- **TUI essential view**: the wizard shows only the setup path: Welcome →
  Enroll → Keyring → Recovery → Login wiring → Done. `[v]` reveals all tabs;
  Repair appears automatically when something fails.

- **Press `[e]` and it works**: enrolling with a stopped daemon now runs the
  sudo enable+start fix and resumes enrollment automatically.

- **`[w]` wires login from the TUI** (Done tab and Login-wiring tab); the Done
  dashboard gained a "login wiring" row and says "one step left" instead of a
  premature "All set".

- Enrollment guidance (glasses profile, appearance changes, sunlight) on the
  Profiles tab and in the README FAQ; THREAT_MODEL now states that the
  fingerprint companion has no presentation-attack detection of its own.

- New `irlume version` subcommand, and `irlume update` now detects how irlume
  was installed (Copr, PPA, release asset, source) and updates through that
  same channel.

## [0.1.1] - 2026-07-04

Packaging-only patch release: makes the Fedora Copr pipeline work end-to-end.
No functional changes to the daemon, CLI, or PAM module.

### Fixed

- **Fedora/Copr builds now succeed** (validated live in Copr): Packit jobs
  request build-time networking (`enable_net`) so cargo can reach crates.io;
  `Cargo.lock` is now committed so `cargo build --locked` works from release
  tarballs; the spec gained the missing `clang-devel`, `kernel-headers`, and
  `pkgconf-pkg-config` BuildRequires (bindgen for V4L2, pkg-config for
  tss-esapi); and the SELinux policy module is compiled from its committed
  `.te` source during the build instead of expecting a pregenerated `.pp`.

- Fedora users can install from Copr: `dnf copr enable archledger/irlume &&
  dnf install irlume`.

### Notes

- Arch (`.pkg.tar.zst`) and Debian/Ubuntu (`.deb`) packages are functionally
  unchanged from v0.1.0; the v0.1.1 release ships freshly built assets.

## [0.1.0] - 2026-07-03

First public release. Local infrared face authentication for Linux:
clean-BOM, TPM-sealed, engineered to meet or beat Windows Hello. The password
is always the fallback: no lockout, ever.

### Added

- **Privilege-separated architecture**: a thin `pam_irlume.so` module and
  `irlume` CLI are untrusted clients of a privileged `irlumed` daemon (the only
  component that touches the camera, IR emitter, models, templates, or TPM),
  over a `SO_PEERCRED`-authenticated Unix socket.

- **Clean model bill-of-materials**, all permissive & GPLv3-compatible, bundled:
  YuNet (MIT) detection, AuraFace 512-D ArcFace (Apache-2.0) recognition,
  self-built algorithmic IR liveness, and opt-in passive blink liveness via
  MediaPipe FaceMesh (Apache-2.0) eye-aspect-ratio.

- **Encrypted at rest**: templates are 512-D embeddings only (never images),
  AES-256-GCM encrypted under a key the TPM seals to boot state. Disk-theft
  tested: sealed data is undecryptable on another machine.

- **Hardware tiers**: IR camera → Secure (login, `sudo`, lock screen, keyring
  unlock); RGB-only → Convenience (screen unlock only); optional fingerprint
  companion factor.

- **TPM-sealed keyring unlock**: a face login unseals the login password and
  hands it to gnome-keyring / KWallet, so the wallet opens with no prompt.

- **Method/tier/login-manager-aware PAM wiring** (`irlume login enable`) for
  GDM, SDDM, and Plasma `plasmalogin`; opt-in, never auto-wired on install.

- **Guided TUI** (`irlume tui`) for enrollment, configuration, live status, and
  a Repair tab that detects and fixes common issues.

- **Packaging for all three families**: Fedora RPM (Copr/Packit), Arch
  PKGBUILD, Debian/Ubuntu `.deb` (nfpm). onnxruntime is bundled on Fedora and
  Debian/Ubuntu; Arch uses the system package.

### Security

- ISO/IEC 30107-3 PAD self-test tooling (`padcapture` / `padreport`) with
  per-species APCER / BPCER / ACER and exact-binomial confidence intervals.

- SO_PEERCRED + operation-class biopolicy gate on credential release (opt-in, off by default);
  bounded request size and read/write timeouts on the daemon socket.

### Known limitations

- Passive blink liveness is a deterrent, not a guarantee: a determined
  life-size glossy print can still slip through occasionally, and it does not
  cover glasses-wearers; every miss falls safely to the password.

- RGB-only laptops get the Convenience tier by design (face never releases
  credentials).

- Not lab-certified: self-tested against ISO/IEC 30107-3, no paid iBeta pass.

[Unreleased]: https://github.com/archledger/irlume/compare/v0.17.1...HEAD
[0.17.1]: https://github.com/archledger/irlume/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/archledger/irlume/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/archledger/irlume/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/archledger/irlume/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/archledger/irlume/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/archledger/irlume/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/archledger/irlume/compare/v0.11.3...v0.12.0
[0.11.3]: https://github.com/archledger/irlume/compare/v0.11.2...v0.11.3
[0.11.2]: https://github.com/archledger/irlume/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/archledger/irlume/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/archledger/irlume/compare/v0.10.0...v0.11.0
[0.9.0]: https://github.com/archledger/irlume/releases/tag/v0.9.0
[0.8.1]: https://github.com/archledger/irlume/releases/tag/v0.8.1
[0.8.0]: https://github.com/archledger/irlume/releases/tag/v0.8.0
[0.7.2]: https://github.com/archledger/irlume/releases/tag/v0.7.2
[0.7.1]: https://github.com/archledger/irlume/releases/tag/v0.7.1
[0.7.0]: https://github.com/archledger/irlume/releases/tag/v0.7.0
[0.6.1]: https://github.com/archledger/irlume/releases/tag/v0.6.1
[0.6.0]: https://github.com/archledger/irlume/releases/tag/v0.6.0
[0.5.0]: https://github.com/archledger/irlume/releases/tag/v0.5.0
[0.4.0]: https://github.com/archledger/irlume/releases/tag/v0.4.0
[0.3.0]: https://github.com/archledger/irlume/releases/tag/v0.3.0
[0.2.1]: https://github.com/archledger/irlume/releases/tag/v0.2.1
[0.2.0]: https://github.com/archledger/irlume/releases/tag/v0.2.0
[0.1.5]: https://github.com/archledger/irlume/releases/tag/v0.1.5
[0.1.4]: https://github.com/archledger/irlume/releases/tag/v0.1.4
[0.1.3]: https://github.com/archledger/irlume/releases/tag/v0.1.3
[0.1.2]: https://github.com/archledger/irlume/releases/tag/v0.1.2
[0.1.1]: https://github.com/archledger/irlume/releases/tag/v0.1.1
[0.1.0]: https://github.com/archledger/irlume/releases/tag/v0.1.0
