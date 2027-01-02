# Changelog

All notable changes to irlume are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Log closed, measurement-free `IRLUME_LOG=debug` skip reasons
  (`ir-roi(proactive): skipped reason=<tag>` and full-frame recheck skips) when
  Round-1 proactive native-IR Face-AE ROI is enabled and skips a `Live` pair,
  distinguishing ambiguous BlazeFace rescues, PAD gates, face-fraction bounds,
  and saturation bounds without changing admission behavior (ADR-0048, Part of
  #1399).

### Changed

- Route security vulnerability reports to `security@irlume.org` (with the
  OpenPGP disclosure policy, public key, and WKD published at
  `https://irlume.org/security/#disclosure`) and Code of Conduct reports to
  `contact@irlume.org` across `irlume-cli` (`WHERE_TO_REPORT`),
  `scripts/install.sh` (including `die_verify()`), Arch and Debian/PPA package
  postinstall hooks, `.github/SUPPORT.md`, repository documentation, and the
  website (#1797, #1798).

- Remove the unreachable Fedora GitHub release-RPM fallback from
  `scripts/install.sh` (Fedora and Fedora Atomic releases ship through Copr),
  replace `fetch_wait` 10 Hz busy-wait polling with direct interruptible
  `wait`, cache `rpm-ostree status --json` once per installer run, and share
  one `mktemp_abs_dir` helper across download paths.

- Pin `packaging/debian/build-deb.sh` `--offline` and `--litert-capable`
  builds to the signed `0.22.0` Debian donor
  (`e70706a99b5beed68a6e62c3d01c890b1b31470ca9931e4e7793726c857cbcb4`),
  updating `scripts/test-deb-container-build.sh`,
  `packaging/debian/test-litert-backend-package.py`, and
  `docs/security/LITERT_OPT_IN_QUALIFICATION.md`.

### Fixed

- Harden `scripts/install.sh` across architecture, cleanup, packaging, and
  immutable-host edge cases: enforce `uname -m = x86_64` before
  `IRLUME_UPDATE=1`, delete partial downloads before publishing failed status
  so full `/tmp` filesystems do not leak download directories, reject INI
  continuation lines in `validate_copr_repo_file`, preserve no-downgrade and
  hold checks across broken and trigger-pending Debian states and repair
  unheld broken states non-destructively with `apt-get install -f` instead of
  `apt-get purge` (preserving `irlume-kcm`, conffiles, and
  `/var/cache/irlume`), import or document the pinned PGP signing key before
  Arch AUR builds, align the `rpm-ostree` JSON parser with `irlume-cli`
  (`requested-local-fileoverride-packages`, active `packages` filtering,
  `origin` container detection, pending/staged deployments, and linear-time
  scanning of large OCI `ostree.manifest` strings), route Fedora Rawhide Atomic
  to `fedora-rawhide`, check `sudo -n true` before `sudo -v` (preserving
  passwordless `NOPASSWD` workflows under `verifypw=all`) without swallowing
  `add-apt-repository` stderr, check DNF4/DNF5 `repoquery --queryformat` to
  avoid false Copr-outage errors when `IRLUME_FORCE=1` encounters a newer local
  Fedora RPM, refuse conflicting Arch `irlume-git` packages before downloading,
  reject RHEL/CentOS/Rocky/AlmaLinux/Oracle Linux upfront while keeping Nobara
  (`ID_LIKE="rhel centos fedora"`) routed to Fedora Copr, align Fedora Atomic
  local-RPM migration guidance across `scripts/install.sh`,
  `docs/user/IMMUTABLE.md`, and `irlume update` (`IRLUME_FORCE=1 sh install.sh`),
  enable `irlumed.socket` with
  `irlumed.service` only on fresh installs without re-enabling disabled units
  or printing "installed" on no-ops, fall back to `/usr/lib/os-release`, print
  read-only immutable-host guidance without requiring `sudo`, clear `CDPATH`
  and `os-release` variables cleanly, add `curl` connect/stall timeouts, and
  guard `ppa_serves` `mktemp` failures.

## [0.22.0] - 2027-01-01

### Added

- Add the immutable and atomic Linux user guide (`docs/user/IMMUTABLE.md`)
  covering Fedora Atomic Desktops, Universal Blue and custom `bootc` OCI
  images, NixOS, openSUSE Atomic (`transactional-update` and `/usr/etc/pam.d`
  overrides), SteamOS, Vanilla OS (`abroot`), and generic read-only `/usr`
  (`systemd-sysext`, including `--sysext-level` and non-`_any` version rules),
  with cross-links across `PLATFORMS.md`, `SETUP.md`, `DISABLE.md`,
  `APP-INTEGRATION.md`, `PACKAGING.md`, `docs/README.md`, `README.md`,
  `packaging/bootc/README.md`, and `scripts/install.sh`.

- Add bounded low-light / soft-frame coaching (`AttemptSituation::SoftLighting`
  -> `"soft lighting"` on failed RGB+IR and RGB-only frames with
  `rgb_sharpness < 50.0` after operational, framing, `IR source`,
  `high backlighting`, and `too dark` checks, mapped in `pam_irlume` to
  `"lighting is too dim or soft; add light on your face or use your password"`
  with zero PAD threshold changes and zero new PAM oracle leakage across denial
  kinds), log `rgb_bright=` (with `#222` `n/a` handling) on
  `liveness(cross-spectrum)` debug lines, and append read-only
  `V4L2_CID_SHARPNESS` (`0x0098_091b`, `"sharpness"`) to `IRLUME_LOG=debug`
  pre-tune RGB control snapshots without modifying Machine API schemas or
  writing camera controls (#1672).

- Add the default-OFF PAM/setuid-safe Tier-2 opt-in valve
  `irlume_common::config::tier2_challenge_enabled()` (`IRLUME_PHASE5_TIER2`,
  failing closed to `false` on unset, empty, unrecognized, or non-UTF-8 values),
  `V4L2_CID_GAIN` (`0x0098_0913`), and the opt-in non-clobbering RAII
  `ManualCaptureLockGuard` (`RgbCamera::lock_manual_controls`,
  `ManualLockTarget`, `ManualLockReport`) in `crates/irlume-camera/src/lib.rs`,
  without altering default capture, authentication, IPC, or PAM paths; formally
  defer headless display rendering and active `C_LR`, `SpecDiff`, and full-face
  NIR PLR auth gating (ADR-0053, ADR-0001 amendment 2026-12-30).

- Add the Phase 1A pure-Rust mathematical foundation, ISO/IEC 29794-5 quality
  telemetry spine, and four offline pre-ship ablation harnesses with zero
  production authentication-decision changes (`irlume-decision-fingerprint/2`
  preserved): add zero-dependency `f64` isometric `SO(d)` IR-to-RGB calibration
  (`IsometricCalibration::{GeodesicTransportV1, ProcrustesSubspaceV1}`,
  `fit_isometric`, `fit_isometric_with_caps`, MGS-CP QR, One-Sided Jacobi SVD,
  and skew-symmetric Cayley principal-angle clamping in
  `crates/irlume-core/src/calib.rs`) stored in downgrade-safe additive
  `FaceProfile.ir_calibs_v2` (`calib_v2_for` / `set_calib_v2_for` in
  `crates/irlume-core/src/storage.rs`, preserving legacy `IrCalibration` and
  the ADR-0004 untagged-IR provenance guard); add constant-time Q15/Q30
  matching primitives backed by `subtle = "2.6.1"` (`Q15Embedding`,
  `quantize_q15`, `dot_q30`, `cosine_q15`, `threshold_q30`, `ct_gt_i64`,
  `ct_ge_i64`, and `ct_select_best_q30` in `crates/irlume-vision/src/align.rs`);
  add MIT-licensed BSI OFIQ deterministic photometric and multi-scale focus
  covariates (`OfiqQualityMetrics`, `measure_ofiq_quality`, and 478-point
  polygon / 5-point fallback masks in `crates/irlume-vision/src/quality.rs`)
  paired with an Apache-2.0 MediaPipe 33-vertex `oDLT+LOST` 3D head pose solver
  (`Pose3D`, `solve_odlt_lost` in `crates/irlume-vision/src/pnp.rs`) wired
  strictly in memory (`Assessment.ofiq_quality` and privacy-bounded
  `IRLUME_LOG=debug` summaries) once per settled-PAD Live RGB frame and saved
  enrollment scan; and add `calib_ablation`, `q15_parity_audit`,
  `norm_quality_audit`, and `pitch_anchor_ablation` in
  `crates/irlume-auth/examples/` (ADR-0049, ADR-0004 amendment 2026-12-27).

- Add immutable Linux host detection (`ImmutableKind`) and atomic lifecycle
  support across `irlume-common` and `irlume-cli`: detect `rpm-ostree` /
  `bootc`, NixOS, SteamOS, openSUSE `transactional-update`, Vanilla OS
  `abroot`, and generic read-only `/usr` hosts; parse `rpm-ostree` and `bootc`
  status (separating `irlume`-specific staged reboots from unrelated base OCI
  updates), Copr `.repo` channels with safe single-section non-symlink removal,
  and `systemd-sysext` extensions; wire immutable-aware `update`, `update
  --check`, `uninstall`, `doctor` (`install-origin` pending-reboot warning),
  `support-report`, and `bitwarden` guidance while preserving Contract 1 JSON
  and 51-check KCM parity; and extend `pamwire` vendor lookup to
  `/usr/etc/pam.d` with fail-closed validation on dangling symlinks,
  directories, FIFOs, and oversized files.

- Add immutable-host routing and guards in `scripts/install.sh` (NixOS
  declarative `nixosModules.irlume` guidance, Fedora Atomic and Universal Blue
  signed Copr `.repo` validation and atomic `rpm-ostree` layering with
  `--uninstall` replacement, `--unchanged-exit-77`, verified release-RPM
  fallback, and `bootc` baked-image refusal, plus upfront guards for SteamOS,
  openSUSE MicroOS/Aeon/Kalpa, Vanilla OS, and generic read-only `/usr`), add
  the optional `irlume-bitwarden-polkit` noarch Fedora RPM subpackage with
  packaging parity checks, add the `packaging/bootc/Containerfile.example` and
  `packaging/bootc/README.md` recipe, and add the experimental unit-tested
  reproducible `packaging/sysext/build-sysext.sh` `systemd-sysext` image
  builder (#1764).

### Changed

- Parallelize hosted CI and coverage workflows across free `ubuntu-24.04`
  runners while preserving every required GitHub status check name, test floor,
  named guard, SHA pin, and line-coverage floor: split `ci.yml`'s monolithic
  MSRV `check` job into four parallel jobs (`check-lint`, `check-unit`,
  `check-camera`, `check-tpm-pam`) with shared `Swatinem/rust-cache` keys
  (`msrv-1.88-dev` and `msrv-1.88-release`, saved only on `main`) aggregated by
  the required `fmt · clippy · build · test` gate (`if: always()`, failing on
  `failure`, `cancelled`, or `skipped`); and shard `coverage.yml` into three
  parallel instrumented jobs (`coverage-workspace`, `coverage-camera`,
  `coverage-tpm-pam`) sharing one `msrv-1.88-coverage` cache key with
  `scripts/ci/coverage-shards.py` packing and merging `.profdata` and
  deduplicated workspace objects into the `coverage (hosted, line floor)`
  report job (`--fail-under-lines 87`).

- Remediate Phase 4A defects and shadow-wiring seams across `irlume-common`,
  `irlume-core`, `irlume-vision`, `irlume-camera`, and `irlume-auth`, add
  shared `secure_env`-backed controls (`phase4_guards_enabled()` for
  `IRLUME_PHASE4_GUARDS` default on, `phase4_shadow_telemetry_enabled()` for
  `IRLUME_PHASE4_SHADOW_TELEMETRY` default off), activate only the strictly
  non-denying `Phase2ShadowTelemetry.tightened_emitter_off_verdict` diagnostic
  field (leaving `radiometry.emissive_display_anomaly` and all live decisions
  unchanged), bound `1920x1080` Stage-B CPU shadow latency below `4.0 ms`
  (`2.965 ms` median on textured `1080p` RGB via deterministic `div_ceil` stride bounds with native 4-px chroma differences), isolate Phase
  4 shadow telemetry from enrollment (`Engine::in_enrollment`, ADR-0017), reuse
  precomputed Track 2.1 lock-in demodulation across `Phase2DeferredInputs`, and
  publish ADR-0052 plus the Phase 4B qualification report formally deferring
  all live Phase 4 actuation gates (ADR-0052 §1-§4, ADR-0001 amendment 2026-12-30, #1155, #1743).

- Activate exact algebraic 3-of-5 RGB ViT early-spoof short-circuiting
  (`irlume_auth::vit_vote_early_spoof_guaranteed`, preserving
  `vit_vote_denies`, `VIT_PAD_THRESHOLD = 0.55`, and the full 5-vote
  requirement for genuine grants) behind the shared PAM/setuid-safe rollback
  valve `irlume_common::config::phase3_pad_enabled()` (`IRLUME_PHASE3_PAD=0`),
  halting ViT-caught spoofs at Vote 3 or Vote 4 (skipping Votes 4-5 capture,
  Vote-4 speculative ArcFace, and Vote-5 Track 2.2 FaceMesh on managed pairs
  while withholding IR renewal and deferring to ADR-0019 `RuntimeUnavailable`
  when required IR PAD records an execution failure); fix three Phase 3A shadow
  defects (unknown-rail-only `flat_cross` washout gating, clipped `ui_pad` LLR
  and algebraic 3-of-5 spoof tracking in `SequentialShadowState` via
  `observe_pad_spoof_vote`, and `PadHardwareManifest::secure_dark_ir_only()`
  preserving `secure_rgb_ir()` MNAR tamper telemetry on lit frames); add
  `ConditionalCtmChannel::reset()`, `ParallelDriftGuardrail::reset()`, and
  read-only guardrail getters in `irlume-core`; and publish ADR-0051 plus the
  Phase 3B multi-corpus qualification report documenting the explicit deferral
  of active multi-cue PAD fusion, PSDA identity scoring, forward early-live
  acceptance, active CTM drift blocking, and online ACI (ADR-0051).

- Activate Phase 2 Track 2.2 deny-only near-field 3D-mesh NIR photometry
  (`IrSamplingSource::IrNativeMesh`) across paired RGB+IR (evaluated once on
  settled Vote 5 in multi-vote authentication and immediately on 1-shot
  `identify`, `assess`, `liveness_selftest`, enrollment, and
  `IRLUME_GRACE_MS=0`) and SecureDark IR-only paths (`settle_dark_liveness_and_trace`,
  `grouped_evidence_refusal`, and `assess_prepared` non-retry guard), denying
  flat and curved 2D spoofs only under joint L2 + robust Huber agreement
  (`delta_r2_quad < -0.45 && huber_loss_ratio_quad_over_3d < 0.42`) while
  keeping every abstention fail-neutral; add the single shared rollback valve
  `irlume_common::config::phase2_photometry_enabled()` (`IRLUME_PHASE2_PHOTOMETRY=0`
  disables both gating and default-on bounded strobe burst retention); add
  fd-bound Logitech BRIO (`046d:085e`) `250` ISP white-level rail capping in
  `irlume-camera` while preserving ADR-0031 unknown-rail fail-closed contracts;
  add compiled per-camera-class IR inverse-CRF lookup (`PowerGamma(2.2)` for
  8-bit IR, `Linear` for `Grey16`, preserving `CodeRange::Limited16To235` on
  `white_level == Some(235)`), unknown-rail-only `flat_cross` washout
  abstention (`tight_bright_frac > 0.15`), one-sided bilateral yaw support, and
  the in-frame forehead hair/bangs occlusion guard (`fh_med < 0.70 * mf_med`
  dropping to 3-zone mid-face support); and update `phase2_hw_capture`,
  `phase2_hw_replay`, and `phase2_ablation` harnesses with qualification report
  `docs/pad-results/2026-12-29-phase2b-photometry-qualification.md` (ADR-0050,
  ADR-0001 amendment 2026-12-29).

- Activate Phase 1B constant-time Q15/Q30 production face matching and exact
  `SO(512)` isometric IR-to-RGB cross-spectral rescue (`best_rgb` and
  `ir_match_in` in `crates/irlume-auth/src/identity_arms.rs`, eliminating
  secret-dependent `p.name.clone()` inside template scoring loops): pin
  `LIT_CROSS_SPECTRAL_BASE = 0.635`, `DARK_CROSS_SPECTRAL_BASE = 0.650`
  (`crates/irlume-core/src/lib.rs`), and `MAX_SECONDARY_ANGLE_RAD = pi / 4`
  (`crates/irlume-core/src/calib.rs`) from Gate 1-4 empirical ablations while
  keeping `ARCFACE_REF_112` alignment unchanged; wire `ir_calibs_v2` refresh and
  `ForgetRecognizer` cleanup in `irlumed` (`crates/irlume-daemon/src/main.rs`)
  and in-memory `SecondaryStore` `derive_isometric_calibs` derivation without
  changing on-disk `SecondaryProfileScans`
  (`crates/irlume-core/src/multi_camera/views.rs`); promote the decision grid
  digest to `irlume-decision-fingerprint/3` and update `arm_grid_fingerprint()`
  from `16edf23e552e480c8a92d99247078c676c989f576b3213e6afaa4cda6a12796d` to
  `0b94b98fe8ddb7dab16619bb6c7a98ee53e4cc708388168dec5a35254daab754` for
  Q15/Q30 scoring and cross-spectral arms; and update `ir_only_evaluation` to
  schema 5 and `ir_request_evaluation` to schema 2 with `cross_spectral_best`
  and `cross_spectral_centroid` `identity_acceptance` labels (ADR-0049,
  ADR-0004 amendment 2026-12-27).

### Fixed

- Harden TUI wallet/TPM observations, CLI `reseal`/`keyring status`/`recovery status`,
  shared CLI/TUI keyring helpers, and the Fedora Plasma keyring deploy script:
  restrict TUI `LightState::gather` `HasSealedPassword` fallback to exact legacy
  `"bad request"` / `"no such request"` replies and render armed `kind: None`
  envelopes with warning styling instead of green armed labels or blaming daemon
  age alone; keep TUI `tpm_presence()` at `Unknown` rather than `Absent` when no
  local `/dev/tpm*` node exists and daemon `RecoveryStatus` is unavailable;
  include `ondemand` and `# irlume-landing` in `scripts/deploy-keyring-unlock.sh`'s
  rendered `plasmalogin` PAM stack while keeping legacy revert compatibility;
  drop the redundant `HasSealedPassword` pre-probe in `irlume reseal` so
  authorization and NSS errors surface directly instead of `daemon unreachable`,
  and switch `reseal` to `prompt_login_password_for_reseal()` so terminal read I/O
  errors exit `1` while input errors exit `2`; deduplicate `keyring_metadata_with`,
  `secrets::provider_name`, and in-process `nixos::home_for_name` across
  `seal_storage`, `tui/observations`, and `gkr_session`; suppress the green
  checkmark in `irlume keyring status` when `kind` is `None`; and format
  `Response::Error` cleanly in `irlume recovery status`.

- Harden camera measurement validation, batch deadlines, rate gating, census
  probing, qualification caching, profile loading, multi-camera helpers,
  legacy trace FourCC compatibility, and grouped/identify auth paths: fail
  closed in `MeasurementRecord::evaluate_acceptance` on empty `rates` and reject
  per-role `rounds_failed` exceeding `arm_failed_rounds` in
  `MeasurementRecord::validate`; return `Error::DeadlineExpired` instead of
  `Error::Hardware` on expired deadlines in `sequential_batch` and
  `split_capture`; return `false` for empty `RateWindow::meets_floor` windows
  and clamp `RateWindow::with_capacity` to `RATE_WINDOW_CAPACITY`; skip
  device opens in `census` for virtual drivers and media-graph metadata-only
  nodes and share one V4L2 open per real node for formats and privacy state;
  cache `QualificationStore::has_concurrent_qualification_for_rgb_fourcc`
  scans by directory identity/timestamps with write invalidation; map
  `ErrorKind::NotADirectory` to `LoadError::NotADirectory` in `profiles`;
  preserve cancellation/hardware/storage errors past deadline in
  `Engine::finish_grouped` (shared by split and RGB-only grouped auth); check
  `LidState::Closed` in `Engine::identify_scoped` after
  `prepare_camera_request` applies device overrides; restrict space-padded
  `FourCc` `StreamContract` trace events (`Y8  `, `Y10 `, `Y12 `, `Y16 `) to
  trace schema 9 (`FourCc::is_graphic_only`) so legacy trace subscribers
  (schemas 1 to 8) remain decodable; and remove or test-gate
  unused/duplicated public wrappers across `sequential_batch`, `contracts`,
  `profiles`, `multi_camera`, and `irlume-auth`.

- Harden daemon retry-lock contention reporting, keyring envelope inspection,
  post-panic recovery, `ListProfiles` miss throttling, PAM `unseal wait`
  fallback, and `EINTR`-resilient child/socket waits: map `WouldBlock` on
  `<uid>.operation` in `Recovery::for_account` and
  `SecretVerification::for_account` to dedicated busy errors instead of blaming
  administrator setup, and move `RetryReset` availability and slot checks ahead
  of locking `<uid>.operation`; unify `has_sealed_password_for_account` and
  `keyring_info_with` onto a single-open `inspect_sealed_envelope` helper so
  concurrent `DisarmKeyring` unlinks report unarmed instead of armed/unreadable,
  and use `resolve_fresh` for root `KeyringInfo` when no UID is held; stop
  `unseal wait` immediately on `UnsealUnavailable` instead of looping for the
  full 20-second `WAIT_BUDGET`; share `irlume_common::client::try_wait_eintr`
  across client, PAM, and retry-recovery child waits and retry `poll` on `EINTR`
  in `retry_recovery::connection_active`; share `AttemptsFile` helpers inside
  `retry_throttle/recovery.rs` and remove the duplicate `is_remote_session`
  probe in `pam_irlume::deliver_keyring_secret`; deliver the synthetic
  `Response::Error("request failed")` reply before `rebuild_after_panic` and
  keep `Arbiter` occupied via `FinishGuard` / `ActiveWork::Rebuilding` until
  rebuild finishes (or unwinds); and apply `plain_rate_limited` to
  `Class::Status` (`ListProfiles` cache misses) queued to the worker.

- Harden V4L2 emitter locking, pinned symlink resolution, IR metadata pinning,
  ROI store publishing, XU length bounds, and helper deduplication in
  `irlume-camera`: acquire `flock(LOCK_EX | LOCK_NB)` before mirroring device
  permissions/ACLs onto camera emitter locks and refuse world-accessible locks
  pre-lock, resolve `/dev/v4l/by-id/*` and `/dev/v4l/by-path/*` aliases in UVC
  descriptor inspection and IR metadata sibling discovery, verify pinned fds and
  matching USB interfaces on IR metadata node opens while bounding
  `IlluminationLog` drain dequeues, key `RoiStoreSlot` locks on the stable
  camera synchronization key and recover from stale `EEXIST` temp files during
  publish, hold `stream_record::acquire` during IR emitter discovery alongside
  the emitter lock, reject empty or oversized XU lengths in `xu_query_device`
  and `ir_emitter::raw`, verify read-back after `try_documented_control`
  re-apply, remove uncalled `frame_interval_capabilities`, `capture_ir_streaming`,
  `capture_ir_sequence`, and `yuyv_exposure` dead code, and unify shared POSIX
  ACL, V4L2 metadata ABI, USB binding identity, and `CameraUnavailable` errno
  parsing helpers.

- Harden CLI/TUI camera controls, passive Doctor reporting, and source-install
  udev parity: install `packaging/udev/72-irlume-ir-nodes.rules` to
  `/etc/udev/rules.d/72-irlume-ir-nodes.rules` (`0644 root:root`) and reload
  udev rules (without triggering) in `scripts/install-host.sh`, remove the
  udev rule and reload rules during source `irlume uninstall`, and enforce
  parity in `scripts/check-packaging-parity.sh`; enforce
  `capture_blocked()` upfront and on confirmation across TUI camera-opening
  routes (`SC_CAMERAS` `c`/`s`/`t`, `SC_REPAIR` `l`, and F2 `camera-mode` and
  `camera census`); make TUI V4L2 control inspection (`start_v4l2_inspect`) use
  the shared 120 s diagnostics budget with cancellation on invalidation and exit
  plus `printable()` error scrubbing; preserve the RGB-only lock-screen
  sensor tier notice in passive TUI `DoctorSheet` on webcam-only hosts; require
  both `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` before overriding daemon
  camera selection in foreground `irlume doctor` and fall back to local
  `select_pair` / `select_rgb` discovery when the daemon is unavailable, still
  starting, or reports an empty cached `Health` selection (keeping passive TUI
  doctor probe-free); check output directory writability upfront in
  `irlume camera-tune --emit-record` and retain validated staged measurement
  evidence on late publication failures; reject
  extra or unknown flags on `irlume camera census` and `irlume camera-mode` with
  exit code 2; and consolidate duplicate camera-detail and word-wrap helpers in
  `crates/irlume-cli/src/tui/views/devices.rs`.

- Harden TPM core, keyring, endorsement, fuzzing, and EK anchor tooling:
  validate `pcrlock.json` NV index matching and super-PCR reconstruction before
  opening the TPM in `unseal_pcrlock()`; reject empty passwords upfront in
  `rearm_gnome_token()` before loading envelopes or touching the TPM; retry
  `getpwnam_r` on `EINTR` in `account::lookup()`; cache the storage key's TPM
  Name on `StorageKey` in `endorsement::find_storage_key()` so `activate()`
  does not call `read_public` on every EK certificate; expand the
  `sealed_envelope` fuzz target to run `from_slice`, `validate_version()`,
  `strength_rank()`, `TPM2B_PUBLIC`/`TPM2B_PRIVATE` parsing, `parent.name` hex
  decoding, and `PolicyKind::Authorized` RSA SPKI PEM parsing via
  `tpm::parse_envelope_fields()`; let `scripts/update-tpm-ek-anchors.py --add`
  re-activate URLs previously marked `retained`; deduplicate home-keyring
  probing in `kwallet::detect_kind_in_dir()` and `tpm::diagnose_pcrs()` /
  `diagnose_pcrs_on()` dispatch; and remove unused public `tpm::tpm_identity()`
  and `pcrsig::find_for_policy()` wrappers while narrowing
  `tpm::lockout_state()` and `tpm::storage_key_check()` to test-only
  `pub(crate)`.

- Harden camera selection, multi-camera authorization, rate amortization, and
  capture qualification: exclude hybrid built-in + external camera pairs when
  the laptop lid is closed in `select_bound_for_account_with_lid` and
  `standing_nodes_are_built_in`; reject backward wall-clock jumps in
  `EnrollmentAuthorization::validate_for` and persist
  `last_consumed_authorization_id` across `SecondaryStore` and `CommitIntent`
  so `ensure_not_consumed` blocks replayed add/remove authorizations; evict
  cached `rate_amortization` entries (including symlink-keyed paths) when
  `CameraInventory` retires, removes, changes, invalidates, or re-adds
  topologies on USB hotplug; accept space-padded V4L2 FourCCs (`Y8  `, `Y10 `,
  `Y12 `, `Y16 `) in `FourCc::new` while rejecting blank and control bytes;
  check `schema_version` and `policy_version` before full record
  deserialization in `CaptureQualificationRecord::from_json` and let explicit
  `irlume camera-tune` (`replace_attempt_with_publisher`) overwrite corrupt or
  schema-mismatched regular qualification files under lock while keeping passive
  loads fail-closed; and require `sequential.ir_mean >= 5.0` in both
  `ContentionReport::conclusive` and `QualificationAttempt::validate` so black
  or near-zero IR frames resolve as `Inconclusive` instead of
  `ConcurrentQualified`.

- Harden daemon camera seat enforcement, split-pair routing, startup
  requalification, helper fd hygiene, and CLI/TUI camera handling: periodically
  re-check `attempt_record::holds_an_active_seat` during non-root
  `PositionSession` and `EnrollmentSession` pumps so VT or fast-user switches
  immediately revoke off-seat camera sessions, and allow an admitted active-seat
  non-root `Class::Auth` lock screen to preempt an off-seat non-root
  `Class::Camera` job in `arbiter`; fix `Engine::may_select_account_camera` to
  check an admitted selected split pair in `cameras.conf` before falling through
  to ordinary `Fresh`/`Automatic` checks when an ordinary pin line is also
  present; dispatch the startup `irlume-requalify` freshness check through
  `arbiter.submit_background` with shutdown cancellation, current engine pair
  lookup, and `LidState::Closed` skipping for built-in cameras; stage
  `irlume camera-tune --emit-record` through a private `FreshArtifact` under
  `state_dir()` so AppArmor-confined `irlumed` writes inside `/var/lib/irlume`
  before the CLI publishes the validated user destination with `SecureArtifact`;
  match split camera pairs across two distinct `CameraCandidate` entries in TUI
  inventory checks (`observed_ir_pair`, `caps.ir_pair`, and
  `ConfiguredPairIdentity` hotplug confirmation invalidation when
  `split_trust == Some(true)`); make foreground `irlume doctor` prefer daemon
  `Health` camera selection (including RGB-only and split pairs) unless both
  `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` are set, falling back to
  `select_pair` and `select_rgb` when the daemon is unavailable, still
  starting, or reports an empty cached selection; and mark inherited fds `>= 3`
  close-on-exec in `pre_exec` for daemon helper spawns (`token_delivery`,
  `users`, `retry_recovery`).

- Harden CLI `reseal`, PAM token stack inspection, NixOS lock-screen PAM
  placement, and TUI recovery parity: refuse unidentified armed envelopes
  (`armed: true, kind: None`) in `irlume reseal` regardless of whether the
  reply came from `KeyringMetadata` or legacy `KeyringInfo` fallback, and
  handle `Response::TokenSealed` explicitly instead of dropping a minted token
  or falling through to a generic error; route `pamwire::token`
  `stack_delivers` and `tokens_a_restore_strands` through `read_stack_file` so
  FIFOs, special files, and oversize stacks fail closed without blocking; run
  `scanStack` on trailing rules (`order >= unsealOrder`) in NixOS `lockResult`
  so `required`/`requisite` 2FA or policy gates after `sufficient pam_irlume.so`
  are rejected while preserving standard lock-screen modules (`pam_unix.so`,
  `pam_deny.so`, `pam_fprintd.so`, `pam_kwallet*`, `pam_gnome_keyring.so`,
  `pam_oo7.so`); and gate TUI Diagnostics `Recovery backstop` and the Recovery
  screen on `enrolled_known()` so enrolled plaintext templates on a TPM host
  warn with a recovery fix and confirmed empty stores render
  `"no enrollment yet"`.

- Harden V4L2 camera control reads, descriptor inheritance, udev polling,
  daemon emitter setup, lease stream refcounting, UVC emitter restoration,
  override memoization, and POSIX ACL mirroring in `irlume-camera` and
  `irlume-daemon`: replace unchecked `v4l::Device::control` reads with a safe
  `VIDIOC_QUERY_EXT_CTRL` and `VIDIOC_G_EXT_CTRLS` helper, query privacy
  directly on the already-open IR device during dark or saturated bursts
  instead of re-acquiring the camera lease, enforce `FD_CLOEXEC` and
  `O_CLOEXEC | O_NOFOLLOW` on V4L2 video and metadata opens, retry `EINTR` in
  udev monitor polling and event draining, route daemon `SetupIrEmitter`
  through `setup_ir_emitter_with_control` so `irlumed` never overwrites
  process-wide signal handlers, unify `CameraLease` state and stream count
  under one mutex without clobbering terminal states, read `GET_CUR` before
  retiring `UvcMode` stream records so transient read errors do not burn
  `restore_attempts`, stop memoizing transient override failures or holding
  the override memo lock across re-applied USB ioctls, and tolerate `ENOTSUP`
  POSIX ACL queries and absent-ACL removals in `emitter_journal`.

- Harden TPM, keyring helper, and recovery-crypto internals: enable the
  `zeroize` feature on `sha2`, `aes`, `cfb-mode`, `hmac`, `aes-gcm`, and `argon2`, lock
  key buffers with `memlock::lock_slice` before writing secret bytes in
  `crypto::generate_key` and `recovery::derive_key`, and pass a
  `Zeroizing<Vec<argon2::Block>>` working buffer to
  `Argon2::hash_password_into_with_memory`; call `harden_process()` inside
  `helper_priv::enter_user()` immediately after `drop_privileges()` before
  capability clearing and NSS `getgrouplist()` verification; flush the
  transient SRK unconditionally when `evict_control` fails in
  `load_or_create_srk`; pass `-no-CApath` and `-no-CAstore` to `openssl verify`
  in `scripts/update-tpm-ek-anchors.py`; read `pcrlock.json` through
  `envelope::read_bounded` (16 MiB cap) and `tpm2-pcr-signature.json` via a
  bounded non-blocking regular-file reader (1 MiB cap, preserving symlinks),
  and load signatures before `open_context()` in `unseal_authorized()`; and
  reject unsupported DRTM PCRs 17 to 22 in `PcrlockJson::binding()`.

- Harden PAM helper hand-off, secret IPC serialization, and daemon keyring/retry
  account pinning: replace `Stdio::piped()` stdin in `pam_irlume`'s GNOME
  keyring and KDE wallet helper launchers with `UnixStream::pair()` written via
  explicit `send(..., MSG_NOSIGNAL)` so early helper exits return `Input` (or
  preserve `WalletHandoff::NotReady` on `SESSION_NOT_READY_EXIT` `EPIPE`)
  instead of terminating a `SIG_DFL` PAM host with `SIGPIPE`; share exact-size
  two-pass zeroizing JSON serialization (`irlume_common::secret_json`) across
  `client::serialize_request`, `reply_encoding`, and
  `operation_authorization::request_binding` and deserialize `SecretBytes` via
  a pre-sized 256-byte `Zeroizing<Vec<u8>>` visitor that grows by explicit
  zeroized buffer replacement; validate envelope UID ownership in
  `admit_unseal_password_request` so recycled-UID stale envelopes return
  `Response::UnsealUnavailable` without charging `FaceAttempt`; fail closed on
  unresolved accounts in startup `unseal_keyring`; pin numeric UIDs in
  `Recovery::for_account`, `SecretVerification::{for_account,clear_for_account}`,
  `retry_recovery`, and daemon secret handlers; deduplicate secret-throttle
  settlement into `settle_secret_gate` and release pending reservations instead
  of burning strikes on non-verification backend aborts across `SealPassword`
  (including unverifiable `/etc/shadow`), `ReleaseTokenForDisarm` (`Error::Io`),
  and `RecoveryRestore` (`Error::Tpm`/`Error::Io`); re-check
  `refuse_moved_account` immediately after `password_matches_login` for all
  `SealPassword` secret kinds; and skip redundant `pregate` and non-status
  `dispatch_status` calls across `serve_peer_until`, `retry_recovery`, and
  worker dispatch to eliminate unnecessary NSS helper forks.

- Harden TUI startup theme probing, enrollment calibration feedback, and
  boot-time PAM reconciliation observed during live Fedora Kinoite 44 testing:
  raise the DA1-fenced OSC 11 probe ceiling in `crates/irlume-cli/src/tui/theme.rs`
  from 100 ms to 350 ms with a 150 ms in-flight escape completion grace (and
  `EINTR`-safe remaining-budget recomputation) so slow cold-starting terminals
  (such as freshly opened Konsole) finish draining without leaking late OSC
  replies into crossterm as stray keystrokes; show a calibration detail line
  during TUI enrollment while waiting before scan 1 for the one-time
  capture-qualification check (immediately when fresh pair-matched
  `capture_mode` is unmeasured or inconclusive, or after 3 s on IR-capable
  hosts when no live capture-framing event has arrived yet, suppressing the
  hint on RGB-only or already-qualified pairs and latching it off once live
  capture framing begins); extend `pamwire::wait_for_daemon_start` to tolerate
  up to 10 s of consecutive transient socket timeouts while `irlumed.socket`
  waits for `irlumed` to enter its accept loop and wait up to 60 s while
  `irlumed` reports starting, preventing boot-time `irlume-reconcile.service`
  races; and document waking the idle clock screen on KDE `plasmalogin` and
  `kscreenlocker` before pressing empty Enter in `docs/user/DESKTOP-AUTH.md`.

- Harden `pamwire` vendor/DM detection, PAM include scanning, Arch `ly`
  diagnostics, and NixOS greeter/lock-screen wiring: follow symlinked vendor
  PAM files in `vendor_digest_now`; resolve NixOS/openSUSE generic
  `display-manager` units via `ExecStart`, handle masked (`/dev/null`, relative,
  and runtime `/run`) and dangling unit symlinks with `clamp_under_root`
  confinement; set `"ly"` `dm_profile` to `ondemand: true` and break the Arch
  `ly` `NoAnchor` `doctor` loop; support `/usr/etc/pam.d` in `recipe` and
  `kde-fingerprint` uninstall scans; handle `@INCLUDE`, `-@include`, and
  `[include]`/`[substack]` in `extract_pam_include`; unify `O_PATH` bounded
  file reads across `files.rs` and `token.rs`; accept GNOME 46-51 `ondemand`
  `gdm-password` recipes; fail closed on dangling `vendor: None` symlinks; and
  update NixOS `nix/lib.nix`, `nix/module.nix`, and `flake.nix` to allow
  non-required `pam_fprintd.so`/`pam_oo7.so`, compute lock `unsealOrder`
  dynamically via `slotBefore`, propagate `login.kwallet.forceRun` for
  `greetd`/`ly`, and cover all 10 `knownLock` screen lockers.

- Harden CLI keyring, `pamwire`, NixOS PAM wiring, and uninstall guards:
  verify `root_uid` trust boundaries and `O_PATH | O_NOFOLLOW` `(dev, ino, uid,
  nlink)` invariants before unlinking sealed envelopes during
  `irlume uninstall --keep-data` so unprivileged files cannot abort uninstall or
  bypass token protection, sanitize uninstall diagnostics with `terminal_safe`,
  harden `pamwire` `FpGreeter` inference and `/usr/etc/pam.d` fallback, fix
  NixOS flat-chain `pam_irlume` ordering comments and tests, gate recovery
  profile queries on unencrypted state, and update `irlume reseal` docs.

- Harden greeter PAM inspection, LightDM view/mirror handling, autologin
  detection, and user docs: harden LightDM executable validation and atomic
  mirror-symlink promotion with inode-verified cleanup, expand `@include`,
  `auth include`, and `auth substack` graphs in `at_include_login_allowed` to
  refuse gating `pam_nologin.so` rules, tighten autologin and remote-seat
  managed-start parsing, fix `pamwire` report accuracy, and document
  `omarchy-lock-password` and `hyprlock`/`swaylock` empty-input caveats.

- Harden runtime greeter and lock-screen authentication paths: check calling
  process logind session locality for `ServiceKind::ScreenUnlock` in
  `pam_irlume::is_remote_session` so logind-remote graphical sessions cannot be
  unlocked by the physical camera (remote control attached to the physical
  desktop session remains indistinguishable from local input; see
  `docs/security/THREAT_MODEL.md`); replace unbounded `loginctl` subprocesses
  and `/run/user/<uid>` fallback in `user_has_live_session` with a shared,
  zero-subprocess, `O_NOFOLLOW`-hardened `/run/systemd/sessions` regular-file
  reader shared with `irlume-daemon`, carry an optional daemon-resolved
  `Response::PasswordUnsealed.uid` so `pam_irlume`'s `kr` warm-session check
  uses `user_has_live_session_for_uid` with zero NSS calls in the PAM thread
  (falling back to an `ERANGE`-growing, `EINTR`-retrying `getpwnam_r` lookup
  only for older daemons); return `Response::UnsealUnavailable` on pre-camera
  automatic-camera and `biopolicy_enforced()` `ScreenUnlock` refusals while
  reserving `FaceAttempt` upfront before engine/enrollment preparation on both
  `Authenticate` and `UnsealPassword` (failing already-throttled accounts
  before worker/TPM prep and keeping prep errors or cancellations charged) and
  explicitly releasing only that pending reservation via
  `FaceAttempt::release_reservation()` on automatic-camera pre-camera
  route/policy admission refusals so unthrottled refusals do not burn retry
  budget or break `unseal -> verify` fallback when release succeeds (if
  pre-publish release fails, the recorded charge remains); allow non-root `Class::Auth`
  lock screens to preempt `ActiveWork::Background` camera classification in
  `arbiter`; and add backward-compatible opt-in `structured_errors`
  (`Response::UnsealDenied`) so armed greeters display numbers-free usability
  prompts and `unseal wait` stops immediately on terminal causes.

- Harden daemon, auth, and storage TPM/keyring handling (`#1771`): restrict the
  `ResealPassword` `wallet_salt_checked` gate to `KdeWalletKey` (and unreadable)
  envelopes so older clients can still reseal `LoginPassword` and
  `GnomeKeyringToken` seals; enforce envelope UID ownership in
  `HasSealedPassword`, `KeyringMetadata`, and `KeyringInfo` (reporting unarmed
  and skipping `tpm::diagnose_pcrs` on recycled or absent accounts, and failing
  closed on unresolved NSS lookups); add bounded, cancellable
  `EnrollmentStore::load_snapshot_bounded` and `load_snapshot_read_only_bounded`
  (backed by `UserStateLock::try_read_only` and overflow-safe deadlines) and
  signal cancellation in `PendingEnrollmentLoad::drop` so contended per-account
  locks do not stall the camera worker; replace unbounded `child.wait()` calls
  in `retry_recovery` with PID-reuse-safe bounded reaping that keeps the
  recovery admission slot held in the shared background reaper until exit;
  switch `password_matches_login` to zeroized `setting` buffers, reentrant
  `crypt_r` with a zeroized heap scratch buffer, constant-time hash comparison,
  and `ERANGE` mismatch handling; release only the current pending
  `SecretVerification` reservation (`release_reservation`) when `SealPassword`
  aborts on token-delivery contention, moved-account refusal, or transient
  TPM/I/O errors after `/etc/shadow` verification while still counting failed
  `recovery::unwrap` attempts; and deduplicate root-owned file ancestry checks
  between `token_delivery` and `retry_recovery` into `trusted_root_file`.

- Harden PAM keyring session delivery, OSTree `/home -> var/home` wallet
  detection, and unprivileged helper credential checks: block remote sessions
  in `pam_irlume` `open_session` unconditionally (never issuing
  `Request::UnsealKeyring` when `stashed` is absent); resolve verified
  root-owned top-level OSTree `/home -> var/home` aliases in `home_keyrings`
  and `kwallet.rs`; allow drifted non-root supplementary groups in
  `helper_priv::enter_user` `AlreadyTarget` while still rejecting unexpected
  `gid 0` (ADR-0003 amendment 2026-12-31); unlock KWallet alongside GNOME
  Keyring during `LoginPassword` session delivery and skip inside the
  `HELPER_BUDGET`-bounded `irlume-gkr-unlock` helper when `oo7` or absent
  `login.keyring` is verified after dropping privileges; keep
  `try_reseal_session` calling `ResealPassword` with
  `wallet_salt_checked: false` when salt lookup fails and restrict the daemon's
  salt-check refusal to `KdeWalletKey` and unreadable envelopes; share
  PID-reuse-safe `kill_bounded` with finite overflow fallback in
  `irlume-common`; and remove redundant
  envelope loads in `keyring::reseal_password` plus dead public keyring
  helpers.

- Harden core TPM 2.0 policy, handle, and endorsement handling: add balanced
  8-way nested `PolicyOR` tree support (up to 5 levels / 32,768 branches) to
  match systemd builds with nested `PolicyOR` `systemd-pcrlock` policies,
  replace truncated `GetCapability` handle scans with exact single-handle
  probes (`handle_present`), bind `read_pcrlock` once per seal to close TOCTOU
  races, consolidate `TpmReadiness` onto a single TPM context and inventory
  scan, restrict `PCR_MISMATCH_MARKER` tagging to actual policy failures
  (`TPM_RC_POLICY_FAIL`/`TPM_RC_POLICY_CC`), guard NV chunk reads and
  `OWNER_PERSISTENT` retirement checks, mark read-only status polls as not
  checking live DA-exempt sealing authorization (`da_exempt_auth_checked`) with
  conditional `doctor` retirement wording, validate `decode_hex` strictly with
  a PCR-signature fuzz seed, remove dead `tpm_pcrlock.rs` and `loader_identity`
  code, and wire the new `swtpm` regression tests into CI and coverage
  workflows.

- Fix `packaging/sysext/build-sysext.sh` SELinux labeling for SELinux-enforcing
  hosts (such as Fedora CoreOS and Fedora Atomic), where merging an unlabeled
  `mksquashfs -no-xattrs` sysext turned `/usr/bin` and `/usr/lib64` into
  `unlabeled_t` and broke `sudo` and confined services: add
  `--selinux-file-contexts PATH` (forwarding `--file-contexts=<PATH>` to
  `mkfs.erofs`, rejecting `--format squashfs`, `--dir-only`, and non-regular
  or unreadable paths), fail closed on known SELinux-enforcing `--os-id`
  targets unless `--selinux-file-contexts` or explicit
  `--allow-unlabeled-selinux` is passed, warn when building unlabeled
  `--os-id _any` images, and add unit coverage in
  `packaging/sysext/test-build-sysext.py`.

- Harden TUI target safety, pointer/modal physics, Linux console contrast, and
  CLI/TUI parity (`#1759`): scope Cameras context-menu Tune/Qualification
  actions strictly to the verified configured pair and display safe
  affected-target scope lines in confirmation modals; combine systemd drop-in
  state with live `Health.debug_logging_active` so active daemon tracing never
  reads `OFF`; replace `SetupUnavailable` `"nothing enrolled"` wording with
  actionable check guidance; disclose last-profile retirement and dual-backend
  (`Hybrid` + `LiteRT`) scope before F2 profile deletion/wipe; fix horizontal
  thumb-drag retargeting across all five lists, wheel tail-follow row sync,
  top-layer right-click and toast hit priority, compact `Ctrl+K` vanished
  notices, overflowing Input modal keyboard scrolling, resized `LogsDrawer`
  thumb anchoring, `Home`/`End` in scrollable sheets, empty-filter actions,
  inspector scroll resets, `TERM=linux` normal-intensity reversed chips and
  Braille-free viewfinder, and clean line-boundary Support Report preview
  truncation; upgrade `LogsDrawer` to source-aware `journalctl --all`
  selection (`Auth` vs `Helpers` with full greeter/locker and `pam_irlume_view`
  coverage); add Overview-to-Diagnostics focused deep-linking and worker-gated
  post-repair `"Checking again"` state unified across rows, summary counts, and
  category filters; and close CLI/TUI parity gaps (daemon reach, typed profile
  query failures, unconfirmed backend handling, `CheckReason::RequiresAdmin`,
  GNOME token drift/delivery prerequisites, unified TPM presence, camera-less
  Faces/Recovery maintenance, PAM `SurfaceReadState` and NixOS/LightDM guards,
  primary Refresh and stale secondary camera removal, `AuthTestSheet` policy
  verdicts, conditional `[e]` custom `grace_ms` entry and `config reset --all`,
  offline `Ctrl+K` saved camera controls, fingerprint-only first-run flow,
  `--name=<profile>` secondary camera target selection, and F2
  `--rgb-format`, `--concurrent --compare-formats`, `camera-tune --emit-record`
  / `--verify-record`, `login rollback --json`, `split experimental status`,
  admin `trace summary`, and `-90s` `logs --since` routes).

- Harden CLI reseal metadata parsing, NixOS uninstall guards, machine API error
  reporting, `journalctl` allowlists, `openat` filesystem traversal, and TUI
  `LogsDrawer` filtering (`#1765`): fail closed on malformed or missing
  `irlume reseal` metadata with CLI regression tests; refuse `irlume uninstall`
  upfront on declarative NixOS hosts with `nixosModules.irlume` removal
  guidance; bound TPM presence and machine API failure diagnostics in
  `docs/reference/MACHINE-API.md`; unify `journalctl` unit, core, and helper
  allowlists and bounded line/JSON parsing across `irlume logs` and TUI
  `LogsDrawer` with cached filtering, batched `poll()`, and shared scrollbar
  rendering; consolidate safe `openat` / `O_NOFOLLOW` traversal into
  `crates/irlume-cli/src/fs_walk.rs`; and document `forget-model` in
  `docs/reference/COMMANDS.md`.

- Harden liveness NaN/Inf fail-closed predicates, root-to-user helper
  privilege isolation, daemon idle power and resume hooks, and backend feature
  gating: rewrite `LivenessGate::evaluate_rgb_only` failure checks as positive
  pass predicates and guard non-finite metrics across calibrated, RGB-only,
  and IR-only paths; consolidate `harden_process` (`prctl(PR_SET_DUMPABLE, 0)`
  before `setrlimit(RLIMIT_CORE, 0)`), thread-safe `getpwnam_r` lookup,
  `enter_user`, capability clearing, and saved-ID/group verification into
  `irlume_common::helper_priv` and harden `irlume-gkr-unlock` before reading
  stdin; fix `irlume-common` background `Reaper` `Err(ECHILD)` spinning and
  permit leaks, expose `irlume_common::process::enqueue_reap`, and remove the
  duplicate reaper thread in `irlume-fingerprint`; keep `LogindMonitor`
  `PrepareForSleep(false)` resume hooks active under `ignore_lid_state=1`
  while applying `ignore_lid_state` in `observe()`; normalize bare relative
  filenames in `write_atomic_reporting_if` and `remove_durable`; gate
  `evaluate_tightened_emitter_off_guard` behind Phase 4 shadow eligibility and
  append `eoff=<tag>` to `format_phase2_telemetry_log` only when present;
  replace ~13.8 Hz idle timer polling in `PenaltyBox`, `LogindMonitor`, and
  `RoleClassifier` (via `CameraSupervisor` inventory-change `Condvar` waits
  preserving `SCAN_HELD` run spacing) with event-driven parking; and gate
  deferred research ablation modules behind default-off `ablation-research`
  and `pacman_shipped*` behind default-off `pacman-mtree` (enabled only in
  `irlume-cli`), removing `flate2`/`miniz_oxide`/`crc32fast` from `irlume-pam`
  and `irlume-daemon`.

- Harden daemon capture accounting, reply barriers, bounded fingerprint helper
  supervision, vision normalization, logging, and Arch packaging hooks: keep
  stale startup camera qualifications (`ContextChanged`) on the conservative
  sequential capture fallback without running automatic background emitter
  requalification until the user runs `irlume camera-tune` (matching ADR-0007);
  write `/var/lib/irlume/.reconcile-timer-armed` in
  `packaging/arch/irlume.install` and `packaging/arch-git/irlume.install` only
  when `systemctl enable --now` succeeds while preserving unit masks and warning
  once on migration failure; prevent `TraceStage::SpeculativeIdentityInference`
  from splitting concurrent `CaptureSpan` windows, sample diagnostic ring
  timestamps monotonically under the ring lock, and serialize per-account
  `LastAttempts` reads behind pending reply publication (`PublicationTracker`);
  enforce one shared deadline across `irlume-fingerprint` child completion,
  bounded pipe draining, non-blocking live output forwarding, and background
  reaping; isolate reopened-stream continuity counters from fresh camera
  openings and omit empty device prefixes in hardware errors; validate
  ONNX/LiteRT TTA fused embedding norms with an overflow-safe half-sum; track
  per-role support-probe capture independently of assessment; and surface
  accurate, sanitized diagnostics across PAM wallet handoff, LightDM cleanup,
  retry-throttle recovery settlement, keyring unseal stages,
  `irlume-gkr-unlock` timeouts, auth schedule retries, wait-loop admission,
  startup camera checks/ONNX prefetch failures, and rate-limited SW-TPM
  endorsement notices.

- Harden KDE Plasma 6 KCM status, diagnostics, login-wiring parity, and
  packaging plugin-version validation (`#1757`): gate admin-only diagnostics
  classification strictly on `reason: "requires_admin"` (and legacy
  permission-denied emitter details) so non-permission I/O and non-directory
  failures stay visible locally as actionable unknowns; relabel the share-safe
  clipboard action to `Copy check IDs and states` (keeping details out of
  clipboard bytes) and add an explicit `Open Diagnostics to create a support
  report` TUI handoff with `xdg-terminal-exec` detection and desktop-entry
  fallback guidance without automatic report creation or camera probes; elevate
  `camera.capture_blocked` above fingerprint-only mode and missing template-key
  states while suppressing unusable capture actions; guard KCM deep links
  against absent hardware or TPM (routing absent required fingerprint readers
  to Diagnostics, gating Wallet arm on TPM and eligible sensors, and handling
  IR-only zero-enrollment hosts cleanly); tailor RGB-only onboarding and status
  copy to eligible live-session lock screens; enforce recovery prerequisite
  checks consistently for `Change recovery passphrase`; warn when stored
  profiles report `enrollment.has_compatible_scans: false` while preserving
  unknown compatibility on older replies; distinguish privileged `sudo`/`polkit`
  `verify` trigger copy, NixOS declarative PAM ownership (`declarative_pam`),
  and governed remote-seat exclusions (`blocked_reason: "remote_seat_lightdm"`)
  on the Login page; enforce Machine API `contract_version === 1` across
  Diagnostics, Login, and Cameras pages; and add strict `kcm/src/kcm_irlume.json`
  `KPlugin.Version` parity verification with embedded drift tests to
  `scripts/check-packaging-parity.sh`.

- Harden CLI diagnostics, `support-report`, `logs`, `setup`, `recovery`,
  `keyring`, PAM wiring reports, `trace`, and Contract 1 machine API parity:
  share kind-aware wallet drift status between `keyring` and human `status`
  (restricting legacy `HasSealedPassword` fallback to exact unknown-request
  replies); propagate checked marker writes on both `pamwire` reconcile
  adoption paths; unify active login/lock surface decisions across `doctor`,
  `setup`, and `login status` (distinguishing unreadable, unmapped, NixOS,
  RGB-only lock-only, and remote-seat LightDM surfaces, adding trigger
  guidance, and checking GNOME token delivery prerequisites before password
  prompts); prepend a 3-line primary finding summary and local human-only
  recent-attempt/retry summary to `doctor`; split `setup` preflight across
  daemon connection, dependencies, camera readiness (`capture_blocked`
  precaution), tri-state fingerprint probes, and shared template-recovery
  prerequisites; stage `support-report` output artifacts before live probes
  with drop cleanup, unified 5 s / 1.5 s helper deadlines, nonblocking
  subprocess draining, tri-state AppArmor/probe provenance/install-origin
  confidence, `Now`/`Visible history` blocks, running split-pair opt-in
  rendering, and honest ready-empty sections without upgrading fallback
  completion without delivery proof; preserve `std::io::ErrorKind` in
  `camera diagnostics --json`; detect left-clipped `trace` stages and
  distinguish schema-absent vs unobserved IR exposure responses; stream
  `irlume logs` via bounded `--output=json` with source-aware unit/identifier
  and token-boundary filtering, ANSI/control sanitization, and `--follow`
  child cleanup; bound `u32` stream geometry in
  `schemas/machine-api-v1.schema.json`; and add optional additive Contract 1
  fields `status.data.enrollment.has_compatible_scans`,
  `login.status.data.declarative_pam`, and
  `login.status.data.surfaces[].blocked_reason` (`"remote_seat_lightdm"`).

- Improve `trace`, `doctor`, `deps`, `status`, and `logs debug` diagnostic
  accuracy: retain and report the actual loaded TFLite library path in
  `doctor`, distinguish active LiteRT from Hybrid fallback ONNX assets in
  `deps` and `doctor`, add trace schema 9 (`speculative_identity_inference` and
  `speculative_identity` with RAII discard pairing on early exits and schema-8
  omission before queue/drop/sequence accounting), stop labeling drained IR
  Face-AE ROI frames as settled or dropped-event gaps as untested, enforce
  unique leading `TraceStarted` and terminal `Finished` trace framing, classify
  daemon store/permission/starting/busy/unsupported query failures and `/dev`
  listing failures as `unknown` without leaking account names or raw error
  prose, separate managed debug-logging drop-ins from running daemon
  `Health.debug_logging_active`, passively enumerate all numeric `/dev/video*`
  nodes in `deps`, report socket `EACCES` as unknown readiness in human
  `status` without follow-up RPCs, validate full `doctor` and `logs debug`
  arguments and single inline `trace` flag prefixes, distinguish unanswered
  daemon TPM state from absent TPMs in `doctor`, and expose optional typed
  `reason: "requires_admin"` on privilege-refused `doctor --json` checks.

- Harden `support-report` capture provenance, readiness/environment summaries,
  and strict machine-API schema coverage (`#1755`): isolate failed or
  unavailable probes from retained historical capture context with coarse age
  and source metadata (`CaptureContextSource`, `CaptureContextAge`), report
  probe lease errors via closed `ProbeAcquisitionFailure` causes and
  `roles_sampled: false` instead of fabricating missing cameras, separate
  initial selected schedule, fallback reason, and `ProbeCompletedRoute`,
  distinguish responding-daemon collection/authorization failures from
  `daemon_unavailable`, print ADR-0008 event-window metadata and accurate
  per-owner/account-eviction truncation without cross-account leakage, strip at
  most one inline `--since=`/`--output=` prefix, add optional privacy-bounded
  `readiness` and `environment` summaries, close all nested objects under
  `supportReportData.properties.daemon` in `schemas/machine-api-v1.schema.json`,
  and preserve `[!]` account-scope warnings in truncated TUI
  `support_report_sheet` previews.

- Fix setup, keyring, split selection, TUI diagnostic wording, KDE KCM status
  and privacy checks, and Machine API reference documentation: report generic
  `RetryThrottled` attempts without advising users to wait through a cumulative
  stop; stop offering negated or non-applicable `irlume login enable` /
  `login reconcile` commands in the TUI doctor sheet; separate observed
  AppArmor runtime confinement from on-disk profile paths in TUI diagnostics;
  make `irlume setup` match `daemon_reach()`, preserve unknown enrollment on
  listing failures, number steps cleanly (`1/6` to `6/6`), mark manual steps,
  tailor login trigger advice to the desktop, and return non-zero with a
  partial-completion summary when a requested step fails; reject blank
  positional keys in `irlume split select`; surface `PCR DRIFT` warnings and
  unverified drift / unknown kind provenance in `irlume keyring status`; expose
  optional `recovery.tpm_present` and `recovery.recovery_setup_available` in
  `status --json` so the KDE module avoids recommending recovery setup when no
  template key or TPM exists, shows `Camera list incomplete` on census listing
  errors, counts `reason="requires_admin"` checks under administrator checks,
  and leads `capture_blocked` guidance with camera-disconnect and password
  precautions; and align `INTEGRATION.md`, `COMMANDS.md`, and `MACHINE-API.md`
  with all 16 advertised capabilities and actual `pam-faillock` behavior.

- Polish TUI views, sheets, filters, and action consistency: compact the
  Preferences inference-backend summary at 80x24 and 90x24 so actionable
  settings stay visible on entry, reveal offscreen selected rows before
  proposing a `Space` toggle, preserve the selected setting across filter
  edits and sub-tab switches, count visible backend matches in the filter
  badge, and clear `F6` focus and filter editing on setting-row right-clicks;
  fix committed filter-bar click caret placement and make the Logs drawer
  filter bar clickable in idle/committed/editing states with anchored paused
  paste; stabilize `Ctrl+K` Command Palette selection across catalog shrinks
  without silently running a vanished fallback on `Enter`, scope palette
  shortcuts to their screen in the preview, and expand `F2` More actions
  descriptions with `Alt+Up`/`Alt+Down` scrolling; split Cameras summary and
  Details scroll offsets, protect status wording on narrow 35% splits, make
  unpaired candidates and MIPI advisories scrollable, and wrap the
  empty-inventory caveat cleanly; unify Simple Mode recovery/wallet labels and
  Preferences `o` (`Sensor Policy`) / `c` (`Readiness`) labels, keep full
  Login & Apps status badges, hold Diagnostics row layout steady during
  refresh, omit non-actionable `Fix Selected` buttons, preserve full Overview
  last-attempt causes at 90 columns, and show `"Loading profiles..."` in Faces
  while profile loads are pending; and add inline sheet copy feedback, `[x]`
  close buttons on floating context menus, explicit UTC timestamps, and
  structured systemd journal `PRIORITY` parsing with unit-aware filtering in
  the Logs drawer (#1753).

- Unify `irlume tui` overlay rendering and input dispatch under a single
  authoritative `TopLayer` z-order (keeping blocking confirmations and inputs
  above dismissible overlays, isolating Help keys without losing scroll,
  preserving overflowing Input scrolling, and tightening Session History
  `[F4]` hit-testing); fix pointer physics across inspectors, scrollbar thumb
  drags, drag cancellation on focus/resize/async overlay transitions, and
  split-layout save error reporting; wait for initial startup observations
  before settling deferred `--page` launches with active-mode explanations;
  and upgrade header account middle-ellipsis budgeting, WCAG 2.2 linear
  contrast polarity, `TERM=linux` console-safe rendering, unified advisory
  warning glyphs, and Simple/Advanced toast coalescing (#1752).

- Bound PAM `wait`-mode primary `try_verify` and `try_unseal` replies to the
  shared wait deadline so delayed daemon replies return to password within the
  wait budget; invalidate affected per-recognizer v2 and legacy IR-to-RGB
  calibrations on `DeleteScan`, scope `ScopedProfileView::readiness`
  `compatible_ir_pairs` by recognizer and width, bound best-effort post-change
  `irlume-gkr-unlock` cleanup to deadline/stop, and propagate `irlumed` systemd
  watchdog spawn errors; move Fedora's pre-0.7.0 `irlume-reconcile.timer`
  migration into `%triggerun -- irlume < 0.7.0` (preserving admin-disabled
  timers on modern upgrades and avoiding collision with `< 0.2.0`
  `%triggerpostun`), stop `irlume-lightdm-refresh.{path,timer}` before
  `.service` on final removal across PPA, Arch, Arch-Git, and Fedora, and skip
  redundant `try-restart` after fresh Debian installs start `irlumed.service`
  (#1751).

- Remediate Phase 5A Tier-2 active optics math, scheduler, PLR, and ablation
  harness defects (ADR-0053): switch `tier2_challenge` rolling-shutter
  top/bottom drift to relative error with a `1.0` floor, add cumulative
  `hold_anchor_luma` AE drift rejection, add
  `observe_frame_with_presentation_offset` with raw-timestamp safety charging
  and monotonic `effective_dt`, split `UnifiedClrAndSpecDiff` flash offset
  accounting at `TransitionToB`, add scoped `complete_early` for
  `RampDown | BaselinePost`, require `baseline.len() >= 2` plus
  `ambient_lux_known` and 2-pass endpoint impulse filtering in
  `PlrTraceAnalyzer::analyze`, and propagate `SpecDiff` abstain reasons when
  `C_LR` is `CueUnavailable`; align corneal frames per validated 478-point eye
  center without clamping, add bounded `DisplayGeometryCm` with clamped
  `(tx, ty)` head translation, symmetrize the `SpecDiff` Z-axis ambient guard,
  label un-pumped asymmetric background loss as `BackgroundUnavailable`, and
  use `min_nose_dipole_equal_flux` for `EqualFluxNeutral` mirror-step
  classification in `tier2_photometry`; thread `scheduler.timing()` into
  `tier2_shadow` PLR onset gating and validate pairwise NIR monotonicity and
  gaps; and remove tautological glare/small-iris `pass` predicates and
  zero-denominator `1.0` fallbacks in `phase5_ablation`.

- Debian packages built with nFPM report `Installed-Size` in KiB, rounding
  each file and symlink separately and counting each directory.

- Validate all 22 classic TFLite C API symbols invoked by `edgefirst-tflite`
  0.11.2 (`Model`, `InterpreterBuilder`, `Interpreter`, `Tensor`, `TensorMut`)
  after `Library::from_path` and before caching `LIB` in
  `crates/irlume-vision/src/tflite.rs`, returning `OverrideFailed` (or a
  packaged load error) with `/proc/self/fd/` paths scrubbed and retaining
  trusted descriptors if a rejected DSO stays resident in glibc (#1719).

- Pin `packaging/debian/build-deb.sh` `--offline` and `--litert-capable`
  builds to the signed `0.21.0` Debian donor
  (`78de47a17a419e90ab8d92f7f33247e94e7bf682b49fc9a798ea0ad08f0372bb`),
  updating `scripts/test-deb-container-build.sh`,
  `packaging/debian/test-litert-backend-package.py`, and
  `docs/security/LITERT_OPT_IN_QUALIFICATION.md`.

- Align CLI help, operational guides, issue templates, and candidate fixture
  tooling with pre-0.22.0 behavior: remove the universal sandbox-redirect
  claim from `docs/reference/INTEGRATION.md` and
  `docs/architecture/DEVELOPMENT.md` (documenting fixed production paths for
  retry accounting and passive backend status and requiring a disposable
  isolated root or VM, enforced by `scripts/ci/sync-docs.py`), remove the
  retired `recognizer` object from the published `docs/reference/MACHINE-API.md`
  `status --json` example with automated schema validation, clarify rollback
  qualification for derived `ir_calibs_v2` calibration metadata in
  `docs/architecture/RELEASING.md`, split `docs/reference/COMMANDS.md` `login`
  rows and update trace schema 1-9 / `analyze` 5+ / mixed-version rules,
  clarify surface measurement visibility and `irlume logs debug status`
  verification in `docs/reference/TRACING.md` and `docs/user/DEBUGGING.md`,
  correct `docs/reference/EXPERIMENTAL-MODES.md` IR-only preflight ordering
  and align `docs/reference/LIMITATIONS.md` with ADR-0007's conservative
  sequential default, refresh `crates/irlume-cli/src/cli-help.txt`,
  `docs/user/SETUP.md`, and `.github/ISSUE_TEMPLATE/*.yml`, and extend
  `scripts/capture-machine-fixtures.py` and `schemas/README.md` for
  version-suffixed, non-root `doctor`, `config`, and sanitized
  `support-report` candidate captures.

- Harden CLI argument validation, camera measurement accounting, and vision
  output checks: parse `irlume enroll` and `irlume camera-tune` arguments
  completely before writing files or sending daemon RPCs (exiting `2` on
  unknown, duplicate, dangling, or conflicting flags), derive
  `camera-tune --verify-record` replay rounds from the reference artifact's
  `policy.min_completed_rounds`, and print `--emit-record` attachment
  instructions only after confirmed publication; normalize `--version` and `-V`
  across `--json`, `--contract`, and error paths; distinguish starting daemons
  and failed profile lookups in `irlume detect`; report non-UTF-8 passphrase
  read errors in `irlume recovery` without echoing input; qualify the
  `irlume logs --since` hint conditionally; label local `.deb` installs
  honestly as source-unverified and name the active local session requirement
  on camera `not-authorized` refusals; count per-round drop increments on held
  concurrent camera-measurement streams without double-counting prior rounds
  across epochs; and reject non-finite, under-norm, or overflowing embedding
  outputs and malformed IR PAD logits in `irlume-vision` (`#1750`).

- Allow `owner @{PROC}/@{pid}/uid_map r,` in both packaged AppArmor profiles
  (`packaging/apparmor/usr.bin.irlumed` and
  `packaging/apparmor/usr.local.bin.irlumed`) so unprivileged user-namespace
  checks do not trigger enforcing denials or audit noise, and retire the
  pre-0.11.1 flat emitter-lock rule (`#1736`).

- Harden KDE Plasma 6 KCM `Kirigami.InlineMessage` banner escaping and
  `L.escapeStyled()` across `PageMessage`, `CamerasPage`, `LoginPage`, and
  `DiagnosticsPage`: keep inputs without `<` or `&lt;` on `TextEdit.AutoText`'s
  plain-text fast path so ampersands render literally and `SelectableLabel`
  `Accessible.name` stays free of wrapper tags or HTML entities; HTML-escape
  inputs containing `<` or `&lt;`, convert CR/LF newlines to `<br/>`, and wrap
  them in a root `<span>` so tags, entities, and links render literally without
  formatting or active anchors; and extend `kcm_pagetest` with rendered
  `QTextDocument` fragment, newline, and `QAccessible` `Accessible.name`
  regression checks.

## [0.21.0] - 2026-12-27

### Added

- Add a single typed `/etc/irlume/settings.conf` registry
  (`irlume-common::settings`) covering all 23 registered settings (16 Camera
  Controls: 9 RGB Lighting, 4 IR & Washout, 3 Hardware Policy; 7 Settings: 5
  General & Security, 2 Performance & Cache) with atomic `remove_kv` /
  `remove_kvs` helpers that preserve comments and unrelated keys while refusing
  unreadable files and dangling symlinks; route live readers in `irlume-camera`,
  `irlume-auth`, and `irlume-daemon` through the shared `IRLUME_*` env >
  `settings.conf` > default precedence; add additive, non-secret
  `Request::SettingsStatus` / `Response::SettingsStatus(SettingsSnapshot)`
  daemon observation IPC (available during startup with automatic fallback on
  older or unreachable daemons); and add the symmetric
  `irlume config list|get|set|reset` CLI with `--section`, `--json` (Machine API
  Contract 1), `--yes` security confirmation gates, `face_sensor_policy` gate
  parity with `irlume auth sensor`, NixOS read-only symlink refusal,
  env-override warnings, and restart guidance (`#1688`, `#1691`, `#1696`,
  `#1698`).

- Add full RGB backlight-compensation policy control, `cameras.d` schema v3 BLC
  profiles, and RGB PAD (`liveness_vit`) diagnostics: register `rgb_blc`
  (`IRLUME_RGB_BLC`, bool `1`/`0`, hard kill switch where `0` forces `keep`
  with zero V4L2 BLC ioctls during RGB sessions even with debug logging
  enabled), `rgb_blc_policy` (`IRLUME_RGB_BLC_POLICY`, enum
  `auto | boost | keep | zero`, default `auto`, live apply, rejecting `off` /
  `0` / `1` so `rgb_blc=off` never inverts between `keep` and `zero`), and
  `profile_rgb_blc` (`IRLUME_PROFILE_RGB_BLC`, enum `auto | ignore`, default
  `auto`, live apply) alongside `cameras.d` schema v3
  `[capture].preferred_rgb_blc` (`"boost"`, `"keep"`, or `"zero"` under strict
  `deny_unknown_fields` and ADR-0023 §8 `artifact_sha256` evidence gating;
  rejected in v1/v2; `schema_version >= 4` ignored cleanly at `info`), wiring
  5-tier precedence (`rgb_blc=0` kill switch > `IRLUME_RGB_BLC_POLICY` >
  `settings.conf rgb_blc_policy` > `cameras.d` v3 `preferred_rgb_blc` when
  `profile_rgb_blc=auto` > compiled `auto`), a mutation-gated closed-loop
  `RgbBlcSettleTracker` (`0 ms` overhead when hardware is untouched; inspects
  the last 3 `AE_WARMUP` frames and drains up to 6 extra frames / bounded
  `300 ms` deadline when still ramping), a read-only `rgb_controls` pre-tuning
  V4L2 snapshot in `IRLUME_LOG=debug` (with unified `camera_text`-sanitized
  control guard/restore tracing) and additive `CameraRoleDiagnostic` fields in
  `irlume camera diagnostics` (`--json`, `--concurrent`, `--compare-formats`,
  and compact human output), `camera-profiles` doctor and TUI Diagnostics
  reporting of schema v3 counts and active vs suppressed `preferred_rgb_blc`
  sources, `--single-stream` / `--warmup <N>` / `--blc <auto|boost|keep|zero>`
  diagnostic flags and sharpness/luma metrics in `rgb_burst_dump`, and RGB PAD
  dim-room / front-lit tuning guidance in `docs/user/DEBUGGING.md` (ADR-0023
  amendment 2026-12-26, `#1672`, `#1673`, `#1674`, `#1675`, `#1684`, `#1696`,
  `#1698`).

- Launch the full `irlume.org` documentation hub, zero-telemetry static search,
  GEO discovery files, setup guides, research hub, and 9-tool comparison matrix
  (`#1679`, `#1682`, `#1697`): add `/docs/` with local search
  (`search-index.js`, `search.js`), `/reference/`, `/troubleshooting/`, `/faq/`,
  `/security/`, `/privacy/`, RFC 9116 `/.well-known/security.txt`, `/releases/`
  plus Atom `/feed.xml`, `/research/` (IR photo spoofing, telemetry-free ONNX
  Runtime, safe UVC MS-XU IR emitters, and TPM 2.0 sealing and FDE), six
  distro/migration guides (`/guides/{fedora,arch,ubuntu,nixos,desktops,howdy-migration}/`),
  `/compare/` comparing 9 active Linux face authentication tools (irlume,
  Howdy, Gaze, Facelock v0.3.0, Ward v0.15.0, Visage, Biopass, Winky, and
  authFace) alongside Wayland locker (`hyprlock`, `swaylock`, `gtklock`,
  `waylock`, Omarchy) and measured hardware family notes, plus `llms.txt`,
  `llms-full.txt`, static IndexNow verification, and automated post-deploy
  IndexNow notification (`.github/workflows/indexnow.yml`,
  `scripts/ci/notify-indexnow.py`).

- Add the **Camera Controls** screen (`0`, `--page camera-controls`, `[o]` from
  Cameras) and upgrade **Preferences** (`8`, `--page settings`) in `irlume tui`
  using the shared `irlume-common::settings` registry and background daemon
  `SettingsStatus` observation: dynamically render all 23 registered settings
  (16 Camera Controls including 9 RGB Lighting, plus 7 Settings and
  forward-compatible daemon keys) with clickable category sub-tabs, vertical
  scrollbars, inline toggle pills and segmented controls
  (`[ Auto | Boost | Keep | Zero ]`, `[ Auto | Ignore ]`,
  `[ Auto | RGB-first | Parallel ]`), source and restart badges, wide-viewport
  Inspectors (with compact inline details at `90x24` and `80x24`), on-demand
  live RGB V4L2 control snapshots (`[p] Inspect V4L2`, confirmed camera
  diagnostics restoring temporary session controls best-effort on close),
  NixOS read-only symlink and inline `Restart irlumed` banners, local vs daemon
  `IRLUME_*` override guards, right-click setting Context Menus with safe OSC
  52 CLI copy, and elevated confirmation modals delegating exclusively to
  `sudo irlume config set` / `reset` (`#1690`, `#1691`, `#1696`, `#1698`).

- Upgrade `irlume tui` with wide master-detail Inspectors, zero-jank in-TUI
  sheets, a 2x-resolution viewfinder, in-TUI auth coaching, a fuzzy Command
  Palette, and a guided enrollment stepper (`#1693`): add a shared scrollable
  2-column hanging-indent `InspectorPane` wired into wide-viewport splits on
  **Overview** (System summary & Recent sign-ins while preserving the
  full-width Last Attempt banner), **Faces** (Profile / Camera / Scan Inspector
  with 6-segment `NO_COLOR`-safe pose-coverage heatbars `░▒▓█` + `N/6`),
  **Login & Apps** (off-thread read-only Live PAM plan preview), **Cameras**
  (passive per-camera capture latency `Sparkline` + `avg N ms`), and
  **Diagnostics**; add elevated `modal_bounds`-clamped sheets with drop shadows
  (`DoctorSheet`, `CameraDiagSheet`, `SupportReportSheet`, `LogsDrawer`, and
  cancellable tier-aware `AuthTestSheet` backed by `Request::VerifyTest`);
  upgrade `FramingViewfinder` with a 2x-resolution `Canvas`
  (`Marker::HalfBlock` in color, `Marker::Braille` under `NO_COLOR=1` and
  `--high-contrast`, text-only on compact viewports and
  `IRLUME_REDUCE_MOTION=1`), qualitative **Framing / Light / IR** `LineGauge`
  telemetry, and a 4-step `WizardModal` enrollment stepper (`1. Name` ->
  `2. Frame` -> `3. Capture` -> `4. Done`); and upgrade `Ctrl+K` Command
  Palette with zero-dependency fuzzy subsequence scoring, highlighted match
  spans, grouped categories (`Recent`, `Sheets & Actions`, `Screens`,
  `Camera Controls`, `Preferences`), shortcut and `in-TUI`/`sudo`/`camera`
  badges, live `N / M` count, draggable scrollbar, and 2-line preview footer.

- Upgrade `irlume tui` input responsiveness, desktop mouse ergonomics, and CLI
  parity (`#1692`): add a modifier-aware global keyboard engine (`Ctrl+F` / `/`
  inline list filter bar, `Ctrl+R` page refresh, `Ctrl+L` Session history,
  `Ctrl+Q` quit, `Alt+Left` / `Alt+Right` 32-entry screen history, `Shift+Tab`,
  and `Shift+F10` / `Alt+Enter` / `Menu` context popovers), RAII-guarded
  terminal protocol management (mouse capture, bracketed paste,
  `EnableFocusChange` dimming + focus-return refresh, capability-gated Kitty
  keyboard `DISAMBIGUATE_ESCAPE_CODES`, and skipping bare OSC 11 inside
  `TMUX`/`STY`), non-blocking off-thread `Worker::Reconnect` sweeps with
  adaptive event-loop ticks (`66 ms` active / `150 ms` reduced motion /
  `250 ms` idle), a cursor-aware `TextInput` widget across modals/palettes/
  filters, draggable vertical scrollbars and wide master-detail split dividers
  clamped to `35..=70%` (persisted in `tui.toml` as `split_ratio_pct`,
  double-click to reset), right-click context popovers, wrapped narrow-viewport
  hitboxes, quit-while-running confirmation, Diagnostics action rows (`a`/`T`/
  `t`), retirement of legacy `SC_DONE`, and CLI parity for ADR-0045 camera
  diagnostics, passive `camera-profiles`, Lenovo SMBIOS shutter guidance,
  passive MIPI/ISP advisories, Faces `[R]` scan refresh
  (`Request::RefreshScan`), Cameras `[a]` secondary camera enrollment, and `F2`
  routes (`auth backend status`/`preflight litert`, `trace summary`/`analyze`,
  `split list`/`status`, and confirmed `profiles delete --all`).

- Add adaptive TUI theming, modal elevation, and stacked toasts in
  `irlume tui`: add a startup DA1-fenced OSC 11 background polarity probe with
  `$COLORFGBG` fallback (skipped under `NO_COLOR=1`, `--high-contrast`, SSH
  sessions, non-TTY streams, 16-color terminals, and
  `TERM=dumb`/`linux`/`vt*`) selecting WCAG AA dark or light palettes on
  TrueColor/256-color terminals while preserving `Color::Reset` under
  `NO_COLOR=1` and 16-color terminals, add `--high-contrast` and `tui.toml`
  `high_contrast = true`, upgrade modals with dimmed scrims, overlay drop
  shadows, and height clamping above `Session activity`, replace single-toast
  overlays with a three-card stack anchored inside the main pane, add vertical
  list scrollbars on `Cameras` and `Faces`, and use calm elevated selection
  surfaces with a `▎` accent bar (ADR-0030, `#1686`).

- Add SunplusIT `400x400` `YUYV` to `340x340` `L8` IR center cropping for
  fd-verified `uvcvideo` cameras (`04f2:{b5ac,b5cf,b613,b615}` and
  `5986:{2106,2117,211a,2123}`, `IRLUME_IR_SUNPLUS_CROP=0` rollback valve):
  matching the identical `BIT1_CROP_YUY2_TO_L8` table in Lenovo
  `SpITIRDmft64.dll` and HP `SpITIRMft64.dll`, strips the `30` px border from
  all four sides (`x in 30..370`, `y in 30..370`, `160,000` to `115,600` luma
  bytes) immediately after `YUYV` luma extraction and before
  `V4L2_CID_CAMERA_SENSOR_ROTATION` orientation so decoded IR frames,
  `irlume ir-setup` emitter-setup measurements, burst brightness and clipping
  statistics, ambient subtraction, and flat-cross shadow snapshots operate on
  active `340x340` image pixels while leaving non-`YUYV` and non-`400x400`
  streams untouched, keeping raw `400x400` `YUYV` provenance validated
  fail-closed by `Frame` construction and
  `split_capture::frame_contract_fault`, and inverting `IrMetadataCrop` back
  to raw `400x400` sensor coordinates when fitting or applying persisted
  `IrToRgbRegistration` matrices across upgrades and
  `IRLUME_IR_SUNPLUS_CROP=0` rollbacks (`#1689`).

- Add proactive Round-1 native-IR UVC 1.50 Face-AE ROI for managed concurrent
  authentication and `Request::VerifyTest`, backed by the registered
  `ir_face_roi_proactive` setting (`IRLUME_IR_FACE_ROI_PROACTIVE`, default `1`,
  live apply, combined with master `ir_face_roi` and exposed in `irlume config`
  and TUI **Camera Controls -> IR & Washout**): on a clean `RgbPadPending`
  Round 1 with passing IR PAD, single native-IR face in `[0.12, 0.75]`
  `face_frac`, and raw clipping `<= 10%`, issue one fire-and-forget
  `CT_REGION_OF_INTEREST` write between Round 1 and Round 2 without settling or
  clearing Vote 1, retained probes, or speculative state, while allowing a
  subsequent clipped Round 2 to settle cleanly without falsely tripping
  `roi_circuit_breaker=noop` (reusing the applied box via `SettleExisting` +
  `refresh_pending_roi_settle_bbox` when within deadband or re-aiming Write #2
  when shifted), and add additive schema-8 `proactive: true` rendering
  (`Applied (proactive)`) in `irlume trace summary` (ADR-0048 §1, §7, §8
  proactive amendment, `#1399`, `#1687`, `#1691`).

- Add Realtek `340x374` to `340x340` native 8-bit greyscale IR trailing
  metadata-row stripping for fd-verified
  `0bda:{5690,5691,5694,5696,58c7,58c8,58f3}` cameras
  (`IRLUME_IR_REALTEK_CROP=0` rollback valve): matching the `340x374` to
  `340x340` `L8` rewrite on `RsDMFTIR64.dll`'s `YUY2 -> L8` pin bridge while
  restricting runtime stripping conservatively to native `GREY`/`Y8`/`Y800`
  streams, truncates the 34 trailing firmware metadata rows (`127,160` to
  `115,600` bytes) before `V4L2_CID_CAMERA_SENSOR_ROTATION` orientation so
  decoded IR frames, `irlume ir-setup` emitter-setup measurements, burst
  brightness and clipping statistics, ambient subtraction, and flat-cross
  shadow snapshots operate on active `340x340` image pixels, with explicit
  `IrMetadataCrop` provenance checked fail-closed by `Frame` construction and
  `split_capture::frame_contract_fault` and inverted back to raw `340x374`
  sensor coordinates when fitting or applying persisted `IrToRgbRegistration`
  matrices across upgrades and `IRLUME_IR_REALTEK_CROP=0` rollbacks (`#1680`).

- Add ergonomic ADR-0032 split-pair discovery, guided authorization, and TUI
  visibility: add passive `split_pair_candidate_hint()` in `irlume-camera`
  census output (`irlume camera census` and `irlume doctor` human output)
  when separate internal UVC RGB and IR cameras are present regardless of
  matching USB vendor IDs without changing Contract 1 JSON or exposing
  privileged paths/serials, add interactive `sudo irlume split setup` over
  the existing `SplitMutationGuard` / `AddSplitAuthorization` RPC with
  explicit administrator confirmation and zero silent guard refresh (keeping
  `irlume split add` intact for scripted use), and surface read-only
  daemon-reported `split_trust` status on the TUI `Cameras` view (`#1030`,
  `#1685`).

- Expand passive, read-only MIPI/ISP camera census detection across Intel,
  AMD, Qualcomm, and USBIO/LJCA platforms: add the four remaining verified
  USBIO/LJCA MIPI camera control bridges (`2ac1:20c1`, `2ac1:20c9`,
  `2ac1:20cb`, `8086:0b63`) with deterministic sysfs enumeration, add Intel
  IPU6 Tiger Lake-H (`0x9a39`) and IPU8 Nova Lake (`0xd719`, `intel-ipu8` /
  `intel_ipu8`) with case-insensitive PCI ID matching, add passive
  `amd_isp_present()` (`AMDI0201`/`AMDI1591` with `_STA` present-bit checks,
  `amd_isp_capture`/`amd_isp4_capture`/`amd_isp4`, and unexposed discrete IR
  sensor HIDs `HIMX1092`/`OVTI9234`/`OVTI01AC`) and `qcom_camss_present()`
  (`qcom-camss`/`qcom_camss` and `qcom,x1e80100-camss`/`qcom,x1p42100-camss`/
  `qcom,sc8280xp-camss`), add additive `CensusClass::MipiIsp { platform }`
  (`"class": "mipi_isp"`, optional `"platform"` in
  `schemas/machine-api-v1.schema.json` and `docs/reference/MACHINE-API.md`),
  and classify non-USB `amd_isp_capture` capture nodes as unsupported
  `mipi_isp` instead of the UVC RGB convenience tier (`#1671`).

- Add safe hardware interoperability upgrades for vendor IR emitters and
  privacy shutters: descriptor-checked fallback in `irlume ir-setup` and
  `ir_emitter.conf` persistence for the isolated SunplusIT IR LED
  (`{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}` selector `0x02`) and Realtek ISP
  Extended Mirametrix IR LED (`{26B8105A-0713-4870-979D-DA79444BB68E}` selector
  `0x0E`) controls when Microsoft's camera-control XU is absent or unusable
  (always gated by exact GUID, unique `bUnitID`/GUID, `bmControls`, `#159`
  safety denylist, `GET_LEN`, `GET_INFO`, journaled undo and crash recovery,
  and optical lift), a once-per-stream-epoch first-frame
  `MSXU_FACE_AUTHENTICATION` D1 re-arm workaround on `640x360` at `<= 15 fps`
  IR streams (`IRLUME_IR_FACEAUTH_REARM=0` rollback valve), and read-only
  passive Lenovo SMBIOS Type 11 camera shutter detection
  (`CAM_ST_NO`/`ME`/`EL`/`EA`, with matching AppArmor read rules) surfacing
  advisory guidance in `sudo irlume doctor` and `Error::PrivacyShutter` without
  relaxing live `V4L2_CID_PRIVACY` checks (`#1670`).

- Add additive `startup_ms`, `ae_warmup_frames`, and `ae_warmup_ms` timing
  fields to `CameraStreamRateEvidence` (`irlume camera diagnostics` human output,
  `--compare-formats` summaries, `--json`, `schemas/machine-api-v1.schema.json`,
  and `docs/reference/MACHINE-API.md`) summing per-role device open, session
  setup, and stream-start-to-first-sound-frame phases plus pre-window RGB AE
  warmup or IR startup flush without conflating steady-state rate-window
  duration, plus the `crates/irlume-auth/examples/rgb_format_pad_compare.rs`
  fleet qualification helper verifying fd-bound camera continuity across
  paired `YUYV` and `MJPG` captures and reporting startup/warmup latency,
  `PadVit` `p_spoof` drift, and cross-format ArcFace cosine similarity in a
  share-safe summary (ADR-0045 §4, Phase 2, `#1399`, `#1668`).

- Add the `IRLUME_PROFILE_RGB_FORMAT` (`0` / `ignore`, `profile_rgb_format`)
  rollback valve for ADR-0023 schema v2 `[capture].preferred_rgb_format`
  (falling through cleanly to automatic USB 2.0 `NV12` selection and the
  compiled `[YUYV, NV12, MJPG]` order while leaving explicit `--rgb-format`
  overrides unaffected), passive `camera-profiles` reporting in `irlume doctor`
  and `irlume doctor --json` (loaded v1/v2/v3 counts, ignored-file reasons, and
  RGB format preference source), actionable `sudo irlume camera-tune`
  re-qualification guidance for `ContextChanged` capture-schedule reports, and
  an offline `yuyv_to_rgb` vs `mjpg_to_rgb` RGB channel-order and full-range
  BT.601 parity unit test (ADR-0023 §8, ADR-0045 Phase 2, `#1666`).

- Add trace schema 8 ADR-0048 Face-AE ROI observability (`ir_face_roi`
  share-safe outcome event with optional settle frame counts and
  `ir_face_roi_settle` stage timing around `drain_pair_for_roi_settle`):
  `irlume trace summary` renders `ir-face-roi:` and `IrFaceRoiSettle`, while
  `irlume trace analyze` ignores `ir_face_roi` outcome events and includes
  `IrFaceRoiSettle` in `stage_union_us` (a containing or merged timing block
  may hide the `IrFaceRoiSettle` label), while omitting both cleanly for
  schema 7 and older subscribers (ADR-0008, ADR-0048 §8, `#1664`).

### Changed

- Upgrade `irlume tui` across all major screens to a cohesive desktop-GUI-grade
  visual system built on calm elevated surfaces (`bg_elevated`/`bg_selected`,
  zero left-edge stripes, WCAG AA dark/light button and chrome tokens, zero
  `Modifier::DIM` in `--high-contrast`, and zero new dependencies): add shared
  wrapping tactile `ActionBar` (`Primary` / `Secondary` / `Destructive` buttons
  with exact per-button hitboxes and `F6` focus parity) and single-layer
  elevated `status_card` widgets; upgrade **Overview** with a Hero Readiness
  Card and clickable 2x2 Interactive Subsystem Tile Grid (Faces pose coverage
  heatbar, Login & Apps surface pills, Wallet arm/tier state, and Diagnostics
  segmented health bar); upgrade **Faces** with qualitative capture-readiness
  gauges and a tactile toolbar; add a live 3-node **TPM Unlock Pipeline** card
  and wide Inspector guide to **Password Wallet**, a 3-slot **Recovery Vault**
  card and wide Inspector guide to **Recovery**, a structured **PAM integration
  matrix** with an interactive collapsible uninstalled-surfaces disclosure row
  to **Login & Apps**, a proportional segmented Health Summary Bar with
  clickable category filter pills (`c`), inline `[ Fix ]` badges, and Inspector
  `Copy Command` button to **Diagnostics**, 2-line **Camera Pair Topology
  Cards** and labeled Capture Latency Sparkline (`latest`, `avg`, sample count)
  to **Cameras**, and unify all 7 **Preferences** controls onto **Camera
  Controls**' 2-line row grammar including positive **Require Confirmation**
  and env-locked **Enforce Biopolicy** (`#1717`).

- Point repository entry points, Cargo workspace and member crate metadata,
  packaging recipes (Arch, Fedora, Debian/PPA, Nix, `nix/package-kcm.nix`,
  `nix/module.nix`), Polkit policy `<vendor_url>` entries, systemd unit
  `Documentation=` fields, and `CITATION.cff` `url` to `https://irlume.org/`
  while keeping VCS and release downloads pinned to GitHub (`#1678`, `#1697`).

- Change default RGB backlight compensation tuning (`rgb_blc_policy=auto`) to
  boost `V4L2_CID_BACKLIGHT_COMPENSATION` up to `min(2, maximum)` only on
  cameras whose valid hardware `GET_DEF` is `0`, leaving cameras with valid
  hardware `GET_DEF >= 1` (or out-of-range `GET_DEF` such as `0xDFFF`)
  untouched to prevent `1 -> 2` AE overshoot and per-session RAII settle churn,
  while guarding `rgb_blc_policy=zero` on `minimum == 0` with existing RAII
  `BlcRestore` restore-on-drop semantics (`#1672`, `#1696`).

- Retain the freshest validated post-AE-warmup RGB tail during the ADR-0048
  Face-AE ROI settle drain (`drain_pair_for_roi_settle`) via
  `RgbSession::discard_frame_retaining()` (bounded to `RGB_BURST = 5`,
  front-trimmed by `MAX_RETAINED_FRAME_AGE = 500 ms` including before a burst's
  first contributor is committed in `pop_retained_probe_frame`, controlled by
  `IRLUME_DRAIN_RETENTION=0`), avoiding a cold post-settle RGB burst wait on
  slow concurrent RGB streams (`#1399`, `04f2:b6bf`) while keeping IR strictly
  non-retaining so Sample 2 captures a fresh post-settle IR burst and clearing
  both rings on entry and on any error, cancellation, privacy refusal, or
  unwind (ADR-0048 §7, amendment 2026-12-25, `#1667`).

- Exit the ADR-0048 Face-AE ROI settle drain (`drain_pair_for_roi_settle`)
  early on `Grey8` streams once raw face ROI clipping drops to `<= 5%` and luma
  stabilizes across two consecutive lit observations after the minimum
  pipeline-lag floor (`4` `Lit` frames with `UVCM`, or `3` 3-frame windows
  without `UVCM`), failing closed to the existing `12` `Lit` / `24` IR /
  `1,200 ms` ceilings on non-`Grey8` formats, persistent clipping, or inverted
  strobe metadata (ADR-0048 §7, `#1665`).

### Security

- Harden CLI PAM wiring, host-wide uninstall lockout guards, SRK retention,
  and root-owned module checks (`#1721`): scan `/etc/pam.d`, `/usr/lib/pam.d`,
  `/lib/pam.d`, `/usr/etc/pam.d` (recursing subdirectories and following
  `include`/`substack`/`@include` directives with bounded BFS and cycle
  deduplication), and `/etc/pam.conf` fail-closed before uninstall removes
  `pam_irlume.so`; harden uninstall against unprivileged local DoS and SRK
  retention poisoning while preserving root-owned envelopes in legacy
  user-owned keyring directories via single-link checks; remove recognized
  systemd drop-ins via `O_DIRECTORY | O_NOFOLLOW` + `unlinkat` and require
  conclusive `LC_ALL=C` package-origin detection before teardown; require
  native-ELF core PAM module anchoring and `O_PATH | O_NOFOLLOW` root-owned
  non-writable ancestry checks in `pam_module_installed` (removing
  `/usr/local/lib*`); route all production PAM and fingerprint writes through
  Expect-checked atomic replacement with validated backup restores and
  parent-directory `fsync`s; preserve customized `omarchy-lock-fingerprint`
  files and non-UTF-8/unreadable Bitwarden policies with exclusive publish;
  fast-reclaim foreign-owned `/run/lock/irlume-pam.lock` leases with
  post-exchange rechecks; and force `SYSTEMCTL_FORCE_BUS=1` in GDM autologin
  inspection for AppArmor + systemd >= 257 compatibility.

- Harden TUI privileged launch, `DoctorSheet` fix extraction, and config reset
  guards (`#1720`): validate `current_exe()` and fallback paths via
  fd-anchored `openat(O_PATH | O_NOFOLLOW)` + `readlinkat` in
  `resolve_privileged_self_exe` (preserving NixOS `1775` `/nix/store` symlinks
  while rejecting Debian/Ubuntu `2775` `/usr/local/bin` and untrusted symlinks)
  before handing off to `sudo`; restrict `DoctorSheet` command extraction to an
  explicit read-only/constructive subcommand allowlist (requiring `0x81`
  persistent TPM handles, preserving shell-single-quoted `--user` scoping, and
  rejecting control/BiDi characters in target usernames); and enforce
  `guard_daemon_security_available` across every key in
  `ConfigResetTarget::Section` alongside `daemon_up` checks.

- Harden `irlume-camera` emitter lock and camera-pinning boundaries (`#1706`):
  open emitter lock directories via `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
  with non-writable group/other mode checks and open lock leaves via `openat`
  with `O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_ISREG`/owner verification before
  mirroring ACLs/modes or taking `flock`; and add fd-bound `verify_pinned_fd`
  (`fstat S_ISCHR` -> `/sys/dev/char/<major>:<minor>` -> physical camera, pin,
  and `forbid_external_cameras` enforcement) immediately after `open_video`
  across all ordinary opens and `CameraLease` checks to close path-vs-fd TOCTOU.

- Harden `irlume tui` single-instance guards and root `SystemCommand` lookup
  (`#1704`): disable `acquire_guard` without touching `$XDG_RUNTIME_DIR` under
  root elevation wrappers (`SUDO_USER`, `DOAS_USER`, `PKEXEC_UID`), validate
  runtime/guard directories with `O_DIRECTORY | O_NOFOLLOW` and `0700`
  ownership checks, open lock leaves via `openat(O_NOFOLLOW | O_NONBLOCK)` with
  `fchmod`, and expand `irlume_common::platform::SystemCommand` to 30
  fixed-prefix tools (searching `/run/wrappers/bin` first for `sudo` on NixOS)
  without `PATH` fallback or `sh -c` wrappers.

- Harden security-policy parsing, `VerifyTest` preemption, bounded config I/O,
  and root ONNX protobuf validation (`#1702`): parse `enforce_biopolicy`,
  `forbid_external_cameras`, and `privileged_face_consent` fail-closed via
  `strict_setting` and `client::secure_env` (ignoring env overrides in
  setuid/`AT_SECURE` callers and failing closed on malformed/duplicate config
  lines or invalid env values); enforce the `MAX_CONFIG_FILE_BYTES` (64 KiB)
  read/write cap on `settings.conf` and `cameras.conf`; install a scoped
  cancellation signal on `Request::VerifyTest` so incoming PAM `Class::Auth`
  preempts immediately; redact `ModelCacheStatus::Fallback` details for
  non-root peers in `Response::Health`; and reject `>32-bit` protobuf tags and
  `TensorProto.data_location > 1` in `onnx_proto.rs`.

- Harden source installation, PAM keyring deployment, Fedora/PPA Cargo artifact
  binding, and hardware emitter test harnesses (`#1718`): validate trusted
  root-owned ancestor chains (`verify_trusted_dir_chain` and merged-usr-safe
  `verify_trusted_lib_dir_chain`) across `/usr/local/*`, `/usr/libexec`,
  `/var/lib/irlume`, and Linux-PAM module directories in
  `scripts/install-host.sh` and `scripts/deploy-keyring-unlock.sh` (staging
  the `.desktop` launcher privately before install); install `libpam_irlume.so`
  atomically alongside `libpam_irlume_view.so` in `scripts/install-host.sh`;
  reject unresolved systemd `%` specifiers while unescaping literal `%%` when
  reading `IRLUME_STATE_DIR` during migration; publish live `/etc/pam.d/*`
  files atomically with file and parent-directory `fsync`, active-directive
  PAM parsing (ignoring comments), restrictive mode preservation, and
  ownership-gated `semodule -r irlume` revert handling in
  `scripts/deploy-keyring-unlock.sh`; bind explicit Cargo target and release
  directories across `packaging/fedora/irlume.spec` (adding
  `ExclusiveArch: x86_64`), `packaging/ppa/debian/rules`,
  `scripts/install-host.sh`, and `scripts/deploy-keyring-unlock.sh` with
  trusted Cargo config parsing (`config` before `config.toml` and
  parent-relative `CARGO_HOME` paths); and require explicit,
  non-world-writable worktree paths with `mktemp -d` private output
  directories, unresolved undo-record preservation on cleanup, and
  feature-detected `strace --kill-on-exit` child cleanup in
  `scripts/hardware/emitter-journal-{strace,powerloss}-test.sh`.

- Harden PAM wiring, uninstall retention checks, LightDM private-view
  reconciliation, and root tool resolution across the CLI (`#1707`): check
  `HomeTree::Verified` directories against the SRK retention path by
  `fstat`-derived `(st_dev, st_ino)` rather than canonicalizing raw account
  paths or `/proc/self/fd` strings so unprivileged home symlinks, loops, or
  `rmdir` races cannot poison `/var/lib/irlume-uninstall-srk-retention`; gate
  retirement of previously managed LightDM private-view PAM roots on a positive
  `unit_stopped` confirmation so live remote seats stay isolated; harden
  Omarchy fingerprint PAM edits with parsed active-directive checks,
  line-continuation/unreadable-line/orphaned-gate refusals, backup inspection,
  and symlink/hardlink-refusing atomic writes and lock-lane removals; and route
  privileged `systemctl`, `dnf`, `apt-get`, `pacman`, `add-apt-repository`,
  `apparmor_status`, `apparmor_parser`, `authselect`, and `pam-auth-update`
  calls through fixed-prefix `SystemCommand` resolution without `PATH`
  fallback.

- Harden release and source installation scripts, AppArmor profiles, and CI
  supply-chain gates: capture `gpg --batch --status-fd 1 --verify` exit status
  without a pipe in `scripts/install.sh` and require both anchored `GOODSIG`
  and `VALIDSIG` matches; stage ONNX Runtime and model weights into root-owned
  `0755`/`0644` `/usr/local/share/irlume/` and daemon state into root-owned
  `0700` `/var/lib/irlume` in `scripts/install-host.sh` (refusing symlink
  inputs, destination symlinks, and unmigrated legacy `IRLUME_STATE_DIR`
  directories), derive `/etc/systemd/system/irlumed.service` hardening from
  `packaging/systemd/irlumed.service`, install `packaging/tmpfiles.d/irlume.conf`,
  and load `packaging/apparmor/usr.local.bin.irlumed` when AppArmor is active;
  add `/run/lock/irlume/ rw,` to both `irlumed` AppArmor profiles for
  `O_PATH|O_DIRECTORY|O_NOFOLLOW` lock-directory inspection; and pin every
  workflow container image by immutable `@sha256` digest with enforcement in
  `scripts/check-action-pins.sh` (`#1705`).

- Extend the `#159` hardware safety denylist (`irlume_camera::xu_safety`) to
  block emitter `SET_CUR` writes to Dell UltraSharp 4K WB7022 (`413c:c015`)
  Unit 6 firmware-flash (`0x03`, `0x04`, `0x0D`) and `resetUVC()` (`0x01`)
  selectors while leaving non-matching devices, other units, and safe
  selectors untouched, extract the pure `#![forbid(unsafe_code)]` ONNX
  protobuf wire walker into `irlume_common::onnx_proto`, and add `cargo-fuzz`
  targets, seeds, and CI coverage for `smbios_shutter`, `onnx_proto`, and
  `camera_profiles` (`#159`, ADR-0023, ADR-0047, `#1683`).

- Enforce a compile-time `#159` vendor UVC Extension Unit and USB DFU
  bootloader safety denylist (`irlume_camera::xu_safety`) across emitter
  override, automatic enable, discovery, recovery, raw test-tool, and `xu_set`
  write boundaries, blocking all emitter `SET_CUR` writes to USB DFU
  bootloader identities (SunplusIT `1bcf:0b12` and `1bcf:0b1d..0b26` excluding
  `0b1f`, plus HP `03f0:714b` and `03f0:0761`), Realtek's vendor command XU
  (`{1229A78C-47B4-4094-B0CE-DB07386FB938}`), Sonix's sole vendor XU
  (`{28F03370-6311-4A2E-BA2C-6890EB334016}`), SPI-flash/DFU (`0x09`, `0x0E`,
  `0x0F`, `0x16`, `0x18`) and raw ASIC/I2C/MCU-RAM (`0x02`, `0x03`, `0x04`,
  `0x05`, `0x1A`, `0x1B`) selectors on the SunplusIT primary XU chain,
  AIT/SigmaStar DFU/flash XU (`{23E49ED0-1178-4F31-AE52-D2FB8A8D3B48}`)
  selectors `0x03`/`0x04`, Logitech BRIO raw EEPROM XU
  (`{1F5D4CA9-DE11-4487-840D-50933C8EC8D1}`) selectors `0x03`/`0x04`, and
  Logitech BRIO device-reset XU (`{FFE52D21-8030-4E2C-82D9-F587D00540BD}`)
  selector `0x11` while leaving Microsoft's camera-control XU and isolated
  emitter controls (`{52182091-...}` selector `0x02`, `{26B8105A-...}` selector
  `0x0E`) unaffected (`#159`, `#1669`).

- Harden `irlumed`, `irlume-core`, `irlume-common`, `irlume-auth`, AppArmor,
  systemd, tmpfiles, and NixOS daemon boundaries: sync parent directories
  durably on new state/keyring/secondary/recovery directory creation; enforce
  durable per-account secret-verification rate limiting with admin reset and
  precondition-first checks across `SealPassword`, `ReleaseTokenForDisarm`, and
  `RecoveryRestore`; decouple `NoCapture` `Class::Plain` work from cross-user
  camera refusal and victim penalty-box attribution, add per-UID `Plain` rate
  limiting, make `token_delivery::acquire_cancellable` preemptible by
  `Class::Auth`, and pre-create `/run/lock/irlume-pam.lock` (`0600 root:root`)
  in `tmpfiles.d` and `nix/module.nix`; verify socket-activated listeners via
  `NETLINK_SOCK_DIAG` (`UNIX_DIAG_VFS`) with `RestartPreventExitStatus=75` in
  `irlumed.service` and `nix/module.nix`; remove `/usr/local/{bin,sbin}` from
  `SystemCommand::path_in` and enforce `O_PATH | O_NOFOLLOW` root-owned
  ancestor checks (preserving NixOS `1775` `/nix/store` intermediates and
  single-UID unprivileged user namespaces); add `owner @{PROC}/@{pid}/fdinfo/[0-9]* r,`
  and `network netlink raw,` to AppArmor profiles and packaging parity checks;
  address `"org.freedesktop.login1"` with reply-sender checks in
  `shared_unlock.rs`; reject symlinks at `/etc/irlume/settings.conf`; replace
  detached connect threads in `irlume-common::client` with deadline-bounded
  nonblocking connect and nonblocking `request_before_deadline`; propagate
  directory-read errors via `try_list_users_at`; complete `PendingScopedDeletion`
  ordering, crash-recovery blocking, UID validation, and stale staging cleanup;
  resolve pending secondary intent journals in `ListProfiles`; bound startup
  sweep/key-migration locks under watchdog supervision; record post-selection
  `attempt.camera` across normal and panic paths; guard `PenaltyBox` thread
  spawn failure and byte-level `unit_key_hex` parsing in `attempt_record.rs`
  (`#1722`).

### Fixed

- Fix CLI rollback snapshot generations, PAM line assembly, non-root backup
  checks, dpkg status classification, and Bitwarden TUI state reporting
  (`#1721`): allocate fresh rollback snapshot generations per independent
  unconfirmed rollback while reusing legacy `<id>.before-rollback` directories
  when resuming interrupted rollbacks; require both live and sidecar completion
  in public rollback `done` state; bind greeter recipe flags into Machine API
  plan IDs, refuse machine apply before the first PAM write on unreadable login
  recipes, and enforce `caps_established()` and effective-method reachability;
  align PAM continuation joining and CR handling with upstream Linux-PAM
  `_pam_line_assemble`; allow non-root `read_checked_backup` inspection of
  root-owned `/etc/pam.d` backups while keeping strict effective-uid checks on
  restore; classify healthy residual-config dpkg states (`deinstall ok
  config-files`) as absent; and surface `bitwarden::tui_state()` I/O errors
  explicitly on the TUI `b` shortcut.

- Fix TUI enrollment cancellation, state/focus parity, split-pane layout, and
  light-theme contrast defects (`#1720`): cancel parked enrollment on
  navigation, filter bar, Activity History, and actions; isolate Enrollment
  Result input and scroll from hidden Faces actions; bind Diagnostics context
  menus to stable `(label, fix_id)` within filtered rows; align Biopolicy,
  `probes.debug_tracing`, Overview readiness (including healthy
  fingerprint-only hosts), Wallet trigger derivation, Enrollment hardware
  warnings, recognizer-aware 30-scan Faces capacity, affirmative `meets_floor`
  checks in `CameraDiagSheet`, and 512-byte `TextInput` reporting; clear `F6`
  focus on navigation, exit inline filter editing on Activity clicks, register
  both lines of Preferences rows for right-click menus, sync paused
  `LogsDrawer` viewports on resize, add clickable Cancel buttons on running
  sheets, reserve Wallet pipeline and Diagnostics Fix badge widths at 35%/45%
  splits, and adapt light-theme foregrounds to measured OSC 11 / `#C0C0C0`
  backgrounds for `>= 4.5:1` AA contrast.

- Harden runtime library loading, unlock helpers, camera qualification reads,
  PAM wait fallback deadlines, and KCM PAM error display: enforce root-only
  `O_NOFOLLOW` root-owned non-group/world-writable ancestry validation in
  `irlume-vision` for `ORT_DYLIB_PATH`, `IRLUME_TFLITE_LIB`, and packaged/system
  candidates, retain the verified `TrustedLibrary` FD in `tflite::LIB` for
  `Delegate::xnnpack`, avoid canonicalizing stale `/proc/self/fd/*` strings from
  `dladdr().dli_fname` while scrubbing fd paths from errors, and refuse bare
  `dlopen("libonnxruntime.so")` as root; keep transient D-Bus lookup timeouts
  retryable via `RETRY_AFTER` and gate I/O against a single deadline sample in
  `irlume-gkr-unlock`; harden `irlume-kwallet-init` with `RLIMIT_CORE=0` and
  `PR_SET_DUMPABLE=0` before reading stdin, switch `run()` to `enter_user()`,
  preserve raw non-UTF-8 absolute `pw_dir` bytes without NSS re-lookup, and
  align `privileged()` and 4-arg `c_ulong` `prctl` calls across both helpers;
  guard `capture_qualification::read_record()` with `O_NONBLOCK` and regular-file
  checks; enforce the shared wait deadline on `unseal` + `wait` fallback
  identity verification in `irlume-pam`; and display PAM `read_error` states
  (`"unreadable"`, `"non-utf8"`, and unknown values) explicitly in KCM
  `LoginPage.qml` instead of misreporting unreadable stacks as `"Not wired"`
  (`#1719`).

- Harden `irlumed`, `irlume-core`, `irlume-common`, `irlume-auth`,
  `irlume-vision`, and `irlume-gkr-unlock` durability, security boundaries, and
  startup/IPC reliability: resolve outstanding secondary-camera intent journals
  before mutating and guard publication under lock against unexpected journals
  or source drift (using unique per-attempt staging filenames with RAII cleanup);
  supervise `irlume-startup` completion and use fallible socket-watchdog thread
  creation so startup failures exit cleanly instead of remaining `"starting"`
  indefinitely; cap non-root peers to one in-flight `Class::Auth` and
  `Class::Plain` job in `Arbiter`, prioritize `uid 0` ahead of non-root peers,
  block non-root preemption of root or other-UID work, and withdraw all
  abandoned queued jobs; eliminate root symlink existence oracles on
  `~/.local/share/keyrings/*` in `SealPassword` via full `/` to leaf
  `O_PATH`/`O_NOFOLLOW` ancestor walks + pinned UID verification, and move
  `keyring.exists()` strictly after `drop_privileges` in `irlume-gkr-unlock`;
  harden `RawConversation` `/run/lock/irlume/tpm-raw-conversation` with
  drop-before-TPM-close ordering, `(st_dev, st_ino)` unlink verification, full
  `O_NOFOLLOW` ancestor walks, and bounded `EEXIST` retry; make last-profile
  scoped deletion (`DeleteProfile` and `ForgetRecognizer`) UID-bound and
  resumable with parent-directory `fsync`s and `DeleteAllFaceData` cleanup;
  propagate `read_dir` errors and `VisibleNotDurable` split-publish visibility;
  replace `.exists()`/`.try_exists()` storage checks with fail-closed
  `symlink_metadata` probes and fix `no_dangling_link_on` on non-`NotFound`
  errors; harden newly exported cold ONNX staging files (`fchmod 0400` inside
  verified `0700` staging dir) so builds under `umask 0002` succeed; handle
  `WouldBlock`/`POLLERR`/`POLLHUP`/`POLLNVAL` in `accept_next` and track actual
  socket `(path, st_dev, st_ino)` in the watchdog; match `NameHasNoOwner` on
  `dbus 0.9.12` errors in `lid_state`; record sequential grouped capture
  durations in attempt records; preserve `[0, 0, 1]` at identity `gamma(1.0)`;
  and distinguish no-camera (`CameraUnavailable`) from RGB-only convenience
  refusals (`#1712`).

- Fix daemon arbiter slot accounting, request zeroization, split-publish
  durability, liveness/vision parity, and test harness reliability (`#1708`):
  scope `Arbiter::finish` `camera_slots` release to `Class::Camera && uid != 0`,
  read daemon IPC requests into pre-allocated `Zeroizing` buffers, distinguish
  `AtomicWrite::VisibleNotDurable` in `set_camera_devices_with`, deduplicate
  config updates deterministically, rewrite and `fsync` `.high-water` across
  split sweeps and empty publishes with non-blocking startup lock checks, emit
  IR-only stage timings and `DiagnosticTraceRoute` (`IrAmbientShare`) accuracy,
  cap `apply_luma_map` gain by RGB channel headroom to preserve hue on
  `gamma()`, and adopt RAII `MockServer` and `DaemonGuard` test harnesses.

- Fix paired-rate stream attribution and capture cancellation checkpoints
  (`#1706`): preserve originating stream role via `PairedRateError` so IR
  errors (including `EBUSY` holder lookup and privacy refusals) map to the IR
  node, and check cancellation after `probe_rgb_control_diagnostics` and before
  warm-up retry sleeps.

- Fix TUI reconnect handling, `systemctl` enable/restart split, `DoctorSheet`
  failure display, and CLI flag parsing (`#1704`): drop stale `Worker::Live`
  replies across reconnects, preserve Diagnostics camera refreshes across live
  invalidation, split `systemctl enable` and `restart`, prioritize visible
  error banners over quit prompts, verify trusted `systemctl` before editing
  debug drop-ins, and exit `2` on unknown flags in `irlume update` and
  `irlume ir-setup`.

- Close trace summary, passive TUI doctor, Machine API, and CLI config-writer
  parity gaps (`#1703`): report Schema 8 IR Face-AE ROI application/settlement
  accurately in `irlume trace summary`/`explain`, wire strictly passive
  `rgb-usb-streaming`, MIPI/ISP census, and `camera-profiles` checks into TUI
  Diagnostics, preserve env-overridden `ForbidExternalCameras`,
  `EnforceBiopolicy`, and `PrivilegedFaceConsent` file provenance across light
  polls, update NixOS config paths and `sudo irlume selinux load` guidance,
  upgrade `CameraDiagSheet` to `CameraDiagnosticsWithOptions` with compact
  footer wrapping, fix `--contract` flag ordering and valued-flag guards, move
  PAM atomic writes to `fchown` before `set_permissions`, and make
  `irlume retry --help` reachable.

- Settle RGB-only and dark IR-only PAD Schema 8 Decision traces, align live IR
  clipping coaching to `IR_SATURATED_FRAC_MAX` (`0.10`), use checked arithmetic
  in `eye_glint`, align `IRLUME_PROFILE_RGB_FORMAT=ignore`, preserve ADR-0021
  cached rate evidence on cooperative cancellation/deadline expiry, clear
  exploratory XU journals on pre-write errors and aborts, enforce XU
  `bControlSize`/DFU/duplicate checks, honor `RgbBlcPolicy::Keep` in RGB
  control diagnostics, align `RoiSessionCore` with `RgbRoiCore`, harden
  `profiles::load_one` with `O_NOFOLLOW | O_NONBLOCK` + bounded reads, guard
  `nv12_to_rgb` bounds, and accept non-zero PCI domains (`#1701`).

- Harden CLI PAM wiring, non-UTF-8 PAM uninstall safety, `doctor` diagnostics,
  and Machine API rollback/error handling (`#1713`): replace UTF-8-only PAM
  reference scans with bounded `O_PATH`/`O_NONBLOCK` raw-byte inspection
  (`read_pam_bytes_bounded`) that joins backslash continuations and enforces
  exact `pam_irlume.so` filename boundaries so `irlume uninstall` refuses to
  delete `pam_irlume.so` while any non-UTF-8 or wrapped `/etc/pam.d/*` stack
  still loads it; verify `pam_irlume.so` across `/usr/local/lib*/security` and
  Debian/Fedora multiarch security paths via `O_PATH` before reopening; keep
  `irlume doctor` ONNX Runtime probing fail-closed by walking root-owned
  non-writable directories with `O_NOFOLLOW` and `dlopen("/proc/self/fd/<fd>")`;
  pin `LC_ALL=C` on `systemctl` probes and use observed `privileged_face_consent`
  in Polkit doctor output; guard `busctl --user` directly on `is_root()` and
  pin `skipped_tree_keyring` / `linked_root_store` symlink resolution with
  `openat(..., O_PATH | O_NOFOLLOW)` + `readlinkat`; stop `login rollback --json`
  from emitting trailing NUL bytes, validate `sidecar.path` before snapshotting,
  keep `restore_login_recipes_at` non-destructive on untouched invalid recipe
  files, preflight Omarchy unwire targets/backups under `lock_pam`, and fix
  `--json` error routing after value-taking flags.

- Harden `irlume tui` config/launch security and fix visual, interaction, and
  `--high-contrast` bugs (`#1711`): fail closed on `IRLUME_TUI_CONFIG` /
  `XDG_CONFIG_HOME` / non-`/root` `HOME` when running as `euid 0` and enforce
  `openat`/`O_NOFOLLOW` ancestor walks on both `ui_prefs::load` and `save`;
  restrict root `XDG_RUNTIME_DIR` to `/run/user/0`, move single-instance
  handoff from the abstract Unix namespace to a `/proc/self/fd`-pinned pathname
  socket inside the verified `0700` guard directory with fail-closed mutual
  `SO_PEERCRED` verification, and clean up the socket under `flock` on drop;
  truncate floating sheet and context-menu titles without right-padding so top
  borders render unbroken; ignore multi-line systemd `journalctl` permission
  `Hint:` continuations in `LogsDrawer` while still surfacing genuine stderr
  errors and non-zero exits; disable `EnforceBiopolicy` controls and
  `screen_actions()` when overridden by daemon env (using `active_env_var` and
  freshness-checked snapshots); align `Overview` primary CTA with its headline
  and unobserved-profile state; eliminate all `Modifier::DIM` leaks in
  `--high-contrast` mode; defer second-instance handoff while foreground sheets
  or tasks own the UI and dismiss overlays cleanly; fix Login & Apps Inspector
  copy, Overview CTA hitbox, `HalfBlock` viewfinder reticle/shoulder framing,
  `Cameras` attempt-latency refresh, disconnected `profiles` status, 2-line
  wrapped `CommandPalette` preview, 1-column scrollbar gutters, `DoctorSheet`
  separate `Unknown` count/filter, continuous Settings Inspector scrolling,
  filter-editing pointer clicks, resize scroll clamping, and `Suspend::Uninstall`
  exit/error handling.

- Harden host installers, keyring-unlock deployment, Debian/Arch/PPA packaging
  hooks, and hardware/CI harnesses (`#1709`): preflight all prerequisites and
  conflicting backups before mutating binaries or PAM stacks in
  `scripts/deploy-keyring-unlock.sh` (with strict CLI argument parsing and
  marker/vendor/drift verification on `--revert`); harden `scripts/install-host.sh`
  with full systemd unit/drop-in/`EnvironmentFile=` `IRLUME_STATE_DIR` inspection
  (refusing globs and lingering drop-ins), entry-by-entry migration verification,
  atomic staging for `--ort` and models so in-place reinstalls cannot delete
  their own inputs, and bounded `MainPID` polling across `systemd-executor` /
  pre-exec `systemd`; pass `--target x86_64-unknown-linux-gnu` consistently
  across Debian and Arch build recipes and pin explicit `umask: 0022` /
  `file_info` modes in `nfpm*.yaml` (updating `test-package-upgrade*.py` for
  `0644` `pam_irlume.so`); guard Ubuntu PPA fallback recovery so replacements
  are verified before purging only broken states, preserve held Debian packages,
  and normalize relative `TMPDIR` in `scripts/install.sh`; guard `DPKG_ROOT` in
  `packaging/ppa/debian/postinst` and surface AppArmor load failures in
  `packaging/arch/irlume.install`; and harden private `0700` directories and
  `O_NOFOLLOW` preflight/dependency checks in hardware scripts and
  `scripts/ci/isolated-cli.py`.

- Harden camera profile scanning, emitter lock directory defaults, PAM `wait`
  deadline enforcement, and `fprintd` helper invocation (`#1710`): propagate
  mid-scan `read_dir` I/O errors in `irlume-camera` profile loading instead of
  silently returning partial scans (and set deterministic `0644` fixture modes
  so camera profile tests pass under `umask 0002`); tighten the fallback
  `/run/lock/irlume` directory creation mode in `emitter_journal` from `0755`
  to `0700`; stop PAM `wait` mode from starting an extra daemon request or
  sleeping dead tail time once `remaining <= WAIT_RETRY_GAP` while preserving
  `PAM_IGNORE` password fallback; and harden `irlume-fingerprint` helper lookup
  with root-confined component-by-component `lstat` resolution (honoring NixOS
  sticky `1775` `/nix/store` ancestors while rejecting non-sticky
  group-writable ancestors), dynamic username/finger validation, and `--`
  option separators on `fprintd-enroll` and `fprintd-verify`.

- Fix login transaction rollback safety, Machine API contract parity,
  fingerprint listing error handling, and LightDM service-change reconciliation
  (`#1707`): refuse transactions before writing when a pre-existing
  `.pre-irlume` backup is non-UTF-8 or unreadable so rollback can never delete
  it; persist write-ahead sidecar rollback progress (`begin` before sidecar
  restore) and include `snapshot` on unconfirmed sidecar backup failures;
  persist `login-recipes.json` during machine `login apply` and snapshot/restore
  both `login-recipes.json` and `login.wired` on rollback while preserving
  `login.wired` when it changed post-apply or external wired stacks (`sudo`,
  `polkit-1`) remain active; refuse imperative machine `login plan|apply|rollback`
  commands on NixOS with `unsupported-platform` while keeping `login status`
  and `login verify` read-only; silence stderr notes during machine login
  plan/apply; report `requires_root: true` consistently in `login plan`, filter
  already-restored surfaces from rollback dry-run previews, keep
  `authTestGuidanceData` open to additive contract-1 fields, add `login.verify`
  and `login.rollback` schemas, and document dynamic `lock-screen` service
  selection; propagate `fprintd-list` errors through fingerprint slot selection
  and return unknown availability (`None`) when `busctl` is absent; and
  reconcile retired managed roots on LightDM PAM service changes once stopped.

- Fix KDE System Settings (`kcm_irlume`) readiness, capability negotiation, and
  login-mode guidance: prioritize `status.camera.capture_blocked` as a problem
  over positive sensor readiness, complete `version` contract-1 and
  `status-json` capability negotiation before requesting or displaying status
  (ignoring stale status failures and clearing stale banners on version
  refusals), and instruct typing `yes` at the prompt rather than pressing an
  empty Enter for wired `cosmic-greeter` surfaces (`#1705`).

- Fix installer, keyring-deploy, packaging, and CI edge cases: recognize both
  `install ok installed` and `hold ok installed` (and ignore
  `deinstall ok config-files`) in `scripts/install.sh`, switch Arch version
  queries to locale-independent `LC_ALL=C pacman -Q irlume` inside the download
  directory while tolerating `warning:` lines, restart an already-running
  `irlumed` on upgrades in `scripts/install-host.sh` with fail-closed `MainPID`
  executable checks, preserve and restore pre-existing custom
  `/etc/pam.d/plasmalogin` configs safely on apply and `--revert` in
  `scripts/deploy-keyring-unlock.sh` (requiring root and refusing symlinks or
  non-regular backups), dispatch `packaging/debian/postinstall.sh` on
  maintainer-script action with offline/chroot/`DPKG_ROOT` unit enablement and
  `.reconcile-timer-armed` parity, bind `CARGO_TARGET_DIR` explicitly in Arch
  and Debian builds, expand the Debian glibc 2.35 floor check to all seven
  shipped Rust artifacts, enforce version-aware release asset inventories in
  `scripts/verify-release-assets.py`, derive PPA signing and verification
  commands from actual `$PPAREV`/`$SERIES`, fail CI when `kcmshell6` is
  missing, and require strict `enabled` baselines in
  `scripts/test-package-upgrade.py` (`#1705`).

- Add human-readable `startup-timed-out` error wording in KDE System Settings
  (`kcm/src/ui/labels.js` with `pagetest` coverage), document `session-busy`
  and `keyring-token-armed` in the `MACHINE-API.md` error table, update
  `CONFIGURATION.md`, `TRACING.md`, `NIXOS.md`, and `irlume.org` reference,
  troubleshooting, hardware, and 9-tool comparison pages for `settings.conf` /
  TUI / MIPI-ISP / RGB PAD parity, and warn against dropping
  `attach_disconnected` when enabling AppArmor complain mode in
  `packaging/apparmor/` (`#1213`, `#1700`).

- Align Fedora and Nix packaging license metadata with shipped components:
  declare the Fedora SPDX conjunction (`GPL-3.0-or-later AND Apache-2.0 AND
  BSD-2-Clause AND BSD-3-Clause AND BSL-1.0 AND ISC AND
  LicenseRef-Fedora-UltraPermissive AND MIT AND MPL-2.0 AND Zlib`) on the
  main RPM in `packaging/fedora/irlume.spec`, set explicit
  `License: GPL-3.0-or-later` on the `irlume-selinux` and `irlume-kcm`
  subpackages, mark bundled TFLite notices (`LICENSE.tensorflow`,
  `THIRD-PARTY-NOTICES`) with `%license`, change `nix/package.nix` from
  `lib.licenses.gpl3Only` to `lib.licenses.gpl3Plus` to match `Cargo.toml`
  and `nix/package-kcm.nix`, and guard both in
  `scripts/check-packaging-parity.sh` (`#1699`).

- Fix TUI CLI-parity drift and responsive `80x24`/`90x24` rendering in
  `irlume tui`: handle `startup-timed-out` and `declined` in `auth test`
  feedback, surface daemon `model-cache`, `ir-calibration`, legacy
  `require_eyes_open`, off-thread `debug-tracing`, and off-thread AppArmor
  checks in `Diagnostics` and `Faces`, gate `ONNX Runtime: loaded` when
  `Backend::LiteRt` is active, reuse `PACKAGED_ORT_PATHS` and `doctor`
  capture-schedule formatting without leaking raw snake_case tokens, pass real
  in-flight loading state to `source_status`, replace stale `open Repair`
  labels, render distinct empty vs filled styling on the enrollment progress
  bar, protect `Cameras` status columns at `90x24`/`80x24` and pin the
  `Overview` primary CTA at `80x24`, adapt footer keycaps without needless
  ellipsis, map `⚠` activity entries to `Warning`, replace the ambiguous `▣`
  added-camera glyph with single-width `▪`, and add non-color status glyphs
  while removing green styling from unknown hardware states (ADR-0030, `#1686`).

- Allow `irlumed` read-only access to `/usr/share/irlume/cameras.d/` and
  `/usr/share/irlume/cameras.d/*.toml` in both AppArmor profiles
  (`packaging/apparmor/usr.bin.irlumed` and `usr.local.bin.irlumed`), fixing
  the enforcing-mode `EACCES` split-brain where unconfined `irlume doctor`
  read shipped profiles while confined `irlumed` failed; add `cameras.d/`
  documentation, cross-distro packaging wiring (Debian, PPA, Fedora, Arch,
  Arch nightly, Nix, and `scripts/install-host.sh`), packaging parity checks,
  and CI `cameras.d/*.toml` contract validation (ADR-0023, ADR-0045, `#1677`).

- Add human-readable KDE System Settings titles for the `camera-profiles`,
  `rgb-usb-streaming`, and `capture-blocked` doctor checks in
  `kcm/src/ui/labels.js`, with KCM test assertions and an automated CI parity
  gate against `docs/reference/MACHINE-API.md` and
  `schemas/machine-api-v1.schema.json` (`#1676`).

- Pin both offline Debian builds (`--offline` and `--litert-capable`) to the
  signed `0.20.0` Debian donor so they reuse ONNX Runtime 1.32.0 and all seven
  `models-v2` weights without manual `liveness_vit.onnx` pre-seeding (`#1663`).

## [0.20.0] - 2026-12-24

### Changed

- Deliver the final grouped sequential authentication decision before tearing
  down the batch's final `IrSession` (`ADR-0027` amendment 2026-12-24 via
  `capture_sequential_batch_overlapped_deferred` and
  `DeferredSequentialIrRelease`), preserving RGB-before-IR release, immediate
  release before any retry or on batch/evaluation/matching errors,
  cancellations, or expired grants, `SequentialIrRelease` trace accounting,
  post-release retry budget re-checks (`RELEASE_ALLOWANCE_FLOOR = 1800 ms`),
  and unconfirmed-shutdown containment while removing 1.3-1.6 s of post-capture
  USB `STREAMOFF` teardown from the user-visible unlock path on sequential-only
  cameras such as NexiGo N930W.

- Skip the 5-frame IR `STREAMON` startup flush on warm ADR-0021 continuity
  probes when a clean cold full 30-delta fill for the exact same
  `(node, StreamRole::Ir, StreamContract)` empirically proved frames `0..=5`
  already cleared the exact integer IR floor without parked buffers, sequence
  gaps, or corruption (`ADR-0021` amendment 2026-12-24). Cameras with slow
  initial frames (such as NexiGo N930W) or startup buffer parks keep the full
  5-frame flush automatically, warm zero-flush escalation or parks revoke the
  flag fail-closed, and `IRLUME_ADAPTIVE_IR_FLUSH=0` restores the fixed
  5-frame flush independently of `IRLUME_RATE_AMORTIZATION=0`.

- Pin the immutable `models-v2` release across `models/SHA256SUMS`,
  `scripts/fetch-models.sh`, Nix, Arch (`irlume` and `irlume-git`), Fedora,
  Debian/PPA packaging, and CI workflows, updating `liveness_vit.onnx` from
  FP32 (`327.53 MiB`) to the selective post-GELU-exempt quantized artifact
  (`hybrid_qint8_60_nbits8_12fc2`, `85.81 MiB`, `-73.8%` size, `1.39-1.78x`
  faster CPU inference, bit-exact across non-VNNI AVX2 and AVX-VNNI CPUs on
  ONNX Runtime `1.32.0`, `ADR-0013` amendment 2026-12-23). `models-v1` remains
  untouched for older releases, and all six companion models are unchanged.

### Security

- Reject non-finite or non-2-logit ViT PAD outputs in `vit_p_spoof`, run a
  deterministic synthetic finite-output self-test
  (`PadVit::verify_prepacked_output`) on cold prepacked RGB PAD cache builds
  before promoting `<cache_key>`, and gate ADR-0047 prepacked caching of
  `MatMulNBits` graphs on ONNX Runtime `>= 1.32.0` (pre-export fast check,
  post-export validation, and warm-hit legacy purge) with automatic in-memory
  fallback on older runtimes (`ADR-0047` amendment 2026-12-23).

### Added

- Add `benchmarks/pad-candidates/quantize_liveness_vit_selective.py` and the
  `ADR-0013` 2026-12-23 qualification amendment documenting selective
  post-GELU-exempt INT8 quantization (`hybrid_qint8_60_nbits8_12fc2`,
  `85.81 MiB`) ahead of immutable `models-v2` publication.

### Fixed

- Preserve retained post-reset RGB probe frames and paired IR probe frames
  after a post-`STREAMON` stale RGB ROI reset during paired concurrent rate
  establishment when RGB has already cleared its post-reset auto-exposure
  warm-up floor and retains consumable contiguous post-reset frames, discarding
  only frames strictly below the raised `min_sound_observation` floor instead
  of unconditionally clearing both rings and forcing Sample 1 to wait for fresh
  bursts.

- Make the paired BRIO hot-reopen test wait for RGB readiness, keep mouse
  control sequences out of TUI test output, and report which simulated
  `systemctl` calls completed when the token-lock test fails.

## [0.19.1] - 2026-12-23

### Changed

- Issue IR `VIDIOC_STREAMON` immediately before paired concurrent rate
  establishment on fd-bound Logitech BRIO (`046d:085e`) shared VideoControl
  pairs (`PairStartupOrder::IrBeforeRgbWithFallback`, `ADR-0021` amendment
  2026-12-23), enforcing the live lease and `V4L2_CID_PRIVACY` boundary before
  and after `STREAMON` so RGB's ~850 ms `STREAMON` overlaps IR sensor settle
  without RGB startup buffer parks or simultaneous `STREAMON` `-EIO`
  contention, while preserving `IRLUME_PARALLEL_STREAM_START=0`/`1`, split-pair
  clamping, schema-v2 profile opt-outs, and one-shot `RgbBeforeIr` fallback.

- Credit clean Pass 1 `STREAMON` discards toward a peer stream's startup flush
  when paired concurrent rate establishment runs Pass 2 after only the
  companion stream parked a startup buffer (`ADR-0021` amendment 2026-12-22,
  `#1645`), clearing Pass 1 metadata at the pass boundary and keeping the full
  flush whenever the stream itself parked, recovered, dropped a sequence, or
  observed a corrupt frame.

- Pipeline per-sample RGB detection and ViT PAD (`RgbHalfModels`) on a scoped
  worker thread during grouped RGB-only batch capture
  (`capture_rgb_denoised_batch_from_session_overlapped` and
  `capture_rgb_denoised_batch_overlapped`), composing with overlapped RGB-only
  TPM startup so Samples 1 through 4 inference overlap Samples 2 through 5
  capture while keeping frame ownership zero-copy, binding every precomputed
  result to its frame's `CaptureWindow` and bit-identical detection box,
  releasing the RGB session before joining, and preserving identical 5-vote PAD
  thresholds and outcomes.

- Extend overlapped TPM enrollment unseal (`ADR-0029` amendment 2026-12-19) to
  automatic standing RGB-only hosts (`!ir_available` whose standing RGB node is
  present in the same Current supervisor inventory with zero ordinary pairs,
  zero unclassified cameras, and zero split pairs, external-camera policy
  satisfied, lid open) and overlap the background enrollment load with grouped
  RGB-only `RgbSession` `STREAMON`, AE warm-up, and delivered-rate window
  establishment (`warm_up_rgb_until_ready`). The RGB queue stays serviced while
  joining and enforcing all classified account, binding, lid, and policy gates
  strictly before Sample 1 capture, dropping the session with zero biometric
  frames collected on any loader failure, exhaustion, or authorization refusal,
  preserving user-cancellation precedence, the `IRLUME_OVERLAP_TPM_UNSEAL=0`
  rollback valve, and single-unseal reuse (`ADR-0025`).

### Fixed

- Record `ADR-0021` rate-evidence amortization completion after adaptive IR
  startup sliding or bounded `NEXIGO_IR_RECHECK_DISCARDS` recheck clears slow
  initial frames and reaches a floor-passing full 30-delta window in
  `fill_rate_evidence_with_recheck`, avoiding repeated full 30-delta IR fills
  on sequential captures and `camera-tune` rounds on slow-startup USB 2.0 IR
  cameras such as NexiGo N930W (`3443:c803`).

- Use the signed 0.19.0 Debian package for both offline builds so they
  bundle the same ONNX Runtime 1.32.0 as the online build.

- Avoid stalling IR burst plateau early exit (`burst_plateau_reached`) on
  sub-percent steady-state sensor noise and upward auto-exposure micro-drift
  by anchoring plateau comparisons with a `max(0.5 luma, 2%)` improvement
  margin, requiring two trailing frames after the plateau anchor (plus one
  extra frame if micro-drift moves `best_gate_frame` onto the tail of a
  strobing burst without an adjacent `Dark` partner yet), failing closed on
  non-finite metrics and post-anchor rising unclassified frames, and judging
  partial-burst strobe inversion in `burst_plateau_guard` against the median
  `Lit` mean.

## [0.19.0] - 2026-12-22

### Added

- Add an opt-in nonterminal advisory display brightness boost IPC signal
  (`Request::Authenticate { brightness_boost_opt_in: bool, .. }`,
  `Response::BrightnessBoost { active: bool }`) with zero backlight privileges
  in `irlumed` or `irlume-pam`. Emitted on its own daemon waiter slot without
  consuming `MAX_GUIDANCE_EVENTS` on managed concurrent and RGB-only paths
  only after `>= 4` consecutive unusable or dark RGB retries the retry loop
  admitted (never on `Spoof`, blowout, `ExposureUnmeasurable`, SecureDark IR,
  or PAD failures), limited to `MAX_BRIGHTNESS_BOOST_EVENTS` (64) frames per
  request with the last kept for the clear, cleared strictly before terminal
  `AuthResult`/error replies inside the reply's own admitted write, and
  cleared client-side on abrupt EOF.

- Query read-only `V4L2_CID_CAMERA_ORIENTATION` (`0x009a_0922`) and
  `V4L2_CID_CAMERA_SENSOR_ROTATION` (`0x009a_0923`, CCW `{0, 90, 180, 270}`)
  on already-opened capture handles (`irlume-camera::sensor_mount`), applying
  zero-copy pass-through at `0 deg`, rotating decoded RGB and winning IR frames
  upright after `YuyvContentLatch::observe` and decode (preserving V4L2 raw
  format provenance), logging a diagnostic warning for `BACK` sensors, and
  applying inverse CCW mapping in `IrSession::apply_face_roi` before ADR-0048
  UVC 1.50 ROI computation. Enrollment and liveness use the original sensor
  coordinates for IR-to-RGB calibration so saved mappings survive upgrades
  and rollbacks.

- Add opt-in 1-lit-frame lookahead facial-centroid interpolation across
  intervening dark ambient frames for motion-compensated IR ambient subtraction
  (`IRLUME_IR_AMBIENT_SUBTRACT=1`), using consecutive captured buffers
  (`Lit <-> Dark <-> Lit`, monotonic timestamps spanning less than 300 ms),
  running single-face IoU-gated
  (`>= 0.50`) direct `FrameView::Grey` detection on the opposite lit partner,
  fitting bounded 4-DOF similarity over interpolated `[left_eye, right_eye,
  mouth_center]` centroids, preserving raw unsubtracted `saturation_frame`, and
  falling back cleanly to dark-frame detection when unbracketed or ambiguous.

- During concurrent capture, allow one auto-exposure retry per request
  within the existing retry limit (ADR-0020). After three valid readings,
  Irlume checks the last ten face brightness measurements per stream
  (RGB and raw IR) for a standard deviation above 12 luma units. A retry
  clears partial votes and retained frames, and cannot renew the IR rate
  (ADR-0021). Applying a washout ROI clears earlier readings (ADR-0048).
  Set `IRLUME_AE_OSCILLATION_RETRY=0` to disable this behavior.

- Add rail-independent, eye-masked 5-pixel radius-2 flat-cross IR saturation
  shadow telemetry (`irlume_camera::flat_cross`) operating on the raw
  pre-decode unsubtracted `best_i` IR gate frame (`RawIrFrameSnapshot` across
  `Grey8`, `Grey16`, `Nv12Luma`, and `YuyvLuma`, returning `None` for `MJPG`,
  retained and evaluated only when debug logging is enabled so default runs
  incur zero extra copies), emitting coarse share-safe telemetry alongside
  liveness logs while keeping `clipping_white_level` and `ir_ceiling_known`
  unchanged (`#238`, `#358`, ADR-0031).

- Add an authentication-scoped first-frame startup watchdog. While an
  authentication window is active, a stream that delivers no sound frame
  within `IRLUME_FIRST_FRAME_TIMEOUT_MS` (default `5000`, clipped by the
  window) fails with `StartupTimedOut` instead of spending the full
  multi-window warm-up budget; deadline expiry, cancellation and shutdown
  faults keep precedence. Enrollment and camera diagnostics never arm it; a
  warm-up that times out without any frame there also reports
  `StartupTimedOut` with the same `hardware:` text, and camera diagnostics
  show that role as `unknown`. A watchdog expiry during parallel stream
  startup does not fall back to RGB-first startup or blocklist the pair, so a
  pair that stays silent only when both streams start together can time out
  again on later requests: set `IRLUME_PARALLEL_STREAM_START=0` to start RGB
  first and keep the watchdog, or `IRLUME_FIRST_FRAME_TIMEOUT_MS=0` to
  disable it (ADR-0021 amendment 2026-12-20).

- Add diagnostic UVC `PTS`/`SCR`/`FID` clock telemetry (`ir_metadata::parse_uvc_timing_sample`,
  `wrap_delta`, `UvcClockTelemetry`) with overflow-free `i128` wrap-safe deltas,
  independent UVC FAQ 2.23 `dwClockFrequency` dual-wraparound latching, UVC FAQ 2.12
  slave-clock ratio monitoring (`>= 2000 ms` window), reserved `SCR[47:43]`
  invalidation isolated from `FrameIllumination`/`CaptureStats`, and a best-effort
  `UVCH` metadata fallback (`UvchTelemetryLog`) when `UVCM` is not offered
  during discovery on active IR sessions, without double-opening owned metadata
  nodes, opening nodes during idle enumeration (`ADR-0029`), or replacing kernel
  `CLOCK_MONOTONIC` timestamps. The fallback follows the standard header
  bytes copied by Linux even when the camera reports a longer header, and
  each drain takes at most one `UVCH` buffer per negotiated metadata buffer.

- Add explicit generational scan budgeting for full primary profiles via
  `irlume enroll --improve --refresh` and
  `irlume profiles add-scan --profile P --refresh` (`ADR-0005` amendment
  2026-12-19). Records additive `FaceScan::generation` (omitted when `None` so
  legacy and pre-refresh enrollments re-serialize byte for byte) and a dedicated
  `Request::RefreshScan` / `BackendProfileMutation::RefreshScan` variant
  (keeping `BackendProfileMutation::AddScan` strictly unchanged under
  `deny_unknown_fields`). When a primary
  profile reaches `MAX_SCANS_PER_PROFILE = 30` in the loaded recognizer space
  and `--refresh` is set, capture is capped by a decaying generational budget
  (`30 / (next_gen + 1).min(10)`, floor `1`: gen 1 -> 15, gen 2 -> 10, ...,
  gen >= 7 -> 3), permanently preserves the first `10` baseline gen-0 scans and
  other recognizers' scans, refuses secondary profiles before emitter
  preflight, runs anti-mixing, cancellation, preemption, and camera-binding
  checks before evicting oldest eligible scans, and refits per-profile IR
  calibration while keeping `scaled_threshold` FAR bounds and `ADR-0017`
  auth-time immutability untouched. After the first replacement, the
  enrollment starts a `Face Scan R1`, `Face Scan R2` sequence across profiles
  and recognizers. Display names cannot set the counter. Keep refreshed enrollments
  read-only on older daemons: their writes discard the refresh history and
  the last reserved scan number.

- Let enrollment IR preflight yield to a waiting authentication or a client
  disconnect between driver calls (#117). A failed check remains inconclusive
  (#618).

- Add additive optional six-bin heuristic frontal pose spread histograms
  (`yaw_bins_6` and `pitch_bins_6`, derived from uncalibrated 2D landmark
  ratios across the frontal enrollment envelope rather than calibrated Euler
  degrees) to `ProfileCoverage`, refine `suggested_next_conditions()` with
  empty outer and intermediate pose-bin coaching hints once coarse buckets are
  covered, surface concise pose-spread summaries in CLI coverage lines
  (`irlume enroll`, `irlume enroll --improve`, `irlume profiles list`, and
  `irlume profiles add-scan`) and TUI Faces cards when present (hiding cleanly
  for older daemons), and document the additive Contract 1 schema fields in
  `schemas/machine-api-v1.schema.json` and `docs/reference/MACHINE-API.md`.

- Add additive operational error taxonomy variants (`Error::StartupTimedOut`,
  `OperationErrorCode::StartupTimedOut`, and `OutcomeCause` variants
  `CameraInUse`, `LidClosed`, and `StartupTimedOut`) plus anti-oracle
  `AttemptSituation::HighBacklighting` (`"high backlighting"`, strictly gated
  on `OutcomeKind::Uncertain` and checked before `"too dark"`). `irlumed`
  attributes `StartupTimedOut` to the camera while keeping `CameraInUse` and
  `LidClosed` camera-neutral and strike-exempt; `pam_irlume` enables
  `structured_errors: true` on verify requests, prompts `"too much backlight"`
  for `"high backlighting"`, suppresses `pamh.info` on `LidClosed`, and exits
  `wait` mode early only on terminal operational outcomes (`LidClosed`,
  `PrivacyShutter`, `StartupTimedOut`, `DeadlineExpired`) while continuing to
  wait through `CameraInUse` / `CameraBusy` contention.

- Add washout-only native-IR UVC 1.50 Face-AE Region-of-Interest (ROI)
  recovery on Linux `>= 6.15` (`irlume-camera::ir_roi`, `irlume-auth::ir_washout_roi`,
  `ADR-0048`) to rescue genuine users suffering overexposed/clipped IR faces
  without running on healthy captures or weakening PAD deny paths. Includes
  explicit V4L2 compound ROI controls (`V4L2_CID_UVC_REGION_OF_INTEREST_RECT` /
  `V4L2_CID_UVC_REGION_OF_INTEREST_AUTO`), single-streaming-interface safety
  filtering, session-end RAII restore plus lock-protected two-phase
  `/var/lib/irlume/ir-roi/` crash recovery with updated AppArmor profiles,
  paired post-ROI settle draining (`drain_pair_for_roi_settle`) with pre-ROI
  probe and ViT-score clearing, and the `IRLUME_IR_FACE_ROI=0` rollback switch.

- Add a zero-dependency static GitHub Pages landing site (`site/`) with dark
  mode (`Night IR`) default and opt-in light mode (`Optical Paper`), strict
  `'self'`-only CSP hygiene, de-inlined TUI walkthrough captures, interactive
  hardware/distro/Simple-Mode setup views, automated CI parity and workflow
  contract checks (`scripts/ci/check-site.py`, `scripts/ci/test-check-site.py`),
  and a SHA-pinned Pages deployment workflow (`.github/workflows/pages.yml`).

### Changed

- Accelerate Votes 2 to 4 YuNet CPU face detection inside managed concurrent
  authentication with request-local 2x tracked-ROI dynamic-shape ONNX
  inference (`Detector::detect_any_roi`, `Detector::detect_roi`, pure zero-dep
  protobuf spatial-shape patcher preserving bit-exact `640x640` static parity
  and transparent LiteRT fallback), keeping Vote 1 and Vote 5 strictly
  full-frame, falling back immediately to full-frame on the same frame (before
  BlazeFace rescue) on zero faces, multiple faces, or interior crop-edge drift,
  verifying full-frame `ir_count == 1` before permitting ADR-0048 washout ROI
  writes, resetting tracks on non-`Live`, rescue, washout ROI, AE-oscillation
  retry, or vote clears, and adding the `IRLUME_TRACKED_ROI_DETECT=0` rollback
  valve.

- Migrate `irlume-pam` from the `archledger/pam_sm_rust` `pamsm` fork to the
  maintained `archledger/pamlume` (`v0.1.0`) Linux-PAM service module interface
  with explicit `DF_1_NODELETE` linking on `pam_irlume.so`, scoped token/data
  borrows, and zero transitive dependencies (ADR-0012 2026-12-21 amendment).

- Extend overlapped background TPM 2.0 template-key unseal across first-attempt
  managed concurrent `arm_pair_transactionally` and `establish_pair_rate` on
  pinned, environment-overridden, and single-candidate automatic ordinary
  camera paths (keeping multi-camera automatic routing and all split routes
  strictly serial), binding a sole automatic candidate under an RAII revert
  guard before `admission`, wiring a `loader_failed` abort `CaptureControl`
  that cancels startup early without emitting `PairArmFailure` or
  `PairRateEstablishmentFailure` degradation or triggering spurious sequential
  fallback, ending the attempt with a typed `enrollment-wait-exhausted`
  setup error that stops a PAM verification `wait` loop (not `wait unseal`),
  instead of a degradation, when the load or its authorization outlasts the
  bounded startup frame discard, keeping both queues serviced with validated
  discards during the post-load join and authorization, and joining strictly
  before
  `calibrated_registration_for_live_pair`, frame admission, detection, PAD, or
  matching (`IRLUME_OVERLAP_TPM_UNSEAL=0` rollback; ADR-0025, ADR-0029
  amendment 2026-12-19).

- Overlap background TPM 2.0 template-key unseal (`PendingEnrollmentLoad`) with
  camera lease acquisition and device open on pinned or environment-overridden
  ordinary authentication paths when the primary enrollment is encrypted and
  its sealed key is readable, adding a lock-free `NotFound`/wrong-uid
  pre-check, pure worker-elapsed `EnrollmentLoad` trace timing, strict
  pre-stream join and authorization gates, reverse drop safety (handles and
  lease release before loader drain), and `IRLUME_OVERLAP_TPM_UNSEAL=0`
  rollback (ADR-0025, ADR-0029).

- Retain a bounded, buffer-recycled raw-payload tail (`RGB_BURST = 5`,
  `IR_BURST = 10`) of validated frames drained during inter-vote paired
  processing (`process_pair_while_draining`) so consecutive PAD votes overlap
  V4L2 capture behind CPU inference without changing burst sizes, PAD voting,
  or model weights, with per-frame `500 ms` age front-trimming, bounded
  `MAX_RETAINED_META` IR metadata draining, pre/post emitter checks on attested
  YUYV streams, fail-closed error/panic clearing, and independent
  `IRLUME_DRAIN_RETENTION=0` rollback (ADR-0021).

- Upgrade IR-to-RGB enrollment calibration (`fit_ir_to_rgb_registration_consensus`)
  to evaluate per-scan bounded 4-DOF similarity hypotheses across all paired
  enrollment scans by projected bounding-box IoU (`inter / union`, tie-breaking
  on lower median landmark error), seeding inlier refitting so registration
  survives heavy outlier contamination while preserving ADR-0024 camera-binding
  scopes and clean fallback above 64 scans.

- Add an IR upper flanking-band background glare check to detailed live
  verification coaching (`CoachingReason::TooBright`) on raw unsubtracted
  single or `Selected` burst IR frames when strictly more than 10% of stride-2
  pixels in either upper flank exceed `face_luma + 0.2 * (255 - face_luma)`,
  strictly gated on `Verdict::Uncertain` with zero effect on PAD verdicts or
  match scores.

- Add bounded (`10 s`) exponential (`50 -> 100 -> 200 -> 250 ms`) post-resume
  camera-open backoff during authentication for transient waking-sensor errors
  (`ENODEV`, `ENOENT`, `EIO`, `EAGAIN`, `ETIMEDOUT`, `ENOSPC`, `EPIPE`,
  `EPROTO`), coordinated between `PrepareForSleep(false)` (`notify_host_resumed`
  + `mark_suspend_resumed`) and lazy `SuspendTracker` clock-gap detection
  without double-arming, with `IRLUME_RESUME_OPEN_BACKOFF=0` rollback.

- Add a `1000 ms` initial settle window and increase display hold hysteresis
  from `300 ms` to `600 ms` on detailed live verification coaching so fast
  unlocks stay visually calm while high-priority blocking cues
  (`SingleFaceOnly`, `TooBright`, `TooDark`) still appear after `100 ms`,
  higher-priority cues preempt immediately, and `Live`/`Spoof` clearances
  remain instantaneous.

- Add passive UVC 1.50 VideoStreaming capability, clock, colorimetry, and
  alternate-setting bandwidth parsing (`uvc_descriptor`) with automatic
  uncompressed `NV12` RGB preference on unqualified USB 2.0 composite RGB+IR
  cameras where `YUYV + IR` exceeds the conservative 3,072 B/uframe pair
  threshold (one High-Speed isochronous endpoint maximum) while `NV12 + IR`
  fits at their factory intervals, preserving stored `ConcurrentQualified`
  `YUYV` records (ADR-0007), never auto-selecting `MJPG` (ADR-0045), surfacing
  passive `rgb-usb-streaming` diagnostics in `irlume doctor`, and adding
  `IRLUME_USB2_BANDWIDTH_NV12=0` rollback.

- Accelerate YuNet letterbox preprocessing with a bit-exact per-frame
  axis-separated path (and direct `FrameView::Grey` IR detection) and overlap
  Vote-4 `glintr100` identity inference across Vote 5's `capture_pair_with`
  I/O wait on tight concurrent Live pairs, verified by Vote-5 normalized RGB
  and IR bounding-box IoU (`>= 0.35`) with fail-closed fallback and
  `IRLUME_SPECULATIVE_IDENTITY=0` rollback (ADR-0020).

- Replace per-authentication synchronous `systemd-logind` `LidClosed` polling
  in `irlumed` with a persistent fixed-system-bus monitor featuring unique
  owner pinning (`NameOwnerChanged` re-sync), asymmetric `500 ms` close
  debounce (immediate `0 ms` open), `PrepareForSleep(false)` wake hooks,
  matching AppArmor `dbus (receive)` rules, and `IRLUME_LOGIND_MONITOR=0`
  rollback (while keeping `IRLUME_IGNORE_LID_STATE=1` zero-D-Bus).

- Add RAM-headroom-gated (`MemAvailable >= 2x` prepacked data size, `5 s`
  cooldown) off-worker `POSIX_FADV_WILLNEED` page-cache prefetch of verified
  read-only ADR-0047 `model.onnx.data` descriptors triggered on
  `PrepareForSleep(false)`, `Authenticate`, `UnsealPassword`, and `Identify`,
  with `IRLUME_MODEL_PREFETCH=0` rollback.

- Default paired RGB+IR stream activation (`PairStartupOrder::ParallelWithRgbFallback`)
  on non-split UVC pairs with proven distinct streaming endpoints (dual-USB
  pairs, dual-VideoControl composite cameras, and single-VideoControl
  multi-VideoStreaming cameras such as Logitech BRIO), with symmetric RGB/IR
  `parallel_stream_start = false` profile opt-out, automatic one-shot serial
  fallback and process blocklisting on recoverable startup failure, and
  `IRLUME_PARALLEL_STREAM_START=0` rollback (ADR-0021).

- Upgrade live framing guidance edge-cut margins (`irlume-auth::guidance`) from
  a fixed `2.0 px` margin to resolution-independent `IOD / 5.0` for usable IR
  faces and `bbox / 15.0` for RGB and fallback detections while preserving the
  `2.0 px` minimum floor and existing anti-oracle invariants.

- Open paired RGB and IR endpoints concurrently under the held
  `CameraOperationSession` lease (`open_pair`) during authentication,
  assessment, verification self-tests, and enrollment, overlapping per-node
  device pinning, privacy checks, and V4L2 negotiation on slower USB 2.0
  cameras with one-shot sequential fallback on transient USB/V4L2 open
  contention and without weakening ADR-0029 selection order (#1399).

- Retain validated post-flush and post-AE-warmup frames from a clean paired
  rate-establishment pass after a bounded priming or Pass 1 parked startup
  buffer is isolated and discarded, while keeping in-pass parks, session
  corruption, floor misses, and `parked_startup_buffers` telemetry fail-closed
  (ADR-0021 amendment 2026-12-18, #1399).

- Defer ArcFace identity inference on pure presence-retryable non-Live samples
  (framing, washout, or missing-face `Uncertain`, and lit `SpoofNoIrFace`, with
  no recorded PAD execution failure) inside the managed concurrent PAD
  collector, avoiding wasted identity work on discarded retries while preserving
  dark-IR, PAD-failure, enrollment-boundary, and ordinary eager precedence
  (ADR-0020 amendment 2026-12-18, #1399).

### Fixed

- Keep both held RGB and IR streams drained via `process_pair_while_draining`
  while joining an in-flight Vote-4 speculative identity worker on Vote 5 in
  `irlume-auth`, preventing V4L2 ring-buffer overflow and continuity failures
  when inter-vote drain retention lets `capture_pair_with` finish ahead of
  embedding inference (ADR-0020, ADR-0021).

- Serialize open-time UVC EP0 negotiation (`V4L2_CID_PRIVACY`, `VIDIOC_S_FMT`,
  `VIDIOC_S_PARM`, `VIDIOC_TRY_FMT`, and `sensor_mount`) per fd-derived parent
  `usb_devpath` in `irlume-camera` so concurrent `open_pair` calls on composite
  USB cameras (such as Logitech BRIO `046d:085e`) never race Linux `uvcvideo`'s
  per-interface queue lock over shared EP0 `VS_PROBE_CONTROL` transfers, while
  keeping distinct USB devices and non-USB endpoints concurrent.

- Eliminate Logitech BRIO (`046d:085e`) IR auto-exposure brightness undershoot
  on rapid reopens (`< 2.5 s` after stream close) via an fd-scoped,
  cooldown-gated warmup in `irlume-camera` that clears retained undershoot
  probe frames and advances the IR stream to at least `24` sound frames in the
  epoch while draining paired RGB non-stalling and honoring cancellation,
  privacy refusal, and lease bounds. Cold starts, idle reopens (`>= 2.5 s`),
  full 30-delta rate fills, and non-BRIO cameras add zero discards; set
  `IRLUME_BRIO_IR_REOPEN_WARMUP=0` to disable.

- Accept standard 2-byte UVC metadata headers with `EOH=0` and mid-frame `PTS`
  transitions in `ir_metadata::parse_frame_metadata`,
  `parse_uvc_timing_sample`, and `parse_uvch_timing_sample`, matching Linux
  `uvcvideo` (`uvc_video_decode_meta`) and restoring `UVCM` illumination
  provenance and concurrent capture on Logitech BRIO (`046d:085e`) after
  `#1606`, while invalidating only `pts` (`None`) in clock telemetry when
  intra-frame `PTS` shifts and keeping `ERR`, `STI`, `FID`, `EOF`, and strict
  TLV validation fail-closed.

- Stop camera tuning at safe boundaries on disconnect, a waiting login or
  deadline expiry. Report unconfirmed stream stops in status, Diagnostics
  and the TUI. Label the RGB recognition test and distinguish it from the
  configured sensor verification test (ADR-0027, teardown amendment).

- Reset stale UVC 1.50 `CT_REGION_OF_INTEREST_CONTROL` settings left behind on
  single-streaming-interface RGB cameras once per stream epoch right after the
  first post-`STREAMON` dequeue (probing `ROI_AUTO` first, never querying
  `MIN_VAL`, verifying `DEF` fits live `MAX` bounds, committing atomic
  `count = 2` `DEF` only when `CUR != DEF`, discarding pre-reset retained
  frames and resetting AE warm-up discards, and restoring the displaced ROI via
  quiescence-gated `#426` non-clobbering pure RAII on session drop; follows
  ADR-0048 UVC 1.50 ROI wire constraints), with `IRLUME_RGB_ROI_RESET=0`
  rollback.

- Support binary `0..=1` `V4L2_CID_BACKLIGHT_COMPENSATION` webcams by selecting
  `min(2, maximum)` when step-aligned instead of skipping cameras whose
  advertised maximum is `1`, preserving `#426` readback confirmation and
  non-clobbering restore semantics.

- Harden UVC 1.50 payload metadata parsing (`ir_metadata::parse_frame_metadata`)
  by failing closed on still-image `STI` (`0x20`) packets while allowing
  intra-frame `SCR` advances across microframes (relaxing the initial `#1606`
  `EOH=0` and intra-frame `PTS` rejections above for Logitech BRIO
  compatibility).

- Recover stale RGB and IR camera controls left behind by prior video-call or
  streaming tools using readback-confirmed, quiescence-gated RAII guards
  (`V4L2_CID_EXPOSURE_AUTO` manual exposure rescue verified via
  `VIDIOC_QUERYMENU` and dropped after `V4L2_CID_EXPOSURE_AUTO_PRIORITY`,
  `V4L2_CID_POWER_LINE_FREQUENCY` `Disabled -> Auto` anti-flicker rescue when
  advertised by `VIDIOC_QUERYMENU` without overriding 50 Hz or 60 Hz,
  `V4L2_CID_FOCUS_AUTO`, `V4L2_CID_AUTO_WHITE_BALANCE`, and IR-side
  `V4L2_CID_ZOOM_ABSOLUTE` wide-angle reset with privacy-refusal teardown),
  with rollback env switches `IRLUME_RGB_AUTO_EXPOSURE=0`,
  `IRLUME_RGB_ANTIFLICKER=0`, `IRLUME_RGB_AUTO_FOCUS=0`,
  `IRLUME_RGB_AUTO_WB=0`, and `IRLUME_IR_ZOOM_RESET=0`.

## [0.18.0] - 2026-12-17

### Added

- Add plain-language Diagnostics titles in `irlume-kcm` (`kcm/src/ui/labels.js`)
  for all 12 newer `irlume doctor` checks (`secure-boot-certificates`,
  `pcr7-binding`, `shim-validation`, `tpm-firmware`, `tpm-pcr-bank`,
  `tpm-lockout`, `tpm-storage-keys`, `tpm-endorsement`, `debug-tracing`,
  `ir-node-access`, `model-cache`, and `login-overrides`), along with
  client-side camera USB/location and share-safe diagnostics summary helpers and
  a `copyToClipboard` invokable on `IrlumeKcm`.

- Add a zero-TOCTOU host-local prepacked ONNX model cache under
  `/var/cache/irlume` for the heavy manifest models (`glintr100.onnx` and
  `liveness_vit.onnx`) with trusted component-wise `openat` root verification,
  protobuf `external_data` location validation, opportunistic Linux
  `fs-verity` integrity, `IRLUME_MODEL_CACHE=0` / `model_cache=0` kill switch,
  conditional `model-cache` reporting in `irlume doctor`, tmpfiles.d/AppArmor
  provisioning, and cache cleanup on `irlume uninstall` and Debian, Ubuntu PPA,
  Arch, and Fedora package removal (on NixOS, remove `/var/cache/irlume`
  manually or via `irlume uninstall` after disabling the module, since its
  tmpfiles rule creates the directory without an expiry age) while leaving
  `irlumed.service` unchanged (ADR-0047).
- Add bounded pure-Rust Motion-JPEG (`V4L2_PIX_FMT_MJPEG`) infrared luma
  decoding (`IrPixel::MjpgLuma`) behind the default-off `IRLUME_IR_MJPG=1`
  IR Phase A lab gate, attested passively from sysfs and fd-bound USB
  descriptors (`KSMEDIA_MJPG_IR` without overlapping ordinary `MJPG`, or
  ADR-0031 §1 MS-XU without colour processing controls) and supporting
  `GREY`-to-`MJPG` fallback while keeping credential release fail-closed
  (`white_level() == None`) until IR Phase B hardware PAD and exposure
  qualification completes (ADR-0045 §5, amended 2026-12-17).
- Detect ghost-IR USB cameras in `irlume camera census` and `irlume doctor` by
  passively scanning sysfs USB descriptors on unbound camera-class interfaces
  for VideoStreaming interfaces that advertise exclusively kernel-unmapped
  Microsoft IR format GUIDs (`KSMEDIA_L16_IR` / `KSMEDIA_MJPG_IR`), and
  cross-check advertised IR GUIDs against live V4L2 `fourccs` (disambiguating
  overlapping ordinary formats such as `VS_FORMAT_MJPEG` and ordinary `Y16`)
  so patched kernels that map an IR GUID suppress false warnings.
- Add deterministic closed-lid docking camera selection and lazy post-suspend
  cache invalidation: `irlumed` reads systemd-logind `LidClosed` over the fixed
  system bus with AppArmor destination alignment and unique-owner sender
  pinning (opt-out via `IRLUME_IGNORE_LID_STATE=1`), skips built-in cameras
  before opening any device (`SkipReason::LidClosed`) to select enrolled
  external pairs or fail closed to password, and lazily detects
  `CLOCK_BOOTTIME - CLOCK_MONOTONIC` suspend gaps on explicit camera requests
  to clear stale ADR-0021 rate completions, successful IR emitter override
  memos (while preserving failed write-limiter refusals), and process-local
  runtime capture-schedule degradations without background wake listeners
  (#603).
- Add shared face bounding-box sharpness, contrast, and inter-ocular quality
  metrics in `irlume-vision::quality` (deduplicating `irlume-cli` calibration
  tooling), log RGB face sharpness and contrast as debug telemetry on
  authentication without altering PAD or match decisions, and reject severely
  blurred scans during enrollment (`ENROLL_MIN_LAPLACIAN_VAR = 15.0`, disable
  with `IRLUME_ENROLL_BLUR_GATE=0`) with focus advice on short captures.
- Add `cameras.d/` schema v2 optional `[capture]` preferences
  (`preferred_rgb_format`, `preferred_rgb_bus_speed`, and
  `parallel_stream_start`) shared between `irlumed` and `irlume doctor` through
  one `negotiate_rgb_stream_via` path with automatic fallback to compiled
  `DECODABLE_RGB` order while preserving explicit `--rgb-format` overrides and
  the Logitech BRIO `800x600 YUYV` quirk (ADR-0023 amendment 2026-12-16,
  ADR-0045 Phase 2 wiring), add RAII wide-angle reset and restore for
  `V4L2_CID_ZOOM_ABSOLUTE` during RGB sessions (with `IRLUME_RGB_ZOOM_RESET=0`
  rollback), and extend explicit privileged `ir_emitter::microsoft_xu_report`
  with strictly read-only, descriptor- and `GET_INFO`-gated structured
  capability decoding for MSXU selectors `0x02`, `0x07`, `0x08`, and `0x0A`
  (`#159`).
- Persist camera-scoped 6-float IR-to-RGB affine registration (`IrToRgbRegistration`)
  per camera group under ADR-0024 (`Enrollment` for primary and `SecondaryGroup`
  through `CameraGroupView::matching_enrollment`), fit it from paired enrollment
  landmarks with multi-profile overwrite protection, and verify calibrated
  cross-spectrum bounding-box overlap (`GetAreaOfOverlap`) via
  `LivenessGate::evaluate_calibrated` while returning `Verdict::Uncertain` on
  mismatches (ADR-0034).
- Add translation-aligned `ir_probe::subtract_aligned` and landmark-aligned
  affine motion-compensated D1 ambient IR subtraction behind the opt-in
  `IRLUME_IR_AMBIENT_SUBTRACT=1` gate (off by default), sharing single-source
  `ir_probe::{LOW_AMBIENT_SKIP, STROBE_MIN_GAP, SUBTRACT_MIN_RESULT}` thresholds
  across `irlume-camera` and `irlume-auth` while keeping `saturation_frame`
  strictly raw lit.
- Retain validated post-flush probe frames during paired rate establishment
  (`IR_BURST = 10` raw payloads for IR with bounded 32-entry `IlluminationLog`
  metadata draining; `RGB_BURST = 5` strictly post-AE-warmup payloads for RGB)
  and reuse them in Sample 1 on paired authentication, enrollment, and
  verify-test sessions while preserving ADR-0021 floor arithmetic, ADR-0031
  `YuyvContentLatch` raw-YUYV inspection, cross-spectrum skew alignment, and
  unamortized diagnostics (`IRLUME_RETAINED_PROBE_BURST=0` rollback). Add
  opt-in parallel RGB and IR stream activation (`PairStartupOrder`,
  `IRLUME_PARALLEL_STREAM_START=1`) with automatic one-shot recovery,
  RGB-first fallback, and process-local blocklisting on recoverable UVC
  startup errors before both streams deliver a sound frame (ADR-0021 amendment
  2026-12-16).
- Add explicit pose and lighting coverage telemetry (`ProfileCoverage`) and
  guided `irlume enroll --improve [--profile P] [--scans N]` (default `5` scans
  over `Request::AddScan`). Newly committed enrollment and add-scan captures
  record optional `yaw`, `rgb_brightness`, and `ambient_lit` display metadata on
  `FaceScan` (omitted when absent so legacy enrollments load and re-serialize
  byte-for-byte unchanged, with zero auth-time template mutation per ADR-0017).
  `ProfileSummary` and `Response::Enrolled` carry additive `coverage` buckets
  surfaced in `irlume profiles list` (human and Contract 1 `--json`), CLI
  enrollment output, and the TUI Faces card and `[a] improve` enrollment panel.
- Add prioritized, hysteresis-debounced live verification coaching for the
  managed concurrent RGB+IR path via additive `AuthGuidance` wire variants,
  opt-in `extended_guidance` on `Request::VerifyTest` and
  `Request::Authenticate`, Machine API capability
  `auth-test-detailed-guidance` (`irlume auth test --events=jsonl
  --guidance=detailed` emitting optional `coaching` codes `single-face-only`,
  `too-bright`, `too-dark`, `move-farther`, `move-closer`, `center-face`,
  `look-toward-camera`, `hold-still`, or `null`), and live terminal coaching in
  the TUI's "Test authentication for this account" action. Keeps plain
  `--guidance` (`auth-test-guidance`), bare `irlume auth test` usage-error
  conformance, TUI `[i]` (`IdentifyFor`), `Error::PrivacyShutter`, and
  `irlume-pam` unchanged, and never inspects PAD or match scores.
- Parse Microsoft UVC 1.5 `MetadataId_CaptureStats` (`id = 3`, 80 bytes) in a
  single pass alongside `MetadataId_FrameIllumination` (`id = 6`), add
  descriptor-gated, selector-isolated `MSXU_CONTROL_METADATA` (`0x09`) opt-in
  under its own `selectors/{filing_key}-msxu09` lock and recovery record, decode
  read-only `MSXU_CONTROL_FACE_AUTHENTICATION` (`0x06`) `GET_MAX` IR streaming
  interfaces in `microsoft_xu_report`, detect and contain strobe-inverted
  firmware illumination flags across burst plateau exit, gate-frame selection,
  provenance, and split capture, and surface optional share-safe
  `capture_stats` and `metadata_inverted` fields on `CameraIlluminationState`
  and `irlume camera diagnostics`.

- Extend `irlume camera diagnostics` with a share-safe human summary alongside
  Contract 1 `--json`, additive `fourcc`, `width`, `height`, and
  `parked_startup_buffers` fields on `CameraStreamRateEvidence`, and opt-in
  `--concurrent`, `--rgb-format <auto|yuyv|nv12|mjpg>`, and
  `--compare-formats` flags over `Request::CameraDiagnosticsWithOptions`
  (keeping default `irlume camera diagnostics --json` on legacy
  `Request::CameraDiagnostics`). Diagnostic sessions opt out of ADR-0021 rate
  amortization, enforce ADR-0032 sequential-only split-pair leases, honor
  cooperative cancellation and bounded deadlines, and specify
  `camera.diagnostics` in `schemas/machine-api-v1.schema.json`.

- Add trace schema 7 with per-stream `parked_startup_buffers` on concurrent
  `RateEvidence` records, projecting back to schema 6 for schema-6 subscribers
  without losing rate evidence and rendering `, parked N` in `irlume trace
  summary` when nonzero.
- Surface passive, share-safe USB/UVC descriptor metadata (`bcdDevice`,
  `bcdUVC`, and MS-XU unit ID and control flags) in both `irlume camera
  census` (`evidence` strings, including unreadable USB `uvcvideo` nodes ahead
  of their `errno` cause) and `irlume support-report` (additive
  `uvc_descriptor` on `SanitizedCameraContext` and `uvc:` text line) without
  opening cameras, invoking ioctls, or altering saved ADR-0007 qualifications.
- Record in-flight client cancellations and preemptions as `cancelled` instead
  of `failed` across `irlumed` traces and recent support-report events, while
  keeping completed biometric decisions, worker faults, and real timeouts
  (`DeadlineExpired`) distinct and emitting `AuthenticationRefusal { reason:
  deadline_expired }` when authentication times out before assessment.

- Add `irlume trace summary FILE.jsonl [--output FILE.txt]`, a structurally
  share-safe offline renderer for validated diagnostic traces (schemas 1
  through 7). Renders chronological per-operation capture schedules, stream
  contracts, rate establishment, segmented delivered rates and cumulative drop
  counters, per-stage timings, emitter outcomes, detection counts, refusal
  categories, and fixed categorical IR washout prose while omitting all
  `Decision` scores, thresholds, metric names, verdicts, and raw `OperationId`
  hex values, failing closed on dropped events, and publishing `--output`
  files via mode-`0600` no-replace `SecureArtifact`.

- Add `Request::VerifyTest` and optional `AuthTier` (`secure` or `convenience`)
  on `Response::AuthResult` so `irlume auth test --events=jsonl` (including
  `--guidance` and the TUI's "Test authentication for this account" action)
  automatically verifies against the active camera's hardware tier on RGB+IR,
  experimental IR-only, RGB-only convenience, and `biopolicy`-enabled hosts
  while keeping PAM's `Request::Authenticate` fail-closed gates untouched
  (ADR-0046). Emits an optional additive `"tier"` field in Contract 1
  `auth.test` results, omits `"refusal"` on grants to match
  `schemas/machine-api-v1.schema.json`, falls back once to legacy
  `Authenticate` on older daemons, and gives tier- and refusal-aware TUI
  feedback.

- Add bounded pure-Rust Motion-JPEG (`V4L2_PIX_FMT_MJPEG`) RGB decoding via
  `zune-jpeg` (compiled without unsafe SIMD in `irlumed`, strict mode, 16 MiB
  and 4K bounds, single-scan baseline DCT only, automatic ITU-T T.81 Annex K
  `DHT` injection for DHT-less UVC webcams, and a dedicated `mjpg_decode` fuzz
  target; ADR-0045). `DECODABLE_RGB` places `MJPG` after `YUYV` and `NV12`,
  unlocking MJPG-only RGB webcams without altering existing cameras or saved
  ADR-0007 qualifications.

- Add Simple and Advanced progressive-disclosure modes to `irlume tui`
  (ADR-0030 amendment 2026-12-15): a visible clickable `Simple | Advanced`
  header toggle persisted per user in `$XDG_CONFIG_HOME/irlume/tui.toml`
  (overridable via `IRLUME_TUI_CONFIG`), a 4-page Simple default (`Overview`
  with dismissible Day-1 setup checklist, `Faces`, `Login & Apps` with inline
  Wallet and Recovery setup, and plain `Health & Help`), a decluttered Simple
  footer and hidden idle Activity strip, and session-temporary Advanced
  elevation for `--page`, KDE System Settings `goto:` handoffs, and
  Diagnostics fixes without overwriting a saved `mode = "simple"` preference.

- Add mouse-first GUI ergonomics to `irlume tui`: ANSI-native pointer hover
  highlights (`NO_COLOR`-safe), clickable inline setting switch badges on
  Preferences and Login & Apps (opening the existing confirmation dialogs),
  double-click execution in **More actions** (`F2`), clickable top-right `[×]`
  close buttons and outside-click dismissal for non-destructive overlays while
  keeping confirmation/input/error modals safety-locked (ADR-0030), rendered
  interactive vertical scrollbars, bracketed paste and `[Tab] Show` / `[Tab] Hide`
  mask toggling for secret inputs, and timed non-blocking status toasts.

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

- Refresh the KDE Plasma 6 System Settings module (`irlume-kcm`) UI with
  pure-Kirigami grouped cards (`SectionCard`, `StatusRow`, `StatusBadge`,
  `NavRow`) while keeping the `Qt 6.5` / `KF 6.2` floor and zero
  `kirigami-addons` dependency: add a top readiness summary card, inline
  per-row TUI handoff buttons, chevron navigation rows (including
  `--page settings`), paired USB camera cards with wrapping plain-text
  evidence chips, human-first login wiring rows with `Wired` / `Not wired`
  badges, and collapsible Diagnostics cards with click-to-expand detail
  drawers, `Copy ID`, and share-safe `Copy summary` clipboard actions.

- Accept `--since=<duration>` (in addition to `--since <duration>`) on
  `irlume support-report --json` while preserving empty `stderr` and Contract 1
  `usage-error` envelopes, and label negotiated V4L2 capability rates in human
  `irlume doctor` output as `(negotiated)` without changing `doctor --json`
  check details.

- Extract the 6,502 lines of inline `#[cfg(test)] pub(crate) mod tests` out of
  `crates/irlume-core/src/tpm.rs` (10.0k -> 3.5k lines; zero production edits)
  into focused sibling modules under `crates/irlume-core/src/tpm/tests/`.

- Extract the 8,041 lines of inline `#[cfg(test)] mod tests` out of
  `crates/irlume-cli/src/pamwire.rs` (12.4k -> 4.4k lines; zero production edits)
  into focused sibling modules under `crates/irlume-cli/src/pamwire/pamwire_tests/`.

- Modularize `crates/irlume-cli/src/main.rs` (10.6k -> ~390 lines) into focused
  command and diagnostic modules (`enroll_cmd`, `keyring_cmd`, `daemon_client`,
  `dev_tools`, `doctor/{mod,tpm}`, and `main_tests`) with zero behavior changes.

- Modularize `crates/irlume-cli/src/tui.rs` (13.5k -> 1.8k lines) into focused
  sibling modules (`observations`, `diagnostics`, `workers`, `input`, `render`,
  and `views/{overview,faces,devices,security}`) with zero behavior changes, and
  widen the TUI camera-authority source test to scan every production module
  under `src/tui/`.

- Redesign the project banner (`docs/assets/banner.svg`,
  `docs/assets/banner-dark.svg`) and desktop application icon
  (`packaging/desktop/io.github.archledger.Irlume.svg`) with the path-outlined
  Lume Eclipse mark and wordmark, and wire `README.md` with GitHub `<picture>`
  dark/light theme switching.

- Replace the outdated `v0.3.0` `docs/assets/irlume-demo.gif` with a compact,
  synthetic-data TUI walkthrough rendered directly from the current
  `irlume tui` interface, and add static TUI reference screenshots
  (`docs/assets/tui-overview.png`, `docs/assets/tui-framing-guide.png`, and
  `docs/assets/tui-diagnostics.png`) to `docs/reference/TUI.md`.

- Polish `irlume tui` usability and visual clarity across screens: show fixed
  `1`-`9` section digits in the sidebar and `F3` picker, replace bare `yes`/`no`
  Overview badges with observed facts, consolidate clickable `F4 details` into a
  single padded top-border indicator, add directional scroll indicators on
  overflowing pages, fold uninstalled greeters on Login & Apps, give Faces a
  uniform selection highlight and clickable action row without prose keys,
  align first-run padding and footer action, dim modal backdrops with distinct
  cancel/primary buttons, and clean up Cameras/Diagnostics/Preferences layout
  glitches.

- Extract the 16,487 lines of inline `#[cfg(test)] mod tests` out of
  `crates/irlume-cli/src/tui.rs` into ten focused sibling
  `crates/irlume-cli/src/tui/*_tests.rs` suites with zero production behavior
  changes.

- Add `docs/security/AUDIT-GUIDE.md` (30-minute critical-path code audit tour,
  per-crate production LOC and `unsafe` inventory, and verification posture) and
  `docs/reference/PACKAGING.md` (downstream packager entry point, registered in
  `scripts/ci/sync-docs.py`), expand `docs/user/FAQ.md#is-this-ai-generated`,
  add role-based navigation to `docs/README.md`, and add low-friction
  contribution paths to `.github/CONTRIBUTING.md`.

- Refresh `README.md` with pre-install hardware and lockout summaries,
  native package manager commands first, a release-pinned inspect-first
  installer foldout, a supply-chain verification summary, and direct
  `#is-this-ai-generated` links; update stale TUI tab and test-count
  references in `docs/security/VERIFY.md`; archive `0.15.0` and older
  changelog entries to `docs/changelog-archive.md`; and archive completed
  root `tasks/` checklists under `docs/superpowers/tasks/`.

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

- Pin `irlumed.service` with `org.freedesktop.systemd1.Manager.RefUnit` on a
  private system D-Bus connection across `irlume uninstall` teardown (and
  explicitly `UnrefUnit` before disabling/removing units) so stopping a
  manually started `disabled` or otherwise unreferenced daemon does not
  trigger systemd `CollectMode=inactive` unit garbage collection and wipe
  `InvocationID`/`ExecMain*` before quiescence is verified; also refuse
  `LoadState != "loaded"` in `check_stopped()` for installed disk units.

- Extend Logitech BRIO 4K (`046d:085e`) `YUYV 800x600` concurrent RGB+IR
  negotiation and 14-frame AE warm-up from USB 3 (`>= 5 Gbps`) to USB 2.0
  High-Speed (`>= 480 Mbps`), requesting `15 fps` on USB 2.0 when enumerated
  so `uvcvideo` selects the 2-transaction-per-microframe alternate setting
  (`1984 B/uframe`) instead of dropping frames on 3-transaction-per-microframe
  `24 fps`/`20 fps` endpoints while keeping USB 3 at its factory `30 fps`
  default.

- IR camera endpoints that advertise compressed `MJPG` alongside `GREY` or
  16-bit grey (such as Shinetech `3277:0033` on the ASUS Zenbook 14X OLED)
  now classify as `Role::Ir` instead of undecodable `Role::Rgb`, restoring
  automatic IR discovery and pairing without `IRLUME_IR_DEVICE`; `MJPG`-only
  webcams still classify as `Role::Rgb` and warn, and `irlume camera census`
  passively reports Microsoft `KSDATAFORMAT_SUBTYPE_{L8,L16,MJPG}_IR` GUIDs
  from single-stream USB descriptors (including `L16_IR`/`MJPG_IR` subtypes
  not mapped by Linux `uvcvideo`, #1553).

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

---

Older releases (`0.15.0` back to `0.1.0`) are preserved verbatim in [docs/changelog-archive.md](docs/changelog-archive.md).

[Unreleased]: https://github.com/archledger/irlume/compare/v0.22.0...HEAD
[0.22.0]: https://github.com/archledger/irlume/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/archledger/irlume/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/archledger/irlume/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/archledger/irlume/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/archledger/irlume/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/archledger/irlume/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/archledger/irlume/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/archledger/irlume/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/archledger/irlume/compare/v0.15.0...v0.16.0
