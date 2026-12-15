# Auditing irlume in 30 minutes

This guide helps a skeptical engineer or security reviewer evaluate `irlume` directly from source without reading the entire workspace. It separates small, security-critical trust boundaries from large test suites, documents every `unsafe` boundary, and states plainly what automated checks verify and what has not been independently audited yet.

For threat assumptions, see [THREAT_MODEL.md](THREAT_MODEL.md). For reproducible local checks, see [VERIFY.md](VERIFY.md). For component risk tiers, see [SECURITY.md](../../.github/SECURITY.md).

## Codebase and `unsafe` footprint

The workspace looks large at first glance (~477k Rust lines across 14 crates), but **about 76% of those lines are tests** (~362k test LOC vs ~115k production `src/` LOC; snapshot measured at commit `a519ee41`). The core biometric matcher, anti-spoofing gate, and PAM module are small and isolate `unsafe` strictly to OS FFI and syscall boundaries.

Every crate opts into `[workspace.lints.clippy]` (`undocumented_unsafe_blocks = "warn"`, `missing_errors_doc = "warn"`, `missing_panics_doc = "warn"` in [Cargo.toml](../../Cargo.toml)), compiled under `-D warnings` in CI. Pre-existing debt uses per-expression `#[expect(...)]`, so any new undocumented `unsafe` expression fails the build.

| Crate | Risk tier | Prod LOC (`src/`) | Test LOC | `unsafe` (`src/`) | Primary `unsafe` boundary |
|:--|:--|--:|--:|--:|:--|
| `irlume-pam` | Critical | 1,913 | 6,955 | **5** | `SO_PEERCRED` (`getsockopt`), `fcntl(O_NONBLOCK)`, PAM session data (`retrieve_data`/`send_data`) |
| `irlume-daemon` | Critical | 8,277 | 50,178 | **27** | `SO_PEERCRED`, `flock`, `clock_gettime`, `openat`/`poll`/`prctl`/`setrlimit`/`geteuid` |
| `irlume-liveness` | High | 927 | 921 | **0** | None |
| `irlume-vision` | High | 2,599 | 5,674 | **5** | All 5 in private `litert.rs` (`memfd_create`/`F_ADD_SEALS`/`openat`/`geteuid`); **0** in default Hybrid ONNX/TFLite path |
| `irlume-auth` | Core engine | 6,787 | 49,026 | **0** | **0** in library (7 in unshipped `examples/` for `RLIMIT_CORE`/`dup2`/`getuid`) |
| `irlume-core` | Medium | 17,283 | 35,151 | **4** | `getpwnam_r` NSS lookup (`account.rs`), `flock` (`template_key.rs`) |
| `irlume-camera` | Medium | 20,800 | 71,349 | **28** | V4L2/UVC `ioctl` structs and union reads, `flock` (plus 2 in unshipped `examples/`) |
| `irlume-pam-view` | Medium | 121 | 0 | **5** | `geteuid`, `unshare(CLONE_NEWNS)`, `umount2(MNT_DETACH)` for LightDM private PAM view |
| `irlume-gkr-unlock` | Medium | 1,198 | 2,766 | **17** | `fork`, `pipe2`, `dup2`, `fcntl`, `poll`, `alarm`, syslog (`LOG_AUTHPRIV`) |
| `irlume-kwallet-init` | Medium | 969 | 726 | **55** | Privilege drop (`initgroups`/uid/gid), Linux capability syscalls (`SYS_capget`/`SYS_capset`), Unix socket/FD setup |
| `irlume-password-verify` | Medium | 289 | 223 | **25** | Direct C `libpam` conversation FFI (`pam_start`/`pam_authenticate`/`pam_end`), `RLIMIT_CORE`, `PR_SET_DUMPABLE` |
| `irlume-common` | Low | 13,720 | 20,622 | **52** | `fchmod`, `fstatfs`, `flock`, `openat`, `secure_getenv`, FD/IPC primitives |
| `irlume-fingerprint` | Low | 36 | 927 | **0** | None |
| `irlume-cli` | Low | 40,250 | 117,789 | **40** | `openat2`, `flock`, `geteuid`, `sysconf`, Linux FD/procfs helpers |

Verify live counts at any commit directly:

```sh
rg '\bunsafe\b' crates/*/src/ --glob '!*_tests.rs' --glob '!*_test.rs'
```

## 30-minute critical-path audit tour

Start with the five paths that control whether a user gets logged in or biometric data leaves disk. See [crates/README.md](../../crates/README.md) for the dependency graph showing why `irlume-auth` is the sole crate that decides a face grant.

### 1. PAM fail-open floor (~5 min)

- **Read:** [`crates/irlume-pam/src/lib.rs`](../../crates/irlume-pam/src/lib.rs) (`PamServiceModule::authenticate`, around `fn authenticate`) and [`crates/irlume-pam/src/session_state.rs`](../../crates/irlume-pam/src/session_state.rs).
- **What to check:**
  - Every error, timeout, missing daemon, remote-session trigger (`PAM_RHOST`, SSH env, remote service, non-local cgroup/session), or refusal returns `PAM_IGNORE` (never `PAM_SUCCESS` on error, never `PAM_AUTH_ERR` locking out password fallback).
  - Privileged elevation services (`sudo`, `polkit-1`) require explicit typed confirmation (`yes`) unless the machine owner opted into hands-free consent.
  - `pam_irlume.so` touches no camera, model, or template directly; it speaks only to `/run/irlume.sock`.
- **Reproduce locally:** `cargo test -p irlume-pam` (CI also runs `pam_wrapper` FFI integration tests against real `libpam`).

### 2. Daemon peer authorization and seat gating (~6 min)

- **Read:** [`crates/irlume-daemon/src/main.rs`](../../crates/irlume-daemon/src/main.rs) (`fn peer_cred`, `fn authenticate_for_dispatch`, `fn unseal_keyring`, `fn unseal_reply`).
- **What to check:**
  - Every request reads kernel-verified `SO_PEERCRED` (`uid`, `gid`, `pid`) from the Unix socket.
  - Non-root peers can only probe or manage their own account (after NSS UID verification) and can only open cameras while holding an active local logind seat (`ACTIVE_UID` in `/run/systemd/seats/*`).
  - Sealed login passwords / keyring secrets release only to a root peer on an eligible login service class.
  - Connection slots are bounded (64 total, 16 reserved for root, 12 per non-root UID) so local users cannot starve greeters or `sudo`.

### 3. Sole face grant decision and fail-closed PAD (~7 min)

- **Read:** [`crates/irlume-auth/src/lib.rs`](../../crates/irlume-auth/src/lib.rs) (`Engine::authenticate`, `authenticate_once`, `authenticate_qualified_assessment`) and [`crates/irlume-liveness/src/lib.rs`](../../crates/irlume-liveness/src/lib.rs).
- **What to check:**
  - `irlume-auth` is the only crate that composes capture, liveness/PAD, and identity matching into a grant; `irlume-liveness` is deny-only and never grants on its own.
  - Required PAD evidence (ViT RGB and/or FLIR IR depending on route) fails closed when a model is missing, disabled, load-failed, or fails inference (`ADR-0019`).
  - Matching scores every enrolled scan without early exit to avoid timing side channels; no raw images or embeddings are logged.

### 4. Camera pinning and device trust (~5 min)

- **Read:** [`crates/irlume-camera/src/lib.rs`](../../crates/irlume-camera/src/lib.rs) (`pub fn verify_pinned`).
- **What to check:**
  - Runs before every `capture_rgb` and `capture_ir` call.
  - Always enforces physical bus origin via `/sys/class/video4linux/videoN/device` (defeating userspace virtual cameras such as `v4l2loopback` or OBS) unless the root-only CI test env `IRLUME_TEST_ALLOW_VIRTUAL_CAMERA` names the exact path.
  - Supports optional host `vid:pid` pinning (`IRLUME_CAMERA_PIN`) and `removable=fixed` gating (`IRLUME_CAMERA_REQUIRE_FIXED=1` / `forbid_external_cameras=1`).

### 5. At-rest encryption, TPM sealing, and UID ownership (~7 min)

- **Read:** [`crates/irlume-core/src/storage.rs`](../../crates/irlume-core/src/storage.rs), [`crates/irlume-core/src/tpm.rs`](../../crates/irlume-core/src/tpm.rs), [`crates/irlume-core/src/template_key.rs`](../../crates/irlume-core/src/template_key.rs), and [`crates/irlume-core/src/account.rs`](../../crates/irlume-core/src/account.rs).
- **What to check:**
  - Only 512-D L2-normalized embeddings and calibration scalars are persisted (never raw images), encrypted with AES-256-GCM under a random 32-byte TPM-sealed key on TPM hosts (`SECURITY_AT_REST.md`).
  - Template keys and keyring secrets bind to a `systemd-pcrlock` policy covering a firmware-measured PCR (Tier 2) or literal PCR 7 (Tier 3), and secrets/IPC wire buffers wipe via `zeroize`.
  - Records carry the numeric account UID and verify against NSS on load so username reuse never inherits another account's enrollment or sealed secret.

## AI-assisted development and verification posture

`irlume` is built by a solo maintainer using AI coding assistants for implementation, testing, and documentation. Evaluating an AI-assisted authentication daemon should not rely on trusting the AI or the author's prose; instead, inspect the mechanical gates that reject regressions independently:

- **Static and dependency gates (`.github/workflows/ci.yml`):** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (including per-expression `undocumented_unsafe_blocks`), warnings-denied rustdoc, `cargo-deny` (advisories, licenses, duplicate versions), CodeQL, `actionlint`, and `zizmor`.
- **Runtime, FFI, and memory-safety gates:** Over 6,000 Rust unit and integration tests (including `pam_wrapper` PAM FFI tests, real `gnome-keyring` token delivery, `v4l2loopback` capture tests, and root-only password helper tests), AddressSanitizer (`asan.yml`), nightly `cargo-fuzz` parser targets (`fuzz/`), systemd unit verification + exposure ratchet, and self-hosted hardware CI with a real TPM and pinned TFLite runtime.
- **Policy and evidence gates:** Threshold, consent, retry, and security-posture changes require numbered ADRs ([`docs/architecture/adr/`](../architecture/adr/)); accuracy and anti-spoofing numbers link to committed datasets, scripts, and raw outputs ([VERIFY.md](VERIFY.md), [PAD_SELFTEST.md](PAD_SELFTEST.md), [FAIRNESS.md](FAIRNESS.md)).

### Honest current limitations for auditors

- **No independent third-party human security audit yet.** `irlume` is pre-1.0 and solo-maintained ([CODE_REVIEW.md](../architecture/CODE_REVIEW.md)). Independent review of the small Critical-tier crates (`irlume-pam`, `irlume-liveness`, `irlume-pam-view`, and `irlume-daemon` authorization paths) is actively welcomed; report any security issue privately via [SECURITY.md](../../.github/SECURITY.md).
- **Monolithic source files:** Several core files (`irlume-daemon/src/main.rs`, `irlume-cli/src/tui.rs`, `irlume-camera/src/lib.rs`, `irlume-auth/src/lib.rs`) currently embed large inline `#[cfg(test)]` suites alongside production code, making browser-based code reading harder than necessary. Splitting inline test modules and modularizing `irlume-daemon` into smaller files is tracked as ongoing maintainability work.
