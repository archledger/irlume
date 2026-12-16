# Auditing irlume in 30 minutes

This guide helps a skeptical engineer or security reviewer evaluate `irlume` directly from source without reading the entire workspace. It separates small, security-critical trust boundaries from large test suites, documents every `unsafe` boundary, and states plainly what automated checks verify and what has not been independently audited yet.

For threat assumptions, see [THREAT_MODEL.md](THREAT_MODEL.md). For reproducible local checks, see [VERIFY.md](VERIFY.md). For component risk tiers, see [SECURITY.md](../../.github/SECURITY.md).

## Codebase and `unsafe` footprint

Across `crates/` (excluding `examples/`), the workspace contains `477,476` Rust lines: **`196,775` production `src/` lines (~41%)** and **`280,701` test lines (~59%)** (`368` production `unsafe` expressions in `src/`, plus `9` non-test `unsafe` expressions in unshipped `examples/`). Counts below were measured at commit `a519ee41` by separating `src/` code outside `#[cfg(test)]` modules/items from `tests/`, `*_tests.rs`, `tests.rs`, and `#[cfg(test)]` blocks.

Every crate opts into `[workspace.lints.clippy]` (`undocumented_unsafe_blocks = "warn"`, `missing_errors_doc = "warn"`, `missing_panics_doc = "warn"` in [Cargo.toml](../../Cargo.toml)), compiled under `-D warnings` in CI. Pre-existing `unsafe` debt uses per-expression `#[expect(...)]` (with two legacy function-level exceptions in `irlume-kwallet-init`), so any new undocumented `unsafe` expression fails the build.

| Crate | Risk tier (`SECURITY.md`) | Prod LOC (`src/`) | Test LOC | `unsafe` (`src/`) | Primary `unsafe` boundary |
|:--|:--|--:|--:|--:|:--|
| `irlume-pam` | Critical | 1,913 | 6,955 | **5** | `SO_PEERCRED` (`getsockopt`), `fcntl(O_NONBLOCK)`, PAM session data (`retrieve_data`/`send_data`) |
| `irlume-daemon` | Critical | 18,865 | 39,590 | **36** | `SO_PEERCRED`, `crypt()` FFI, `setrlimit`/`prctl`, `fcntl`/`from_raw_fd`, `flock`, `clock_gettime`, `openat`/`poll`/`geteuid`, `attempt_record.rs` |
| `irlume-liveness` | High | 928 | 920 | **0** | None |
| `irlume-vision` | High | 5,258 | 3,015 | **11** | 6 on default Hybrid ONNX path (`lib.rs`: `dlopen`/`dlsym`/`dladdr`/`transmute`/`dlclose` runtime probe, `sched_getaffinity`/`CPU_ISSET`); 5 in private `litert.rs` (`memfd_create`/`F_ADD_SEALS`/`openat`/`geteuid`) |
| `irlume-core` | Medium | 22,070 | 30,364 | **6** | `getpwnam_r` NSS lookup (`account.rs`), `flock` (`template_key.rs`, `storage_key.rs`) |
| `irlume-camera` | Medium | 40,093 | 52,056 | **65** | V4L2/UVC `ioctl` structs, mmap capture buffers, `flock`, FD access checks (plus 2 in unshipped `examples/`) |
| `irlume-pam-view` | Medium (session PAM) | 121 | 0 | **5** | `geteuid`, `unshare(CLONE_NEWNS)`, `umount2(MNT_DETACH)` for LightDM private PAM view |
| `irlume-gkr-unlock` | Medium (helper) | 2,012 | 1,952 | **42** | `SO_PEERCRED`, nonblocking Unix socket `connect`/`poll`, `initgroups`/`setgid`/`setuid`/`getpwnam` privilege drop, `fork`/`pipe2`/`dup2`/`fcntl`/`alarm`, syslog (`LOG_AUTHPRIV`) |
| `irlume-kwallet-init` | Medium (helper) | 969 | 726 | **55** | Privilege drop (`initgroups`/uid/gid), Linux capability syscalls (`SYS_capget`/`SYS_capset`), Unix socket/FD setup |
| `irlume-password-verify` | Medium (helper) | 289 | 223 | **25** | Direct C `libpam` conversation FFI (`pam_start`/`pam_authenticate`/`pam_end`), `RLIMIT_CORE`, `PR_SET_DUMPABLE` |
| `irlume-auth` | Low (`SECURITY.md`; sole face-grant engine) | 18,967 | 36,846 | **0** | **0** in library (7 non-test `unsafe` in unshipped `examples/` for `RLIMIT_CORE`/`dup2`/`getuid`) |
| `irlume-common` | Low | 16,839 | 17,503 | **53** | `fchmod`, `fstatfs`, `flock`, `openat`, `clock_gettime`, `secure_getenv`, FD/IPC primitives |
| `irlume-fingerprint` | Low | 603 | 360 | **0** | None |
| `irlume-cli` | Low | 67,848 | 90,191 | **65** | `openat2`, `flock`, `geteuid`, `sysconf`, Linux FD/procfs helpers |

Quick grep to locate `unsafe` sites in `src/` (note: this raw grep also includes inline `#[cfg(test)]` blocks and comments, so it reports higher counts than the production-only column above):

```sh
rg '\bunsafe\b' crates/*/src/ --glob '!*_tests.rs' --glob '!*_test.rs' --glob '!tests.rs' --glob '!**/tests/**'
```

## 30-minute critical-path audit tour

Start with the five paths that control whether a user gets logged in or biometric data leaves disk. See [crates/README.md](../../crates/README.md) for the dependency graph showing why `irlume-auth` is the sole crate that decides a face grant.

### 1. PAM fail-open floor (~5 min)

- **Read:** [`crates/irlume-pam/src/lib.rs`](../../crates/irlume-pam/src/lib.rs) (`PamServiceModule::authenticate`, `setcred`) and [`crates/irlume-pam/src/session_state.rs`](../../crates/irlume-pam/src/session_state.rs).
- **What to check:**
  - Standard declines, timeouts, missing daemon, remote-session triggers (`PAM_RHOST`, SSH env, remote service, non-local cgroup/session), and errors return `PAM_IGNORE` (never `PAM_SUCCESS` on error, never `PAM_AUTH_ERR` locking out password fallback), and `setcred` always returns `PAM_SUCCESS`.
  - Two intentional `PAM_ABORT` paths exist: when `clear_authtok` fails on a shared privileged service or `cosmic-greeter` face-intent check, and when an older daemon returns an explicit polkit consent decline (`polkit-1`'s stanza uses `abort=die` to stop the stack; under plain `sufficient` or `success=1 default=ignore`, `PAM_ABORT` falls through to the password module).
  - Privileged elevation services (`sudo`, `polkit-1`) require explicit typed confirmation (`yes`) unless the machine owner opted into hands-free consent.
  - `pam_irlume.so` touches no camera, model, or template directly; it speaks only to `/run/irlume.sock`.
- **Reproduce locally:** `cargo test -p irlume-pam` (CI also runs `pam_wrapper` FFI integration tests against real `libpam`).

### 2. Daemon peer authorization and seat gating (~6 min)

- **Read:** [`crates/irlume-daemon/src/main.rs`](../../crates/irlume-daemon/src/main.rs) (`fn peer_cred`, `fn authenticate_for_dispatch`, `fn unseal_keyring`, `fn unseal_reply`), [`crates/irlume-daemon/src/attempt_record.rs`](../../crates/irlume-daemon/src/attempt_record.rs) (`holds_an_active_seat`), and [`crates/irlume-daemon/src/connection_slots.rs`](../../crates/irlume-daemon/src/connection_slots.rs).
- **What to check:**
  - Every request reads kernel-verified `SO_PEERCRED` (`uid`, `gid`, `pid`) from the Unix socket.
  - Non-root peers can only probe or manage their own account (after NSS UID verification) and can only open cameras while holding an active local logind seat (`ACTIVE_UID` in `/run/systemd/seats/*`).
  - `UnsealPassword` (after a live face match) and `UnsealKeyring` release sealed secrets only to a root peer on an eligible login or unlock service class; for GNOME keyring token management, `SealPassword` (`TokenSealed`) and `ReleaseTokenForDisarm` (after verifying the password wrap) are authorized for root or the account's own UID (`RootOrTarget`) so the CLI can re-key the login keyring (`ADR-0003`).
  - Connection slots are bounded (`64` total, `16` reserved for root, `12` per non-root UID) so local users cannot starve greeters or `sudo`.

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
  - Always enforces physical bus origin via `/sys/class/video4linux/videoN/device` (defeating userspace virtual cameras such as `v4l2loopback` or OBS) plus optional host `vid:pid` pinning (`IRLUME_CAMERA_PIN`) and `removable=fixed` gating (`IRLUME_CAMERA_REQUIRE_FIXED=1` / `forbid_external_cameras=1`), unless the root-only CI test env `IRLUME_TEST_ALLOW_VIRTUAL_CAMERA` names the exact path (which returns early and bypasses the physical-bus, `vid:pid`, and fixed-device checks).

### 5. At-rest encryption, TPM sealing, and UID ownership (~7 min)

- **Read:** [`crates/irlume-core/src/storage.rs`](../../crates/irlume-core/src/storage.rs), [`crates/irlume-core/src/tpm.rs`](../../crates/irlume-core/src/tpm.rs), [`crates/irlume-core/src/template_key.rs`](../../crates/irlume-core/src/template_key.rs), and [`crates/irlume-core/src/account.rs`](../../crates/irlume-core/src/account.rs).
- **What to check:**
  - Only 512-D L2-normalized embeddings and calibration scalars are persisted (never raw images), encrypted with AES-256-GCM under a random 32-byte TPM-sealed key on TPM hosts (unmigrated `v0.13.0` secondary camera stores remain plaintext until their next authorized write; see [`SECURITY_AT_REST.md`](SECURITY_AT_REST.md)).
  - Template keys and keyring secrets bind to a `systemd-pcrlock` policy covering a firmware-measured PCR (Tier 2) or literal PCR 7 (Tier 3), and secrets/IPC wire buffers wipe via `zeroize`.
  - Records written by current releases carry the numeric account UID and verify against NSS on load so username reuse never inherits another account's enrollment or sealed secret (legacy records written without a UID are accepted on load and stamped with the current UID on their next write; see [`crates/irlume-core/src/account.rs`](../../crates/irlume-core/src/account.rs)).

## AI-assisted development and verification posture

`irlume` is built by a solo maintainer using AI coding assistants for implementation, testing, and documentation. Evaluating an AI-assisted authentication daemon should not rely on trusting the AI or the author's prose; instead, inspect the mechanical gates that reject regressions independently:

- **Required PR checks ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) and [`.github/workflows/dco.yml`](../../.github/workflows/dco.yml)):** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (including `undocumented_unsafe_blocks`), warnings-denied rustdoc, `cargo-deny` (advisories, licenses, duplicate versions), over 6,000 unit and integration tests (including `pam_wrapper` PAM FFI, real `gnome-keyring` token delivery, `v4l2loopback` capture, and root-only password helper tests), nightly `cargo-fuzz` parser corpus (`fuzz/`), `nix flake check`, systemd unit verification + exposure ratchet, `sync-docs.py --check`, `check-packaging-parity.sh`, and single-trailer DCO.
- **Additional security and hardware checks:** CodeQL ([`.github/workflows/codeql.yml`](../../.github/workflows/codeql.yml), on pushes/PRs targeting `main` and weekly), `actionlint` and `zizmor` ([`.github/workflows/workflow-audit.yml`](../../.github/workflows/workflow-audit.yml)), AddressSanitizer ([`.github/workflows/asan.yml`](../../.github/workflows/asan.yml), on branch pushes matching crate/build paths and weekly), and self-hosted hardware checks with a real TPM and pinned TFLite runtime ([`.github/workflows/hardware-checks.yml`](../../.github/workflows/hardware-checks.yml) and `hardware-suite.yml`).
- **Policy and evidence gates:** Threshold, consent, retry, and security-posture changes require numbered ADRs ([`docs/architecture/adr/`](../architecture/adr/)); accuracy and anti-spoofing numbers link to committed datasets, scripts, and raw outputs ([VERIFY.md](VERIFY.md), [PAD_SELFTEST.md](PAD_SELFTEST.md), [FAIRNESS.md](FAIRNESS.md)).

### Honest current limitations for auditors

- **No independent third-party human security audit yet.** `irlume` is pre-1.0 and solo-maintained ([CODE_REVIEW.md](../architecture/CODE_REVIEW.md)). Independent review of the highest-impact authentication crates (Critical-tier `irlume-pam` and `irlume-daemon` authorization paths, High-tier `irlume-liveness`, and the LightDM session helper `irlume-pam-view`) is actively welcomed; report any security issue privately via [SECURITY.md](../../.github/SECURITY.md).
- **Monolithic source files:** Several core files (`irlume-daemon/src/main.rs`, `irlume-cli/src/tui.rs`, `irlume-camera/src/lib.rs`, `irlume-auth/src/lib.rs`) currently embed large inline `#[cfg(test)]` suites alongside production code, making browser-based code reading harder than necessary. Splitting inline test modules and modularizing `irlume-daemon` into smaller files is tracked as ongoing maintainability work.
