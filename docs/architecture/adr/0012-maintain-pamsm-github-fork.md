# ADR-0012: Maintain a GitHub-only pamsm fork

**Status:** Amended (2026-12-21; superseded for active `irlume-pam` builds by `archledger/pamlume` `v0.1.0`)
**Date:** 2026-08-20 (amended 2026-12-21)
**Implementation:** Complete. Fork repository
<https://github.com/archledger/pam_sm_rust>, branch `irlume-patches` at
`ac9f644240e95c49246cb6b55adce2f2aea12a77` (signed annotated tag
`irlume-0.5.5-patch.1`, GPG `F35053398E3C80FE20891B82C10B8492BD7F30C6`;
the governance PR #1 squash-merged as the GitHub-signed, DCO-carrying commit
`ac9f644240e95c49246cb6b55adce2f2aea12a77`). irlume consumes exactly that
rev: PR #505, merged as `aef04e6653cd91c5af843bf6c155a38e0729b629` (tree
`c8d39511fee27957fb02cf6a9708853363123044`); the vendored
`third_party/pamsm-0.5.5` copy is deleted and forbidden to return by
`scripts/check-packaging-parity.sh`. Evidence:
[`docs/research/2026-08-20-maintained-pamsm-fork-verification.md`](../../research/2026-08-20-maintained-pamsm-fork-verification.md)

## Context

Irlume implements a Linux-PAM service module through `pamsm 0.5.5`. That
release was published and tagged on 2024-06-28, and the upstream repository has
had no commits since. The much older date shown for the project's latest GitHub
Release belongs to release object 0.3.0, not to the crates.io 0.5.5 package.
The distinction does not change the maintenance conclusion: irlume cannot rely
on timely upstream security or compatibility work.

PR #502 needed two binding changes for its single-field privileged
authentication contract:

- clear `PAM_AUTHTOK` with `pam_set_item(PAM_AUTHTOK, NULL)` before face work;
- display informational text without borrowing a conversation response.

The temporary in-tree patch also removed two invalid-pointer dereferences found
by GitHub CodeQL. Reviewing the remaining binding exposed further ownership
work that should not remain anonymous dependency debt: exported PAM callbacks
need complete pointer validation and panic containment, the cross-thread handle
escape is unnecessary for irlume, and module-data secret buffers need explicit
zeroization.

The binding is small enough for downstream ownership, and irlume already uses
the same exact-revision fork model for `rust-tss-esapi`. A maintained GitHub
fork preserves upstream history while giving irlume an auditable place for CI,
security policy, issues, and future Linux-PAM improvements.

## Decision

Fork `https://github.com/rcatolino/pam_sm_rust` to the public repository:

```text
https://github.com/archledger/pam_sm_rust
```

Use GitHub as the only distribution channel. Do not publish a crates.io package
and do not rename the Cargo package or Rust crate. Irlume will select the fork
through Cargo's patch mechanism with the Git URL above and the full 40-character
OID of the verified hardening checkpoint. That OID does not exist until the
hardening commits are created; the migration records it directly and never
substitutes a branch or tag.

The fork has two long-lived branches:

- `master` mirrors the original upstream and receives no irlume-only changes;
- `irlume-patches` is the protected default branch and maintained release line,
  initially based on upstream tag `0.5.5`.

The dependency is a permanent irlume-owned security boundary, not a temporary
patch expected to disappear when upstream publishes again. A future maintained
upstream or alternative binding may replace it only after an explicit design,
API audit, complete PAM tests, and installed acceptance testing.

The first pinned fork revision must include the existing token-clearing and
response-free informational APIs plus the complete initial hardening defined in
the related design. Irlume must not release with a partially initialized fork.

## Alternatives considered

### Keep the source under `third_party/`

This is reproducible and currently tested, but it provides no independent CI,
branch protection, issue history, security policy, or reusable audit trail.
It also makes a permanent fork look like a one-off source patch. Rejected.

### Publish a renamed crates.io successor

This would improve registry discovery but creates a second package identity,
release channel, ownership surface, and consumer compatibility promise that
irlume does not need. The user explicitly chose GitHub-only distribution.
Rejected.

### Migrate immediately to another Rust PAM binding

`pam-bindings 0.3.0` is actively maintained and has useful FFI hardening, but
it does not expose every Linux-PAM operation irlume currently needs. Migration
would still require an irlume-owned adapter and would change a larger part of
the already live-tested authentication boundary. Keep it as a future
alternative, not the initial ownership strategy.

### Hand-write the complete PAM ABI in irlume

Irlume uses only part of PAM, but entrypoint generation, error values, items,
module data, cleanup callbacks, and conversations are a coherent reusable
boundary. Embedding all of that in the product would couple application logic
to unsafe ABI details. Rejected.

## Consequences

- Irlume owns security response, compatibility, tests, and maintenance for the
  forked boundary.
- Every irlume build resolves the same reviewed Git commit; branch movement
  cannot change a locked build.
- Distribution remains offline-capable through `cargo vendor --locked` and the
  existing source-completeness checks.
- The in-tree `third_party/pamsm-0.5.5` copy and its path-specific packaging
  rules are removed only after the Git revision passes all migration gates.
- Fork checkpoints use signed annotated Git tags for provenance; tags and
  branches are never dependency selectors.
- Upstream copyright, license, history, and attribution remain intact.
- Public issues and contributions may improve the fork, but irlume's verified
  Linux-PAM requirements determine support scope and release timing.

The detailed contract is in the
[GitHub-maintained pamsm fork design](../../superpowers/specs/2026-08-20-github-maintained-pamsm-fork-design.md).

## Amendment 2026-12-21: Migrate from `pamsm` fork to `archledger/pamlume`

### Context

The original decision noted that a future maintained Linux-PAM binding could
replace `archledger/pam_sm_rust` only after an explicit design, API audit,
complete PAM tests, and installed acceptance testing. While the `pamsm` fork
hardened `pam_sm_rust 0.5.5`, its public surface still reflected upstream's
`GPL-3.0-only` design, string-based item/token lifetimes, and indirect `pamsm`
crate patching.

`archledger/pamlume` was built under `GPL-3.0-or-later` with zero transitive
dependencies, explicit per-group traits (`Authentication`, `Account`,
`Password`, `Session`), scoped callback borrows for tokens and typed module
data, explicit `DF_1_NODELETE` linking on `pam_irlume.so`, and an explicit
Linux-PAM 1.7.x lifetime and residency contract.

### Decision

Migrate `crates/irlume-pam` from `archledger/pam_sm_rust` (`pamsm 0.5.5`) to
the GitHub-only `archledger/pamlume` repository:

```text
https://github.com/archledger/pamlume
```

- Pin `pamlume` in root `Cargo.toml` `[workspace.dependencies]` by full
  40-character Git commit SHA (`8982f74df8257ec09bfb69dad43fed0da1899627`,
  signed annotated tag `v0.1.0`, `src/` tree
  `b78bbf32a523ca3bd0eff7bb94a79344221b4574`, GPG
  `F35053398E3C80FE20891B82C10B8492BD7F30C6`). Never use a branch or tag as a
  Cargo selector.
- Remove `pamsm` from `[patch.crates-io]`, `crates/irlume-pam/Cargo.toml`,
  `Cargo.lock`, `deny.toml` (`[sources].allow-git` and the `GPL-3.0-only`
  exception), and `nix/package.nix`, replacing them with `pamlume` and its
  exact Nix `outputHashes` entry.
- Enforce the exact 40-character `pamlume` commit pin and the absence of
  `pamsm` in `scripts/check-packaging-parity.sh`, and refresh the tracked
  CycloneDX SBOM (`crates/irlume-pam/irlume-pam.cdx.json`).
- Keep `crates/irlume-pam/build.rs` emitting `-Wl,-z,nodelete` (`DF_1_NODELETE`)
  for `pam_irlume.so` and keep `session_state.rs` using the versioned module
  data key `pam_irlume_session_v2`.
- Keep `https://github.com/archledger/pam_sm_rust` public, protected, and
  intact at `5cd182d42076bd4fd0a8c4367f042c6d641a2457` (`irlume-0.5.5-patch.2`)
  for rollback and historical builds.

### Scope and Linux-PAM compatibility note

`pamlume` `0.1.0` targets Linux x86-64 with glibc and qualified Linux-PAM
1.7.x runtime builds: Arch (`pam 1.7.3-1`, glibc `2.44+r95+ga19add984c22-1`),
Fedora 44 (`pam-1.7.2-2.fc44`, glibc `2.43-9.fc44.x86_64`), Debian testing
(`libpam0g 1.7.0-8`, glibc `2.43-7`), and Ubuntu 26.10 (`libpam0g
1.7.0-5ubuntu4`, glibc `2.44-1ubuntu2.1`). Tested Linux-PAM releases below
1.7.0 are outside the `pamlume` `0.1.0` qualification envelope: Ubuntu 22.04
(`1.4.0-11ubuntu2.8`) predates both upstream `50ab1eda` (`v1.5.0`, `pam_end.c`
private confdir cleanup) and `4e8af902` (`v1.6.0`, `pam_start.c` handler
cleanup on initialization failure), and Ubuntu 24.04 (`1.5.3-5ubuntu5.7`)
still predates `4e8af902`.

### Verification before migration

- Independent library, ABI, consumer, and `pam_wrapper` stack gates passed on
  `pamlume` `0.1.0` (`src/` tree `b78bbf32a523ca3bd0eff7bb94a79344221b4574`;
  prior maintenance of the `pamsm` fork involved reading that code, so this
  record makes no formal clean-room claim).
- Cross-distro matched runtime-library lifetime and residency qualification
  passed in offline Arch-launched KVM guests across Arch Linux (`pam 1.7.3-1`),
  Fedora 44 (`pam-1.7.2-2.fc44`), Debian testing (`libpam0g 1.7.0-8`), and
  Ubuntu 26.10 (`libpam0g 1.7.0-5ubuntu4`).
- Full-OS offline UEFI KVM install, upgrade, rollback, and uninstall
  qualification passed on Arch Linux (`pam 1.7.3-1`) and Fedora 44
  (`pam-1.7.2-1.fc44`, enforcing SELinux).
- Controlled hardware acceptance passed on Fedora 44 KDE (enforcing SELinux,
  `pam-1.7.2-2.fc44`, live `kde` and `plasmalogin` face grants and TPM keyring
  reseal, zero SELinux AVCs and zero coredumps) and Arch/CachyOS (`pam 1.7.3-1.1`,
  paired RGB+IR camera and TPM 2.0, isolated PAM service parity and timeout
  coaching), followed by verified rollback to official `v0.18.0` packages.

### Revert and rollback procedure

- **Installed hosts:** downgrade or reinstall the official signed `irlume v0.18.0`
  package (built against `archledger/pam_sm_rust` `5cd182d42076bd4fd0a8c4367f042c6d641a2457`,
  which ships `pam_irlume.so` without `DF_1_NODELETE`), restart `irlumed`,
  restart any long-lived PAM consumers that may have already loaded the
  `DF_1_NODELETE`-marked migrated `pam_irlume.so` (display managers, greeters,
  screen lockers, or polkit agents) or reboot the host so no resident mapping
  survives across `dlopen`, and verify package file integrity (`rpm -V irlume`
  on Fedora, `pacman -Qkk irlume` on Arch, `dpkg --verify irlume` on
  Debian/Ubuntu).
- **Source tree:** revert the migration commit cleanly with `git revert <commit>`,
  restoring `pamsm` at `https://github.com/archledger/pam_sm_rust` rev
  `5cd182d42076bd4fd0a8c4367f042c6d641a2457` in `Cargo.toml`, `Cargo.lock`,
  `deny.toml`, `nix/package.nix`, `scripts/check-packaging-parity.sh`,
  `crates/irlume-pam/irlume-pam.cdx.json`, and `crates/irlume-pam/`.
  `archledger/pam_sm_rust` remains public and protected so revert builds work
  without external intervention.
