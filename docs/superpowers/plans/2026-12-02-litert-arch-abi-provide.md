# Arch LiteRT ABI Provide Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pair each capable Arch base and LiteRT payload with the workspace application ABI version without scanning compiler-dependent daemon bytes or deriving the ABI from `pkgver`.

**Architecture:** The capable base declares one `irlume-litert-abi-v1=<app_version>` provide from the `Cargo.toml` being built. Task 15 reads that provide and writes the existing byte-exact payload marker; the daemon's runtime ABI check remains unchanged and fail-closed.

**Tech Stack:** makepkg/PKGBUILD, Python 3 archive checker, shell, nFPM, Cargo workspace metadata.

**Spec:** `docs/superpowers/specs/2026-12-02-litert-arch-abi-provide-design.md`

## Global Constraints

- Never derive `app_version` from `pkgver`; the VCS package version and Cargo application version are distinct.
- Preserve the activation receipt/capability relation and `irlume=<full package version>` dependency.
- Standard Arch builds and `.SRCINFO` stay unchanged; Debian behavior and output stay unchanged.
- Do not change daemon ABI-checking code or add compiler-dependent binary retention/scanning.
- No install, live sign-in, runtime qualification or payload publication.
- Signed commits carry exactly one owner DCO and no other trailer or AI attribution.

## Review Focus

- Missing, duplicate or malformed ABI provides must refuse with a named diagnostic; Task 1 self-tests pin each case.
- Conditional makepkg array syntax must not leak an empty provide into `.SRCINFO`; Task 1 compares it byte-for-byte.
- A failed or empty receipt hash must abort packaging rather than stamp a malformed capability; Task 1 adds exact 64-lowercase-hex guards and shell tests.
- Standard builds must not gain either capable provide; Task 1 builds and inspects the standard archive.
- A payload marker using the distinct VCS package version must refuse; Task 2 retains the existing negative fixture and adds a correct provide-derived positive case.

---

### Task 1: Declare the application ABI in the capable base

**Files:**
- Modify: `packaging/arch/PKGBUILD`, `packaging/arch/test-litert-packages.py`
- Regenerate: `packaging/arch-git/PKGBUILD`, `packaging/arch-git/.SRCINFO`
- Modify: `docs/superpowers/plans/2026-12-01-litert-cross-distro-arch-first.md` Tasks 14-15 to reference this amendment
- Add: `docs/superpowers/specs/2026-12-02-litert-arch-abi-provide-design.md`, `docs/superpowers/plans/2026-12-02-litert-arch-abi-provide.md`

**Interfaces:**
- Produces: exactly one `.PKGINFO` entry `provides = irlume-litert-abi-v1=<app_version>` in a capable base, where `app_version` is exactly the root `[workspace.package] version` from the makepkg source tree.
- Preserves: exactly one `irlume-backend-activation-v1-<receipt sha256>` provide and the existing `irlume=<pkgver>` provide.

- [ ] **Step 1: Extend the failing checker self-test.** Synthetic capable bases must include a valid ABI provide. Add missing, duplicate and malformed (`irlume-litert-abi-v1=`) cases; require nonzero exit and a diagnostic naming `irlume-litert-abi-v1`. Assert the expected diagnostic for the existing wrong-hash and unstripped refusal cases too, so a traceback cannot count as a clean refusal.

- [ ] **Step 2: Run the self-test against the current checker.** Run `python3 -B packaging/arch/test-litert-packages.py --self-test`. Expected: FAIL because the new provide is not required and malformed values are not rejected.

- [ ] **Step 3: Implement the checker and PKGBUILD changes.** Require exactly one well-formed ABI provide in `check_base`. In the capable package block, parse exactly one well-formed root workspace version from `$srcdir/irlume/Cargo.toml`, append `irlume-litert-abi-v1=<app_version>` by array index, and guard every receipt hash as exactly 64 lowercase hexadecimal characters before use. Regenerate arch-git without changing `.SRCINFO`.

- [ ] **Step 4: Run packaging gates.** Run the self-test, `python3 scripts/arch-git-pkgbuild.py --check`, both existing Arch recipe test scripts, `bash scripts/check-packaging-parity.sh`, and `bash -n` on both PKGBUILDs. Expected: all pass; `.SRCINFO` is byte-identical to `f199d47c`.

- [ ] **Step 5: Rebuild and inspect both packages.** As an ordinary user, without installing, rebuild capable and standard archives from the follow-up commit. The capable archive passes the checker and has exactly one activation plus one ABI provide; the standard archive has neither and retains its prior behavior. Keep the scratch archives for Fable review.

- [ ] **Step 6: Commit.** `git commit -S -s -m "build(arch): declare the capable payload ABI version"`. Regenerate the Task 15 SDD brief after the original plan update and replace its marker-source notes with this amendment. Fable reviews before Task 2.

### Task 2: Build the Arch payload from the base ABI provide

**Files:**
- Modify: `packaging/debian/nfpm-litert-backend.yaml`, `packaging/debian/build-litert-backend.sh`, `packaging/arch/test-litert-packages.py`
- Read: `packaging/litert-symbol-floors.json` and the capable base `.PKGINFO`

**Interfaces:**
- Consumes: Task 1's exactly one `irlume-litert-abi-v1=<app_version>` provide.
- Produces: `payload-abi` containing exactly `irlume-litert-v1 <app_version>\n`; all remaining Task 15 package/version, ELF, ISA, symbol-floor, manifest and `TfLiteVersion` checks stay unchanged.

- [ ] **Step 1: Amend the Task 15 fixtures first.** Replace the synthetic daemon's contiguous-marker premise with the base ABI provide. Keep the bad payload whose marker uses `0.16.0.r139.g3a88567d`, the Debian-form dependency and doubled-release cases; the correct payload uses marker `irlume-litert-v1 0.16.0\n` from the base provide. Keep the checker self-test's compiled ELF controls, including a real load and `TfLiteVersion` call for the valid runtime and a refusal for a runtime without that symbol. A missing `cc` fails the self-test; it does not skip these cases.

- [ ] **Step 2: Run the Task 15 self-test RED, then implement.** The script reads exactly one ABI provide from the base and writes the payload marker from it. No code path derives the marker from `pkgver`; Debian output stays unchanged.

- [ ] **Step 3: Run the existing Task 15 verification.** Self-test, shell syntax, Debian checker help, packaging parity and the local private-input payload build/check pass. If private inputs are unavailable, stop before the payload build and report; never fetch or publish them.

- [ ] **Step 4: Commit.** `git commit -S -s -m "build(arch): the LiteRT payload from the one nFPM manifest"`. Fable reviews the amendment and payload implementation before Task 16.
