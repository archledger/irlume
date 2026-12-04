# Arch LiteRT ABI provide amendment

## Intent and why

Task 14 proved that a correct capable Arch daemon does not retain the contiguous bytes `irlume-litert-v1 <app_version>\n`; release compilation splits the comparison constants. Task 15 therefore cannot verify the payload marker by scanning `irlumed`. The marker must come from the same source tree that produced the capable base, without treating the VCS package version as the application ABI version.

## Goals, non-goals and constraints

- Preserve the daemon's existing byte-equal `PAYLOAD_ABI` runtime check; a wrong package-side value must still make the daemon refuse the payload.
- Preserve the existing activation receipt, activation capability and `irlume=<full package version>` pairing.
- Keep standard Arch builds and `.SRCINFO` unchanged, and keep Debian packaging behavior and output unchanged.
- Do not scan split binary fragments, add a compiler-dependent Rust retention trick, or derive `app_version` from `pkgver`.
- This is packaging evidence by construction, not static binary proof of the compiled version. Owner-authorized runtime qualification remains separate.

## Approaches considered

1. **Chosen: build-time package provide.** The capable base reads the workspace application version from the `Cargo.toml` being built and declares it in `.PKGINFO`. This is direct evidence from the same makepkg source tree and matches the Debian lane's by-construction strength.
2. **Rejected: Git-bound lookup.** Reading `Cargo.toml` from a commit or tag inferred from `pkgver` avoids a package relation but adds two version shapes, a checkout dependency and trust in an abbreviated commit hash.
3. **Rejected: binary scanning or retention changes.** Compiler-split constants are not a stable file format, and changing daemon bytes only for packaging is unnecessary.

## Approved design

- In the capable `package_irlume()` block, read exactly one well-formed `[workspace.package] version` from `$srcdir/irlume/Cargo.toml`; refuse zero, multiple or malformed values.
- Append one second provide by array index: `irlume-litert-abi-v1=<app_version>`. The existing activation provide remains unchanged and exactly one activation capability is still required. Indexed assignment prevents makepkg's source-info evaluator from executing the conditional line; `.SRCINFO` must remain byte-identical.
- Task 15 reads exactly one `irlume-litert-abi-v1=` provide from the base `.PKGINFO`, refuses zero or several, and writes `payload-abi` as `irlume-litert-v1 <app_version>\n`. It never derives this value from `pkgver`.
- The Arch payload checker obtains the expected application version from that provide. The synthetic daemon no longer needs an embedded contiguous marker. Keep the refusal case where the payload marker incorrectly uses the distinct VCS package version.
- While this capable block is open, guard every receipt hash as exactly 64 lowercase hexadecimal characters before writing the receipt or capability, closing the empty-hash shell-status edge identified in Task 14 review.

## Validation

- Add checker/self-test coverage for a missing, duplicate or malformed ABI provide and for the correct marker; assert refusal diagnostics, not only nonzero exits.
- Regenerate arch-git, confirm `.SRCINFO` is unchanged, and rerun its generator/recipe/parity/syntax checks.
- Rebuild the capable base as an ordinary user without installing. Require exactly one activation provide and one ABI provide, then run the archive checker. Reconfirm that the standard archive has neither capable provide.
- Update Tasks 14 and 15 in the implementation plan and their SDD briefs to this source before Task 15 implementation. Fable reviews the follow-up before Task 15 starts.
- These package checks do not prove binary-level version pairing or qualify a runtime switch. The daemon's own payload ABI check remains the final fail-closed gate. The [attended Arch Plasma Login pilot](https://github.com/archledger/irlume/pull/1479#issuecomment-7368701972) observed a switch and sign-ins at `057fadc0`; see [the qualification guide](../../security/LITERT_OPT_IN_QUALIFICATION.md#observations-and-remaining-qualification) for the separate evidence and its limits.
