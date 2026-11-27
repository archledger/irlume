# LiteRT opt-in package qualification

This is a private Debian 12 amd64 LightDM engineering lane, not a supported
public installation route. Standard Debian packages still use Hybrid
(ONNX Runtime and TFLite), without a LiteRT payload or activation receipt.
Activation is explicit even on a capable base.

## Build and verify privately

Use a disposable, offline Debian 12 amd64 build environment with Rust 1.88.0,
the locked Cargo inputs, nFPM, binutils, and Debian package tools. Use a clean,
writable scratch checkout. Keep the working directory private, but preserve
the tracked input modes if extracting a Git archive (`tar -xpf`). The offline
build path takes the signed standard 0.16.0 package as a pinned donor for the
unchanged Hybrid models and runtimes only. Verify the donor with the existing
release checksum signature and key before use. Both variants compile the
application from the checkout.

```sh
bash packaging/debian/build-deb.sh --offline /private/verified-stable.deb
# Move the output to a private directory as standard.deb before the next build.
bash packaging/debian/build-deb.sh --litert-capable /private/verified-stable.deb
# Move this output to the same directory as capable.deb.
```

The capable base supplies `/usr/share/irlume/backend-activation-v1.json`.
The receipt covers the exact stripped daemon, the stock service and socket,
and the canonical ORT drop-in. The add-on depends on both the exact `irlume`
package version and a Debian virtual capability named by the receipt hash.
A same-version standard package does not provide that capability. Neither
dependency replaces verification of the installed files, effective units,
payload and OS release at preflight. The receipt is not a signature.

`packaging/debian/build-litert-backend.sh` takes the capable `.deb`, a private
`runtime/` and `models/` fixture, the historical signed Preview 1 offer, and a
private mode-0700 output directory. It verifies the historical offer signature
and the pinned runtime and six models before packaging. The new archive carries
the asset checksums, historical notices, runtime SBOM and corresponding-source
references. The historical offer does not sign the new archive. The runtime
goes in `/usr/lib/irlume/litert-v1/` and models in
`/usr/share/irlume/litert-v1/`; neither directory belongs to the base.
The addon has no maintainer scripts, PAM modules, selector, or units.

```sh
python3 -B packaging/debian/test-litert-backend-package.py \
    --packages /private/standard.deb /private/capable.deb /private/addon.deb
```

Use normal Debian repository or signed checksum trust for any future release.
The private candidates are only compared to their local build and transfer
hashes; do not treat them as release-signed. No login-time download or online
revocation check is used.

## Disposable installed checks

Run `scripts/test-backend-round-trip.sh --private-bookworm-vm` with the
verified private package directory, its three-line SHA-256 manifest, and the
pinned Bookworm fixture `stage.py`. The runner requires the exact dated
Bookworm image and offline dependency media, a new overlay, AppArmor enforce
mode and no guest NIC, USB, camera, TPM, passthrough or host share. It verifies
the candidate hashes in the guest, captures the v252 missing-property
diagnostic, and distinguishes an authenticated passive status reply from
merely finding a PID. The runner refuses rather than disabling confinement
or changing the stock unit to pass. Review the filtered serial evidence
and the exit receipt as well as the result of the command.

Device-free tests can exercise missing input, passive readiness and selected
engine routing without face decisions. They do not establish a saved-profile
round trip. The approved profile qualification requires two successful
enrollments through the real path: one on Hybrid, then one on LiteRT after
confirming that LiteRT initially has no profile. Switch back to Hybrid and
then to LiteRT again without enrolling. Compare each original opaque profile
reference and stored digest; record no face material. Check the password path
with the daemon stopped and confirm that PAM, consent and retry policy are
unchanged. A missing saved LiteRT observation on the second visit is not a pass.

## Rollback and legacy downgrade

1. Verify working password sign-in and administrator recovery. Use
   `sudo irlume auth backend set hybrid --yes`, then
   `irlume auth backend status`. If status does not confirm active Hybrid,
   repair or start the verified pair as directed; do not replace packages
   to select a backend.
2. Staying on the current capable base is the safe rollback. With Hybrid
   confirmed, the optional payload can be removed without removing either
   enrollment. Do not remove it while LiteRT is selected. Package removal
   does not unload a running engine; a missing required asset fails the next
   LiteRT start or rebuild. Neither failure switches the machine to Hybrid.
3. For replacement with a legacy stable-only package, use an administrator
   maintenance window with no other backend, package or enrollment changes.
   The check covers the stock service and canonical `/var/lib/irlume` layout.
   Do not use it to qualify custom units or relocated state.
   Run `sudo /usr/libexec/irlume/check-legacy-downgrade` on the current base
   immediately before replacing it. Proceed only if it confirms both active
   Hybrid and the absence of retained LiteRT state and pending account-wide
   removals. It is read-only and does not fence subsequent package commands.
   If it refuses or inspection is incomplete, keep Hybrid on the current
   version and resolve the state through supported account operations. Never
   delete profiles just to satisfy a package script.

Direct replacement without this check is unsupported. Legacy binaries cannot
complete removal from the inactive LiteRT store. Preview 1 is not an in-place
migration source, including its profiles; restore the verified stable
configuration and enroll afresh for LiteRT v1.

## Release holds

Do not publish, re-host or sign a release while the RGB ViT weight
redistribution rights are unresolved. Require a signed exact-build
qualification with agreed false-accept, false-reject and PAD criteria versus
unchanged Hybrid, the saved-profile and password cases, and separately
authorized live face and hardware tests. Debian 12 LightDM results do not
qualify another OS, display manager, or PAM stack.
