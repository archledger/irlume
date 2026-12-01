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

Only the private `--litert-capable` build supplies
`/usr/share/irlume/backend-activation-v1.json`.
The receipt covers the exact stripped daemon, the stock service and socket,
and the canonical ORT drop-in. The add-on depends on both the exact `irlume`
package version and a Debian virtual capability named by the receipt hash.
A same-version standard package does not provide that capability. Neither
dependency replaces verification of the installed files, effective units,
payload and OS release at preflight. The receipt is not a signature.

On stock daemon start-up, a receipt requires a trusted selector path and,
where the configuration directory exists, the shared lease even when Hybrid
is still the default. An absent selector does not trigger platform, unit,
packaged image or payload checks. The standard base has no receipt and
needs only to find no selector entry to use stock Hybrid.

The local standard and capable builds share the public `irlume` package
identity, version `0.16.0` and architecture `amd64`. They are private
experiment artifacts, not interchangeable candidates for the same APT feed.
Before offering the capable build outside the isolated guest, give it a
distinct Debian package version or separately review an equivalent package
selection policy. Keep the addon's exact-version and capability dependencies
in either case. No public version changed. The local APT refusal does not
establish which artifact APT would choose from competing sources.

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
the candidate hashes in the guest and checks the v252 missing-property
diagnostic. The ordinary package must answer the daemon's ready `Ping`
response under AppArmor enforce; a running PID alone is not enough. The
capable package must report the selected engine through its passive socket.
The runner refuses rather than disabling confinement or changing the stock
unit to pass. Review the ordered, UTC-stamped serial evidence and the exit
receipt as well as the result of the command.

The device-free guest writes only two zero-scan metadata records for a
disposable account. It checks actual installed listing and file digests in
Hybrid, first empty LiteRT, populated LiteRT, return to Hybrid, and return
to LiteRT. This proves listing and storage retention only, not two successful
enrollments or reuse for authentication. A missing second LiteRT observation
fails the matrix. The guest also requires a selected LiteRT process to refuse
startup with a missing PAD file and verifies explicit Hybrid recovery before
restoring that file.

The fixture uses the documented `irlume login enable --apply` command.
When the product leaves face login off in the camera-free guest, a password
test on the unchanged LightDM PAM stack is only a stock baseline, not
Irlume-wired fallback. A saved selector with stopped units is a restart
boundary, not a test of killing the command during publication.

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

The PAM module's wait for a daemon that accepts and never replies stays 25 s
until it is measured as [PAM_REPLY_BUDGET.md](PAM_REPLY_BUDGET.md) describes.

Do not publish, re-host or sign a release while the RGB ViT weight
redistribution rights or the APT package identity above remain unresolved.
Full Task 6 qualification is still open. Require these checks on the exact
shipping build, with separate authorization for live face and hardware tests:

1. Enroll once on Hybrid. On the first LiteRT visit, confirm that its store
   has no enrollment for that account and that password fallback works.
   Enroll once on LiteRT, for exactly two authorized enrollments total.
2. Return to Hybrid, then to LiteRT. Authenticate with each original saved
   profile without re-enrolling. Verify the original profile identifiers
   and unchanged stored bytes on both returns. The other store must not
   supply a profile or a grant. Record only identifiers, digests and
   outcomes, not frames, templates or other face material.
3. Confirm that wired LightDM falls through to a working password when the
   daemon is stopped, no face is present, or required PAD cannot run. Verify
   that PAM wiring, consent requirements and retry behavior are unchanged
   across the switches. The device-free guest's stock PAM password baseline
   does not establish Irlume-wired fallback.
4. Force an interruption at selector publication and verify recovery. The
   saved-but-stopped test does not exercise interruption during publication.
5. Complete the historical wire compatibility, legacy package replacement,
   and standard stable install and upgrade controls. Check isolation of the
   stable and Preview 1 distribution channels before any offer; the local
   APT refusal is not a channel or upgrade qualification.
6. Evaluate agreed false-accept, false-reject and PAD criteria against
   unchanged Hybrid.

Debian 12 LightDM results do not qualify another OS, display manager, or
PAM stack.
