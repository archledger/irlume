# LiteRT opt-in package qualification

This guide covers two private engineering lanes, neither a supported public
installation route: Debian 12 amd64 with LightDM, and the
[Arch nightly lane](#arch-nightly-lane-local-packages) with Plasma Login or
LightDM. Standard Debian and Arch packages still use Hybrid (ONNX Runtime
and TFLite), without a LiteRT payload or activation receipt. Activation is
explicit even on a capable base.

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

## Debian 12 admission tightening

LiteRT preflight and status on Debian 12 with LightDM now refuse two kinds
of install they used to admit. Both fail closed and affect LiteRT only;
`set hybrid --yes` reads neither.

- The complete LightDM private PAM view is checked: every file of the
  generated view, LightDM's unit and irlume's `50-irlume-pam.conf`
  drop-in, which makes every LightDM start prepare the view first, matched
  against their package records, and the packaged
  `pam_irlume_view.so` detach module. An install whose generated view is
  missing or untrusted is not admitted until the view is regenerated with
  `sudo irlume login lightdm-prestart lightdm.service`. Every LightDM start
  runs the same command first, so a LightDM restart also regenerates
  it, but a restart ends every running graphical session; prefer the
  command. To roll back, reinstall the previous package version.
- The host's `/usr/lib/x86_64-linux-gnu/libc.so.6` and
  `/usr/lib/x86_64-linux-gnu/libstdc++.so.6` must define at least
  Debian 12's symbol floor for the payload runtime: GLIBC_2.36,
  GLIBCXX_3.4.30 and CXXABI_1.3.13
  (`packaging/litert-symbol-floors.json`). The paths assume
  merged `/usr`, which Debian 12 requires; a host without merged `/usr` is
  refused for LiteRT, and Hybrid is unaffected.

## Arch nightly lane (local packages)

Arch is admitted for two rows, both on systemd 262: `arch-plasmalogin`
(Plasma Login) and `arch-lightdm` (LightDM). The Plasma Login row was
captured from a real Arch install; the LightDM row was not captured live.
SDDM on Arch is not admitted yet; its row follows the Plasma Login
qualification run
([LiteRT cross-distro design](../superpowers/specs/2026-12-01-litert-cross-distro-design.md)
5.6 step 4). Until the payload can be published, the lane builds the
capable base and the payload locally and installs them with pacman in two
steps.

### Build and check

Build as an ordinary user in a scratch directory, from
`packaging/arch-git/PKGBUILD` (the nightly recipe, which builds `main`;
the release recipe `packaging/arch/PKGBUILD` takes the same variable):

```sh
IRLUME_LITERT_CAPABLE=1 makepkg --cleanbuild
python3 -B packaging/arch/test-litert-packages.py --base irlume-git-<version>-x86_64.pkg.tar.zst
```

Without the variable the recipe and its output are unchanged. The capable
base adds the activation receipt and the ORT drop-in, provides exactly one
`irlume-backend-activation-v1-<receipt sha256>`, and provides exactly one
`irlume-litert-abi-v1=<MAJOR.MINOR.PATCH>`, the Cargo application version of
the tree being built. A capable build refuses a Cargo version with a
pre-release or build-metadata part, because pacman reads `-` in a provide
as the start of a release. Revisit that rule before any `-rc` capable build.
The provide is build-time evidence, not proof about the binary; the
daemon's byte-equal ABI check at start-up stays the final gate.

Build the payload from the same nFPM manifest as Debian's, with nFPM 2.47.0
(the Debian lane's pin), `bsdtar`, `vercmp`, `gpgv`, `zstd` and `tar` on
`PATH`, the private inputs described above and a mode-0700 output directory:

```sh
bash packaging/debian/build-litert-backend.sh --format archlinux \
    /private/irlume-git-<version>-x86_64.pkg.tar.zst \
    /private/payload /private/offer /private/out
python3 -B packaging/arch/test-litert-packages.py \
    --base /private/irlume-git-<version>-x86_64.pkg.tar.zst \
    --payload /private/out/irlume-litert-backend-<version>-x86_64.pkg.tar.zst
```

The payload takes the base's full version (`[epoch:]pkgver-pkgrel`) as its
own and depends on exactly `irlume=<that version>` and the base's
capability, so it pairs with one base build only. Its `payload-abi` marker
is written from the base's `irlume-litert-abi-v1` provide, never from
pkgver. An `irlume-git` base with an epoch cannot pair, because its
`irlume=` provide carries no epoch; both the script and the checker refuse
it.

The checker runs as an ordinary user and refuses root. It compares the
runtime and six models with the repository's pins, the package metadata
with an allowlist, and the runtime's symbol needs with the Arch floor
(GLIBC_2.34, GLIBCXX_3.4.30, CXXABI_1.3.8). It refuses any declared x86-64
ISA need above the baseline; an absent ISA property passes and does not
prove that every instruction meets the baseline. Only after every check
passes does it load the pinned runtime once, in a clean child with a time
limit, and call `TfLiteVersion`. That shows the runtime loads on the build
machine, not on the target. The archive digest changes with build metadata
such as the build date, so record a digest only for the exact archive
tested.

### Install, wire and preflight

Installing changes the host. Do it only with the machine owner's explicit
authorization, after verifying password sign-in and administrator recovery.
Install the base first, then the payload:

```sh
sudo pacman -U irlume-git-<version>-x86_64.pkg.tar.zst
sudo pacman -U irlume-litert-backend-<version>-x86_64.pkg.tar.zst
sudo irlume login enable --apply
sudo irlume auth backend preflight litert
```

`login enable --apply` wires the login screen and records the shared-stack
recipe admission compares against (`/etc/irlume/login-recipes.json`). The
machine API's `irlume login apply` does not write that record, so a stack
wired only through it is refused by preflight as not the stack irlume
writes. Run `sudo irlume login enable --apply` to record it. A passing
preflight is not a sign-in or qualification result. Select LiteRT with
`sudo irlume auth backend set litert --yes` only under the rollback
preconditions below.

### Not verified

The lane's evidence comes from local package builds and offline checks.
None of the following has been done:

- an install of the capable base or the payload, a LiteRT selection, or a
  live sign-in on any Arch row;
- the qualification of the design's section 5.4, on any row; it needs the
  owner's separate authorization for live and hardware tests;
- a live capture of an Arch LightDM install;
- a full run of the real Arch recipe through a live admission;
- the mode of `/etc/irlume` on a real install against the trusted reads;
- for Debian 12, confirmation of LightDM's `DropInPaths` on a real install
  and a run of the package record lookup against a real `dpkg-query`.

The payload is not published, re-hosted or signed on any channel while the
two release holds below stand: the RGB ViT weight redistribution rights and
the APT package identity.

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

Results on one row do not qualify another distribution, display manager or
PAM stack.
