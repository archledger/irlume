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
writable scratch checkout. Keep the working directory private. For a Git
export of revision `REV`, use
`GIT_ATTR_NOSYSTEM=1 git -c core.attributesFile=/dev/null -c tar.umask=0022 archive --format=tar REV`
and extract with `tar -xpf` to preserve modes `0644` for regular files and
`0755` for executables.

Verify `irlume_0.20.0_amd64.deb` against the signed v0.20.0 release checksums
with the release key. Keep it outside the checkout, for example at
`/private/verified-stable.deb`. Both builds check the pinned SHA-256 before
extraction and reuse only the Hybrid `models-v2` weights and runtimes,
including ONNX Runtime 1.32.0. Both compile the application from the checkout.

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
identity, version `0.20.0` and architecture `amd64`. They are private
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

Recheck the donor whenever the online runtime version, archive digest,
`models/SHA256SUMS`, or bundled TFLite runtime changes. The archive test below
checks the ONNX Runtime library digest in both builds along with the activation
receipt and add-on contents.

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

- LightDM's private PAM view is checked in full. LightDM's loaded unit
  must carry irlume's `50-irlume-pam.conf` drop-in, which makes every
  LightDM start prepare the view first. That drop-in and the packaged
  `pam_irlume_view.so` detach module must match their package records.
  The generated view itself (its policy, root files, the stacks they
  include and the retained module copy) is validated separately through
  trusted reads. If LightDM is stopped, prepare the view with
  `sudo irlume login lightdm-prestart lightdm.service`. If LightDM is running,
  its current invocation must have the prepared PAM view and source
  directories mounted read-only. The launch record must show that the
  view covers the PAM services that invocation loaded and that it
  applies remote-seat restrictions if XDMCP or VNC is enabled.
  Preparing files or reloading systemd does not update a running
  invocation. Restart LightDM if preflight reports missing or stale
  launch evidence, or says the running view does not cover the loaded
  services or remote-seat settings. Correct any configuration mismatch
  before restarting. Save your work first: the restart ends
  active graphical sessions. If it still refuses, check
  `journalctl -u lightdm.service` for the managed-start error. The
  launch check supports the stock D-Bus service with
  `BusName=org.freedesktop.DisplayManager`, without extra start arguments
  or non-default XDG configuration paths. Its configuration
  sources must be readable by all users under the existing managed-start
  rules. An unverified launch cannot pass LiteRT preflight. To roll back, follow
  [Rollback and legacy downgrade](#rollback-and-legacy-downgrade): confirm
  active Hybrid before any package replacement, and run its legacy
  downgrade check before replacing the capable base with a stable-only
  package. Return to a package you kept and verified as known good, not
  merely one with a lower version number.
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

Build as an ordinary user, in one shell, from the top of an irlume
checkout. Copy the nightly recipe `packaging/arch-git/PKGBUILD` and its
install script to a scratch directory:

```sh
repo=$PWD
scratch=$(mktemp -d)
cp packaging/arch-git/PKGBUILD packaging/arch-git/irlume.install "$scratch"/
```

The recipe's first source fetches GitHub `main`. To build an unmerged
development branch instead, change only the scratch copy's first Git source
to the checkout and its current branch; the tracked recipe stays as it is.
`git+file` builds the branch's committed tip, not uncommitted changes:

```sh
branch=$(git -C "$repo" branch --show-current)
sed -i 's|^source=("irlume::git+https://github\.com/archledger/irlume\.git#branch=main"|source=("irlume::git+file://'"$repo"'#branch='"$branch"'"|' "$scratch/PKGBUILD"
grep -n '^source=' "$scratch/PKGBUILD"
```

Then build and check the base:

```sh
(cd "$scratch" && IRLUME_LITERT_CAPABLE=1 makepkg --cleanbuild)
base=$(cd "$scratch" && IRLUME_LITERT_CAPABLE=1 makepkg --packagelist | grep '/irlume-git-[0-9][^/]*$')
python3 -B "$repo/packaging/arch/test-litert-packages.py" --base "$base"
```

`makepkg --packagelist`, run in the scratch directory after the build,
prints the exact paths of the archives it wrote, also when `makepkg.conf`
sets `PKGDEST`. The checker and the build script must come from the commit
that was built: its short hash follows `.g` in the package version.
Use `packaging/arch-git/PKGBUILD` for the capable build. The release recipe
builds the signed `v0.16.0` tag, which does not have the LiteRT backend
feature and refuses the opt-in.

Without the variable the recipe and its output are unchanged: the build is
a standard base. The capable base adds the activation receipt and the ORT
drop-in, provides exactly one
`irlume-backend-activation-v1-<receipt sha256>`, and provides exactly one
`irlume-litert-abi-v1=<MAJOR.MINOR.PATCH>`, the Cargo application version of
the tree being built. A capable build refuses a Cargo version with a
pre-release or build-metadata part, because pacman reads `-` in a provide
as the start of a release. Revisit that rule before any `-rc` capable build.
The provide is build-time evidence, not proof about the binary; the
daemon's byte-equal ABI check at start-up stays the final gate.

Build the payload from the same nFPM manifest as Debian's, with `nfpm`,
`bsdtar`, `vercmp`, `gpgv`, `zstd` and `tar` on `PATH`. The script checks
that the tools exist, not their versions; the Arch lane was tested with
nFPM 2.47.0, the Debian lane's pin. Set the three paths to the private
inputs described above and a new private output directory, which the
script requires to be mode 0700, then run from the checkout:

```sh
payload_dir=/path/to/private/payload
offer_dir=/path/to/private/offer
out=/path/to/private/out
install -d -m 0700 "$out"
bash packaging/debian/build-litert-backend.sh --format archlinux \
    "$base" "$payload_dir" "$offer_dir" "$out"
full=$(bsdtar -xOf "$base" .PKGINFO | sed -n 's/^pkgver = //p')
payload=$out/irlume-litert-backend-$full-x86_64.pkg.tar.zst
python3 -B packaging/arch/test-litert-packages.py \
    --base "$base" --payload "$payload"
```

The payload takes the base's full version (`[epoch:]pkgver-pkgrel`) as its
own and depends on exactly `irlume=<that version>` and the base's
capability, so it pairs with one base build only. Its `payload-abi` marker
is written from the base's `irlume-litert-abi-v1` provide, never from
pkgver. An `irlume-git` base with an epoch cannot pair, because its
`irlume=` provide carries no epoch; both the script and the checker refuse
it.

Run the checker as an ordinary user; its runtime load refuses root. It
compares the runtime and six models with the repository's pins, the package
metadata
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
From the shell that built and checked the packages, install the base first,
then the payload, then wire the login screen:

```sh
sudo pacman -U "$base"
sudo pacman -U "$payload"
sudo irlume login enable --apply
```

The next step depends on the row.

- Plasma Login (`arch-plasmalogin`): admission compares
  `/etc/pam.d/plasmalogin` with the shared-stack recipe that
  `login enable --apply` records in `/etc/irlume/login-recipes.json`. The
  machine API's `irlume login apply` does not write that record, so a
  stack wired only through it is refused by preflight as not the stack
  irlume writes; run `sudo irlume login enable --apply` to record it.
- LightDM (`arch-lightdm`): admission checks the private PAM view, as
  [Debian 12 admission tightening](#debian-12-admission-tightening)
  describes, rather than a recorded recipe. Prepare the view before
  preflight when LightDM is stopped. For running LightDM, preflight
  verifies the actual mounts and the running launch's PAM coverage.
  Follow the restart guidance above if either check refuses.

Then run the preflight:

```sh
sudo irlume auth backend preflight litert
```

On Arch, preflight verifies that eligible mount dependencies name mount
units systemd has loaded from unit files. A dependency named for a
possible mount is not enough if systemd has no matching unit file loaded.

A passing preflight is not a sign-in or qualification result. Select LiteRT
with `sudo irlume auth backend set litert --yes` only under the rollback
preconditions below.

### Observations and remaining qualification

The offline Arch and Debian 12 LightDM guests at `1cca5a11` installed the
matched packages and checked admission, selection of ready LiteRT, and
rollback to ready Hybrid. An old running LightDM invocation was refused;
preflight passed after a restart and for a stopped, prepared service.
The Debian 12 guest exercised LightDM's loaded `DropInPaths` and the
package-record lookup through `dpkg-query`. These guests did not exercise
camera capture or face sign-in.

The [attended Arch Plasma Login pilot](https://github.com/archledger/irlume/pull/1479#issuecomment-7368701972)
at `057fadc0` passed native preflight, selected LiteRT, observed typed-password
and face sign-ins, and returned to ready Hybrid. Native Plasma Login
validation of the exact shipping head, and verification of `/etc/irlume`
permissions on a real host against the trusted-read requirements, remain
open. Section 5.4 qualification on the exact shipping build remains open
for each row, including live capture on Arch LightDM.
Live and hardware qualification requires the owner's separate authorization.

The payload is not published, re-hosted or signed on any channel while the
two release holds below stand: the RGB ViT weight redistribution rights and
the APT package identity.

## Rollback and legacy downgrade

Steps 1 and 2 apply to Debian and Arch. Step 3 and its check are
Debian-only.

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
3. Debian only: for replacement with a legacy stable-only package, use an
   administrator maintenance window with no other backend, package or
   enrollment changes.
   The check covers the stock service and canonical `/var/lib/irlume` layout.
   Do not use it to qualify custom units or relocated state.
   Run `sudo /usr/libexec/irlume/check-legacy-downgrade` on the current base
   immediately before replacing it. Proceed only if it confirms both active
   Hybrid and the absence of retained LiteRT state and pending account-wide
   removals. It is read-only and does not fence subsequent package commands.
   If it refuses or inspection is incomplete, keep Hybrid on the current
   version and resolve the state through supported account operations. Never
   delete profiles just to satisfy a package script.

On Debian, direct replacement without this check is unsupported. Legacy
binaries cannot complete removal from the inactive LiteRT store. Preview 1
is not an in-place migration source, including its profiles; restore the
verified stable configuration and enroll afresh for LiteRT v1.

On Arch, prefer staying on the current capable base. Confirm active Hybrid
(step 1) before removing the payload or replacing the capable base, and
remove the payload before the base it depends on. A build of the nightly
recipe without `IRLUME_LITERT_CAPABLE=1` is a standard base: no receipt, no
ORT drop-in and no capability, so the payload cannot stay installed with
it. Arch packages have no legacy downgrade check. Installing an older Arch
build that cannot handle retained LiteRT state in place of the capable base
is not a validated downgrade path.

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
