# Building custom Fedora bootc / Universal Blue images with irlume

`Containerfile.example` shows how to bake `irlume` directly into a custom
Fedora `bootc` or Universal Blue (`Bluefin`, `Aurora`, `Bazzite`) OCI image
using the signed `archledger/irlume` Copr repository.

For day-to-day layering on an existing Fedora Atomic or Universal Blue host
without building a custom image, use `scripts/install.sh` or `rpm-ostree`
directly (see [docs/user/IMMUTABLE.md](../../docs/user/IMMUTABLE.md)).

## Build an image

With Fedora `bootc` (default base `quay.io/fedora/fedora-bootc:44`):

```sh
podman build -f packaging/bootc/Containerfile.example \
  -t localhost/my-irlume-os:latest .
```

With a Universal Blue desktop base image:

```sh
podman build \
  --build-arg BASE_IMAGE=ghcr.io/ublue-os/bluefin:stable \
  -f packaging/bootc/Containerfile.example \
  -t localhost/my-bluefin-irlume:latest .
```

## Optional subpackages

Edit the `"$dnf" -y install` (`dnf5`/`dnf`) command in `Containerfile.example`
to include:

- `irlume-kcm`: read-only Plasma 6 System Settings module (for KDE bases such
  as Fedora Kinoite, Aurora, and Bazzite KDE).
- `irlume-bitwarden-polkit`: installs `com.bitwarden.Bitwarden.policy` into
  `/usr/share/polkit-1/actions/` so Bitwarden Flatpak biometric unlock works on
  read-only `/usr` without runtime writes.

`irlume-selinux` is pulled in automatically via Fedora weak dependencies so the
confined display-manager greeter can reach `/run/irlume.sock` under enforcing
SELinux.

The install layer removes DNF caches/logs and build-time `/run/lock/irlume*`
entries created by `%post`'s `systemd-tmpfiles --create irlume.conf` so
`bootc container lint` passes; `systemd-tmpfiles` recreates `/run/lock/irlume`
and `/run/lock/irlume-pam.lock` automatically on every boot.

## Presets and PAM safety

- `Containerfile.example` verifies `/usr/lib/systemd/system-preset/90-irlume.preset`
  and applies `systemctl --no-reload preset` for `irlumed.socket`,
  `irlumed.service`, and `irlume-reconcile.{path,timer,service}` so the daemon
  starts automatically on boot.
- PAM wiring is deliberately **not** performed during image builds. After
  switching to your built image and rebooting, enroll your face and enable
  login wiring interactively on the live host:

```sh
irlume doctor
irlume tui
# or step by step:
#   irlume enroll
#   irlume keyring arm
#   irlume recovery setup
#   sudo irlume login enable --apply
```

## Updating and removing

- **Update:** rebuild and push your OCI image (which pulls the newest signed
  Copr RPM), then run `sudo bootc upgrade` and reboot.
- **Remove:** first disable PAM wiring on the live host with
  `sudo irlume login disable --apply` (and disarm any GNOME keyring token
  first if used), then remove `irlume` from your Containerfile, rebuild, and
  upgrade/rebase your host.
