# irlume on NixOS

The irlume flake provides both the source package (`packages.default`) and a NixOS module (`nixosModules.irlume`) that runs `irlumed`, configures camera access, and wires PAM declaratively.

> [!NOTE]
> The PAM control matrix below was originally tested on a NixOS VM with a sealed login password when the module was added and has not been re-run against current nixpkgs. On NixOS, irlume supports **login-password keyring unlock only** (see [Keyring unlock](#keyring-unlock)).

## Requirements

- NixOS with flakes enabled (`x86_64-linux`).
- An IR-capable camera (RGB + IR nodes, such as a Windows Hello camera).
- TPM 2.0 if you want automatic keyring unlock (face-only login works without a TPM).

## Add the flake

```nix
# flake.nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.irlume.url = "github:archledger/irlume";
  inputs.irlume.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { self, nixpkgs, irlume }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        irlume.nixosModules.irlume
        ./configuration.nix
      ];
    };
  };
}
```

## Configure

Enable the daemon and list the PAM services you want wired (typically a graphical greeter plus its lock screen):

```nix
# configuration.nix (Plasma / SDDM example)
services.irlume = {
  enable = true;
  rgbDevice = "/dev/video0";   # your RGB node
  irDevice  = "/dev/video2";   # your IR node
  pam.services = {
    sddm = { };   # graphical login -> face unlocks wallet on login
    kde  = { };   # Plasma lock screen -> face unlock
  };
};
```

After rebuilding and booting, enroll your face and verify health:

```sh
sudo irlume enroll --user "$USER"
irlume doctor
```

To seal your login password in TPM 2.0 for automatic wallet unlock (for eligible accounts under [Keyring unlock](#keyring-unlock)):

```sh
sudo irlume keyring arm
```

## Options

| Option | Default | Effect |
|---|---|---|
| `services.irlume.enable` | `false` | Runs `irlumed` and installs `irlume`. |
| `services.irlume.package` | source build | Override to pin a custom package build. |
| `services.irlume.rgbDevice` | `/dev/video0` | V4L2 device node for the RGB camera. |
| `services.irlume.irDevice` | `/dev/video2` | V4L2 device node for the IR camera. |
| `services.irlume.sequentialCapture` | `false` | Captures RGB then IR sequentially. Enable only inside a VM. |
| `services.irlume.pam.services.<name>` | `{}` | Wires face authentication into PAM service `<name>`. |
| `services.irlume.pam.services.<name>.profile` | auto | `"login"` or `"lock"`; override for unrecognized service names. |
| `services.irlume.kcm.enable` | `false` | Installs the Plasma 6 KCM ([KCM.md](KCM.md)). Off by default pending NixOS loading verification (`nixpkgs#296999`). |
| `services.irlume.kcm.package` | source build | Override for the `irlume-kcm` package. |

### How a service gets its control flag

The module classifies named PAM services automatically:

- **Login greeters (`sddm`, `gdm-password`, `greetd`, `ly`, `login`):** Receive the `kr` keyring-continue argument so cold face login lets `pam_kwallet` or `pam_gnome_keyring` and `pam_unix` run with the unsealed login password when one is armed, and grants outright when none is armed. `substack` greeters (such as current nixpkgs SDDM) use `[success=1 default=ignore]` with a `pam_permit.so` landing; flat chains and `include` stacks use `sufficient` with no landing.
- **Lock screens (`kde`, `kscreensaver`, `xscreensaver`, `gnome-screensaver`, `swaylock`, `i3lock`, `hyprlock`, `gtklock`, `waylock`, `cinnamon-screensaver`):** Receive `sufficient` without `kr`, because the wallet is already open and verify-only unlock stacks grant outright. The rule is placed dynamically right before the earliest password verifier, non-required fingerprint verifier (`pam_fprintd.so`), or delegation rule so it neither collides with modules at order `11000` (such as `pam_ussh`), lands behind blocking `fprintAuth`, nor lands after a `useDefaultRules = false` `substack login` rule.

Unrecognized service names default to `"login"`. Override explicitly when needed:

```nix
services.irlume.pam.services.my-custom-locker.profile = "lock";
```

### Where the face line goes

The module derives rule placement from the rendered PAM stack and refuses at Nix evaluation time whenever a jump cannot be proven safe:

- **`substack` greeters (such as current nixpkgs SDDM `substack login`):** Places the face line directly before the recognized password substack, with a `pam_permit.so` landing directly after it. Empty Enter triggers face; face success jumps over the substack onto `pam_permit.so`. A failed password still fails the required substack.
- **Flat chains:** Places a `sufficient` face line (with `kr` and no landing) directly before the first `pam_unix` rule, running the same pre-anchor and post-anchor safety checks used for `include` stacks. When a login password is armed on a cold login, `kr` returns `PAM_IGNORE` so `pam_unix` and keyring modules below receive `PAM_AUTHTOK`; when no login password is armed, `sufficient` grants outright instead of falling through to `pam_deny`.
- **`include` password stacks:** Uses `sufficient` with no jump or landing, because `libpam` expands `include` inline.
- **Cold-login `kr` handoff:** Every greeter face line includes `kr`. On a cold login where face match placed the password in `PAM_AUTHTOK`, `pam_irlume` returns `PAM_IGNORE` instead of `PAM_SUCCESS` so neither delegation form skips the password stack, allowing `pam_unix` and `kwallet`/`gnome-keyring` inside the stack to unlock the wallet.

Evaluation refuses unsafe stacks rather than emitting broken PAM files:

- Ambiguous delegations (must resolve exactly one known password stack) or conflicting order slots.
- Numeric jumps in the outer chain or inside an `include` expansion (`substack` internal jumps remain safe because substacks are atomic).
- Required gates (such as `pam_nologin` or `pam_faillock`), non-password/non-keyring/non-deny modules inside the skipped stack (non-required `pam_fprintd` and `pam_oo7` are allowed; `required`/`requisite` rules still refuse), or a `pam_unix`/`pam_deny` above the anchor.
- For `include` anchors and flat chains, any bypassed gate, extended control, non-password/keyring/deny module, or unconditional denial after the anchor (which `sufficient` would bypass).
- Unresolvable, cyclic, or `text`-overridden delegated services, extended controls, or a `substack` anchor with no required rule.

Control keywords are compared case-insensitively with whitespace trimmed, matching `libpam`.

## PAM changes go through the module

Because NixOS generates `/etc/pam.d` declaratively on rebuild, `irlume login enable` and `irlume login disable` refuse on NixOS (with or without `--apply`), and `irlume login reconcile` is a no-op. Add or remove services under `services.irlume.pam.services` and rebuild. `irlume login status` and `irlume doctor` still inspect your stacks and point to that option.

## Managing `/etc/irlume/settings.conf`

When `/etc/irlume/settings.conf` is a declaratively managed symlink into `/nix/store` or `/etc/static` (or is read-only on NixOS), `irlume config set` and `irlume config reset` (and TUI **Camera Controls** / **Preferences** edits) refuse cleanly instead of failing with `EROFS`. Manage `/etc/irlume/settings.conf` declaratively through `environment.etc."irlume/settings.conf"` in `configuration.nix` and rebuild:

```nix
environment.etc."irlume/settings.conf".text = ''
  rgb_blc_policy=auto
  forbid_external_cameras=1
'';
```

Read-only inspection (`irlume config list`, `irlume config get <key>`, and `irlume doctor`) still reads the active daemon and file state normally. See [Configuration reference](../reference/CONFIGURATION.md#etcirlumesettingsconf-keys) for all 23 registered keys.

## Password-verified retry recovery

The Nix package and module stage the root-only verifier at `/run/irlume-recovery/irlume-password-verify` (`0700` root dir, `0755` helper) on daemon start and clean it up on stop. `/etc/pam.d/irlume-retry-reset` is installed as a root-owned `0644` file. This satisfies `irlumed`'s ancestry checks without exempting `/nix/store` (`1775`).

If a custom package omits the verifier, `irlumed` still starts (removing any stale helper) and disables self-service retry reset. Run the disposable-VM regression check with:

```sh
nix build .#checks.x86_64-linux.irlume-retry-recovery --no-link
```

## Keyring unlock

On NixOS, irlume seals **only your login password**, matching the module's current PAM rules (the module does not yet add session-phase `pam_irlume.so reseal` lines needed for KDE wallet keys or GNOME keyring tokens).

As a result, `irlume keyring arm`, `irlume reseal`, `irlume setup`, and the TUI Password Wallet refuse and seal nothing for accounts that have:

- A KDE wallet with no GNOME login keyring (would select a KDE wallet key).
- A GNOME login keyring with no KDE wallet (would select a GNOME token).

Accounts with neither wallet, both wallets, or an existing login-password arm use and keep the login-password path. `irlume keyring forget` removes an earlier KDE wallet key; an earlier GNOME token is kept because token disarm is unavailable. Unreadable envelopes are never overwritten.

## greetd on a wlroots compositor (Sway, Hyprland)

Two NixOS module helpers apply when running `greetd` with a wlroots compositor:

1. **KWallet on text greeters:** `greetd` and `ly` are not flagged as graphical sessions by PAM, so the module sets `kwallet.forceRun = true` automatically on those services, and also propagates `security.pam.services.login.kwallet.forceRun = true` when a delegating `useDefaultRules = false` `greetd`/`ly` stack uses `login` with KWallet enabled.
2. **GNOME Keyring socket export:** `greetd` does not export `GNOME_KEYRING_CONTROL`, which otherwise causes a second locked keyring to spawn. Wrap your compositor command with `config.services.irlume.keyringSessionWrapper`:

```nix
services.greetd.settings.default_session.command =
  "${pkgs.greetd.tuigreet}/bin/tuigreet --time --remember "
  + "--cmd '${config.services.irlume.keyringSessionWrapper} Hyprland'";
```

The wrapper starts `gnome-keyring-daemon` (`secrets`, `ssh`, `pkcs11`) and pushes `GNOME_KEYRING_CONTROL` via `dbus-update-activation-environment`. GDM exports this itself and does not need the wrapper.

## Testing in a VM

USB passthrough into QEMU/KVM cannot reliably sustain concurrent RGB and IR isochronous streams. Set `services.irlume.sequentialCapture = true` inside a VM (leave it `false` on bare metal for faster concurrent capture).

For headless SPICE consoles, use `-vga qxl` or `virtio` without 3D acceleration (`virtio-vga-gl` requires a local GL display).

## Model weights and building from a remote flake

The six ONNX models plus the TFLite mesh are fetched via hash-pinned `fetchurl` inputs from the `models-v2` GitHub release into `$out/share/irlume/models/` (no Git LFS required), so `nix build github:archledger/irlume` works out of the box. Under `IRLUME_MODELS_STRICT=1`, a broken core model refuses startup, while a rejected PAD model blocks affected face grants without stopping the daemon ([ADR-0019](../architecture/adr/0019-fail-closed-pad-availability.md)).

## Native .tflite models need `IRLUME_TFLITE_LIB`

Unlike the FHS packages, the Nix package does not yet bundle `libtensorflowlite_c.so`. To run native `.tflite` models, point `IRLUME_TFLITE_LIB` to the shared library in `systemd.services.irlumed.environment`. Without it, `.tflite` reports "runtime not installed" and the rest of irlume continues normally.

## What was tested (unverified)

The table below reflects the July 2026 VM test (`#5`) using a sealed login password prior to KDE-key and GNOME-token support (`#253`, `#256`). It has not been re-run against current nixpkgs or releases.

Separate live-host checks on September 29, 2026 (NixOS 26.05, SDDM 0.21, Plasma 6.6, Logitech BRIO RGB+IR, irlume `0.15.0`) verified enrollment, capture qualification, `kde` lock-screen face unlock, liveness refusals, and password fallback everywhere. SDDM greeter login failed before substack-aware placement landed; the updated layouts are asserted at evaluation time in the flake's `irlume-module` check, and a live greeter re-test stays pending.

| Surface | Service | Control | Keyring backend | Historical VM result |
|---|---|---|---|---|
| Graphical login | `sddm` | `[success=1 default=ignore]` | KWallet | face login, wallet unlocked |
| Graphical login | `gdm-password` | `[success=1 default=ignore]` | gnome-keyring | face login, keyring unlocked |
| Text login | `greetd` | `[success=1 default=ignore]` + `kwallet.forceRun` | KWallet / gnome-keyring | face login, keyring unlocked (with wlroots wrapper) |
| Text login | `ly` | `[success=1 default=ignore]` + `kwallet.forceRun` | KWallet | face login, wallet unlocked |
| Lock screen | `kde` | `sufficient` | already open | face unlock |
| Lock screen | `swaylock` | `sufficient` | already open | face unlock |
| Lock screen | `hyprlock` | `sufficient` | already open | face unlock |
