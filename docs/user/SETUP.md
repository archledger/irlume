# Setting up irlume

This quickstart takes you from a fresh package install to working face login. Installing the package starts the `irlumed` daemon automatically, but it does not change your login screen until you run setup.

> [!NOTE]
> Your password always stays available as a fallback. No step on this page can lock you out.

## Prerequisites

- irlume installed (see [README install commands](../../README.md#install) or the web quickstart at [irlume.org](https://irlume.org/#install)).
- On immutable or atomic Linux (Fedora Atomic, Universal Blue, `bootc`, NixOS, openSUSE Atomic, SteamOS, Vanilla OS), follow [Immutable and atomic Linux](IMMUTABLE.md) first (and reboot after `rpm-ostree` layering so `irlumed` starts).
- An IR-capable camera for face login (or an RGB-only camera for lock-screen unlock only). Run `irlume doctor` to check your cameras, TPM 2.0, and platform support.

Choose either setup path below (both configure the same settings):

- **[Guided setup (TUI)](#guided-setup-tui):** interactive terminal interface.
- **[Manual setup (CLI)](#manual-setup-cli):** individual commands for scripts or terminals.

## Guided setup (TUI)

Open **Irlume** from your application menu, or run it in a terminal (at least 80 columns by 24 rows):

```sh
irlume tui
```

Administrator approval is requested only when you run an action that needs it. By default the TUI opens in **Simple Mode**: on a fresh install with a camera and no enrolled face yet, the first-run screen lets you enroll right away (the sidebar stays hidden until setup begins), and everyday sections are grouped under **Overview**, **Faces**, **Login & Apps** (with **Password Wallet** and **Recovery** actions inline), and **Health & Help** (plus **Fingerprint** if present). Press `v` (or click **Simple | Advanced** in the top header) if you prefer **Advanced Mode**, which splits **Password Wallet**, **Recovery**, **Diagnostics**, **Cameras**, **Camera Controls**, and **Preferences** into separate sidebar sections.

Follow setup in order so login PAM wiring is in place before arming a GNOME Keyring token:

1. **Overview:** check live health and follow the recommended next step (or enroll directly from the first-run screen).
2. **Faces:** press `e` and look at the camera while it captures 10 scans. To improve accuracy with glasses or different lighting, add scans to the same profile with `a` (one face can own only one profile).
3. **Login & Apps:** press `w` to enable face authentication on your greeter and lock screen (`sudo irlume login enable --apply`). Wire login before arming a GNOME Keyring token so the session hand-off is in place; face-`sudo` and polkit app prompts are separate and opt-in.
4. **Password Wallet (recommended; IR camera + TPM):** use the inline wallet action under **Login & Apps** in Simple Mode (or open **Password Wallet** in Advanced Mode) to enter your login password once so face login unlocks GNOME Keyring or KWallet automatically.
5. **Recovery (recommended; TPM hosts):** use the inline recovery action under **Login & Apps** in Simple Mode (or open **Recovery** in Advanced Mode) to set a passphrase of at least 12 characters so you can restore encrypted templates after a TPM clear or firmware update without re-enrolling.
6. **Health & Help** (or **Diagnostics** in Advanced Mode): review any warnings and apply guided fixes.

Use `Tab` / `Shift+Tab` or `Left` / `Right` arrow keys to move between sections, `v` to switch between Simple and Advanced modes, `?` for section shortcuts, `F3` for the section chooser, `F4` for live observations, `F6` to focus actions, and `Shift+L` for session history. Set `IRLUME_REDUCE_MOTION=1` to disable animated spinners and markers. See [TUI reference](../reference/TUI.md) for all controls.

Press `i` to test RGB recognition. For the configured login sensor policy, including IR-only, choose **Test authentication for this account** from `F2`. Neither test signs you in.

Skip to [Verify](#verify) once done.

## Manual setup (CLI)

Commands target `$USER` by default; pass `--user NAME` to target another account (requires root).

### 1. Check the daemon and cameras

```sh
irlume status
```

On a fresh install, confirm `daemon: running` and that your cameras are detected. Use `irlume doctor` for a full hardware/TPM check, or `irlume detect` in scripts (`0` = ready, `10` = partial, `20` = absent).

### 2. Enroll your face and test recognition

```sh
irlume enroll
```

Approve the system authentication dialog and look at the camera for 10 scans:

<!-- mirrors the enroll output in crates/irlume-cli/src/main.rs; keep in sync -->
```
[enroll] approve the system authentication dialog before capture; each additional scan request needs approval
[enroll] 'you': capturing a new face profile; stay in frame, look at the camera…
[enroll] if this camera pair has no measured capture mode yet, irlume measures it first (one time, up to a minute; the IR emitter fires)
[enroll] enrolled 'Face Profile 1' with 10 scans
[enroll] if face sign-in stops working, `irlume tui` shows why.
```

On a TPM host, templates are encrypted at rest automatically. Useful options: `--name "Alex"` names a profile for another trusted person (up to three profiles), `--scans K` sets scan count, and `--reset` replaces existing profiles only after a complete validated capture (keeping your template key and recovery setup intact; if a key cannot unseal, run `irlume recovery restore` first).

Test that recognition matches your profile:

```sh
irlume identify
irlume profiles list
```

### 3. Enable login and lock screen

Preview the PAM plan first, then apply it:

```sh
sudo irlume login enable          # dry run; writes nothing
sudo irlume login enable --apply  # wires greeter and lock screen
```

<!-- mirrors the `login enable` plan output in crates/irlume-cli/src/pamwire.rs; keep in sync -->
```
  login manager: plasmalogin   ·   method: auto   ·   IR/Secure tier
  plan → face login: on   face lock: on   fingerprint keyring: off
  face trigger: on-demand; leave the password empty and press Enter to use your face
  ✓ /etc/pam.d/plasmalogin: materialized override from /usr/lib/pam.d/plasmalogin
  ✓ /etc/pam.d/kde: wired (backup /etc/pam.d/kde.pre-irlume)
[login] done. Password remains the fallback everywhere.
```

On supported on-demand login screens (GDM 46+, SDDM, Plasma, LightDM, greetd), leave the password field empty and press **Enter** to start a face scan (on COSMIC, type `yes` instead). Typing your password skips the camera. Run `irlume login status` to see your active trigger mode; see [Desktop authentication](DESKTOP-AUTH.md) for frontend details.

### 4. Arm keyring unlock and recovery (recommended)

```sh
irlume keyring arm       # unlock GNOME Keyring or KWallet on face login (IR + TPM)
irlume recovery setup    # back up your TPM template key with a 12+ char passphrase
```

- `irlume keyring arm` prompts for your login password and seals the backend-specific secret selected for your desktop in TPM 2.0 (your login password, a KDE wallet key, or a random GNOME keyring token; run `irlume keyring status` to see which) so your wallet unlocks with no second prompt. See [Keyring and wallet unlock](KEYRING.md) for KDE KWallet, GNOME token rules, and `oo7` details.
- `irlume recovery setup` wraps your TPM template key under a separate passphrase (at least 12 characters). Store it like a disk-encryption recovery key. On a no-TPM host (with no `IRLUME_TCTI` override), templates stay root-only plaintext and no key is sealed.

### Optional: add a fingerprint companion

```sh
irlume fingerprint status
irlume fingerprint add            # enroll a finger via fprintd
sudo irlume fingerprint enable    # allow face OR fingerprint (add --fingerprint-only for fingerprint only)
```

## Verify

```sh
irlume status
```

An illustrative excerpt from a configured IR + TPM setup looks like (exact lines vary by hardware, active wallet seal, and whether debug tracing is enabled):

```text
irlume status for 'you'
  face sensors  : daemon observed: dual (default)
  split pairs   : saved off (default); running daemon: split pairs disabled
  daemon        : running ✅
  auth method   : Auto
  enrollment    : 1 profile(s), 10 scan(s) ✅
                  - Face Profile 1 (10 scan(s))
  keyring unlock: armed ✅
  templates     : encrypted at rest ✅
  recovery pass : set ✅
  preferences   : daemon observed
  hands-free    : OFF
  biopolicy     : off (default)
  external cams : allowed (default)
  cameras       : rgb=/dev/video0 ir=/dev/video2
  fingerprint   : none
```

Lock your screen, leave the password field empty, and press **Enter** to test face unlock. To verify anti-spoofing and security claims yourself, see [Verification](../security/VERIFY.md).

## Undo everything

```sh
sudo irlume login disable --apply
```

This removes all PAM wiring and restores your original stacks without touching your password login. If your GNOME login keyring uses an irlume token, `login disable` refuses to protect you from locking your keyring; see [Disable or uninstall](DISABLE.md) for all off-switches, token rules, and full uninstall.

## Next steps

<a id="choosing-privileged-face-confirmation"></a>

| Goal | Guide |
|---|---|
| Fix KDE KWallet or GNOME Keyring prompts after face login | [Keyring and wallet unlock](KEYRING.md) |
| Enable face unlock for `sudo` or change `yes` confirmation | [Face-sudo and privileged confirmation](SUDO.md#choosing-privileged-face-confirmation) |
| Enable face unlock for Bitwarden or polkit app prompts | [Application prompts](APP-INTEGRATION.md) |
| Troubleshoot a failed scan or collect a support report | [Troubleshooting](DEBUGGING.md) |
| Configure `/etc/irlume/*.conf`, daemon env vars, IR emitter, PAD switches, or polkit actions | [Configuration reference](../reference/CONFIGURATION.md) |
| Check face retry counters and password-verified retry reset | [Retry accounting](../reference/RETRY-ACCOUNTING.md) |
| Try experimental IR-only mode or private LiteRT qualification builds | [Experimental modes](../reference/EXPERIMENTAL-MODES.md) |
