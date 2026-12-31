# App integration: Bitwarden and polkit prompts

irlume can approve Linux polkit prompts such as Bitwarden's biometric unlock, `pkexec`, GNOME Software installs, and desktop systemd prompts. Wire `polkit-1` once to offer face verification after explicit confirmation, keeping your password as the fallback.

## How it works

Desktop apps never talk to irlume, your camera, or your face templates directly:

1. The app requests polkit authorization (for example Bitwarden's `com.bitwarden.Bitwarden.unlock`).
2. Your desktop polkit agent (KDE or GNOME) shows the dialog naming the app and action, and opens PAM service `polkit-1`.
3. By default, `pam_irlume` waits for hidden literal `yes`. Pressing Enter, canceling, or typing anything else uses password/fingerprint without opening the camera.
4. `irlumed` runs face matching and mandatory passive anti-spoofing (PAD), returning only a yes/no verdict to polkit.

Machine owners can opt into hands-free privileged prompts via `sudo irlume auth consent hands-free --yes` (or **TUI Settings > Privileged consent (`p`)**) and restore confirmation with `sudo irlume auth consent required`. See [Choosing privileged face confirmation](SUDO.md#choosing-privileged-face-confirmation) for trade-offs and override rules.

## Enabling

Wire `polkit-1` with one command:

```sh
sudo irlume login enable --with-polkit --apply
```

On Fedora this creates a hash-tracked `/etc/pam.d/polkit-1` override; on Debian, Ubuntu, and Arch it edits `/etc/pam.d/polkit-1` in place with a `.pre-irlume` backup. Running `sudo irlume login disable --apply` removes it along with every other wired surface.

Check status anytime:

```sh
irlume login status     # shows the "polkit app prompts" row
irlume doctor           # flags Bitwarden installed while polkit is unwired
```

Head gestures are removed. If a legacy eyes-open setting blocks authentication, clear it with `irlume profiles eyes-open off`.

## Bitwarden specifics

Bitwarden's **Unlock with system authentication** triggers polkit action `com.bitwarden.Bitwarden.unlock` (`auth_self`). After enabling `--with-polkit`, install Bitwarden's polkit action file:

```sh
irlume bitwarden status
sudo irlume bitwarden setup          # dry run
sudo irlume bitwarden setup --apply
```

Behavior per installation format:

| Bitwarden install | What `irlume bitwarden setup --apply` does |
|---|---|
| Flatpak | Installs the host policy file under `/usr/share/polkit-1/actions` (required because the Flatpak sandbox cannot write it). |
| Snap | Nothing needed (`snapd` connects `bitwarden:polkit` since 2025.3; if missing, run `sudo snap connect bitwarden:polkit`). |
| `.deb` / `.rpm` / Arch | Installs the policy file without needing `pkexec` or SELinux tooling. |
| Fedora Atomic / Universal Blue (`rpm-ostree`) | Refuses `/usr` writes and directs you to layer `sudo rpm-ostree install irlume-bitwarden-polkit && sudo systemctl reboot`. |
| Custom `bootc` image | Refuses `/usr` writes; add `irlume-bitwarden-polkit` to your `Containerfile`, rebuild, run `sudo bootc upgrade`, and reboot. |
| NixOS / openSUSE Atomic / SteamOS / Vanilla OS / read-only `/usr` | Refuses `/usr` writes and prints the host's declarative (`environment.systemPackages` / `security.polkit`), `transactional-update shell`, `abroot shell`, or `systemd-sysext` route ([IMMUTABLE.md](IMMUTABLE.md#bitwarden-polkit-on-immutable-hosts), [NIXOS.md](NIXOS.md)). |

The policy file ships inside irlume (matching upstream `com.bitwarden.desktop.policy`), so nothing is downloaded. Existing modified policy files are left untouched, and `setup` verifies registration via `pkaction`.

Next, enable **File > Settings > Security > Unlock with system authentication** inside Bitwarden and check `irlume doctor`:

- Unlock the vault once with your master password (biometrics never replace initial vault unlock).
- Type `yes` at the hidden polkit prompt to trigger face verification. Verified on Bitwarden Flatpak `2026.6.1` (Flatpak builds before `2026.5` failed with `Unix process subject does not have uid set`).
- Browser-extension biometric unlock rides the desktop app via native messaging once enabled in Bitwarden's settings.

This setup helper is Bitwarden-specific; it returns a polkit verdict rather than a vault key and does not establish KeePassXC or 1Password qualification.

## Security stance

- **Verify-only, always:** `irlumed` unconditionally refuses to release TPM-sealed keyring secrets to polkit services.
- **Typed confirmation:** Because desktop polkit agents start PAM immediately on dialog open, `pam_irlume` requires literal `yes` by default and sends a root-only `PamConversation` assertion to `irlumed`. (Root or a compromised desktop agent remains inside the trust boundary.)
- **IR tier only:** RGB-only cameras never satisfy polkit prompts.
- **Session scope:** Any process in your session can open a polkit dialog; read the app and action name before typing `yes`.

## Troubleshooting

- **Prompt appears, camera never starts:** Run `irlume login status` to confirm `polkit-1` is wired. On SELinux systems, check `sudo ausearch -m avc -ts recent | grep irlume` (shipped SELinux policy `1.1.0` allows polkit socket access).
- **Hidden prompt appears, camera stays off:** Type literal `yes`; empty Enter or any other input intentionally selects password/fingerprint.
- **Bitwarden says biometrics are unavailable:** Run `irlume doctor` as your normal user (not `sudo`) to check both the Bitwarden polkit action and whether a Secret Service provider (GNOME Keyring, KWallet, or `oo7`) is running and unlocked.
- **Stopped working after a system update:** `irlume-reconcile.path` automatically restores wiring overwritten by `authselect` or `pam-auth-update`; run `irlume doctor` if anything was skipped.
