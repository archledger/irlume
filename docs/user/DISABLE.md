# Turning irlume off

Choose how much you want to disable, from pausing face recognition to removing irlume completely. Your password always remains the fallback underneath PAM (`sufficient` or `[success=1 default=ignore]`), so no command on this page can lock you out.

| Goal | Command | Keeps face enrollment? |
|---|---|---|
| Check what is wired | `irlume login status` | Yes (read-only) |
| Stop face everywhere | `sudo irlume login disable --apply` | Yes (re-enable anytime) |
| Keep login, drop `sudo` or polkit | `sudo irlume login disable --apply` then `sudo irlume login enable --apply` | Yes |
| Pause face (fingerprint only) | `sudo irlume fingerprint enable --fingerprint-only` | Yes |
| Remove irlume completely | `sudo irlume uninstall` | No (add `--keep-data` to keep) |

## See what is wired first

```sh
irlume login status
sudo irlume login disable        # dry run: prints the plan without changing files
```

Surfaces irlume can wire:

| Surface | PAM service | Scope |
|---|---|---|
| Login greeter (GNOME, SDDM, LightDM, Plasma, COSMIC, greetd, ly) | `gdm-password`, `sddm`, `lightdm`, `plasmalogin`, `cosmic-greeter`, `greetd`, `ly` | default |
| Lock screen (KDE, Cinnamon, Omarchy) | `kde`, `cinnamon-screensaver`, `omarchy-lock-password` | default |
| Fingerprint keyring handoff (GDM) | `gdm-fingerprint` | default, where present |
| Terminal privilege (`sudo`) | `sudo` | opt-in `--with-sudo` |
| App consent prompts (`pkexec`, Bitwarden) | `polkit-1` | opt-in `--with-polkit` |

Real `/etc/pam.d` files are backed up to `*.pre-irlume`; vendor-only services under `/usr/lib/pam.d` (or `/usr/etc/pam.d` on openSUSE Atomic / hermetic-`/usr` hosts) receive hash-tracked `/etc/pam.d` overrides that `login disable --apply` removes cleanly back to vendor defaults when unmodified. For custom PAM files, bracketed numeric jumps (`--adjust-jumps`), reconcile units, and LightDM's private PAM view, see [PAM wiring reference](../reference/PAM-WIRING.md).

## Stop face everywhere

```sh
sudo irlume login disable --apply
```

This unwires every greeter, lock screen, `sudo`, and `polkit-1` line, restores original backups or deletes unmodified `/etc/pam.d` overrides, removes the Fedora SELinux module (`semodule -r irlume`), and clears the reconcile marker so distro updates do not re-apply wiring. Your enrollment data and daemon stay in place so re-enabling later takes one command.

> [!WARNING]
> **GNOME keyring token guard:** While any account's GNOME login keyring uses an irlume token (`irlume keyring status`), `login disable` refuses and changes nothing because removing the session line leaves that keyring permanently locked at every login (typed password included). Token disarm is unavailable; `--force` bypasses the guard without migrating the keyring. Run dry runs with `sudo` so irlume can check the root-only store.

`login enable` (if removing a token-delivering login screen), `reconcile`, and machine-API `login apply` / `login rollback --apply` enforce the same `keyring-token-armed` refusal.

To keep wiring intact while stopping automatic re-application on distro updates, disable the reconcile units (see [Reconcile units](../reference/PAM-WIRING.md#reconcile-units)).

## Keep some surfaces

`login enable` without `--with-sudo` or `--with-polkit` leaves existing `sudo` and `polkit-1` wiring in place. To remove an opt-in surface while keeping greeter and lock-screen login, unwire everything first and then re-enable only the surfaces you want (note that `login disable` refuses while a GNOME keyring token is armed):

```sh
sudo irlume login disable --apply
sudo irlume login enable --apply                 # greeter + lock screen only
# Optional: add back only the opt-in surfaces you still want:
# sudo irlume login enable --with-sudo --apply
# sudo irlume login enable --with-polkit --apply
```

On RGB-only cameras (no IR pair), face works only on supported lock screens; greeter and `sudo` always require your password regardless of wiring.

## Stand face down without touching PAM

Leave PAM wired and switch the daemon to fingerprint-only (requires an active `pam_fprintd.so` line on a tracked surface):

```sh
sudo irlume fingerprint enable --fingerprint-only
```

To restore face authentication later:

```sh
sudo irlume fingerprint disable
```

> [!NOTE]
> On Fedora (`authselect`) and Debian (`pam-auth-update`), `sudo irlume fingerprint disable` also disables the system `pam_fprintd` feature even if fingerprint authentication was already enabled before you ran this procedure. Re-enable fingerprint authentication separately if you still want it.

## Canceling a scan that already started

- **Type before confirming face:** On on-demand greeters (SDDM, Plasma, GNOME 46+, COSMIC) and privileged prompts (`sudo`, polkit with default confirmation), typing your password skips the camera. Once a scan has started, typing is not a universal immediate cancel across stock desktop frontends (see [Desktop authentication](DESKTOP-AUTH.md#bounded-attempts-and-cleanup)).
- **Close or cancel the caller:** Press **Esc**, click **Cancel**, or press **Ctrl+C**. This interrupts an active daemon request only when the frontend closes the PAM worker or socket; some stock frontends leave an in-flight request running until its window expires (see [Desktop authentication](DESKTOP-AUTH.md#frontend-boundary)). In `irlume tui`, **Esc** cancels guided enrollment immediately, and `q` or **Esc** backs out of identify or self-test screens.
- **Let the window expire:** Default maximum windows are 15 seconds for login/lock and 10 seconds for short privileged services (extended to 15 seconds when `privileged_grouped_pad_evidence` applies; `IRLUME_GRACE_MS` overrides both).

### Retry limits and reset

<a id="persistent-retry-records"></a>
<a id="password-verified-retry-reset"></a>

By default, face authentication enforces a 30-second cooldown after 5 qualifying misses (configurable via `IRLUME_RATE_LIMIT` and `IRLUME_RATE_COOLDOWN_SECS`) and a 50-consecutive-unsuccessful-request ceiling per account (ordinary password login still works, and never clears the counter). Check or clear your budget with:

```sh
irlume retry status
irlume retry reset
sudo irlume retry reset --user <account>   # administrator override
```

For persistent retry file locations, write-ahead locking, AppArmor/LDAP caveats, and repair steps, see [Retry accounting](../reference/RETRY-ACCOUNTING.md).

## Remove everything

```sh
sudo irlume uninstall              # unwires PAM, wipes data, removes package
sudo irlume uninstall --keep-data  # removes package; preserves enrollment and /etc/irlume
```

`irlume uninstall` unwires PAM, stops `irlumed`, disarms non-token keyring seals, wipes state (unless `--keep-data`), attempts TPM SRK eviction on eligible full wipes, and removes the package through your package manager automatically.

Before confirming a destructive uninstall, save non-secret configuration and store path records outside the wipe paths. If PAM cannot be unwired, a store cannot be read, or a GNOME keyring token is present, package removal is refused; do not bypass the refusal with `dnf`, `apt`, or `pacman` while PAM still references `pam_irlume.so`.

### Immutable and atomic hosts

`irlume uninstall` adapts to the host's immutable origin (see [Immutable and atomic Linux](IMMUTABLE.md)):

- **Fedora Atomic / Universal Blue (`rpm-ostree` layered):** checks the GNOME keyring token guard upfront, completes PAM unwiring, daemon stop, and state cleanup, runs `rpm-ostree uninstall` across the layered `irlume*` packages (intentionally preserving `irlume-bitwarden-polkit`, which serves Bitwarden rather than `irlume`), deletes verified single-section `archledger/irlume` (or `archledger/irlume-nightly`) Copr `.repo` files (leaving multi-repo or symlinked files untouched), and requires `systemctl reboot` to finish removal.
- **Custom `bootc` / base OCI image (`bootc OCI image`):** refuses upfront before mutating anything. Run `sudo irlume login disable --apply`, remove `irlume` from your Containerfile (or rebase to an image without it), run `sudo bootc upgrade`, reboot, and remove `/var/lib/irlume` and `/etc/irlume` manually if desired.
- **NixOS:** refuses upfront. Set `services.irlume.enable = false`, run `sudo nixos-rebuild switch`, and remove leftover local state under `/var/lib/irlume` and `/etc/irlume` manually ([NIXOS.md](NIXOS.md)).
- **openSUSE Atomic (`openSUSE transactional-update RPM`):** completes PAM/state teardown, runs `sudo transactional-update --non-interactive pkg rm irlume`, and requires `systemctl reboot` to activate the new snapshot.
- **`systemd-sysext`, SteamOS, Vanilla OS (`abroot`), and generic read-only `/usr`:** refuses upfront before touching `/usr`. Run `sudo irlume login disable --apply`, delete the exact detected extension image or directory under `/run/extensions/` or `/var/lib/extensions/` reported by `irlume uninstall`, and run `sudo systemd-sysext refresh` (or remove manually placed files via `abroot shell` or `steamos-readonly`).

### Manual uninstall recovery

If `irlume uninstall` refused partway through, or if a previous `--keep-data` run left `/var/lib/irlume-uninstall-srk-retention` set to `retain`, fixing the error and re-running `uninstall` will continue to refuse.

> [!CAUTION]
> Never unlink, rename, replace, or editor-save `/var/lib/irlume-uninstall-srk-retention`. Follow the exact inventory and FD-locked recovery procedure in [Uninstall internals and manual recovery](../reference/UNINSTALL-RECOVERY.md#manual-uninstall-recovery).

## Verify

- **After disabling or changing surfaces:** Run `irlume login status` to confirm the wired surfaces match your choice (none after `login disable --apply`; only the selected surfaces after keeping specific surfaces or switching to fingerprint-only), then run `irlume doctor` and lock and unlock your screen once with your password.
- **After full uninstall:** Package removal deletes the `irlume` binary itself. Confirm `command -v irlume` returns nothing, `grep -rn pam_irlume /etc/pam.d/` returns no matches, and lock and unlock your screen once with your password.

See [Setting up irlume](SETUP.md) to re-enable later, or [Troubleshooting](DEBUGGING.md) if login behaves unexpectedly.
