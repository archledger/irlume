# Automatic keyring and wallet unlock

Arming keyring unlock lets a successful face (or fingerprint) login open your GNOME Keyring or KDE Wallet automatically, with no second password prompt. Without it, face login still signs you in, and your wallet prompts for its password once the desktop opens.

## Prerequisites

- An IR-capable camera and a TPM 2.0 device.
- Login screen already wired (`sudo irlume login enable --apply`).
- Run the arm command from your own desktop session (not under `sudo`).

## Arm keyring unlock

```sh
irlume keyring arm
irlume keyring status
```

`irlume keyring arm` asks for your login password twice. Where `irlumed` can read the local password hash, it verifies the password before sealing. It cannot verify hashes for LDAP or SSSD accounts, or under the Debian, Ubuntu, Mint, and Arch AppArmor profile (which blocks `/etc/shadow` access).

Depending on your desktop and keyring backend, the TPM seals one of three secrets: your login password, a KDE wallet key, or a random GNOME keyring token. `irlume keyring status` reports which kind is armed. No sealed secret is stored in plaintext.

> [!IMPORTANT]
> The TPM seal binds your boot chain, not your root filesystem. If `/var/lib/irlume` is not on full-disk encryption unlocked by a passphrase or PIN, offline disk tampering can unseal the secret on the same machine, and a literal PCR 7 policy (Tier 3) without PCR 4 can allow another OS signed with the same keys to unseal it. Use full-disk encryption alongside a pcrlock policy (Tier 2) covering PCR 4. Run `irlume doctor` (`sealed-storage` check) and see [Security at rest](../security/SECURITY_AT_REST.md) (layer 3).

## Password changes and firmware updates

- **Password-backed and KDE wallet-key arms:** Check `irlume keyring status` and re-arm with `irlume keyring arm` if needed after a password change. PAM also attempts a best-effort reseal after a typed password login; a failed reseal never blocks sign-in.
- **After a BIOS, firmware, or Secure Boot update:** If face login matches but your wallet stays locked, check for TPM PCR drift with `irlume diag`. For password-backed and KDE wallet-key arms, re-bind with `sudo irlume reseal`. For a GNOME keyring token arm, `sudo irlume reseal` exits without re-binding; sign in once with your typed password at the wired login screen so the token re-binds itself from its password wrap.
- **Fingerprint login:** Releases the sealed secret on irlume's `reseal` session line, routed by secret kind ([ADR-0003](../architecture/adr/0003-fingerprint-keyring-unlock.md)).

## KDE Plasma (KWallet)

### How KDE wallet unlock works

- **KDE wallet-key arm:** The CLI or PAM session invokes `irlume-kwallet-init`, which permanently drops to your account, reads the fixed-size wallet salt, and sends the bytes to `irlumed` for key derivation. `irlumed` never opens user wallet paths as root. The KDF, envelope format, and wallet files stay unchanged, and the derived wallet key is never placed in `PAM_AUTHTOK`.
- **Login-password arm:** `plasmalogin` runs irlume's `unseal` line to set `PAM_AUTHTOK`. Next, `pam_kwallet5.so`'s `auth` line stashes the derived key and its `session` line starts `ksecretd` (Plasma 6) or `kwalletd6`/`kwalletd5` and delivers the key.

### What must be in place for KWallet

1. **Same password:** Your KDE Wallet password must match your login password (adjust under **System Settings > KDE Wallet** before arming).
2. **`kwallet-pam` installed:** The module is still named `pam_kwallet5.so` on Plasma 6 (Fedora also lists legacy `pam_kwallet.so`).
3. **Correct PAM ordering (login-password arm):** `pam_kwallet5.so`'s `auth` line must sit below irlume's line, paired with a `session` line for the same module. Note that `kwallet-pam` ignores `auto_start` and only starts inside a graphical session unless `force_run` is passed.

`irlume login status` checks both halves and warns when a login stack releases a password that no keyring module reads:

```text
  ⚠ /etc/pam.d/plasmalogin: face login releases your login password, but no keyring module
     reads it afterwards, so KWallet/the login keyring will still prompt.
```

Fedora, Arch, and Debian ship `plasmalogin` with both halves present. Stock **openSUSE** omits `pam_kwallet5.so`, so add both lines (auth after `auth substack common-auth`, session in the session block):

```text
-auth    optional    pam_kwallet5.so
-session optional    pam_kwallet5.so
```

### Fingerprint login on KDE

Plasma's greeter runs one PAM stack (`plasmalogin`) with no separate fingerprint service (unlike the lock screen's `kde` / `kde-fingerprint` / `kde-smartcard` split). When `irlume fingerprint enable` wires `pam_fprintd.so` into the shared stack:

- A **KDE wallet-key arm** unlocks KWallet on cold-boot fingerprint login via `irlume-kwallet-init` on the `session optional pam_irlume.so reseal` line.
- A **login-password arm** delivers to GNOME Keyring's control socket rather than KWallet, so it does not unlock KWallet on fingerprint login.
- Screen unlock opens no new session, so `reseal` does not run at the lock screen and never re-opens a wallet you locked manually.

## GNOME (gnome-keyring and oo7)

### Login-password vs. oo7 vs. GNOME token arms

- **oo7 (Fedora 45 GNOME):** Where `oo7-daemon` and `pam_oo7.so` manage the login keyring (`~/.local/share/keyrings/v1/` or `login.keyring.migrated`), irlume seals your login password because oo7 does not support token-keyed keyrings.
- **Login-password arm on `gdm-password`:** `pam_gnome_keyring.so` needs both an `auth` line below irlume and `session optional pam_gnome_keyring.so auto_start`. Unlike KWallet, `auto_start` is required here, failure is silent (the keyring simply stays locked until an app prompts), and `only_if=` restricts which services read `PAM_AUTHTOK` (the stashed login password). Upstream GDM ships both halves on Red Hat, Arch, LFS, and Exherbo; GDM 51+ (Fedora 45) also ships `pam_oo7.so`.
- **GNOME token arm:** On classic `gnome-keyring` setups, arming re-keys the login keyring to a random token delivered at login by `irlume-gkr-unlock`.

> [!WARNING]
> **GNOME token arming cannot be disarmed yet.** `irlume keyring forget` refuses on a token arm (even with `--force`), and `irlume login disable` / `irlume uninstall` refuse while a token envelope exists so your keyring is not stranded under an unknown secret. Keep the token envelope and wiring intact.
>
> **Fedora 43 and 44 token holders:** Postpone upgrading to Fedora 45 until a supported migration path exists. Fedora 45 switches the login keyring to `oo7`, which migrates using your login password and cannot carry over a token-keyed keyring.

### Important rules for GNOME token arms

- **Arm from a GNOME session, after wiring login:** On distros where `pam_gnome_keyring.so auto_start` starts without a socket unit (Fedora 43 and 44), arming refuses outside a GNOME session (for example from Plasma). It also refuses when the active login screen is unwired, unsupported, or configured for automatic login (autologin never prompts, so no token is delivered). If `irlume setup` reports this on a new GNOME install, run `sudo irlume login enable --apply` first, then `irlume keyring arm`.
- **Repair one change at a time (password vs. firmware):** A token envelope stores both a TPM seal and a password-wrapped copy. Typing your password at a wired login screen repairs either a password change or a firmware/Secure Boot change automatically. Do not change both before logging in with your password once; if both change together, neither half opens until you temporarily restore either the prior firmware state or the prior login password and sign in once.
- **Never overwritten silently:** `irlume keyring arm` refuses to overwrite an existing token arm with a login-password or KDE-key arm, refuses to overwrite an unreadable newer envelope, and refuses to re-arm over a token where `irlumed` cannot verify passwords. If GNOME Keyring rejects the re-key, the keyring remains on your login password. If the keyring applied the token before its reply was lost, arming reports `keyring re-key not verified`, keeps the sealed token envelope in place, and prints the recovery steps to follow.
- **Inspecting delivery (`irlume-gkr-unlock`):** On socket-less distros (Fedora 43/44), `irlume-gkr-unlock` leaves a short waiter (up to 120 s) until `gnome-keyring` claims `org.gnome.keyring` on the session bus (~2 s after desktop start). On socket-activated distros (Debian, Ubuntu, Arch), delivery runs as soon as `pam_gnome_keyring` or the first client starts `gnome-keyring`. Check delivery with:

```sh
journalctl -b -t irlume-gkr-unlock
```

`credential delivered N ms after the session line` confirms success. Seeing `failed to unlock login keyring on startup` from `gnome-keyring` after a typed-password login is expected on a token-keyed keyring; the token handoff unlocks it right after. See [GNOME keyring delivery](../reference/TRACING.md#gnome-keyring-delivery-irlume-gkr-unlock) for all helper messages.

### Fingerprint login on GNOME

`gdm-fingerprint.pam` delegates to `auth substack fingerprint-auth` and ships no keyring lines. `irlume login enable --apply` adds both the landing marker and tagged `-auth` / `-session` `pam_gnome_keyring.so` lines only when the stack lacks its own keyring module, and `login disable` removes only those tagged lines:

```text
auth        substack      fingerprint-auth
auth        optional      pam_irlume.so keyring
-auth       optional      pam_gnome_keyring.so
...
-session    optional      pam_gnome_keyring.so auto_start
session     optional      pam_irlume.so reseal
```

Because of the leading `-`, machines without `gnome-keyring` installed are unaffected.
