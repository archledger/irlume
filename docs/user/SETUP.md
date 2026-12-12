# Setting up irlume

You've installed irlume (see the [README](../../README.md#install) for `dnf` /
`apt` / `pacman`). This guide takes you from there to a working face login.

The package **starts the `irlumed` daemon for you**; nothing else is running or
wired yet, and nothing touches your login until you ask. Two ways to set up:

- **[Guided (TUI)](#guided-setup-tui)**: one screen walks you through it.
- **[Manual (CLI)](#manual-setup-cli)**: the individual commands, scriptable.

Both do the same thing. The password is always the fallback; no step can lock
you out.

## Optional inference backend

Regular packages use Hybrid (ONNX Runtime and TFLite). The private Debian 12
amd64 LightDM qualification lane builds an explicit capable `irlume` base
and a separate `irlume-litert-backend` payload. The payload is not a public
installation option. Installing it alongside its matching base does not
select LiteRT, change PAM, or move enrollments.

On a qualified install, verify password sign-in and administrator recovery
before using [the backend commands](../reference/COMMANDS.md#inference-backend).
Every account needs a separate LiteRT enrollment. Returning to Hybrid restores
use of the original Hybrid enrollment, without deleting the LiteRT one. Preview
1 is not an upgrade or enrollment migration source; restore the verified
stable setup before using a new LiteRT v1 install.

Do not replace the capable package with an older stable-only package while it
still has LiteRT state or a pending account-wide removal. Use the
[guarded downgrade procedure](../security/LITERT_OPT_IN_QUALIFICATION.md#rollback-and-legacy-downgrade).

---

## Guided setup (TUI)

Open **Irlume** from the application menu. Your desktop opens it in a terminal;
administrator approval is requested only by the actions that need it. You can
also launch it directly:


```sh
irlume tui
```

Use a window of at least **80 columns × 24 rows**. Smaller windows show a resize
message; enlarge the terminal to return to the same page or dialog.

The TUI opens as a settings app with stable, grouped navigation and an
**Overview** that shows live status plus the next recommended action. Use the
sidebar or click a status row to jump directly to a section; `Tab`/`⇧Tab` and
`←`/`→` move between sections without a mouse. `[v]` lists the technical
Cameras section before the daemon reports its cameras, `[i]` tests recognition
for your account from any section, `[A]` expands recent activity, and `[?]`
shows every action for the current section. Footer actions, selectable rows,
and the sidebar can all be clicked.

**F3** opens a section chooser, **F4** opens Current observations, and **F6**
focuses page actions for keyboard use. The observations panel shows each source's
age and availability; **Shift+L** opens full-height session history with timestamps
and details of earlier activity.
See [TUI workflows and CLI parity](../reference/TUI.md) for all controls, Activity's scope,
and the existing-person versus new-person enrollment flow.

1. **Overview**: follow the recommended action, or open any status row.
2. **Faces**: `[e]` enrolls a face. Look at the camera; it guides your
   framing and captures ten scans automatically. Wear glasses sometimes? Add
   a scan with Improve Recognition (`[a]`) while wearing them, on the same
   profile; a face can only own one profile.
3. **Password Wallet** *(recommended; IR camera + TPM)*: connect TPM-backed
   wallet unlock so a
   face login opens your wallet with no prompt. You'll enter your login password
   once; it is sealed in the TPM, never stored in plaintext. Skip it and your
   wallet just prompts separately after login.
4. **Recovery** *(recommended)*: set a recovery passphrase of at least 12
   characters. It restores your templates after a TPM clear or firmware update
   without re-enrolling; without it, such a change forces a full re-enroll.
5. **Login & Apps**: press `[w]` to connect irlume to the **greeter and lock screen**
   (runs `sudo irlume login enable --apply`). Face-`sudo` is opt-in and *not*
   included by `[w]`; see [face-sudo](#face-sudo-optional) below.
6. **Diagnostics**: review warnings or failures and apply focused fixes. Its
   navigation item remains available, with an issue count when attention is
   needed.

Set `IRLUME_REDUCE_MOTION=1` before launching to replace indeterminate spinners
with static activity marks and hide the moving enrollment marker. Text cues
and enrollment progress remain visible.

That's it. Skip to [Verify](#verify) to confirm, or read on for the manual
equivalents.

---

## Manual setup (CLI)

Default user is `$USER`; add `--user NAME` to any command to target another.

### 1. Confirm the daemon is up

```sh
irlume status
```

On a fresh install it shows what still needs doing:

```
irlume status for 'you'
  face sensors  : daemon observed: dual (default)
  daemon        : running ✅
  auth method   : Auto
  enrollment    : none ⚠ (run `irlume enroll`)
  keyring unlock: not armed (run `irlume keyring arm`)
  templates     : plaintext ⚠ (run `irlume recovery setup`)
  recovery pass : not set ⚠
  preferences   : daemon observed
  hands-free    : ON
  biopolicy     : off (default)
  external cams : allowed (default)
  cameras       : rgb=/dev/video0 ir=/dev/video2
  fingerprint   : none
```

`irlume doctor` gives the deeper platform/TPM/Secure-Boot/camera/model report;
`irlume detect` is a script-friendly probe (exit 0 = ready, 10 = partial,
20 = absent).

### Optional experimental IR-only policy

Dual RGB+IR authentication remains the default. Irlume also provides an explicit
machine-owner IR-only policy. It remains experimental and is not a qualification
claim.

Inspect the installed policy and prerequisites without opening a camera:

```sh
irlume auth sensor status
irlume auth sensor preflight
```

A successful preflight means only that the daemon found the configured IR target,
its enrolled camera binding, compatible enrollment and recognizer models, and the
mandatory IR PAD model. It does not prove that capture will finish, that login will
succeed, or that the configuration is qualified. Older daemons, unknown readiness
values and missing prerequisites fail closed to the password with an actionable
message.

The machine owner must opt in explicitly:

```sh
sudo irlume auth sensor ir-only --yes
sudo irlume auth sensor dual       # restore the default
```

IR-only also needs an explicit camera pair: the daemon's `IRLUME_RGB_DEVICE`
and `IRLUME_IR_DEVICE` overrides, or saved `rgb`/`ir` entries in `cameras.conf`.
An auto-discovered pair used by dual authentication, or legacy `capture_mode.*`
preferences alone, does not satisfy this requirement. To persist the pair, use
`sudo irlume set-cameras RGB_NODE IR_NODE`, replacing both placeholders with the
verified image-node paths for your machine, then rerun preflight. Do not guess
device numbers or confuse metadata nodes with image nodes.

Preflight distinguishes missing configuration from missing endpoints, unavailable
identity metadata, changed targets, and unsupported interface layouts. An
unsupported layout cannot be repaired merely by repeating `set-cameras`.
Paired-device support in `doctor` or camera census is separate from experimental
IR-only readiness. Older daemons retain the generic target-unavailable message.

This writes the exact setting `face_sensor_policy=ir-only-experimental`. Missing
settings select dual; malformed or unreadable settings make face authentication
unavailable until repaired. IR-only opens only the configured, enrollment-bound IR
image endpoint and its exact optional metadata companion. It does not probe RGB or
fall back to RGB, and it adds no startup or background camera opens. The currently
supported scope requires the enrolled IR image node on an isolated USB IR
interface, or the exact four-node shared-interface layout (RGB image at index 0,
its same-name metadata at index 1, IR image at index 2, its same-name metadata at
index 3, as reported for the Logitech BRIO), plus compatible IR templates and
mandatory FLIR PAD. Any other shared-interface layout is refused. Startup measures the full 30-interval rate window
before spending up to ten additional dequeues on a slow-starting stream. The rate
floor and continuity checks still apply; this does not qualify the device or
guarantee that an attempt will finish within its service window.

This sensor policy is independent of sequential/concurrent `CaptureMode`, the PAM
`Method`, and privileged per-attempt consent. It changes none of those controls and
does not reset retry history. Password fallback remains available.

### 2. Enroll your face

```sh
irlume enroll
```

Look at the camera. It captures ten scans and saves a profile:

<!-- mirrors the enroll output in crates/irlume-cli/src/main.rs; keep in sync -->
```
[enroll] approve the system authentication dialog before capture; each additional scan request needs approval
[enroll] 'you': capturing a new face profile; stay in frame, look at the camera…
[enroll] if this camera pair has no measured capture mode yet, irlume measures it first (one time, up to a minute; the IR emitter fires)
[enroll] enrolled 'Face Profile 1' with 10 scans
[enroll] if face sign-in stops working, `irlume tui` shows why.
```

Options: `--name "Alex"` names the profile, `--scans K` sets the scan count,
`--reset` replaces existing profiles and the camera binding after a complete,
validated capture. Failed or cancelled captures keep the saved enrollment. The
template key and recovery setup are retained. If the key cannot be unsealed,
use `irlume recovery restore`; `--reset` no longer discards an unusable key.
Without recovery, deliberate removal of the old enrollment, sealed template
key and recovery envelope is required before a fresh enrollment.
Name a separate profile for a
*different person* you trust (up to three); for your own glasses/lighting
variants, add scans to your own profile instead. On a machine with a TPM, the
templates are now
**encrypted at rest** automatically.

Confirm the match:

```sh
irlume identify
# [identify] you (profile 'Face Profile 1', score 0.906) ✅
irlume profiles list
```

### 3. Wire the login screen

```sh
sudo irlume login enable --apply
```

This wires the **greeter and lock screen** for your login manager (GDM, SDDM,
Plasma, LightDM, greetd, COSMIC). Without `--apply` it's a dry run that prints
the plan and writes nothing.

<!-- mirrors the `login enable` plan output in crates/irlume-cli/src/pamwire.rs; keep in sync -->
```
  login manager: plasmalogin   ·   method: auto   ·   IR/Secure tier
  plan → face login: on   face lock: on   fingerprint keyring: off
  face trigger: on-demand; leave the password empty and press Enter to use your face
  ✓ /etc/pam.d/plasmalogin: materialized override from /usr/lib/pam.d/plasmalogin
  ✓ /etc/pam.d/kde: wired (backup /etc/pam.d/kde.pre-irlume)
[login] done. Password remains the fallback everywhere.
```

**How you log in:** on supported on-demand frontends, leave the password field
**empty and press Enter** to choose face. Unreleased COSMIC support instead shows
**Password or yes for face:** because COSMIC 1.8.0 ignores empty Enter. Type
`yes` for one attempt or enter your password. The
[named frontend checks](../research/2026-09-21-cosmic-frontend.md) cover initiation
and password fallback; genuine face-grant qualification remains pending.
Typed passwords use the password provider, whose
OS account policies still apply. Older or undetected GNOME and unknown greeters
can use face-first compatibility wiring, which starts when the account is
selected. `irlume login status` shows the wired mode and selection hint. See the
[desktop contract](DESKTOP-AUTH.md) for release and frontend limits.

### 4. Keyring unlock: recommended (IR camera + TPM)

This is what makes a face login open your GNOME Keyring / KWallet with no
separate prompt, the Windows-Hello-style experience. Skip it and face login
still works, but your wallet stays locked and prompts you for its password after
every login, which is half the point.

```sh
irlume keyring arm
```

It prompts for your **login password** (twice in a terminal). irlumed checks
it against the account's login hash before arming where it can read one. It
cannot for LDAP or SSSD accounts, or under the AppArmor profile that the
Debian, Ubuntu, Mint and Arch packages install (Arch loads it only when
AppArmor is on), which keeps it out of `/etc/shadow`. Depending on the
backend, the TPM seals the login password, the KDE wallet key, or a random
GNOME keyring token. `irlume keyring status` reports which kind is armed. No
sealed secret is stored in plaintext. The TPM seal binds the boot chain, not
the root filesystem: where `/var/lib/irlume` is not on full-disk encryption
unlocked by a passphrase or PIN, an installed system changed offline can
unseal the secret on this machine, and under a policy that does not cover the
boot loader (PCR 4), such as the literal PCR 7 policy (Tier 3), so can another
operating system signed with the same keys. A pcrlock policy (Tier 2) that
covers PCR 4 is worth having in addition to encryption, not instead of it.
`keyring arm` and `irlume doctor` (check `sealed-storage`) say when this
applies ([SECURITY_AT_REST.md](../security/SECURITY_AT_REST.md), layer 3).

Where oo7 keeps the login keyring (Fedora 45 GNOME, whose login screen hands
the password to `oo7-daemon` through `pam_oo7`), the arm seals the login
password: oo7 opens the keyring with it and cannot open one keyed to a token.
irlumed looks in the default keyring directory, `~/.local/share/keyrings/`,
for oo7's `v1/` directory or the `login.keyring.migrated` stamp oo7 leaves
beside a gnome-keyring file it has copied. `keyring arm`, `reseal`, `setup`
and the TUI, run in your own session and not under `sudo`, also ask which
program provides the Secret Service.

GNOME token arming rekeys the login keyring: your password alone no longer
opens it directly. Token disarm is currently unavailable, so `irlume keyring
forget` cannot rekey it back; keep the token envelope and the integration that
delivers the token, since deleting the token envelope can strand that keyring.
The envelope also keeps the token wrapped under a password, which recovers the
token after a firmware or Secure Boot change. That is the password you armed
with, or the one you last typed at a login screen wired with irlume's re-seal.
So a token arm needs no re-arm after a password change or a firmware update:
the next login where you type your password at such a screen moves the wrap to
it and re-binds the seal.

That login repairs one change at a time. After a password change it opens the
seal and moves the wrap to the new password; after a firmware or Secure Boot
change the typed password opens the wrap and the seal is bound again. If both
have changed since the last such login, neither half opens: irlume leaves the
envelope as it is and cannot deliver the token, so the login keyring stays
locked. There are two ways out: boot in the earlier firmware and Secure Boot
state, where that is still possible, or set the login password back to the
earlier one. Then type the password at such a login screen. After either
change, log in that way before making the other.

At each login, irlume's session line hands the token to `irlume-gkr-unlock`,
which gives it to gnome-keyring over gnome-keyring's control socket once
gnome-keyring can take it. Where `pam_gnome_keyring` starts gnome-keyring with
`--login` and no socket unit exists (Fedora 43 and 44), gnome-keyring accepts
nothing until the session's first Secret Service client initializes it, about
2 s after the desktop starts. So the helper leaves a small waiter behind and
the login does not wait for it. The waiter sends the token when gnome-keyring
claims `org.gnome.keyring` on your session bus, which is before an
application's unlock prompt can appear, and gives up after 120 s. Where
gnome-keyring runs from a socket unit (Debian, Ubuntu, Arch), the token goes
as soon as something in the login starts gnome-keyring, normally
`pam_gnome_keyring` or the desktop's first Secret Service client; the waiter
never starts it itself. The outcome is in the journal under the helper's own
name (`irlume logs` shows only the lines that mention irlume):

```sh
journalctl -b -t irlume-gkr-unlock
```

`credential delivered N ms after the session line` is the normal line. With a
token armed, gnome-keyring also logs `failed to unlock login keyring on
startup` after a typed-password login: it tries the typed password first, which
does not open a keyring keyed to the token. That line is expected, and the
token's success clears it.
[DEBUGGING.md](DEBUGGING.md) lists every line the waiter writes.

Where the login screen starts gnome-keyring (`pam_gnome_keyring.so auto_start`
with no socket unit, as on Fedora 43 and 44), the daemon refuses every request
until the session's first keyring client initializes it. A GNOME session does
that within seconds of login; a Plasma session does not. So where the login
screen started gnome-keyring and nothing in the session initialized it, such as
a Plasma session on an account whose only keyring is GNOME's,
`irlume keyring arm`, `irlume setup` and the TUI refuse a token before anything
is sealed: they say this is not a GNOME session and change nothing. Arm from a
GNOME session.

The token reaches the keyring only through irlume's session line in the login
screen's PAM stack, so the same three also refuse a token, before anything is
sealed, where no login would deliver it: the active login screen's stack has
no irlume session line, irlume does not wire that login screen, or the login
manager logs the account in automatically (irlume reads the GDM, SDDM, Plasma
Login, LightDM, greetd, COSMIC and ly settings for this). An automatic login asks
for nothing, so irlume releases no token there. `irlume setup` arms before its
wiring step, so on a GNOME machine not wired yet it reports this; run
`sudo irlume login enable --apply`, then `irlume keyring arm`.

For a login password or a KDE wallet key, `irlume keyring forget` works in
such a session too. On a GNOME keyring token it is refused, with or without
`--force`, and nothing is changed: token disarm is currently unavailable, and
the envelope is kept.

`irlume keyring arm` picks the kind again each time, but it does not replace
an armed token with a login-password or KDE wallet-key arm, which it picks
where oo7 keeps the keyring, when a KDE wallet sits beside the GNOME keyring or
when irlumed cannot see the keyring. Token disarm is currently unavailable, so
`irlume keyring forget` cannot remove the token first: it is kept. Nor does
it arm over a sealed secret irlumed cannot read, such as one a newer irlume
wrote: the file under `/var/lib/irlume/keyring` stays as it is, and that newer
version can still read it. Both refusals apply to every caller and change
nothing.

Where irlumed cannot check passwords, `irlume keyring arm` does not re-arm over
a token that is already armed, whoever runs it, and changes nothing. Token
disarm is currently unavailable, so `irlume keyring forget` cannot remove the
token to re-arm over it: the existing token is kept. Its password copy still
follows the password you last typed at a login screen wired with irlume's
re-seal, so such a login remains the way to move that wrap after a password or
firmware change, one change at a time as described above. A token arm whose
keyring re-key did not complete cannot be finished there either: the keyring
stays keyed to your password, and a face or fingerprint login leaves it locked.

With a token armed on Fedora 43 or 44, retain the sealed token and postpone
upgrading to Fedora 45: on Fedora 45 the login screen unlocks the login keyring
through oo7, which migrates it with the login password, so a token-keyed
keyring does not carry over. GNOME token disarm is currently unavailable;
neither `irlume keyring forget` nor `--force` removes the token, and the
envelope must not be deleted or replaced with a login-password arm; a supported
migration path is required before proceeding. `irlume doctor`,
`irlume keyring status` and `irlume keyring arm`
give this guidance on Fedora 43 and 44.

Password-backed and KDE-key arms should be checked and re-armed after a
password change if needed. PAM also has a best-effort reseal path after
password authentication; a failed reseal does not fail the login. Fingerprint
login gets its secret on irlume's `reseal` session line, routed by kind
([ADR-0003](../architecture/adr/0003-fingerprint-keyring-unlock.md)).

For KDE, the CLI or PAM session asks the packaged `irlume-kwallet-init` helper
to read the fixed-size wallet salt after permanently entering the target account.
The daemon receives those bytes and performs the existing key derivation; it
does not open the user's wallet path as root or fall back to doing so. The KDF,
sealed-envelope format, and wallet files are unchanged, so this needs no wallet
migration. A failed best-effort reseal after an already valid password login
does not fail that login.

#### KDE Plasma: what has to be in place for KWallet

For a login-password arm on Plasma, `plasmalogin` runs irlume's `unseal` line,
which sets the released password as `PAM_AUTHTOK`; `pam_kwallet5.so`'s **auth** line reads that
token and stashes the derived key; its **session** line starts the wallet daemon
(`ksecretd` on Plasma 6, `kwalletd6`/`kwalletd5` before it) and hands the key
over. Both halves are required: kwallet-pam stashes with `pam_set_data` during
auth and only acts on it in `pam_sm_open_session`. irlume owns only the first
step. A `KdeWalletKey` arm instead sends the derived key to the packaged wallet
session helper; that key must never be used as `PAM_AUTHTOK`. For the
login-password path, two things must be true of the rest:

- **kwallet-pam is installed**: the module is `pam_kwallet5.so`, still that name
  under Plasma 6 (upstream's CMake sets `library_name "pam_kwallet5"` on the KF6
  branch). Fedora additionally lists a legacy `pam_kwallet.so`.
- **Its auth line sits BELOW irlume's**, with a session line for the *same*
  module. Above ours it runs before the token exists, and kwallet-pam then
  prompts for the password itself, which is exactly the "it asked me anyway"
  symptom.

`auto_start` on those lines is a *gnome-keyring* option; kwallet-pam parses only
`kdehome=`, `kwalletd=`, `socketPath=` and `force_run`, and ignores the rest. Its
session half also stands down outside a graphical session unless `force_run` is
given, which is why the greeter is the right place for this and a TTY login is
not.

`irlume login status` (and `login enable --apply`) checks both halves, paired per
module, and warns, so a wallet that still prompts after a face login names its
own cause instead of looking like a face-login failure:

```
  ⚠ /etc/pam.d/plasmalogin: face login releases your login password, but no keyring module
     reads it afterwards, so KWallet/the login keyring will still prompt.
```

Fedora, Arch and Debian all ship a `plasmalogin` with both halves present, so the
check stays quiet there. **openSUSE's upstream file carries no keyring module at
all**, so face login on stock openSUSE releases a password nothing reads; the
warning above is the expected output until `pam_kwallet5.so` is added to that
stack. Adding it needs both lines, for example:

```
-auth    optional    pam_kwallet5.so
-session optional    pam_kwallet5.so
```

placed after the `auth substack common-auth` line and in the session phase
respectively. (openSUSE's greeter is otherwise wired correctly: irlume anchors
its face line on that `common-auth` substack, leaving `pam_nologin.so` ahead of
it.)

One more requirement is outside PAM: the wallet must accept the credential
derived from your login password. A login-password arm seals that password;
a KDE-key arm derives the wallet key from it and the wallet salt. A wallet
using a different password cannot be opened on these paths. Align the passwords
under *System Settings → KDE Wallet* before arming.

**Fingerprint on KDE.** Plasma's login greeter runs ONE PAM stack for user
authentication: plasma-login-manager's PAM backend selects only `plasmalogin`
(plus `plasmalogin-greeter` for the greeter user and `plasmalogin-autologin`);
it has no separate fingerprint service, unlike kscreenlocker, which drives the
*lock screen* through the `kde` / `kde-fingerprint` / `kde-smartcard` triple.
So a fingerprint login at the KDE greeter happens when your distro's shared
stack carries `pam_fprintd.so` (that is what `irlume fingerprint enable` wires,
via authselect on Fedora or pam-auth-update on Debian), inside the same
`plasmalogin` transaction. A fingerprint provides no password, and irlume's
`keyring` line, wired into the greeter whenever a reader is present, only
marks the post-auth landing and requests nothing. The TPM-sealed secret is
released on irlume's `session optional pam_irlume.so reseal` line, which PAM
runs only after authentication and account management succeeded. A KDE-key
arm's wallet key goes to `irlume-kwallet-init`, which starts the wallet with
it: a cold-boot fingerprint login unlocks KWallet with no prompt, same as
face. A login-password arm's password goes to the GNOME keyring's control
socket instead, so it does not open KWallet on a fingerprint login. The lock
screen needs none of this: a warm unlock meets a wallet the login already
opened, and a screen unlock opens no session, so no `reseal` session line
runs there and a fingerprint at the lock screen never re-opens a wallet or
keyring you locked by hand.

#### GNOME: what has to be in place for the login keyring

For a login-password arm, `gdm-password` runs irlume's `unseal` line, which
sets `PAM_AUTHTOK`; `pam_gnome_keyring.so`'s **auth** line reads it and stashes it
under `gkr_system_authtok`; its **session** line unlocks the keyring and starts
the daemon. Both halves are required, for the same reason as KWallet:
`pam_sm_authenticate` only stashes, and `pam_sm_open_session` is what acts.
For a GNOME-token arm, Irlume's token-aware handoff supplies the random keyring
credential instead; the account password is not that keyring's direct key.
Inspect both the armed kind and `irlume login status` when diagnosing a wallet
that remains locked after a successful login.

Two differences from KDE are worth knowing:

- **`auto_start` is real here.** gnome-keyring parses it (`ARG_AUTO_START`) and
  needs it on the session line to start the daemon, the opposite of kwallet,
  which ignores the option entirely. Upstream GDM already ships
  `session optional pam_gnome_keyring.so auto_start`.
- **Failure is silent.** With no `PAM_AUTHTOK`, gnome-keyring's auth phase logs
  "no password is available for user" and returns success without prompting.
  kwallet prompts; gnome-keyring does not. So a mis-ordered line costs you
  nothing visible at the login screen; the keyring simply stays locked, and you
  only find out when an application asks for a secret. That is exactly the case
  `irlume login status` now names.
- **`only_if=` can switch it off per service.** A line such as
  `-auth optional pam_gnome_keyring.so only_if=gdm,gdm-password` does nothing at
  all on any other service; on `gdm-fingerprint`, for instance, it returns
  success without reading the token. irlume evaluates that list per service, so
  a line gated off for the stack being checked is not counted as unlocking
  anything. `pam_kwallet5.so` has no such option.

GDM's upstream `gdm-password.pam` ships both halves on every OS variant it
provides (Red Hat, Arch, LFS, Exherbo), so the check stays quiet on a stock
GNOME system. From GDM 51 the Red Hat variant (Fedora 45) also lists
`pam_oo7.so`, with the same two halves: its auth line reads `PAM_AUTHTOK`
and its session line hands the password to `oo7-daemon`. The check counts
either module's pair.

**Fingerprint on GNOME.** GDM's `gdm-fingerprint.pam` names neither
`pam_fprintd.so` (it delegates to `auth substack fingerprint-auth`) nor any
keyring module. So the [ADR-0003](../architecture/adr/0003-fingerprint-keyring-unlock.md)
fingerprint keyring unlock needs both an anchor that recognizes the substack and
a keyring daemon to take the released secret. `login enable` supplies both:

```
auth        substack      fingerprint-auth
auth       optional       pam_irlume.so keyring          ← landing marker, requests nothing
-auth      optional       pam_gnome_keyring.so
...
-session   optional       pam_gnome_keyring.so auto_start  ← starts the daemon
session    optional       pam_irlume.so reseal           ← releases the sealed secret to it
```

The two `pam_gnome_keyring.so` lines are added **only** when the stack has no
keyring module of its own, and are tagged so `login disable` removes exactly
those and never a line your distro shipped. The leading `-` is PAM's "do not
complain if the module is missing", so a machine without gnome-keyring installed
is unaffected.

### 5. Recovery passphrase: recommended

Set this. It's your backstop: without it, a TPM clear or a routine
firmware/dbx/Secure-Boot update can invalidate the TPM-sealed key and force you
to **re-enroll from scratch**. With it, you restore in seconds. That's why
`irlume status` flags `recovery pass: not set ⚠` until you do.

```sh
irlume recovery setup
```

It prompts for a passphrase separate from your login password, at least 12
characters long; irlumed refuses a shorter one from any client, the TUI
included. Store it somewhere safe (like a disk-encryption recovery key).

If your templates are still plaintext (enrolled by a release that predates
encryption), the setup first re-saves them under a new TPM-sealed key and
then wraps that key. An explicit `IRLUME_TCTI` transport counts as a TPM
even without a device node; when that transport cannot be reached, the setup
fails with the TPM error and leaves the templates as they were. When irlume
finds neither a TPM device nor an explicit transport, templates stay
plaintext and no key is sealed, so there is nothing to wrap: the setup says
so, and `irlume status` shows
`plaintext ⚠ (irlume finds no TPM on this host to seal them)`.

---

## face-sudo (optional)

`login enable` and the TUI's `[w]` deliberately wire only the greeter and lock
screen. Granting **root by face** is its own decision, so `sudo` is
separate:

```sh
sudo irlume login enable --with-sudo --apply
```

The password still works for `sudo` too; face is `sufficient`, not required.
irlume's line goes just above the password step (the `@include common-auth`,
`auth include system-auth` or `pam_unix.so` line), so a gate you put above
that step, such as a `requisite` group check, still runs first; only a numeric
jump that would otherwise count irlume's line keeps it higher. `--with-polkit`
places its line the same way. Test it in a fresh terminal with `sudo -k` (clear the cached credential) then
`sudo true`. PAM shows `Type yes to use face authentication` above the normal
hidden field. Type `yes` for one face attempt, or type the ordinary password
once for the password/fingerprint path. Empty Enter never starts the camera and
falls through to the password provider. Face is offered only when the command
runs in a local login session, or in a desktop terminal while your graphical
session at the machine is local; from an SSH session, a cron job or a system
service, `sudo`, `su` and `doas` go straight to the password (see
[remote sessions](../security/THREAT_MODEL.md#remote-sessions)).

This confirmation is on by default and stays that way unless the machine's
owner turns it off. `privileged_face_consent=0` in `/etc/irlume/settings.conf`
(or `IRLUME_PRIVILEGED_FACE_CONSENT=0`) is the owner's waiver of that keyword:
the scan starts when the privileged PAM prompt appears, with no per-attempt
word. Do it only if you accept what follows: every
`sudo` opens the camera, including one typed by someone else at your machine
and one run from a script. Passive PAD still applies, and the password still
works.

### Privileged face and PAD evidence collection

An ordinary face attempt scores one RGB frame, so it casts one of the five ViT
votes the RGB PAD decision needs. Filling that ring takes five attempts of the
observed cost, and each attempt opens the cameras and establishes their stream
rates again (about 4 s on a NexiGo N930W). The privileged default is 10
seconds, so on most USB pairs the request settles as `collecting RGB PAD
evidence` with no score (the attempt record files it as `liveness-refused`).
The greeter and lock screen never pay that arithmetic: they gather the whole
vote window inside one transaction, at one attempt's cost, through grouped
collection on a pair `camera-tune` or `irlume camera-mode` reports as
`measured_sequential`, or managed concurrent collection (ADR-0020) on one it
reports as `qualified_concurrent`.

`sudo`, `su`, `doas` and polkit use the same collections by default
(`privileged_grouped_pad_evidence`, on since 0.15). Eligible privileged
dual-camera requests may reserve the login grace window using a metadata-only
hint from the pair's validated stored qualification record. No camera is
opened for that hint. Opt-out, experimental IR-only, missing-model,
forced-schedule and explicit-window cases skip it; missing, mismatched,
inconclusive or invalid records keep the short default. The window starts
before configuration/hint reads, and an explicit `IRLUME_GRACE_MS` still decides
the budget on its own. The hint is not capture qualification: a changed live
stream contract or later runtime demotion can still prevent either collection
while that request retains its already chosen deadline.
Evidence requirements do not move: the full vote window still has to close
before a grant, and every PAD and liveness threshold is unchanged. Two costs are
real. A privileged authentication takes as long as that collection (measured at
6.4 to 7.3 s on sequential pairs, including a Logitech BRIO, and 6.7 to 8.1 s
for the concurrent NexiGo N930W at the lock screen), and a *refused* attempt
holds the camera for the login window rather than the short one before the
password prompt appears. Credential release is not widened: a sealed secret
still requires a recognized local login or lock service.

To keep privileged prompts on the short window, where such a pair casts one
vote per attempt and seldom finishes, set `privileged_grouped_pad_evidence=0`
in `/etc/irlume/settings.conf` (or `IRLUME_PRIVILEGED_GROUPED_PAD=0`). A value
that is not `1`, `true`, `yes` or `on`, and a settings file the daemon cannot
read, read as off too.

### Choosing privileged face confirmation

Use the same control from the CLI or **TUI Settings > Privileged consent [p]**:

```sh
irlume auth consent status
sudo irlume auth consent hands-free --yes  # opt in for configured privileged prompts
sudo irlume auth consent required         # restore the default confirmation
```

The TUI explains the scope before enabling hands-free mode. This is a
machine-wide administrator setting, not a face-profile preference. It affects
already-configured privileged services, including sudo and polkit; it does not
wire those services or enable automatic desktop login/lock-screen scanning.
An app, script or another person can raise a prompt while you are in view.
Recognizing your face does not establish that you intended that approval.
Face matching, passive PAD and password fallback remain unchanged.

The commands preserve unrelated settings and apply to subsequent attempts;
no daemon restart is needed. Status reports the policy visible to this
process, or an unknown state when it cannot read the file. An environment
override is shown explicitly and prevents editing through these controls.
PAM and the daemon may have different environments; a service-level
`IRLUME_PRIVILEGED_FACE_CONSENT` override still takes precedence there.

Only `0`, `false`, `no` or `off` (case-insensitive, whitespace trimmed)
waive confirmation. Missing, empty, unreadable or unrecognized values retain
confirmation. Correct malformed legacy values explicitly instead of relying
on them to enable hands-free mode.

## App prompts via polkit (optional)

Desktop apps ask polkit to verify you; Bitwarden's biometric unlock and
`pkexec` are polkit prompts. Opt in with:

```sh
sudo irlume login enable --with-polkit --apply
```

The daemon treats polkit as verify-only (it never releases the TPM-sealed
credential to it). PAM shows `Type yes to use face authentication` above the
normal hidden field, unless `privileged_face_consent=0` waives it as described
above. Type `yes` for one face attempt, or type the ordinary
password once for the password/fingerprint path. With the default confirmation enabled, empty Enter and cancellation
never open the camera. Automatic passive PAD remains mandatory and separate.
Full walkthrough, Bitwarden setup, and the security stance:
[APP-INTEGRATION.md](APP-INTEGRATION.md).

## Fingerprint companion (optional)

On a laptop with a fingerprint reader, add it as a second factor:

```sh
irlume fingerprint status
irlume fingerprint add           # enroll a finger via fprintd
sudo irlume fingerprint enable   # unlock with face OR fingerprint (keeps face on)
# add --fingerprint-only to replace face with fingerprint instead
```

## IR emitter (rarely needed)

Most Hello cameras need nothing here: irlume applies the control for modules it
has been validated against, and re-applies it on every capture.

If IR frames stay dark and you believe your camera has an emitter irlume is not
driving:

```sh
sudo irlume ir-setup --dry-run   # lists the camera's extension units, writes nothing
sudo irlume ir-setup
```

`ir-setup` writes to your camera. It only ever addresses Microsoft's documented
camera-control extension unit, and only selectors that unit advertises in its USB
descriptor. The value it writes comes from the camera: for the IR Torch control it is that
control's own default, and for the Face Authentication control it is built from
the modes the camera says each of its interfaces supports, because the default
there is "ordinary capture" and would not light anything. If the control does not
help, the value read from it beforehand is written back to undo the change.

A change is only accepted if the picture brightens when the control is set and
dims again when it is put back, so a passing cloud or someone moving is not
mistaken for a working illuminator. Setup stops as soon as the camera fails to
answer a request or to deliver a frame; it does not retry and does not move on
to another control.

What `ir-setup` finds is recorded as which control worked, never as a payload,
so later captures rebuild the value from the camera rather than replaying bytes
from a file.

Before 0.7.1 it did something quite different: it wrote invented payloads to
every extension unit and selector until the picture brightened, and it ran
automatically at daemon start and during enrollment. That permanently destroyed a
reporter's camera ([#159]). It is now only ever run when you ask for it.

To see exactly what irlume sends to the camera, set `IRLUME_LOG_EMITTER_WRITES=1`
and it prints each emitter write before making it and whether the camera
accepted it, and each read with the bytes the camera returned, each naming the
camera node, interleaved with the undo record's own events so the order is
visible.

Setup writes that undo record before it touches the control and removes it only
once the control reads back holding its original value again, so a crash, a kill
or a power loss part-way through leaves the original bytes on disk. The next
capture on that camera puts them back; `irlume doctor` reports anything still
outstanding, which is how you find it on a machine running
`IRLUME_IR_EMITTER=off`.

If your camera's vendor documents a control that irlume cannot discover, set it
yourself:

```sh
IRLUME_IR_EMITTER=unit:selector:b,b,b
```

These bytes go to your camera's firmware. Use a value the vendor documents; do
not try numbers to see what happens, which is what destroyed the camera in
[#159].

A value that is set but is not `unit:selector:bytes` drives nothing and says so.
It does not fall back to the camera's own control: setting the variable is
consent to the control named in it, so a typo refuses rather than writing
something you did not ask for. Unset it to go back to the built-in behaviour.

The unit may be a vendor's rather than Microsoft's, since this exists for
cameras with no Microsoft unit at all. Before writing anything, irlume checks
the camera's USB descriptor publishes that unit and advertises that selector,
that `GET_INFO` says the control accepts a write, that the payload is the length
`GET_LEN` states, and that `GET_CUR` answers. If any of those fails it refuses
and prints which one. The value is applied at most once per camera per run of
the process: before 0.7.2 it was re-sent every eighth frame of every capture,
with none of these checks ([#179]).

[#159]: https://github.com/archledger/irlume/issues/159
[#179]: https://github.com/archledger/irlume/issues/179

## Anti-spoofing (PAD) models: shipped default-on

Irlume ships two presentation-attack detection (PAD) models, ViT for RGB and
FLIR for infrared (IR). Both are enabled by default. A face grant requires
usable PAD evidence for the route taken:

| Face authentication route | Required PAD evidence |
|---|---|
| Paired RGB+IR with a visible RGB face | ViT RGB and FLIR IR, even if the identity match uses IR |
| RGB-only convenience (screen unlock only) | ViT RGB |
| Automatic dark authentication (paired capture, no RGB face in a dark scene) | FLIR IR |
| [Experimental IR-only sensor policy](#optional-experimental-ir-only-policy) (explicit opt-in, no RGB capture) | FLIR IR |

`loaded` in the daemon health check means the model is available, not that
it evaluated this attempt or produced the required evidence. A completed PAD
evaluation can veto an otherwise live result, but cannot authorize a face
grant. The other liveness, identity, and authorization checks still apply.

At startup the daemon checks enabled models that are present against
`models/SHA256SUMS`. Unknown weights warn by default and are rejected in
strict mode. See [ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md#amendment-2026-11-17-startup-checks-and-required-pad).

The diagnostic switches are `IRLUME_PAD_IR=0` (`pad_ir=0` in `settings.conf`)
and `IRLUME_PAD_VIT=0` (`pad_vit=0`). Restart `irlumed` after changing them.
Disabling a cue does not waive its requirement. If a required model is
disabled, missing, fails to load, or fails to produce usable evidence for
the attempt, that route cannot grant face authentication. The failure is
not itself a spoof verdict. The daemon stays available for diagnostics
and repair, and the password remains the fallback on supported PAM stacks
with a password provider. See
[ADR-0019](../architecture/adr/0019-fail-closed-pad-availability.md#decision).

Third-party / bring-your-own model support was removed (ADR-0015): irlume
ships and supports exactly the models-v1 set it was validated with, and there
is no external recognizer path. The historical measurements behind that
decision live in [docs/pad-results/](../pad-results/) and
[docs/recognition-results/](../recognition-results/).

## Configuration reference

Nothing here is required for a normal install; the TUI and the setup flow
write these files for you. They exist so a headless or scripted setup can do
the same thing, and so you know what state irlume keeps where.

### Files

Configuration files are root-owned. The `key=value` files allow `#` comments.
Secrets never live in them; sealed envelopes are stored separately (see
[SECURITY_AT_REST.md](../security/SECURITY_AT_REST.md)).

| File | Holds | Written by |
|---|---|---|
| `/etc/irlume/settings.conf` | `face_sensor_policy=ir-only-experimental` is the explicit experimental IR-only opt-in; absence selects dual, while malformed or unreadable policy fails closed. `privileged_face_consent=0` is the machine owner's waiver of the literal `yes` on privileged services, so the scan starts when the privileged PAM prompt appears, with no per-attempt word (default on: the confirmation is required, and an unreadable settings file keeps it). `privileged_grouped_pad_evidence` lets privileged services (`sudo`/`su`/`doas` and polkit) use the bounded PAD collections the greeter and lock screen already use (grouped on a measured sequential pair, managed concurrent on a qualified concurrent one), with the login grace window those collections require (default on since 0.15; `0` turns it off, and a value that is not an on spelling or an unreadable file reads as off; it widens which services may collect the evidence, never how much evidence a grant needs; the longer budget applies only to requests that can use that collection, an explicit `IRLUME_GRACE_MS` still wins, and credential release is unchanged). `split_camera_pairs=experimental` is the machine owner's experimental split camera pair opt-in, read once when irlumed starts (`sudo irlume split experimental on --yes`; absent or `off` keeps split pairs disabled, and any other value, a malformed line or an unreadable file keeps them disabled with a startup warning). `allow_external_split_cameras=1` lets a split pair use cameras that are not `removable: fixed` (default off: split pairs are built in, as in a Windows Hello sensor group; a value that is not one well-formed on spelling keeps the built-in rule). `enforce_biopolicy=1` opts into operation-class gating; `forbid_external_cameras=1` restricts face authentication to cameras the kernel reports as `removable: fixed` (internal only; `removable: unknown` fails closed to the password, mirroring Windows ShouldForbidExternalCameras post-CVE-2021-34466); the legacy `third_party_pad` / `third_party_recognizer` keys are ignored with a startup notice (the third-party lane was removed, ADR-0015). Head-gesture settings are retired and ignored; see [migration notes](../architecture/HEAD-GESTURE-REMOVAL.md) | `sudo irlume auth sensor ...` for the sensor policy; `sudo irlume split experimental ...` for split camera pairs; TUI Settings for the other listed settings |
| `/etc/irlume/cameras.conf` | the pinned camera pair: `rgb=` / `ir=` device nodes, and `rgb_id=` / `ir_id=` USB identities (`vid:pid[:serial]`) that find the pair again when the nodes are renumbered. Legacy `capture_mode.*` lines are kept and no longer read. Split-selection keys (ADR-0032 §4.1): `split_generation=` and `split_digest=` come together and name the authorization generation in use (`sha256:` plus 64 lowercase hex digits over that file), and `split_pair=` is optional beside them and carries the selected pair's canonical key text. At start `irlumed` logs a warning for a camera key set on more than one line or holding a line break or control character, a line without `=`, an unrecognized key, or a file it cannot read | TUI camera picker, or `sudo irlume set-cameras <rgb> <ir>`; split keys via `sudo irlume split add` / `split remove` / `split select` |
| `/etc/irlume/inference-backend-v1.json` | Machine-wide inference backend and generation. Absence selects Hybrid. Do not edit it by hand (ADR-0043 §1, §7) | `sudo irlume auth backend set litert --yes` writes it; `sudo irlume auth backend set hybrid --yes` removes it |
| `/etc/irlume/inference-backend-writer.lock`, `/etc/irlume/inference-backend-engine.lock` | Root-only (0600) locks for backend changes and engine lifetime. Do not remove a held lock (ADR-0043 §3) | Created by the administrator command and the daemon on first use |
| `/etc/irlume/split-pairs/` | root-only (0700) immutable split-authorization generations (`<N>.conf`, 0600) named by `cameras.conf`'s `split_generation`; written and pruned only under the `cameras.conf` writer lock (ADR-0032 §4.1) | `sudo irlume split add` / `split remove` / `split select` (machine-oriented argument shapes; a TUI comes later) |
| `/etc/irlume/method` | one line: the active auth method (`auto`, `face`, `fingerprint`, or `both` = face OR fingerprint) | `irlume fingerprint enable/disable` |
| `/var/lib/irlume/ir_emitter.conf` | the UVC extension-unit control that lights the emitter | `irlume ir-setup` |
| `/var/lib/irlume/ir-emitter-journal/` | one record per camera, holding the bytes a control held before `ir-setup` changed it. Written before the change and removed once the control reads back as restored, so a crash, a kill or a power loss mid-setup leaves something that can undo it. Root-only | `irlume ir-setup`, cleared by it or by the next capture |

Writes to `settings.conf` and `cameras.conf` refuse to replace a file that
exists but cannot be read, since its other lines would be lost, and refuse a
key or value that contains a line break or a control character or is too long
(1024 bytes for a key, 4096 for a value). The file is left as it was and the
command names the cause.

During the one-release migration window, a stored legacy eyes-open policy also
fails closed. Clear it with `irlume profiles eyes-open off`; no current setup
path enables it.

Camera selection precedence under the default dual sensor policy: the
`IRLUME_RGB_DEVICE`+`IRLUME_IR_DEVICE` env pair (both set), then the pair
saved in `cameras.conf` (found again by its USB identity when the nodes are
renumbered), then auto-detection. There is no node-number default: when no
pair is found, the RGB-only convenience tier uses the first RGB camera
discovered.

### Daemon environment variables

Set these on the service, not in a shell (`sudo systemctl edit irlumed`, then
`Environment=` lines in the drop-in).

| Variable | Effect | Default |
|---|---|---|
| `IRLUME_MODELS_STRICT` | refuse to start when a core model file is missing or fails the checksum manifest; a rejected PAD model keeps the daemon available but makes affected face paths password-only | warn and continue |
| `IRLUME_PRIVILEGED_FACE_CONSENT` | same switch as `privileged_face_consent` in `settings.conf`; the env var wins. `0` waives the literal `yes` on privileged services | on |
| `IRLUME_ENFORCE_BIOPOLICY` | same switch as `enforce_biopolicy` in `settings.conf`; the env var wins | off |
| `IRLUME_FORBID_EXTERNAL_CAMERAS` | same switch as `forbid_external_cameras` in `settings.conf`; the env var wins | off |
| `IRLUME_DET_MODEL` / `IRLUME_MODEL` / `IRLUME_MESH_MODEL` / `IRLUME_BLAZE_MODEL` | paths to the detector / recognizer / FaceMesh / BlazeFace weights | `/etc/irlume/*.onnx` (packaged units set `/usr/share/irlume/models/…`) |
| `IRLUME_VIT_PAD_MODEL` / `IRLUME_PAD_IR_MODEL` | paths to the shipped PAD weights (ViT RGB / FLIR IR) | `/etc/irlume/liveness_vit.onnx`, `/etc/irlume/flir.onnx` (packaged units set `/usr/share/irlume/models/…`) |
| `IRLUME_IR_ADAPTER` | path to an optional IR-adapter model (none ships; see ADR-0004) | `/etc/irlume/ir_adapter.onnx` |
| `IRLUME_RGB_DEVICE` / `IRLUME_IR_DEVICE` | camera-pair override; both must be set | auto |
| `IRLUME_IR_EMITTER` | emitter control override: `off`, or `unit:selector:b,b,..` (decimal or `0x` hex bytes); writes to camera firmware, checked against the descriptor first, applied once per camera per process; bypasses `ir_emitter.conf` | conf, else known-module table |
| `IRLUME_IR_EMITTER_CONF` | alternate path for `ir_emitter.conf` | `/var/lib/irlume/ir_emitter.conf` |
| `IRLUME_RGB_MOIRE_MAX` | per-camera ceiling for the screen-replay moiré cue | 28 |
| `IRLUME_RGB_FIXED_FRAMERATE` | `0` leaves `V4L2_CID_EXPOSURE_AUTO_PRIORITY` untouched instead of temporarily disabling dynamic frame-rate drop during RGB capture (set on `irlumed.service` if a very dim RGB-only setup prefers longer exposures over full frame rate) | on |
| `IRLUME_IR_AMBIENT_SUBTRACT` | `1` enables experimental lit-minus-ambient IR subtraction; changes the IR frames the matcher sees, so re-enroll after toggling (see [ARCHITECTURE.md](../architecture/ARCHITECTURE.md)) | off |
| `IRLUME_TCTI` | TPM transport; set to pin one (no fallback), e.g. `device:/dev/tpmrm0` to force the kernel resource manager. Template keys seal and load through it too, with or without a TPM device node, and irlumed journals at start that the transport is configured. With no device node, `irlume doctor`'s TPM check passes when irlumed reports that it read the TPM through the transport (run as root), fails with irlumed's reason when it could not, and is unknown for a caller that cannot ask. When the transport cannot be opened, an enrollment write fails with an error that names `IRLUME_TCTI` (never its value) instead of writing templates as plaintext | `device:/dev/tpm0`, falling back to `device:/dev/tpmrm0` when the raw device cannot be opened (ADR-0026) |
| `IRLUME_PCRS` | comma-separated PCR list the sealed secret binds to (a literal seal; without a pcrlock policy covering one of PCRs 0 to 7, a list with none of them leaves a signed Tier 1 envelope as it is) | `7` |
| `IRLUME_SRK_HANDLE` | persistent SRK handle (hex), if the default collides with another TPM user. irlume's DA-exempt storage key (ADR-0034 §3) goes to the handle after it, or the one before for `0x817fffff`; a value that does not parse, or is outside `0x81000000` to `0x817fffff`, keeps that key from being persisted. Once no envelope has been under the original key since a start in an earlier boot, irlumed's start evicts it from this handle when a fresh derivation proves it irlume's (ADR-0034, Phase 3 amendment) | `0x81010002` |
| `IRLUME_METHOD_CONF` | alternate path for the method file | `/etc/irlume/method` |

Liveness-cue tuning knobs and IR capture debug settings are in
[DEBUGGING.md](DEBUGGING.md); development sandbox overrides (state/config/socket
paths) are in [DEVELOPMENT.md](../architecture/DEVELOPMENT.md).

---

## Verify

```sh
irlume status
```

A fully set-up secure-tier machine reads:

```
irlume status for 'you'
  face sensors  : daemon observed: dual (default)
  daemon        : running ✅
  auth method   : Auto
  enrollment    : 1 profile(s), 10 scan(s) ✅
                  - Face Profile 1 (10 scan(s))
  keyring unlock: armed ✅
  templates     : encrypted at rest ✅
  recovery pass : set ✅
  preferences   : daemon observed
  hands-free    : ON
  biopolicy     : off (default)
  external cams : allowed (default)
  cameras       : rgb=/dev/video0 ir=/dev/video2
  fingerprint   : none
```

Then lock your screen and look at the camera. For a wired fresh `sudo`, type
`yes` at irlume's hidden confirmation before looking at the camera. Want to
check the anti-spoofing and other claims for yourself? See
[VERIFY.md](../security/VERIFY.md).

## Undo everything

```sh
sudo irlume login disable --apply
```

Removes every PAM change (greeter, lock, and `sudo`) and restores the originals.
Your password login is never touched. While an account's GNOME keyring is keyed
to an irlume token, the disable refuses: the session line it removes is what
delivers the token. Token disarm is unavailable, so `irlume keyring forget`
cannot remove the token first; `--force` bypasses that guard only, and the
keyring would stay locked ([DISABLE.md](DISABLE.md)). To remove just face-`sudo` while keeping
the greeter, re-run `login enable --apply` *without* `--with-sudo`. For every
off-switch in one place (per-surface tiers, standing face down without touching
PAM, canceling a running scan, full uninstall), read [DISABLE.md](DISABLE.md).

### Authorization before enrollment

Adding or replacing trusted faces requires OS authorization for a non-root account owner. This covers `enroll`, `enroll --reset`, and `profiles add-scan`, including the guided TUI and direct socket clients. Each request needs its own authorization; root retains administrative access. A successful replacement preserves the existing template key and recovery setup, and failed capture preserves the old enrollment.

Removing a whole profile (`profiles delete --profile ...` without `--scan`) or
a recognizer's face data (`profiles forget-model`) also requires the
`org.irlume.enroll` approval, including the TUI and direct socket clients.
Removing the final profile also removes the added cameras' store
(`cameras/<user>.json`, ADR-0024) and retires the template key and recovery
passphrase.
Denied or cancelled approval leaves the enrollment and recovery files unchanged.
Deleting individual scans and renaming profiles/scans keep their existing behavior;
a profile's final scan cannot be deleted individually. Root retains administrative
access. These approval checks require the updated daemon; an older daemon does not
enforce them even when called by a newer client.

Setting, replacing or erasing a recovery passphrase (`recovery setup` and
`recovery forget`) also requires OS authorization for non-root users, including
TUI and direct socket requests. The dialog identifies the account and operation;
no recovery passphrase is sent to polkit. Root retains administrative access.
The separate `org.irlume.recovery-manage` action ships with the package. If the
action is missing, repair the Irlume policy installation; terminal users can
register a `pkttyagent` when no desktop agent is available. Administrator polkit
rules can override the shipped authentication requirement.

`recovery restore` still verifies the existing recovery passphrase and reseals
the template key without a new OS approval requirement. It does not reset retry
history or override other face-authentication checks. OS authorization for
recovery management does not attest which authentication factor was used.
Older clients can use the new daemon with an available authorization agent;
older daemons, including after a binary rollback, do not enforce this new gate.
Rollback leaves recovery envelopes and retry records intact.


Face retry recovery uses a separate command: `irlume retry status` shows the
short face cooldown, the separate 50-consecutive-unsuccessful-request ceiling,
and the independent reset-password budget; `irlume retry reset`
verifies your current local login password before clearing both. It checks daemon
support and reset availability before prompting, and never changes your password
or restores the template key. Root can explicitly override the retry state with
`sudo irlume retry reset --user <account>`. Ordinary password login does not clear
these counters and remains available when retry reset is refused.
Only an admitted face grant that is successfully written and flushed clears the
face budget. Cancellation, errors and no-face/setup results after reservation
retain a charge; cooldowns do
not refill it. Legacy records start a prospective epoch on their first reservation,
and status labels earlier history unknown. See [retry policy](DISABLE.md#persistent-retry-records).

The initial password verifier supports local Linux passwords through its dedicated
`pam_unix` service; LDAP, SSSD and systemd-homed are not qualified. Self-service
reset is unavailable under enforcing AppArmor. Upgrade/restart the daemon and
install the packaged verifier/service before using this feature; otherwise use
normal password login and administrator assistance. The reset-password budget
allows five failed checks before requiring a 30-second delay for each further
check; 50 failures require administrator reset. Interrupted verification can
consume an attempt. Existing face cooldown behavior and the cumulative face
ceiling described above remain enabled. See [retry recovery](DISABLE.md#password-verified-retry-reset)
for persistence, repair and rollback details.

Install polkit and run a desktop authentication agent. For terminal sessions, register `pkttyagent` for the requesting process/session before enrollment or profile/model removal. Missing authority or agent, denial, cancellation and expired approval refuse the operation. The dialog uses configured OS authentication, which may include an existing face or fingerprint. The shipped policy does not retain approvals; administrator policy overrides remain authoritative.

The daemon enforces this rule. Restart into the updated daemon after upgrading; a new client with an older running daemon does not provide this protection. Older clients can meet the new dialog but retain their shorter reply timeout.
