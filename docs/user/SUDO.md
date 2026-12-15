# Face authentication for `sudo` and privileged prompts

Standard login setup (`sudo irlume login enable --apply` or `[w]` in the TUI) wires only the greeter and lock screen. Granting root privileges by face is a separate opt-in decision.

For desktop app prompts such as Bitwarden and `pkexec`, see [App integration](APP-INTEGRATION.md).

## Enable face-`sudo`

```sh
sudo irlume login enable --with-sudo --apply
```

Your password still works for `sudo` because irlume is wired as `sufficient`, not required. The line is placed just above your password step (`@include common-auth`, `auth include system-auth`, or `pam_unix.so`), so any `requisite` group gate above it still runs first (unless a numeric jump would count irlume's line).

Test in a fresh terminal:

```sh
sudo -k
sudo true
```

PAM shows `Type yes to use face authentication` above the hidden input field:

- Type `yes` and press **Enter** to start one face attempt.
- Type your normal password to skip the camera and use the password or fingerprint path.
- Press **Enter** on an empty line to skip the camera and fall through to the password prompt.

> [!NOTE]
> Face authentication for `sudo`, `su`, and `doas` is offered only in a local login session or a desktop terminal tied to an active local graphical session. Over SSH, in cron jobs, and in system services, privileged prompts go straight to the password (see [Remote sessions](../security/THREAT_MODEL.md#remote-sessions)).

Re-running `sudo irlume login enable --apply` without `--with-sudo` leaves existing `sudo` PAM wiring in place. To remove face-`sudo`, unwire all surfaces with `sudo irlume login disable --apply`, then re-enable greeter and lock-screen wiring without `--with-sudo` (note that `login disable` refuses while any account holds a GNOME keyring token; see [Turning irlume off](DISABLE.md#stop-face-everywhere)):

```sh
sudo irlume login disable --apply
sudo irlume login enable --apply
```

## Choosing privileged face confirmation

<a id="choosing-privileged-face-confirmation"></a>

By default, every configured privileged prompt (`sudo`, `su`, `doas`, polkit) requires typing `yes` before starting the camera. As the machine owner, you can inspect or change this machine-wide policy from the CLI or in **TUI Settings > Privileged consent (`p`)**:

```sh
irlume auth consent status
sudo irlume auth consent hands-free --yes   # waive 'yes' on configured privileged prompts
sudo irlume auth consent required           # restore the default confirmation
```

> [!WARNING]
> Hands-free mode (`privileged_face_consent=0`) starts the camera as soon as any configured privileged prompt appears, including a `sudo` or polkit prompt launched by an app, script, or another person while you are in front of the camera. Recognizing your face does not prove you intended that approval. Passive anti-spoofing (PAD) and password fallback stay active.

Rules for this setting:

- Applies to already-configured privileged services (`sudo`, polkit). It does not wire those services and does not enable automatic scanning at the login or lock screen.
- Takes effect on the next prompt with no daemon restart and preserves unrelated lines in `/etc/irlume/settings.conf`.
- Only `0`, `false`, `no`, or `off` (case-insensitive, trimmed) waive confirmation. Missing, empty, unreadable, or malformed values keep confirmation required.
- Setting `IRLUME_PRIVILEGED_FACE_CONSENT` in the CLI or TUI process environment takes precedence and blocks edits until unset. Setting it only on `irlumed.service` blocks TUI edits (the daemon reports `consent_overridden`), still allows CLI edits to `/etc/irlume/settings.conf`, and can prevent `pam_irlume` and `irlumed` from agreeing to waive confirmation (see [Configuration reference](../reference/CONFIGURATION.md#daemon-environment-variables)).

## Privileged face and PAD evidence collection

By default (`privileged_grouped_pad_evidence=1`), `sudo`, `su`, `doas`, and polkit use the same bounded PAD collection as the greeter and lock screen (grouped sequential on `measured_sequential` pairs, or managed concurrent on `qualified_concurrent` pairs per [ADR-0020](../architecture/adr/0020-managed-concurrent-pad-collection.md)).

How the timing budget works:

- A single RGB frame supplies only one of the five ViT votes required for RGB PAD. Without grouped collection, a 10-second privileged window often expires as `collecting RGB PAD evidence` (`liveness-refused`).
- Eligible privileged dual-camera requests reserve the 15-second login grace window using a metadata-only hint from the pair's validated stored qualification record (no camera is opened for the hint).
- Opt-out, experimental IR-only, missing-model, forced-schedule, explicit-window (`IRLUME_GRACE_MS`), and missing/invalid qualification records skip the hint and keep the 10-second default.
- The hint is not capture qualification: a live stream change or runtime degradation can still prevent grouped collection while the request keeps its deadline.
- All PAD and liveness thresholds remain unchanged, and credential release is never widened to privileged services.

Trade-offs to expect:

- A privileged scan takes as long as the full collection (measured at 6.4 to 7.3 s on sequential pairs including Logitech BRIO, and 6.7 to 8.1 s on concurrent NexiGo N930W).
- A refused attempt holds the camera for the longer window before returning to the password prompt.

To keep privileged prompts on the short 10-second window (where sequential pairs rarely gather five votes in one call), set `privileged_grouped_pad_evidence=0` in `/etc/irlume/settings.conf` or `IRLUME_PRIVILEGED_GROUPED_PAD=0` on `irlumed`. Any non-affirmative value or unreadable file reads as off.
