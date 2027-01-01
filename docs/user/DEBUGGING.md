# Troubleshooting irlume

Start with the 30-second health check below, then jump to the symptom that matches your problem. Diagnostic logs and traces record numbers and status lines only, never camera frames, embeddings, or passwords.

## 30-second health check

```sh
irlume status         # daemon, enrollment, encryption, recovery
irlume login status   # wired PAM services and face trigger mode
irlume doctor         # platform, TPM, Secure Boot, cameras, models
irlume logs -f        # watch live daemon, PAM, and keyring events
```

When face authentication falls back to your password, check two separate hops:

1. **PAM to daemon:** The process running `pam_irlume.so` must reach `/run/irlume.sock` inside its own mount and confinement context.
2. **Daemon to camera:** `irlumed` (never the greeter) opens `/dev/video*` inside the daemon's own device and security context.

Note that `irlume doctor` probes camera nodes in the CLI's context while asking `irlumed` about capture qualification; passing `doctor` does not prove a greeter can reach `/run/irlume.sock`.

## Common problems

### The camera light stays on or Irlume reports capture blocked

Disconnect the camera if possible and keep your session open. Use your password.
If `irlume status` reports an unconfirmed stop, `irlumed` has blocked further
capture to preserve buffers the driver may still be using. Reconnecting the
camera or selecting it again cannot clear that fault. After disconnecting the
camera and checking that no sign-in is underway, restart the daemon with
`sudo systemctl restart irlumed`. Check `irlume status` again before reconnecting.
Avoid repeated tuning attempts or a forced shutdown if the driver is stuck.

### Face login never triggers at login or lock screen

- **Check the trigger mode:** Run `irlume login status`. On-demand frontends (GNOME 46+, SDDM, Plasma, LightDM, greetd) wait for an empty **Enter** before opening the camera (COSMIC expects `yes`). Typing your password intentionally skips face authentication.
- **Check RGB-only limits:** Standard RGB-only cameras (without an IR sensor) work only on supported lock screens, never cold login or `sudo`.
- **Check XFCE:** `xfce4-screensaver` is unsupported because it auto-submits prompts without user input (see [Honest limitations](../reference/LIMITATIONS.md)).
- **Check active connection logs:** If `irlumed` logs `NoEnrolledCameraConnected`, check whether the camera recently replugged or lost role classification (see [Camera role journal lines](../reference/TRACING.md#camera-role-journal-lines)).

### Face matched, but my keyring or KWallet stayed locked

If `irlume logs` shows `face matched ... but TPM unseal FAILED`, a firmware, BIOS, or Secure Boot update changed your TPM PCR values. Inspect and re-bind:

```sh
irlume diag
sudo irlume reseal
```

If TPM unseal succeeded (`UnsealPassword: OK`), check your desktop keyring path:

- **GNOME keyring token delivery:** `irlume logs` omits helper lines that do not mention `irlume`. Inspect them directly with `journalctl -b -t irlume-gkr-unlock` (expect `credential delivered N ms after the session line`; see [GNOME keyring delivery](../reference/TRACING.md#gnome-keyring-delivery-irlume-gkr-unlock)).
- **KDE KWallet check:** Ignore `busctl call org.kde.kwalletd6 ... isOpen` (it activates an empty legacy daemon). Check the real Secret Service collection with `busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/kdewallet org.freedesktop.Secret.Collection Locked` (`b false` means unlocked).
- **Missing PAM keyring module:** Run `irlume login status` and follow any missing-module warning (see [Keyring and wallet unlock](KEYRING.md)).

### "Too many recent face attempts"

By default, irlume applies a 30-second cooldown after 5 qualifying misses (configurable via `IRLUME_RATE_LIMIT` from 1 to 5 and `IRLUME_RATE_COOLDOWN_SECS` from 30 to 86400; see [Retry accounting](../reference/RETRY-ACCOUNTING.md)) and locks face attempts after 50 consecutive failures until cleared. Your normal password login still works.

```sh
irlume retry status
irlume retry reset                         # verifies your local password and clears counters
sudo irlume retry reset --user <account>   # administrator override (required under AppArmor/LDAP)
```

If `irlume logs` shows `face retry state is busy`, that indicates temporary lock contention, not damaged files. Use your password or try again shortly; see [Retry accounting](../reference/RETRY-ACCOUNTING.md).

### Enrollment or recovery shows "operation requires OS authorization" with no dialog

1. Confirm polkit and a desktop authentication agent are running (in a bare terminal, start `pkttyagent`).
2. On AppArmor distros (Ubuntu, Debian, Mint, Arch with AppArmor), check for a D-Bus denial:

```sh
sudo journalctl -b --grep='apparmor="DENIED".*(CheckAuthorization|CancelCheckAuthorization)'
```

(Or inspect `/var/log/audit/audit.log` as root.)

If you see a denial naming `label="irlumed"` and a unique bus destination such as `name=":1.8"`, you are hitting the v0.15.0 AppArmor bug ([#1207](https://github.com/archledger/irlume/issues/1207)). Upgrade to a build with the fix rather than disabling AppArmor or widening D-Bus rules. As an interim administrator workaround, `sudo irlume enroll --user USER` and `sudo irlume recovery setup --user USER` bypass the per-request polkit dialog (only run when intending to change enrollment or recovery state).

### Genuine face flagged as a spoof by RGB PAD (liveness_vit)

Enable temporary debug logging (`IRLUME_LOG=debug`), reproduce the refusal, turn debug logging off immediately afterward, and verify that the running daemon returned to inactive tracing (see [Persistent debug logging](../reference/TRACING.md#persistent-debug-logging-irlume-logs-debug)):

```sh
sudo irlume logs debug on
irlume logs -f
# reproduce the refusal, press Ctrl+C to stop following, then disable and verify:
sudo irlume logs debug off
irlume logs debug status
```

Confirm that `irlume logs debug status` prints `[logs] managed drop-in (...): absent` and `[logs] running daemon effective state: inactive` (or `daemon not running`). Exit code `0` means only that the drop-in was readable: if the runtime line still reads `active` or `unknown`, check `systemctl cat irlumed` (or run `sudo irlume logs debug status` if the drop-in is unreadable) before assuming debug logging is off. Earlier journal entries recorded while debug logging was on still hold exact measurements and remain non-shareable even after `off`. Exact scores and thresholds never appear in the TUI (`irlume tui` excludes and redacts them); use the temporary journal lines above, `irlume identify` in a terminal, or a local `irlume trace explain` file when inspecting measurements.

Look for `pad-vit: p_spoof` (or `pad-vit(rgb-only): p_spoof`), `pad-vit: early 3-of-5 spoof majority >= 0.55; downgrading Live to Spoof`, `pad-vit: 5-frame median >= 0.55; downgrading Live to Spoof`, `liveness(cross-spectrum):` (`rgb_bright=`, `sharp=`, `contrast=`), `rgb controls (pre-tune):` (which includes read-only `sharpness=` when the camera advertises `V4L2_CID_SHARPNESS`), `backlight compensation` lines on the RGB node, and the `attempt:` line (`rgb_bright`, `ir_bright`, `face_frac`, `score`). When dim ambient light causes heavy webcam ISP denoising (`sharp < 50` even with `rgb_bright >= 55`), failed attempts report `attempt: soft lighting;` and prompt `"lighting is too dim or soft; add light on your face or use your password"` while still failing closed to your password. Inspect the RGB camera's idle controls with `v4l2-ctl -d /dev/videoX --list-ctrls` (using the RGB node from `irlume status` or `irlume camera census`).

To test camera or cache overrides, test one override at a time: add a single `Environment=` line under `[Service]` in a systemd drop-in (`sudo systemctl edit irlumed`), run `sudo systemctl restart irlumed`, temporarily re-enable `sudo irlume logs debug on` during the comparison attempt so `pad-vit` and `attempt:` scores are logged (then run `sudo irlume logs debug off` and verify with `irlume logs debug status` afterward), and remove or revert that `Environment=` line and restart `irlumed` again before testing the next override (drop-ins persist across restarts):

- **`IRLUME_RGB_BLC=0`, `IRLUME_RGB_BLC_POLICY`, and `IRLUME_PROFILE_RGB_BLC=0`:** Some UVC webcams (such as SunplusIT controllers with `backlight_compensation` `0..=2`, `default=1`) interpret values above default as a direct upward auto-exposure target shift, and may still over-expose front-lit faces at their factory `default=1`. By default (`rgb_blc_policy=auto`), Irlume boosts only cameras whose valid hardware `GET_DEF` is `0` and leaves `default >= 1` cameras untouched unless a shipped `cameras.d` schema v3 profile sets `[capture].preferred_rgb_blc`. Set `IRLUME_RGB_BLC=0` (`rgb_blc=0`) as a hard kill switch to force `keep` (zero V4L2 BLC ioctls during RGB sessions, even with debug logging enabled, overriding `rgb_blc_policy` and shipped profiles; explicit `irlume camera diagnostics` still reads all RGB controls read-only), set `IRLUME_RGB_BLC_POLICY` (`rgb_blc_policy`) to `auto`, `boost`, `keep`, or `zero` (`off` is intentionally rejected so it cannot invert `rgb_blc=off`), or set `IRLUME_PROFILE_RGB_BLC=0` (`profile_rgb_blc=ignore`) to suppress shipped `cameras.d` v3 `preferred_rgb_blc` overrides and fall back to compiled `auto` only when no higher-priority `rgb_blc_policy` or `rgb_blc=0` kill switch applies (a saved `settings.conf` `rgb_blc_policy=zero` remains active; `irlume doctor` shows active vs suppressed profile BLC sources). Testing `IRLUME_RGB_BLC_POLICY=zero` temporarily writes hardware `backlight_compensation=0` (when `minimum == 0`), runs mutation-gated closed-loop RGB settling, and restores the displaced hardware value on session close on a best-effort basis (verify with `v4l2-ctl -d /dev/videoX --get-ctrl=backlight_compensation` after testing); before adopting `zero` as a permanent override, verify both genuine lighting and presentation attacks (printed photo and phone replay) so print APCER does not regress.
- **`IRLUME_RGB_FIXED_FRAMERATE=0`:** In dim indoor rooms, locking a fixed frame rate (typically 30 fps via `V4L2_CID_EXPOSURE_AUTO_PRIORITY=0`) can force shorter exposure times and higher sensor gain or grain, which shifts ViT `p_spoof` scores upward. Test `IRLUME_RGB_FIXED_FRAMERATE=0` when dim-room frames are grainy.
- **`IRLUME_MODEL_CACHE=0`:** For A/B diagnosis of the host-local prepacked ONNX model cache under `/var/cache/irlume/onnx/` (`model_cache=0` in `/etc/irlume/settings.conf`), bypassing cached files to load weights in memory without changing model weights (ignored under LiteRT).

Do not set `IRLUME_PAD_VIT=0` (`pad_vit=0`) as a face-unlock workaround. Under [ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md) and [ADR-0019](../architecture/adr/0019-fail-closed-pad-availability.md#decision), `IRLUME_PAD_VIT=0` is a password-only diagnostic kill switch: disabling a required PAD model never waives it and drops affected Secure-tier (lit RGB+IR) and RGB-only routes to password-only by design. For full variable and journal details, see [Configuration reference](../reference/CONFIGURATION.md#daemon-environment-variables) and [Logs and pipeline tracing](../reference/TRACING.md).

## Cameras: check the kernel first

Most camera misbehavior has a kernel-level explanation in `uvcvideo`'s per-USB-ID quirk table ([`drivers/media/usb/uvc/uvc_driver.c`](https://elixir.bootlin.com/linux/latest/source/drivers/media/usb/uvc/uvc_driver.c)). Check it before deeper capture debugging:

1. Find your camera's USB ID via `irlume camera census` (for example `USB 046d:085e`) or `lsusb | grep -i cam`.
2. Search that `vid:pid` in `uvc_driver.c`.
3. Match any quirk listed for your ID:

| Kernel quirk | Typical symptom |
|---|---|
| `PROBE_MINMAX` | Format or frame-rate negotiation errors that contradict advertised modes |
| `FIX_BANDWIDTH` | Dual-camera bandwidth miscount: second stream fails while first works |
| `FORCE_Y8` | Packed 8-bit grey inside YUYV listed as `GREY` at double width (for real chroma YUYV IR cameras, see [YUYV IR cameras](../reference/TRACING.md#yuyv-ir-camera-listed-as-uvc-rgb)) |
| `NO_RESET_RESUME` | Camera stops working after suspend/resume until replugged |
| `RESTRICT_FRAME_RATE` | Delivered frame rate falls below advertised modes, failing qualification |
| `RESTORE_CTRLS_ON_INIT` | Controls reset on every open, affecting IR emitter state |
| `INVALID_DEVICE_SOF` | Bogus USB start-of-frame numbers causing pairing-skew errors |
| `MJPEG_NO_EOF` | Capture errors affecting MJPEG streams only |

Link any matching quirk entry when filing a hardware report.

**After a major kernel upgrade:** Upstream `uvcvideo` timestamping and metadata delivery changes (such as the 6.12.97 partial-metadata fix) affect pairing skew. Re-run `sudo irlume camera-tune` and inspect `irlume camera diagnostics` (or `irlume camera diagnostics --json`) for drift.

**Testing concurrent USB/ISP bandwidth and RGB pixel formats:** Some USB 2.0 or composite laptops deliver 30 fps RGB solo in `YUYV` but drop below the 15 fps floor once IR streams simultaneously. Compare every advertised decodable RGB format (`YUYV`, `NV12`, `MJPG`) under live concurrent streaming without altering your saved capture schedule or qualifications:

```sh
irlume camera diagnostics --concurrent --compare-formats
```

Pass `--rgb-format mjpg` (or `yuyv` / `nv12` / `auto`) to test a single format, or add `--json` for Contract 1 machine output suitable for bug reports.

**Electronic or darkness-triggered firmware privacy shutters:** Laptops without a mechanical lens slider (for example ASUS Zenbook S 14 `UX5406SA`, USB `3277:0059`) can report `privacy_engaged: false` in passive `irlume camera census --json` while idle and only assert `V4L2_CID_PRIVACY=1` and blank frames mid-stream, reverting to `0` after the stream closes. If live verification fails with a privacy-shutter refusal while census shows it open, check the laptop's camera privacy key (such as `F10` / `Fn+F10`) and ambient lighting.

## Fingerprint reader stopped responding

After suspend/resume, `fprintd` can hold a stale device claim so `pam_fprintd` fails silently (upstream `fprintd` issues `#192` and `#216`). `irlume doctor` warns on stale claims and `irlume fingerprint status` reports the listing error.

Release the claim by restarting `fprintd`:

```sh
sudo systemctl restart fprintd
```

If fingers list normally but never verify (common after dual-boot Windows enrollment, OS reinstall, or BIOS fingerprint clear), wipe and re-enroll:

```sh
irlume fingerprint reset
```

Two related pitfalls `irlume doctor` checks:

- **`pam_faillock` beside `pam_fprintd` (Fedora default):** Rapid touch-sensor misreads can exhaust your account lockout; reset with `faillock --user <you> --reset`.
- **`pam_fprintd` in `sudo` with SSH running:** Remote `sudo` sessions stall up to 30 seconds waiting on a local reader.

## Filing a bug report

Generate a share-safe, mode-`0600` support report as your own user (not root) and inspect it before attaching to an issue:

```sh
irlume support-report
```

The default command is read-only and never opens a camera. Along with kernel and camera connection facts, the report includes daemon readiness (CLI/daemon versions, backend, PAD, model cache), allowlisted host and integration summaries (distro/kernel series, caller desktop and session type, login manager, PAM surface roles/wiring/override drift, service unit states, and AppArmor/SELinux confinement), and bounded in-memory recent attempt history (scoped to `--since`, the 30-minute / 256-event retention cap, and the last daemon restart, with explicit truncation or incompleteness notices). Review the report's account scope, completeness notes, and contents before uploading; running as root (or against an older daemon) includes all accounts' events. Pass `--probe` (root-only) only when asked to include one bounded live camera check. If you need machine-readable JSON instead of a text file, run `(umask 077; irlume support-report --json --since=10m > report.json)` (it writes to stdout rather than taking `--output`). Remove any existing `report.json` first: shell redirection preserves an existing file's permissions, so a permissive file would stay readable by other local users. Security problems belong in the private reporting path in [SECURITY.md](../../.github/SECURITY.md), never in a public issue.

If a maintainer asks for a bounded diagnostic trace, record it as root and paste only the share-safe summary (never attach the raw `.jsonl` file or `irlume trace explain` output):

```sh
sudo irlume trace --duration 60s --output ./irlume-trace.jsonl
sudo irlume trace summary ./irlume-trace.jsonl
```

## Deep diagnostics and tracing

When the checks above are not enough, see [Logs, pipeline tracing, and deep diagnostics](../reference/TRACING.md) for:

- Complete `irlumed` and `irlume-gkr-unlock` journal catalogs
- Bounded per-stage tracing (`sudo irlume trace --duration 60s`, share-safe `irlume trace summary` across schemas 1 through 9, privileged `irlume trace explain`, and `irlume trace analyze` requiring schema 5+) and mixed-version recording rules across schemas 1 through 9
- Temporary persistent debug logging (`sudo irlume logs debug on` / `off` and `irlume logs debug status`)
- Local PAM testing (`pamtester`), Fedora SELinux audit correlation, YUYV-as-RGB descriptor checks, cue tuning variables, and kernel stream errors (`EINVAL`/`EIO`/`ENOSPC`)
