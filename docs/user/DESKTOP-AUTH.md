# On-demand desktop face authentication

irlume uses explicit on-demand consent through standard Linux login and lock interfaces. You trigger each face attempt intentionally, and ordinary password authentication stays available.

Experimental automatic desktop integration was retired. Provider-neutral start/cancel and simultaneous password entry remain a future design candidate in the [roadmap](../architecture/ROADMAP.md), not a shipped feature.

## Existing desktop flow

### Login and lock screens

- **Standard on-demand greeters (GNOME 46+, SDDM, Plasma, LightDM, greetd):** Leave the password field empty and press **Enter** to start one face attempt. On KDE `plasmalogin` and `kscreenlocker`, if the idle clock screen is showing, wake the password prompt first (the waking keypress does not submit), then press **Enter** with an empty password or activate the submit button. Typing any non-empty password skips the camera and goes straight to the password provider. Canceling, EOF, or a missing token exits without contacting `irlumed`. The empty trigger token is cleared before the request so a refusal returns cleanly to a fresh password prompt.
- **Wayland lockers (`hyprlock`, `swaylock`):** `hyprlock` with `general:ignore_empty_input = true` (common alongside native `hyprlock` fingerprint auth) or `swaylock -e` (`--ignore-empty-password`) drops empty Enter before PAM sees it. On-demand (`ondemand`) face unlock requires `general:ignore_empty_input = false` in `hyprlock` or omitting `-e` / `--ignore-empty-password` in `swaylock`.
- **COSMIC (`cosmic-greeter` with `unseal ondemand`):** Because COSMIC 1.8.0 ignores empty Enter, irlume displays a hidden **Password or yes for face:** prompt. Type `yes` for one face attempt, or enter your password. A non-empty token cached by an earlier PAM module stays a password even if it equals `yes`. Failure to clear the choice token returns `PAM_ABORT` without contacting `irlumed`. Live checks on Fedora 44 / COSMIC 1.8.0 verified initiation and password fallback using a denial-only fixture ([COSMIC frontend checks](../research/2026-09-21-cosmic-frontend.md)); genuine face grants remain unqualified, and the user-manager locker fails RGB-only session binding.
- **Compatibility stacks:** Existing `facefirst`, `ondemand`, and legacy `wait` PAM arguments remain supported where already deployed (standard setup does not use `wait`). Automatic wiring picks on-demand for detected GNOME 46+ (measured on 50, inferred for 46–49) and face-first for older/undetected GNOME or unknown greeters. Separately, a stale capture qualification can run one delayed background camera measurement (see [Honest limitations](../reference/LIMITATIONS.md)).

### Privileged prompts (`sudo`, `su`, `doas`, polkit)

- Before inviting face authentication on privileged services, PAM queries `irlumed`'s camera-free hardware status (1.5-second shared deadline). If the machine is on the RGB-only convenience tier, PAM skips the invitation and hands your first input directly to the password provider (even if your password is `yes`).
- Explicit IR-only policy retains the face path, and unknown status from an older or unavailable daemon keeps the standard consent prompt.
- Machine owners can waive the `yes` prompt via `irlume auth consent` (see [Face-sudo and privileged confirmation](SUDO.md#choosing-privileged-face-confirmation)); that setting never enables automatic desktop login scanning.

### Experimental IR-only camera resolution

Under the opt-in experimental IR-only policy (`face_sensor_policy=ir-only-experimental`; see [Experimental modes](../reference/EXPERIMENTAL-MODES.md)), `irlume auth sensor preflight [user]` checks prerequisites without opening a camera:

- Resolves the configured camera pair to either the primary enrollment (`scope: primary enrollment`) or an added camera group by exact equality of both camera identities (`scope: added camera #N`, [ADR-0028](../architecture/adr/0028-ir-only-secondary-cameras.md)).
- An added camera invalidated by a primary enrollment change prints that the camera's authorization is inactive since the primary enrollment changed (internal readiness value `secondary_inactive`); remove your added cameras and add back the ones you use.
- Passing preflight confirms prerequisites only, never capture timing or authentication qualification. Missing prerequisites or unknown daemon readiness values fall back to password.

## Bounded attempts and cleanup

One monotonic authentication window bounds engine setup, presence retries, and final daemon grant admission:

| Service class | Default max window | Notes |
|---|---|---|
| Login, lock, unknown services | 15 seconds | Maximum admission window, not required scan duration |
| Short privileged services (`sudo`, `su`, `doas`, polkit) | 10 seconds (15 s with `privileged_grouped_pad_evidence`) | Extended to 15 s when stored qualification selects grouped sequential or managed concurrent PAD collection |

- `IRLUME_GRACE_MS` (`0` to `60000`) overrides both defaults; `0` selects single-attempt mode.
- The target-bound IR route uses adaptive startup while preserving the 30-interval rate window, rate floor, and continuity checks (skipping fixed warm-up drops on healthy streams, or spending up to 10 extra dequeues on slow streams). IR-only opt-in does not extend service deadlines.
- Matches or unsealed credentials arriving after expiry are discarded. Capture checks expiry around driver and inference boundaries without triggering retries or hardware demotion.
- **Physical and PAM bounds:** An active driver, inference, TPM, or enrollment-load call can finish after expiry, so windows are not hard physical camera-off guarantees. PAM bounds its complete exchange to 25 seconds (excluding connection setup; covering request send, daemon queue wait, and reply read). Legacy `wait` loops sit outside this on-demand contract.
- **Retry accounting boundary:** `irlumed` reserves one unsuccessful charge before engine work, admits grants right before writing the first response byte, and attempts to clear the count only after writing and flushing the full reply. Partial or failed delivery keeps the charge; a failed reset after a delivered grant never retracts that grant (see [Retry accounting](../reference/RETRY-ACCOUNTING.md)).

## Frontend boundary

- irlume does not ship native desktop scanning plugins, an automatic desktop toggle, a custom KDE fork, or a background unlock controller. The experimental `kde-face` service and native integration plan were removed; `kde` remains a standard lock-screen service.
- Stock frontends own their password UI and PAM worker lifecycle. Esc-to-cancel and typing-to-switch during an active synchronous scan are not universal shortcuts implemented by irlume; canceling a queued PAM conversation does not automatically interrupt an in-flight daemon request.
- Password fallback means irlume returns control to the password provider on refusal; it does not guarantee simultaneous password entry during an active scan. irlume keeps its own retry budget separate from OS `pam_faillock` and never resets `pam_faillock`. Whether an active `pam_faillock` lockout blocks a face grant depends on PAM placement: where `pam_faillock.so preauth` runs above `pam_irlume.so` or `account required pam_faillock.so` is configured (as on Fedora), `pam_faillock` still blocks locked accounts; on stock Arch greeter stacks (`auth include system-login` or `system-local-login`), `pam_faillock.so` sits only inside the included `auth` stack below `sufficient pam_irlume.so`, so a face match completes `auth` before `pam_faillock.so preauth` runs unless an administrator places `pam_faillock.so` above `pam_irlume.so` or in `account`.

## Validation scope

Automated and real-PAM tests cover pre-capture expiry, late grants, capture and inference boundaries, retry accounting, partial socket replies, and fresh password fallback. They do not establish a universal physical camera release time; physical release measurements must state their test window and sampling limits, and closing a descriptor or logging emitter restore does not independently prove optical darkness.
