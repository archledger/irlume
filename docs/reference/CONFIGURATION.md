# Configuration and daemon reference

Normal setups do not require manual edits to these files. The TUI (`irlume tui`) and CLI commands manage them for you. Use this reference for scripted or headless setups, environment overrides, IR emitter controls, and authorization rules.

## Configuration files

Configuration files are root-owned. The `key=value` files allow `#` comments. Secrets never live in these files; sealed envelopes are stored separately under `/var/lib/irlume` (see [Security at rest](../security/SECURITY_AT_REST.md)).

| File | Purpose | Managed by |
|---|---|---|
| `/etc/irlume/settings.conf` | Machine-wide authentication policies and camera tuning (detailed below) | `irlume config`, `irlume auth sensor`, `irlume split experimental`, `irlume auth consent`, TUI Settings |
| `/etc/irlume/cameras.conf` | Pinned RGB+IR pair (`rgb=`, `ir=`, `rgb_id=`, `ir_id=` as `vid:pid[:serial]`) and split-pair selection keys | `sudo irlume set-cameras`, `sudo irlume split`, TUI Cameras |
| `/etc/irlume/inference-backend-v1.json` | Machine-wide inference backend and generation; absence selects Hybrid (do not hand-edit; [ADR-0043](../architecture/adr/0043-machine-wide-inference-backend.md)) | `sudo irlume auth backend set` |
| `/etc/irlume/inference-backend-writer.lock`, `inference-backend-engine.lock` | Root-only (`0600`) locks for backend changes and engine lifetime; never delete a held lock ([ADR-0043](../architecture/adr/0043-machine-wide-inference-backend.md)) | Administrator command and `irlumed` |
| `/etc/irlume/split-pairs/` | Root-only (`0700`) immutable split-authorization generations (`<N>.conf`, `0600`) named by `split_generation` ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md)) | `sudo irlume split add` / `remove` / `select` |
| `/etc/irlume/method` | Active auth method: `auto`, `face`, `fingerprint`, or `both` (face or fingerprint) | `sudo irlume fingerprint enable` / `disable` |
| `/var/lib/irlume/ir_emitter.conf` | UVC extension-unit control that drives the IR emitter | `sudo irlume ir-setup` |
| `/var/lib/irlume/ir-emitter-journal/` | Root-only undo records storing pre-change emitter bytes during `ir-setup` | `irlume ir-setup`, cleared on restore or next capture |

### `/etc/irlume/settings.conf` keys

Precedence for every key that also supports an environment variable is always **`IRLUME_*` environment override > `/etc/irlume/settings.conf` > built-in default**. Keys marked **live** take effect on the next camera open or authentication attempt without restarting `irlumed`.

| Key | Section | Env override | Behavior | Default | Apply |
|---|---|---|---|---|---|
| `rgb_blc` | `camera` | `IRLUME_RGB_BLC` | Master kill switch for `V4L2_CID_BACKLIGHT_COMPENSATION` during RGB sessions: `0` forces `keep` (zero V4L2 BLC ioctls during RGB sessions, even with debug logging enabled, overriding `rgb_blc_policy` and schema-v3 `preferred_rgb_blc`; explicit `irlume camera diagnostics` reads still probe all RGB controls read-only); `1` delegates to `rgb_blc_policy` / `cameras.d` v3 `preferred_rgb_blc`. | `1` (on) | live |
| `rgb_blc_policy` | `camera` | `IRLUME_RGB_BLC_POLICY` | Policy for `V4L2_CID_BACKLIGHT_COMPENSATION` when `rgb_blc=1` (precedence: `rgb_blc=0` > `IRLUME_RGB_BLC_POLICY` > `settings.conf rgb_blc_policy` > `cameras.d` v3 `preferred_rgb_blc` when `profile_rgb_blc=auto` > compiled `auto`): `auto` boosts only cameras whose valid hardware `GET_DEF` is `0` up to `min(2, maximum)` and leaves `GET_DEF >= 1` untouched; `boost` forces `min(2, maximum)`; `keep` performs zero V4L2 BLC ioctls during RGB sessions; `zero` writes hardware `0` (when `minimum == 0`) with best-effort RAII restore on close and mutation-gated closed-loop RGB settle. Rejects `off` (and `0`/`1`) to avoid inverting `rgb_blc=off`. | `auto` | live |
| `rgb_fixed_framerate` | `camera` | `IRLUME_RGB_FIXED_FRAMERATE` | Set `0` to leave `V4L2_CID_EXPOSURE_AUTO_PRIORITY` untouched during RGB sessions. | `1` (on) | live |
| `rgb_auto_exposure` | `camera` | `IRLUME_RGB_AUTO_EXPOSURE` | Set `0` to leave `V4L2_CID_EXPOSURE_AUTO` untouched during RGB sessions. | `1` (on) | live |
| `rgb_antiflicker` | `camera` | `IRLUME_RGB_ANTIFLICKER` | Set `0` to leave `V4L2_CID_POWER_LINE_FREQUENCY` untouched during RGB sessions. | `1` (on) | live |
| `rgb_auto_focus` | `camera` | `IRLUME_RGB_AUTO_FOCUS` | Set `0` to leave `V4L2_CID_FOCUS_AUTO` untouched during RGB sessions. | `1` (on) | live |
| `rgb_zoom_reset` | `camera` | `IRLUME_RGB_ZOOM_RESET` | Set `0` to leave `V4L2_CID_ZOOM_ABSOLUTE` untouched during RGB sessions. | `1` (on) | live |
| `profile_rgb_format` | `camera` | `IRLUME_PROFILE_RGB_FORMAT` | `auto` honors shipped schema-v2 `[capture].preferred_rgb_format` preferences; `ignore` (or `0`) skips them and falls through to automatic USB 2.0 `NV12` / compiled order. | `auto` | live |
| `profile_rgb_blc` | `camera` | `IRLUME_PROFILE_RGB_BLC` | `auto` honors shipped schema-v3 `[capture].preferred_rgb_blc` preferences when `rgb_blc=1` and `rgb_blc_policy` is unset; `ignore` (or `0`) skips them and falls through to compiled `auto`. | `auto` | live |
| `ir_face_roi` | `camera` | `IRLUME_IR_FACE_ROI` | Set `0` to disable all native-IR UVC 1.50 Face-AE ROI on Linux `>= 6.15`, including both proactive Round-1 and reactive washout ROI ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md)). | `1` (on) | live |
| `ir_face_roi_proactive` | `camera` | `IRLUME_IR_FACE_ROI_PROACTIVE` | Set `0` to disable proactive Round-1 native-IR UVC 1.50 Face-AE ROI on clean `RgbPadPending` managed concurrent authentication and `VerifyTest` rounds while keeping reactive washout-only ROI active ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)). Also disabled when `ir_face_roi=0` (`IRLUME_IR_FACE_ROI=0`). | `1` (on) | live |
| `ir_zoom_reset` | `camera` | `IRLUME_IR_ZOOM_RESET` | Set `0` to leave `V4L2_CID_ZOOM_ABSOLUTE` untouched during IR sessions. | `1` (on) | live |
| `ir_ambient_subtract` | `camera` | `IRLUME_IR_AMBIENT_SUBTRACT` | Set `1` to enable experimental motion-compensated lit-minus-ambient IR subtraction; re-enroll after toggling. | `0` (off) | live |
| `forbid_external_cameras` | `camera` | `IRLUME_FORBID_EXTERNAL_CAMERAS` (legacy `IRLUME_CAMERA_REQUIRE_FIXED=1`) | Set `1` to restrict face authentication to cameras the kernel reports as `removable: fixed` (`removable: unknown` fails closed to password). | `0` (off) | live |
| `ignore_lid_state` | `camera` | `IRLUME_IGNORE_LID_STATE` | Set `1` to ignore `systemd-logind` `LidClosed` state (escape hatch for faulty ACPI lid switches). Checked live per request; restart `irlumed` so the persistent D-Bus monitor startup posture matches. | `0` (off) | restart recommended |
| `parallel_stream_start` | `camera` | `IRLUME_PARALLEL_STREAM_START` | Paired RGB+IR stream activation order: `auto` (distinct endpoints parallel, BRIO IR-first, profile opt-out respected), `sequential` (`0`, forces RGB-first), or `parallel` (`1`, forces parallel with RGB-first fallback on non-split, non-blocklisted pairs). | `auto` | live |
| `face_sensor_policy` | `settings` | none | Set `ir-only-experimental` to opt into experimental IR-only login. Absence selects `dual`; malformed or unreadable values fail closed to password. | `dual` | live |
| `privileged_face_consent` | `settings` | `IRLUME_PRIVILEGED_FACE_CONSENT` | Set `0` to waive the literal `yes` confirmation on privileged services (`sudo`, `su`, `doas`, polkit). Both `pam_irlume` and `irlumed` evaluate this policy and must agree. Unreadable or malformed files keep confirmation enabled. | `1` (on) | live |
| `enforce_biopolicy` | `settings` | `IRLUME_ENFORCE_BIOPOLICY` | Set `1` to opt into operation-class gating. | `0` (off) | live |
| `privileged_grouped_pad_evidence` | `settings` | `IRLUME_PRIVILEGED_GROUPED_PAD` | Allows privileged services to use grouped sequential or managed concurrent PAD collection and the login grace window. Any value other than `1`/`true`/`yes`/`on`, or an unreadable file, reads as off. Explicit `grace_ms` / `IRLUME_GRACE_MS` overrides the window. | `1` (on, since 0.15) | live |
| `allow_external_split_cameras` | `settings` | none | Set `1` to allow split pairs on cameras not reported as `removable: fixed`. Any non-affirmative, malformed, or unreadable value keeps built-in only. | `0` (off) | live |
| `grace_ms` | `settings` | `IRLUME_GRACE_MS` | Explicit authentication admission window override (`0` to `60000` ms; `0` keeps legacy single-attempt behavior). Absent or reset restores per-service defaults (`15000` ms login/lock, `10000` ms privileged). | unset (per-service) | live |
| `model_cache` | `settings` | `IRLUME_MODEL_CACHE` | Set `0` to disable the host-local prepacked ONNX model cache under `/var/cache/irlume/onnx/` and load heavy models in memory ([ADR-0047](../architecture/adr/0047-host-local-prepacked-onnx-cache.md)). Ignored under LiteRT. | `1` (on) | restart required |
| `split_camera_pairs` | unmanaged by `config` | none | Set `experimental` (`sudo irlume split experimental on --yes`) to enable split camera pairs, read once at `irlumed` start. Absent or `off` keeps split pairs disabled silently; any other value, a malformed line, or an unreadable file keeps them disabled with a startup warning. | `off` | restart required |
| `pad_vit`, `pad_ir` | unmanaged by `config` | `IRLUME_PAD_VIT`, `IRLUME_PAD_IR` | Set `0` for password-only diagnostics; disabling a required cue never waives it. | `1` (on) | restart required |

### Managing settings with `irlume config`

Use `irlume config` to inspect or update any of the 23 registered keys above without hand-editing `/etc/irlume/settings.conf`:

```sh
irlume config list                                   # all 23 settings (queries irlumed first)
irlume config list --section camera                  # camera lighting, IR, and hardware policy
irlume config list --section settings --json         # deterministic single-line JSON output
irlume config get grace_ms                           # detailed view for one key
sudo irlume config set rgb_blc 0                     # saves canonical value atomically (0600)
sudo irlume config set grace_ms 8000                 # bounded integer 0..=60000 ms
sudo irlume config reset grace_ms                    # removes key to restore per-service default
sudo irlume config reset --section camera --yes      # removes saved camera keys; preserves comments
sudo irlume config reset --all --yes                 # removes all 23 registered keys only
```

Operational rules:

- **Non-root observation:** `list` and `get` query `irlumed` over the Unix socket first (camera-free, non-secret), so ordinary users see root-only `settings.conf` values and daemon-side `IRLUME_*` environment overrides accurately. When `irlumed` is unreachable or predates `SettingsStatus`, the CLI falls back to local observation and records the `origin` (`daemon`, `local_daemon_unavailable`, or `local_older_daemon`).
- **Security confirmation (`--yes`):** Weakening a security protection or entering an experimental sensor policy (`privileged_face_consent=0`, `face_sensor_policy=ir-only-experimental`, `allow_external_split_cameras=1`, `ignore_lid_state=1`, `privileged_grouped_pad_evidence=0`, `forbid_external_cameras=0`, `enforce_biopolicy=0`), resetting a hardening key (`forbid_external_cameras`, `enforce_biopolicy`), or running a bulk reset (`--section`, `--all`) requires `--yes`.
- **`face_sensor_policy` parity:** `irlume config set face_sensor_policy ir-only-experimental --yes` executes the same consent, root, lock, and malformed-policy refusal checks as `irlume auth sensor ir-only --yes`.
- **Override, older-daemon, and restart notices:** If a target key's `IRLUME_*` environment override is set in the invoking shell environment, `set` and `reset` refuse before writing until it is unset (matching `irlume auth consent`). If only the running `irlumed` service has a systemd drop-in `Environment=` override active, `set` and `reset` save `settings.conf` and print a warning naming the active variable. If the running `irlumed` predates `SettingsStatus`, `set` and `reset` save `settings.conf` and note that upgrading or restarting `irlumed` is required for live settings to take effect. Changes to `model_cache` require `sudo systemctl restart irlumed`; changes to `ignore_lid_state` apply live on checks and recommend restarting `irlumed` for the persistent D-Bus monitor.
- **Declarative systems (NixOS):** If `/etc/irlume/settings.conf` is a symlink into `/nix/store` or a read-only/NixOS-managed path, `set` and `reset` refuse cleanly with declarative-config guidance ([NIXOS.md](../user/NIXOS.md)) instead of failing with raw `EROFS`.
- **Preservation:** Atomic writes and removals (`set` and `reset`) preserve `#` comments and unrelated keys such as `split_camera_pairs`, `pad_vit`, and `pad_ir`, and refuse to overwrite unreadable files or dangling symlinks.
- **TUI parity:** `irlume tui --page camera-controls` and `irlume tui --page settings` expose all 23 registered keys dynamically from the same registry with category sub-tabs, inline toggle/segmented controls, a wide-viewport Inspector, on-demand read-only live RGB V4L2 control snapshots (`[p] Inspect V4L2`), `Ctrl+K` Command Palette, right-click Context Menu, NixOS read-only symlink banners, env-override locks, and inline `Restart irlumed` banners; all TUI writes delegate through `sudo irlume config set` / `reset` after explicit confirmation.
- **Machine API (`--json`):** `irlume config list --json` (`command: "config.list"`, capability `config-list-json`) and `irlume config get <key> --json` (`command: "config.get"`, capability `config-get-json`) follow the versioned [Machine API](MACHINE-API.md) Contract 1 envelope (`--contract 1`, omitted means `1`), with `data` holding `origin`, `file_state`, and `section`/`settings` (for `list`) or `setting` (for `get`). Only canonical validated values are emitted; raw unvalidated text, secrets, and host paths are never included.

Legacy keys `third_party_pad` and `third_party_recognizer` are ignored with a startup notice ([ADR-0015](../architecture/adr/0015-remove-thirdparty-model-lane.md)). Head-gesture keys are retired and ignored (see [Head-gesture removal](../architecture/HEAD-GESTURE-REMOVAL.md)).

During the one-release migration window, a stored legacy eyes-open policy also fails closed. Clear it with `irlume profiles eyes-open off`; no current setup path enables it.

### `/etc/irlume/cameras.conf` grammar and safe writes

- `cameras.conf` stores `rgb=` and `ir=` device nodes plus `rgb_id=` and `ir_id=` USB identities (`vid:pid[:serial]`) so the pair is rediscovered if device nodes renumber. Legacy `capture_mode.*` lines are kept and no longer read.
- Split-pair selection keys ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md) section 4.1): `split_generation=` and `split_digest=` appear together (`sha256:` plus 64 lowercase hex digits over that generation file), with an optional `split_pair=` carrying the selected pair's canonical key text.
- At startup, `irlumed` warns on duplicate camera keys, line breaks or control characters, lines without `=`, unrecognized keys, or unreadable files.
- Writes to `settings.conf` and `cameras.conf` refuse to overwrite an existing unreadable file (to avoid losing other keys) and refuse keys over 1,024 bytes, values over 4,096 bytes, or any line break or control character.

### Camera selection precedence

Under the default dual sensor policy, `irlumed` selects cameras in this order:

1. `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` environment overrides (both must be set).
2. The pinned pair in `/etc/irlume/cameras.conf` (matched by USB identity if nodes renumber).
3. Automatic discovery. When no IR pair is found, the RGB-only convenience tier uses the first discovered RGB camera.

### Hardware privacy shutter advisory (Lenovo SMBIOS)

On Lenovo laptops, `irlumed` (running as root, permitted by the shipped AppArmor profiles) and `sudo irlume doctor` passively read `/sys/firmware/dmi/entries/11-0/raw` (SMBIOS Type 11 OEM Strings: `CAM_ST_NO`, `CAM_ST_ME`, `CAM_ST_EL`, `CAM_ST_EA`) to attach mechanical-slider vs electronic-key guidance to doctor output and `Error::PrivacyShutter` refusals without relaxing live `V4L2_CID_PRIVACY` checks. Because the kernel exposes `/sys/firmware/dmi/entries/11-0/raw` as `0400 root:root`, unprivileged `irlume doctor` and CLI invocations quietly omit the hint; run `sudo irlume doctor` to display it.

## Daemon environment variables

Set these on the systemd service rather than in a shell (`sudo systemctl edit irlumed`, using `Environment=` lines in the drop-in).

| Variable | Effect | Default |
|---|---|---|
| `IRLUME_MODELS_STRICT` | Hybrid: refuse startup or rebuild if a shipped core model is missing or its checksum does not match its role. Either shipped mesh qualifies. No IR adapter ships: only a file-not-found error permits its absence. A rejected PAD model keeps the daemon available but makes affected face paths password-only. | warn on checksum mismatch and continue |
| `IRLUME_PRIVILEGED_FACE_CONSENT` | Overrides `privileged_face_consent` in `settings.conf` for the process reading it. Setting this only on `irlumed` does not waive the prompt because `pam_irlume` also checks the policy and still prompts for `yes`; both processes must resolve it to waived. Use `sudo irlume auth consent hands-free --yes` to write the shared `settings.conf` key ([SUDO.md](../user/SUDO.md#choosing-privileged-face-confirmation)). | on |
| `IRLUME_PRIVILEGED_GROUPED_PAD` | Overrides `privileged_grouped_pad_evidence` in `settings.conf`. `0` keeps privileged prompts on the short window. | on |
| `IRLUME_ENFORCE_BIOPOLICY` | Overrides `enforce_biopolicy` in `settings.conf`. | off |
| `IRLUME_FORBID_EXTERNAL_CAMERAS` | Overrides `forbid_external_cameras` in `settings.conf`. | off |
| `IRLUME_IGNORE_LID_STATE` | Set `1` to skip reading systemd-logind `LidClosed` state and skip starting the persistent systemd-logind D-Bus monitor on `irlumed` (escape hatch for faulty ACPI lid switches; keeps built-in cameras selectable even when the lid reports closed). | off |
| `IRLUME_LOGIND_MONITOR` | Set `0` to disable the persistent `systemd-logind` D-Bus monitor (`LidClosed` with asymmetric `500 ms` close debounce and `PrepareForSleep(false)` wake hooks) and fall back to bounded one-shot `Properties.Get` queries per authentication. | on |
| `IRLUME_RESUME_OPEN_BACKOFF` | Set `0` to disable the bounded (`10 s`) exponential (`50 -> 100 -> 200 -> 250 ms`) camera-open retry window after host resume for transient sensor power-on errors (`ENODEV`, `ENOENT`, `EIO`, `EAGAIN`, `ETIMEDOUT`, `ENOSPC`, `EPIPE`, `EPROTO`). | on |
| `IRLUME_OVERLAP_TPM_UNSEAL` | Set `0` to finish loading the enrollment before acquiring the camera lease. By default, Irlume can acquire the lease and open devices while the TPM unseals the template key on pinned or environment-overridden paths and automatic routes with one eligible ordinary pair. Split routes and multiple candidates stay serial. On the first managed concurrent attempt, `STREAMON` and rate establishment can also overlap the load. Both queues stay serviced while the load finishes and is authorized. If that outlasts the bounded frame discard, the attempt fails to the password without marking the cameras degraded, and a PAM verification `wait` line stops instead of retrying (a `wait unseal` line still retries). The request holds the lease while waiting for the load. Cancellation or expiry releases the lease before the loader drains. Irlume checks authorization, binding and policy before admitting frames, running detection or PAD, or matching. See [ADR-0029](../architecture/adr/0029-camera-selection.md#amendment-2026-12-19-bounded-tpm-unseal-overlap-with-stream-startup). | on |
| `IRLUME_DET_MODEL`, `IRLUME_MODEL`, `IRLUME_MESH_MODEL`, `IRLUME_BLAZE_MODEL` | Paths to detector, recognizer, FaceMesh, and BlazeFace weights. | `/etc/irlume/det.onnx`, `/etc/irlume/face.onnx`, `/etc/irlume/face_landmarks_detector.tflite`, `/etc/irlume/blaze_face_short_range.onnx` (packaged units use `/usr/share/irlume/models/...`) |
| `IRLUME_VIT_PAD_MODEL`, `IRLUME_PAD_IR_MODEL` | Paths to shipped PAD weights (ViT RGB and FLIR IR). | `/etc/irlume/liveness_vit.onnx`, `/etc/irlume/flir.onnx` (packaged units use `/usr/share/irlume/models/...`) |
| `IRLUME_MODEL_CACHE` | Overrides `model_cache` in `/etc/irlume/settings.conf` (`IRLUME_*` > `settings.conf` > default): set `0` to disable the host-local prepacked ONNX model cache under `/var/cache/irlume/onnx/` and fall back to in-memory `HashedModel` loading, or `1` to re-enable caching even when `model_cache=0` is saved in `settings.conf` ([ADR-0047](../architecture/adr/0047-host-local-prepacked-onnx-cache.md)). Ignored under LiteRT. | on |
| `IRLUME_MODEL_PREFETCH` | Set `0` to disable RAM-headroom-gated off-worker `POSIX_FADV_WILLNEED` page-cache prefetch of verified prepacked `model.onnx.data` files on host resume and authentication dispatch (requires `/proc/meminfo` `MemAvailable >= 2x` total prepacked data size). Ignored under LiteRT. | on |
| `IRLUME_IR_ADAPTER` | Path to an optional IR-adapter model (none ships; [ADR-0004](../architecture/adr/0004-per-enrollment-ir-adapter.md)). | `/etc/irlume/ir_adapter.onnx` |
| `IRLUME_RGB_DEVICE`, `IRLUME_IR_DEVICE` | Explicit camera-pair device nodes; both must be set. | auto |
| `IRLUME_IR_EMITTER` | Emitter override: `off`, or `unit:selector:b,b,...` (decimal or `0x` hex bytes). Validated against the USB descriptor, applied once per camera per process, bypasses `ir_emitter.conf`. | conf, else known-module table |
| `IRLUME_IR_EMITTER_CONF` | Alternate path for `ir_emitter.conf`. | `/var/lib/irlume/ir_emitter.conf` |
| `IRLUME_IR_FACEAUTH_REARM` | Set `0` to disable the once-per-stream-epoch first-frame `MSXU_FACE_AUTHENTICATION` D1 re-arm workaround on `640x360` at `<= 15 fps` IR streams (some Realtek firmware drops a pre-`STREAMON` D1 strobe until re-issued once after the first frame arrives; re-checks privacy, lease, and `#159` safety without changing the saved restore bytes). | on |
| `IRLUME_IR_REALTEK_CROP` | Set `0` to disable stripping the 34 trailing firmware metadata rows (`340x374` to `340x340`) on fd-verified Realtek IR cameras (`0bda:5690`, `5691`, `5694`, `5696`, `58c7`, `58c8`, `58f3`). `RsDMFTIR64.dll` performs this `340x374` to `340x340` `L8` rewrite on its `YUY2 -> L8` pin bridge; `irlume` currently applies the strip conservatively to native 8-bit greyscale (`GREY`/`Y8`/`Y800`) streams only (leaving `YUYV` IR streams untouched). When active, the strip runs before `V4L2_CID_CAMERA_SENSOR_ROTATION` orientation and applies consistently to decoded IR frames, emitter-setup burst measurements, burst statistics, and flat-cross shadow snapshots while keeping strict format-provenance validation. | on |
| `IRLUME_IR_SUNPLUS_CROP` | Set `0` to disable the centered `400x400` `YUYV` to `340x340` `L8` IR border crop (`30` px margin on all four sides) on fd-verified SunplusIT `uvcvideo` IR cameras (`04f2:b5ac`, `04f2:b5cf`, `04f2:b613`, `04f2:b615`, `5986:2106`, `5986:2117`, `5986:211a`, `5986:2123`), matching the identical `BIT1_CROP_YUY2_TO_L8` table in `SpITIRDmft64.dll` and `SpITIRMft64.dll`. Non-`YUYV` formats and non-`400x400` geometries are untouched. When active, the center crop runs before `V4L2_CID_CAMERA_SENSOR_ROTATION` orientation and applies consistently to decoded IR frames, emitter-setup burst measurements, burst statistics, ambient subtraction, and flat-cross shadow snapshots while keeping raw `400x400` `YUYV` format provenance and raw-sensor registration coordinate compatibility intact. | on |
| `IRLUME_LOG_EMITTER_WRITES` | Set `1` to log each emitter read/write and undo-record event with node name and returned bytes. | off |
| `IRLUME_RGB_MOIRE_MAX` | Per-camera ceiling for the screen-replay moire cue. | `28` |
| `IRLUME_RGB_BLC` | Master kill switch overriding `rgb_blc` in `/etc/irlume/settings.conf`: set `0` to leave `V4L2_CID_BACKLIGHT_COMPENSATION` untouched (`keep`, zero V4L2 BLC ioctls during RGB sessions even with `IRLUME_LOG=debug` enabled, overriding `IRLUME_RGB_BLC_POLICY`, `rgb_blc_policy`, and schema-v3 `preferred_rgb_blc`; explicit `irlume camera diagnostics` still reads all RGB controls read-only). When `1` (default), RGB sessions follow `rgb_blc_policy` / `cameras.d` v3 `preferred_rgb_blc` (`auto` by default) and restore any displaced value on session drop, best-effort (restoration may be skipped or fail if capture has not quiesced or the lease is invalid). | on |
| `IRLUME_RGB_BLC_POLICY` | Overrides `rgb_blc_policy` in `/etc/irlume/settings.conf` and shipped schema-v3 `preferred_rgb_blc` when `rgb_blc=1` (precedence: `rgb_blc=0` kill switch > `IRLUME_RGB_BLC_POLICY` > `settings.conf rgb_blc_policy` > `cameras.d` v3 `preferred_rgb_blc` when `profile_rgb_blc=auto` > compiled `auto`): `auto` boosts only cameras whose valid hardware `GET_DEF` is `0` up to `min(2, maximum)` and leaves `GET_DEF >= 1` (or out-of-range `GET_DEF`) untouched; `boost` forces `min(2, maximum)`; `keep` skips all V4L2 BLC ioctls during RGB sessions; `zero` writes hardware `0` (only when `minimum == 0`) with best-effort RAII restore on close (restoration may be skipped or fail if capture has not quiesced or the lease is invalid; verify afterward with `v4l2-ctl --get-ctrl=backlight_compensation`) and mutation-gated closed-loop RGB settle (up to 6 extra frames / `300 ms` cap only when BLC actually mutated hardware; `0 ms` when untouched). Invalid values (including `off`, `0`, `1`) fall back safely to `auto`. Permanent `zero` overrides require two-sided PAD verification (genuine plus print/screen attacks). | `auto` |
| `IRLUME_RGB_FIXED_FRAMERATE` | Set `0` to leave `V4L2_CID_EXPOSURE_AUTO_PRIORITY` untouched instead of temporarily clearing it to `0` and restoring it on session drop, best-effort (restoration may be skipped or fail if capture has not quiesced or the lease is invalid; useful in dim rooms where locking frame rate forces shorter exposures and higher sensor gain or grain, degrading RGB PAD scores). | on |
| `IRLUME_RGB_AUTO_EXPOSURE` | Set `0` to leave `V4L2_CID_EXPOSURE_AUTO` untouched when a prior application left RGB in manual exposure (by default, manual exposure is temporarily switched to aperture priority or auto and restored on session drop). | on |
| `IRLUME_RGB_ANTIFLICKER` | Set `0` to leave `V4L2_CID_POWER_LINE_FREQUENCY` untouched when disabled (by default, disabled anti-flicker is temporarily switched to auto if advertised by `VIDIOC_QUERYMENU` and restored on drop; explicit 50 Hz and 60 Hz settings are never overridden). | on |
| `IRLUME_RGB_AUTO_FOCUS` | Set `0` to leave `V4L2_CID_FOCUS_AUTO` untouched when disabled (by default, continuous autofocus is temporarily enabled and restored on session drop). | on |
| `IRLUME_RGB_AUTO_WB` | Set `0` to leave `V4L2_CID_AUTO_WHITE_BALANCE` untouched when disabled (by default, auto white balance is temporarily enabled and restored on session drop). | on |
| `IRLUME_RETAINED_PROBE_BURST` | Set `0` to disable reusing validated post-flush probe frames in Sample 1 of paired capture while keeping ADR-0021 rate amortization active ([ADR-0021](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-16-retain-validated-post-flush-probe-frames-and-opt-in-parallel-pair-startup)). | on |
| `IRLUME_DRAIN_RETENTION` | Set `0` to disable retaining validated RGB and IR frames drained during inter-vote paired processing (`process_pair_while_draining`) and validated RGB frames drained during IR Face-AE ROI settle (`drain_pair_for_roi_settle`) for reuse at the start of the next burst, independent of `IRLUME_RATE_AMORTIZATION` and `IRLUME_RETAINED_PROBE_BURST` ([ADR-0021](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-19-inter-vote-drain-retention-during-paired-processing), [ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md)). | on |
| `IRLUME_ADAPTIVE_IR_FLUSH` | Set `0` to keep the fixed 5-frame IR startup flush on warm amortized probes instead of skipping it after an unparked, drop-free cold full 30-delta fill proved frames `0..=5` meet the IR rate floor ([ADR-0021](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-24-empirical-zero-transient-ir-startup-flush-on-warm-probes)). Also disabled when `IRLUME_RATE_AMORTIZATION=0`. | on |
| `IRLUME_PARALLEL_STREAM_START` | Defaults to concurrent RGB and IR stream activation (`ParallelWithRgbFallback`) on non-split UVC pairs with distinct streaming endpoints, and to IR-first `VIDIOC_STREAMON` (`IrBeforeRgbWithFallback`) on fd-bound Logitech BRIO (`046d:085e`) shared VideoControl pairs, with automatic one-shot RGB-first fallback and process-local blocklisting on recoverable UVC startup errors. A first-frame watchdog expiry (`IRLUME_FIRST_FRAME_TIMEOUT_MS`) is not one of them: the request fails without fallback or blocklisting, so a pair that stays silent only when both streams start together can time out again on later requests. Set `0` to force RGB-first startup unconditionally, for example on such an order-sensitive pair (the watchdog stays on; the capture schedule does not change); set `1` to force `ParallelWithRgbFallback` on non-split pairs without distinct USB descriptor context or on BRIO ([ADR-0021](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-19-default-parallel-pair-startup-for-distinct-streaming-endpoints), [amendment 2026-12-20](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-20-first-frame-watchdog-expiry-ends-parallel-startup), [amendment 2026-12-23](../architecture/adr/0021-rate-evidence-amortization.md#amendment-2026-12-23-fd-scoped-ir-first-streamon-for-logitech-brio-paired-rate-startup)). | on (distinct UVC pairs; BRIO IR-first) |
| `IRLUME_USB2_BANDWIDTH_NV12` | Set `0` to disable automatic uncompressed `NV12` preference on unqualified USB 2.0 composite RGB+IR cameras whose passive UVC descriptors show `YUYV + IR` above the conservative `3,072 B/uframe` pair threshold (one High-Speed isochronous endpoint maximum) while `NV12 + IR` fits at their factory intervals (never auto-selects `MJPG` and preserves any existing `ConcurrentQualified` `YUYV` record). | on (unqualified USB 2.0 composite pairs) |
| `IRLUME_PROFILE_RGB_FORMAT` | Set `0` or `ignore` to ignore shipped ADR-0023 schema v2 `[capture].preferred_rgb_format` preferences from `/usr/share/irlume/cameras.d` and fall through to automatic USB 2.0 `NV12` bandwidth selection and the compiled `[YUYV, NV12, MJPG]` order ([ADR-0045](../architecture/adr/0045-bounded-rgb-mjpg-decode.md#amendment-2026-12-25-profile-rgb-format-rollback-valve-and-doctor-reporting)). Any other value leaves profile RGB format preferences enabled (`auto`). Explicit diagnostic `--rgb-format` overrides remain unaffected. `irlume doctor` queries `irlumed`'s observed `profile_rgb_format` setting first (authoritative when running, covering both daemon env overrides and `/etc/irlume/settings.conf`), falling back to `IRLUME_PROFILE_RGB_FORMAT` in the invoking shell over `/etc/irlume/settings.conf` when `irlumed` is stopped, older, or unreachable (timeout, denied, or unexpected reply), distinguishing `IRLUME_PROFILE_RGB_FORMAT=0` or `ignore` from `settings.conf profile_rgb_format=ignore`. | on |
| `IRLUME_PROFILE_RGB_BLC` | Set `0` or `ignore` to suppress shipped ADR-0023 schema v3 `[capture].preferred_rgb_blc` preferences from `/usr/share/irlume/cameras.d` and fall through to compiled `auto` when no higher-priority `rgb_blc=0` kill switch or explicit `rgb_blc_policy` applies ([ADR-0023](../architecture/adr/0023-camera-profile-layer.md#amendment-2026-12-26-schema-v3-optional-rgb-backlight-compensation-preference)). Explicit `rgb_blc=0` kill switches and `rgb_blc_policy` overrides always take precedence over profile BLC preferences. `irlume doctor` queries `irlumed`'s observed `profile_rgb_blc`, `rgb_blc`, and `rgb_blc_policy` settings first (authoritative when running, covering both daemon env overrides and `/etc/irlume/settings.conf`), falling back to invoking-shell environment variables over `/etc/irlume/settings.conf` when `irlumed` is stopped, older, or unreachable (timeout, denied, or unexpected reply), distinguishing active profile BLC from daemon env override (`IRLUME_PROFILE_RGB_BLC=0/ignore`), local shell `IRLUME_PROFILE_RGB_BLC=0` vs `IRLUME_PROFILE_RGB_BLC=ignore`, `settings.conf profile_rgb_blc=ignore`, `rgb_blc=0`, explicit `rgb_blc_policy`, older daemons predating schema v3, and unverified unreadable `settings.conf` states. | on |
| `IRLUME_RGB_ZOOM_RESET` | Set `0` to leave `V4L2_CID_ZOOM_ABSOLUTE` untouched during RGB sessions (by default, wide-angle reset restores the prior zoom value on session drop). | on |
| `IRLUME_RGB_ROI_RESET` | Set `0` to leave UVC 1.50 `V4L2_CID_UVC_REGION_OF_INTEREST_*` untouched during RGB sessions on Linux `>= 6.15` (by default, a stale non-default ROI on single-streaming-interface RGB cameras is reset to live post-`STREAMON` `DEF` and restored via pure RAII on session drop; an uncatchable `SIGKILL` leaves factory `DEF`). | on |
| `IRLUME_IR_ZOOM_RESET` | Set `0` to leave `V4L2_CID_ZOOM_ABSOLUTE` untouched during IR sessions (by default, wide-angle reset restores the prior zoom value on session drop or after privacy-refusal quiescence). | on |
| `IRLUME_IR_FACE_ROI` | Overrides `ir_face_roi` in `/etc/irlume/settings.conf`: set `0` to disable all native-IR UVC 1.50 Face-AE ROI (`V4L2_CID_UVC_REGION_OF_INTEREST_*`) on Linux `>= 6.15`, including both proactive Round-1 and reactive washout ROI ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md)). | on |
| `IRLUME_IR_FACE_ROI_PROACTIVE` | Overrides `ir_face_roi_proactive` in `/etc/irlume/settings.conf` (`IRLUME_*` > `settings.conf` > default): set `0` to disable proactive Round-1 native-IR Face-AE ROI on clean `RgbPadPending` managed concurrent authentication and `VerifyTest` rounds while keeping reactive washout-only ROI active ([ADR-0048](../architecture/adr/0048-washout-only-ir-face-roi.md#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)). Also disabled when `ir_face_roi=0` or `IRLUME_IR_FACE_ROI=0`. | on |
| `IRLUME_BRIO_IR_REOPEN_WARMUP` | Set `0` to disable the Logitech BRIO (`046d:085e`) IR auto-exposure reopen warmup (by default, reopening a BRIO IR stream under `uvcvideo` within `2.5 s` of its previous close discards remaining warmup frames up to `24` sound frames in the epoch, clearing retained probe frames and draining paired RGB non-stalling; cold starts, idle reopens `>= 2.5 s`, full 30-delta rate fills, and non-BRIO cameras add `0` discards). | on |
| `IRLUME_AE_OSCILLATION_RETRY` | Set `0` to disable the auto-exposure retry during concurrent capture. Each stream needs at least 3 valid face brightness readings to contribute. A standard deviation above 12 luma units over the latest 3 to 10 readings in either RGB or raw IR permits one retry per request within the held-pair budget. Eligible refusals are `NoFace` and `Uncertain`; spoof, unmeasurable exposure, dark-IR and PAD failures are excluded. | on |
| `IRLUME_SPECULATIVE_IDENTITY` | Set `0` to disable overlapping Vote-4 ArcFace identity inference across Vote-5 V4L2 capture inside the managed concurrent PAD collector ([ADR-0020](../architecture/adr/0020-managed-concurrent-pad-collection.md#amendment-2026-12-19-overlap-vote-4-identity-inference-across-vote-5-capture)). | on |
| `IRLUME_TRACKED_ROI_DETECT` | Set `0` to disable 2x tracked-ROI dynamic-shape YuNet face detection on Votes 2 to 4 of managed concurrent authentication (Vote 1 and Vote 5 always run full-frame `640x640`; zero-face, multi-face, or interior crop-edge detections fall back to full-frame on the same frame before BlazeFace rescue, and LiteRT always runs full-frame). | on |
| `IRLUME_ENROLL_BLUR_GATE` | Set `0` to disable the enrollment RGB face sharpness gate (3x3 Laplacian variance floor `15.0`); authentication sharpness and contrast remain telemetry-only either way. | on |
| `IRLUME_IR_AMBIENT_SUBTRACT` | Set `1` to enable experimental motion-compensated lit-minus-ambient IR subtraction (translation-aligned in capture plus landmark-aligned affine subtraction on D1 ambient partner frames, keeping raw lit saturation evidence untouched). Changes IR frames seen by the matcher, so re-enroll after toggling ([ARCHITECTURE.md](../architecture/ARCHITECTURE.md)). | off |
| `IRLUME_TCTI` | Pins a TPM transport with no fallback (for example `device:/dev/tpmrm0`). Template keys seal and load through it even without a device node; if unreachable, enrollment fails naming `IRLUME_TCTI` (never its value) instead of writing plaintext. | `device:/dev/tpm0`, falling back to `device:/dev/tpmrm0` ([ADR-0026](../architecture/adr/0026-raw-tpm-device-transport.md)) |
| `IRLUME_PCRS` | Comma-separated PCR list for literal TPM seals (without a pcrlock policy covering PCRs 0 to 7, omitting all of them leaves a signed Tier 1 envelope as-is). | `7` |
| `IRLUME_SRK_HANDLE` | Persistent SRK hex handle (`0x81000000` to `0x817fffff`) if the default collides. The DA-exempt key ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md) section 3) uses the next handle (or previous for `0x817fffff`). Invalid or out-of-range values leave the DA-exempt key unpersisted. Startup evicts an unused original key only after a fresh derivation confirms ownership and no envelope has been under it since a start in an earlier boot. | `0x81010002` |
| `IRLUME_METHOD_CONF` | Alternate path for `/etc/irlume/method`. | `/etc/irlume/method` |
| `IRLUME_GRACE_MS` | Explicit authentication admission window override (`0` to `60000` ms; `0` keeps legacy single-attempt behavior). | `15000` login/lock, `10000` privileged |
| `IRLUME_FIRST_FRAME_TIMEOUT_MS` | First-frame startup watchdog budget for authentication captures while an authentication window is active (`1` to `60000` ms; values above `60000` clamp to `60000`; clipped by the active grace window; inactive when `IRLUME_GRACE_MS=0` or `settings.conf` `grace_ms=0`; `0` disables the watchdog and restores the multi-window warm-up retry budget and the timeout-driven parallel startup fallback; invalid values fall back to the default). Expiry fails the request with `StartupTimedOut` and does not trigger the RGB-first fallback of `IRLUME_PARALLEL_STREAM_START`. The watchdog clips poll waits and is checked when driver calls return; it does not interrupt a blocked driver call. Enrollment and camera diagnostics never arm this watchdog. | `5000` |
| `IRLUME_TUI_CONFIG` | Alternate path for per-user `irlume tui` display preferences (`mode`, `checklist_dismissed`, `high_contrast`, and `split_ratio_pct` clamped to `35..=70` only; empty string disables persistence). Never read by `irlumed` and holds no security policy or secrets. | `$XDG_CONFIG_HOME/irlume/tui.toml` (else `~/.config/irlume/tui.toml`) |

For `IRLUME_TCTI` without a device node, `irlume doctor`'s TPM check passes when `irlumed` reports reading the TPM through the transport (as root), fails with `irlumed`'s reason if it cannot, and reports unknown when the caller cannot query it.

Per-camera cue tuning and IR capture debug variables live in [Logs and pipeline tracing](TRACING.md#per-camera-cue-tuning-and-ir-debug-variables). Sandbox environment overrides for development and tests live in [DEVELOPMENT.md](../architecture/DEVELOPMENT.md).

## Anti-spoofing (PAD) models

irlume ships two presentation-attack detection (PAD) models: ViT for RGB and FLIR for infrared. Both run by default. A face grant requires usable PAD evidence for the route taken:

| Face authentication route | Required PAD evidence |
|---|---|
| Paired RGB+IR with a visible RGB face | ViT RGB and FLIR IR (even when identity matches on IR) |
| RGB-only convenience (screen unlock only) | ViT RGB |
| Automatic dark authentication (paired capture, no RGB face) | FLIR IR |
| [Experimental IR-only sensor policy](EXPERIMENTAL-MODES.md#experimental-ir-only-sensor-policy) | FLIR IR |

`loaded` in daemon health checks means a model is available, not that it evaluated a specific attempt. A PAD model can veto an otherwise live result, never authorize a grant on its own.

At startup and after a worker panic, the Hybrid backend checks each enabled model against the release checksums for its role in `models/SHA256SUMS` and loads the bytes it checked. A mismatch warns by default. With `IRLUME_MODELS_STRICT=1`, a rejected PAD model stays unavailable ([ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md#amendment-2026-11-17-startup-checks-and-required-pad)).

Diagnostic switches `IRLUME_PAD_IR=0` (`pad_ir=0`) and `IRLUME_PAD_VIT=0` (`pad_vit=0`) take effect after restarting `irlumed`. Disabling a required model never waives its requirement: affected routes fall back to password without marking a spoof verdict ([ADR-0019](../architecture/adr/0019-fail-closed-pad-availability.md#decision)).

Third-party model loading was removed ([ADR-0015](../architecture/adr/0015-remove-thirdparty-model-lane.md)). Historical measurements live in [docs/pad-results/](../pad-results/) and [docs/recognition-results/](../recognition-results/).

## IR emitter configuration

Most Windows Hello cameras need no manual emitter setup: irlume applies the validated control automatically on every capture.

If IR frames remain dark on a camera with a working emitter, inspect first and then probe:

```sh
sudo irlume ir-setup --dry-run   # lists extension units; writes nothing
sudo irlume ir-setup
```

> [!WARNING]
> `irlume ir-setup` writes to camera firmware controls. Before v0.7.1, automatic brute-force probing permanently damaged a reporter's camera ([#159](https://github.com/archledger/irlume/issues/159)). `ir-setup` now runs only when you invoke it directly.

How `ir-setup` protects your hardware:

- Addresses Microsoft's documented camera-control extension unit first, and only when it is absent or yields no working emitter control checks two explicitly allowlisted, isolated vendor IR LED controls (SunplusIT `{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}` selector `0x02` and Realtek ISP Extended `{26B8105A-0713-4870-979D-DA79444BB68E}` selector `0x0E`) after verifying exact GUID, `bmControls` bit, `#159` safety denylist, `GET_LEN`, and `GET_INFO`.
- Builds payloads from the camera's own control defaults or advertised capabilities (Microsoft XU `GET_DEF`/`GET_MAX` and Realtek ISP Extended `GET_DEF`/`GET_MAX`), or uses the vendor-documented fixed toggle byte (`0x65`) for SunplusIT IR LED selector `0x02` (never guessed byte patterns).
- Accepts a control only when frames brighten on apply and dim again on restore. Stops immediately on any camera error or dropped frame without retrying other controls.
- Saves an undo record in `/var/lib/irlume/ir-emitter-journal/` before writing and clears it only after verifying the original bytes read back. After a crash or power loss, the next capture restores those bytes; `irlume doctor` reports any pending undo record (including under `IRLUME_IR_EMITTER=off`).
- Records only which control worked, never raw payload bytes, so future captures rebuild values from the camera.

Set `IRLUME_LOG_EMITTER_WRITES=1` to print each emitter read, write, camera response, and undo-record event in order.

### Vendor-documented manual override

If your vendor documents an extension-unit control that irlume cannot discover, pass it explicitly:

```sh
IRLUME_IR_EMITTER=unit:selector:b,b,b
```

Use only values documented by the camera vendor; never guess bytes ([#159](https://github.com/archledger/irlume/issues/159)). Before writing, irlume checks that the USB descriptor publishes that unit and selector, `GET_INFO` allows writes, payload length matches `GET_LEN`, and `GET_CUR` responds. Targets on the `#159` safety denylist (known USB DFU bootloader VID:PIDs and vendor extension units that expose raw MCU memory, ASIC register, SPI flash/DFU, raw EEPROM, or forced device-reboot writes) are refused even when published in the USB descriptor. Any failed check or syntax error refuses to write without falling back to built-in discovery; unset the variable to restore built-in behavior. The override is applied at most once per camera per daemon run (fixing [#179](https://github.com/archledger/irlume/issues/179)).

## Enrollment and recovery authorization

Non-root account owners must complete an OS polkit authorization dialog for sensitive enrollment and recovery operations across the CLI, TUI, and direct socket clients:

| Operation | Polkit action | Notes |
|---|---|---|
| `enroll`, `enroll --reset`, `profiles add-scan` | `org.irlume.enroll` | Each request needs fresh approval. Successful `--reset` keeps the template key and recovery setup; failed or canceled captures keep existing enrollment. |
| `profiles delete --profile ...` (whole profile), `profiles forget-model` | `org.irlume.enroll` | Removing the final profile also removes the added-cameras store (`cameras/<user>.json`, [ADR-0024](../architecture/adr/0024-multi-camera-enrollment.md)) and retires the template key and recovery passphrase. |
| `recovery setup`, `recovery forget` | `org.irlume.recovery-manage` | Dialog names account and operation only; no recovery passphrase is sent to polkit. |

Additional rules:

- **Unchanged operations:** Deleting individual scans (except a profile's final scan), renaming profiles or scans, and `recovery restore` (which verifies the existing recovery passphrase directly) do not require a new polkit prompt. Root retains administrative access throughout.
- **Agent requirement:** Install polkit and run a desktop authentication agent (or register `pkttyagent` in terminal sessions). Missing agents, denials, cancellations, and expired approvals leave enrollment and recovery files unchanged.
- **Daemon enforcement:** The daemon enforces these gates. Restart `irlumed` after upgrading; an older daemon does not enforce newer gates even when called by a newer client, and rollback leaves recovery envelopes and retry records intact.
- **Retry counter reset:** Face retry limits are managed separately via `irlume retry status` and `irlume retry reset` (see [Retry accounting](RETRY-ACCOUNTING.md)).
