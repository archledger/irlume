# Experimental and private modes

Dual RGB+IR authentication with the Hybrid backend (ONNX Runtime and TFLite) is the default, supported path for regular installations. This reference documents opt-in experimental and private qualification modes.

## Experimental IR-only sensor policy

Dual RGB+IR authentication remains the default. Machine owners can explicitly opt into an experimental IR-only sensor policy. It is not a hardware or security qualification claim (see [IR-only qualification](../security/IR_ONLY_QUALIFICATION.md)).

### Inspect policy and prerequisites

Check the currently saved and daemon-observed policy without opening any camera or changing settings:

```sh
irlume auth sensor status
```

While the default dual RGB+IR policy is active, `irlume auth sensor preflight` refuses because it validates an already-selected IR-only policy rather than probing a dual-policy host. Do not switch to IR-only solely to test readiness; verify this non-mutating prerequisite checklist before opting in:

- An explicit camera pair is configured via `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` or saved `rgb`/`ir` entries in `/etc/irlume/cameras.conf` (auto-discovered pairs and legacy `capture_mode.*` keys do not qualify).
- The IR camera uses a supported interface layout (an isolated USB IR interface, or the exact four-node shared-interface layout described below; paired-device support in `irlume doctor` or `irlume camera census` is separate from experimental IR-only readiness).
- The account has a compatible IR enrollment bound to that configured camera (check `irlume profiles list`), and `irlume doctor` reports the required recognizer models and mandatory FLIR IR PAD model ready.

### Configure an explicit camera pair and opt in

Experimental IR-only requires an explicit camera pair via `IRLUME_RGB_DEVICE` and `IRLUME_IR_DEVICE` or saved `rgb`/`ir` entries in `/etc/irlume/cameras.conf`. After confirming the checklist above, pin the pair, opt in, and then run `irlume auth sensor preflight` to verify the selected IR-only policy without opening a camera:

```sh
sudo irlume set-cameras RGB_NODE IR_NODE   # replace with verified image nodes, not metadata nodes
sudo irlume auth sensor ir-only --yes      # opt in (writes face_sensor_policy=ir-only-experimental)
irlume auth sensor preflight               # verify the selected IR-only policy (camera-free)
sudo irlume auth sensor dual               # restore the default at any time
```

A passing preflight confirms only that IR-only is selected and that the daemon found the configured IR target, its enrolled camera binding, compatible enrollment and recognizer models, and the mandatory FLIR IR PAD model. It does not guarantee that capture will finish within the service window or that login is qualified. Older daemons, unknown readiness values, and missing prerequisites fail closed to the password. Preflight separates missing configuration, missing endpoints, unavailable identity metadata, changed targets, and unsupported interface layouts; repeating `set-cameras` cannot fix an unsupported interface layout.

### Scope and runtime behavior

- Writes `face_sensor_policy=ir-only-experimental` to `/etc/irlume/settings.conf`. Missing settings select dual; malformed or unreadable settings disable face authentication until repaired.
- Opens only the configured, enrollment-bound IR image endpoint and its exact optional metadata companion. Never probes RGB, never falls back to RGB, and adds no startup or background camera opens.
- Supported interface layouts: an enrolled IR image node on an isolated USB IR interface, or the exact four-node shared-interface layout (RGB image at index 0, same-name metadata at index 1, IR image at index 2, same-name metadata at index 3, as reported for the Logitech BRIO), plus compatible IR templates and mandatory FLIR PAD. Any other shared-interface layout is refused.
- Startup measures the full 30-interval rate window before spending up to 10 additional dequeues on a slow-starting stream. Rate-floor and continuity checks still apply.
- Independent of sequential or concurrent capture schedule (`CaptureMode`), PAM `Method`, and privileged per-attempt consent. Does not reset retry history; password fallback stays available.

## Private LiteRT backend qualification

Regular public packages use the Hybrid backend (ONNX Runtime and TFLite). The private Debian 12 `amd64` LightDM qualification lane builds a capable `irlume` base package alongside a separate `irlume-litert-backend` payload.

> [!NOTE]
> `irlume-litert-backend` is not a public installation option. Installing it alongside its matching base does not switch the backend to LiteRT, change PAM wiring, or move existing enrollments.

Rules for qualified private installations:

- Verify password sign-in and administrator recovery before running [inference backend commands](COMMANDS.md#inference-backend).
- Every account needs a separate LiteRT enrollment. Switching back to Hybrid restores the original Hybrid enrollment without deleting the LiteRT enrollment.
- Preview 1 is not an upgrade or enrollment migration source; restore the verified stable setup before using a new LiteRT v1 install.
- Never replace a capable package with an older stable-only package while LiteRT state or a pending account-wide removal exists. Follow the [guarded downgrade procedure](../security/LITERT_OPT_IN_QUALIFICATION.md#rollback-and-legacy-downgrade).
