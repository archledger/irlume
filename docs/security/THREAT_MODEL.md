# Threat model & security requirements

Goal: **meet or beat Windows Hello.** Targets follow NIST SP 800-63B-4 even if formal certification stays optional.

## At a glance

| Threat class | Primary controls | Explicit boundary / caveat |
|---|---|---|
| **Biometric false match** | Single fixed threshold targeting FMR ≤ 1×10⁻⁴ across demographic groups; multi-stage fusion/IR fallback | Recognizer benchmarks (`~10×` AuraFace FAR spread; `≈0.69` uniform threshold) do not yet prove full deployed acceptance-rule FMR; see [`FAIRNESS.md`](FAIRNESS.md) and [Acceptance-rule evidence limits](#acceptance-rule-evidence-limits) |
| **Presentation attacks (spoofs)** | Mandatory fail-closed PAD: physical IR cues + ViT RGB and FLIR IR deny-only models (`ADR-0013`, `ADR-0019`) | Glossy 850 nm vinyl prints defeat the physical cues alone (`98.6% APCER` on 2026-06-30) and are stopped by the FLIR PAD model; 3D masks and active-IR spoofs remain residual risk (`ADR-0001`) |
| **Virtual camera / USB injection** | `verify_pinned` allowlist: physical bus origin (always on), plus optional `vid:pid` pin (`IRLUME_CAMERA_PIN`) and `removable=fixed` gate | Defeats userspace virtual cameras (`v4l2loopback`, OBS); malicious USB hardware forging descriptors (`CVE-2021-34466` class) needs cryptographic camera attestation (out of scope for V1.0) |
| **At-rest template & secret theft** | `0600` root files, AES-256-GCM envelopes, TPM PCR sealing (Tier 2 pcrlock / Tier 3 PCR 7), zeroized secrets | TPM binds the boot chain, not an unencrypted root filesystem; full-disk encryption unlocked by a passphrase or PIN is required for offline protection ([`SECURITY_AT_REST.md`](SECURITY_AT_REST.md)) |
| **Remote / non-seat camera use** | `pam_irlume` remote-session stand-down, LightDM private PAM view, logind `ACTIVE_UID` seat gating | Cannot distinguish remote-control software attached to `:0` or GNOME Remote Login when `PAM_RHOST` is absent; see [Remote sessions](#remote-sessions) |
| **Brute force & socket DoS** | Durable 50-request ceiling, 5/30 s short cooldown, 64-slot socket cap (16 root-reserved, 12/non-root uid) | Attempt counter stays in software (`ADR-0034`); does not resist root or offline state rollback |
| **Compromised live root / kernel** | Systemd sandboxing, optional AppArmor profile, `SO_PEERCRED` checks | **Root on the live machine is the trust boundary** (no TEE/VBS enclave isolation; root can bypass PAM directly or request fingerprint keyring unlock, though face grants still require a daemon-verified live match) |

## Targets

- **FMR ≤ 1×10⁻⁴ across all demographic groups** at a single **fixed** threshold (ISO/IEC 19795-1). AuraFace's score scale differs from `buffalo_l`: derive the threshold from a genuine/impostor ROC instead of porting `buffalo_l`'s customary `0.60`.
  - **Measured status:** AuraFace shows a `~10×` per-group FAR spread; a single threshold meeting FMR ≤ 1×10⁻⁴ for every group needs `≈0.69` in that benchmark. Recognizer results do not establish the FMR of the deployed acceptance rule. Password fallback preserves recovery after refusal; it does not bound false matches that already granted. See [`FAIRNESS.md`](FAIRNESS.md) for the per-group table and policy.
- **PAD mandatory**, targeting **IAPAR < 0.07** (ISO/IEC 30107-3 Clause 13).
- **Biometric is one MFA factor only**, with a mandatory non-biometric fallback.
- **No network calls in the auth loop.** Templates and secrets stay local and root-owned (`0600`). Secondary multi-camera stores also use an encrypted envelope in an owner-only file inside the `0700` state directory.
- **No telemetry through a bundled library.** The bundled ONNX Runtime is irlume's build without Microsoft's telemetry provider, gated in the build, in CI, and in every lane that bundles it (`ADR-0044 §2`).
  - No irlume program enables telemetry in any ONNX Runtime it loads: the loader disables the provider's events in the environment it commits, and `irlume`, `irlumed`, and the vision, auth, and daemon crate tests set `ORT_DISABLE_TELEMETRY=1` before initialization (`ADR-0044 §1`).
  - Unshipped examples under `crates/irlume-auth/examples` do not set `ORT_DISABLE_TELEMETRY=1`; when run against a runtime that includes the provider, one can let the provider's single initialization event through.

## Acceptance-rule evidence limits

After capture, liveness, PAD, and enrollment-floor checks pass, the face matcher evaluates these acceptance arms:

| Assessment path | Identity acceptance arms |
|---|---|
| RGB face, non-sequential pair | RGB-primary, then weighted RGB/IR fusion, IR fallback, or calibrated IR centroid |
| RGB face, sequential pair | IR fallback or calibrated IR centroid; RGB-primary and fusion cannot grant |
| No RGB face, IR face in a scene not conclusively lit | Dark-path liveness/PAD and the stricter IR best-template or centroid threshold |

Purpose-specific consent applies before returning a grant. A below-threshold identity result is not presence-retryable; separate requests still need their own attempt and rate-limit analysis.

**Fusion calibration gap:** Fusion uses legacy fixed sigmoid coefficients and a brightness-weighted mean whose IR coefficients came from the retired adapter space. Current-pipeline probability calibration and a full-rule FMR bound have not been established. A `prob` value of `0.50` is a score threshold, not a demonstrated 50% probability of identity. Adding this arm expands possible acceptance even though the other thresholds are unchanged. See [`fusion.rs`](../../crates/irlume-core/src/fusion.rs).

**Full-rule evaluation requirement:** An accuracy claim requires evaluating the complete deployed rule with its actual model/calibration spaces, template and profile counts, capture conditions, and request protocol. Marginal RGB/IR benchmarks or an assumption of independent modalities do not establish that combined result. FMR, PAD resistance, and non-biometric fallback are separate requirements in [NIST SP 800-63B-4, section 3.2.3](https://pages.nist.gov/800-63-4/sp800-63b.html#biometric). This documents an evidence gap; it does not quantify a new false-accept rate or change the runtime decision rule.

**Experimental IR-only policy:** Dual sensor use remains the default, and a malformed or unreadable policy fails closed. The separate opt-in experimental IR-only route:

- Restricts capture to the configured canonical IR image endpoint and its exact optional metadata companion.
- Requires the enrollment camera binding, compatible IR templates, and mandatory FLIR PAD, and never probes or falls back to RGB.
- Does not change capture scheduling, PAM method, consent, service deadlines, or retry accounting.
- Narrows available evidence by omitting RGB cross-spectrum checks and remains subject to the separate [qualification protocol](IR_ONLY_QUALIFICATION.md); local development observations do not establish deployment assurance.

## Known Windows Hello bypass classes → our defenses

| Bypass | Root cause | irlume defense |
|---|---|---|
| **CVE-2021-34466** (CyberArk): inject a spoofed IR frame from a fake USB camera | Hello trusts any USB device as camera root-of-trust; descriptors unauthenticated | **Device pinning** (topology + descriptor + `fixed`) defeats *software* virtual-camera injection; a malicious *hardware* USB device needs crypto attestation (out of scope). See [Camera trust](#camera-trust-device-pinning). |
| Same, but real IR + arbitrary RGB ("SpongeBob") passes | Only IR validated, RGB ignored | **Cross-spectrum RGB↔IR spatial overlap**: face must align in both streams |
| Weak frame-transition liveness | Trivial transition check | **IR reflectance floor** + **center/edge brightness ratio** + **cross-spectrum overlap** |

## Camera trust: device pinning

Before reading any frame, the daemon verifies that the camera is the *expected physical device* to defeat **unprivileged software frame injection** (`v4l2loopback`, OBS virtual camera, and similar userspace stream sources). The check is an **allowlist** (the device must match the pin), not a blocklist, so it holds regardless of how a virtual source is constructed.

For each target `/dev/videoN`, `irlumed` resolves `/sys/class/video4linux/videoN/device` and checks:

1. **Physical bus origin:** The resolved path must trace to a real bus (`…/pci0000:00/…/usbX/…`), not a virtual or platform node. (Verified on the reference Zenbook: RGB `…/usb3/3-5/3-5:1.0`, IR `…:1.2`.)
2. **Pinned descriptor:** `idVendor`/`idProduct` must match the enrolled values (reference unit: `3277:0059`, Shinetech/ASUS FHD webcam), supplied per host through `IRLUME_CAMERA_PIN` on the daemon unit.
3. **Fixed removability:** The USB device's `removable` attribute reads `fixed` (built-in), rejecting hot-plugged external cameras. *Caveat:* `removable` comes from ACPI/hub data and is often `unknown` even for legitimate built-in cameras, so it is a supplementary signal rather than a sole gate; descriptor + topology pinning is the primary check.

**Boundary:**

- **Mitigated:** Userspace virtual-camera injection (the realistic remote/malware vector).
- **Not mitigated:**
  - A **root** attacker, who can rewrite sysfs or load a kernel module (and can already bypass PAM directly; root is the trust boundary).
  - A **malicious USB hardware device** (`CVE-2021-34466` class), which presents a real USB path and can forge any descriptor. Closing that vector requires cryptographic camera attestation, which is **out of scope for V1.0**.

### Implementation

`irlume-camera::verify_pinned` runs at the head of every `capture_rgb` and `capture_ir` call:

- The physical-bus check is always on with no configuration required.
- `IRLUME_CAMERA_PIN="vid:pid"` and `IRLUME_CAMERA_REQUIRE_FIXED=1` add per-host descriptor and removability pinning.
- `forbid_external_cameras=1` in `settings.conf` (env `IRLUME_FORBID_EXTERNAL_CAMERAS`) drives the same fixed-camera requirement, live-read per request.
- **CI test harness exception:** `IRLUME_TEST_ALLOW_VIRTUAL_CAMERA` names exact device paths (`v4l2loopback` nodes) allowed to skip the physical-bus check, and every use is logged. Because the daemon's environment comes from its root-owned systemd unit, setting it requires the same root the pin does not defend against, and a unit test pins the escape to exact-path matches.

### Split camera pairs (ADR-0032)

A split pair combines RGB and IR from two USB devices authorized together by an administrator. It stays disabled unless the machine owner opts in (`split_camera_pairs=experimental`, read at daemon start).

- The pin records each side's identity and exact USB location, and revalidates both sides before every capture. Replacement hardware presenting every recorded fact on the same port cannot be distinguished (`ADR-0032 §2`).
- Because split evidence comes from two sequential captures, a split grant requires an IR identity match and never rests on the RGB match.
- Following the Windows Hello sensor-group rule (an RGB-only and an IR-only camera combine only inside one chassis), both sides must report `removable: fixed` unless the owner sets `allow_external_split_cameras=1`. Replacing a built-in side requires opening the machine, while an external side can be swapped in seconds. Because `removable` is sometimes `unknown` on built-in hardware, those machines refuse split pairs until the owner explicitly decides.

## The Windows camera contract (#169)

Hello camera modules are designed and certified against Windows, making the Windows contract the closest hardware specification. Where irlume diverges, the divergence is deliberate.

### Exclusive control

Windows permits many frame consumers but only one controlling instance. Sharing-mode consumers must use the controlling application's media type and explicitly cannot change `KSPROPERTYSETID_ExtendedCameraControl` controls (the class Windows routes Hello camera control through), though the same specification allows them to touch legacy `VIDEOPROCAMP`-style and vendor-specific controls ([MediaCaptureSharingMode][ms-share], [MF FrameServer share modes][ms-frameserver]).

- **irlume's stand-down rule:** When the `/proc` scan sees another process holding the camera node, `ir_emitter::enable` stands down from the control write entirely (stricter than a Windows sharing consumer) and leaves the controlling app's configuration untouched. Capture proceeds or fails on its own terms; an unlit emitter degrades toward the password, which is fail-safe. irlume-vs-irlume exclusion is separate and kernel-enforced.
- **Production `/proc` blind spot:** Reading another process's `/proc/<pid>/fd` is gated by `PTRACE_MODE_READ_FSCREDS` (`proc_pid_fd(5)`, `ptrace(2)`). The packaged unit grants `irlumed` only `CAP_DAC_OVERRIDE` and `CAP_FOWNER`, which do not pass that gate, so holders in the user's desktop session (PipeWire, a browser) are invisible to the daemon.
- **Honest degradation:** The scan reports `ConsumerScan::permission_denied` instead of collapsing it into "no consumer"; the daemon logs the degradation once per process and proceeds (pre-#169 behavior with visibility added). Standing down on a blind spot would make every packaged capture inert. Closing the blind spot requires granting `CAP_SYS_PTRACE` (a privilege expansion on an auth daemon) or adding a separately confined observer; that decision is tracked in `#207`.

### Privacy indication for IR-only capture

irlume can illuminate a person with 850 nm light during authentication. Windows hardware certification ties visible indication to sensor capture, including IR-only streams: a visible-wavelength 850 nm illuminator may serve as the indicator itself (faint red glow), while invisible 940 nm designs must light a separate visible LED whenever the IR sensor is active ([camera privacy controls][ms-privacy]).

Because certification binds that obligation to the module's ISP rather than the host OS, certified modules indicate irlume's captures automatically. irlume never suppresses or controls indication, adds no software indicator (which certification distrusts), and inherits hardware behavior. Users of uncertified or external cameras should note that IR capture may be visually silent; `ir-setup` shutter handling and `irlume doctor` camera lines report what the user can see.

### Control state across power transitions

Windows powers camera components fully off in D3cold and preserves no control context. Its optional [UVC control cache][ms-cache] restores only a fixed list of ordinary `VIDEOPROCAMP` controls (brightness, contrast, and similar), excluding extension-unit state.

irlume therefore re-applies the emitter control at every capture and restores it on stream end; nothing below irlume undertakes to preserve that state on either OS. (`#168` tracks narrowing when within a capture the control is held.)

### What Linux does not reproduce

- **Vendor DeviceMFT:** Windows routes Hello controls through a vendor DeviceMFT that can translate or refuse them. Direct Linux extension-unit writes bypass any policy that component implements, and no Linux equivalent exists.
- **Enhanced Sign-in Security (ESS):** ESS is not "the same camera with a better application." It requires ESS-capable camera firmware under the inbox UVC driver, compatible chipsets, VBS with a protected memory pathway from camera to matcher, and an OEM-provisioned Secure Devices (SDEV) ACPI table ([ESS requirements][ms-ess]). Opening the same IR node on Linux does not approximate that trust path, and nothing in this document claims it does.

### UVC discovery since 0.7.1

Windows' UVC driver probes only descriptor-advertised controls and disables any control whose initialization queries fail ([extension-unit device requirements][ms-xu]), rather than sweeping unit/selector combinations or continuing past a failed selector. irlume's discovery adopted that model in 0.7.1.

### Not established

Microsoft does not publish how many frames Hello consumes per authentication, its recognition window, or its stopping threshold; nothing here makes claims about those.

[ms-share]: https://learn.microsoft.com/uwp/api/windows.media.capture.mediacaptureinitializationsettings.sharingmode
[ms-frameserver]: https://learn.microsoft.com/windows/win32/medfound/mf-devsource-attribute-frameserver-share-mode
[ms-privacy]: https://learn.microsoft.com/windows-hardware/drivers/stream/camera-privacy-controls
[ms-cache]: https://learn.microsoft.com/windows-hardware/drivers/stream/camera-device-uvc-control-cache
[ms-ess]: https://learn.microsoft.com/windows-hardware/design/device-experiences/windows-hello-enhanced-sign-in-security
[ms-xu]: https://learn.microsoft.com/windows-hardware/drivers/stream/device-requirements-for-usb-video-class-extension-units

## Liveness: mandatory, fail-closed PAD evidence

The algorithmic gate uses no trained weights; the default PAD stack also runs two shipped deny-only models (ViT RGB + FLIR IR, `ADR-0013`, availability policy amended by `ADR-0019`). MediaPipe FaceMesh remains a dense landmarker for BlazeFace rescue alignment, not a spoof classifier or consent detector; it is Apache-2.0, preserving the clean-BOM claim.

### Physical cues (hard gate)

Any failure rejects:

- **IR reflectance floor:** Emitter-lit skin brightness (with a per-user calibrated floor for opt-in re-enrollments).
- **Center/edge brightness ratio:** A real face is closer to the emitter at the nose than at the cheeks, so brightness falls off toward the rim while flat matte media stay uniform. This is a brightness ratio, not a range measurement: a glossy print with a hot specular center produces the same reading (see the 2026-06-30 breach below).
- **Cross-spectrum RGB↔IR overlap:** Anti-injection spatial alignment check.
- **Frontality:** Yaw and pitch bounds from landmarks.
- **Corneal glint:** *Supporting only* (standalone-glint liveness was refuted).

*(Explored but not shipped as gates: bright-pupil retro-reflection and active IR-strobe response; the capture path picks an unclipped lit strobe frame, but no strobe-response check is enforced.)*

**Caveat:** A pure hand-crafted gate is unproven at certification-grade error rates (the best published NIR-PAD used a trained CNN). Treat the gate as a research milestone: self-test against ISO/IEC 30107-3 attack classes (methodology and `irlume padcapture`/`padreport` tooling in [`PAD_SELFTEST.md`](PAD_SELFTEST.md)); if cues cannot reach iBeta Level 2, train a license-clean model on **own IR-rig** data. The decision to stay single-frame (no rPPG / no licensed PAD CNN) and the accepted 3D-mask / active-IR-spoof residual risk are recorded in [`adr/0001-liveness-pad-strategy.md`](../architecture/adr/0001-liveness-pad-strategy.md).

### Confirmed breach (2026-06-30) and FLIR PAD mitigation

- **Breach:** Self-testing found that a **life-size glossy vinyl print** (graduation banner) defeated the physical gate at **98.6% APCER**. Vinyl reflects 850 nm (defeating `face_in_ir`), and a large flat print mimics the brightness-ratio cue (banner center/edge `1.02–1.58` *overlaps and exceeds* genuine `1.37–1.40`, so no threshold separates them). Screen replays and matte-paper prints were still fully rejected. This demonstrated the accepted IR-approximating-spoof residual risk.
- **Automatic mitigation:** The **shipped FLIR PAD cue** (default-on since `ADR-0013`, checksum-checked at startup when enabled and present; unknown weights warn by default and are rejected in strict mode) refused this print in every measured session, including one enhanced with an infrared-absorbing patch that pushed center/edge into the genuine range while the built-in gate still returned `Live`.
- **Retired layers:** The passive-blink gate that once closed this breach in validation was retired for field non-response ([ADR-0002](../architecture/adr/0002-challenge-response-liveness.md), superseded). The nod and head-shake gestures that replaced it were also removed; they were intent steps, not the anti-spoof boundary.
- **Evidence:** [docs/pad-results/](../pad-results/) and [`pad-results/2026-06-30-ir-liveness-selftest.md`](../pad-results/2026-06-30-ir-liveness-selftest.md).

### Fail-closed PAD availability (ADR-0019)

PAD availability is fail-closed for face grants:

| Grant path | Required PAD score(s) |
|---|---|
| RGB-only grant | ViT RGB |
| RGB+IR grant | Both ViT RGB and FLIR IR |
| Dark IR-only grant | FLIR IR |

- When an assessment reaches final admission, a recorded unavailable required cue (missing, disabled, or load-failed) or failed inference replaces an otherwise presence-retryable result with an unavailable/password-fallback denial.
- Existing terminal refusals retain their diagnostic order. `NoFace`/`NotApplicable` is not an execution failure and does not bypass final required-evidence checks ([ADR-0019, amendment 2026-11-17](../architecture/adr/0019-fail-closed-pad-availability.md#amendment-2026-11-17-execution-failures-before-retries)).
- The daemon stays up for password fallback, diagnostics, and repair, and its health response reports each model as `loaded`, `disabled`, `missing`, or `load-failed`. Kill switches therefore mean password-only for affected face grants rather than bypassing this documented gap.

## Storage

irlume seals a random release secret (or the login password) in the **TPM**, gated by a **PCR policy**, and releases it only on a successful live+match. It never stores a recoverable face image, and decrypted template plaintext and keys are zeroized. Full-disk encryption is what protects the rest of the disk.

### TPM PCR policy tiers

Sealing selects the strongest supported policy on the machine:

| Tier | Policy | Behavior and migration |
|---|---|---|
| **Tier 2 (preferred)** | `PolicyAuthorizeNV` against a provisioned `systemd-pcrlock` NV index covering a firmware-measured PCR (`0` to `7`) | Survives firmware or Secure Boot updates once the admin re-runs `systemd-pcrlock make-policy`. Round-trip verified at seal time so an unsealable policy is never trusted. A pcrlock policy over OS-measured PCRs only binds less than PCR 7 and is passed over. |
| **Tier 3 (fallback)** | Literal `PolicyPCR` over PCR 7 | Secure Boot changes require a re-arm. Computed in software from PCR values read from the live TPM rather than in a TPM trial session (`#1067`), so it unseals on the current boot by construction. |
| **Tier 1 (retired for new seals)** | Signed `PolicyAuthorize` over systemd's UKI PCR-11 signature | Binds only OS-measured PCR 11 (less platform coverage than PCR 7 or pcrlock). Existing Tier 1 envelopes still unseal and migrate to Tier 2 or Tier 3 on their next verified reseal: a password login for the keyring secret, or `irlumed`'s next start for the template key (not inside an auth request, which unseals once per `ADR-0025`). Where no pcrlock policy covers PCR 0..7 and `IRLUME_PCRS` names none of them, Tier 1 stays in place because a literal policy over those PCRs would bind no more. |

### Fingerprint keyring unlock (ADR-0003)

[ADR-0003](../architecture/adr/0003-fingerprint-keyring-unlock.md) releases the sealed secret on *root peer + login-service-class* without a daemon-verified biometric, because `pam_fprintd` authenticated first.

- **At-rest boundary:** A disk moved to another machine cannot unseal. On the original machine, the seal binds the boot chain rather than the root filesystem: without full-disk encryption unlocked by a passphrase or PIN, an offline-modified installed system booted on the unchanged boot chain unseals it, and under a policy that omits PCR 4 (such as literal PCR 7, Tier 3), another OS signed with the same keys unseals it as well (see [`SECURITY_AT_REST.md`](SECURITY_AT_REST.md), layer 3, for remedies).
- **Accepted residual:** A **live root attacker** in a login context can obtain the password. That adds no new capability (root can already read the running keyring), and root is the trust boundary throughout. The face/IR path is strictly stronger because it requires a daemon-verified live biometric even against root.

### Fingerprint presentation attacks

The fingerprint path's anti-spoofing is whatever the sensor and `fprintd` provide, which for common match-on-host readers is **none**. irlume's IR liveness gates (emitter ratio, glint, center/edge cues) apply to the **face path only** and do not transfer. Unlike Windows Hello certification (which requires fingerprint anti-spoofing), irlume's fingerprint companion makes no equivalent claim; treat it as convenience-tier against a fabricated print.

## Confinement

The packaged unit (`packaging/systemd/irlumed.service`, installed by the Debian, Ubuntu, Fedora, and Arch packages) and the NixOS module run `irlumed` as root with systemd sandboxing (reduced capability set, `ProtectSystem=full`, and related hardening):

- `PrivateDevices` is not set because `irlumed` opens cameras and the TPM; `DeviceAllow=char-* rw` restricts it to character devices and refuses block devices.
- `ProtectHome` is not set because `irlumed` inspects users' home directories: the keyring an account keeps there (GNOME login keyring, `oo7` keyrings, or KDE Wallet) decides what `irlume keyring arm` seals, and an explicit token arm verifies the login keyring exists.

Additional mandatory access control varies by distribution:

- **AppArmor** (Debian, Ubuntu, and systems loading `packaging/apparmor/usr.bin.irlumed`): Ships in enforce mode, confining the daemon to listed paths. In complain mode (suggested in the profile header for new-hardware soaks), unlisted accesses are logged rather than refused (explicit `deny` rules still hold), and an unloaded profile leaves the daemon unconfined. The AppArmor row in `irlume tui` shows the running daemon's mode. The profile also permits `~/.local/share/irlume` and `~/irlume/models`, which only a source install uses.
- **SELinux** (Fedora, `irlume-selinux` subpackage): `irlumed` runs as `unconfined_service_t` with no dedicated domain, so SELinux does not confine the daemon itself. The module allows only the confined greeter (`xdm_t`) and polkit helper (`policykit_auth_t`) domains to reach the socket: writes are scoped to `irlume_runtime_t`, while `connectto` names the listening domain (`unconfined_service_t`) and therefore covers any socket in that domain until `irlumed` gets its own domain.
- **Neither** (Arch by default, NixOS): Systemd sandboxing and `SO_PEERCRED` authorization on every request apply.
- **Developer source install (`scripts/install-host.sh`):** Writes a separate unit without systemd sandboxing directives and loads no AppArmor profile, leaving `irlumed` as root with `SO_PEERCRED` authorization only. `packaging/apparmor/usr.local.bin.irlumed` provides a profile for `/usr/local/bin/irlumed` that an administrator can install and load manually.

### Inference backend observation

- **Passive status endpoint (`ADR-0043 §8`):** Runs separately from the socket-activated authentication listener, accepts only a bounded read-only request, and returns no enrollment or account data. Each connection takes a slot at accept with a per-account cap and root-reserved slots so no local peer can delay an administrator's read. The CLI verifies the daemon's root socket credentials and compares its ready generation with the trusted selector; absent, stale, or unmatched evidence is not an active claim.
- **Without an activation receipt:** Only the private LiteRT-capable Debian base installs the activation receipt. On the stock socket as root without a receipt, `irlumed` takes no lease and checks for a selector entry without a trusted walk. Only `ENOENT` keeps stock Hybrid; any present entry (including a dangling final symlink) or other lookup error does not. CLI and TUI profile changes also require known receipt and selector absence to skip the trusted walk; an unprivileged client seeing a permission error where root sees absence does not use the legacy route.
- **With an activation receipt (`ADR-0043 §2, §4, §5`):** Even a host that has never selected LiteRT takes the shared engine lease where the configuration directory exists, reads the selector through trusted directories, and holds the lease until process exit.
  - An absent selector keeps Hybrid without reading receipt contents or checking platform, units, packaged image, or payload environment.
  - An explicit LiteRT selection must prove the receipt valid for the platform and layout, the running image matches the one it names, the listener is the packaged one, and the environment stays within the payload contract.
  - An explicit Hybrid record binds its generation under the default path's checks alone.
  - Startup and rebuild share the same selection logic. A required LiteRT backend that fails to load or revalidate never retries with Hybrid or keeps using the earlier engine; the password remains available.

### Host-local prepacked ONNX model cache (`ADR-0047`)

Under the default Hybrid backend, `irlumed` derives host-local pre-optimized ONNX graphs and prepacked external initializers for manifest-verified heavy models (`glintr100.onnx` and `liveness_vit.onnx`, gated on ONNX Runtime `>= 1.32.0` for `MatMulNBits` graphs) beneath `/var/cache/irlume/onnx/<cache_key>/` so ONNX Runtime can map weights cleanly from disk (`RssFile`) instead of holding hundreds of MiB on the anonymous heap (`ADR-0047`).

- **Trust boundary:** `/var/cache/irlume` is provisioned as `0700 root:root` via `tmpfiles.d` and walked component-by-component with `openat(..., O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` enforcing `uid == 0 && (mode & 0o022) == 0` on ancestors (`/`, `/var`, `/var/cache`) and strict `uid == 0 && (mode & 0o077) == 0` on `/var/cache/irlume` and every descendant directory and file (`0700` dirs, `0400` immutable weight/receipt files). Any untrusted ancestor, loose mode, or symlink triggers immediate fallback to in-memory `HashedModel`.
- **Manifest-only scope and fallback re-verification:** Only heavy models matching `models/SHA256SUMS` (`role.accepts(source_sha256)`) enter the cache; custom or unmanifested models (`IRLUME_MODELS_STRICT=0`) always load in memory. Exported `model.onnx` protobuf wire structures are validated to confirm `prepacked_0` exists and every external-data `location` equals `model.onnx.data` (blocking path traversal). Reads hold `flock(LOCK_SH)` across verification and ORT's `commit_from_file`; any cache-hit failure falls back to reading the source model into a fresh `HashedModel` and re-verifying `role.accepts` and `strict`.
- **Opportunistic `fs-verity` and residual risk:** Because Linux `MAP_PRIVATE` maps clean read-only pages from the shared page cache without copy-on-write, live root remains the trust boundary (a live root attacker could replace `receipt.json` with `fsverity: null`). When the filesystem supports `fs-verity`, `irlumed` enables `FS_IOC_ENABLE_VERITY` (SHA-256) on `model.onnx` and `model.onnx.data` before atomic publication and verifies `FS_IOC_MEASURE_VERITY` on startup, making those weight inodes permanently kernel-immutable and Merkle-verifying every page fault and post-eviction re-fault as defense-in-depth.

## Side channels

- **No early-out in matching:** Every enrolled scan is scored (fixed-length cosine over the full embedding, fold-max across all templates, no early exit), so response time does not reveal how close a probe came or which template it approached. The grant/deny outcome is observable by design; the deny path runs the same fusion/fallback stages regardless of score proximity, and unprivileged callers never receive scores.
- **Authorization-gated score exposure:** `Authenticate` returns similarity scores only to root peers (PAM stacks) or the account owner probing themselves; any other local peer is refused outright, preventing cross-user hill-climbing. For 1:N recognition tests, `Identify` searches every account only for root (otherwise only the caller's own), and `IdentifyFor` is refused before queueing unless the caller is root or that account.
  - Scores are logged to the system journal, readable by root and distro journal groups (`adm`, `wheel`, `systemd-journal`). `irlume logs debug on` makes logged scores exact until turned off; `irlume doctor` (`debug-tracing`) and `irlume status` report when debug tracing is active.
- **Liveness measurements reach root only:** Capture-level reasons (no face, liveness/PAD refusal, pose) carry measured values such as IR contrast, brightness, or head angle that do not depend on the account. `Authenticate`, `Identify`, and `IdentifyFor` give exact values to root (as do `SelfTest` and tracing); non-root callers get the same reason with every number replaced by an ellipsis. The reason for a face judged live (the owner's own match) stays exact.
- **Memory hygiene:** Secrets are wiped with `zeroize` where exposure is real (sealed keys, decrypted template plaintext, passwords, and IPC wire buffers that may carry them). Camera frames and embeddings are transient process memory dropped after use without explicit wiping inside the same root daemon that holds decrypted templates. Nothing biometric is logged.
- **Enrollment viewfinder data:** An admitted non-root framing connection naming its own account and opting in can receive coarse face position and size for that session's TUI guide, with no pixels or facial landmarks. The existing guided enrollment connection may also opt in to display-only position from its already assessed RGB capture after same-account, active-seat, and OS approval checks. Observations can be dropped, do not affect scan acceptance, are unavailable during login or unlock, and are never stored or logged.

## Intent, throttling, and privilege elevation

### Privileged intent confirmation

For every shared elevation and app-consent service, hidden literal `yes` authorizes one face attempt; any other input, cancellation, or conversation failure falls through without camera work. The PAM client sends a typed assertion that the daemon accepts only from a root peer for that privileged service before queueing. Because root or a compromised conversation provider can forge the assertion, it is not cryptographic proof of physical input. Login, greeter, lock, and credential-release flows do not add this prompt.

### Retired head gestures (historical record)

Head gestures have been removed; authentication retains identity matching and passive PAD, and privileged PAM confirmation remains governed by its existing policy. See [migration notes](../architecture/HEAD-GESTURE-REMOVAL.md).

The measurements below are historical evidence from the retired implementation, not claims about any current authentication step (tracked in [#101](https://github.com/archledger/irlume/issues/101)):

| Date and setup | Observation |
|---|---|
| **2026-07-25** (1 camera, seated user, 17 attempts against real greeter stack) | Continuous nodding released `4/4`; a single nod released `0/3` (which is why prompts asked users to keep nodding). Holding still with consent withheld released `1/10` (the detector fired `2/10`; one was refused by an unrelated face-match miss). An earlier unstable-posture run released `2/5`, showing incidental body movement drove false releases. |
| **2026-07-27** (same camera, 2 sessions, 38 attempts against hand-held print) | The nod detector fired `2/24` on a hand-held printed face and `2/18` on the user sitting still with consent withheld, confirming incidental motion and hand tremor satisfy it and it is not an anti-spoofing measure. Zero printed attempts were granted: cross-spectrum liveness and FLIR PAD (`ADR-0013`) refused every one at `p_fake` `0.996–1.000`. |
| **Threshold separation** (daemon-reported verdict numbers) | Deliberate continuous nods produced pitch range `0.082–0.108` (10 accepts) vs `0.021–0.069` sitting still or holding a print (18 rejects). `NOD_PITCH_MIN` was raised from `0.070` to `0.075` (midpoint); crossings count did not separate populations and stayed unchanged. |

That retired gate targeted deliberate intent on credential release, with the honest limit that a present, non-consenting user could still satisfy it by moving.

### Consecutive unsuccessful request ceiling

- **Budget and reservation:** Each account shares a durable 50-request budget across face verification and credential release. Reservation happens before engine work, so errors, cancellation, no-face results, and crashes retain the charge. Internal retries share one request (several template/acceptance arms can run within it).
- **Reset rules:** Only an admitted and durably written face grant, an independently verified password reset, or an explicit administrator reset clears the budget. Cooldowns and reboots do not replenish it. Short strikes keep their separate default 5-miss / 30-second policy, and `0` cannot disable enforcement. Switching between dual and experimental IR-only never clears or bypasses history; migration from legacy records starts a prospective epoch and cannot reconstruct erased history. See [persistent retry records](../user/DISABLE.md#persistent-retry-records) and [Retry accounting](../reference/RETRY-ACCOUNTING.md).
- **Policy boundary:** This 50-request ceiling is an enforced operational policy, not a biometric qualification target or a claim of desktop compliance with [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/). A false acceptance already defeats the authentication boundary; resetting after genuine success does not establish safety against that case.
- **Software-only limit (`ADR-0034`):** Root deletion, disk rollback, and ambiguity between socket delivery and durable reset lie outside an exactly-once guarantee. Because the TPM checks secrets and policies rather than faces ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md)), this software record is the only counter. It resists neither root, nor offline edits to `/var/lib/irlume`, nor booting an older or writes-discarded copy of that directory on a valid boot chain. Full-disk encryption unlocked by a passphrase or PIN under `/var/lib/irlume` narrows that last case to someone who knows the secret, but adds no freshness; a verified root or pcrlock policy does not narrow it. Ordinary password login remains available.

### Socket connection limits

- The daemon socket is mode `0666`, with every request authorized by `SO_PEERCRED`.
- `irlumed` serves at most **64 concurrent connections**: **16 reserved for root** (greeters, `sudo`, polkit helper) and **48 shared across all non-root uids**, capped at **12 per non-root uid** (excess connections receive `"daemon busy"`).
- **Timeouts:** 5 seconds from accept to deliver the complete request line (across any number of reads), and 15 seconds for each subsequent read or write.
- **Remaining limit:** Caps count kernel-reported uids, so several accounts together, or one account spanning multiple uids (for example via `/etc/subuid` and a user namespace), can occupy all 48 shared slots. Other non-root clients (CLI, TUI, KDE settings module, and user-run lock screens such as KDE's, which falls back to password) then receive `"daemon busy"`. No authorization changes, and root's 16 reserved slots stay unreachable to non-root uids.

## Camera use by local accounts

Linux grants camera devices only to the user of the active local session on a seat through udev's `uaccess` rule applied by logind. One shipped exception exists by design (`#1069`): descriptor-attested YUYV IR cameras without per-frame illumination records (`NO_RECORDS_YUYV_IR`, today the ThinkPad T480's IR module) drop the `uaccess` tag via the packaged `72-irlume-ir-nodes.rules`. Their nodes stay `0600` root-only so no non-root program can reach the emitter control between `irlumed`'s reads around a burst (required by `ADR-0031 §4`; the capture path re-reads real node state per burst so a stale ACL outliving rule installation keeps existing confinement until the node closes).

Because `irlumed` opens cameras as root on clients' behalf, it enforces the same active-seat rule itself. A non-root request that turns a camera on (streaming frames or lighting the IR emitter) is served only while the peer's uid is the active user of a seat (`ACTIVE_UID=` in `/run/systemd/seats/<seat>`). Covered requests: user-run face authentication (such as a lock screen running PAM as the user), `Identify`, `IdentifyFor` (`irlume identify`, TUI recognition test), the framing guide (`PositionSample`, `PositionSession`), `CameraDiagnostics`, `CameraDiagnosticsWithOptions`, and enrollment (`Enroll`, `EnrollmentSession`, `AddScan`, `RefreshScan`, `AddCameraGroup`). Root peers are exempt (greeters, `sudo`, `su`, and the polkit helper authenticate as root, and the remaining camera requests are already root-only).

- **Refusal timing:** Refusal happens before any camera work and before charging the account's retry budget. Authentication gets a pre-camera policy refusal (`cause: policy`, or `not-authorized` for typed-error clients), causing PAM to fall back to the password; other requests get an explanatory error.
- **Fail-closed seat lookup:** Unreadable seat state refuses. A host with no logind seats (no `/run/systemd/seats`) opens the camera for root only.
- **Per-uid scope:** Like `uaccess`, while an account holds a seat, its other processes (including an SSH login of the same account) are served too. Any seat counts on a multi-seat machine.
- **Check points:** Verified on request arrival and again when the camera worker picks up the request. An already running framing session or enrollment is not stopped by a session switch, matching open-device-node semantics.
- **Passive queries:** `ListCameras` and `CaptureModeStatus` open camera nodes to classify them or read capture qualification without starting a stream or lighting an emitter; any peer may send them, and the arbiter serializes them as camera work.

## Remote sessions

Because the camera answers for whoever sits at the machine, `pam_irlume` stands down (returns `PAM_IGNORE`, falling through to the password) whenever it can tell a PAM transaction is remote:

- **`PAM_RHOST`:** Names another host. Empty, `localhost`, `localhost.localdomain`, `127.0.0.1`, and `::1` count as local (case-insensitive, surrounding blanks trimmed). Every other value counts as remote, including other loopback spellings such as `127.0.0.2` or `::ffff:127.0.0.1`.
- **SSH environment:** `SSH_CONNECTION` or `SSH_TTY` is set (such as `sudo` over SSH). Because callers can modify their environment, consent prompts, privilege elevations, and screen unlock also check the login session below rather than relying on these variables alone.
- **Remote service names:** `sshd`, `remote`, `cockpit`, and remote-desktop names (`xrdp*`, any name containing `vnc`, `xpra*`, NoMachine's `nx*`). A web console behind a local reverse proxy reports a loopback `PAM_RHOST`, so only its service name reveals it.
- **Remote X display:** `PAM_XDISPLAY` (or `PAM_TTY` filled with a display by a display manager) names a remote X display (`host:N`, as in XDMCP without `PAM_RHOST`) or a local TCP display (`localhost:10`, as in SSH X11 forwarding). `:N`, `unix:N`, `unix/:N`, and tty devices count as local.
- **Polkit consent prompts (`polkit-1`):** The requesting agent (socket peer for the socket-activated helper, or parent process for the setuid helper) is in a remote login session or its session cannot be resolved. Because polkit's agent helper carries neither `PAM_RHOST` nor SSH variables, this keeps `pkttyagent` prompts over SSH off the camera.
- **Privilege elevations (`sudo`, `sudo-i`, `su`, `su-l`, `runuser`, `runuser-l`, `doas`):** The elevation command itself is in a remote login session or its session cannot be resolved. Commands from `cron` or system services have no login session, so face auth stays off there too.
- **Screen unlock (`kde`, `swaylock`, `hyprlock`, `gtklock`, `waylock`, `cinnamon-screensaver`, and other `ScreenUnlock` services):** The lock-screen process itself is in a remote login session or its session cannot be resolved, failing closed to password fallback. This blocks physical-camera unlock of remote graphical sessions (`xrdp`, VNC, headless RDP) even when `PAM_RHOST` and `SSH_*` are absent and `PAM_XDISPLAY` looks local (`:10`).

For the last three checks, a process's cgroup identifies its logind session where logind assigns one (`user.slice/user-<uid>.slice/session-<id>.scope`), and that session must belong to that user and report `REMOTE=0`. Processes started by the user's service manager (desktop polkit agents, terminals started by KDE Plasma or GNOME, or user-created scopes) belong to no session, so the module falls back to the user's display session, matching polkit.

### LightDM XDMCP and VNC protection

LightDM's XDMCP and VNC servers authenticate remote users through the same `lightdm` service as local logins without setting `PAM_RHOST`, and an Xvnc display looks like a local `:N` display. Both servers are off by default.

- **Reconcile and warning:** While either server is enabled in LightDM's configuration, `irlume login enable` and the reconcile unit (whose path unit watches LightDM config and PAM files) strip face and fingerprint lines from `lightdm`, keeping only `reseal` lines (which never touch the camera and pass a GNOME keyring token); `irlume doctor` warns. Because a running LightDM keeps the config it started with, face lines remain out until LightDM restarts with the server off.
- **Rename gap without LightDM prep units:** The path unit reacts within 1 second to in-place edits, but file replacement by rename (`sed -i`, most config managers) bypasses file watches until the 30-minute reconcile timer runs. Run `sudo irlume login reconcile` before restarting LightDM after enabling XDMCP or VNC that way.
- **Closed before start where LightDM units are installed:** `irlume-lightdm-prepare.service` (ordered before `lightdm.service` via a package drop-in) runs `lightdm --show-config` before LightDM starts its servers and republishes the private, read-only PAM view bound over `/etc/pam.d`. A renamed config cannot produce an unprotected start, a failed or masked preparation blocks LightDM from starting, and the hook never waits for `irlumed`.
  - The private-view services have a 90-second startup allowance for cold executable/config reads on slow storage, with a 60-second deadline per manager or config observation (startup bounds, not authentication attempt budgets; failure still blocks LightDM).
  - A `PathModified` path unit watching PAM directories (which renames cannot escape) refreshes a running LightDM's view when the distribution regenerates shared stacks.

### What the module cannot detect

Handle these cases outside `pam_irlume`:

- **Remote control attached to the physical session** (`x11vnc` on `:0`, RDP screen share, NoMachine to the physical session): PAM requests come from the local greeter or lock screen and look identical to local keyboard input. Do not expose a face-wired login or lock screen to remote control.
- **GNOME Remote Desktop multi-user remote login:** Authenticates through `gdm-password`; if it sets no `PAM_RHOST`, it looks local. Do not wire face login where GNOME Remote Login is enabled.
- **Fingerprint reader in a shared stack:** `irlume fingerprint enable` wires `pam_fprintd` into shared stacks (`common-auth`, `system-auth`) included by LightDM. Where irlume's LightDM units are installed, the private PAM view replaces each `pam_fprintd` rule with an inert, jump-preserving slot while XDMCP or VNC is enabled (other services, desktop sessions, and LightDM with both servers off keep fingerprint). *Residual:* installs without the LightDM preparation units (source installs skipping them, or an uninstall removing the drop-in) or LightDM started outside systemd; without the view, do not combine fingerprint login with LightDM remote servers.
- **User service manager and terminal multiplexers over SSH:** Commands an SSH user starts via `systemd-run --user` (consent agents or elevations) inherit their display session, which is local while they are also logged in at the machine. Likewise, a `tmux` or `screen` session started locally and attached over SSH retains its original local session.
- **Manually wired unknown services:** A remote login through a service irlume does not recognize by name, into which `pam_irlume` was added by hand, that sets neither `PAM_RHOST`, SSH variables, nor a remote X display.
