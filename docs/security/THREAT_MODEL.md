# Threat model & security requirements

Goal: **meet or beat Windows Hello.** Targets follow NIST SP 800-63B-4 even if
formal certification stays optional.

## Targets

- **FMR ≤ 1×10⁻⁴** across all demographic groups, at a single **fixed** threshold
  (per ISO/IEC 19795-1). AuraFace's score scale differs from buffalo_l: derive
  the threshold from a genuine/impostor ROC; do not port a threshold measured
  on another stack (e.g. buffalo_l's customary 0.60).
  **Measured status:** AuraFace shows a ~10× per-group FAR spread; a single
  threshold meeting FMR ≤ 1×10⁻⁴ for every group needs ≈0.69 in that benchmark.
  These recognizer results do not establish the FMR of the deployed acceptance
  rule. Password fallback preserves recovery after refusal; it does not bound
  false matches that already granted.
  See [`FAIRNESS.md`](FAIRNESS.md) for the per-group table and policy.
- **PAD mandatory**; target **IAPAR < 0.07** (ISO/IEC 30107-3 Clause 13).
- **Biometric is one MFA factor only**, with a mandatory non-biometric fallback.
- No network calls in the auth loop; templates/secrets local, root-owned 0600
  (secondary multi-camera stores: encrypted envelope too, owner-only file
  inside the 0700 state dir).
- **No telemetry through a bundled library.** The bundled ONNX Runtime is
  irlume's build without Microsoft's telemetry provider, gated in the build,
  in CI and in every lane that bundles it (ADR-0044 §2). No irlume program
  enables telemetry in an ONNX Runtime, whichever runtime it loads: the
  loader disables the provider's events in the environment it commits, and
  `irlume`, `irlumed` and the tests of the vision, auth and daemon
  crates set the runtime's switch, `ORT_DISABLE_TELEMETRY=1`, before it
  can initialize (ADR-0044 §1). The examples under
  `crates/irlume-auth/examples` do not set the switch: with a runtime
  that has the provider, one of them can let the provider's single
  initialization event through. None of them is shipped.

## Acceptance-rule evidence limits

The current face matcher has several acceptance arms after the applicable
capture, liveness, PAD and enrollment-floor checks:

| Assessment path | Identity acceptance arms |
|---|---|
| RGB face, non-sequential pair | RGB-primary, then weighted RGB/IR fusion, IR fallback or calibrated IR centroid |
| RGB face, sequential pair | IR fallback or calibrated IR centroid; RGB-primary and fusion cannot grant |
| No RGB face, IR face in a scene not conclusively lit | Dark-path liveness/PAD and the stricter IR best-template or centroid threshold |

Purpose-specific consent applies before returning a grant. A below-threshold
identity result is not presence-retryable; separate requests still need their
own attempt/rate-limit analysis.

Fusion uses legacy fixed sigmoid coefficients and a brightness-weighted mean.
Its IR coefficients came from the retired adapter space; current-pipeline
probability calibration and a full-rule FMR bound have not been established.
A `prob` value of 0.50 is a score threshold, not a demonstrated 50% probability
of identity. Adding this arm expands possible acceptance even though the other
thresholds are unchanged. See [`fusion.rs`](../../crates/irlume-core/src/fusion.rs).

An accuracy claim needs evaluation of the complete deployed rule with its actual
model/calibration spaces, template and profile counts, capture conditions and
request protocol. Marginal RGB/IR benchmarks or an assumption of independent
modalities do not establish that combined result. FMR, PAD resistance and
non-biometric fallback are separate requirements in
[NIST SP 800-63B-4, section 3.2.3](https://pages.nist.gov/800-63-4/sp800-63b.html#biometric).
This documents an evidence gap; it does not quantify a new false-accept rate or
change the runtime decision rule.

Irlume has a separate, explicit experimental IR-only policy. Dual
remains the default, and malformed or unreadable policy fails closed. The IR-only
route is limited to the configured canonical IR image endpoint and its exact
optional metadata companion, requires the enrollment camera binding, compatible IR
templates and mandatory FLIR PAD, and does not probe or fall back to RGB. The
sensor policy does not change capture scheduling, PAM method, consent, service
deadlines, or retry accounting. Its absence of RGB cross-spectrum evidence narrows
the evidence available to the decision and remains subject to the separate
[qualification protocol](IR_ONLY_QUALIFICATION.md); local development observations
do not establish deployment assurance.

## Known Windows Hello bypass classes → our defenses

| Bypass | Root cause | irlume defense |
|---|---|---|
| **CVE-2021-34466** (CyberArk): inject a spoofed IR frame from a fake USB camera | Hello trusts any USB device as camera root-of-trust; descriptors unauthenticated | **Device pinning** (topology + descriptor + `fixed`) defeats *software* virtual-camera injection; a malicious *hardware* USB device needs crypto attestation (out of scope). See [Camera trust](#camera-trust-device-pinning). |
| Same, but real IR + arbitrary RGB ("SpongeBob") passes | Only IR validated, RGB ignored | **Cross-spectrum RGB↔IR spatial overlap**: face must align in both streams |
| Weak frame-transition liveness | Trivial transition check | **IR reflectance floor** + **center/edge brightness ratio** + **cross-spectrum overlap** |

## Camera trust: device pinning

Before any frame is read, the daemon verifies the camera is the *expected
physical device*, to defeat **unprivileged software frame injection**
(`v4l2loopback`, OBS virtual camera, and similar userspace stream sources). The
check is an **allowlist** (the device must match the pin), not a blocklist;
it holds regardless of how a virtual source is constructed.

For each target `/dev/videoN`, resolve `/sys/class/video4linux/videoN/device`
and require all of:

1. **Physical bus origin**: the resolved path traces to a real bus
   (`…/pci0000:00/…/usbX/…`), not a virtual/platform node. (Verified on the
   reference Zenbook: RGB `…/usb3/3-5/3-5:1.0`, IR `…:1.2`.)
2. **Pinned descriptor**: `idVendor`/`idProduct` match the enrolled values
   (reference unit: `3277:0059`, Shinetech/ASUS FHD webcam). Supplied per-host via the
   `IRLUME_CAMERA_PIN` environment allowlist on the daemon unit, since these
   are device-specific.
3. **Fixed removability**: the USB device's `removable` attribute reads `fixed`
   (built-in), rejecting a camera hot-plugged into an external port. *Caveat:*
   `removable` is derived from ACPI/hub data and is often `unknown` even for
   legitimate devices, so it is a supplementary signal, not a sole gate; the
   descriptor + topology pin is the primary check.

**Threats mitigated:** userspace virtual-camera injection (the realistic remote/
malware vector).
**NOT mitigated:** (a) a **root** attacker, who can rewrite sysfs or load a
kernel module, but also needs no spoof since they can bypass PAM directly, so
this is the correct trust boundary; (b) a **malicious USB hardware device**
(CVE-2021-34466 class), which presents a real USB path and can forge any
descriptor, so topology/descriptor pinning cannot stop it. Closing that vector
requires cryptographic camera attestation, which is **out of scope for V1.0**.

**Implemented:** `irlume-camera::verify_pinned`, called at the head of every
`capture_rgb`/`capture_ir`. The physical-bus check is always on (no config);
`IRLUME_CAMERA_PIN="vid:pid"` and `IRLUME_CAMERA_REQUIRE_FIXED=1` add descriptor
and removability pinning per host; the settings key `forbid_external_cameras=1`
(env `IRLUME_FORBID_EXTERNAL_CAMERAS`) drives the same fixed-camera requirement
from settings.conf, live-read per request. One deliberate exception exists for the CI
test harness: `IRLUME_TEST_ALLOW_VIRTUAL_CAMERA` names exact device paths
(v4l2loopback nodes) that may skip the physical-bus check, and every use is
logged. It weakens nothing in production: the daemon's environment comes from
its root-owned systemd unit, so setting it requires the same root the pin does
not defend against, and a unit test pins the escape to exact-path matches.

**Split camera pairs (ADR-0032).** A split pair takes RGB and IR from two
USB devices that an administrator authorized together; it stays disabled
unless the machine owner opts in (`split_camera_pairs=experimental`, read at
daemon start). Its pin records each side's identity and exact USB location,
and both sides are revalidated before every capture, but replacement hardware
that presents every recorded fact on the same port cannot be told apart
(ADR-0032 section 2). Split evidence comes from two captures taken one after
the other, so a split grant needs an IR identity match and never rests on the
RGB match. Following the Windows Hello sensor-group rule (an RGB-only and an
IR-only camera combine only inside one chassis), both sides must also report
`removable: fixed` unless the owner sets `allow_external_split_cameras=1`;
replacing a built-in side means opening the machine, while an external side
can be swapped in seconds. Because `removable` is sometimes `unknown` for
built-in cameras, such a machine refuses split pairs until its owner decides.

## The Windows camera contract (#169)

These Hello modules are designed and certified against Windows, so the Windows
contract is the closest thing to a specification for the hardware. Where irlume
diverges, the divergence should be deliberate. Positions, each against the
primary source:

**Exclusive control.** Windows permits many frame consumers but exactly one
controlling instance. Sharing-mode consumers must use the controlling
application's media type and explicitly "cannot change
KSPROPERTYSETID_ExtendedCameraControl controls", the class Windows routes
Hello's camera control through; the same page does let them change legacy
`VIDEOPROCAMP`-style and vendor-specific controls
([MediaCaptureSharingMode][ms-share],
[MF FrameServer share modes][ms-frameserver]). irlume takes the strict end of
that contract: when the `/proc` scan sees another process holding the camera
node, `ir_emitter::enable` stands down from the control write entirely, even
though a Windows sharing consumer could touch a vendor extension unit, and
leaves the controlling application's configuration untouched (the capture
then proceeds or fails on its own terms; an unlit emitter degrades toward the
password, which is the fail-safe direction). irlume-vs-irlume exclusion is
separate and kernel-enforced.

The scan cannot see every holder in production. Reading another process's
`/proc/<pid>/fd` is gated by `PTRACE_MODE_READ_FSCREDS` (proc_pid_fd(5),
ptrace(2)), and the packaged unit grants the daemon only `CAP_DAC_OVERRIDE`
and `CAP_FOWNER`, which do not pass that gate, so a camera holder in the
user's desktop session (PipeWire, a browser) is invisible to the root daemon.
The scan reports the blind spot (`ConsumerScan::permission_denied`) rather
than collapsing it into "no consumer"; the daemon logs the degradation once
per process and proceeds, which is the pre-#169 behaviour with the honesty
added. Standing down on a blind spot instead would make every packaged
capture inert, a permanent self-denial of the emitter. Closing the blind spot
means granting `CAP_SYS_PTRACE` (a privilege expansion on an authentication
daemon) or adding a separately confined observer; that decision is #207 and
is not made here.

**Privacy indication for IR-only capture.** irlume can illuminate a person
with 850 nm light during authentication. Windows hardware certification ties
visible indication to sensor capture, including for IR-only streams: a visible-
wavelength (850 nm) illuminator may itself serve as the indicator (it glows
faint red), while designs with an invisible (940 nm) illuminator must light a
separate visible LED whenever the IR sensor is on
([camera privacy controls][ms-privacy]). The certification phrases that
obligation against the module's ISP capturing sensor data, not against any
host application, which is why on certified modules indication follows
irlume's captures without irlume's involvement. irlume's position: it never suppresses or
controls indication, adds no software indicator (software indication is
exactly what that certification distrusts), and inherits whatever the hardware
provides. A user of an uncertified or external camera should know its IR
capture may be visually silent; `ir-setup`'s shutter handling and the doctor's
camera lines are where irlume already reasons about what the user can see.

**Control state across power transitions.** Windows powers camera components
fully off in D3cold and preserves no control context; its optional
[UVC control cache][ms-cache] restores a fixed list of ordinary
`VIDEOPROCAMP` controls (brightness, contrast, …) across such transitions, and
extension-unit state is not on that list. irlume's policy, re-apply the
emitter control at every capture and restore on stream end, is therefore the
deliberate response to the same power behaviour, not an incidental habit:
nothing below irlume undertakes to preserve this state, on either OS. (#168
tracks narrowing WHEN within a capture the control is held.)

**What Linux does not reproduce, and irlume does not claim to.** Windows
routes Hello controls through a vendor DeviceMFT that can translate or refuse
them; writing the extension unit directly bypasses whatever policy that
component implements, and no Linux equivalent exists. And Enhanced Sign-in
Security is not "the same camera with a better application": it requires
ESS-capable camera firmware under the inbox UVC driver, compatible chipsets,
VBS with a protected memory pathway from camera to matcher, and an
OEM-provisioned Secure Devices (SDEV) ACPI table
([ESS requirements][ms-ess]). Opening the same IR node on Linux does not
approximate that trust path, and nothing in this document should be read as
claiming it does.

**Where Windows and irlume agree, since 0.7.1.** Windows' UVC driver probes
only descriptor-advertised controls and disables a control whose
initialization queries fail ([extension-unit device requirements][ms-xu]),
rather than sweeping unit/selector combinations or continuing past a failed
selector. That is the model irlume's discovery adopted in 0.7.1.

**Not established.** Microsoft does not publish how many frames Hello consumes
per authentication, its recognition window, or its stopping threshold; nothing
here is a claim about those.

[ms-share]: https://learn.microsoft.com/uwp/api/windows.media.capture.mediacaptureinitializationsettings.sharingmode
[ms-frameserver]: https://learn.microsoft.com/windows/win32/medfound/mf-devsource-attribute-frameserver-share-mode
[ms-privacy]: https://learn.microsoft.com/windows-hardware/drivers/stream/camera-privacy-controls
[ms-cache]: https://learn.microsoft.com/windows-hardware/drivers/stream/camera-device-uvc-control-cache
[ms-ess]: https://learn.microsoft.com/windows-hardware/design/device-experiences/windows-hello-enhanced-sign-in-security
[ms-xu]: https://learn.microsoft.com/windows-hardware/drivers/stream/device-requirements-for-usb-video-class-extension-units

## Liveness: mandatory, fail-closed PAD evidence

The algorithmic gate uses no trained weights; the default configuration's PAD
stack additionally runs two shipped deny-only models (ViT RGB + FLIR IR,
ADR-0013, availability policy amended by ADR-0019). MediaPipe FaceMesh remains a
dense landmarker for BlazeFace rescue alignment, not a spoof classifier or a
consent detector; it is Apache-2.0, so the clean-BOM claim holds.

Physically-grounded cues, hard gate (any failure rejects):

- **IR reflectance floor**: emitter-lit skin brightness (with a per-user
  calibrated floor for opt-in re-enrollments).
- **Center/edge brightness ratio**: a real face is closer to the emitter at the
  nose than at the cheeks, so the face region falls off toward its rim; flat
  matte media are uniform. This is a brightness ratio and nothing measures
  range: a glossy print with a hot specular center produces the same reading,
  which is what the 2026-06-30 result below records.
- **Cross-spectrum RGB↔IR overlap** (anti-injection).
- **Frontality** (yaw/pitch bounds from landmarks).
- **Corneal glint**: *supporting only* (standalone-glint liveness was refuted).

*(Explored but not shipped as gates: bright-pupil retro-reflection and active
IR-strobe response; the capture path picks an unclipped lit strobe frame but no
strobe-response check is enforced.)*

**Caveat:** a pure hand-crafted gate is unproven at certification-grade
error rates (the best published NIR-PAD used a trained CNN). Treat the gate as a
research milestone: self-test against ISO/IEC 30107-3 attack classes (methodology
+ `irlume padcapture`/`padreport` tooling in [`PAD_SELFTEST.md`](PAD_SELFTEST.md));
if cues can't reach iBeta Level 2, train a model on **own IR-rig** data (license-clean).
The decision to stay single-frame (no rPPG / no licensed PAD CNN) and the accepted
3D-mask / active-IR-spoof residual risk are recorded in
[`adr/0001-liveness-pad-strategy.md`](../architecture/adr/0001-liveness-pad-strategy.md).

**CONFIRMED BREACH (2026-06-30):** the self-test found that a **life-size glossy
vinyl print** (graduation banner) defeats the gate at **98.6% APCER**: vinyl
reflects 850 nm (defeating `face_in_ir`) and a large flat print mimics the
brightness-ratio cue (banner center/edge 1.02–1.58 *overlaps and exceeds* genuine
1.37–1.40, so no threshold separates them). Screen replays and matte-paper prints
were still fully rejected. This is a demonstrated instance of the accepted
IR-approximating-spoof residual risk.

The mitigation is automatic. The **shipped FLIR PAD cue** (default-on since
ADR-0013, checksum-checked at startup when enabled and present; unknown
weights warn by default and are rejected in strict mode) has
refused this print in every measured session, including one enhanced with an
infrared-absorbing patch that carries the centre/edge ratio into the genuine
range while the built-in gate still returns `Live`. The passive-blink gate that
once closed this breach in validation was retired for field non-response
([ADR-0002](../architecture/adr/0002-challenge-response-liveness.md), superseded); the nod and
head-shake gestures that replaced it have also been removed. They were intent
steps, not the anti-spoof boundary. Measurements:
[docs/pad-results/](../pad-results/).

PAD availability is fail closed for face grants. RGB-only grants require a ViT
RGB score, RGB+IR grants require both ViT RGB and FLIR IR scores, and dark
IR-only grants require a FLIR IR score. When an assessment reaches final
admission, a recorded unavailable required cue (including missing, disabled
or load-failed) or failed inference replaces an otherwise presence-retryable
result with an unavailable/password-fallback denial. Existing terminal
refusals retain their diagnostic order. NoFace/NotApplicable is not an
execution failure and does not bypass final required-evidence checks
([ADR-0019, amendment 2026-11-17](../architecture/adr/0019-fail-closed-pad-availability.md#amendment-2026-11-17-execution-failures-before-retries)).
The daemon remains available for password fallback, diagnostics, and repair,
and its health response reports
each model as loaded, disabled, missing, or load-failed. Kill switches therefore
mean password-only for affected face grants; they do not accept this documented
gap.
Full write-up: [`pad-results/2026-06-30-ir-liveness-selftest.md`](../pad-results/2026-06-30-ir-liveness-selftest.md).

## Storage

Seal a random release secret (or the login password) in the **TPM**, gated by
**PCR policy**; release only on a successful live+match. Sealing picks the
strongest policy the machine supports: `PolicyAuthorizeNV` against a
provisioned systemd-pcrlock NV index whose policy covers a firmware-measured
PCR, 0 to 7 (Tier 2; after a firmware or Secure Boot update the admin re-runs
`systemd-pcrlock make-policy` and the seal keeps working), else a literal
`PolicyPCR` over PCR 7 (Tier 3; a Secure Boot change requires a re-arm). A
pcrlock policy over OS-measured PCRs only binds less than PCR 7 and is passed
over. The pcrlock policy is round-trip verified at seal time, so
a policy that cannot unseal on the current boot is never trusted; the literal
PCR-7 fallback binds to PCR values just read from the live TPM, its policy
computed from them in software rather than in a TPM trial session (#1067), so
it unseals on the current boot by construction. Never store a recoverable face image;
decrypted template plaintext and keys are zeroized.

Earlier releases preferred a signed `PolicyAuthorize` over systemd's PCR-11
signature where a UKI publishes one (Tier 1). That policy binds only PCR 11,
which the operating system measures itself, so it binds less of the platform
than PCR 7 or a pcrlock policy, and new seals no longer use it. A Tier 1
envelope still unseals, and its next verified reseal moves it to pcrlock or
literal PCR 7: a password login for the keyring secret, and irlumed's next
start for the template key, which moves there and not inside an authentication
request (an authentication unseals the key once, ADR-0025). Where no pcrlock
policy covering one of PCRs 0 to 7 is provisioned, an `IRLUME_PCRS` that names
none of them keeps Tier 1 envelopes where they are, since a literal policy
over it would bind no more. Full-disk encryption is what protects the rest of
the disk.

**Fingerprint keyring unlock** ([ADR-0003](../architecture/adr/0003-fingerprint-keyring-unlock.md))
releases the sealed secret on *root peer + login-service-class*, without
a daemon-verified biometric: the fingerprint (`pam_fprintd`) authenticated
first. At-rest protection is preserved: a disk moved to another machine can't
unseal. On the original machine the seal binds the boot chain, not the root
filesystem: where irlume's state is not on full-disk encryption unlocked by a
passphrase or PIN, an installed system changed offline and booted on the
unchanged boot chain unseals it, and under a policy that does not cover the
boot loader (PCR 4), such as the literal PCR 7 policy (Tier 3), so does
another operating system signed with the same keys
([SECURITY_AT_REST](SECURITY_AT_REST.md), layer 3, names the remedies). Residual,
accepted: a **live root attacker** in a login context can obtain the password.
That is no new capability (root can already read the running keyring), and root is the
trust boundary throughout. The face/IR path is strictly stronger here (it
requires a daemon-verified live biometric even against root).

**Fingerprint presentation attacks: scope.** The fingerprint path's
anti-spoofing is whatever the sensor and `fprintd` provide, which for common
match-on-host readers is **none**. irlume's IR liveness gates (emitter
ratio/glint/center-edge cues) apply to the **face path
only** and do not transfer. For reference, Windows Hello certification
*requires* fingerprint anti-spoofing; irlume's fingerprint companion makes no
equivalent claim. Treat it as convenience-tier against a determined attacker
with a fabricated print.

## Confinement

The packaged unit (`packaging/systemd/irlumed.service`, which the Debian,
Ubuntu, Fedora and Arch packages install) and the NixOS module run irlumed as
root with systemd sandboxing: a reduced capability set, `ProtectSystem=full`
and more. `PrivateDevices` is not set, since it opens cameras and the TPM;
`DeviceAllow=char-* rw` leaves it character devices and refuses block devices.
`ProtectHome` is not set, since it reads users' home directories: the keyring
an account keeps there (a GNOME login keyring, oo7's keyrings or a KDE wallet)
decides what `irlume keyring arm` seals, and an explicit token arm checks that
the login keyring exists. What a mandatory access control policy adds depends
on the distribution:

- **AppArmor** (Debian, Ubuntu, and other systems that load
  `packaging/apparmor/usr.bin.irlumed`): loaded in enforce mode, as it ships,
  the profile confines the daemon to the paths it lists. In complain mode,
  which its header suggests for a soak on new hardware, access the profile
  does not list is logged, not refused (only its explicit `deny` rules still
  hold), and a profile that did not load leaves the daemon unconfined; the
  AppArmor row of `irlume tui` shows the running daemon's mode. The
  profile also allows each account's `~/.local/share/irlume` and models in
  `~/irlume/models`, which only a source install uses.
- **SELinux** (Fedora, the `irlume-selinux` subpackage): irlumed runs as
  `unconfined_service_t`, with no domain of its own, so SELinux does not
  confine it. The module only lets the confined greeter (`xdm_t`) and polkit
  helper (`policykit_auth_t`) domains reach the socket: writing to it is
  scoped to its own label, `irlume_runtime_t`, but `connectto` names the
  listening process's domain, so it covers any socket a process in
  `unconfined_service_t` listens on. Narrowing that needs a domain for
  irlumed.
- **Neither** (Arch by default, NixOS): the systemd sandbox and `SO_PEERCRED`
  authorization of every request are what applies.

The developer source install, `scripts/install-host.sh`, writes a unit of its
own without these sandboxing directives and loads no AppArmor profile, so there
irlumed runs as root without either, and `SO_PEERCRED` authorization of every
request is what applies. `packaging/apparmor/usr.local.bin.irlumed` is a
profile for that install's `/usr/local/bin/irlumed`, which an administrator
installs and loads by hand.

### Inference backend observation

The passive backend status endpoint is separate from the socket-activated
authentication listener. It accepts only a bounded, read-only request and
returns no enrollment or account data. A connection takes a slot at accept,
with a cap for each account and slots reserved for root, so no local peer
can delay an administrator's read. The CLI verifies the daemon's root socket
credentials and compares its ready generation with the trusted selector.
Absent, stale, or unmatched evidence is not an active claim (ADR-0043 §8).

Only the private LiteRT-capable Debian base installs the activation receipt.
On the stock socket as root, the daemon checks for that receipt. Without
one, it takes no lease and checks for a selector entry without a trusted
walk. Only ENOENT keeps stock Hybrid; a present entry, including a dangling
final symlink, or any other lookup error does not. CLI and TUI profile
changes also require known receipt and selector absence to skip the trusted
walk. An unprivileged client may get a permission error where the root daemon
sees absence, and does not use the legacy route in that case.

With a receipt, even a host that has never selected LiteRT takes the shared
engine lease where the configuration directory exists and reads the selector
through trusted directories. It holds the lease through process exit.
An absent selector keeps Hybrid without reading the receipt contents or
checking the platform, units, packaged image or payload environment. An
explicit LiteRT selection must prove the receipt valid for the platform
and layout, the running image the one it names, the listener the packaged
one, and the environment within the payload contract. An explicit Hybrid
record binds its generation under the default path's checks alone.
Startup and rebuild use the same selection. A required LiteRT backend
that fails to load or revalidate does not retry with Hybrid or keep using
the earlier engine. The password is still available (ADR-0043 §2, §4, §5).

## Side channels

- **No early-out in matching.** Every enrolled scan is scored: fixed-length
  cosine over the full embedding, fold-max across all templates, no early
  exit. Response time therefore does not reveal how close a probe came or
  which template it approached. The grant/deny outcome itself is observable
  by design; what keeps timing from becoming a hill-climbing oracle is that
  the deny path runs the same fusion/fallback stages regardless of how close
  the score was, and the score never reaches unprivileged callers (next
  bullet).
- **Score exposure is authorization-gated.** `Authenticate` (which returns the
  similarity score) is answered only for root peers (the PAM stacks) or the
  account owner probing themselves; any other local peer is refused outright,
  so there is no cross-user hill-climbing oracle. The 1:N recognition tests
  return a score too: `Identify` searches every account only for root and
  otherwise only the caller's own, and `IdentifyFor` (the account-scoped test
  a client runs for one account) is refused before it is queued unless the
  caller is root or that account. Scores are logged to the system journal, never to
  unprivileged callers. The journal is readable by root and by the groups a
  distribution gives journal access (`adm`, `wheel` or `systemd-journal`), so
  their members see these lines too; `irlume logs debug on` makes them exact
  until it is turned off, and `irlume doctor` (`debug-tracing`) and `irlume
  status` report it while it is on.
- **Liveness measurements reach root only.** A reason that describes the
  capture rather than a match (no face, a liveness or PAD refusal, the
  pose) carries measured values such as IR contrast, brightness or head
  angle, and those do not depend on the account. `Authenticate`,
  `Identify` and `IdentifyFor` give them exact to root, as `SelfTest` and
  tracing do; a non-root caller gets the same reason with each number
  replaced by an ellipsis. The reason for a face judged live, the owner's
  own match, stays exact.
- **Memory hygiene.** Secrets are zeroized where the exposure is real: sealed
  keys, decrypted template plaintext, passwords, and the IPC wire buffers that
  may carry them (`zeroize`). Camera frames and embeddings are transient
  process memory, dropped after use but not explicitly wiped, inside the
  same root daemon that holds the decrypted templates anyway. Nothing
  biometric is logged.
- **Enrollment viewfinder data.** An admitted non-root framing connection
  that names its own account and opts in can receive coarse face position
  and size for that session's TUI guide. This does not send pixels or facial
  landmarks. The existing guided enrollment connection may also opt in to
  display-only position from its already assessed RGB capture after the
  same-account, active-seat and OS approval checks. Observations can be
  dropped, do not affect which scans are accepted, and are not available
  during login or unlock. Irlume does not store or log the geometry.

## Intent, throttling, and privilege elevation

- **Privileged intent requires conventional PAM confirmation.** For every
  shared elevation/app-consent service, hidden literal `yes` authorizes one
  face attempt; any other input, cancellation, or conversation failure falls
  through without camera work. The PAM client sends a typed assertion, and the
  daemon accepts it only from a root peer for that privileged service before
  queueing. Root or a compromised conversation provider can forge the
  assertion, so it is not cryptographic proof of physical input. Login, greeter,
  lock, and credential-release flows do not gain this extra prompt.
- **Head gestures have been removed.** Authentication retains identity matching
  and passive PAD. Privileged PAM confirmation remains governed by its existing
  policy. See [migration notes](../architecture/HEAD-GESTURE-REMOVAL.md).

  The following gesture measurements are historical evidence from the retired
  implementation, not claims about a current authentication step.

  **What it was measured to do (2026-07-25, one camera, seated user, 17 attempts
  against the real greeter stack).** Nodding continuously released 4 times out of
  4. A single nod released 0 times out of 3, which is why the instruction asks
  the user to keep nodding rather than to nod. Holding still, with consent
  deliberately withheld, released 1 time out of 10; counting gesture detections
  rather than releases the detector fired twice in those ten, one of which was
  refused only because the face match failed for an unrelated reason. An earlier
  run in a less stable posture released 2 of 5, so incidental body movement
  drives that number.

  **Measured against a hand-held print (2026-07-27, same camera, two sessions,
  38 attempts).** The nod detector fired on a hand-held printed face 2 times in
  24, and on the same user sitting still with consent withheld 2 times in 18.
  Incidental motion and hand tremor do satisfy this gate, so it is not evidence
  of a live person and must not be read as an anti-spoofing figure.

  No printed attempt was ever granted. Every one was refused by cross-spectrum
  liveness and the FLIR PAD cue (shipped since ADR-0013), at `p_fake` 0.996-1.000; the gesture was
  never the layer standing between the print and a credential.

  The gate's own separation was then measured directly, with the daemon
  reporting the numbers behind each verdict: deliberate continuous nods produced
  a pitch range of 0.082-0.108 (10 accepts), while sitting still and holding a
  print produced 0.021-0.069 (18 rejects). `NOD_PITCH_MIN` was raised from 0.070
  to 0.075, the midpoint of that gap. The crossings count did not separate the
  populations in either direction and was left alone.

  What this gate is for is deliberate INTENT on the credential-release path, and
  the honest limit is that a present, non-consenting user can still satisfy it by
  moving. Tracked in [#101](https://github.com/archledger/irlume/issues/101).
- **Consecutive unsuccessful request ceiling.** Each account shares a durable
  50-request budget across face verification and credential release. Reservation
  precedes engine work; errors, cancellation, no-face results and crashes retain
  the charge. Internal retries share one request; several template/acceptance
  arms can run within it. Only an admitted and successfully written face grant,
  independently verified password reset, or explicit administrator reset clears
  the budget. Cooldowns and reboot do not replenish it. Short strikes retain
  their separate default 5/30-second policy; zero cannot disable enforcement.
  Selecting dual or experimental IR-only never clears or bypasses this history.
  Migration from legacy records starts a prospective epoch and cannot reconstruct
  erased history. See [persistent retry records](../user/DISABLE.md#persistent-retry-records).
  This 50-request ceiling is an enforced operational policy. Its number is not a
  biometric qualification target or a claim of desktop compliance with
  [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/).
  A false acceptance already defeats the authentication boundary; resetting after
  genuine success does not establish safety against that case. Root deletion,
  disk rollback and the ambiguity between socket delivery and durable reset are
  outside an exactly-once guarantee. The TPM does not count face attempts
  ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md)): it checks
  secrets and policies, not faces, so the record is the only count. It resists
  neither root, nor an offline change of the state directory, nor a boot of an
  older or writes-discarded copy of that directory on a boot chain the seal
  accepts. The last case stays open: full-disk encryption unlocked by a
  passphrase or PIN under `/var/lib/irlume` narrows it to boots that someone who
  knows the secret unlocks, but gives the record no freshness, and a verified
  root or a pcrlock policy does not narrow it. Ordinary password login remains
  available.
- **Socket connection limits.** The daemon socket is mode 0666 and every
  request is authorized by the peer's `SO_PEERCRED`, so any local account can
  open connections. irlumed serves at most 64 at once. 16 of those slots are
  reserved for root, where the greeters, `sudo` and the polkit helper run
  PAM, so those stay answerable whatever other accounts hold. The other 48
  are shared by every non-root uid, and one uid may hold at most 12 of them;
  one more is answered "daemon busy". A connection has 5 seconds from accept
  to deliver its whole request line, however many reads that takes, and 15
  seconds for each later read or write. The limit that remains: the cap
  counts uids as the kernel reports them, so several accounts together, or
  one account that runs processes under several uids (for example through
  subordinate uid ranges in `/etc/subuid` and a user namespace), can hold all
  48 shared slots. While they do, other non-root clients get "daemon busy":
  the CLI, the TUI, the KDE settings module, and lock screens that run PAM as
  the user, such as the KDE lock screen, whose face unlock then goes on to
  the password. No request is granted or authorized differently, and root's
  reserved slots stay out of reach of every non-root uid.

## Camera use by local accounts

Linux grants the camera devices only to the user of the active local session
on a seat: udev's `uaccess` rule, applied by logind. One exception is shipped
by design (#1069): the descriptor-attested YUYV IR cameras without per-frame
illumination records (`NO_RECORDS_YUYV_IR`, today the ThinkPad T480's IR
module) lose the `uaccess` tag via the packaged `72-irlume-ir-nodes.rules`,
so their nodes stay with root alone (0600) and no non-root program can
reach the emitter control between irlumed's reads around a burst (the burst
proof of ADR-0031 §4 needs that; the capture path re-reads the node's real
state per burst, so a node whose stale ACL outlives the rule's install keeps
today's confinement until the node is actually closed). irlumed opens the camera
as root on its clients' behalf, so it applies the same rule itself. A request
that turns a camera on (streams frames from it or lights its IR emitter) from
a non-root peer is served only while the peer's uid is the active user of a
seat, as logind records it (`ACTIVE_UID=` in `/run/systemd/seats/<seat>`). The
requests this covers are face authentication for the account's own user (a
lock screen that runs PAM as the user), `Identify` and `IdentifyFor`
(`irlume identify`, the TUI's recognition test), the framing guide
(`PositionSample`, `PositionSession`), `CameraDiagnostics`, and enrollment
(`Enroll`, `EnrollmentSession`, `AddScan`, `AddCameraGroup`). Root peers are
not asked: greeters, `sudo`, `su` and the polkit helper authenticate as root,
and the remaining camera requests are root-only already.

- The refusal comes before any camera work and before the account's retry
  budget is charged, like the other authorization refusals. An
  authentication gets the pre-camera policy refusal (`cause: policy`, or
  `not-authorized` for a client that asked for typed errors), so the PAM
  module falls back to the password; other requests get an error that says
  why.
- Seat state that cannot be read refuses. A machine with no logind seats
  (no `/run/systemd/seats`) turns the camera on for root only.
- The rule is per uid, like `uaccess`: while an account holds a seat, its
  other processes (an SSH login of the same account included) are served
  too. Any seat counts on a multi-seat machine.
- It is checked when the request arrives and again when the camera worker
  takes it. A framing session or an enrollment already running is not
  stopped by a session switch, just as an open device node is not revoked
  by one.
- `ListCameras` and `CaptureModeStatus` open camera nodes to classify them or
  read their capture qualification, but start no stream and light no
  emitter; any peer may still send them, and the arbiter serializes them as
  camera work.

## Remote sessions

The camera answers for whoever sits at this machine, so pam_irlume stands down
(it returns `PAM_IGNORE`, and the stack goes on to the password) for a PAM
transaction it can tell is remote:

- `PAM_RHOST` names another host. Empty, `localhost`, `localhost.localdomain`,
  `127.0.0.1` and `::1` count as local, in any case and with surrounding
  blanks trimmed. Every other value counts as remote, other loopback
  spellings such as `127.0.0.2` or `::ffff:127.0.0.1` included.
- `SSH_CONNECTION` or `SSH_TTY` is set, as for `sudo` in an ssh shell.
  These come from the calling process's environment, which its user can
  change, so for a consent prompt or a privilege elevation the module also
  reads a login session (below) rather than relying on them alone.
- The service is remote by name: the shared service table's `sshd`, `remote`
  and `cockpit`, and the remote-desktop names (`xrdp*`, any name containing
  `vnc`, `xpra*`, NoMachine's `nx*`). A web console behind a local reverse
  proxy reports a loopback `PAM_RHOST`, so only its name gives it away.
- `PAM_XDISPLAY`, or a `PAM_TTY` a display manager filled with its display,
  names an X display on another host (`host:N`), as a login screen served
  over XDMCP does while leaving `PAM_RHOST` unset. A TCP display on this
  machine (`localhost:10`, the shape ssh X11 forwarding gives) counts too;
  `:N`, `unix:N`, `unix/:N` and a tty device do not.
- The service is a consent prompt (polkit's `polkit-1`), and the agent that
  asked is in a remote login session, or its session cannot be resolved.
  polkit's agent helper carries no `PAM_RHOST` and no ssh variables, so this
  is how a prompt answered at pkttyagent in an SSH session stays off the
  camera. The agent is the process at the other end of the helper's socket
  (the socket-activated helper) or the helper's parent (the setuid one).
- The service is a privilege elevation (`sudo`, `sudo-i`, `su`, `su-l`,
  `runuser`, `runuser-l`, `doas`), and the process running the transaction,
  the elevation command itself, is in a remote login session, or its
  session cannot be resolved. A command run from cron or a system service
  belongs to no login session, so face stays off there as well.

For the last two, a process's cgroup names its logind session only where
logind puts one (`user.slice/user-<uid>.slice/session-<id>.scope`), and the
session must be that user's and say `REMOTE=0`. A process the user's service
manager runs, such as a desktop's own polkit agent, a terminal that KDE
Plasma or GNOME starts, or a scope the user created under any name, belongs
to no session, and the module then takes the user's display session, as
polkit does.

LightDM's XDMCP and VNC servers give remote users a login screen through the
same `lightdm` service as the local one, and set no `PAM_RHOST`; an Xvnc
display is `:N` like a local one. So while either server is on in LightDM's
configuration, `irlume login enable` and the reconcile unit (whose path unit
watches LightDM's configuration files as well as the PAM files) keep irlume's
face and fingerprint lines out of `lightdm`, removing them if they are there, and
leave only its `reseal` lines, which never reach the camera and hand a GNOME
keyring token over; `irlume doctor` warns. Both servers are off by default.
A running LightDM keeps the configuration it started with, so the face lines
also stay out while the running LightDM started before its configuration last
changed. Once LightDM has restarted with the server off, the reconcile unit
puts them back. The path unit reacts within a second to an edit in place; a
file replaced by rename (`sed -i`, most configuration managers) escapes file
watches, and the reconcile timer then applies the rule within 30 minutes. After
turning XDMCP or VNC on that way, run `sudo irlume login reconcile` before
restarting LightDM.

Where irlume's LightDM units are installed, that rename gap is closed before
every start rather than after it: `irlume-lightdm-prepare.service`, ordered
before `lightdm.service` through a package drop-in, reads the configuration
LightDM is about to load (`lightdm --show-config` runs before LightDM starts
its servers) and republishes the private, read-only PAM view that the unit
binds over `/etc/pam.d`. A configuration replaced by rename can therefore not
produce an unprotected start, and a failed or masked preparation stops the
LightDM start instead of allowing one; nothing in that hook waits for
`irlumed`. The private-view services have a 90-second startup allowance for
cold executable and configuration reads on slow storage, with a 60-second
deadline for each manager or configuration observation. These are startup
bounds, not changes to an authentication attempt's budget; a preparation
failure still blocks the LightDM start. A path unit watching the PAM
directories (`PathModified`, which
renames cannot escape) refreshes the view of a running LightDM when the
distribution regenerates the shared stacks.

What the module cannot tell apart, and has to be handled outside it:

- Remote-control software attached to the real login screen or desktop
  (x11vnc on `:0`, an RDP screen share, NoMachine to the physical session).
  The PAM request comes from the local greeter or lock screen and looks
  exactly like someone at the keyboard. Do not expose a login or lock screen
  with face login wired to remote control.
- GNOME Remote Desktop's multi-user remote login, which authenticates through
  the ordinary `gdm-password` service. If that transaction sets no
  `PAM_RHOST`, it looks local. Do not wire face login where GNOME Remote
  Login is enabled.
- A fingerprint reader in a shared stack. `irlume fingerprint enable` puts
  `pam_fprintd` into the distribution's shared stack (`common-auth`,
  `system-auth`), which LightDM's login screen includes. Where irlume's
  LightDM units are installed, the private PAM view answers this: while
  XDMCP or VNC is enabled, the view's copies replace each `pam_fprintd`
  rule with an inert, jump-preserving slot, so a finger presented at the
  machine cannot answer a remote LightDM login; the shared files, other
  services and desktop sessions keep fingerprint, and a LightDM started
  with both servers off keeps it too. Residual: an installation without
  the LightDM preparation units (a source install that skipped them, or an
  uninstall that removed the drop-in), or a LightDM started outside its
  systemd unit. Without the view, do not enable fingerprint login together
  with LightDM's remote servers.
- A command an SSH user starts inside their service manager
  (`systemd-run --user`), a consent agent or an elevation command alike, is
  judged by their display session, which is local while they are also
  logged in at the machine. A process keeps the session it was started in:
  a shell in a terminal multiplexer (`tmux`, `screen`) started at the
  machine and later attached over SSH is judged local.
- A remote login through a service irlume does not know by name, into which
  pam_irlume was added by hand, that sets neither `PAM_RHOST`, the ssh
  variables nor a remote X display.
