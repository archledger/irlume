# Honest limitations

What irlume does not do, and the measurements behind each limit. The short summary lives in [README.md](../../README.md); every claim below maps to a check you can reproduce in [docs/security/VERIFY.md](../security/VERIFY.md).

## At a glance

| Area | Limitation | What happens or what to do |
|:--|:--|:--|
| Printed photos | Algorithmic IR liveness alone accepted a glossy print in 69 of 70 tests | Shipped default-on ViT RGB + FLIR IR PAD pair refused it (`p_fake` 0.941 to 1.000); misses fall back to password |
| Startup camera activity | No camera opens at daemon start; stale qualification can trigger one delayed background probe | Serialized by camera lease (probe holds lease while measuring; auth waits for active holders); run `irlume camera-tune` on demand |
| XFCE lock screen | `xfce4-screensaver` is unsupported by design | LightDM greeter, `sudo`, and polkit still work on XFCE |
| Lighting extremes | Bright outdoor IR (> `~170`) or dim rooms (`ViT` median >= `0.55`) can reject genuine faces | Fails closed; move out of harsh IR, add room light, or type your password |
| RGB-only cameras | Restricted to live-session screen unlock | Cold login, GDM lock, `sudo`, polkit, and keyring stay password-only by design |
| Split USB / YUYV IR / NV12 | NV12 and MJPG IR refused; split USB & YUYV IR require explicit gates | Authorize split pair (`ADR-0032`) and meet `ADR-0031` burst/access rules |
| Borderline IR rate (N930W) | Measured `3443:c803` streams `14.73` to `14.79 fps` vs `14.55 fps` floor | Dips refuse safely to password (`delivered rate below floor`) |
| Certification & trust boundary | Self-tested against ISO/IEC 30107-3 (no iBeta); root on a live host is trusted | Use full-disk encryption (unlocked by a passphrase or PIN) plus pcrlock covering PCR 4 for offline disk protection |
| Tier-2 screen-flash & NIR PLR | Not activated: `irlumed` is headless, no real display-lit RGB or visible-step human PLR captures exist, and ambient light degrades screen-flash SNR ([ADR-0053](../architecture/adr/0053-phase5-tier2-remediation-v4l2-lock-and-hardware-prerequisites.md)) | Default-OFF (`IRLUME_PHASE5_TIER2`); zero-flash Track 2.2 near-field NIR photometry (`ADR-0050`) remains active |

## No startup camera open (conditional requalification)

Since `#603`, `irlumed` no longer opens the IR camera or lights the emitter at startup. Startup verification is deferred to the first authentication, and `irlumed` applies the known emitter control as part of every capture's open path, surfacing a dark emitter through auth-path diagnostics. Camera discovery and classification are query-only (no streaming, no frames, no emitter writes).

One non-interactive capture path remains, and it is conditional: when stored capture qualification no longer matches the live hardware (after a kernel upgrade, USB replug, or driver update), a background requalification probe starts 60 seconds after daemon startup and measures the pair for up to one minute (with the IR emitter firing). It is serialized through the camera lease: the probe holds the lease for the duration of the measurement and does not preempt an active holder, and an authentication arriving mid-probe waits for active lease holders to finish rather than preempting the probe. You can run the same measurement manually with `irlume camera-tune`.

## XFCE lock screen (`xfce4-screensaver`)

Face unlock is unsupported on `xfce4-screensaver` by design. When the screen locks, `xfce4-screensaver` pre-starts its PAM conversation immediately, auto-answers module prompts without user action, hides PAM prompt text, and refuses to submit an empty field (ruling out empty-Enter on-demand consent).

Instrumented tests on Manjaro XFCE confirmed that the camera fires at lock-open on any input (including typing your password), violating irlume's rule that typing your password never triggers the camera. Every other XFCE surface works (LightDM greeter on-demand, `sudo`, polkit). The screensaver inherits this conversation style from `gnome-screensaver`, so challenge-response and OTP PAM modules misfire the same way (reported upstream).

## Printed photos and model provenance

In the [2026-06-30 self-test](../pad-results/2026-06-30-ir-liveness-selftest.md), the algorithmic IR gate alone accepted a life-size glossy vinyl print in 69 of 70 presentations. Because that cue checks a brightness ratio on a 2D IR sensor, an angled print reproduces the same falloff as a real face.

The shipped default-on PAD pair ([ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md)) refused the same print at `p_fake` `0.941` to `1.000`, including when enhanced with an IR-absorbing patch. Weights are bundled, pinned in `models/SHA256SUMS`, and checked against that embedded manifest at daemon startup (logging a warning on mismatch by default; set `IRLUME_MODELS_STRICT=1` to refuse unverified PAD weights, keeping `irlumed` running while failing affected face paths closed to password). Their upstream publishers document neither training data nor reproduction steps, which is disclosed at startup and in [models/README.md](../../models/README.md) ([ADR-0001](../architecture/adr/0001-liveness-pad-strategy.md), amended by ADR-0013). Every PAD miss falls back to your password.

## Lighting extremes (bright IR and dim rooms)

### Bright infrared behind you

The IR gate infers 3D falloff from emitter illumination; open sky or a hot lamp behind you floods the sensor. In a 430-sample field session, matching was reliable below ambient `~120` (0 to 255 IR scale) and rejected 129 of 129 genuine attempts above `~170`. When the camera confirms a lit/dark pair for the selected frame, applicable refusals suggest moving away from the light or using your password.

### Dim rooms and RGB PAD false refusals

The ViT RGB cue ([ADR-0013](../architecture/adr/0013-ship-pad-models-default-on.md), amended by [ADR-0051](../architecture/adr/0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md)) is deny-only and rejects when the median of the last five scores reaches `0.55` (short-circuiting on uninterrupted finite windows once 3 of the first `< 5` scores reach `0.55`, while genuine grants still require all five votes; set `IRLUME_PHASE3_PAD=0` to wait for all five votes on spoofs too). Single genuine frames already approach that line (desk-light m96 max `0.551`, LFW q99 `0.565`), which the five-frame median normally suppresses.

- **Sensitivity on LFW (423 identities with 5+ photos):** Adding `+0.05` to every frame puts 5% of independent five-frame groups (and 12% of same-person groups) at or above `0.55`; adding `+0.08` puts 37% to 40% there.
- **Observed field case:** A reported ThinkPad T480 split-pair attempt in a dim room was refused at median `0.578` (while cross-spectrum cues stayed live) and granted with the room light on (`0.428` to `0.507`). Offline, darkening images lowered scores while sensor grain raised them by a median of `0.04` to `0.05` on LFW (and `0.07` or more for 47 to 61 of 200 faces; tracked in `#1155`, [measurement](../research/2026-10-21-vit-dim-room-cue-evaluation.md)).
- **Behavior:** Refusals fail closed to your password. When a failed RGB+IR or RGB-only frame is dim (`rgb_bright < 55`) or heavily denoised/soft (`sharp < 50`), PAM shows a single action prompt (`"it is too dark to see your face; add light"` or `"lighting is too dim or soft; add light on your face or use your password"`) without revealing PAD scores or thresholds; sharp, well-lit attack or score refusals stay silent at the prompt. irlume does not brighten the screen as a fill light (unlike Windows Hello's optional low-light sign-in, which Microsoft removed temporarily and scheduled to return from November 2026).
- **Deferred Phase 4 mitigations:** Passive RGB forensics denial, live 9D SH relighting before AuraFace, `#1155` `PadVitNoiseTier` routing to SecureDark IR-only, live swap-guard auto-reset, active V4L2 Smith-predictor AE writes, and active OLED PWM/PRNU bursts remain deferred and inactive pending real-hardware and multi-subject calibration ([ADR-0052](../architecture/adr/0052-phase4-forensics-relight-swap-remediation-and-deferral.md)). Only the strictly non-denying `tightened_emitter_off_verdict` diagnostic field runs by default (disabled via `IRLUME_PHASE4_GUARDS=0`).

## Camera tiers, split pairs, and IR pixel formats

- **RGB-only cameras:** Limited to live-session screen unlock by design, never cold login, GDM lock, `sudo`, polkit, or keyring unlock.
- **Legacy settings:** Stored `require_eyes_open=true` blocks face auth during the one-release migration window; clear it with `irlume profiles eyes-open off`. Head gestures are retired ([HEAD-GESTURE-REMOVAL.md](../architecture/HEAD-GESTURE-REMOVAL.md)).
- **Separate-USB RGB and IR cameras (split pairs):** Some laptops (such as the ThinkPad T480, `#887`) expose color and IR cameras as separate USB devices. Because irlume pairs RGB and IR within one physical camera ([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) §3), enrollment and authentication with both cameras refuse and report that the two nodes are on different USB devices (leaving those hosts RGB-only unless the machine owner authorizes the pair and enables experimental split pairs; see [COMMANDS.md](COMMANDS.md#experimental-opt-in) and [ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md)).
- **NV12 and MJPG IR cameras:** NV12 IR streams expose no measurable sensor ceiling and always fall back to password as `"IR exposure unmeasurable"`. IR cameras offering MJPG (alone or beside YUYV) are unsupported.
- **YUYV-only IR cameras (per-burst proof):** Descriptor-attested YUYV-only IR cameras (such as T480 `5986:1141`) earn a raw-luma clipping ceiling (`235`) only when the open format is limited range, no frame in the session violates footroom or flat-chroma bounds, the emitter is active (built-in/saved control held by the stream guard, or the camera's default alternating face-auth control), and the burst proves emitter alternation ([ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) §4, amendments 2026-10-13 and 2026-10-14).
  - Because these cameras lack per-frame illumination metadata, burst alternation marks lit frames and another program opening the IR node could disturb it. Bursts are judged only under experimental split-pair opt-in or on an access-hardened IR node closed to seat users by `72-irlume-ir-nodes.rules` (applies at next plug or boot; an already-open descriptor stays usable so a udev trigger alone is insufficient; verify via `irlume doctor`'s `ir-node-access` check, ADR-0031 amendment 2026-10-17, `#1069`).
  - T480 `5986:1141` ships a validated built-in emitter control with a reporter-verified face grant (ADR-0031 amendment 2026-10-20, `#887`); no manual override is needed, though broader hardware qualification remains open and dim-room RGB PAD refusals still apply. Every other YUYV burst refuses the same way as NV12.

## Borderline IR delivery rate (NexiGo HelloCam N930W)

Every capture requires each stream to deliver at least 97% of its role floor (`14.55 fps` for IR; `crates/irlume-camera/src/rate_gate.rs`). The measured N930W (`3443:c803`) settles at `14.73` to `14.79 fps` (1.2% to 1.7% above the floor on minihost in [startup flush measurement](../research/2026-08-22-startup-flush-fleet-measurement.md), and `14.76 fps` split-pair on archhost, `#1063`). Other units sold as N930W (such as `3443:930d`) are different hardware designs and are unmeasured ([PLATFORMS.md](../user/PLATFORMS.md)).

A dip below the floor refuses with `delivered rate below floor`: authentication falls back to password, and enrollment exits with that error without overwriting an existing enrollment (1 of 3 enrollments on the attended split rig hit this, and the next attempt succeeded). Inspect measured rates with `irlume camera diagnostics --json`. The floor tolerance is not lowered for one camera: it is already fitted to this unit, lowering it would admit degraded links on other cameras, and camera profiles carry no tuning fields in schema v1 ([ADR-0023](../architecture/adr/0023-camera-profile-layer.md)).

## Certification and trust boundary

- **Not lab-certified:** Self-tested against ISO/IEC 30107-3 with no iBeta certification. Demographic accuracy tuning ([FAIRNESS.md](../security/FAIRNESS.md)) is ongoing.
- **Root on the live machine is trusted:** `irlumed` holds decrypted embeddings in RAM during a match, unlike Windows Hello's VBS enclave.
- **Offline disk protection:** Templates copied to another machine fail to decrypt ([tested](../security/SECURITY_AT_REST.md)). On the original machine, the TPM seal binds the boot chain rather than the root filesystem, so protecting sealed secrets against offline tampering requires full-disk encryption (unlocked by a passphrase or PIN), or an integrity-verified root whose root hash is bound by a `pcrlock` policy or signature alongside a `pcrlock` policy covering the boot loader (PCR 4) because PCR 4 alone does not protect a GRUB command-line root hash measured into PCR 8; writable `/var/lib/irlume` still requires passphrase/PIN full-disk encryption, and `pcrlock` alone does not protect an unencrypted root ([SECURITY_AT_REST.md](../security/SECURITY_AT_REST.md), layer 3).
