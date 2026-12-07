# Book 2 Native Backend: Rung 4 (G1) Candidate Contract, Instrumented Stack Audit, and Independent Bounded Safety Review

**Status:** **Owner-approved 2026-12-07 for Rung 4 (G1) pretrial review** (closing **Precondition #1 only**; `Part of #1379.`, prepared 2026-12-06 from baseline `origin/main` `fae6ef48c5ec0239e3ad86f0e22d40755d00d7cc`, updated 2026-12-07 after Pre-G3q offline preparation). G1 is a pretrial review of the exact candidate contract, exact instrumented lab stack, allowed operations and formats, and independent bounded safety prerequisites ([ADR-0041 Section 11](../../architecture/adr/0041-admission-first-embedded-ir.md#11-all-gates-stay-closed-every-pass-has-a-restricted-permission), [ADR-0042 Section 1](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md#1-select-one-closed-default-off-candidate), [Lab Boundary Design Section 3](2026-11-28-embedded-book2-lab-boundary-design.md#3-keep-recovery-and-optical-qualification-separate)). Preconditions #2 through #8 and Rung 5 (B12 / G3q) remain hard-blocked.

This document **does not**:

- authorize Rung 5 (B12 / G3q), executing passive hardware inventory without separate approval and consent, device access, or opening any camera;
- satisfy G2 local slot qualification or produce G3q hardware, receiver, timing, or optical measurements;
- authorize product code changes (`crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`, PAM, `irlumed`), enrollment (G3a / G9), authentication (G3b / G10), PAD/recognition qualification (G7 / G8), or credential release (G11 / ADR-0003); or
- authorize contacting the reporter.

**Physical safety hardware status:** **No independent physical end-of-emission cutoff exists or is verified today, and no calibrated independent optical detector exists or is qualified today.** Software `strobe=0`, `STREAMOFF=0`, `Camera::stop()`, cached V4L2 readback, dark frames, and hold flags never establish a non-arming barrier or optical OFF. All offline lab results (`B01` to `B11`, `85` guest cases, `170` receipts, `15` Rung 3 TCG cases, `257+` Rust tests, `book2_lab_sim`, `book2_lab_imgu`, `model-optics`) prove offline software contracts only and never establish real Book 2 hardware behavior, optical state, G2 readiness, or product safety.

**Plans:** [2026-12-06-embedded-book2-native-backend-rung-4-g1.md](../plans/2026-12-06-embedded-book2-native-backend-rung-4-g1.md), [2026-12-07-embedded-book2-passive-inventory-and-pre-g3q.md](../plans/2026-12-07-embedded-book2-passive-inventory-and-pre-g3q.md).
**Pre-G3q specification:** [2026-12-07-embedded-book2-passive-inventory-and-observer-design.md](2026-12-07-embedded-book2-passive-inventory-and-observer-design.md).
**Governing design documents:** [ADR-0041](../../architecture/adr/0041-admission-first-embedded-ir.md), [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md), [Experimental Design](2026-11-27-embedded-book2-experimental-design.md), [Lab Boundary Design](2026-11-28-embedded-book2-lab-boundary-design.md), [Native Backend Design](2026-11-28-embedded-book2-native-backend-design.md).

---

## 1. Exact Candidate Board and Endpoint Identity Contract

The G0 class selection ([ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md)) admits for offline design and future G1/G3q consideration one closed, default-off native embedded RGB+IR candidate: the **13.5-inch `Surface_Book_1832` Core i5-7300U** variant with front OV5693 RGB and OV7251 IR on shared Intel IPU3 CIO2 plus ImgU.

### 1.1 Four-Tier Provenance Separation

Every fact in this review belongs strictly to one of four provenance tiers. Never promote a lower tier into an allowlist, hardware proof, or loaded-stack assumption.

#### Tier 1: Source-Verified Facts (Pinned Upstream Code and Repository Policy Only)

- **Pinned baselines:** Linux `v7.3.5` (`988117cc1bb17338c586a4e21ade88b5397eac33`), libcamera `v0.8.0` (`df8e348d64b4932a0676256ed24f0da3ee9438bc`), published OV7251 backport snapshot `antoine79/surface-ir-camera` (`0126416f472674c47f652f4062ca4e69db4e70a8`), and Irlume G0 class selection (`ADR-0042`, accepted 2026-11-28 at `792121a5`).
- **Intel IPU3 CIO2 (`ipu3-cio2.c` / `ipu3-cio2.h` at `988117cc`):**
  - Single shared DMA channel 0 (`CIO2_DMA_CHAN = 0U`, `ipu3-cio2.h:306`) and single `cio2->cur_queue` (`ipu3-cio2.c:999`).
  - `cio2_hw_exit()` (`ipu3-cio2.c:523-551`) writes `0` to `CIO2_REG_IRQCTRL_MASK`, `CIO2_REG_IRQCTRL_ENABLE`, `CIO2_REG_CSIRX_ENABLE`, and `CIO2_REG_MIPIBE_ENABLE`, clears `CIO2_REG_CDMAC0(0)`, polls `CIO2_CDMAC0_DMA_HALTED` (`BIT(31)`) every `4 ms` up to `2 s` (`readl_poll_timeout`), and sets abort bits (`CIO2_PXM_FRF_CFG_ABORT`, `CIO2_PBM_FOPN_ABORT(i)`) across all four ports (`i = 0..3`). `STREAMOFF` returns `0` even after a DMA-halt timeout.
  - `V4L2_PIX_FMT_IPU3_Y10` (`ip3y`, `0x79337069`) is multi-planar 1-plane packed 10-bit LSB-first (25 samples per 32-byte chunk; top 6 bits of byte 31 are padding; stride `DIV_ROUND_UP(width, 50) * 64` = `832` bytes/row and `399,360` bytes/frame at `640x480`; 650 sample slots per row with slots `640..649` unspecified; `pixfmt-yuv-luma.rst:56-66`, `ADR-0041 Section 8`).
  - `try_fmt` silently substitutes `formats[0]` (`V4L2_PIX_FMT_IPU3_SGRBG10`) on an unknown FourCC (`ipu3-cio2.c:1095-1124`); `cio2_v4l2_s_fmt` has no `vb2_is_busy()` check.
  - `cio2_buffer_done()` presets `bytesused = sizeimage`, logs short DMA (`payload length is ..., received ...`) while still completing `VB2_BUF_STATE_DONE` with `V4L2_BUF_FLAG_ERROR` clear, never writes `data_offset`, stamps `ktime_get_ns()` once per ISR service pass (`ipu3-cio2.c:558,586,593`), and resets `frame_sequence` to `0` at stream start (`:1000`).
  - Receiver and video sink pads carry `MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT` (`:1518-1519,1529`).
- **vb2 and Media Controller (`988117cc`):**
  - `vb2` clears `started` on a failed start (`videobuf2-core.c:1769-1789`), clears `V4L2_BUF_FLAG_DONE` before `VIDIOC_DQBUF` returns (`videobuf2-v4l2.c:845-850`), and invokes `start_streaming` only after buffers are queued.
  - `v4l2-subdev.c:487-495` (`call_s_stream`) logs `dev_warn("disabling streaming failed (%d)")` and **overwrites `ret = 0`** whenever `enable == 0 && ret < 0`.
  - `drivers/media/mc/mc-device.c:429` (`ioctl_info[]` for `MEDIA_IOC_SETUP_LINK`) checks `MEDIA_IOC_FL_GRAPH_MUTEX` with **no `filp->f_mode & FMODE_WRITE` check**; confirmed live in the lab `ro-media-link` probe where `open(O_RDONLY)` on mode `0400` + `BPF_DEVCG_ACC_READ` succeeds in toggling a link (`ioctl_rc=0`).
  - `MEDIA_IOC_G_TOPOLOGY` and `MEDIA_IOC_SETUP_LINK` lock `mdev->graph_mutex` per individual ioctl (no multi-ioctl atomicity), and `mdev->topology_version++` fires only on object create/destroy (`mc-entity.c:168,181`), never on link-flag toggles (`mc-entity.c:1287-1309`). Re-registration resets `topology_version` to `0` and can reuse minor numbers, while `/sys/dev/char/<maj>:<min>` `kernfs` inode is unique within a boot.
- **libcamera `v0.8.0` (`df8e348d`) and `ipu3-imgu` (`988117cc`):**
  - Stock `PipelineHandlerIPU3::match()` calls `disableLinks()` on both CIO2 and ImgU before camera acquisition (`ipu3.cpp:848-898`); `registerCameras()` initializes both ImgU pipes and probes sibling sensors up to 2 cameras (`:1040-1079`).
  - `start()` ignores passed controls (`:721`); `start()` and `stopDevice()` swallow or fold rollback/stop errors (`:721-801`); repeated starts in one manager accumulate signal connections (`:480-719`); `CameraManager` calls `std::abort()` on fatal log or a second instance (`camera_manager.cpp:306-326`); `MediaDevice` relies on `lockf` dropped on any process close (`media_device.cpp:144-169`); no OV5693 tuning file exists and no `AeState` is reported.
  - `IPAManager::createIPA<T>()` (`ipa_manager.h:35-56`) constructs `T::Isolated` whenever `isSignatureValid()` is false (missing `HAVE_IPA_PUBKEY`, missing `gnutls`/`libcrypto`, absent/invalid `.sign`, YAML `ipa.force_isolation`, or any non-empty `LIBCAMERA_IPA_FORCE_ISOLATION`, including `"0"`).
  - `ipu3-imgu` starts a pipe only when every enabled node streams (`ipu3-v4l2.c:423-502`), fails a second pipe's `STREAMON` with device-wide `EBUSY` (`:481-486`), and `ipu3-css.c:608-647` returns `void` on stop failures, only calling `dev_err`.
- **Published OV7251 backport (`0126416f`) vs mainline (`988117cc`):**
  - Backport adds `V4L2_CID_FLASH_STROBE_OE` (`0x9c090e`, bool `0..1`, default `0`), switches `V4L2_CID_GAIN` to `V4L2_CID_ANALOGUE_GAIN`, adds `V4L2_SUBDEV_FL_HAS_EVENTS`, silently returns `0` with zero I2C traffic when controls are written while idle (`ov7251.c:1072-1073`), reapplies cached controls (including strobe) via `__v4l2_ctrl_handler_setup()` before setting `SC_MODE_SELECT=1` on `s_stream(1)` (`:1378-1414`), writes software standby only on `s_stream(0)` leaving strobe registers and V4L2 cache untouched (`:1416-1418`), checks only `ret < 0` on `i2c_master_send()` where `ret == 0` is a short/unexecuted transfer (`:711-754`), and uses 1000 ms runtime PM autosuspend (`backport:1822-1824`, `mainline:1747-1749`).
- **Observable module-fingerprint facts (`988117cc`, ADR-0041 Section 7):**
  - Real sysfs exposes `srcversion`, ELF `.note.gnu.build-id` (with `CONFIG_KALLSYMS=y`), `taint`, `initstate`, `import_ns`, and `parameters/*`, alongside `/sys/kernel/notes`, `/proc/sys/kernel/osrelease`, `/proc/version`, `/proc/cmdline`, `/sys/module/module/parameters/sig_enforce`, and `/sys/kernel/security/lockdown`.
  - `/sys/module/<mod>/signer` and `/sys/module/<mod>/vermagic` **do not exist** in Linux `988117cc` (`kernel/module/main.c:1085-1102`). On-disk `modinfo` is admissible only after matching loaded `.note.gnu.build-id` against the on-disk `.ko` `NT_GNU_BUILD_ID`.

#### Tier 2: Non-Authoritative Reporter Observations (Leads Only, Never Allowlists or Inventories)

- Hardware described in `#1379#issuecomment-7229600363`: 13.5-inch `Surface_Book_1832`, Core i5-7300U, UEFI reported as `394.779.768`.
- Software described in `#1379#issuecomment-7229600363`: `7.3.5-arch1-1-surface`, locally rebuilt OV7251 DKMS backport, local uninstalled libcamera `0.8.0` build (IPU3 pipeline only).
- Earlier observations: one front RGB frame (`640x360-NV12`, `cam -c 2 -s width=640,height=360 -C1`, exit `0`, `#1379#issuecomment-7144057589`), earlier IR preview through a viewing bridge, sanitized topology (`#1379#issuecomment-7085840883`) showing rear (`ov8865 6-0010 -> csi2 0`), front (`ov5693 5-0036 -> csi2 1`), IR (`ov7251 6-0060 -> csi2 2`), lens (`dw9719 6-000c`) on `ipu3-cio2` and `ipu3-imgu` on a second media device, and reported `640x480` `Y10_1X10`.
- **Governance rule ([ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md)):** None of these observations constitutes a passive inventory, a pinned loaded stack, an allowlist, or consent to any run. Willingness to test is not consent to a specific protocol.

#### Tier 3: Unknowns Gated on an Approved Passive Inventory (Before G3q / B12)

`scripts/research/1379-lab-discovery/contract/front.contract` (`ov5693_2-0036 -> csi2_0`, `ov7251_4-0060 -> csi2_1`, `ov8865_3-0010 -> csi2_2`, `imgu_1`) is **explicitly synthetic** until an approved passive inventory of the physical unit settles:

- Exact physical topology of both media graphs: entity names, I2C bus/addresses, CSI-2 port indices and order, ImgU pipe assignment, pad flags, initial link states, and ancillary lens links (notably `dw9719 6-000c` `MEDIA_LNK_FL_ANCILLARY_LINK`).
- Exact front camera ID (`Location`, `Model`, libcamera camera ID), sensor rotation, and mirroring/orientation.
- Whether OV5693 and OV7251 share a power rail, regulator, clock, or GPIO.
- Exact loaded kernel and module identity on the physical unit: kernel release, `srcversion`, ELF build-ID notes matched to on-disk `.ko`, `taint`, module parameters, `sig_enforce`, `lockdown`, exact OV7251 backport revision, and control IDs/types/ranges/defaults.
- Whether the reporter's local libcamera build loaded `ipa_ipu3.so` threaded or isolated (Section 3.1).

#### Tier 4: Unknowns Gated on G3q Hardware Measurement (and Pre-Non-Arming Gate)

- **Pre-non-arming gate ([Native Backend Design Section 10](2026-11-28-embedded-book2-native-backend-design.md#10-open-items)):** STROBE pad electrical level during sensor standby and at power-up, plus the exact emitter driver IC/circuit part (requires authorized documentation and calibrated measurement **before any non-arming real-unit stage**).
- **ImgU and timing:** Acceptance of `1280x960` (from full `2592x1944`) vs `640x480` (binned), real image quality, AE convergence without an OV5693 tuning file or `AeState`, real phase/handover latencies, and whether positive sensor power-off (up to `1000 ms` autosuspend) is required between phases.
- **CIO2 silicon behavior:** Whether real CIO2 zeroes `ip3y` trailing padding (slots `640..649`, byte 31 top 6 bits), how a short DMA appears in real buffers, and empirical active-vs-stopped bit polarity of the five unpolled CIO2 receiver/frame status fields (Section 3.2).
- **Optical and real-boot behavior:** Per-unit per-gain/exposure 10-bit ceiling, black/clipping behavior, real `0xaa` alternate-frame pattern and `0x3b8c` span duty behavior, actual optical ON/OFF latency, ambient vs active-IR provenance, visible privacy indicator presence, negotiated stream completeness, clock/sequence semantics, and driver stop/restore outcomes on the dedicated G3q boot.

### 1.2 Dispatch Key, Allowed Operations, Formats, Routes, and Hard Exclusions

- **Dispatch key ([ADR-0041 Section 7](../../architecture/adr/0041-admission-first-embedded-ir.md#7-dispatch-by-exact-device-and-variant-contract), [ADR-0042 Section 1](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md#1-select-one-closed-default-off-candidate)):** Conjunction of exact DMI `product_sku` (`Surface_Book_1832` 13.5-inch i5-7300U variant), exact media-graph signature (`ipu3-cio2` + `ipu3-imgu` + registration/kernfs identity), and exact loaded kernel/module fingerprint. Never match on product name, prefix, numeric suffix, ACPI HID `INT347E`, `/dev/v4l-subdevN` numbers, or `cameras.d` profiles.
- **Allowed operations and routes (non-granting lab / future G3q only, sequential, single reservation, non-person target):**
  - Standalone front RGB route check, standalone IR route check, `RGB -> IR -> RGB` (`rgb-ir-rgb`), and `IR -> RGB -> IR` (`ir-rgb-ir`), strictly one phase at a time with verified stop and handover between phases.
  - Named bursts only (`armed=none`, `armed=2` on `rgb-ir-rgb`, `armed=1` or `armed=1,3` on `ir-rgb-ir`), each listed burst requiring fresh independent supervisor clearance and its own fsynced per-arm record before arming.
- **Allowed endpoints and formats:**
  - **Front RGB (OV5693):** Pinned libcamera `v0.8.0` (`df8e348d`) + reviewed `book2-lab.patch` (threaded IPA only), single Viewfinder `NV12` (`0x3231564e`) stream accepting `Valid` validation only, 4 buffers, fixed mode (`sim-1280x960` in lab; `unit-1280x960` from `2592x1944` with `unit-640x480` binned alternative for G3q), strictly increasing sequence ordering, `SensorTimestamp` recorded as IRQ-service `CLOCK_MONOTONIC`.
  - **IR (OV7251):** Native CIO2 `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE` (1 plane), `V4L2_PIX_FMT_IPU3_Y10` (`ip3y`, `0x79337069`), sensor ACTIVE `640x480` `MEDIA_BUS_FMT_Y10_1X10` (`0x200a`), stride `832` bytes, `sizeimage = 399360`, 4 `MMAP`-only buffers, full 10-bit unpacked to `u16`, strobe `V4L2_CID_FLASH_STROBE_OE` (`0x9c090e`) bool `0..1` default `0`, armed only while streaming and disarmed (`0`) while still streaming before `STREAMOFF` (zero OFF write for unarmed bursts).
- **Hard exclusions (never admitted under this contract):**
  - **Hardware:** Rear `OV8865`, 15-inch Surface Book 2, non-i5-7300U CPUs, other Surface SKUs or IPU generations, virtual/`v4l2loopback` nodes, viewing bridges, software stand-ins.
  - **Capture and pipeline:** Concurrent RGB+IR capture (at any timestamp skew), IR-only route or IR-only fallback on missing/stale/conflicting RGB, RGB-only grant, `USERPTR` buffers on IR, isolated IPA proxy, stock shared desktop, PipeWire/GStreamer, privileged video broker.
  - **Product, auth, and data:** Product admission (`crates/`, `packaging/`, `nix/`, PAM, `irlumed`), `ConnectedPair`/`SplitPair`/`IrOnlyExperimental`/`face_tier`/`ir_available`, `cameras.d` allowlists, G2 slot authorization, G3a enrollment, G3b authentication, G7/G8 evaluation or temporary biometric comparison references, G9 bindings, G10 warm `kde`/`cosmic-greeter` unlock, G11 cold `sddm`/KWallet/`UnsealKeyring`/ADR-0003 secret release, Elevation/AppConsent, any change to ordinary USB/fingerprint/password routes, and pixel or biometric data in logs, receipts, or fixtures.

---

## 2. Exact Instrumented Stack Audit and Cryptographic Inventory

Every pinned upstream commit and the entire Rung 1 through Pre-G3q lab stack (**119 locked files total**: **44 core security-critical files** audited line by line in Sections 2.3 through 2.5 plus the read-only passive inventory collector, and **75 supporting runtime, build, contract, runner, fixture, workflow, and test files** covering the remainder of `scripts/research/1379-lab-{boot,capture,discovery}/` and `.github/workflows/book2-lab.yml`) are recorded below and machine-verified by [`verify_g1_stack.py`](../../../scripts/research/1379-lab-discovery/verify_g1_stack.py). Any unreviewed edit to any of the 119 locked files, or any unlisted file added anywhere under `scripts/research/1379-lab-{boot,capture,discovery}/`, causes `test_verify_g1_stack.py` to fail until re-audited. (`verify_g1_stack.py` and `test_verify_g1_stack.py` are the offline verification harness itself, governed by signed PR review, B11 allowlist guards, and Rung 3 CI discovery rather than self-hashing.)

### 2.1 Pinned Upstream Inputs

<!-- g1-upstream-pins:start -->
| Component | Reference | Exact Commit SHA | Role |
| --- | --- | --- | --- |
| `linux` | `gregkh/linux` `v7.3.5` | `988117cc1bb17338c586a4e21ade88b5397eac33` | Pinned kernel UAPI, V4L2/vb2/MC, `ipu3-cio2`, `ipu3-imgu`, mainline `ov7251` |
| `libcamera` | `libcamera-org/libcamera` `v0.8.0` | `df8e348d64b4932a0676256ed24f0da3ee9438bc` | Pinned IPU3 pipeline handler, IPA manager, and `ipa_ipu3.so` |
| `surface-ir-camera` | `antoine79/surface-ir-camera` | `0126416f472674c47f652f4062ca4e69db4e70a8` | Published OV7251 DKMS backport reference snapshot (not confirmed loaded on unit) |
<!-- g1-upstream-pins:end -->

<!-- g1-upstream-digests:start -->
| Upstream File | SHA-256 |
| --- | --- |
| `linux:drivers/media/pci/intel/ipu3/ipu3-cio2.c` | `f546277812a23266eb94f1f84d1aa28d359009aaf815edf5c14829b560a7dccf` |
| `linux:drivers/media/pci/intel/ipu3/ipu3-cio2.h` | `8e37d9781dddb39e405aaa21848e058917c8bed384e63cff67174b637503affc` |
| `linux:drivers/media/i2c/ov7251.c` | `cf0f867e17e66ac87aa124b955f20d2915fee51baacd4ba67309de96e6806e75` |
| `surface-ir-camera:kernel/backport/ov7251.c` | `eeab5cae8da15316b6ad17e5127fd2c95e9b15dd4705f506189b35a67b457a5c` |
<!-- g1-upstream-digests:end -->

Offline verification pins all four upstream digests above against `verify_g1_stack.py`'s expected manifest; when `IRLUME_LAB_LINUX` is supplied, the three `linux:` entries are additionally compared byte for byte against the clean pinned Linux checkout, and when `--backport-ov7251` (or `IRLUME_LAB_BACKPORT_OV7251`) is supplied, `surface-ir-camera:kernel/backport/ov7251.c` is compared byte for byte against the local snapshot file.

### 2.2 Audited Repository Stack Digests

The table below distinguishes the **44 core line-audited files** (`Core (line-audited)`) examined in Sections 2.3 through 2.5 and the Pre-G3q passive inventory spec from the **75 supporting files** (`Supporting (tree-locked)`) locked by the full-tree SHA-256 inventory across `scripts/research/1379-lab-{boot,capture,discovery}/` and `.github/workflows/book2-lab.yml` (`119` locked files total; only `verify_g1_stack.py` and `test_verify_g1_stack.py` are excluded as the non-self-hashing harness).

<!-- g1-stack-digests:start -->
| Repository Path | Audit Tier / Role | SHA-256 |
| --- | --- | --- |
| `.github/workflows/book2-lab.yml` | Supporting (tree-locked): Rung 3 QEMU TCG CI workflow | `c8997c88955f32c3a234d69a6d1e96f948c4ce4f4515b8cbf390dfa964cbdc76` |
| `scripts/research/1379-lab-boot/README.md` | Supporting (tree-locked): Lab module documentation | `d61fe597eda1f951d3b1e5dc34e7c858f88a2f06cc5efbe505da6083adcce6e5` |
| `scripts/research/1379-lab-boot/build_guest.sh` | Supporting (tree-locked): Boot guest builder script | `1d18915749245e13d9e36b61665b61c969f7a100b35c6ad944458daaea87a492` |
| `scripts/research/1379-lab-boot/guest/cgroup_device.c` | Core (line-audited): cgroup v2 BPF device policy | `6928b25785236068e1bb480721fe1892b20229dc5a5f7c7d7991782942b3a37e` |
| `scripts/research/1379-lab-boot/guest/device_policy.c` | Supporting (tree-locked): Guest binary / boot test source | `9127033708b8c9ac53f9fe41c33ebedc28a6c716c7f6070457d1ce12f0cc1bfe` |
| `scripts/research/1379-lab-boot/guest/init.c` | Supporting (tree-locked): Guest binary / boot test source | `b53b910f3be4b0a22b4044e363d82153d947a2323986d74a97cbe2f8f1111eee` |
| `scripts/research/1379-lab-boot/guest/lab.h` | Supporting (tree-locked): Guest binary / boot test source | `25c6d531ba43b9a8bf6d4aa1df990cee969d85b8837e0899aad783132f8246b0` |
| `scripts/research/1379-lab-boot/guest/worker.c` | Supporting (tree-locked): Guest binary / boot test source | `8a5d38abde215135c46bb2b9a88300891d0aece29b1a7926e19112e5045d2fca` |
| `scripts/research/1379-lab-boot/kernel.config` | Supporting (tree-locked): Boot guest kernel config | `f4f50522e674d35bfaf0c39cec907ef9f5499adf1018986c62f58e3b4e516926` |
| `scripts/research/1379-lab-boot/run_guest.py` | Supporting (tree-locked): Lab runner / verifier script | `3dc6f2f94995ef44f3adf94c54843c47487905a56b229ff83ed859bb993fef2d` |
| `scripts/research/1379-lab-boot/test_run_guest.py` | Supporting (tree-locked): Host unit test suite | `a86f18a750687dca8c4bb242ef7b4106e51f54ccd28982620e96e6cd0f7a45d5` |
| `scripts/research/1379-lab-capture/.gitignore` | Supporting (tree-locked): Lab crate ignore rules | `b17a6bc18c322dbe28555bf47027e23e60616fef88e076b1a4be43e9f1d79c8d` |
| `scripts/research/1379-lab-capture/Cargo.lock` | Core (line-audited): Lab capture crate lockfile | `f2741e77869a6e74698348a0fb696c09ec5b9845049ccc6fa149e9bc1bef5892` |
| `scripts/research/1379-lab-capture/Cargo.toml` | Core (line-audited): Lab capture crate manifest | `7d7a437cc924538d2a71127b150ded331556272131454e576b9bb943aee60730` |
| `scripts/research/1379-lab-capture/README.md` | Supporting (tree-locked): Lab module documentation | `81242741dfc55115813e3730a5b163cf771593962f73c7556b6e425a81c159fd` |
| `scripts/research/1379-lab-capture/examples/capture_worker.rs` | Core (line-audited): Guest worker entrypoint | `3e5543a9ef399e7676421ec0698b01946b2d97e3814a0969046bcee26dbe88d4` |
| `scripts/research/1379-lab-capture/examples/rgb_phase.rs` | Core (line-audited): Guest RGB phase launcher entrypoint | `7e52807c93036787b9ef866bb3d28f6bd71a29fd51f94585fc2f39fa9a2bf930` |
| `scripts/research/1379-lab-capture/fixtures/reservation/ancillary-bad-flags.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `456fcbb5733fc66c351b61f6897ee51de1b79e8ccffc7d68ddc351254a657b95` |
| `scripts/research/1379-lab-capture/fixtures/reservation/ancillary-unknown-entity.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `2ac940fd8dba701ec183921039b4c84344510c52dd7ab6fe3080ba9263508d09` |
| `scripts/research/1379-lab-capture/fixtures/reservation/ancillary-valid.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `67efd246b6db69d3b70180e1487c586b53bb2be4bead6af56d3bf3043e41fd7d` |
| `scripts/research/1379-lab-capture/fixtures/reservation/bad-nonce.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `aaa7ca4c107e9cdbbf8ed4cc6e9600e70977f94af6a654486621799caef84196` |
| `scripts/research/1379-lab-capture/fixtures/reservation/duplicate-record.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `37732b0a8ecefe48d39ba94b1cafe43aa21329cdec4e5491f7ea04dd757adee1` |
| `scripts/research/1379-lab-capture/fixtures/reservation/helper-bound.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `7521b03742566e3c96ecf3ededbd7267f3d011f5b590b3da410bfc587bd6f173` |
| `scripts/research/1379-lab-capture/fixtures/reservation/helper-unpaired.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `eb14d3b13bfc86ef0f87d031596ac83ff42553ccddebf66a7d515fbf690f35f8` |
| `scripts/research/1379-lab-capture/fixtures/reservation/helper-wrong-path.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `7531fbfd0eb8c27065480df31783b70536dea90454f0d3afbb500f825865c026` |
| `scripts/research/1379-lab-capture/fixtures/reservation/ir-route.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `1b510e534669566290606a1f17e789b1d5cc5eba86e8b7b56ae22225975f3ae0` |
| `scripts/research/1379-lab-capture/fixtures/reservation/ir-unbound.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `f1ad4b71b76af70d4e4070e46384bfda55652537ef41c53334a84808393be539` |
| `scripts/research/1379-lab-capture/fixtures/reservation/no-front.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `9852fd83b2aec044b02441bb9db35019b973e976060427874856df754b99607d` |
| `scripts/research/1379-lab-capture/fixtures/reservation/phase-conflict.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `452be2c41ecd21bfa2b2e1fd65a85775fbd48d957b07531a5c53f1c252f324b8` |
| `scripts/research/1379-lab-capture/fixtures/reservation/phase-effects.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `f14fb8c3d4628f8c576f0d9e1fb5fcdbe4f528dc03ba770f4090242920c321a8` |
| `scripts/research/1379-lab-capture/fixtures/reservation/phase-missing.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `4d08f233d4e59d7cdae2c83e3b9229947e41b098549a5dee1a25151fbc64d8ab` |
| `scripts/research/1379-lab-capture/fixtures/reservation/valid-b03.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `cf087750cf617040ce416ec742f2cad0382433d52e3b6db1cbc11c61f3846d74` |
| `scripts/research/1379-lab-capture/fixtures/reservation/valid-lab.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `60967cfa1156854674bbd2e6d2febd39bf45794fec2ec53ac9964e9882cc3f94` |
| `scripts/research/1379-lab-capture/fixtures/reservation/validity.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `dd744634b29feca6714d5327e8ab6ff86e70f75aac1c31afe3b734067de16052` |
| `scripts/research/1379-lab-capture/fixtures/reservation/whitespace-line.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `ea24d0ac1f8759a1bc242d6f465133f2d59f759c9c4c98f755380f7182a5547e` |
| `scripts/research/1379-lab-capture/fixtures/rgb-memfd-golden.sha256` | Supporting (tree-locked): Lab contract/oracle fixture | `a9c8148f50af520b88833e7fe837470bc82a65db1d96724872f8c2c0a2e39c2b` |
| `scripts/research/1379-lab-capture/fixtures/uapi-host.txt` | Supporting (tree-locked): Lab contract/oracle fixture | `7e88979abf0c703cc3ad76e46767c1faecf314ec5e559045476c50775d17cfa0` |
| `scripts/research/1379-lab-capture/guards.py` | Core (line-audited): B11 zero-product-reachability guards | `628fa6b653bf956411164a79bd261cbf0e8c6a2f8353c4c0f69af912f525de25` |
| `scripts/research/1379-lab-capture/native/check_uapi.sh` | Supporting (tree-locked): Host UAPI witness / C++ oracle | `e63308aff1482f0c453e13bbe74a6ee08ac609dcd0393fd3c50799d9624afdfc` |
| `scripts/research/1379-lab-capture/native/reservation_oracle.cpp` | Supporting (tree-locked): Host UAPI witness / C++ oracle | `61a269dad8b87cc3cc45489ffea27875b67d0f8d8859faf3c6d29e1b59fd483f` |
| `scripts/research/1379-lab-capture/native/uapi_witness.c` | Supporting (tree-locked): Host UAPI witness / C++ oracle | `395d165bf8ade934bde8e620ecffcb8e488379a7b36fc865a2ea8393a5977b95` |
| `scripts/research/1379-lab-capture/run_host.py` | Supporting (tree-locked): Lab runner / verifier script | `a8c8881acaa753e79d76dc3725ec83eaf43707a5a18baf821d99ec5afa3b6a99` |
| `scripts/research/1379-lab-capture/src/channel.rs` | Supporting (tree-locked): Lab capture crate support module | `afd3fcc41dd5489464469e14b5015a51328ceae5bc6ccca52c5b3641d23485d5` |
| `scripts/research/1379-lab-capture/src/dev/fake.rs` | Supporting (tree-locked): Device abstraction / fake backend | `da0b3a5a69d50f2531a68f16a6bba200d94bdd83980cd1775ee5300d32965f91` |
| `scripts/research/1379-lab-capture/src/dev/mod.rs` | Supporting (tree-locked): Device abstraction / fake backend | `263bf3d8a07521e271ce8bdc2a37286a67f07ff9db1fd55ece72973f16dfa769` |
| `scripts/research/1379-lab-capture/src/dev/sys.rs` | Core (line-audited): Bracketed kernfs device open | `9338d426f22a5e4b39c466e583da7587abe69c904aa2c004ddc0f6271b156c0a` |
| `scripts/research/1379-lab-capture/src/helper/memfd.rs` | Core (line-audited): Two-stage sealed output memfd | `355329ca3ae6eeaa08ccff8ac8f768eaaecea33724b018f121bb0dbe4f7ed726` |
| `scripts/research/1379-lab-capture/src/helper/mod.rs` | Supporting (tree-locked): RGB helper protocol / module wiring | `44a9086e1d48a46ed0ff1d53ee41f56f87ff56c53ab33979aebcc52754a7e6dc` |
| `scripts/research/1379-lab-capture/src/helper/protocol.rs` | Supporting (tree-locked): RGB helper protocol / module wiring | `caec69a061e41964642f5ef168b289ea8639e7163db0a35ad5e27eacc6638802` |
| `scripts/research/1379-lab-capture/src/helper/spawn.rs` | Core (line-audited): Helper path check, pidfd & kill | `45d1c8d9c1a428eee483215403e3750aa4f438493e4e0e3a52ec3bea49b3af0e` |
| `scripts/research/1379-lab-capture/src/ip3y.rs` | Core (line-audited): 10-bit ip3y decoder | `ec18d38f41d5fe8ed4170eaf26cdc4d65b1c0970f0a06037393519458213937d` |
| `scripts/research/1379-lab-capture/src/ir/bind.rs` | Core (line-audited): IR node bind & strobe preflight | `2c5791d1701adb51a0e0a00ae7b56075fd0ee63aad945eadbc2e63ea0e1f77a0` |
| `scripts/research/1379-lab-capture/src/ir/burst.rs` | Core (line-audited): IR streaming arm/disarm state | `59c4191af8bb665fea60d9348b2f16fbdd3311690c4425891d3c585881abc169` |
| `scripts/research/1379-lab-capture/src/ir/finish.rs` | Core (line-audited): IR teardown & link restoration | `d44a8156b22f362aef61cf1181e123e1d2466171a192710ce4c80361feb0fc35` |
| `scripts/research/1379-lab-capture/src/ir/mod.rs` | Supporting (tree-locked): IR adapter module wiring | `01abb73978b8b7dfb090bb7d7a8096f172d41ac87a7e6b9fea480cf8c5ac7426` |
| `scripts/research/1379-lab-capture/src/journal.rs` | Core (line-audited): Synced *at attempt/arm journal | `58a13d08d95934a97479b0febe9cda748bd756a52eb8b9e6b8b61d29647e24f5` |
| `scripts/research/1379-lab-capture/src/lib.rs` | Supporting (tree-locked): Lab capture crate support module | `265e324f2e3199a9c68dd87bdd9546b07daf1a46483ed7eae226a19776f047cb` |
| `scripts/research/1379-lab-capture/src/operation.rs` | Core (line-audited): Sequential schedule & hold state | `f7f000f9eea7942d462df56fe87d7b3119fbb215c733acb792c0c0f47aa8bf72` |
| `scripts/research/1379-lab-capture/src/receipts.rs` | Core (line-audited): Digest-only receipt writer | `9acecfbc2cb6ca1f25f1a917067e36213e63acc31b919805116ce12b04138ff3` |
| `scripts/research/1379-lab-capture/src/reservation.rs` | Supporting (tree-locked): Lab capture crate support module | `4653dcff30b12a58985152d19e5a514b9dd88447112c864979919ef1c4b1b580` |
| `scripts/research/1379-lab-capture/src/rgb_phase.rs` | Core (line-audited): RGB phase launcher & memfd summary | `bfd2e5c01910c73859d9524a4c9a54ea8376cc21faa586599f9bab676ddbf377` |
| `scripts/research/1379-lab-capture/src/sha256.rs` | Supporting (tree-locked): Lab capture crate support module | `9f8b17f934de12a571d6ec31df56b67b93a0aa817465ab30d5ef931d82e6311e` |
| `scripts/research/1379-lab-capture/src/testing.rs` | Supporting (tree-locked): Lab capture crate support module | `8f620a073d429d742ff0d643911b5da859dbf9306dd6504cf6475f79cdab5ee9` |
| `scripts/research/1379-lab-capture/src/topology.rs` | Supporting (tree-locked): Lab capture crate support module | `6db3b2cfebe67e44ffb7e1878513bcf6db6d961e9682a1326f637d0d9f9772c4` |
| `scripts/research/1379-lab-capture/src/uapi/media.rs` | Supporting (tree-locked): Linux UAPI struct bindings | `ca4879fddf5c61bf979126eedb6e83b7b806e43c400ffe4164962641a891086b` |
| `scripts/research/1379-lab-capture/src/uapi/mod.rs` | Supporting (tree-locked): Linux UAPI struct bindings | `a4da31f8780921cd28e3aaf759460766188658c0263de5390753865fe3224d93` |
| `scripts/research/1379-lab-capture/src/uapi/subdev.rs` | Supporting (tree-locked): Linux UAPI struct bindings | `85df5dde4a645478a4cfee4503ad5cd7b703d3369f6a7afff7ec0f7eeb6948e3` |
| `scripts/research/1379-lab-capture/src/uapi/videodev2.rs` | Supporting (tree-locked): Linux UAPI struct bindings | `6214a03787ce97f6c5d9ba465b78c9b2566cf0a0c6115914c5dfbb6ea39d8031` |
| `scripts/research/1379-lab-capture/src/worker.rs` | Core (line-audited): Worker harness & Exit::Hold park | `a2ed3750aeadf22a24f7ca53b74ff86ff51b963fe8e34f80bdea6ecb378a0b70` |
| `scripts/research/1379-lab-capture/test_guards.py` | Supporting (tree-locked): Host unit test suite | `7eb3daf6985216471914482c034920c5000fdfe332764869648730c747607a99` |
| `scripts/research/1379-lab-capture/test_run_host.py` | Supporting (tree-locked): Host unit test suite | `962a8f62c22ece237a4604147f5c371628f6a94181265752638464fbf9163426` |
| `scripts/research/1379-lab-discovery/README.md` | Supporting (tree-locked): Lab module documentation | `45a5531cac77fa5d027be0114d109839a656bb4d1b7a0c6ee6646a49730812ea` |
| `scripts/research/1379-lab-discovery/build_discovery_guest.sh` | Core (line-audited): Pinned guest image builder | `7adfd3f0644258c06a86a4b37ea89e3d0e8ef762e2f9f45b2c4b3a4ce614b4f4` |
| `scripts/research/1379-lab-discovery/ci_book2_lab.py` | Supporting (tree-locked): Lab runner / verifier script | `30bae8d6e24869791d8396e94fc44f260b198cb4df045169e97f19537b0466fe` |
| `scripts/research/1379-lab-discovery/contract/expected-effects.txt` | Supporting (tree-locked): Expected lab effects / stream contract | `a08807982950804fe2603b5b3884fe33213d5bcd63f56b254bd24bf719509526` |
| `scripts/research/1379-lab-discovery/contract/expected-stream.txt` | Supporting (tree-locked): Expected lab effects / stream contract | `1ab5f3791638c2538f8a49b651f720986954701fe5e5ac22c082d145dea09722` |
| `scripts/research/1379-lab-discovery/contract/front.contract` | Core (line-audited): Synthetic lab graph contract | `4f5f9346f131a3c093949ba0d458eec9169445fd789c4bb1c9e2b51afa5bc565` |
| `scripts/research/1379-lab-discovery/guest/discovery_supervisor.cpp` | Core (line-audited): Guest PID 1 supervisor | `633be890810f2989ee0ed28f9943051657d79e1abc64cf809a5ee20261213c0d` |
| `scripts/research/1379-lab-discovery/guest/discovery_worker.cpp` | Supporting (tree-locked): Guest binary / boot test source | `49eeb99d3d56e2b89c68d79349fcaa1f562d0b14b8f408a6f89e70bcaadd79f4` |
| `scripts/research/1379-lab-discovery/guest/ir_stub.c` | Supporting (tree-locked): Guest binary / boot test source | `7cd817b7795a949745de508ec9cd1043b542c5ebab3e0f9a0007fa665cd69061` |
| `scripts/research/1379-lab-discovery/guest/stream_worker.cpp` | Supporting (tree-locked): Guest binary / boot test source | `0efabfbae7a9b8f6e5f5e047ba14d8fb88c3b9ea3fe3c4dd9c11275008064118` |
| `scripts/research/1379-lab-discovery/kernel-discovery.config` | Core (line-audited): Guest kernel config fragment | `be838c362b3c9bd827a357e5045d2ce4aa9c3a49db94a6222000c02f7a5647e2` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/Kconfig` | Core (line-audited): Simulator Kconfig | `0effbe185edef603e5edf6b72e3b14af20fff4e84d2b645b588a42454fb54719` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/Makefile` | Core (line-audited): Simulator Makefile (GPL-2.0) | `d0de8b4ff986eb4fc2a6e2c4c8f202dc6d89c3e22e4917401786b229cd045858` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_cio2_hw.c` | Core (line-audited): Simulated CIO2 MMIO/DMA HAL | `5e0ad891d5f0c3a313e4c57ae29d734613b73992a351c640f1fa8c27dd91fe07` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_hw.h` | Core (line-audited): Simulator HAL declarations | `c480a09680cbeadef6a9963e1095a6355ac66a6d42050b03c5f1eb31643934f6` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_imgu.c` | Core (line-audited): Behavioral ImgU model | `6ab8a1efbb2a95360062427cc51e2d54725e600da753652f421d857879f39b28` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_log.c` | Core (line-audited): Simulator debugfs ring & media ops | `7b6afc1f14cd5436a14712b409eb8af111a83adf5109358943af9be154a2c152` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_log.h` | Core (line-audited): Simulator log declarations | `65f7d4b931d17b6543734338789acf3e9ab6f43754b82ed74603bf06ba0dfd52` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_sensor.c` | Core (line-audited): Synthetic sensor & modeled optics | `214adb24c9e48c9a342a56558cffd0966e8eccc25aa42c41901dc2fd07c5c54e` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_sim.c` | Core (line-audited): Simulator top-level & fault controls | `8863aed0ade8d502a0118a181cdd122a3104a71efb0d6a9ceac055a6fa648ebe` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-instrumentation.patch` | Core (line-audited): CIO2 stage-record instrumentation | `9a9fe0b84e339109fbea631a6e33987455494b54685de8eca688bae0bcbe0f8f` |
| `scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-port.patch` | Core (line-audited): CIO2 simulator HAL port patch | `c598fe29065e3b295c69424bacb612855bf9711741c8616068f93d42dba95c4c` |
| `scripts/research/1379-lab-discovery/lab/discovery_requests.h` | Core (line-audited): Allowed V4L2/MC ioctl table | `334af5b3c6fc2e4a98e6a4be5c57ea21c56630cbab80c76441747721a24b5ed1` |
| `scripts/research/1379-lab-discovery/lab/lab_contract.cpp` | Core (line-audited): Reservation, GuardCore & RGB judge | `2d7bf05f4b917d9089e881f829c5f3a22b100a2e5afab4fe340b7e497b60acc7` |
| `scripts/research/1379-lab-discovery/lab/lab_contract.h` | Core (line-audited): Reservation & GuardCore header | `efba62a8f3731255bb991c71cb56386ffdaff62bd9db5ebf9f98b64c2b1b43dc` |
| `scripts/research/1379-lab-discovery/lab/stream_requests.h` | Supporting (tree-locked): Lab request / contract support | `bcaf9718bac1e3b18f9ec61cf8c73f2fa86bd882a2b87569e82e8754f1813d13` |
| `scripts/research/1379-lab-discovery/lab/test_lab_contract.cpp` | Supporting (tree-locked): Lab request / contract support | `609cd230d1d167b009a717016d81947e320e6911f27934a44c2a3289a0cfc114` |
| `scripts/research/1379-lab-discovery/lab_cio2.py` | Core (line-audited): CIO2 patch boundary verifier | `02fbcdae06d5813dc2a28004818d75eb776f3212d9345bcb2ad2afbeb3891412` |
| `scripts/research/1379-lab-discovery/libcamera/book2-lab.patch` | Core (line-audited): libcamera v0.8.0 lab guard patch | `47857132245a087ad0bbc009f6be2b3bde4765521e4af9978e41f16bb5e6bc48` |
| `scripts/research/1379-lab-discovery/libcamera/lab_guard.cpp` | Core (line-audited): libcamera guard implementation | `bed7b341c52a3796eefe8664cd4f30f44d81ecf1663375c269f4a7702f4b59ab` |
| `scripts/research/1379-lab-discovery/libcamera/lab_guard.h` | Core (line-audited): libcamera guard header | `f75fb3ca7f892cdb57283c639230e822e84f1770961d0b6bd113fb50ece2096c` |
| `scripts/research/1379-lab-discovery/meson-requirements.txt` | Supporting (tree-locked): Hash-pinned Meson requirements | `0188982b0452160c9ee4c3674c35b04926dae3ae1daa83651e1cd0ac5b3554b5` |
| `scripts/research/1379-lab-discovery/passive_inventory.py` | Core (line-audited): Read-only passive inventory collector | `08a0c84267e3fcd35c180933bb784198f01b223dd3b5ea37daaead96381e663a` |
| `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper.cpp` | Core (line-audited): Single-burst RGB helper | `1bbde1547cf19a070e671d012a9ef67ee689f9612516423b5ac8cc1ed44e03e1` |
| `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_output.cpp` | Supporting (tree-locked): RGB helper output / test source | `7665479e0d1640f594d6a2ae2d2a79cc1309d336984d7c23212591a436ae3b8e` |
| `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_output.h` | Supporting (tree-locked): RGB helper output / test source | `cb10d10fa7f74b7d2ff4e070794cd286cb3d410b118ba6354b0864d9a90c2b58` |
| `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_sandbox.cpp` | Core (line-audited): F_H/F_L/F_W BPF & Landlock | `f3752772a8f7751df2c68010752c5edc2d74fa66350aee0876859e5106ec7576` |
| `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_sandbox.h` | Core (line-audited): Seccomp/Landlock sandbox header | `df989979cb1130ecf680571c274246fd03172c7f83b26e73de44f63db25b392e` |
| `scripts/research/1379-lab-discovery/rgb-helper/test_rgb_helper.cpp` | Supporting (tree-locked): RGB helper output / test source | `f6c101d9f1efcac980a360fba056cd05ecbd637d9ee116ed921bc839d926d1fc` |
| `scripts/research/1379-lab-discovery/run_discovery.py` | Supporting (tree-locked): Lab runner / verifier script | `f4c02e3c7abeaf08508dec6b8096dc6883daf7cf30142c3a20ddcccb3394b7fc` |
| `scripts/research/1379-lab-discovery/test_ci_workflow.py` | Supporting (tree-locked): Host unit test suite | `8bd63e5a32f2270c152a0a25494592f7a28b7e8f2567061858c17f565a9de067` |
| `scripts/research/1379-lab-discovery/test_lab_cio2.py` | Supporting (tree-locked): Host unit test suite | `078ded4a75cdf2d9b33856410edda31738f35abdb56fde091df0dd044e8ba82a` |
| `scripts/research/1379-lab-discovery/test_passive_inventory.py` | Supporting (tree-locked): Host unit test suite | `67670b67482bf915a833bdd8288feb86debea09a9481b16c5ae19fa2d82a116a` |
| `scripts/research/1379-lab-discovery/test_run_discovery.py` | Supporting (tree-locked): Host unit test suite | `dc8246b3d704a6b7364a70059fbacf85e6606c687e9466f2850e9f9bfe7153a1` |
| `scripts/research/1379-lab-discovery/test_verify_op.py` | Supporting (tree-locked): Host unit test suite | `07ad659b0a1c50fe0b9b58abad38037e458d5d072139da77484bf81d2e0afdfe` |
| `scripts/research/1379-lab-discovery/test_verify_stream.py` | Supporting (tree-locked): Host unit test suite | `4b4a3032e2373d459f3eab88495420b84cc536d8b1c6ea14fda5c8abe3d924cb` |
| `scripts/research/1379-lab-discovery/verify_op.py` | Supporting (tree-locked): Lab runner / verifier script | `227db904b5d0a44bb6f64fdf5f3a3022fd2db903e31e2ce14bcca398e1a73c42` |
| `scripts/research/1379-lab-discovery/verify_stream.py` | Supporting (tree-locked): Lab runner / verifier script | `1c051441ca71f065df01fc3448a538c0a6fb5abb1fdeafcc9636ffe756185778` |
<!-- g1-stack-digests:end -->

### 2.3 Kernel and CIO2 Patch Audit (`cio2-instrumentation.patch` and `cio2-port.patch`)

#### Patch Verification Commands (Read-Only Against Pinned Linux `988117cc`)

- `lab_cio2.py check`: PASS (verifies port boundary, lab comments, zero behavioral removals, restricted additions, wrapper grammar, and 2-line context).
- `lab_cio2.py check-pristine`: PASS (`patch --batch --forward --fuzz=0 -p1` applies `cio2-instrumentation.patch` directly to pristine upstream `ipu3-cio2.{c,h}` and locates all 23 `HOOKS` inside their exact enclosing functions).
- `lab_cio2.py materialize`: PASS (applies `cio2-port.patch`, proves the port boundary line by line via `check_ported(..., complete=True)`, applies `cio2-instrumentation.patch`, verifies all 23 hooks).
- `git apply --check --verbose cio2-instrumentation.patch` on a clean temporary copy of pristine `988117cc` `ipu3-cio2.{c,h}`: PASS with zero fuzz (`ipu3-cio2.c` hunks 2 to 17 land at `-10` lines and hunk 18 at `-1` line because the patch is cut on top of `cio2-port.patch`; `ipu3-cio2.h` hunk 1 lands at offset `0`). Applied after `cio2-port.patch`: zero offset, zero fuzz.

#### Line-by-Line Audit of `cio2-instrumentation.patch` (18 Hunks in `ipu3-cio2.c`, 1 Hunk in `ipu3-cio2.h`)

Hunks 1 to 17 and Hunk 19 preserve upstream control flow, locking, error returns, and DMA/IRQ logic unchanged vs `988117cc`; Hunk 18 binds `cio2->media_dev.ops = &book2_lab_media_ops`, which in the lab simulator tree injects `-EIO` on `MEDIA_DEV_NOTIFY_PRE_LINK_CH` when `book2_lab_link_restore_fail` is armed and invokes `book2_lab_sim_link_changed()` (critical real-hardware exclusion detailed below):

- **Hunk 1 (`patch:5-10`, upstream `:32-36`):** Includes `"book2_lab_log.h"`.
- **Hunk 2 (`patch:11-37`, upstream `:521-524`):** Adds read-only `cio2_lab_receiver_off()` (4 `readl` calls: `CIO2_REG_IRQCTRL_MASK`, `CIO2_REG_IRQCTRL_ENABLE`, `CIO2_REG_CSIRX_ENABLE`, `CIO2_REG_MIPIBE_ENABLE`) and `cio2_lab_all_aborted()` (5 `readl` calls: `CIO2_REG_PBM_FOPN_ABORT`, `CIO2_REG_PXM_FRF_CFG(0..3)`). Zero MMIO writes; flushes PCIe posted writes on real BARs without changing control flow or error returns.
- **Hunks 3 to 6 (`patch:40-76`, upstream `:528-551`, `cio2_hw_exit`):** Record `receiver-disable enter` (`BIT(2)`), readback after the 4 disable writes (`BIT(4)` ok / `BIT(5)` stuck), outcome of upstream `readl_poll_timeout(..., CIO2_CDMAC0_DMA_HALTED, 4000, 2000000)` (`BIT(6)` ok / `BIT(7)` timeout), and 4-port abort readback (`BIT(8)` / `BIT(9)`). Upstream poll timing, timeout, and error logging stay untouched.
- **Hunk 7 (`patch:78-85`, upstream `:798-800`, `cio2_vb2_return_all_buffers`):** Records `buffers-returned <count> <queued|error>` (`BIT(10)`) using `q->subdev.dev` (same `struct device *` as `cio2->pci_dev->dev` per `ipu3-cio2.c:1542`).
- **Hunks 8 to 10 (`patch:87-114`, upstream `:997-1033`, `cio2_vb2_start_streaming`):** Increment `q->lab_gen++` and clear `q->lab_bitmap = 0` before `cio2->cur_queue = q`; record `sensor-start ok`, `sensor-start error <errno>` (`fail_csi2_subdev:`), `pipeline-stop` (`BIT(12)` at `fail_hw:`), and `terminal 0x%04x` (`fail_pipeline:`). Upstream rollback (`fail_csi2_subdev:` skipping `s_stream(0)` and `synchronize_irq`) is untouched.
  - **G1 audit finding (Hunk 8):** If `pm_runtime_resume_and_get(dev)` fails (`ipu3-cio2.c:1002-1006`), the function returns early without emitting any stage or terminal record, leaving a silently bumped `lab_gen`. Real-hardware G3q instrumentation must emit an explicit early runtime-resume failure record.
- **Hunks 11 to 12 (`patch:115-129`, upstream `:1043-1052`, `cio2_vb2_stop_streaming`):** Record `sensor-stop returned` (`BIT(0)`), `pipeline-stop` (`BIT(12)`), and `terminal 0x%04x`.
  - **G1 audit finding (Hunk 11):** Because `v4l2-subdev.c:487-495` (`call_s_stream`) overwrites `ret = 0` when `enable == 0 && ret < 0`, `v4l2_subdev_call(q->sensor, video, s_stream, 0)` always returns `0` to CIO2. Naming this edge `sensor-stop returned` is accurate; positive sensor standby evidence must come from the sensor driver itself.
- **Hunks 13 to 17 (`patch:131-204`, upstream `:1130-1600`):** Log `fmt` on video and subdev format set, wrap `.open`/`.release` on video (`v4l2_fh_open`/`vb2_fop_release`) and subdev internal ops, and call `book2_lab_node_new()` right before `return 0` in `cio2_queue_init`. Zero error-return or lifecycle alteration.
- **Hunk 18 (`patch:206-211`, upstream `:1718-1721`, `cio2_pci_probe` / `cio2_probe`):** Sets `cio2->media_dev.ops = &book2_lab_media_ops;` (upstream leaves `media_dev.ops == NULL`).
  - **CRITICAL G1 AUDIT FINDING (Hunk 18):** In the lab simulator tree, `book2_lab_media_ops.link_notify` (`book2_lab_log.c:209-232`) injects `-EIO` on `MEDIA_DEV_NOTIFY_PRE_LINK_CH` when `book2_lab_link_restore_fail` is armed and invokes `book2_lab_sim_link_changed()` (`book2_lab_sim.c:435-450`), which casts `container_of(..., struct sim_sensor, sd)` and can sleep in `sim_pause()`. On a real kernel where sensor subdevices are `struct ov5693_device`, `struct ov7251`, and `struct ov8865_sensor`, linking `book2_lab_log.c`/`book2_lab_sim.c` would cause out-of-bounds memory corruption. **Real-hardware G3q MUST NEVER link `book2_lab_log.c` or `book2_lab_sim.c`**: it must back these instrumentation hooks with a clean, fault-free, simulator-free ftrace/tracefs observer (with read-only `POST_LINK_CH` logging or media-core tracepoints).
  - **Secondary lifecycle finding:** `cio2_suspend()` (`ipu3-cio2.c:1893-1925`) calls `cio2_hw_exit()` without incrementing `lab_gen`, clearing `lab_bitmap`, or emitting `terminal`. Real G3q runs must inhibit system suspend or instrument `cio2_suspend`/`cio2_resume` explicitly.
- **Hunk 19 (`patch:212-222`, upstream `ipu3-cio2.h:368-370`):** Appends `unsigned int lab_gen;` and `u32 lab_bitmap;` to internal `struct cio2_queue` (zero DMA, FBPT, or UAPI layout impact).

#### Complete CIO2 Stage-Record Edges and Terminal Bitmap (`cio2-instrumentation.patch`)

| Bit / Edge | Hex Mask | Emitted Record | Function / Trigger |
| --- | --- | --- | --- |
| Start edge | n/a | `stage cio2 <port> <gen> sensor-start ok` | `cio2_vb2_start_streaming` after `s_stream(1) == 0` |
| Start fail | n/a | `stage cio2 <port> <gen> sensor-start error <errno>` | `cio2_vb2_start_streaming` `fail_csi2_subdev:` |
| `BIT(0)` | `0x0001` | `stage cio2 <port> <gen> sensor-stop returned` | `cio2_vb2_stop_streaming` after `s_stream(0)` (`BIT(1)` unused; core swallows errors) |
| `BIT(2)` | `0x0004` | `stage cio2 <port> <gen> receiver-disable enter` | `cio2_hw_exit` entry (`BIT(3)` unused) |
| `BIT(4)` | `0x0010` | `stage cio2 <port> <gen> receiver-readback ok` | `cio2_hw_exit` when all 4 control regs read `0` |
| `BIT(5)` | `0x0020` | `stage cio2 <port> <gen> receiver-readback stuck irqmask=... irqen=... csirx=... mipibe=...` | `cio2_hw_exit` when any of the 4 control regs reads nonzero |
| `BIT(6)` | `0x0040` | `stage cio2 <port> <gen> dma-halt ok` | `cio2_hw_exit` when `CIO2_CDMAC0_DMA_HALTED` poll returns `0` |
| `BIT(7)` | `0x0080` | `stage cio2 <port> <gen> dma-halt timeout` | `cio2_hw_exit` when `CIO2_CDMAC0_DMA_HALTED` poll returns `-ETIMEDOUT` |
| `BIT(8)` | `0x0100` | `stage cio2 <port> <gen> all-port-abort frf=0x... fopn=0x...` | `cio2_hw_exit` when all 4 ports have `FRF_CFG_ABORT` and `PBM_FOPN_ABORT(i)` set |
| `BIT(9)` | `0x0200` | `stage cio2 <port> <gen> all-port-abort frf=0x... fopn=0x...` | `cio2_hw_exit` when any port's abort readback bit is clear |
| `BIT(10)` | `0x0400` | `stage cio2 <port> <gen> buffers-returned <n> <queued\|error>` | `cio2_vb2_return_all_buffers` (`BIT(11)` unused) |
| `BIT(12)` | `0x1000` | `stage cio2 <port> <gen> pipeline-stop` | `cio2_vb2_stop_streaming` and `cio2_vb2_start_streaming` `fail_hw:` |
| Terminal | `0x%04x` | `stage cio2 <port> <gen> terminal 0x%04x` | Clean normal stop `0x1555`; `receiver-stuck` `0x1565`; `dma-halt-never` `0x1595`; `sensor-start-fail` rollback `0x1554`; `fail_hw:` `0x1400`; `fail_pipeline:` `0x0400` |

#### Audit of `cio2-port.patch` and Simulator HAL Boundary

Verified across all 336 lines of `cio2-port.patch` and proven line by line by `lab_cio2.py materialize`:

- **Restricted to HAL/platform lifecycle only:** Include/macro redirect (`book2_lab_hw.h`, `readl`/`writel` -> `book2_lab_cio2_{readl,writel}`, no-op `mutex_destroy`), 17 mechanical `&cio2->pci_dev->dev` -> `cio2->dev` / `cio2->pci_dev->irq` -> `cio2->irq` substitutions, platform probe/remove/PM free regions (leaked `kzalloc` and leaked device reference so descriptors outliving re-registration remain safe, explicit `pm_runtime_enable(dev)`), and `struct cio2_device` HAL fields.
- **Real upstream `988117cc` paths retained intact inside the simulator:** DMA halt 4 ms poll / 2 s timeout, unconditional 4-port abort, single shared channel 0 (`cur_queue`), `ip3y` `try_fmt` silent fallback and `s_fmt` without busy check, `V4L2_EVENT_FRAME_SYNC`, `cio2_vb2_buf_queue` two-slot placement past `CDMARI`, and `ktime_get_ns()` ISR timestamping.
- **Lab-only simulator mechanics (never shipped on real hardware):** `raw_spinlock_t` in `book2_lab_cio2_hw.c:59` and `book2_lab_log.c:36` (needed for `HRTIMER_MODE_REL_HARD` under `CONFIG_PROVE_LOCKING=y`), `KASAN_SANITIZE_book2_lab_cio2_hw.o := n` (`Makefile:5`, only on the simulated MMIO/DMA walker translation unit; `ipu3-cio2.o` remains KASAN-instrumented), and `# CONFIG_MODULES is not set` + `CONFIG_DEBUG_FS=y` in `kernel-discovery.config`.

### 2.4 OV7251 Backport Diff, Kernel/Module Fingerprint Contract, and Real-Kernel Observer Seam

#### Exact Diff: `antoine79/surface-ir-camera@0126416f` vs Mainline `988117cc` `ov7251.c`

- **Controls:** Registers `V4L2_CID_FLASH_STROBE_OE` (`0..1`, step `1`, default `0`, `backport:1685-1687`, absent in mainline); replaces `V4L2_CID_GAIN` (`mainline:1055,1581`) with `V4L2_CID_ANALOGUE_GAIN` (`backport:1081,1648`); raises `v4l2_ctrl_handler_init` `7 -> 12` (`:1638`); adds `v4l2_fwnode_device_parse` + `v4l2_ctrl_new_fwnode_properties` (`:1634,1689-1690`); fixes mainline's `link_freq_idx = i` bug (`mainline:1524`) to `link_freq_idx = j` (`backport:1585`).
- **Control events (`V4L2_SUBDEV_FL_HAS_EVENTS`):** Unlike mainline (which omits core event ops, ADR-0041 Section 9), `0126416f` wires `ov7251_core_ops` (`v4l2_ctrl_subdev_subscribe_event` / `v4l2_event_subdev_unsubscribe`, `:1509-1512,1530`) and sets `V4L2_SUBDEV_FL_HAS_EVENTS` (`:1774-1775`). V4L2 priority still does not arbitrate subdev writes, and default systemd `70-uaccess.rules` still exposes `video4linux` nodes to seat users.
- **Strobe registers, `0xaa` pattern, and `0x3b8c` span (`backport:57-66,259-274,985-1033`):** Moves 14 strobe timing registers into `ov7251_strobe_regs[]`. `ov7251_set_strobe()` writes `OV7251_SC_REG5` (`0x3005`) = `BIT(3)` (`0x08`) on / `0` off, `OV7251_STROBE_FRAME_PATTERN` (`0x3b81`) = `0xaa` (alternating frames) on / `0xa5` off, and 4-byte BE32 `ov7251_set_strobe_span()` (`0x3b8c..0x3b8f`, clamping exposure to `[52, min(DIV_ROUND_UP(vts * 45, 100), 776)]` when `strobe->val != 0`, else `0x1a`; also re-invoked on `V4L2_CID_EXPOSURE` and `V4L2_CID_VBLANK` changes while armed). There is no separate `u8` cache field in `struct ov7251`: the cache is V4L2's `ov7251->strobe->val` (`0` or `1`).
- **Idle-write silent success (`backport:1072-1073`, matching `mainline:1048-1049`):** `if (!pm_runtime_get_if_in_use(ov7251->dev)) return 0;` returns `0` with zero I2C writes while updating the cached V4L2 control value.
- **Stream-start reapply (`backport:1378-1414`):** `ov7251_s_stream(1)` calls `__v4l2_ctrl_handler_setup(&ov7251->ctrls)` (programming `0x3005`/`0x3b81`/`0x3b8c` from cached controls) **before** `OV7251_SC_MODE_SELECT = 0x1`. Failure at `SC_MODE_SELECT` only calls `pm_runtime_put` without clearing `0x3005` or `strobe->val`.
- **Standby-only stop (`backport:1416-1418`, matching `mainline:1375-1377`):** `ov7251_s_stream(0)` writes only `OV7251_SC_MODE_SELECT (0x0100) = 0x0` (`SW_STANDBY`) and calls `pm_runtime_put()`, leaving strobe registers and cached `strobe->val` intact. ACTIVE `set_fmt` resets `vblank`, `exposure`, and `gain`, never `strobe`.
- **I2C writer return semantics (`backport:711-754`, matching `mainline:737-780`; `i2c-core-base.c:2367-2385`):** `i2c_master_send()` returns `0` when `0` messages transfer; `ov7251_write_reg()` and `ov7251_write_seq_regs()` check only `if (ret < 0)` and return `0` otherwise, so a `0` return does not prove all requested bytes transferred on I2C.

#### Exact G1 Kernel and Module Fingerprint Contract (ADR-0041 Section 7)

Before any G3q trial on real hardware, the supervisor must collect and pin the following observables for every participating module (`ipu3_cio2`, `ipu3_imgu`, `ov7251`, `ov5693`, `ov8865`, `intel_ipu_bridge` / `ipu_bridge`):

1. **`/sys/module/<mod>/srcversion`** (`kernel/module/main.c:606`) for loadable modules.
2. **Loaded ELF build-ID notes:** `/sys/module/<mod>/notes/.note.gnu.build-id` (`kernel/module/sysfs.c:137-223`, requires `CONFIG_KALLSYMS=y`) and `/sys/kernel/notes`. On-disk `modinfo` is admissible only when its `NT_GNU_BUILD_ID` matches the loaded note. Never query nonexistent `/sys/module/<mod>/signer` or `/sys/module/<mod>/vermagic`.
3. **Taint posture:** `/sys/module/<mod>/taint` (expect `C` on staging `ipu3_imgu`, and `O` / possibly `E` on out-of-tree `ov7251`; refuse unexpected `F` force-load or `P` proprietary) plus `/proc/sys/kernel/tainted`.
4. **Module state and parameters:** `/sys/module/<mod>/initstate` (`live`), `/sys/module/<mod>/import_ns`, and full enumeration of `/sys/module/<mod>/parameters/*` (refuse unreadable parameters or unreviewed parameter forks).
5. **Kernel release, command line, signature enforcement, and lockdown:** `/proc/sys/kernel/osrelease`, `/proc/version`, `/proc/cmdline`, `/sys/kernel/security/lockdown` (`[none]`/`[integrity]`/`[confidentiality]`), and (on modular kernels) `/sys/module/module/parameters/sig_enforce` (`Y`/`N`). If G3q uses a monolithic signed lab kernel (`CONFIG_MODULES=n`, where `/sys/module/module/parameters/sig_enforce` does not exist), bind `/sys/kernel/notes`, `osrelease`, `cmdline`, `lockdown`, Secure Boot / kernel image digest, and built-in `/sys/module/*/parameters`.

#### Real-Kernel Observer Seam Requirements (Lab Boundary Design Section 2)

The lab simulator's debugfs ring (`/sys/kernel/debug/book2_lab_sim/effects`, fixed `8192 x 112 B`, single `dropped` counter) is strictly forbidden on real hosts (`Kconfig:12-14`). A real Book 2 G3q boot must instead implement:

- A dedicated tracefs instance (`/sys/kernel/tracing/instances/<book2_lab>/`), completely inaccessible to the capture worker (`trace_marker` denied by mount/Landlock/cgroup isolation).
- Per-CPU non-loss accounting sampling `/sys/kernel/tracing/instances/<inst>/per_cpu/cpu<N>/stats` (`Documentation/trace/ftrace.rst:791-825`) across **every CPU** before start, after each phase, and after final drain, requiring `overrun == 0`, `commit overrun == 0`, and `dropped events == 0`, and reconciling `entries`/`read events` against drained records. Any nonzero, missing, or unreadable counter immediately refuses and holds.
- Producer-bound metadata on every event (boot ID, stack fingerprint, media graph/device ID, operation/reservation/phase/queue/stop generation, monotonic producer-epoch sequence) plus an explicit **terminal stage bitmap/disposition** so `not reached` is attested positively (`overrun == 0` alone never proves an omitted producer emitted).
- Three real-kernel fault-free seams before G3q:
  1. **`ipu3-cio2` seam:** fault-free/sim-free backing of `cio2-instrumentation.patch` plus non-mutating reads of the five unpolled receiver/frame status fields (Section 3.2) and explicit early `pm_runtime_resume_and_get` failure logging.
  2. **`ipu3-imgu` seam:** real instrumentation in `drivers/staging/media/ipu3/{ipu3-v4l2.c,ipu3-css.c}` covering `imgu_css_hw_stop` (`sp0-idle`, `sp0-terminated`, `isp-idle`), `imgu_css_hw_cleanup` (`IMGU_STATE_IDLE_STS` + `FORCE_RESET`), and per-node stops (no upstream instrumentation exists today).
  3. **`ov7251` seam:** records `pm_runtime_get_if_in_use` idle-skips, exact `i2c_master_send` return byte counts vs expected length, `0x3005`/`0x3b81`/`0x3b8c` writes, and actual `ov7251_s_stream(0)` return code **before** `v4l2-subdev.c:489-492` overwrites `< 0` with `0`.

### 2.5 Userspace Stack Audit (`book2-lab.patch`, `lab_guard`, Sandboxes, Supervisor, `capture-worker`)

- **`libcamera/book2-lab.patch` (all 9 patched files) and `lab_guard.{h,cpp}`:**
  - `git apply --check` against pinned libcamera `v0.8.0` (`df8e348d`) passes cleanly.
  - Zero unguarded device opens or ioctls across upstream `media_device.cpp`, `v4l2_device.cpp`, `v4l2_videodevice.cpp`, `v4l2_subdevice.cpp`, `media_object.cpp`, and `src/libcamera/pipeline/ipu3/`. Every open routes through `MediaDevice::open()` (`patch:204-207`) or `V4L2Device::open()` (`patch:629-632`) -> `guard().admitOpen()` (filtering to front-only nodes via `is_front_node()` when `r.ir` is present and bracketing `open(..., O_CLOEXEC)` with `/sys/dev/char/<maj>:<min>` kernfs inode checks + `fstat` `S_ISCHR`/`st_rdev`). Every ioctl routes through `labIoctl()` (`patch:154-166`) or `V4L2Device::ioctl()` (`patch:642-650`), passing the return value to `Guard::settle(int)`. `MediaEntity::setDeviceNode()` (`patch:244-264`) removes `::access(R_OK|W_OK)` so rear/IR nodes are never probed.
  - `PipelineHandlerIPU3::match()` (`patch:399-419`) removes global `disableLinks()`, runs `guard().admitDiscovery()` (checking env, media set, front role, live graphs, and saved `topologyVersion`) and `ipaManager()->labPreflight("ipu3", 1, 1)` before `registerCameras()`. `registerCameras()` (`patch:422-607`) initializes only the reserved `frontImgu()` and `frontPort()` and runs `lab.finalCheck()` before registering 1 camera. `configure()` (`patch:291-343`) resets only mutable enabled links on the reserved ImgU entity (skipping immutable and already-disabled links, D5). `start()` (`patch:346-367`) and `stopDevice()` (`patch:370-396`) enforce `admitPhase`/`completePhase` and drain remaining `queuedRequests_` on failed stop (D7).
  - Sticky latch (`GuardCore::refuse`, `lab_contract.cpp:1550-1559`) blocks all mutating calls once latched while allowing read-only calls; `settle(0)` commits link flags and checks post-effect drift (latching hold on drift). `GUARD` verdict labels are strictly advisory and never read by `classify_attempt()` (`discovery_supervisor.cpp:990-1033`) or `classify_rgb()` (`lab_contract.cpp:2434`).
  - **Line-level audit findings tracked for G3q:** (1) upstream `ipu3.cpp:558-560` returns early from `configure()` without calling `completePhase()` if `imguConfig.isNull()` (unreachable by NV12-only `rgb-helper`, note for completeness); (2) `lab_guard.cpp:282-286` has a theoretical TOCTOU window between `stat()`/`readAll()` SHA-256 and `dlopen()` inside `IPAModule::load()` (mitigated in lab by read-only initramfs, UID `65532`, Landlock, and B03 `/proc/<worker>/maps`, though Stage C `run_op_session` does not inspect `/proc/<helper>/maps`); (3) **critical G3q blocker:** `lab_contract.cpp:791-792` unconditionally rejects any `MEDIA_LNK_FL_ANCILLARY_LINK`, which will reject real Book 2's `dw9719 6-000c` lens subdev ancillary link until modeled before G3q.
- **Confinement, privilege, and compile-time evidence gates (`rgb_helper_sandbox.cpp`, `cgroup_device.c`, `build_discovery_guest.sh`):**
  - Seccomp BPF filters `F_H` (helper), `F_L` (RGB launcher), and `F_W` (full-op worker) enforce `AUDIT_ARCH_X86_64`, default `SECCOMP_RET_KILL_PROCESS` outside dev-only builds, `SYS_clone3 -> ENOSYS`, `F_H` `SYS_clone` restricted to `CLONE_THREAD`, `F_L`/`F_W` `SYS_socketpair` restricted to `AF_UNIX`, `SYS_setsockopt` restricted to `SOL_SOCKET`/`SO_PASSCRED`, upper-32-bit zero check on `ioctl` cmd, `TCGETS`/`TCGETS2 -> ENOTTY`, and exact `guard_requests()` (33 ioctls in `F_H`/`F_L`, 37 in `F_W`). Stacking `F_H` inside `F_L`/`F_W` strictly narrows permissions.
  - Landlock ABI >= 5 (`LANDLOCK_ACCESS_FS_IOCTL_DEV`) grants `READ|WRITE|IOCTL_DEV` strictly to front-only nodes (`is_front_node`), denying IR and rear nodes.
  - Compile-time `-DBOOK2_LAB_EVIDENCE` excludes `BOOK2_LAB_DEV_RECORD_ALL` and `BOOK2_LAB_DEV_SECCOMP_LOG` via `#error` (`lab_contract.h:11-16`) and `nm` symbol gates (`build_discovery_guest.sh:41,217-229,319,367`).
  - Device cgroup v2 BPF (`cgroup_device.c:26-83`, `discovery_supervisor.cpp:3124-3137`) quarantines PID 1 before mounting `/dev` and verifies `EPERM` on ungranted nodes (`op-worker-cgroup-rear-denied` proves rear nodes return `EPERM` even under UID 0).
  - **Audit notes:** (1) `rgb_helper_sandbox.cpp:333-347` (`require_unprivileged`) verifies already-empty capabilities + `no_new_privs=1` and fails closed (`-EPERM`) rather than dropping root caps itself, so any launcher must drop UID/caps before exec; (2) `install_landlock()` (`:370`) opens rule paths with `O_PATH | O_CLOEXEC` without `O_NOFOLLOW`; (3) `rgb_helper.cpp:287-288` checks `Model == "ov5693"` and `LocationFront`, but only logs `camera->id()` instead of comparing it against a contract camera ID.
- **Rust `capture-worker`, journal, IR safety invariants, and B11 guards (`scripts/research/1379-lab-capture/`):**
  - `check_helper()` (`src/helper/spawn.rs:134-241`) verifies regular file `0755` owned by `spec.uid` and non-symlink, non-group/other-writable ancestors up to `/`. `run_helper()` + `before_exec()` (`:286-474`) strip env to exact `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`, `HOME`, `XDG_CONFIG_HOME`, set `SO_PASSCRED` on `SOCK_SEQPACKET`, set `PR_SET_PDEATHSIG(SIGKILL)`, `close_range(5, UINT_MAX, CLOSE_RANGE_UNSHARE)`, `RLIMIT_CORE=0`, `execve` directly, track via `pidfd_open`, `SIGKILL` at deadline, and park `HelperOutcome::Unreaped { pidfd }` on `Exit::Hold`.
  - Two-stage memfd sealing (`src/helper/memfd.rs:42-65,205-228`): `F_SEAL_GROW | F_SEAL_SHRINK` before spawn, then `F_SEAL_WRITE | F_SEAL_SEAL` after exit before reading a byte (`EBUSY`/`EPERM` holds `helper-malformed-output`), plus required single `KIND_STOP_REPORT` (`operation.rs:806-813`).
  - Journal (`src/journal.rs`, `src/receipts.rs`): `O_DIRECTORY | O_NOFOLLOW` `0700` dir, `*at` `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` `0600` files with `file.sync_all()` + `dir.sync_all()`, `renameat2(..., RENAME_NOREPLACE)`, zero hold-reset commands, digest-only receipts (never pixels).
  - IR safety invariants (`src/operation.rs`, `src/ir/{bind,burst,finish}.rs`, `src/worker.rs`): `check_journal()` holds on any leftover `attempt.unresolved`/`undo.*`/`arm.*` and refuses `journal-used` before any device open; `attempt.unresolved` synced before first open; strobe preflight holds if nonzero; arming happens strictly after `STREAMON` with fresh unique clearance token, `clearance-ms` window check, synced `arm.<ord>` SHA-256 verified by supervisor, and `queued_after_arm` bitmask separating pre-arm/partial frames; disarming is gated on `if run.armed` (zero OFF write for unarmed bursts) and executes while streaming before `ports-query` and `STREAMOFF`; every link write rechecks `topology_version`; `Exit::Hold` keeps all open descriptors parked via `libc::pause()` until supervisor `SIGKILL`.
  - Standalone RGB launcher (`examples/rgb_phase.rs`, `src/rgb_phase.rs`, staged as `/lab/rgb-phase`): checks fd 3 via `fcntl(F_GETFD)`, reads one bounded parameter line (`<= 512` printable ASCII bytes) and closes fd 3 before spawn, asserts `PR_GET_NO_NEW_PRIVS == 1`, validates bound `helper-home.<n>` and `guard-verdict.<n>` device/inode identities via `fstatat(AT_SYMLINK_NOFOLLOW)`, invokes `check_helper()` + `run_helper()` with `RgbMode::Sim1280x960` and `STDERR_CAP = 64 KiB`, parses the frozen memfd on exit 0, and emits digest-only advisory output (`frames_digest`, zero pixels, zero `std::env`).
  - B11 confinement (`guards.py:31-413`): enforces allowlist diff vs `origin/main`, offline `cargo +1.88.0 metadata --no-deps` workspace isolation, product-path scan (`crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`) for `LAB_NAMES`, and non-test `std::env` ban across `src/` and `examples/`.

---

## 3. Settlement of Design Spec Section 10 G1 Open Items

### 3.1 G1 Item #1: Whether the Reporter's libcamera Loaded the IPA Threaded or Isolated

**Settlement verdict:**

1. **Audited G1 / lab stack: SETTLED BY CONSTRUCTION (threaded IPA only).**
2. **Reporter `sughero`'s local `v0.8.0` observation: INDETERMINATE offline** (requires inspection during a separately approved passive inventory).

#### Primary-Source Analysis (`libcamera v0.8.0`, `df8e348d`)

- `IPAManager::createIPA<T>()` (`include/libcamera/internal/ipa_manager.h:35-56`) selects the first matching module (`src/libcamera/ipa_manager.cpp:254-263`) and branches on `if (isSignatureValid(m))`: `true` constructs `T::Threaded(m, cm_)` (in-process `dlopen`), `false` constructs `T::Isolated(m, cm_)` (spawns `ipu3_ipa_proxy` via `IPAProxy::resolvePath()`, `src/libcamera/ipa_proxy.cpp:217-258`).
- `isSignatureValid()` (`ipa_manager.cpp:289-317`) requires `#if HAVE_IPA_PUBKEY` (generated at Meson configure only if `openssl` is found, `src/meson.build:18-28`), requires `gnutls` (`HAVE_GNUTLS`) or `libcrypto` (`HAVE_CRYPTO`) so `PubKey::verify()` does not silently return `false` (`src/libcamera/pub_key.cpp:38-63,90-138`), requires `forceIsolation_ == false`, and checks `<path>.sign` (missing `.sign` is non-fatal in `ipa_module.cpp:316-328` and silently forces isolation). Install re-signs because Meson strips `DT_RPATH`/`DT_RUNPATH` (`src/ipa/meson.build:90-98`).
- `GlobalConfiguration` (`src/libcamera/global_configuration.cpp:29-32,52-55,99-125,155-208`) loads YAML from `$XDG_CONFIG_HOME`, `$HOME/.config`, `LIBCAMERA_SYSCONF_DIR`, or `LIBCAMERA_DATA_DIR`, overridden by six `secure_getenv` variables, including `LIBCAMERA_IPA_FORCE_ISOLATION` (bound via `EnvironmentFixedProcessor<bool>(true)`: **any** non-empty string, even `"0"`, forces isolation) and `LIBCAMERA_IPA_MODULE_PATH` (searched first).

#### Why the Reporter's Local `cam` Output Does Not Settle It

In `#1379#issuecomment-7144057589` and `#issuecomment-7229600363`, `cam -c 2 -s width=640,height=360 -C1` exited `0` and produced one `640x360-NV12` frame. Both `Threaded` and `Isolated` expose an identical `IPAInterface`, so exit `0` is observationally indistinguishable across seven unobserved factors on an ad-hoc build: (1) missing `openssl` at configure, (2) missing `gnutls`/`libcrypto` headers, (3) missing/stale/post-stripped `.sign`, (4) `LIBCAMERA_IPA_MODULE_PATH` picking system Arch `/usr/lib/libcamera/ipa/ipa_ipu3.so` signed with Arch's key instead of the local build's ephemeral RSA key, (5) any non-empty `LIBCAMERA_IPA_FORCE_ISOLATION` (even `"0"`), (6) user or system `configuration.yaml`, or (7) `LD_LIBRARY_PATH`/prefix mismatch. Settling the physical unit's existing build requires Meson setup output plus runtime `/proc/<pid>/maps` or `LIBCAMERA_LOG_LEVELS=IPAManager:DEBUG` inspection during an approved passive inventory.

#### How the Audited G1 / Lab Stack Enforces Threaded-Only Execution

- **Build-time:** `build_discovery_guest.sh:311-312,353,520` requires `IPA modules signed with : gnutls`, removes `usr/libexec/libcamera/ipu3_ipa_proxy`, and fails the build if `ipa_proxy` appears in `lab.list`.
- **Compile-time:** `libcamera/book2-lab.patch:9-23` deletes the `typename T::Isolated` branch entirely and compiles `admitThreadedRoute()` / `labPreflight()` inside `#if HAVE_IPA_PUBKEY` (`patch:109`).
- **Pre-construction runtime guard:** `labPreflight("ipu3", 1, 1)` runs in `PipelineHandlerIPU3::match()` before `registerCameras()`; `admitThreadedRoute(m, name)` runs **before** `std::make_unique<typename T::Threaded>(m, cm_)`. `Guard::admitIpaRoute()` (`lab_guard.cpp:263-296`) requires `signatureValid == true`, exact path/pipeline/name/version match, `stat()` `st_dev`/`st_ino`/`st_size` match against `bind_ipa`, full-file SHA-256 via `gnutls_hash_fast(GNUTLS_DIG_SHA256, ...)`, clean env/config refusal (`ENOENT` on `/etc/libcamera/configuration.yaml` and `/usr/share/libcamera/configuration.yaml`), and zero non-allowlisted `LIBCAMERA_*` variables. B03 further verifies `/proc/<worker>/maps` (`discovery_supervisor.cpp:1082-1102`, `lab_contract.cpp:1003-1022`).

### 3.2 G1 Item #2: Whether Receiver Readback After Disable Writes Shows a Stopped Receiver on Real Hardware

**Settlement verdict: NO.** MMIO readback of `CIO2_REG_CSIRX_ENABLE` and `CIO2_REG_MIPIBE_ENABLE` alone **does not** prove a physically stopped or idle receiver on real Intel IPU3 silicon.

#### Primary-Source Evidence (`ipu3-cio2.{c,h}` at `988117cc` and Intel Sibling IP)

- **Upstream `ipu3-cio2.c` (`988117cc`):** `cio2_hw_exit()` (`:523-551`) writes `0` to `CIO2_REG_IRQCTRL_MASK` (`+0x304`), `CIO2_REG_IRQCTRL_ENABLE` (`+0x310`), `CIO2_REG_CSIRX_ENABLE` (`+0x000`), and `CIO2_REG_MIPIBE_ENABLE` (`+0x100`), then clears `CIO2_REG_CDMAC0(0)` and polls `CIO2_CDMAC0_DMA_HALTED` (`BIT(31)`), then writes abort bits across all four ports. (`CIO2_REG_MIPIBE_FORCE_RAW8` at `+0x120` is cleared only in `cio2_hw_init` at `:453`.) From initial upstream merge (`c2a6a07afe4a`, 2017-11-09) through `44677b03caa3` (`readl_poll_timeout`) to Linux `7.3.5` (`988117cc`), upstream **never reads back** any CSI-RX or MIPI-BE enable or status register; only `CIO2_CDMAC0_DMA_HALTED` is polled as a hardware-updated halt status bit.
- **What `readl(CIO2_REG_CSIRX_ENABLE)` / `readl(CIO2_REG_MIPIBE_ENABLE)` proves vs does not prove:**
  - **Proves:** Flushes PCIe posted writes to the device BAR, rules out a dead/powered-off PCI function returning `0xffffffff`, and confirms the software enable control latch holds `0`.
  - **Does not prove:** Hardware receiver/backend idle or completion of in-flight packet drain. Intel's IPU3 CIO2 External Design Specification is NDA-gated (no open register manual exists). In the predecessor/sibling Intel Silicon Hive CSI-RX / MIPI-BE IP family credited by `ipu3-cio2.c:5`, the 1-bit RW enable control register is strictly separate from dedicated hardware busy/status registers:
    - In-tree Intel CSS 2401 RTL headers (`linux-988117cc/drivers/staging/media/atomisp/pci/css_2401_system/hrt/rx_csi_defs.h:22,25,37,40`, `hrt/mipi_backend_defs.h:17-18,59-60`, and `host/csi_rx_private.h:116-123,193-197`) separate `_HRT_CSI_RX_ENABLE_REG_IDX` from `_HRT_CSI_RX_STATUS_REG_IDX` and `_HRT_MIPI_BACKEND_ENABLE_REG_IDX` (`+0x0`) from `_HRT_MIPI_BACKEND_STATUS_REG_IDX` (`+0x4`).
    - Intel IPU4 BXT (`harman-dev/kernel@21e960c4` `bxt/drivers/media/pci/intel-ipu4/intel-ipu4-isys-csi2-reg.h:18-19,33-34`) and Intel CSS 2600 (`CyanogenMod/android_kernel_asus_moorefield@d9b274e1` `css2600-isys-csi2.c:301-305`) separate `CSI2_REG_CSI_RX_ENABLE` (`0x00`, `ENABLE = 0x01`) from `CSI2_REG_CSI_RX_STATUS` (`0x20`, `BUSY = 0x01`), testing idle via `CSI_RX_STATUS != BUSY`, not `CSI_RX_ENABLE`.
- **Five unpolled candidate status registers/fields already defined in `ipu3-cio2.h` (`988117cc`):**
  1. `CIO2_REG_CSIRX_STATUS` (`CIO2_REG_CSIRX_BASE + 0x18`, `ipu3-cio2.h:69`)
  2. `CIO2_REG_MIPIBE_STATUS` (`CIO2_REG_MIPIBE_BASE + 0x4`, `ipu3-cio2.h:81`)
  3. `CIO2_REG_MIPIBE_PKT_STALL_STATUS` (`CIO2_REG_MIPIBE_BASE + 0x6c`, `ipu3-cio2.h:93`)
  4. `CIO2_REG_SENSOR_ACTIVE` (`0x1410`, `ipu3-cio2.h:141`)
  5. `CIO2_PBM_FOPN_FRAMEOPEN(n)` (`0x8 << 8U * n` in `CIO2_REG_PBM_FOPN_ABORT` at `0x1474`, `ipu3-cio2.h:197-201`; raw `fopn=0x%x` is already logged by `cio2-instrumentation.patch:28,74-75`, though `cio2_lab_all_aborted()` checks only `CIO2_PBM_FOPN_ABORT(i)`, not `FRAMEOPEN(i) == 0`).
- **Discipline rule:** Because IPU3 (`0x9d32`) is distinct silicon with no public register specification, the busy/idle bit polarity and drain timing of all five registers are **unproven hypotheses on real Book 2 silicon** until measured in G3q.

#### Required G1 Condition vs G3q Real-Hardware Verification

- **G1 condition (settled offline):**
  1. Restrict the semantic meaning of `cio2-instrumentation.patch`'s `receiver-readback ok` (`BIT(4)`) strictly to **"PCIe posted-write flush and zero control-enable latch readback"** (never "hardware receiver idle").
  2. Require real-hardware G3q CIO2 instrumentation (built without `book2_lab_sim`) to perform non-mutating `readl()` snapshots of `CIO2_REG_CSIRX_STATUS`, `CIO2_REG_MIPIBE_STATUS`, `CIO2_REG_MIPIBE_PKT_STALL_STATUS`, `CIO2_REG_SENSOR_ACTIVE`, and `CIO2_REG_PBM_FOPN_ABORT` (for `FRAMEOPEN(0..3)`) both **while actively streaming** and **after `cio2_hw_exit` disable writes + `CIO2_CDMAC0_DMA_HALTED` + all-port abort**.
- **G3q verification (real Book 2 silicon):** Empirically record active-vs-stopped bit transitions and polarity across normal stop and abort paths before any later G2 stop contract may claim hardware receiver-idle.

---

## 4. Independent Bounded Lab Safety Prerequisites

Governed by [ADR-0041 Sections 9 and 10](../../architecture/adr/0041-admission-first-embedded-ir.md#9-optical-evidence-is-device-specific-and-independently-qualified), [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md), and [Lab Boundary Design Section 3](2026-11-28-embedded-book2-lab-boundary-design.md#3-keep-recovery-and-optical-qualification-separate).

### 4.1 Non-Arming Barrier Criteria (Before Any Non-Arming Real-Unit Stage)

Software `V4L2_CID_FLASH_STROBE_OE = 0` is **not** a non-arming barrier because:

1. Published OV7251 `s_stream(1)` reapplies cached controls (including strobe) before setting the streaming bit (`ov7251.c:1378-1414`), `s_stream(0)` writes software standby only (`:1416-1418`), idle writes succeed with zero I2C traffic (`:1072-1073`), and `VIDIOC_G_CTRL` returns driver cache rather than electrical or optical state.
2. V4L2 priority does not arbitrate subdevice writes, and default systemd `70-uaccess.rules` exposes `video4linux` subdevice nodes to seat users (`ADR-0041 Section 9`).
3. STROBE pad electrical level during sensor standby and power-up, plus the emitter driver IC/circuit topology, are unverified (`Native Backend Design Section 10`).

**Mandatory G1 prerequisite:** Before any purportedly non-arming real-unit capture stage, require both (a) authorized hardware documentation and calibrated measurement of STROBE standby/power-up pad levels and the emitter driver IC, and (b) a separately reviewed independent hardware/electrical barrier proving emission physically cannot occur during that exact sequence. Without both, even non-arming real-unit capture is prohibited.

### 4.2 Independent Physical End-of-Emission Cutoff (Before Any Armed Trial)

**A software hold cannot stop active emission.** Before any armed real-unit test, require a separately reviewed physical/electrical cutoff that:

- is strictly independent of the capture worker, observer, and kernel capture path being tested;
- bounds emission duration within a preapproved optical safety limit even if worker, observer, or kernel capture stalls, crashes, or hangs; and
- fails safe (ends emission) on supervision loss or loss of optical observation.

**Explicit G1 status:** **No independent physical end-of-emission cutoff is designed, built, or verified today.** Any armed physical-unit operation is hard-blocked until one is designed, reviewed, and verified.

### 4.3 Calibrated Independent Optical Detector Protocol (Before Any Armed Trial)

Before any armed real-unit test, require an attended independent optical measurement protocol that:

1. calibrates the independent optical detector against a **known check source** prior to the run;
2. establishes the **live OFF baseline at the exact affected emitter** before arming;
3. continuously captures the pulse profile across the exposure window with zero lost monitoring and continuously verifies optical OFF through teardown, graph restoration, and final release;
4. **fails closed on monitoring loss:** any loss of optical observation immediately triggers the reviewed end-of-emission cutoff, retains a durable hold, and never infers OFF; and
5. derives thresholds, time bounds, and stop conditions from a separately reviewed measurement design, never from nominal controls, dark frames, cached readback, receiver logs, or clean queue releases.

**Explicit G1 status:** **No calibrated independent optical detector exists or is qualified today.** The lab simulator's `model-optics` records are synthetic software models only and never count as optical evidence.

### 4.4 Durable Hold Carriers, Rollback-Resistant Store, Attended G3q Recovery, and Class-Wide Slot Retirement

- **Pre-observation attempt marker (`ADR-0041 Section 9`):** Commit, fsync, and reread a root-owned `attempt_id` record before the first control read or graph mutation. Commit/reread failure refuses with zero optical action (store-fault attended repair). Serves as fallback hold carrier if a later explicit hold-record append fails.
- **Unique per-arming record per burst:** Before every potentially emitting operation (including each listed burst in `IR -> RGB -> IR`), recheck single-use scope, reservation, safety state, and initial control OFF, then commit, fsync, and reread a unique, never-reused `arming_id` pending record (in the lab protocol: distinct clearance token + supervisor-verified SHA-256 `arm-recorded` within `clearance-ms`). No second arming while an own arming is uncompleted; unarmed bursts create no pre-arm record and issue no OFF write.
- **Four durable hold-carrier types and bounded history:** (1) uncompleted pending pre-arm after process exit/crash, (2) defective retained record (malformed/partial/unknown-version/duplicate/orphaned/mismatched), (3) explicit hold record (unexpected ON, unsafe non-arming teardown, restore/optical ambiguity), and (4) unresolved attempt marker. Never in-memory only; never silently deleted or overwritten; size-bounded reserve budget; closed-only compaction permitted only during attended G3q recovery with fsync and reread.
- **Rollback-resistance residual (`Experimental Design Section 1`, `Lab Boundary Design Section 3`):** A filesystem-only journal (and the lab guest's tmpfs `/run/book2-lab/attempt`) proves crash/restart durability within a non-rolled-back store only, not protection against coherent disk or VM snapshot restore. Do not claim rollback-safe reactivation without a separately reviewed witness outside the rollback domain.
- **Attended G3q recovery (sole capture-related exception under hold):** Reboot, mode switch, record deletion, worker restart, or class disable cannot clear a hold (the lab slice intentionally provides no hold-reset command, B10). Recovery requires a fresh single-use attended G3q recovery scope, displayed-inventory guard, current G1 candidate and loaded-contract check, graph re-acquisition, verified bounded cleanup, **both** independent attended optical OFF and cached control readback OFF, and appending exactly one non-destructive resolution per unresolved carrier (by unique `arming_id` or durable storage-record key). Recovery lifts only the optical/record hold and permits only a later clean G3q requalification, never G3a/G3b/G2/G9 reactivation.
- **Class-wide slot retirement at hold onset (`ADR-0041 Sections 3 and 9`):** At hold onset, every immutable `authorization_instance` of the held class across every local slot must be durably retired in protected slot activation history; retired instances never reactivate; uncommitted retirements block use until completed by recovery without starting from an empty or curated store. Post-recovery production use requires clean post-recovery G3q -> NEW G2 immutable `authorization_instance` -> fresh G3a credential operation -> new G9 binding. (No production slots exist in the lab slice; mandatory before G2 or product integration.)

---

## 5. B01-B11 Offline Proof Closure Matrix and Rung 5 Hard Blockers

### 5.1 Proven Offline Commits and Proof Heads on `origin/main` (`fae6ef48`)

- **Rung 0 (ADR-0042 G0, Stage A witness, B01/B02 boot, B03 discovery):** `792121a51a5985dc52e6df1673702b8c0a8a744e` (`#1437`, 2026-11-28).
- **Rung 1 (host worker crate, UAPI witness, C++ reservation oracle, B11 guards):** `4a688d2e183c1daae1df19c2615048550f53d262` (`#1438`, 2026-11-29).
- **Rung 2 Stage A (ported CIO2 + instrumentation + ImgU model, 20 stream cases):** `7dfd9a89a2634e7935bf1c043de3e87999846aff` (`#1454`, 2026-11-30) and `54f87068ef3ac64ecc2a197f244648da445c9abf` (`#1462`, 2026-12-01); proof head `c8a51bb78fd4fed26f64ff94c0c12a62c14295b8` (42 cases x 2 rounds = 84 receipts + 5 boot cases).
- **Rung 2 Stage B (QEMU 11.1.4 pin, RGB helper, `F_L`/`F_H` + Landlock, 8 ImgU + 13 RGB cases, `ro-media-link`):** `28548aedea9ca8038c462d1dae12be85ba5848fa` (`#1489`, 2026-12-04), `810b87674477bfcfd2d1682e0f75525c967c3aaa` (`#1491`, 2026-12-05), and `3c45eae7eb807fa47304f428a7a4fa8b890c5091` (`#1492`, 2026-12-05); proof head `d82351e3813fb79098b8037f88f987004cbf9347` (63 cases x 2 recorded rounds = 126 receipts + 5 boot cases + `ro-media-link`).
- **Rung 2 Stage C (full-op `/lab/capture-worker`, `F_W`, 22 `OP_CASES`, `--verify-rounds`, closed-world OP effect grammar):** `1c7941dcc1767c132684112f0d9e900f2001203d` (`#1493`, 2026-12-06, proof head `e0cd983105d692afbe3022aacedb24fac626ec69`: 85 cases x 2 independent rounds = 170 distinct nonces + `ro-media-link` = 171 boots, 0 kernel faults, 257 sandboxed Rust tests) and `f393b729c9418d886a6a6c1e494183fb52e57f48` (`#1499`, 2026-12-06).
- **Rung 3 CI (hosted `ubuntu-24.04` QEMU 8.2.2 TCG 15-case regression lane):** `fae6ef48c5ec0239e3ad86f0e22d40755d00d7cc` (`#1500`, 2026-12-06; independent second build and regression guard only, not reference proof).

### 5.2 Authoritative B01-B11 Offline Closure Table

Aligned strictly to [Lab Boundary Design Section 4](2026-11-28-embedded-book2-lab-boundary-design.md#4-offline-acceptance-and-separate-device-gate). (Note: the earlier Stage C plan [2026-12-05-embedded-book2-native-backend-rung-2-stage-c.md](../plans/2026-12-05-embedded-book2-native-backend-rung-2-stage-c.md) shifted several row tags in its case summary; this table restores the authoritative `B01` to `B11` definitions.)

| Gate | Authoritative Requirement (`Lab Boundary Design Section 4`) | Offline Status | Exact Offline Proof Evidence | Open Scope Limit / Residual for B12 |
| --- | --- | --- | --- | --- |
| **B01** | Early-boot deny and trusted launch membership before discovery; missing policy or early holder produces no mutation | **Closed offline** | `1379-lab-boot` (`#1437`, re-proven Stage A/B): `smoke`, `missing-deny`, `policy`, `kept-fd`, `boundary` | Built-in `1:5` dummy char node (`CONFIG_MODULES=n`); exact Book 2 early-boot image belongs to B12 |
| **B02** | Allowed devices vs denied aliases/peers, inherited/transferred FDs, same-number endpoint replacement refusal | **Closed offline** | `1379-lab-boot` (`policy`, `kept-fd`, `boundary`: aliases, `/proc` isolation, `SCM_RIGHTS` blocked) + `1379-lab-discovery` (`sim-controls`, `replace-{before,during,after}-discovery`, `worker-cgroup-sibling`, `op-worker-cgroup-rear-denied`) | Dummy/simulated nodes only; real Book 2 device tree and non-replacement/interlock belong to B12 |
| **B03** | Reject unexpected graph, unlisted discovery effect, hotplug/rebind/generation, proxy branch mismatch before effect; no second backend after unknown ownership | **Closed offline** | 22 B03 cases in `1379-lab-discovery` (`#1437`, re-proven Stage A/B/C 2 rounds, 3 in Rung 3 CI): `topology`, `sim-controls`, `stock-baseline`, `lab-front`, `graph-*`, `hotplug-*`, `sim-port-variant`, `effect-unlisted-*`, `replace-*`, `generation-during-discovery`, `worker-cgroup-sibling`, `ipa-*` | Synthetic `front.contract` graph/modes until passive inventory; ancillary lens links not yet modeled |
| **B04** | Single-use G3q fixture op per order, 1 reservation, exact phase generations; `IR -> RGB -> IR` 2 listed bursts only with fresh independent per-arm clearance; bad stack/boot/endpoint/queue/stop/seq/duplicate/foreign refuses | **Closed offline** | Stage C (`#1493`/`#1499`): `op-ir-rgb-ir-unarmed`, `op-rgb-ir-rgb-unarmed`, `op-ir-rgb-ir-armed` (2 distinct tokens, `arm.1` + `arm.3`), `op-rgb-ir-rgb-armed`, `op-journal-used-refused`, `op-ir-frame-stall`; Stage B: `rgb-twice`; Rung 1 unit tests (`operation.rs`, `journal.rs`, `burst.rs`); `test_verify_op.py` and `test_run_discovery.py` negative suites | Simulated hardware and synthetic frames; real unit timing, freshness, and clock semantics measured in B12 |
| **B05** | Confirmed vs missing rollback at each discovery/config/start boundary; bounded denial may release, missing/unconfirmed holds | **Closed offline** | B03 (`effect-unlisted-*` hold vs pre-effect IPA/graph release); Stage B (`rgb-cfg-unlisted-link`, `rgb-cfg-imgu-fmt-refused`, `rgb-alloc-refused`, `rgb-start-input-refused`, `rgb-start-teardown-refused`, `rgb-imgu-css-start-fail`, `rgb-qbuf-sensor-start-fail`, `rgb-ctrl-unlisted`); Stage C (`op-rgb-cfg-refused-restore` clean Step 7 restore+release vs `op-ir-ports-busy` hold); Rung 1 `ir/bind.rs` | ImgU CSS failed-start cleanup unmodeled (`rgb-imgu-css-start-fail` holds `start-cleanup-unverified`) |
| **B06** | Actual producer seam: DMA ack/timeout, receiver-disable without readback, failed sensor start without standby proof, skipped-stage bitmap, ImgU firmware/rollback, misleading `STREAMOFF=0` | **Closed offline** | Stage A (`#1454`/`#1462`): ported `ipu3-cio2.c` + `cio2-instrumentation.patch` (`stream-ir`, `empty-entry`, `stream-front`, `try-fmt`, `link-validate`, `shared-channel`, `halt-late`, `halt-never`, `receiver-stuck`, `sensor-start-fail`, `sensor-stop-fail`, `frame-faults`, `frame-repeat`, `imgu-pipe`, `imgu-import`); Stage B (`imgu-stop-*`, `imgu-fw-*`, `imgu-subdev-fmt-fail`, `rgb-imgu-stop-timeout`, `rgb-front-halt-never`); Stage C (`op-ir-halt-never`, `op-ir-sensor-stop-fail`) | `book2_lab_imgu.c` is behavioral model without real firmware; real `ipu3-imgu` seam and real CIO2 status register reads required before B12 |
| **B07** | Detect observer drop, sideband overflow/mismatch, missing producer event with 0 overruns, worker/supervisor loss, reader restart; exact scoped evidence after interruption | **Closed offline (guest + host tests)** | Guest: `op-observer-dropped` (`dropped=1` -> `hold observer-dropped`), parked-handle holds (`op-ir-ports-busy`, `op-ir-halt-never`, `op-ir-disarm-fail`), `op-restart-hold-after-fault`; Host: `test_run_discovery.py` and `test_verify_op.py` drop/gap/duplicate/missing/foreign suites; Rung 1 (`helper_death_or_kill_holds`, `supervisor_loss_before_arm_never_arms`, `unreaped_helper_parks_its_pidfd_on_hold`, `child_exit_after_begin_keeps_the_attempt_closed`) | Lab uses `book2_lab_sim` debugfs ring (`8192` records), not real-kernel ftrace per-CPU overrun/commit-overrun/drop counters |
| **B08** | Owner lost -> no restore; restore mismatch -> no release; release proof missing -> no completed outcome | **Closed offline** | Stage C (`op-mid-op-replace` holds `graph-mismatch` without restoring; `op-restore-link-fail` holds `restore-failed` before `graph-restored`/`release-request`); B03 (`replace-{during,after}-discovery`); Rung 1 `operation.rs` and `ir/bind.rs` version-checked restore and post-release resolve-failure hold tests | Compare-and-restore on Linux media graph is non-atomic (`ADR-0041 Section 10`) |
| **B09** | Absent/stale/unrelated optical receipt, missing cutoff, unlisted burst, unsynced/duplicate per-arming record (including reuse on second burst); no arming/handover from software alone; no measurement claims | **Closed offline (modeled optics only)** | Stage A (`strobe-idle-then-stream`, `strobe-left-armed`, `cutoff-missing`, `detector-absent`, `detector-uncalibrated`); Stage C (`op-ir-rgb-ir-armed`, `op-ir-disarm-fail`, `op-ir-cutoff-missing`, `op-ir-strobe-left-armed`, `op-ir-detector-absent`, `op-ir-detector-uncalibrated`, `op-ir-clearance-{denied,timeout}`); Rung 1 `operation.rs`, `journal.rs`, and `ir/burst.rs` tests | `model-optics` is purely synthetic; no physical cutoff or calibrated detector exists today; real OV7251 `0xaa` pattern unmodeled |
| **B10** | Durable unresolved attempt across process exit and follow-up start; failing storage or known restore holds; no reset command in first slice | **Closed offline (within non-rollback scope)** | Stage C (`op-restart-hold-after-fault` -> `hold unresolved-attempt` with 0 device touches; `op-journal-used-refused` -> `journal-used` with 0 touches; no hold-reset command); Rung 1 `journal.rs` and `operation.rs` durability/refusal tests | Guest `/run/book2-lab/attempt` is tmpfs within one boot; coherent disk/VM snapshot rollback protection outside rollback domain is not implemented |
| **B11** | Lab binaries, typed receipts, and fixtures have no product admission or credential consumer; ordinary paths byte-for-byte untouched | **Closed offline** | `1379-lab-capture/guards.py` (4 guards: allowlist diff, root Cargo workspace isolation, product-path `LAB_NAMES` grep, non-test `std::env` ban), enforced by `run_host.py`, `test_guards.py`, and Rung 3 CI (`test_ci_workflow.py`, `#1500`) | Must remain green on every lab/G1 PR; product integration requires a separate post-Rung-3 design |

### 5.3 Rung 5 (B12 and G3q) Hard-Gate Preconditions

Owner approval of Rung 4 (G1) on `2026-12-07` closes **Precondition #1 only**. Preconditions #2 through #8 all remain closed and hard-block Rung 5 (B12 / G3q) ([ADR-0042 Phasing](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md#phasing), [Lab Boundary Design Sections 3 and 4](2026-11-28-embedded-book2-lab-boundary-design.md#4-offline-acceptance-and-separate-device-gate), [Native Backend Design Sections 9 and 10](2026-11-28-embedded-book2-native-backend-design.md#9-delivery-ladder)). Read-only passive inventory (Precondition #2) is gated by its own separate passive-inventory approval and operator consent rather than by B12 approval (#7/#8). Proposal prerequisites (1 to 3) must close before proposing a concrete Rung 5 runnable protocol; hardware-test execution safety gates (4 before any non-arming B12/G3q real-unit test; 5 and 6 before any armed B12/G3q real-unit test) and B12/G3q approval/consent gates (7 and 8) must all close before approving or executing any B12/G3q physical-unit camera run:

**Proposal prerequisites (before proposing a concrete B12 / G3q runnable protocol):**

1. **[CLOSED 2026-12-07] Owner approval of Rung 4 (G1)** (this candidate contract, instrumented stack audit, and independent bounded safety review; closes Precondition #1 only).
2. **[OPEN / BLOCKED] Separately approved passive inventory of the exact `Surface_Book_1832` i5-7300U unit** (read-only tooling prepared offline in `scripts/research/1379-lab-discovery/passive_inventory.py` and specified in [2026-12-07-embedded-book2-passive-inventory-and-observer-design.md](2026-12-07-embedded-book2-passive-inventory-and-observer-design.md); execution on the physical unit remains blocked pending separate approval and consent).
3. **[OPEN / BLOCKED] Real-unit dedicated boot, observer, storage, and recovery design:** exact Book 2 dedicated boot image, fault-free/sim-free real-kernel tracefs/ftrace observer (`ipu3-cio2` with status register snapshots, real `ipu3-imgu` stop seam, real `ov7251` I2C/standby seam, per-CPU zero-drop/overrun checks; design specified in [Section 3 of the 2026-12-07 Pre-G3q spec](2026-12-07-embedded-book2-passive-inventory-and-observer-design.md#3-real-kernel-observer-and-tracefs-seam-specification-r-03-through-r-09)), persistent rollback-witness storage decision, and attended G3q recovery protocol (non-person target). (Offline `dw9719` ancillary-link parser/comparison support landed in Pre-G3q hardening; real-unit topology remains gated on Precondition #2.)

**Hardware-test execution safety gates:**

4. **[OPEN / BLOCKED] Before any non-arming real-unit test:** authorized documentation + calibrated measurement of STROBE standby/power-up pad levels and the emitter driver IC + separately reviewed independent hardware/electrical non-arming barrier.
5. **[OPEN / BLOCKED] Before any armed real-unit test:** designed, reviewed, and verified **independent physical end-of-emission cutoff** (does not exist today).
6. **[OPEN / BLOCKED] Before any armed real-unit test:** designed, reviewed, and verified **calibrated independent optical detector** and continuous monitoring protocol (does not exist today).

**Approval and execution gates (for the exact reviewed runnable protocol):**

7. **[OPEN / BLOCKED] Separate owner approval** of that exact B12 / G3q boot, scope, optical limits, evidence handling, and recovery protocol.
8. **[OPEN / BLOCKED] Explicit, informed consent** from the exact-unit operator to that exact reviewed runnable protocol (never inferred from prior willingness to test; zero contact with the reporter during Rung 4 or Pre-G3q preparation).

---

## 6. Lab-to-G3q and Lab-to-Product Residuals Register

Every concrete gap discovered by the kernel, userspace, and safety audits between the offline simulated lab (`fae6ef48`) and a real Book 2 G3q trial (or later product integration) is tracked explicitly below:

| ID | Area | Exact Verified Gap / Residual | Required Closure Gate |
| --- | --- | --- | --- |
| **R-01** | Physical safety | No independent physical end-of-emission cutoff and no calibrated independent optical detector exist today; `model-optics` is purely synthetic. | Hard blocker before any armed G3q (B12) |
| **R-02** | Non-arming barrier | STROBE pad level in standby/power-up and emitter driver IC are unverified; software `strobe=0` is not a barrier. | Authorized docs + calibrated measurement + hardware barrier before any non-arming G3q |
| **R-03** | CIO2 Hunk 18 / sim coupling | `book2_lab_media_ops.link_notify` (`book2_lab_log.c:209-232`) injects `-EIO` and calls `book2_lab_sim_link_changed()` (`container_of(..., struct sim_sensor, sd)` + `sim_pause()`), which would corrupt memory on real sensors. | Fault-free, sim-free real-kernel tracefs backend before G3q |
| **R-04** | CIO2 receiver-idle readback | `receiver-readback ok` (`BIT(4)`) proves posted-write flush + zero control-enable latch only; five candidate status registers/fields in `ipu3-cio2.h` are unpolled and undocumented publicly. | Real-kernel G3q snapshots + empirical polarity proof before G2 |
| **R-05** | CIO2 early-exit & suspend | `cio2_vb2_start_streaming` early `pm_runtime_resume_and_get` failure leaves bumped `lab_gen` with no terminal record; `cio2_suspend()` calls `cio2_hw_exit()` without `lab_gen`/terminal tracking. | Real-kernel CIO2 instrumentation + suspend inhibit before G3q |
| **R-06** | ImgU behavioral model | `book2_lab_imgu.c` has no Intel `ipu3-fw.bin`, no real SP0/SP1/ISP CSS execution or `ipu3-mmu.c`, synthetic YUV/3A stats, SG-offset/size checks differing from `ipu3-dmamap.c`/`ipu3-v4l2.c`, and no real `ipu3-imgu` instrumentation patch exists yet. | Real-kernel `ipu3-imgu` stop/cleanup trace seam before G3q |
| **R-07** | Real-kernel observer | Lab uses `book2_lab_sim` debugfs (`8192` static array, single `dropped` counter) rather than a dedicated tracefs instance checking per-CPU `overrun`, `commit overrun`, and `dropped events` (`ftrace.rst:791-825`). | Real-kernel ftrace observer before G3q |
| **R-08** | Sensor fidelity & autosuspend | `book2_lab_sensor.c` models zero regulators/GPIOs/shared rails, zero `1000 ms` autosuspend (`ov5693.c:1354-1356`, mainline `ov7251.c:1747-1749`, backport `ov7251.c:1822-1824`), zero `0xaa`/`0x3b8c` duty logic, zero `i2c_master_send == 0` short writes, and registers mainline `V4L2_CID_GAIN` instead of backport `V4L2_CID_ANALOGUE_GAIN`. | Passive inventory + real `ov7251` seam + G3q measurement |
| **R-09** | Ancillary lens link (`dw9719`) | Offline parser/comparison support for `MEDIA_LNK_FL_ANCILLARY_LINK` (`0x20000000`, `ancillary <role> <primary> <ancillary> <0xflags>`) landed across C++ `lab_contract.cpp`, Rust `reservation.rs`/`topology.rs`, UAPI witness, and oracle fixtures on 2026-12-07; `front.contract` stays synthetic until passive inventory. | Passive inventory (`front.contract` replacement) before G3q |
| **R-10** | Synthetic topology & constants | `IrPhase::preflight()` (`ir/bind.rs`) now checks `IrSpec` exposure/gain against `VIDIOC_QUERYCTRL` `[minimum, maximum]` bounds and `rgb_helper` accepts optional `--camera-id <id>` (2026-12-07); synthetic names, ports, ranges, and timings in `front.contract` and guest harness remain synthetic until passive inventory. | Passive inventory before G3q |
| **R-11** | Volatile tmpfs & rollback | `/run/book2-lab/attempt` sits on `tmpfs` (`discovery_supervisor.cpp:3119`), lost across reboot/power-loss and offering no disk/VM snapshot rollback witness; if `Journal::resolve()` fails `dir.sync_all()` after `renameat2`, the next run refuses `journal-used` rather than `hold unresolved-attempt` (still 0 device opens). | Persistent storage + external bench witness / TPM 2.0 `TPM_NT_COUNTER` decision ([2026-12-07 spec Section 4.4](2026-12-07-embedded-book2-passive-inventory-and-observer-design.md#44-rollback-resistant-durable-hold-witness-r-11)) before G3q/product |
| **R-12** | `ro-media-link` vs `O_RDWR` | Pinned Linux `988117cc` (`mc-device.c:429`) executes `MEDIA_IOC_SETUP_LINK` on `O_RDONLY` media fds (`ro-media-link`), so read-only `/dev/media*` permissions do not prevent mutation; meanwhile libcamera (`book2-lab.patch:204,629`) and Rust `SysNode::open_in()` (`src/dev/sys.rs:162`) still open `O_RDWR`. | Dedicated-boot exclusion in G3q; LSM/profile design for product |
| **R-13** | Non-atomic graph restore | `MEDIA_IOC_G_TOPOLOGY` and `MEDIA_IOC_SETUP_LINK` lock per ioctl and link toggles do not bump `topology_version`, leaving compare-and-restore TOCTOU against concurrent media holders. | Outer device exclusion in G3q; explicit residual acceptance in product |
| **R-14** | Runtime attestation & sandbox notes | `rgb_helper_sandbox.cpp` now walks every Landlock path component from `/` with `openat(O_PATH\|O_CLOEXEC\|O_NOFOLLOW)` + `fstat` `!S_ISLNK` (`-ELOOP`), clears ambient caps and returns clean `-EPERM` on non-empty caps under `F_L` without calling `SYS_capset`, and verifies `PR_GET_DUMPABLE == 0` (2026-12-07); monolithic guest (`CONFIG_MODULES=n`) still leaves module sysfs fingerprinting unexercised, Stage C `run_op_session` does not verify `/proc/<helper>/maps` or runtime-hash `/lab/rgb-helper`/`/lab/capture-worker`, `capture-worker` uses cgroup+`F_W` without Landlock, and upstream `ipu3.cpp:558-560` skips `completePhase()` on RAW-only `imguConfig.isNull()`. | Real-boot module fingerprint & attestation enforcement before G3q |

---

## 7. Automated Stack-Integrity Verification

[`scripts/research/1379-lab-discovery/verify_g1_stack.py`](../../../scripts/research/1379-lab-discovery/verify_g1_stack.py) and its unit test suite [`scripts/research/1379-lab-discovery/test_verify_g1_stack.py`](../../../scripts/research/1379-lab-discovery/test_verify_g1_stack.py) machine-enforce this review against the repository tree:

1. **Upstream pin and manifest digest parity:** Parses Section 2.1 (`g1-upstream-pins` and `g1-upstream-digests`) and asserts exact 40-hex SHAs for Linux `v7.3.5` (`988117cc...`), libcamera `v0.8.0` (`df8e348d...`), and `antoine79/surface-ir-camera` (`0126416f...`) plus all four pinned upstream file SHA-256 digests against the verifier's hardcoded expectations offline, cross-checking `build_discovery_guest.sh` and `.github/workflows/book2-lab.yml`.
2. **Full-tree stack SHA-256 lock:** Parses Section 2.2 (`g1-stack-digests`), dynamically discovers every file under `scripts/research/1379-lab-{boot,capture,discovery}/` (excluding only `verify_g1_stack.py`, `test_verify_g1_stack.py`, `__pycache__/`, `*.pyc`, and `target/`) plus `.github/workflows/book2-lab.yml` (`119` locked files total: `44` core line-audited + `75` supporting tree-locked), rejects duplicates, missing files, or unlisted files on disk, and verifies every file's live SHA-256 matches its recorded digest byte for byte. (`verify_g1_stack.py` and `test_verify_g1_stack.py` are the verification harness itself and are governed by signed PR review and CI `unittest discover`, not self-hashed.)
3. **CIO2 patch applicability and upstream byte checks:** Runs `lab_cio2.check_patches()` offline; when `IRLUME_LAB_LINUX` is set to pinned Linux `988117cc`, requires a clean Git checkout (`.git` present, `HEAD == 988117cc...`, empty `git status --porcelain`), verifies byte-for-byte SHA-256 digests of `ipu3-cio2.c`, `ipu3-cio2.h`, and `ov7251.c`, verifies `git apply --check` of `cio2-instrumentation.patch` on a temporary pristine copy without mutating `IRLUME_LAB_LINUX`, verifies `lab_cio2.check_pristine()`, and verifies `lab_cio2.materialize()` (applying `cio2-port.patch` + port-boundary proof + `cio2-instrumentation.patch`). When `--backport-ov7251` (or `IRLUME_LAB_BACKPORT_OV7251`) is provided, also verifies the local `surface-ir-camera` `kernel/backport/ov7251.c` bytes against its pinned SHA-256.
4. **Document integrity and anti-goal guard:** Rejects `U+2014` em-dashes, forbidden scratch paths, issue auto-close triggers, broken relative Markdown links or heading anchors, prohibited overclaims, or missing non-authorization / Rung 5 hard-blocker markers across all five checked documents: the G1 plan, this G1 review specification, the `2026-12-07` Pre-G3q plan, the `2026-12-07` passive-inventory and observer design specification, and the updated native backend design specification.
5. **Synthetic tamper tests:** `test_verify_g1_stack.py` verifies every failure mode on isolated temporary copies (single-byte file drift on both core and supporting files, deleted digest row, unlisted new file added under `1379-lab-discovery/guest/`, drifted upstream SHA pin or upstream file digest offline, non-git or dirty pinned-Linux checkout, backport file mismatch, tampered CIO2 instrumentation and port patches rejected by `lab_cio2.check_patches`, `git apply --check`, `lab_cio2.check_pristine`, and `lab_cio2.materialize`, em-dash injection, forbidden scratch path, auto-close wording, missing blocker markers, overclaim injection across the G1, Pre-G3q, and design docs including contrast-clause cases, and broken relative links/anchors).
