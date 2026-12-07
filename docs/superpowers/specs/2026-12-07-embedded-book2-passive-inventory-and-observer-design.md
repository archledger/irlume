# Book 2 Native Backend: Read-Only Passive Inventory Protocol, Real-Kernel Observer Seam, and Pre-G3q Optical Safety Brief

**Status:** Pre-G3q engineering specification (`Part of #1379.`, baseline `origin/main` `055eb69962463e135a4d326a16fb5e639b422063`, after owner approval of Rung 4 G1 on `2026-12-07`, which closes **Precondition #1 only**).

This specification **does not**:

- authorize Rung 5 (B12 / G3q), executing passive hardware inventory on any physical unit without separate approval and operator consent, device access, or opening any camera for capture or writes;
- satisfy G2 local slot qualification or produce G3q hardware, receiver, timing, or optical measurements;
- authorize product code changes (`crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`, PAM, `irlumed`), enrollment (G3a / G9), authentication (G3b / G10), PAD/recognition qualification (G7 / G8), or credential release (G11 / ADR-0003); or
- authorize contacting the reporter.

**Physical safety hardware status:** **No independent physical end-of-emission cutoff exists or is verified today, and no calibrated independent optical detector exists or is qualified today.** Software `strobe=0`, `STREAMOFF=0`, `Camera::stop()`, cached V4L2 readback, dark frames, and hold flags never establish a non-arming barrier or optical OFF. All offline lab results (`B01` to `B11`, `85` guest cases, `170` receipts, `15` Rung 3 TCG cases, `257+` Rust tests, `book2_lab_sim`, `book2_lab_imgu`, `model-optics`) prove offline software contracts only and never establish real Book 2 hardware behavior, optical state, G2 readiness, or product safety.

**Plan:** [2026-12-07-embedded-book2-passive-inventory-and-pre-g3q.md](../plans/2026-12-07-embedded-book2-passive-inventory-and-pre-g3q.md).
**Governing design documents:** [ADR-0041](../../architecture/adr/0041-admission-first-embedded-ir.md), [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md), [Lab Boundary Design](2026-11-28-embedded-book2-lab-boundary-design.md), [Native Backend Design](2026-11-28-embedded-book2-native-backend-design.md), [Rung 4 (G1) Review Specification](2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md).

---

## 1. Primary-Source Surface Book 2 (`Surface_Book_1832`) Hardware Architecture vs Genuine Unknowns

Every hardware claim below is traced to pinned Linux `v7.3.5` (`988117cc1bb17338c586a4e21ade88b5397eac33`) and public primary ACPI/driver sources. Public ACPI dumps from another Surface Book 2 unit are architectural leads for designing safe passive tooling and never replace an approved passive inventory of the exact target unit.

### 1.1 Discrete `INT3472` (`int3472-discrete`), Not `TPS68470` PMIC

- **Verified from public Surface Book 2 ACPI (`linux-surface/acpidumps@1d0a2ce742b450fe3f65287adbe174ddccabe228`, `surface_book_2/dsdt.dsl:15865-16719`) and Linux `988117cc` (`drivers/platform/x86/intel/int3472/{tps68470_board_data.c,discrete.c}`, `include/linux/platform_data/x86/int3472.h:84`):**
  - Surface Book 2 uses **three discrete `INT3472` ACPI platform devices** (`SKC0`, `SKC1`, `SKC2`, `_DDN = "INCL-CRDD"`, `CLDB.control_logic_type = 0x01` = `DISCRETE(CRD-D)`), bound by `intel_skl_int3472_discrete` (`int3472-discrete`).
  - Surface Book 2 does **not** use a `TPS68470` PMIC (`tps68470_board_data.c:472-533` covers Surface Go / Go 2 / Go 3 and other non-Book-2 boards; `surface_book_2/{dsdt,ssdt1..10}.dsl` defines zero I2C `INT3472` / `TPS68470` devices). (`ssdt5.dsl:2775` contains a disabled `INT3470` `SKC0` gated by `IMTP == 0x02`, unrelated to `INT3472`.)

### 1.2 Exact ACPI, I2C, CSI-2, GPIO, and Regulator Architecture (`dsdt.dsl:15915-16719`)

| Device | ACPI Node, HID, `_SUB` | I2C Bus and Addr | CSI-2 Port, Lanes, Clocks | Rotation and `_PLD` | Discrete `INT3472` (`_DEP`) and `\_SB.PCI0.GPI0` Pins | Regulators |
| --- | --- | --- | --- | --- | --- | --- |
| **OV5693** (front RGB) | `\_SB.PCI0.I2C2.CAMF` (`INT33BE`, `_UID="0"`, `_DDN="OV5693-CRDD"`, `_SUB="MSHW0140"`/`"MSHW0150"`) | `I2C2` @ `0x36` (400 kHz) | `link=1` (`ipu3-csi2 1`), 2 lanes, 19.2 MHz, `419.2 MHz` | `SSDB.degree=1` (180 deg), `_PLD.Panel="FRONT"`, `_PLD.Rotation=0` | `SKC1` (`_UID="1"`, `CLDB` id=1): `0x54` (`0x0c` `clk-enable`, active-high), `0x4d` (`0x00` `reset`, active-low), `0x16` (`0x0d` `privacy`, active-high -> `INT33BE_00::privacy_led`) | Requests `avdd`, `dovdd`, `dvdd` (`ov5693.c:127-131`); zero `INT3472` regulators -> `regulator-dummy` |
| **OV8865** (rear RGB) | `\_SB.PCI0.I2C3.CAMR` (`INT347A`, `_UID="0"`, `_DDN="OV8865-CRDD"`, `_SUB="MSHW0141"`/`"MSHW0151"`) | `I2C3` @ `0x10` (400 kHz) | `link=0` (`ipu3-csi2 0`), 4 lanes, 19.2 MHz, `360.0 MHz` | `SSDB.degree=1` (180 deg), `_PLD.Panel="BACK"`, `_PLD.Rotation=0` | `SKC0` (`_UID="0"`, `CLDB` id=0): `0x53` (`0x0c` `clk-enable`, active-high), `0x4e` (`0x00` `reset`, active-low), `0x11` (`0x0d` `privacy`, active-high -> `INT347A_00::privacy_led`) | Requests `dvdd`, `dovdd`, `avdd` (`ov8865.c:2977-2989`); zero `INT3472` regulators -> `regulator-dummy` |
| **DW9719** (rear VCM) | **No `INT3477` device.** 2nd `I2cSerialBusV2 (0x000C)` inside `CAMR._CRS` (`dsdt.dsl:16257-16260`) + `CAMR.SSDB.vcmtype=4` (`"dw9719"`) | `I2C3` @ `0x0c` (`i2c-INT347A:00-VCM`) | None (0 pads; ancillary link to `ov8865`) | N/A | No own `INT3472`; `ipu_bridge_instantiate_vcm()` (`ipu-bridge.c:714`) adds `DL_FLAG_PM_RUNTIME` device link to `i2c-INT347A:00` | Requests `vdd` (`dw9719.c:370`); zero `INT3472` regulators -> `regulator-dummy` |
| **OV7251** (front IR) | `\_SB.PCI0.I2C3.CAM3` (`INT347E`, `_UID="0"`, `_DDN="OV7251-CRDD"`, `_SUB="MSHW0142"`/`"MSHW0152"`) | `I2C3` @ `0x60` (400 kHz) | `link=2` (`ipu3-csi2 2`), 1 lane, 19.2 MHz, `319.2 MHz` | `SSDB.degree=0` (0 deg firmware bug; physically rotated 90 deg CW), `_PLD.Panel="FRONT"`, `_PLD.Rotation=0` | `SKC2` (`_UID="2"`, `CLDB` id=2): `0x55` (`0x0c` `clk-enable`, active-high), `0x82` (`0x00` `RESET` remapped to `con_id="enable"`, `GPIO_ACTIVE_HIGH` by `discrete.c:176-181`). Zero privacy LED (`0x0d`), zero strobe (`0x02`), zero power-enable (`0x0b`) | Requests `vdddo`, `vddd`, `vdda` (`ov7251.c:1665-1677`); zero `INT3472` regulators -> `regulator-dummy` |

**Key architectural findings:**

1. **`INT3477` does not exist on Surface Book 2:** `surface_book_2/{dsdt,ssdt1..10}.dsl` contains zero `INT3477` devices (`INT3477` is an OmniVision OV8858 sensor on unrelated boards per upstream Linux commit `dd57fbf8262c`). Book 2 instantiates `dw9719` from `CAMR._CRS` (`I2cSerialBusV2` index 1 @ `0x000C`), `CAMR._DSM` UUID `26257549-9271-4ca4-bb43-c4899d5a4881`, and `CAMR.SSDB.vcmtype = 4` via `cio2_notifier_bound()` (`ipu3-cio2.c:1373`) -> `ipu_bridge_instantiate_vcm()` (`ipu-bridge.c:681-773`). Because Linux I2C bus numbers are dynamic across boots/drivers, passive tooling resolves sensors by ACPI device name (`i2c-INT33BE:00`, `i2c-INT347A:00`, `i2c-INT347A:00-VCM`, `i2c-INT347E:00`), never hardcoded bus numbers.
2. **OV5693 (`CAMF`) vs OV7251 (`CAM3`) resource sharing:**
   - **Not shared:** Clocks (`0x54` vs `0x55`), reset/enable/privacy GPIOs (`0x4d`/`0x16` vs `0x82`), I2C controllers (`I2C2` vs `I2C3`; `CAM3` shares `I2C3` with rear `CAMR`/`dw9719`, not `CAMF`), and CSI-2 ports (`1` vs `2`).
   - **Shared in ACPI:** All three sensors reference `Name (_PR0, Package (0x01) { CAMP })` (`dsdt.dsl:15915-15938`). `PowerResource (CAMP)` checks `GGOV (0x02010010) == One` in `_STA`, while `_ON` and `_OFF` are ASL no-ops. Because `SKC0`/`SKC1`/`SKC2` expose zero regulator GPIOs (`0x0b`/`0x10`/`0x12`), all sensors bind `regulator-dummy`, meaning OS regulator calls cannot cut voltage to OV7251 or the IR emitter.
   - **Unknown:** Motherboard PCB power-distribution topology beneath `CAMP` (`0x02010010`) is not public; software must never assume OS regulator calls power-gate camera or IR emitter supply rails.

### 1.3 OV7251 STROBE Hardware Behavior and Upstream Driver Status (Verified `2026-12-07`)

- **Known driver and register behavior:**
  - The Book 2 IR emitter is driven from OV7251's `STROBE` output pin (`0x3005` bit 3 = `SC_REG5_STROBE_OE`); ACPI defines no separate LED, GPIO (`0x02`), or regulator for it.
  - Stock Linux `v7.3.5` (`988117cc`, `drivers/media/i2c/ov7251.c:243-624`) writes `0x3005=0x00` and `0x3b81=0xa5` across all three mode tables (STROBE pad disabled), contains the `link_freq_idx = i` bug at `:1524`, and omits `V4L2_CID_CAMERA_ORIENTATION`/`V4L2_CID_CAMERA_SENSOR_ROTATION` (`:1565-1626`).
  - Windows Book 2 driver `ov7251.sys` (`30.18305.6.5127`, `antoine79/surface-ir-camera@ad542084` `docs/windows-driver-notes.md` and `linux-surface/linux-surface#739`) writes `0x3005=0x08`, `0x3b81=0xaa` (alternate lit/dark frames), `0x3b96=0xc0`, `0x3b8b=0x00` in 30 fps Hello mode (`VTS=1724`), and updates `0x3b8c..0x3b8f` (`strobe_frame_span`) = `clamp(exposure, 52, 776)` (45.0% of 1724 lines).
  - Antoine Pichot's Linux-media series `[PATCH v3 0/9]` (`series=33862`, `2026-11-13`) exposes `V4L2_CID_FLASH_STROBE_OE` (`0x009c090e`, default `0`), clamps span to `min(clamp(exposure, 52, 776), ceil(VTS * 45 / 100))`, leaves idle writes cached without waking PM, and drops PM on `s_stream(0)` (`ov7251_set_power_off()` disables XCLK and drives `enable_gpio` `0x82` low).
  - **Upstream merge status:** Neither `torvalds/linux` (verified through `v7.4-rc6` `292ac9b693fa`) nor `linux-surface` (`dca0d0b97a9f`, `patches/7.3/0013-cameras.patch`, which only carries `V4L2_CID_GAIN -> V4L2_CID_ANALOGUE_GAIN`) has merged OV7251 strobe support. Robert Ijtsma's `ov7251-strobe-ncont` series (`series=35815`, `2026-12-06`) dropped its strobe patch in favor of Antoine's v3.
- **Genuinely unknown (must not be assumed):** Exact IR emitter LED vs VCSEL part number, driver IC BOM, drive current, thermal envelope, presence of any hardware watchdog/monostable cutoff IC between OV7251 `STROBE` and the emitter, PCB pull-up/pull-down polarity during power ramp or software standby (`0x0100=0x00` with `0x3005=0x08` if PM suspend is blocked), exact `0x3b96` bit-7 meaning, calibrated radiometric irradiance, and 15-inch Book 2 SKU DSDT/rotation.

---

## 2. Read-Only Passive Inventory Protocol (`passive_inventory.py`)

[`scripts/research/1379-lab-discovery/passive_inventory.py`](../../../scripts/research/1379-lab-discovery/passive_inventory.py) implements a pure Python standard-library passive collector for future, separately approved Precondition #2 execution on a target Surface Book 2.

### 2.1 Zero-Mutation and Zero-Wake Safety Contract

1. **File open invariant:** Every filesystem and device open uses `O_RDONLY | O_NONBLOCK | O_CLOEXEC` only. Zero `O_RDWR`, `O_WRONLY`, `O_CREAT`, or `O_TRUNC` opens exist anywhere in the collector.
2. **Strict read-only ioctl allowlist:** Only six kernel read-only query ioctls are permitted:
   - Media controller (`/dev/media*`): `MEDIA_IOC_DEVICE_INFO` (`0xc1007c00`), `MEDIA_IOC_G_TOPOLOGY` (`0xc0487c04`). `media_device_open()` (`drivers/media/mc/mc-device.c:45-48`) is a pure `return 0;` no-op with zero PM resume and zero hardware I/O.
   - Verified video nodes (`MEDIA_ENT_F_IO_V4L` = `0x00010001`, using `v4l2_fh_open`): `VIDIOC_QUERYCAP` (`0x80685600`).
   - Verified camera sensor subdevs (`MEDIA_ENT_F_CAM_SENSOR` = `0x00020001`, where `ov5693`, `ov8865`, and `ov7251` implement no `internal_ops->open` handler in `988117cc`): `VIDIOC_QUERYCTRL` (`0xc0445624`), `VIDIOC_QUERY_EXT_CTRL` (`0xc0e85667`), and `VIDIOC_G_CTRL` (`0xc008561b`).
   - **Strictly forbidden ioctls:** `MEDIA_IOC_SETUP_LINK`, `VIDIOC_S_FMT`, `VIDIOC_TRY_FMT`, `VIDIOC_S_CTRL`, `VIDIOC_S_EXT_CTRLS`, `VIDIOC_SUBDEV_S_FMT`, `VIDIOC_REQBUFS`, `VIDIOC_QBUF`, `VIDIOC_DQBUF`, `VIDIOC_STREAMON`, `VIDIOC_STREAMOFF`.
3. **CRITICAL `dw9719` PM-resume hazard exclusion (`drivers/media/i2c/dw9719.c:309-324`, `ipu-bridge.c:714`):** `dw9719_open()` calls `pm_runtime_resume_and_get(sd->dev)` even on `O_RDONLY`, which powers on both `dw9719` and its `DL_FLAG_PM_RUNTIME` supplier `i2c-INT347A:00` (`ov8865`) and writes focus I2C commands. Therefore `passive_inventory.py` **never opens any `MEDIA_ENT_F_LENS` (`0x00020003`) subdevice node** (nor any non-sensor subdev such as flash/CSI-2/ImgU subdevs). `dw9719` is observed exclusively via read-only `MEDIA_IOC_G_TOPOLOGY` and sysfs.
4. **Zero `libcamera` loading or frame capture:** `passive_inventory.py` never imports, `dlopen`s, or executes `libcamera` or `CameraManager`, and never maps or reads pixel buffers.

### 2.2 Collected Inventory Sections and Exact Read-Only Paths

| Section | Exact Read-Only Paths / Ioctls | Purpose |
| --- | --- | --- |
| **DMI (allowlist only)** | `/sys/class/dmi/id/{sys_vendor,product_name,product_sku,product_version,product_family,board_vendor,board_name,board_version,bios_vendor,bios_version,bios_date,bios_release,ec_firmware_release}` | Exact board SKU (`Surface_Book_1832`) and firmware revision. Hard-denies `product_serial`, `product_uuid`, `board_serial`, `chassis_serial`, `board_asset_tag`, `chassis_asset_tag`. |
| **Kernel posture** | `/proc/sys/kernel/osrelease`, `/proc/version`, `/proc/sys/kernel/tainted`, `/sys/kernel/security/lockdown`, `/sys/module/module/parameters/sig_enforce`, `/sys/kernel/notes` (ELF `NT_GNU_BUILD_ID`) | Exact kernel identity, taint bitmask, lockdown mode, and signature enforcement. |
| **Loaded modules** | `/sys/module/<mod>/{srcversion,taint,version,initstate,refcnt,coresize,notes/.note.gnu.build-id,parameters/*}` for `ipu3_cio2`, `ipu3_imgu`, `ipu_bridge`, `intel_skl_int3472_discrete`, `intel_skl_int3472_tps68470`, `intel_skl_int3472_common`, `ov5693`, `ov8865`, `ov7251`, `dw9719`, `videodev`, `mc` | Loaded module fingerprint (ADR-0041 Section 7); parses binary ELF `SHT_NOTE` (`NT_GNU_BUILD_ID`), records `EACCES` on restricted parameters without failing, never reads `/sys/module/<mod>/sections/*` or nonexistent `signer`/`vermagic`. |
| **ACPI, I2C, `INT3472`, regulators, LEDs, TPM** | `/sys/bus/acpi/devices/{INT33BE:*,INT347A:*,INT347E:*,INT3472:*,MSFT0101:*}`, `/sys/bus/i2c/devices/i2c-*` (`name`, `modalias`, `physical_location/*`, `power/{runtime_status,autosuspend_delay_ms}`, `driver`/`supplier:*`/`consumer:*` link basenames), `/sys/bus/platform/drivers/int3472-discrete`, `/sys/bus/i2c/drivers/int3472-tps68470`, `/sys/class/regulator/regulator.*`, `/sys/class/leds/*privacy_led`, `/sys/class/tpm/tpm*` | Confirms discrete `INT3472` vs `TPS68470`, ACPI `_PLD`, `regulator-dummy` vs real regulators, `DL_FLAG_PM_RUNTIME` device links, privacy LEDs, and read-only TPM presence (`tpm_version_major`). |
| **Media topology** | `/sys/bus/media/devices/media*` + `/dev/media*` (`O_RDONLY`): `MEDIA_IOC_DEVICE_INFO`, `MEDIA_IOC_G_TOPOLOGY` (count+fill retry loop) | Complete graph entities, interfaces (`devnode.major`/`minor`), pads, and links classified by `(flags & 0xf0000000)`: `DATA_LINK = 0x0`, `INTERFACE_LINK = 0x10000000`, `ANCILLARY_LINK = 0x20000000` (resolving primary/ancillary **entity IDs**, e.g. `0x20000003` for `dw9719`, never `0x4` which is `MEDIA_LNK_FL_DYNAMIC`). |
| **Sensor/video query** | Verified `MEDIA_ENT_F_CAM_SENSOR` subdevs (`VIDIOC_QUERY_EXT_CTRL`/`VIDIOC_QUERYCTRL`/`VIDIOC_G_CTRL` for `V4L2_CID_FLASH_STROBE_OE`, `V4L2_CID_GAIN`, `V4L2_CID_ANALOGUE_GAIN`, `V4L2_CID_EXPOSURE`, `V4L2_CID_VBLANK`, `V4L2_CID_CAMERA_ORIENTATION`, `V4L2_CID_CAMERA_SENSOR_ROTATION`) and `MEDIA_ENT_F_IO_V4L` video nodes (`VIDIOC_QUERYCAP`) | Confirms backport vs mainline gain/strobe/rotation controls and cached control metadata without mutating or waking `dw9719`. |
| **libcamera IPA posture (pure-file ELF)** | Read-only inspection of `libcamera.so*`, `ipa_ipu3.so`, `ipa_ipu3.so.sign`, `ipu3_ipa_proxy`, IPU3 IPA config/tuning files (`LIBCAMERA_IPU3_TUNING_FILE`, `<config_path>/ipu3/`, `etc/libcamera/ipa/ipu3`, `usr/share/libcamera/ipa/ipu3`), `configuration.yaml` (`XDG_CONFIG_HOME`, `/etc/libcamera`, `/usr/share/libcamera`), and `LIBCAMERA_*` env keys | Parses ELF `.dynsym` (with `.rodata` 294-byte DER SPKI prefix fallback) for `_ZN9libcamera10IPAManager14publicKeyData_E`, parses `ipaModuleInfo` (`264`-byte `v0.8.0+` or `520`-byte `<= v0.7`) from `ipa_ipu3.so`, verifies raw 256-byte PKCS#1 v1.5 RSA-SHA256 `ipa_ipu3.so.sign` in pure Python stdlib, honors `version: 1` `configuration.ipa.{force_isolation,module_paths,proxy_paths,config_paths}` and `LIBCAMERA_IPA_{FORCE_ISOLATION,MODULE_PATH,PROXY_PATH,CONFIG_PATH}` + `LIBCAMERA_IPU3_TUNING_FILE` overrides (inspecting effective `ipa_ipu3.so`, executable `ipu3_ipa_proxy`, and IPU3 IPA config/tuning files, failing closed on unreadable or ambiguous configs), and derives exact isolation posture `isolated = (!have_pubkey) or force_isolation or (!sig_valid)`. |

### 2.3 Share-Safety Redaction and Refusal Rules

Before outputting deterministic JSON (`sort_keys=True`), `passive_inventory.py` executes `validate_share_safe()` which inspects both dictionary keys and string values and refuses to emit any payload containing:

- forbidden DMI/PII keys (`product_serial`, `product_uuid`, `board_serial`, `chassis_serial`, `board_asset_tag`, `chassis_asset_tag`, `serial`, `uuid`, `hostname`, `username`, `pixel`, `frame_bytes`);
- raw `media_device_info.serial` (dropped at parse time and replaced with a boolean `serial_present` only);
- raw user home directory paths (`/(home|Users)/...` or `$HOME`) at any JSON key or string value globally, or `$USER`/`socket.gethostname()` matches (minimum length 2) anywhere outside fixed schema/contract constants (`schema`, `read_only_contract.*`, `dmi.allowlist`, `dmi.excluded_pii_fields`) and fixed kernel hardware-identifier leaf fields (e.g. `media_v4l2.*.driver`/`model`/`name`/`card`, `acpi_i2c_power.*.hid`/`cid`/`modalias`, `modules.*.initstate`; never exempting `parameters.*`, `error`/`*_error`, or free-form consumer/path strings), exempting only exact single-token matches against known upstream kernel-release tokens (`linux`, `arch`, `surface`, `lts`, `generic`, `ubuntu`, `fedora`, `zen`, `hardened`) inside `kernel.osrelease` / `kernel.version`'s release prefix and `x86_64-linux-gnu` inside `libcamera.*` paths so common Book 2 hostnames or usernames (`surface`, `book2`, `linux`) do not self-refuse while real leaks (including compound hostnames like `my-linux-box` in `osrelease`, 2-character hostnames, or dynamic keys) are rejected without echoing the offending key;
- RFC 4122 UUID patterns anywhere in string values or dictionary keys (using non-hex boundary matching so underscore-adjacent UUIDs are also rejected; `passive_inventory.py` never collects raw `_DSM` GUIDs or DMI UUID fields).

---

## 3. Real-Kernel Observer and Tracefs Seam Specification (`R-03` through `R-09`)

All kernel citations below are verified directly against pinned Linux `v7.3.5` (`988117cc1bb17338c586a4e21ade88b5397eac33`) and `libcamera v0.8.0` (`df8e348d64b4932a0676256ed24f0da3ee9438bc`).

### 3.1 Sim-Free, Fault-Free Real-Kernel `ipu3-cio2` Seam (`R-03`, `R-04`, `R-05`)

1. **Remove `book2_lab_sim` coupling and Hunk 18 (`R-03`):**
   - Real-kernel G3q `ipu3-cio2` instrumentation must drop `#include "book2_lab_log.h"`, `cio2-port.patch`, and all `book2_lab_record*` / `book2_lab_media_ops` references (`book2_lab_log.c:209-232` injects `-EIO` and calls `book2_lab_sim_link_changed()`, which casts `container_of(sd, struct sim_sensor, sd)` and corrupts memory on real sensor drivers).
   - Replace Hunk 18 with a fault-free `cio2_real_media_ops.link_notify`: return `0` immediately on `MEDIA_DEV_NOTIFY_PRE_LINK_CH`, and on `MEDIA_DEV_NOTIFY_POST_LINK_CH` emit `trace_book2_cio2_link(dev, src_entity, src_pad, dst_entity, dst_pad, link->flags, requested_flags)` and unconditionally return `0`.
2. **Close early PM-resume and suspend/resume gaps (`R-05`):**
   - In `cio2_vb2_start_streaming()` (`ipu3-cio2.c:992-1035`), when `pm_runtime_resume_and_get(dev) < 0` (`:1002-1006`), emit `BIT(13)` (`pm-resume-error`) and `terminal(q->lab_gen, q->lab_bitmap, r)` before returning `r`, eliminating silent `lab_gen` bumps.
   - In `cio2_suspend()` (`:1893-1925`, calling `cio2_hw_exit()` at `:1911`) and `cio2_resume()` failure (`:1952`), pass an explicit exit reason (`CIO2_EXIT_STOP`, `CIO2_EXIT_START_FAIL`, `CIO2_EXIT_SUSPEND`, `CIO2_EXIT_RESUME_FAIL`), set `BIT(14)` (suspend) or `BIT(15)` (resume-fail), and emit a `suspend-terminal` / `resume-fail-terminal` tracepoint while keeping host system suspend inhibited during G3q trials.
   - Retain `v4l2-subdev.c:487-495` accuracy: `call_s_stream(sd, 0)` overwrites negative returns to `0`, so CIO2's `BIT(0)` remains `sensor-stop returned`; positive sensor standby comes from `book2_ov7251`.
3. **Non-mutating CIO2 status register snapshots (`R-04`):**
   - Capture all **7 candidate read-only status registers** defined in `ipu3-cio2.h` (`988117cc`) while the PCI function is runtime-active (never in D0I3/suspended):
     1. `CIO2_REG_CSIRX_STATUS` (`q->csi_rx_base + 0x018`, `ipu3-cio2.h:69`)
     2. `CIO2_REG_CSIRX_STATUS_DLANE_HS` (`q->csi_rx_base + 0x01c`, mask `0xff`, `ipu3-cio2.h:70-71`; W1C register, non-clearing `readl`)
     3. `CIO2_REG_CSIRX_STATUS_DLANE_LP` (`q->csi_rx_base + 0x020`, mask `0xffffff`, `ipu3-cio2.h:72-73`; W1C register, non-clearing `readl`)
     4. `CIO2_REG_MIPIBE_STATUS` (`q->csi_rx_base + 0x104`, `ipu3-cio2.h:81`)
     5. `CIO2_REG_MIPIBE_PKT_STALL_STATUS` (`q->csi_rx_base + 0x16c`, `ipu3-cio2.h:93`)
     6. `CIO2_REG_SENSOR_ACTIVE` (`cio2->base + 0x1410`, `ipu3-cio2.h:141`)
     7. `CIO2_REG_PBM_FOPN_ABORT` (`cio2->base + 0x1474`, `ipu3-cio2.h:197-201`, carrying `CIO2_PBM_FOPN_FRAMEOPEN(n)` = `0x8 << 8U * n`), paired with `CIO2_REG_PXM_FRF_CFG(0..3)` (`cio2->base + 0x1720 + 0x30 * n`, `ipu3-cio2.h:278-290`).
   - Emit `trace_book2_cio2_status_snap(port, lab_gen, snap_phase, ...)` at three runtime-active points: `ACTIVE_PRE_STOP` (in `cio2_vb2_stop_streaming` before `s_stream(0)`, `:1043`), `EXIT_POST_DISABLE` (in `cio2_hw_exit` right after the 4 `writel(0)` calls and `cio2_lab_receiver_off()` readback, `:532-535`), and `EXIT_POST_ABORT` (at the end of `cio2_hw_exit` after `CIO2_CDMAC0_DMA_HALTED` poll and 4-port abort loop, `:539-550`). Bit polarity remains empirically measured in G3q before any G2 hardware-idle claim.

### 3.2 Real-Kernel `ipu3-imgu` Stop, Halt, Firmware, and Rollback Seam (`R-06`)

Line-verified against `drivers/staging/media/ipu3/{ipu3.c,ipu3-v4l2.c,ipu3-css.c,ipu3-css-fw.c,ipu3-mmu.c}` (`988117cc`). (Note: there is no `ipu3_s_stream()` symbol in `988117cc`; streaming splits across `imgu_subdev_s_stream()` at `ipu3-v4l2.c:54-121` and `imgu_s_stream()` at `ipu3.c:376-442`.)

**Upstream `988117cc` defects that real-kernel instrumentation must expose (without altering upstream behavior):**

1. **Swallowed `imgu_s_stream(true)` error (`ipu3-v4l2.c:514-520`):** `r = imgu_s_stream(imgu, true); if (!r) imgu->streaming = true; mutex_unlock(...); return 0;` discards non-zero `r` and returns `0` to vb2 while leaving `imgu->streaming == false`. Later `imgu_vb2_stop_streaming()` (`:555`) skips both `imgu_s_stream(false)` and `subdev s_stream(0)`, stranding `imgu_sd->active == true` and grabbed controls.
2. **Incomplete multi-pipe start rollback (`ipu3-v4l2.c:505-527`, `ipu3-v4l2.c:72,111-116`):** If a second enabled pipe fails `s_stream(1)`, `fail_stop_pipeline:` does not unwind pipe 0; if `imgu_css_fmt_set()` fails inside `imgu_subdev_s_stream()`, `v4l2_ctrl_grab()` at `:72` is never un-grabbed.
3. **Asymmetric start-failure rollback (`ipu3.c:433-441`):** `fail_dummybufs:` calls `imgu_css_stop_streaming()` and `pm_runtime_put()` without `qbuf_barrier`, `synchronize_irq()`, or `imgu_powerdown()`.
4. **Unpolled SP1 halt gap (`ipu3-css.c:608-626`):** `imgu_css_hw_stop()` terminates and polls SP0 (`IMGU_REG_SP_CTRL(0) & IMGU_CTRL_IDLE`, SP0 `sw_state == IMGU_ABI_SP_SWSTATE_TERMINATED`) and polls `IMGU_REG_ISP_CTRL & IMGU_CTRL_IDLE`, but never terminates or polls **SP1** (`IMGU_REG_SP_CTRL(1)` / `fw_sp[1]` `sw_state`).
5. **Broken suspend drain predicate (`ipu3-css.c:1406-1415`, `ipu3.c:760-786`):** `imgu_css_queue_empty()` initializes `bool ret = false; ret &= ...;`, so it always returns `false`, guaranteeing `imgu_suspend()` hits its 1000 ms timeout (`ipu3.c:776-778`).
6. **Non-fatal firmware warnings/asserts (`ipu3-css.c:2073-2084`):** `IMGU_ABI_EVTTYPE_FW_WARNING` and `IMGU_ABI_EVTTYPE_FW_ASSERT` log only and continue streaming.

**Exact zero-behavior-change `ipu3-imgu` tracepoint seam:**

- Append `u32 lab_gen; u32 lab_bitmap;` to `struct imgu_device` (`ipu3.h:117`); bump `lab_gen++` and clear `lab_bitmap = 0` at `imgu_s_stream(imgu, true)` entry (`ipu3.c:395`).
- Emit `trace_book2_imgu_stage(dev, lab_gen, stage, err, lab_bitmap)` across:
  - `BIT(0)` `s_stream_start_ok` / `BIT(1)` `s_stream_start_fail` (emitted inside `imgu_s_stream(true)` before returning `r`, so `ipu3-v4l2.c:514-520` cannot hide start failure),
  - `BIT(2)` `stop_stream_enter` (`imgu_s_stream(false)` after `qbuf_barrier = 1`, `ipu3.c:385`),
  - `BIT(3)`/`BIT(4)` `sp0_idle_{ok,timeout}` (`ipu3-css.c:617-619`),
  - `BIT(5)`/`BIT(6)` `sp0_{terminated_ok,not_terminated}` (`:620-622`),
  - `BIT(7)`/`BIT(8)` `isp_idle_{ok,timeout}` (`:623-625`),
  - `BIT(9)`/`BIT(10)` `hw_cleanup_idle_{ok,timeout}` (`:639-641`) + `BIT(11)` `force_reset_done` (`:647`),
  - `BIT(12)` `irq_synced` (`ipu3.c:387`),
  - `BIT(13)`/`BIT(14)` `mmu_halt_{ok,timeout}` (`ipu3-mmu.c:107-112`, `REG_GP_HALT` `0x45dc` / `REG_GP_HALTED` `0x45e0`),
  - `BIT(15)`/`BIT(16)` `powerdown_{ok,timeout}` (`ipu3-css.c:291-312`: `IMGU_REG_CIO_GATE_BURST_STATE`, `IMGU_REG_STATE` `IDLE_STS` and `HALT_STS`, `IMGU_REG_GP_BUSY = 0`),
  - `BIT(17)` `subdev_stop_done` (`ipu3-v4l2.c:575-580`), `BIT(18)` `vb2_node_buffers_returned` (`:585`), `BIT(19)` `suspend_stop` (`ipu3.c:765-783`).
- Emit read-only `trace_book2_imgu_hw_stop(...)` at the end of `imgu_css_hw_stop()` **before** `imgu_css_hw_cleanup()` asserts `IMGU_PM_CTRL_FORCE_RESET`, capturing `IMGU_REG_SP_CTRL(0)`, SP0 `sw_state`, **`IMGU_REG_SP_CTRL(1)` and SP1 `sw_state`**, `IMGU_REG_ISP_CTRL`, `IMGU_REG_STATE`, and `IMGU_REG_PM_CTRL`, plus a post-powerdown read of `IMGU_REG_CIO_GATE_BURST_STATE`, `IMGU_REG_STATE`, and MMU `REG_GP_HALTED`.
- Trace all 5 `VB2_BUF_STATE_ERROR` completion sites (`ipu3-v4l2.c:363-366`, `ipu3.c:267-273`, `ipu3.c:323-341`, `ipu3.c:564-568`, `ipu3-v4l2.c:585`), `FW_WARNING`/`FW_ASSERT`, node open/release/format/link events, and a mandatory `terminal` event on `imgu_s_stream(false)`, `imgu_s_stream(true)` failure, and `imgu_suspend()`.

### 3.3 Real-Kernel `ov7251` Seam (`R-08`)

Instrument `ov7251.c` with zero behavior change via four tracepoints:

1. `book2_ov7251:ov7251_s_stream` (`ov7251.c:1336-1387` / backport `:1371-1428`): logs `enable`, raw `0x0100` write result, and actual return code **before** `v4l2-subdev.c:487-495` overwrites negative stop errors with `0`.
2. `book2_ov7251:ov7251_pm` (`ov7251_set_power_on/off`, `:905-958`, `1000 ms` autosuspend `:1747-1749`): records XCLK and `enable_gpio` transitions.
3. `book2_ov7251:ov7251_ctrl` (`ov7251_s_ctrl`, `:1026-1078`): records `ctrl_id`, `val`, and whether `pm_runtime_get_if_in_use()` returned `0` (idle cache-only silent success) or live hardware write.
4. `book2_ov7251:ov7251_reg_write` (`ov7251_write_reg`, `ov7251_write_seq_regs`, `:737-778`): records register address, expected byte count, and raw `i2c_master_send()` return value so silent short writes (`0 <= ret < expected`, where upstream `if (ret < 0)` returns `0`) are positively detected.

### 3.4 Dedicated Linux Tracefs Observer Architecture (`R-07`)

Verified against `Documentation/trace/ftrace.rst:742-822,1236-1366,3656-3740`, `kernel/trace/trace.c:520-536,1076-1088,3991-4161,6317-6415,7501-7569,8690-9072`, `kernel/trace/ring_buffer.c:2953-2956,5470-5540`, `fs/tracefs/inode.c:26`, and `include/trace/stages/stage6_event_callback.h:34-41`:

- **Dedicated instance:** `/sys/kernel/tracing/instances/book2_lab` (`mkdir` creates an isolated `struct trace_array`).
- **Per-instance settings (verified strictly per-instance in `trace.c:3991-4150`):**
  1. `current_tracer`: `nop` (events only).
  2. `trace_clock`: `mono` (`ktime_get_mono_fast_ns`, `trace.c:1082`) matching V4L2 `V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC` and userspace `CLOCK_MONOTONIC`.
  3. `trace_options`: write `nomarkers` (causes `-EINVAL` on `instances/book2_lab/trace_marker` and `trace_marker_raw`, `trace.c:6328-6329,6408-6409`), verify `nocopy_trace_marker` (blocks global `trace_marker` fan-out, `:521-523,6348-6354`), and write `nooverwrite` (clears `RB_FL_OVERWRITE` so buffer-full drops increment `dropped events`, `ring_buffer.c:2953-2956`).
  4. `buffer_size_kb`: `1024` (1 MiB/CPU = 4 MiB total on 4-thread i5-7300U; holds >10,000 events/CPU).
- **Linux `7.3.5` `TRACE_EVENT` implementation rules:** Use 1-argument `__assign_str(field)` (`stage6_event_callback.h:34-41`). Embed a monotonic per-subsystem `u64 seq` (`atomic64_inc_return`) and exact `s32 tgid` computed in `TP_fast_assign` via `(!in_task() || (current->flags & PF_KTHREAD)) ? -1 : task_tgid_nr(current)` so IRQ and task events carry exact TGID without `record-tgid` cache eviction.
- **Exact per-CPU zero-drop verification (`per_cpu/cpuN/stats`, `trace.c:7501-7562`):**
  - Exact kernel fields: `entries`, `overrun`, `commit overrun`, `bytes`, `oldest event ts`, `now ts`, `dropped events`, `read events`.
  - Pre-attempt: clear `trace`, assert `overrun == 0 && commit overrun == 0 && dropped events == 0 && entries == 0` across all CPUs, enable only `events/book2_{cio2,imgu,ov7251}/enable = 1`, set `tracing_on = 1`, verify readback `== 1`.
  - Post-attempt: set `tracing_on = 0`, drain `per_cpu/cpuN/trace_pipe_raw` (or `trace_pipe` with `O_NONBLOCK`) under a strict byte/record cap until `EAGAIN` and `entries == 0` on every CPU, then require across every CPU: `overrun == 0`, `commit overrun == 0`, `dropped events == 0`, `entries == 0`, `sum(read events) == parsed_event_count`, and contiguous per-subsystem `seq` with zero gaps. Any violation holds fail-closed (`observer-drop`).
- **Defense-in-depth worker isolation:** Tracefs root is `0700` `root:root` (`fs/tracefs/inode.c:26`), workers run unprivileged under Landlock + seccomp with zero tracefs path grants, and `nomarkers` + `nocopy_trace_marker` reject `trace_marker` writes with `-EINVAL` even for root.
- **Distinguishing producer silence (`observer-silent`) from healthy idle:** `overrun == 0` alone never proves tracepoints fired. Require (a) loaded module fingerprint + `events/book2_*/enable == 1` + `tracing_on == 1` pre-start readback, and (b) mandatory correlation of `open`/`release` and a `terminal` stage-bitmap event with monotonically incremented `lab_gen` for every attempted stream; missing `terminal` or `parsed_event_count == 0` holds fail-closed (`observer-silent`).

### 3.5 `MEDIA_LNK_FL_ANCILLARY_LINK` (`dw9719`) Contract Mechanics (`R-09`)

- **Exact kernel UAPI constants (`include/uapi/linux/media.h:50,86,219-226`):**
  - `MEDIA_LNK_FL_LINK_TYPE = (0xf << 28) = 0xf0000000`
  - `MEDIA_LNK_FL_DATA_LINK = (0U << 28) = 0x00000000`
  - `MEDIA_LNK_FL_INTERFACE_LINK = (1U << 28) = 0x10000000`
  - `MEDIA_LNK_FL_ANCILLARY_LINK = (2U << 28) = 0x20000000` (not `0x4`, which is `MEDIA_LNK_FL_DYNAMIC`!)
  - `MEDIA_ENT_F_LENS = 0x00020003` (`dw9719.c:383,387`, 0 pads).
- **Exact `struct media_v2_link` fields (`mc-entity.c:1640-1660`, `mc-device.c:341-366`):** `source_id` is the **primary entity ID** (e.g. `ov8865`), `sink_id` is the **ancillary entity ID** (e.g. `dw9719`), and `flags = MEDIA_LNK_FL_IMMUTABLE | MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_ANCILLARY_LINK = 0x20000003`.
- **Canonical 5-token lab contract record:** `ancillary <role> <primary-entity> <ancillary-entity> <0xflags>` (for example, `ancillary cio2 ov8865_3-0010 dw9719_6-000c 0x20000003`), matching `graph_records()` in both `lab_contract.cpp` and `topology.rs`.
- **libcamera `v0.8.0` (`df8e348d`) interaction:** `MediaDevice::populateLinks()` (`media_device.cpp:764-776`) attaches the ancillary entity to its primary sensor; `CameraSensorLegacy::discoverAncillaryDevices()` (`camera_sensor_legacy.cpp:669-694`) invokes `CameraLens::init()` (`camera_lens.cpp:56-77`), which opens the lens subdev `O_RDWR`. Because `book2-lab.patch` probes only `lab.frontPort()`, a `dw9719` linked to rear `ov8865` is never opened by `rgb-helper`; if a unit ever exposed an ancillary lens on the front sensor, `lab_guard` would refuse the ungranted open fail-closed.

---

## 4. Optical Safety Standards, Sealed-Chassis Cutoff Feasibility, and Rollback Witness Brief (`R-01`, `R-02`, `R-11`)

### 4.1 IEC 62471 / EN 62471 NIR Photobiological Bounds (`R-01`, `R-02`)

Verified directly from ams-OSRAM Application Note **AN090** (*Eye safety of IREDs used in lamp applications*, 2018-10-26), Vishay Semiconductors Document **81935** (Rev. 2.1, 2021-11-15), Texas Instruments **SNVA779** (Aug 2017), and Microsoft Learn (*Windows Hello face authentication*):

1. **Incoherent IRED vs coherent VCSEL standard boundary:** Incoherent IR LEDs (IREDs) fall under **IEC 62471:2006 / EN 62471**, whereas coherent lasers/VCSELs fall under **IEC 60825-1** (AN090 pp. 2-3; Vishay 81935 pp. 1-2). Because the Surface Book 2 emitter part number is unverified, even IRED vs VCSEL classification remains unverified until authorized documentation and calibrated inspection settle it.
2. **Corneal and lens IR radiation hazard (`E_IR`, 780-3000 nm; corneal burn / cataractogenesis):**
   - `t <= 1000 s`: `E_IR <= 18000 * t^(-0.75)` W/m^2 (AN090 Eq. 1, p. 4).
   - `t > 1000 s`: `E_IR <= 100` W/m^2 (`10` mW/cm^2) at normal ambient (AN090 Eq. 2, p. 4). At IEC 62471's standard `d = 200 mm` distance, `100` W/m^2 corresponds to radiant intensity `I_e = 4` W/sr (`E_e = I_e / d^2`, Vishay 81935 p. 6); halving distance to `100 mm` quadruples irradiance.
3. **Retinal thermal hazard with weak visual stimulus (`L_R`, `L_IR`, 780-1400 nm):**
   - NIR provides weak visual stimulus (`L_v < 10` cd/m^2), so neither the `0.25 s` blink reflex nor pupil constriction protects the eye; IEC 62471 mandates assuming a full **7 mm pupil** (AN090 p. 6).
   - Burn hazard weight (`700-1050 nm`): `R(lambda) = 10^((700 - lambda)/500)` -> **`R(850 nm) ~= 0.50`** vs **`R(940 nm) ~= 0.33`** (AN090 Eq. 7, Table 2, Example 3). Corneal `E_IR` weighting is flat across `780-3000 nm`.
   - Short-pulse (`10 us <= t <= 10 s`): `L_R <= 50000 / (alpha * t^0.25)` W/(m^2*sr); long-exposure (`t > 10 s`): `L_IR <= 6000 / alpha` W/(m^2*sr) (`alpha = Z / d` clamped to `[0.0017..0.011, 0.1]` rad; for small emitters `alpha <= 0.011 rad`, `EL = 545.5` kW/(m^2*sr), AN090 Eqs. 8-9, pp. 6-11).
4. **Risk Group limits at `d = 200 mm` (AN090 p. 10):**
   - **Exempt (RG0):** `E_IR <= 100` W/m^2 (`t = 1000 s`), `L_IR <= 6000/alpha` (`1000 s`), `L_R <= 28000/alpha` (`10 s`).
   - **RG1 (low risk):** `E_IR <= 570` W/m^2 (`t = 100 s`), `L_IR <= 6000/alpha` (`100 s`), `L_R <= 28000/alpha` (`10 s`).
   - **RG2 (moderate risk):** `E_IR <= 3200` W/m^2 (`t = 10 s`), `L_IR <= 6000/alpha` (`10 s`), `L_R <= 71000/alpha` (`0.25 s`).
   - **RG3 (high risk):** Exceeds any RG2 limit.
5. **Pulsed duty-cycle averaging and stuck-ON fault escalation:** Repetitively pulsed emitters must satisfy **both** single-pulse and `0.25 s` rolling-average limits (`E_e,avg = E_e,pulse * D`, AN090 p. 9). Dedicated flash driver ICs (e.g. TI LM364x / LM3601x, SNVA779 Sections 2.5 and 3.1) implement hardware flash timeout timers (`10 ms` to `1.6 s`) and `150 C` thermal shutdown that override a stuck `STROBE` pin. If an unverified driver IC lacks a hardware timeout and software stalls with `STROBE` asserted (`D -> 1.0`), average irradiance increases by `1/D` (`10x-50x`), risking Exempt/RG1 exceedance at close distance and bezel/emitter thermal damage.
6. **Non-certification boundary:** Per AN090 (p. 3) and Vishay 81935 (pp. 1-2), photobiological classification applies strictly to the measured end-product. These bounds inform G3q safety limits only and are **not** a safety certification of Surface Book 2.

### 4.2 Sealed-Chassis Cutoff and Non-Arming Barrier Feasibility (`Preconditions #4 and #5`)

- **Verified sealed-chassis constraints (`iFixit Guide 100364`, repairability `1/10`; Microsoft Support force-shutdown docs):**
  - The 13.5-inch `Surface_Book_1832` clipboard uses a fused adhesive-bonded display and houses an internal `~18 Wh` Li-ion battery (separate from the keyboard base's `~51 Wh` battery). **Unplugging AC power or detaching the keyboard base does not cut power to the clipboard motherboard or camera/IR rails.**
  - Holding the physical power button for **~20 seconds** triggers a Surface EC/SAM hardware force shutdown independent of a hung OS, but it is EC-mediated and far too slow for sub-second optical cutoffs. Surface Book 2 has no hardware electrical camera kill switch.
  - **NIR-opaque material trap:** Visually black acrylics/plastics (e.g. Plexiglas 3143, MidOpt AC800, >= 90% transmission across `815-1100 nm`) and many dyed fabrics transmit NIR heavily and must never be used as barriers. True NIR-opaque containment requires solid metal (black anodized aluminum baffle housing + `0.002"` solid matte-black aluminum foil such as Thorlabs `BKF12`) verified for zero external leakage above dark noise floor with a calibrated NIR detector.
- **Hard Sealed-Chassis Feasibility Finding (must be resolved before any G3q proposal):**
  - An external series relay/MOSFET on the emitter supply or `STROBE` trace is **physically infeasible on a sealed `Surface_Book_1832`** without destructive display separation and board rework.
  - **Strict electrical barrier (#4) and independent cutoff (#5) requirement:** Satisfying Preconditions #4 and #5 requires either (a) authorized OEM documentation + calibrated bench proof of an independent hardware disable (for #4) and an on-board driver IC hardware safety timeout (for #5), or (b) a dedicated disassembled/reworked bench unit wired with an external series electrical cutoff.
  - **No Precondition #7 waiver of Precondition #5:** Verified zero-leakage metallic optical containment + continuous calibrated NIR detector alarm + attended manual ~20 s EC force-off eliminates external human optical exposure, but it does **not** provide an independent physical end-of-emission cutoff and leaves residual thermal-damage risk to the glued emitter if software stalls without a hardware driver timeout. Under the standing governing rules (`ADR-0041` / `ADR-0042` / `2026-11-28-embedded-book2-native-backend-design.md`: without an independent physical end-of-emission cutoff, do not arm), Precondition #5 cannot be waived under Precondition #7; changing or replacing Precondition #5 for a sealed unit would require a separate governing ADR and explicit owner policy revision first.

### 4.3 Calibrated Dual-Instrument NIR Detector Protocol (`Precondition #6`)

A single radiometric power meter (`<= 20 Hz` display readout) misses sub-millisecond strobes, while a bare fast photodiode requires radiometric cross-calibration. Future G3q bench qualification therefore requires a dual-instrument setup:

1. **Traceable radiometer (absolute `E_IR`, OFF baseline, leakage check):** Thorlabs `S120C` (`50 nW - 50 mW`, `+-3%` over `440-980 nm`) or `S121C` (`500 nW - 500 mW`, avoids close-coupled saturation) on a `PM100D` console (16-bit ADC, `+-0.2%` electrical accuracy, `0-2 V` SMA analog output up to `100 kHz`), or Ge-based Ophir `PD300-IR` (`700-1800 nm`).
2. **Fast photodiode + independent oscilloscope/DAQ (pulse width, duty cycle, teardown OFF latency):** Thorlabs `PDA100A2` (`75.4 mm^2` large area, switchable TIA gain `1.51 kV/A` @ `11 MHz` to `4.75 MV/A` @ `3 kHz`, `0-10 V` Hi-Z) or `DET36A2` (`13 mm^2`, `14 ns` rise time into `50 ohm`, `<= 0.9 us` into `1-10 kOhm`; mandatory A23 bias-battery check `>= 9.6 V` before every run) behind a `>= 780 nm` NIR longpass filter (`RG780`) so display/indicator light cannot masquerade as IR.
3. **Wavelength-mismatch conservative budget:** Silicon responsivity varies ~15-27% between `850 nm` and `940 nm`; either measure wavelength first inside the baffle or apply `min R(lambda)` across `800-960 nm` (over-estimating power safely) paired with the stricter `R(850) = 0.50` retinal weight.
4. **Pre/post calibration and continuous acquisition:** Verify a fixed-current reference NIR check source within `+-10%` before and after every run; record closed-baffle dark/ambient baseline (`mu_dark`, `sigma_dark`); sample continuously at **`>= 250 kS/s` to `1 MS/s`** (resolving OV7251 `19.3 us/row` pulses across 30/60/90 fps modes, `ov7251.c:641-680`) from pre-open through teardown plus **`>= 5 s` post-close dwell** (`> 1000 ms` sensor autosuspend), synchronized to host tracefs (`R-07`).
5. **Fail-closed thresholds and detector health:** Require `< mu_dark + max(5 * sigma_dark, P_off_floor)` before arming and within `T_off_max` after teardown. Abort and hold on unexpected unarmed emission, single pulse exceeding `T_pulse_max`, rolling `0.25 s` average exceeding conservative ceiling (`25 W/m^2` = 25% of Exempt `100 W/m^2`), cable-open flatline, low bias battery (`< 9.6 V`), amplifier/ADC saturation, or DAQ buffer drop (never treat detector fault as optical OFF).

### 4.4 Rollback-Resistant Durable Hold Witness (`R-11`)

Verified against TCG TPM 2.0 Library Spec Part 1 v1.84 (Sections 35.2.4, 35.2.6.3, 37), Part 2 Rev 01.38, Part 3 Rev 01.38 (Section 31.8 `TPM2_NV_Increment`), TCG Reserved Handle Registry, and Linux `988117cc` (`drivers/char/tpm/{tpm-chip.c,tpm2-space.c}`, `Documentation/security/tpm/tpm-security.rst`):

- **Local TPM 2.0 `TPM_NT_COUNTER` (`0x01800000..0x01BFFFFF`):**
  - Define an 8-byte owner-hierarchy NV counter with **`TPMA_NV_ORDERLY` CLEAR** so every `TPM2_NV_Increment` commits synchronously to NV flash and survives abrupt power loss / 20 s EC force-off without the `MAX_ORDERLY_COUNT` false-positive counter jumps caused by `TPMA_NV_ORDERLY` SET.
  - Increment only on coarse attempt/arm/clean-close boundaries (`C_begin`, `C_arm`, `C_done`, persisted to `attempt.unresolved`, `arm.<n>`, and `witness.head`); pre-flight requires handle existence, `TPMA_NV_WRITTEN` SET, and `C_live == witness.head.last_clean_counter` (failing closed into hold on disk/VM snapshot rollback or deleted `attempt.unresolved`). TCG Part 1 Section 35.2.6.3 prevents delete-and-recreate replay via internal largest-count watermarking; `TPM2_Clear()` removes the handle and is caught fail-closed.
  - Access via `/dev/tpmrm0` (multi-client safe, auto-flushes crashed client sessions); treat `TPM_RC_NV_RATE` (`RC_WARN + 0x020`) and `TPM_RC_NV_UNAVAILABLE` fail-closed (never skip witness increment), and never increment per-frame to avoid wear-out.
  - Surface Book 2 advertises a hardware TPM 2.0 (`MSFT0101` / `tpm_crb`, unaffected by ROCA CVE-2017-15361); exact vendor (`TPM2_PT_MANUFACTURER`), counter slots (`TPM2_PT_NV_COUNTERS_AVAIL`), and `TPM2_PT_NV_WRITE_RECOVERY` remain unverified until passive inventory.
- **Comparison and recommendation:**
  - **Primary for attended G3q bench trials:** **External bench-observer signed monotonic witness** hosted on the independent detector PC. Survives all DUT rollbacks, root compromise, and `TPM2_Clear()`, incurs zero DUT TPM flash wear, and reuses the independent bench PC already required for Precondition #6.
  - **Defense-in-depth / future standalone product design:** Pair persistent `/var/lib/...` journal storage with a local TPM 2.0 `TPM_NT_COUNTER` (`TPMA_NV_ORDERLY` CLEAR) incremented only on hold/unresolved/fault epoch transitions.

---

## 5. Offline Pre-G3q Lab Hardening (`R-09`, `R-10`, `R-14`)

This PR lands three surgical, zero-regression offline improvements in the isolated lab stack while preserving `front.contract`, all `85` guest cases, all `15` Rung 3 CI TCG cases, and `0 cpp-unknown` oracle parity:

1. **`R-09` (`dw9719` ancillary links):** Added `MEDIA_LNK_FL_ANCILLARY_LINK` (`0x20000000`) and `MEDIA_ENT_F_LENS` (`0x00020003`) to Rust UAPI mirrors and C UAPI witness (`uapi_witness.c`, `uapi-host.txt`); tightened `graph_records()` in C++ and Rust to accept only `DATA_LINK`, `INTERFACE_LINK`, and `ANCILLARY_LINK` (rejecting unknown link types); added locked-step `ancillary <role> <primary> <ancillary> <0xflags>` parsing and `compare_graph()` checking in C++ (`lab_contract.cpp`) and Rust (`reservation.rs`, `topology.rs`, `dev/fake.rs`) with positive and negative oracle fixtures.
2. **`R-10` (control bounds and contract camera-ID verification):** `IrPhase::preflight()` (`ir/bind.rs`) now checks `IrSpec.exposure` and `IrSpec.gain` against `VIDIOC_QUERYCTRL` `[minimum, maximum]` bounds (with `V4L2_CTRL_TYPE_INTEGER` and `minimum <= maximum`) before any device write; `rgb_helper` (`rgb_helper.cpp`, `rgb_helper_output.{h,cpp}`) now accepts optional `--camera-id <id>` for exact `camera->id()` verification while preserving existing 4-flag Stage B/C invocations unchanged.
3. **`R-14` (Landlock symlink safety and capability/dumpable hardening):** `install_landlock()` (`rgb_helper_sandbox.cpp`) walks every component of each absolute rule path from `/` using `openat(..., O_PATH | O_CLOEXEC | O_NOFOLLOW)` + `fstat()` `!S_ISLNK` (using only `SYS_openat`/`SYS_fstat`/`SYS_close` already allowed under `F_L`/`F_W`/`F_H`), rejecting any intermediate or final symlink with `-ELOOP` and relative/`.`/`..` paths with `-EINVAL`; `enter_sandbox()` clears ambient capabilities (`PR_CAP_AMBIENT_CLEAR_ALL`), requires empty capability sets via `require_unprivileged()` (returning clean `-EPERM` under `F_L` without ever calling `SYS_capset`), and verifies `PR_GET_DUMPABLE == 0` after `PR_SET_DUMPABLE(0)` (while standalone `drop_capabilities()` drops non-empty sets only when not already under a seccomp filter).
