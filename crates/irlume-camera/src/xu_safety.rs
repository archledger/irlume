// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Compile-time hardware safety denylist for vendor UVC Extension Units (XUs)
//! and USB DFU bootloader identities (`#159` prevention).
//!
//! Blind or misdirected `UVCIOC_CTRL_QUERY` `SET_CUR` writes to undocumented
//! vendor extension units can overwrite MCU RAM/SFRs, erase or corrupt SPI
//! flash firmware, or leave a camera unable to enumerate on USB (`#159`).
//!
//! This module encodes the static safety boundary derived from clean-room
//! static analysis of internal laptop UVC controller families (Realtek,
//! SunplusIT, and Sonix) and external USB webcams (Logitech BRIO, Dell
//! UltraSharp 4K WB7022, Lenovo 510, ThinkVision MC60, and HP
//! 430/435/620/625/920/925):
//!
//! - **USB DFU bootloader VID:PIDs:** SunplusIT (`1BCF:0B12`,
//!   `1BCF:0B1D..0B26` excluding `0B1F`) and HP (`03F0:714B`, `03F0:0761`)
//!   bootloaders refuse all emitter operations up front.
//! - **Realtek Vendor Command XU (`{1229A78C-47B4-4094-B0CE-DB07386FB938}`):**
//!   hard-block all emitter `SET_CUR` writes. This unit tunnels raw MCU XMEM,
//!   I2C, and firmware write commands; Realtek emitter controls live on
//!   Microsoft's camera-control XU (`0x06`) or Realtek's ISP XU
//!   (`{26B8105A-0713-4870-979D-DA79444BB68E}` selector `0x0E`).
//! - **SunplusIT Primary XU chain (`{63610682-...}`, `{C385B80F-...}`, its
//!   byte-swapped Data1-3 counterpart `{0FB885C3-...}`, and `{7D5A1D99-...}`):**
//!   hard-block `SET_CUR` writes to SPI-flash/DFU selectors (`0x09`, `0x0E`,
//!   `0x0F`, `0x16`, `0x18`) and raw ASIC/I2C/MCU-RAM selectors (`0x02`,
//!   `0x03`, `0x04`, `0x05`, `0x1A`, `0x1B`). SunplusIT's isolated IR LED XU
//!   (`{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}` selector `0x02`) is unaffected.
//! - **Sonix Sole Vendor XU (`{28F03370-6311-4A2E-BA2C-6890EB334016}`):**
//!   hard-block all emitter `SET_CUR` writes. Selector `0x01` is
//!   length-overloaded with raw 16-bit ASIC SFR writes, and the remaining
//!   selectors expose undocumented flash, I2C, and reset registers.
//! - **AIT/SigmaStar DFU/Flash XU (`{23E49ED0-1178-4F31-AE52-D2FB8A8D3B48}`):**
//!   hard-block `SET_CUR` writes to selectors `0x03` (`AITXU_SET_FW_DATA`) and
//!   `0x04` (`AITXU_SET_MMP` / `EnterBurnMode`), while leaving read-only
//!   version selectors such as `0x0A` (`GetFwVersion`) unblocked.
//! - **Logitech BRIO Raw EEPROM XU (`{1F5D4CA9-DE11-4487-840D-50933C8EC8D1}`):**
//!   hard-block `SET_CUR` writes to selectors `0x03` (`TXU_EEPROM_ADDRESS`) and
//!   `0x04` (`TXU_EEPROM_ACCESS`).
//! - **Logitech BRIO Device Reset XU (`{FFE52D21-8030-4E2C-82D9-F587D00540BD}`):**
//!   hard-block `SET_CUR` writes to selector `0x11` (hard device reboot).
//! - **Dell WB7022 (`413c:c015`) Vendor Unit 6 (Chicony):** hard-block
//!   `SET_CUR` writes to firmware-flash selectors (`0x03`, `0x04`, `0x0D`) and
//!   the `resetUVC()` selector (`0x01`), keyed by `(vid, pid, unit_id,
//!   selector)` because the vendor GUID is resolved dynamically by the vendor
//!   tooling and not embedded statically.

#![forbid(unsafe_code)]

use crate::uvc_descriptor::CameraIdentity;

/// USB Vendor ID used by SunplusIT cameras and DFU bootloaders.
pub const SUNPLUS_USB_VID: u16 = 0x1BCF;

/// USB Vendor ID used by HP webcams and DFU bootloaders.
pub const HP_USB_VID: u16 = 0x03F0;

/// USB Vendor ID used by Dell webcams.
pub const DELL_USB_VID: u16 = 0x413C;

/// USB `(VID, PID)` pairs that enumerate in firmware-update DFU bootloader
/// mode rather than normal UVC camera operation.
///
/// Includes SunplusIT DFU bootloaders (`1BCF:0B12` for HP 430/435 and
/// `1BCF:0B1D..0B26` excluding `0B1F`) and HP DFU bootloaders (`03F0:714B` for
/// HP 620/625 and `03F0:0761` for HP 920/925). Emitter code refuses all
/// queries and writes to them.
pub const DFU_BOOTLOADER_VID_PIDS: &[(u16, u16)] = &[
    (SUNPLUS_USB_VID, 0x0B12),
    (SUNPLUS_USB_VID, 0x0B1D),
    (SUNPLUS_USB_VID, 0x0B1E),
    (SUNPLUS_USB_VID, 0x0B20),
    (SUNPLUS_USB_VID, 0x0B21),
    (SUNPLUS_USB_VID, 0x0B22),
    (SUNPLUS_USB_VID, 0x0B23),
    (SUNPLUS_USB_VID, 0x0B24),
    (SUNPLUS_USB_VID, 0x0B25),
    (SUNPLUS_USB_VID, 0x0B26),
    (HP_USB_VID, 0x714B),
    (HP_USB_VID, 0x0761),
];

/// Realtek Vendor Command XU (`{1229A78C-47B4-4094-B0CE-DB07386FB938}`), in
/// USB descriptor little-endian byte order.
///
/// All emitter `SET_CUR` writes to this GUID are blocked: it tunnels raw MCU
/// XMEM, I2C, and firmware write opcodes.
pub const REALTEK_VENDOR_COMMAND_XU: [u8; 16] = [
    0x8C, 0xA7, 0x29, 0x12, 0xB4, 0x47, 0x94, 0x40, 0xB0, 0xCE, 0xDB, 0x07, 0x38, 0x6F, 0xB9, 0x38,
];

/// SunplusIT Primary Vendor XU #1 (`{63610682-5070-49AB-B8CC-B3855E8D221D}`),
/// in USB descriptor little-endian byte order.
pub const SUNPLUS_PRIMARY_XU_1: [u8; 16] = [
    0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xAB, 0x49, 0xB8, 0xCC, 0xB3, 0x85, 0x5E, 0x8D, 0x22, 0x1D,
];

/// SunplusIT Primary Vendor XU #2 (`{C385B80F-C268-4745-90F7-8F47579D95FC}`),
/// in USB descriptor little-endian byte order.
pub const SUNPLUS_PRIMARY_XU_2: [u8; 16] = [
    0x0F, 0xB8, 0x85, 0xC3, 0x68, 0xC2, 0x45, 0x47, 0x90, 0xF7, 0x8F, 0x47, 0x57, 0x9D, 0x95, 0xFC,
];

/// Byte-swapped Data1-3 counterpart of [`SUNPLUS_PRIMARY_XU_2`]
/// (`{0FB885C3-68C2-4547-90F7-8F47579D95FC}`), in USB descriptor little-endian
/// byte order.
pub const SUNPLUS_PRIMARY_XU_2_SWAPPED: [u8; 16] = [
    0xC3, 0x85, 0xB8, 0x0F, 0xC2, 0x68, 0x47, 0x45, 0x90, 0xF7, 0x8F, 0x47, 0x57, 0x9D, 0x95, 0xFC,
];

/// SunplusIT Primary Vendor XU #3 (`{7D5A1D99-5B32-428B-8CAD-671B8A65F37A}`),
/// in USB descriptor little-endian byte order.
pub const SUNPLUS_PRIMARY_XU_3: [u8; 16] = [
    0x99, 0x1D, 0x5A, 0x7D, 0x32, 0x5B, 0x8B, 0x42, 0x8C, 0xAD, 0x67, 0x1B, 0x8A, 0x65, 0xF3, 0x7A,
];

/// All GUIDs in the SunplusIT Primary Vendor XU chain subject to SPI-flash and
/// raw ASIC/I2C/MCU-RAM selector denylisting.
pub const SUNPLUS_PRIMARY_XU_GUIDS: &[[u8; 16]] = &[
    SUNPLUS_PRIMARY_XU_1,
    SUNPLUS_PRIMARY_XU_2,
    SUNPLUS_PRIMARY_XU_2_SWAPPED,
    SUNPLUS_PRIMARY_XU_3,
];

/// SPI-flash and DFU/ISP enable or access selectors blocked on
/// [`SUNPLUS_PRIMARY_XU_GUIDS`]: `0x09` (`XU_DFU_ENABLE_CONTROL` /
/// `XU_ISP_ENABLE`), `0x0E` (SPI-flash address), `0x0F` (1 KiB flash page
/// I/O), `0x16` (64-byte flash block I/O), and `0x18`
/// (`XU_DFU_ACCESS_CONTROL`).
pub const SUNPLUS_PRIMARY_SPI_FLASH_SELECTORS: &[u8] = &[0x09, 0x0E, 0x0F, 0x16, 0x18];

/// Raw 16-bit/32-bit ASIC, I2C, and MCU-RAM address/data selectors blocked on
/// [`SUNPLUS_PRIMARY_XU_GUIDS`].
pub const SUNPLUS_PRIMARY_RAW_ASIC_SELECTORS: &[u8] = &[0x02, 0x03, 0x04, 0x05, 0x1A, 0x1B];

/// Sonix Sole Vendor XU (`{28F03370-6311-4A2E-BA2C-6890EB334016}`), in USB
/// descriptor little-endian byte order.
///
/// All emitter `SET_CUR` writes to this GUID are blocked: selector `0x01` is
/// length-overloaded with raw 16-bit ASIC SFR writes, and other selectors
/// expose undocumented flash, I2C, and reset registers.
pub const SONIX_VENDOR_XU: [u8; 16] = [
    0x70, 0x33, 0xF0, 0x28, 0x11, 0x63, 0x2E, 0x4A, 0xBA, 0x2C, 0x68, 0x90, 0xEB, 0x33, 0x40, 0x16,
];

/// Cross-vendor AIT/SigmaStar DFU and firmware-flash XU
/// (`{23E49ED0-1178-4F31-AE52-D2FB8A8D3B48}`), in USB descriptor little-endian
/// byte order.
///
/// Present on Logitech BRIO 4K (`046D:085E`, unit 6) and Lenovo 510
/// (`17EF:4839`, unit 2). Selectors `0x03` (`AITXU_SET_FW_DATA`) and `0x04`
/// (`AITXU_SET_MMP` / `EnterBurnMode`) write SPI flash firmware or reboot into
/// burn mode; other selectors such as `0x0A` (`GetFwVersion`) stay unblocked.
pub const AIT_DFU_FLASH_XU: [u8; 16] = [
    0xD0, 0x9E, 0xE4, 0x23, 0x78, 0x11, 0x31, 0x4F, 0xAE, 0x52, 0xD2, 0xFB, 0x8A, 0x8D, 0x3B, 0x48,
];

/// Firmware-burn and DFU-entry selectors blocked on [`AIT_DFU_FLASH_XU`].
pub const AIT_DFU_FLASH_SELECTORS: &[u8] = &[0x03, 0x04];

/// Logitech BRIO raw EEPROM XU (`{1F5D4CA9-DE11-4487-840D-50933C8EC8D1}`), in
/// USB descriptor little-endian byte order.
///
/// Selectors `0x03` (`TXU_EEPROM_ADDRESS`) and `0x04` (`TXU_EEPROM_ACCESS`)
/// perform raw EEPROM writes (including USB header/VID/PID/calibration bytes).
pub const LOGITECH_BRIO_EEPROM_XU: [u8; 16] = [
    0xA9, 0x4C, 0x5D, 0x1F, 0x11, 0xDE, 0x87, 0x44, 0x84, 0x0D, 0x50, 0x93, 0x3C, 0x8E, 0xC8, 0xD1,
];

/// Raw EEPROM address and byte-access selectors blocked on
/// [`LOGITECH_BRIO_EEPROM_XU`].
pub const LOGITECH_BRIO_EEPROM_SELECTORS: &[u8] = &[0x03, 0x04];

/// Logitech BRIO device-reset XU (`{FFE52D21-8030-4E2C-82D9-F587D00540BD}`), in
/// USB descriptor little-endian byte order.
///
/// Selector `0x11` (17) triggers an immediate hard hardware reboot and USB
/// re-enumeration.
pub const LOGITECH_BRIO_DEVICE_RESET_XU: [u8; 16] = [
    0x21, 0x2D, 0xE5, 0xFF, 0x30, 0x80, 0x2C, 0x4E, 0x82, 0xD9, 0xF5, 0x87, 0xD0, 0x05, 0x40, 0xBD,
];

/// Hard device-reboot selectors blocked on [`LOGITECH_BRIO_DEVICE_RESET_XU`].
pub const LOGITECH_BRIO_DEVICE_RESET_SELECTORS: &[u8] = &[0x11];

/// USB Product ID for the Dell UltraSharp 4K Webcam WB7022 (`413c:c015`).
pub const DELL_WB7022_USB_PID: u16 = 0xC015;

/// Extension Unit ID (`bUnitID`) of the Chicony vendor control unit on the
/// Dell WB7022 (`413c:c015`).
///
/// The vendor GUID is not embedded in Dell's macOS utility (`cameraFWVersion`
/// / `libChiconyUVC.a`), so the `#159` denylist matches this unit by
/// `(vid, pid, unit_id, selector)`.
pub const DELL_WB7022_VENDOR_UNIT_ID: u8 = 6;

/// Raw firmware-flash selectors (`0x03`, `0x04`, `0x0D`) blocked on
/// [`DELL_WB7022_VENDOR_UNIT_ID`] for the Dell WB7022 (`413c:c015`).
///
/// Selector `0x04` initiates firmware updates (`updateFirmware()`), while
/// selectors `0x03` (32-byte blocks) and `0x0D` (512-byte blocks) stream raw
/// firmware image payloads (`writeFWData()`).
pub const DELL_WB7022_FLASH_SELECTORS: &[u8] = &[0x03, 0x04, 0x0D];

/// Hardware UVC reset selector (`0x01`) blocked on
/// [`DELL_WB7022_VENDOR_UNIT_ID`] for the Dell WB7022 (`413c:c015`).
///
/// Writing `[0xFE, 0xF6, ...]` to selector `0x01` invokes `resetUVC()`,
/// forcing an immediate UVC reset and USB bus disconnect.
pub const DELL_WB7022_RESET_SELECTORS: &[u8] = &[0x01];

/// Reason an emitter `SET_CUR` target is refused by the `#159` safety denylist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnsafeXuTarget {
    /// USB VID:PID belongs to a known USB DFU bootloader.
    DfuBootloader { vid: u16, pid: u16 },
    /// Realtek Vendor Command XU (`{1229A78C-47B4-4094-B0CE-DB07386FB938}`),
    /// where all emitter `SET_CUR` writes are blocked.
    RealtekVendorCommandXu { selector: u8 },
    /// SPI-flash or DFU/ISP selector (`0x09`, `0x0E`, `0x0F`, `0x16`, `0x18`)
    /// on a SunplusIT Primary XU.
    SunplusPrimarySpiFlashSelector { guid: [u8; 16], selector: u8 },
    /// Raw ASIC, I2C, or MCU-RAM selector (`0x02`, `0x03`, `0x04`, `0x05`,
    /// `0x1A`, `0x1B`) on a SunplusIT Primary XU.
    SunplusPrimaryRawAsicSelector { guid: [u8; 16], selector: u8 },
    /// Sonix Sole Vendor XU (`{28F03370-6311-4A2E-BA2C-6890EB334016}`), where
    /// all emitter `SET_CUR` writes are blocked.
    SonixVendorXu { selector: u8 },
    /// Firmware-burn or DFU burn-mode selector (`0x03`, `0x04`) on the
    /// cross-vendor AIT/SigmaStar DFU/Flash XU
    /// (`{23E49ED0-1178-4F31-AE52-D2FB8A8D3B48}`).
    AitDfuFlashSelector { selector: u8 },
    /// Raw EEPROM address or write selector (`0x03`, `0x04`) on the Logitech
    /// BRIO EEPROM XU (`{1F5D4CA9-DE11-4487-840D-50933C8EC8D1}`).
    LogitechBrioEepromSelector { selector: u8 },
    /// Hard device-reboot selector (`0x11`) on the Logitech BRIO reset XU
    /// (`{FFE52D21-8030-4E2C-82D9-F587D00540BD}`).
    LogitechBrioDeviceResetSelector { selector: u8 },
    /// Raw firmware-flash selector (`0x03`, `0x04`, `0x0D`) on Dell WB7022
    /// (`413c:c015`) Extension Unit 6 (Chicony vendor unit).
    DellWb7022FlashSelector { unit_id: u8, selector: u8 },
    /// Hardware UVC reset selector (`0x01`, `resetUVC()`) on Dell WB7022
    /// (`413c:c015`) Extension Unit 6 (Chicony vendor unit).
    DellWb7022ResetSelector { unit_id: u8, selector: u8 },
    /// The camera's active USB descriptors are malformed, unscoped, or do not
    /// declare `unit_id` on the active VideoControl interface, so the target
    /// unit GUID cannot be verified against the `#159` safety denylist.
    UnresolvedUnit { unit_id: u8 },
}

/// Format a 16-byte USB descriptor GUID (little-endian Data1/Data2/Data3,
/// big-endian Data4) in canonical uppercase `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`
/// notation.
#[must_use]
pub fn format_guid_le(guid: &[u8; 16]) -> String {
    let data1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let data2 = u16::from_le_bytes([guid[4], guid[5]]);
    let data3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{{{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}

impl std::fmt::Display for UnsafeXuTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DfuBootloader { vid, pid } => write!(
                f,
                "USB device {vid:04x}:{pid:04x} is a USB DFU bootloader; emitter writes are \
                 blocked by the #159 safety denylist"
            ),
            Self::RealtekVendorCommandXu { selector } => write!(
                f,
                "Realtek vendor command XU {} selector {selector:#04x} tunnels raw MCU XMEM/I2C \
                 and firmware writes; emitter writes are blocked by the #159 safety denylist",
                format_guid_le(&REALTEK_VENDOR_COMMAND_XU)
            ),
            Self::SunplusPrimarySpiFlashSelector { guid, selector } => write!(
                f,
                "SunplusIT primary XU {} selector {selector:#04x} addresses SPI flash or DFU/ISP \
                 control; emitter writes are blocked by the #159 safety denylist",
                format_guid_le(guid)
            ),
            Self::SunplusPrimaryRawAsicSelector { guid, selector } => write!(
                f,
                "SunplusIT primary XU {} selector {selector:#04x} addresses raw ASIC/I2C/MCU-RAM \
                 registers; emitter writes are blocked by the #159 safety denylist",
                format_guid_le(guid)
            ),
            Self::SonixVendorXu { selector } => write!(
                f,
                "Sonix vendor XU {} selector {selector:#04x} exposes length-overloaded raw ASIC \
                 SFR and undocumented flash/I2C/reset writes; emitter writes are blocked by the \
                 #159 safety denylist",
                format_guid_le(&SONIX_VENDOR_XU)
            ),
            Self::AitDfuFlashSelector { selector } => write!(
                f,
                "AIT/SigmaStar DFU/flash XU {} selector {selector:#04x} triggers firmware burn \
                 or burn-mode entry; emitter writes are blocked by the #159 safety denylist",
                format_guid_le(&AIT_DFU_FLASH_XU)
            ),
            Self::LogitechBrioEepromSelector { selector } => write!(
                f,
                "Logitech BRIO raw EEPROM XU {} selector {selector:#04x} addresses direct EEPROM \
                 writes; emitter writes are blocked by the #159 safety denylist",
                format_guid_le(&LOGITECH_BRIO_EEPROM_XU)
            ),
            Self::LogitechBrioDeviceResetSelector { selector } => write!(
                f,
                "Logitech BRIO reset XU {} selector {selector:#04x} forces a hard device reboot; \
                 emitter writes are blocked by the #159 safety denylist",
                format_guid_le(&LOGITECH_BRIO_DEVICE_RESET_XU)
            ),
            Self::DellWb7022FlashSelector { unit_id, selector } => write!(
                f,
                "Dell WB7022 (413c:c015) extension unit {unit_id} selector {selector:#04x} writes \
                 firmware flash; emitter writes are blocked by the #159 safety denylist"
            ),
            Self::DellWb7022ResetSelector { unit_id, selector } => write!(
                f,
                "Dell WB7022 (413c:c015) extension unit {unit_id} selector {selector:#04x} \
                 triggers hardware UVC reset (resetUVC); emitter writes are blocked by the #159 \
                 safety denylist"
            ),
            Self::UnresolvedUnit { unit_id } => write!(
                f,
                "extension unit {unit_id} could not be resolved from the camera's active USB \
                 descriptors; emitter writes require a verified unit GUID under the #159 safety \
                 denylist"
            ),
        }
    }
}

impl std::error::Error for UnsafeXuTarget {}

const fn guid_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn contains_vid_pid(slice: &[(u16, u16)], vid: u16, pid: u16) -> bool {
    let mut i = 0;
    while i < slice.len() {
        if slice[i].0 == vid && slice[i].1 == pid {
            return true;
        }
        i += 1;
    }
    false
}

const fn contains_u8(slice: &[u8], value: u8) -> bool {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == value {
            return true;
        }
        i += 1;
    }
    false
}

const fn is_sunplus_primary_xu(guid: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < SUNPLUS_PRIMARY_XU_GUIDS.len() {
        if guid_eq(guid, &SUNPLUS_PRIMARY_XU_GUIDS[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` when `(vid, pid)` matches a known USB DFU bootloader
/// identity (`DFU_BOOTLOADER_VID_PIDS`).
#[must_use]
pub const fn is_dfu_bootloader(vid: u16, pid: u16) -> bool {
    contains_vid_pid(DFU_BOOTLOADER_VID_PIDS, vid, pid)
}

/// Refuses USB DFU bootloader identities before any emitter query or write.
///
/// # Errors
/// Returns [`UnsafeXuTarget::DfuBootloader`] when `(vid, pid)` is a known USB
/// DFU bootloader.
pub const fn check_dfu_device(vid: u16, pid: u16) -> Result<(), UnsafeXuTarget> {
    if is_dfu_bootloader(vid, pid) {
        return Err(UnsafeXuTarget::DfuBootloader { vid, pid });
    }
    Ok(())
}

/// Checks whether issuing an emitter `SET_CUR` write to `(unit_guid, selector)`
/// on USB device `(vid, pid)` is permitted by the `#159` safety denylist.
///
/// Valid emitter targets such as Microsoft's `MS_CAMERA_CONTROL_XU`,
/// SunplusIT's isolated IR LED XU (`{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}`
/// selector `0x02`), Realtek's ISP XU (`{26B8105A-0713-4870-979D-DA79444BB68E}`
/// selector `0x0E`), and non-denylisted vendor units return `Ok(())`.
///
/// # Errors
/// Returns [`UnsafeXuTarget`] when `(vid, pid)` is a DFU bootloader or when
/// `(unit_guid, selector)` hits a denylisted Realtek, SunplusIT, Sonix,
/// AIT/SigmaStar, or Logitech BRIO vendor extension unit target.
pub const fn check_emitter_write_allowed(
    vid: u16,
    pid: u16,
    unit_guid: &[u8; 16],
    selector: u8,
) -> Result<(), UnsafeXuTarget> {
    if let Err(err) = check_dfu_device(vid, pid) {
        return Err(err);
    }
    if guid_eq(unit_guid, &REALTEK_VENDOR_COMMAND_XU) {
        return Err(UnsafeXuTarget::RealtekVendorCommandXu { selector });
    }
    if is_sunplus_primary_xu(unit_guid) {
        if contains_u8(SUNPLUS_PRIMARY_SPI_FLASH_SELECTORS, selector) {
            return Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                guid: *unit_guid,
                selector,
            });
        }
        if contains_u8(SUNPLUS_PRIMARY_RAW_ASIC_SELECTORS, selector) {
            return Err(UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                guid: *unit_guid,
                selector,
            });
        }
    }
    if guid_eq(unit_guid, &SONIX_VENDOR_XU) {
        return Err(UnsafeXuTarget::SonixVendorXu { selector });
    }
    if guid_eq(unit_guid, &AIT_DFU_FLASH_XU) && contains_u8(AIT_DFU_FLASH_SELECTORS, selector) {
        return Err(UnsafeXuTarget::AitDfuFlashSelector { selector });
    }
    if guid_eq(unit_guid, &LOGITECH_BRIO_EEPROM_XU)
        && contains_u8(LOGITECH_BRIO_EEPROM_SELECTORS, selector)
    {
        return Err(UnsafeXuTarget::LogitechBrioEepromSelector { selector });
    }
    if guid_eq(unit_guid, &LOGITECH_BRIO_DEVICE_RESET_XU)
        && contains_u8(LOGITECH_BRIO_DEVICE_RESET_SELECTORS, selector)
    {
        return Err(UnsafeXuTarget::LogitechBrioDeviceResetSelector { selector });
    }
    Ok(())
}

/// Checks whether issuing an emitter `SET_CUR` write to `(unit_id, selector)`
/// on USB device `(vid, pid)` is permitted by device-scoped `#159` safety
/// rules before GUID resolution.
///
/// Refuses USB DFU bootloaders ([`DFU_BOOTLOADER_VID_PIDS`]) and blocks
/// firmware-flash (`0x03`, `0x04`, `0x0D`) and `resetUVC()` (`0x01`)
/// selectors on Dell WB7022 (`413c:c015`) Extension Unit 6, while leaving
/// non-matching VID:PIDs, other units, and non-denylisted selectors untouched.
///
/// # Errors
/// Returns [`UnsafeXuTarget::DfuBootloader`] for known USB DFU bootloaders, or
/// [`UnsafeXuTarget::DellWb7022FlashSelector`] /
/// [`UnsafeXuTarget::DellWb7022ResetSelector`] for denylisted Dell WB7022
/// Unit 6 selectors.
pub const fn check_unit_id_write_allowed(
    vid: u16,
    pid: u16,
    unit_id: u8,
    selector: u8,
) -> Result<(), UnsafeXuTarget> {
    if let Err(err) = check_dfu_device(vid, pid) {
        return Err(err);
    }
    if vid == DELL_USB_VID && pid == DELL_WB7022_USB_PID && unit_id == DELL_WB7022_VENDOR_UNIT_ID {
        if contains_u8(DELL_WB7022_FLASH_SELECTORS, selector) {
            return Err(UnsafeXuTarget::DellWb7022FlashSelector { unit_id, selector });
        }
        if contains_u8(DELL_WB7022_RESET_SELECTORS, selector) {
            return Err(UnsafeXuTarget::DellWb7022ResetSelector { unit_id, selector });
        }
    }
    Ok(())
}

/// Checks whether writing to `(unit_id, selector)` on `id` is permitted by the
/// `#159` safety denylist.
///
/// Fails closed: refuses USB DFU bootloader IDs and device-scoped
/// `(vid, pid, unit_id, selector)` rules (such as Dell WB7022 `413c:c015` Unit
/// 6 flash/reset selectors) unconditionally, refuses malformed or unscoped USB
/// descriptors (`configuration_value()` is `None`) and absent `unit_id`s with
/// [`UnsafeXuTarget::UnresolvedUnit`], and checks every extension unit
/// descriptor matching `unit_id` on `id`'s active VideoControl interface so
/// duplicate unit IDs cannot shadow a denylisted vendor unit.
///
/// # Errors
/// Returns [`UnsafeXuTarget`] when `id` is a DFU bootloader, when
/// `(id.vid, id.pid, unit_id, selector)` matches a device-scoped denylist rule,
/// when `unit_id` cannot be resolved from `id`'s active USB descriptors, or
/// when any extension unit matching `unit_id` on the active VideoControl
/// interface is blocked for `selector`.
pub fn check_identity_write_allowed(
    id: &CameraIdentity,
    unit_id: u8,
    selector: u8,
) -> Result<(), UnsafeXuTarget> {
    check_unit_id_write_allowed(id.vid, id.pid, unit_id, selector)?;
    if id.configuration_value().is_none() {
        return Err(UnsafeXuTarget::UnresolvedUnit { unit_id });
    }
    let mut matched = false;
    for unit in id.extension_units() {
        if unit.unit_id == unit_id {
            matched = true;
            check_emitter_write_allowed(id.vid, id.pid, &unit.guid, selector)?;
        }
    }
    if !matched {
        return Err(UnsafeXuTarget::UnresolvedUnit { unit_id });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uvc_descriptor::{
        MSXU_EXPOSURE, MSXU_FACE_AUTHENTICATION, MSXU_IR_TORCH, MSXU_METADATA,
        MS_CAMERA_CONTROL_XU, REALTEK_ISP_EXT_XU, SUNPLUS_IR_LED_XU,
    };

    const LOGITECH_VENDOR_XU: [u8; 16] = [
        0x6A, 0xD1, 0x49, 0x2C, 0xB8, 0x32, 0x85, 0x44, 0x3E, 0xA8, 0x64, 0x3A, 0x15, 0x23, 0x62,
        0xF2,
    ];

    #[test]
    fn wire_order_guids_match_canonical_rfc4122_strings() {
        assert_eq!(
            format_guid_le(&MS_CAMERA_CONTROL_XU),
            "{0F3F95DC-2632-4C4E-92C9-A04782F43BC8}"
        );
        assert_eq!(
            format_guid_le(&REALTEK_VENDOR_COMMAND_XU),
            "{1229A78C-47B4-4094-B0CE-DB07386FB938}"
        );
        assert_eq!(
            format_guid_le(&SUNPLUS_PRIMARY_XU_1),
            "{63610682-5070-49AB-B8CC-B3855E8D221D}"
        );
        assert_eq!(
            format_guid_le(&SUNPLUS_PRIMARY_XU_2),
            "{C385B80F-C268-4745-90F7-8F47579D95FC}"
        );
        assert_eq!(
            format_guid_le(&SUNPLUS_PRIMARY_XU_2_SWAPPED),
            "{0FB885C3-68C2-4547-90F7-8F47579D95FC}"
        );
        assert_eq!(
            format_guid_le(&SUNPLUS_PRIMARY_XU_3),
            "{7D5A1D99-5B32-428B-8CAD-671B8A65F37A}"
        );
        assert_eq!(
            format_guid_le(&SONIX_VENDOR_XU),
            "{28F03370-6311-4A2E-BA2C-6890EB334016}"
        );
        assert_eq!(
            format_guid_le(&AIT_DFU_FLASH_XU),
            "{23E49ED0-1178-4F31-AE52-D2FB8A8D3B48}"
        );
        assert_eq!(
            format_guid_le(&LOGITECH_BRIO_EEPROM_XU),
            "{1F5D4CA9-DE11-4487-840D-50933C8EC8D1}"
        );
        assert_eq!(
            format_guid_le(&LOGITECH_BRIO_DEVICE_RESET_XU),
            "{FFE52D21-8030-4E2C-82D9-F587D00540BD}"
        );
        assert_eq!(
            format_guid_le(&SUNPLUS_IR_LED_XU),
            "{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}"
        );
        assert_eq!(
            format_guid_le(&REALTEK_ISP_EXT_XU),
            "{26B8105A-0713-4870-979D-DA79444BB68E}"
        );
    }

    #[test]
    fn dfu_bootloader_detection_matches_exact_vid_pid_table() {
        for &(vid, pid) in DFU_BOOTLOADER_VID_PIDS {
            assert!(is_dfu_bootloader(vid, pid), "{vid:04x}:{pid:04x}");
            assert_eq!(
                check_dfu_device(vid, pid),
                Err(UnsafeXuTarget::DfuBootloader { vid, pid })
            );
            // DFU refusal must supersede even Microsoft's camera-control GUID.
            assert_eq!(
                check_emitter_write_allowed(
                    vid,
                    pid,
                    &MS_CAMERA_CONTROL_XU,
                    MSXU_FACE_AUTHENTICATION
                ),
                Err(UnsafeXuTarget::DfuBootloader { vid, pid })
            );
            // Same PID under a different USB VID is not matched.
            assert!(!is_dfu_bootloader(0x04F2, pid));
            assert_eq!(check_dfu_device(0x04F2, pid), Ok(()));
        }

        // Exhaustive check across the 16-bit PID space for VID 0x1BCF,
        // specifically verifying 0x0B12, the gap at 0x0B1F, and adjacent PIDs.
        assert!(is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B12));
        assert!(!is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B11));
        assert!(!is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B13));
        assert!(!is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B1C));
        assert!(!is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B1F));
        assert!(!is_dfu_bootloader(SUNPLUS_USB_VID, 0x0B27));
        let matched_sunplus: Vec<u16> = (0u16..=u16::MAX)
            .filter(|&pid| is_dfu_bootloader(SUNPLUS_USB_VID, pid))
            .collect();
        assert_eq!(
            matched_sunplus,
            vec![0x0B12, 0x0B1D, 0x0B1E, 0x0B20, 0x0B21, 0x0B22, 0x0B23, 0x0B24, 0x0B25, 0x0B26,]
        );

        // Exhaustive check across the 16-bit PID space for HP VID 0x03F0,
        // ensuring normal HP webcams (e.g. 0x714A, 0x0760) remain unblocked.
        assert!(is_dfu_bootloader(HP_USB_VID, 0x714B));
        assert!(is_dfu_bootloader(HP_USB_VID, 0x0761));
        assert!(!is_dfu_bootloader(HP_USB_VID, 0x714A));
        assert!(!is_dfu_bootloader(HP_USB_VID, 0x0760));
        let matched_hp: Vec<u16> = (0u16..=u16::MAX)
            .filter(|&pid| is_dfu_bootloader(HP_USB_VID, pid))
            .collect();
        assert_eq!(matched_hp, vec![0x0761, 0x714B]);
    }

    #[test]
    fn realtek_vendor_command_xu_blocks_every_selector() {
        for selector in 0u8..=u8::MAX {
            assert_eq!(
                check_emitter_write_allowed(0x0BDA, 0x5690, &REALTEK_VENDOR_COMMAND_XU, selector),
                Err(UnsafeXuTarget::RealtekVendorCommandXu { selector }),
                "Realtek vendor command XU selector {selector:#04x} must be blocked"
            );
        }
    }

    #[test]
    fn sonix_vendor_xu_blocks_every_selector() {
        for selector in 0u8..=u8::MAX {
            assert_eq!(
                check_emitter_write_allowed(0x0C45, 0x6723, &SONIX_VENDOR_XU, selector),
                Err(UnsafeXuTarget::SonixVendorXu { selector }),
                "Sonix vendor XU selector {selector:#04x} must be blocked"
            );
        }
    }

    #[test]
    fn sunplus_primary_xu_chain_blocks_flash_and_asic_selectors_only() {
        for &guid in SUNPLUS_PRIMARY_XU_GUIDS {
            for &selector in SUNPLUS_PRIMARY_SPI_FLASH_SELECTORS {
                assert_eq!(
                    check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, selector),
                    Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector { guid, selector }),
                    "SPI flash selector {selector:#04x} on {} must be blocked",
                    format_guid_le(&guid)
                );
            }
            for &selector in SUNPLUS_PRIMARY_RAW_ASIC_SELECTORS {
                assert_eq!(
                    check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, selector),
                    Err(UnsafeXuTarget::SunplusPrimaryRawAsicSelector { guid, selector }),
                    "raw ASIC/I2C/RAM selector {selector:#04x} on {} must be blocked",
                    format_guid_le(&guid)
                );
            }
            // Explicitly verify Wave 2 DFU enable/access selectors 0x09 and
            // 0x18 are blocked while adjacent non-denylisted selectors stay open.
            assert_eq!(
                check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, 0x09),
                Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid,
                    selector: 0x09,
                })
            );
            assert_eq!(
                check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, 0x18),
                Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid,
                    selector: 0x18,
                })
            );
            assert_eq!(
                check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, 0x19),
                Ok(())
            );
            assert_eq!(
                check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, 0x1C),
                Ok(())
            );
            // Every other selector on the primary XU remains permitted when
            // explicitly targeted and advertised.
            for selector in 0u8..=u8::MAX {
                let denylisted = SUNPLUS_PRIMARY_SPI_FLASH_SELECTORS.contains(&selector)
                    || SUNPLUS_PRIMARY_RAW_ASIC_SELECTORS.contains(&selector);
                let result = check_emitter_write_allowed(0x1BCF, 0x2B95, &guid, selector);
                assert_eq!(
                    result.is_err(),
                    denylisted,
                    "unexpected verdict for selector {selector:#04x} on {}",
                    format_guid_le(&guid)
                );
            }
        }
    }

    #[test]
    fn ait_and_logitech_brio_dangerous_selectors_are_blocked_selectively() {
        // AIT/SigmaStar DFU/Flash XU: only selectors 0x03 and 0x04 blocked;
        // e.g. selector 0x0A (GetFwVersion) remains unblocked.
        for selector in 0u8..=u8::MAX {
            let expected = if matches!(selector, 0x03 | 0x04) {
                Err(UnsafeXuTarget::AitDfuFlashSelector { selector })
            } else {
                Ok(())
            };
            assert_eq!(
                check_emitter_write_allowed(0x046D, 0x085E, &AIT_DFU_FLASH_XU, selector),
                expected,
                "AIT DFU/Flash XU selector {selector:#04x}"
            );
        }
        assert_eq!(
            check_emitter_write_allowed(0x17EF, 0x4839, &AIT_DFU_FLASH_XU, 0x0A),
            Ok(())
        );

        // Logitech BRIO Raw EEPROM XU: only selectors 0x03 and 0x04 blocked.
        for selector in 0u8..=u8::MAX {
            let expected = if matches!(selector, 0x03 | 0x04) {
                Err(UnsafeXuTarget::LogitechBrioEepromSelector { selector })
            } else {
                Ok(())
            };
            assert_eq!(
                check_emitter_write_allowed(0x046D, 0x085E, &LOGITECH_BRIO_EEPROM_XU, selector),
                expected,
                "Logitech BRIO EEPROM XU selector {selector:#04x}"
            );
        }

        // Logitech BRIO Device Reset XU: only selector 0x11 (17) blocked.
        for selector in 0u8..=u8::MAX {
            let expected = if selector == 0x11 {
                Err(UnsafeXuTarget::LogitechBrioDeviceResetSelector { selector })
            } else {
                Ok(())
            };
            assert_eq!(
                check_emitter_write_allowed(
                    0x046D,
                    0x085E,
                    &LOGITECH_BRIO_DEVICE_RESET_XU,
                    selector
                ),
                expected,
                "Logitech BRIO device reset XU selector {selector:#04x}"
            );
        }
    }

    #[test]
    fn valid_emitter_and_non_denylisted_vendor_controls_are_never_blocked() {
        // Microsoft UVC 1.5 Camera Control XU (including selectors numerically
        // matching SunplusIT denylisted numbers like 0x02 Exposure).
        for selector in [
            MSXU_EXPOSURE,
            MSXU_FACE_AUTHENTICATION,
            MSXU_METADATA,
            MSXU_IR_TORCH,
            0x03,
            0x0E,
            0x0F,
            0x16,
        ] {
            assert_eq!(
                check_emitter_write_allowed(0x3277, 0x0059, &MS_CAMERA_CONTROL_XU, selector),
                Ok(())
            );
        }

        // SunplusIT isolated IR LED / firmware torch XU selector 2 (even under
        // SunplusIT VID 0x1BCF on a non-DFU camera PID).
        assert_eq!(
            check_emitter_write_allowed(SUNPLUS_USB_VID, 0x2B95, &SUNPLUS_IR_LED_XU, 0x02),
            Ok(())
        );

        // Realtek ISP XU selector 0x0E (Mirametrix IR LED) and shutter controls.
        for selector in [0x0D, 0x0E, 0x10] {
            assert_eq!(
                check_emitter_write_allowed(0x5986, 0x1141, &REALTEK_ISP_EXT_XU, selector),
                Ok(())
            );
        }

        // Non-denylisted third-party vendor unit (e.g. Logitech BRIO).
        for selector in 1u8..=16 {
            assert_eq!(
                check_emitter_write_allowed(0x046D, 0x085E, &LOGITECH_VENDOR_XU, selector),
                Ok(())
            );
        }
    }

    #[test]
    fn real_descriptor_fixtures_classify_safe_and_denylisted_units_correctly() {
        let asus = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/asus".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&asus, 14, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );
        assert_eq!(
            check_identity_write_allowed(&asus, 10, 0x0A),
            Err(UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0A })
        );
        assert_eq!(
            check_identity_write_allowed(&asus, 10, 0x0B),
            Err(UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0B })
        );

        let t480_ir = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/bison-5986-1141.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x5986,
            pid: 0x1141,
            serial: None,
            usb_devpath: "/devices/test/t480-ir".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&t480_ir, 8, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );
        assert_eq!(check_identity_write_allowed(&t480_ir, 6, 0x0E), Ok(()));
        assert_eq!(
            check_identity_write_allowed(&t480_ir, 4, 0x0A),
            Err(UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0A })
        );

        let t480_rgb = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/bison-5986-2113.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x5986,
            pid: 0x2113,
            serial: None,
            usb_devpath: "/devices/test/t480-rgb".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&t480_rgb, 4, 0x09),
            Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                guid: SUNPLUS_PRIMARY_XU_1,
                selector: 0x09,
            })
        );
        assert_eq!(
            check_identity_write_allowed(&t480_rgb, 4, 0x0E),
            Err(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                guid: SUNPLUS_PRIMARY_XU_1,
                selector: 0x0E,
            })
        );
        assert_eq!(
            check_identity_write_allowed(&t480_rgb, 4, 0x03),
            Err(UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                guid: SUNPLUS_PRIMARY_XU_1,
                selector: 0x03,
            })
        );
        assert_eq!(check_identity_write_allowed(&t480_rgb, 4, 0x1C), Ok(()));
        assert_eq!(check_identity_write_allowed(&t480_rgb, 3, 0x03), Ok(()));

        let nexigo_rgb = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x3443,
            pid: 0xC803,
            serial: None,
            usb_devpath: "/devices/test/nexigo-rgb".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&nexigo_rgb, 3, 0x01),
            Err(UnsafeXuTarget::SonixVendorXu { selector: 0x01 })
        );
        let nexigo_ir = CameraIdentity {
            interface_number: 2,
            ..nexigo_rgb
        };
        assert_eq!(
            check_identity_write_allowed(&nexigo_ir, 4, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );

        let nexigo_930d_rgb = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/nexigo-3443-930d.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x3443,
            pid: 0x930D,
            serial: None,
            usb_devpath: "/devices/test/nexigo-930d-rgb".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&nexigo_930d_rgb, 3, 0x01),
            Err(UnsafeXuTarget::SonixVendorXu { selector: 0x01 })
        );
        let nexigo_930d_ir = CameraIdentity {
            interface_number: 2,
            ..nexigo_930d_rgb
        };
        assert_eq!(
            check_identity_write_allowed(&nexigo_930d_ir, 4, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );

        let brio = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors")
                .to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x046D,
            pid: 0x085E,
            serial: None,
            usb_devpath: "/devices/test/brio".into(),
        };
        // MS-XU Unit 12 selectors 0x06 (Face Auth) and 0x09 (Metadata) remain allowed.
        assert_eq!(
            check_identity_write_allowed(&brio, 12, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );
        assert_eq!(
            check_identity_write_allowed(&brio, 12, MSXU_METADATA),
            Ok(())
        );
        // Unit 6: AIT/SigmaStar DFU/Flash XU ({23E49ED0-...}) blocks 0x03 and
        // 0x04 while keeping safe selectors such as 0x0A (GetFwVersion) open.
        assert_eq!(
            check_identity_write_allowed(&brio, 6, 0x03),
            Err(UnsafeXuTarget::AitDfuFlashSelector { selector: 0x03 })
        );
        assert_eq!(
            check_identity_write_allowed(&brio, 6, 0x04),
            Err(UnsafeXuTarget::AitDfuFlashSelector { selector: 0x04 })
        );
        assert_eq!(check_identity_write_allowed(&brio, 6, 0x0A), Ok(()));
        // Unit 9: Logitech BRIO Raw EEPROM XU ({1F5D4CA9-...}) blocks 0x03 and
        // 0x04 while leaving non-EEPROM selectors such as 0x01 open.
        assert_eq!(
            check_identity_write_allowed(&brio, 9, 0x03),
            Err(UnsafeXuTarget::LogitechBrioEepromSelector { selector: 0x03 })
        );
        assert_eq!(
            check_identity_write_allowed(&brio, 9, 0x04),
            Err(UnsafeXuTarget::LogitechBrioEepromSelector { selector: 0x04 })
        );
        assert_eq!(check_identity_write_allowed(&brio, 9, 0x01), Ok(()));
        // Unit 11: Logitech BRIO Reset XU ({FFE52D21-...}) blocks 0x11 (reboot)
        // while leaving non-reset selectors such as 0x09 open.
        assert_eq!(
            check_identity_write_allowed(&brio, 11, 0x11),
            Err(UnsafeXuTarget::LogitechBrioDeviceResetSelector { selector: 0x11 })
        );
        assert_eq!(check_identity_write_allowed(&brio, 11, 0x09), Ok(()));
        // Other BRIO vendor units (including unit 10 {49E40215} sel 0x0E) remain allowed.
        assert_eq!(check_identity_write_allowed(&brio, 10, 0x0E), Ok(()));
        for vendor_unit in [8u8, 10, 14, 21] {
            assert_eq!(
                check_identity_write_allowed(&brio, vendor_unit, 0x01),
                Ok(()),
                "Logitech BRIO vendor unit {vendor_unit} must not be denylisted"
            );
        }
    }

    #[test]
    fn malformed_descriptors_and_absent_units_fail_closed_as_unresolved_unit() {
        // 1. Empty descriptors.
        let empty = CameraIdentity {
            descriptors: Vec::new(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/empty".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&empty, 14, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::UnresolvedUnit { unit_id: 14 })
        );

        // 2. Truncated descriptor blob (cut mid-XU).
        let mut truncated = include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec();
        truncated.truncate(40);
        let truncated_id = CameraIdentity {
            descriptors: truncated,
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/truncated".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&truncated_id, 14, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::UnresolvedUnit { unit_id: 14 })
        );

        // 3. Valid descriptors, inactive/unscoped configuration value.
        let wrong_cfg = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec(),
            active_configuration: 2,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/wrong-cfg".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&wrong_cfg, 14, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::UnresolvedUnit { unit_id: 14 })
        );

        // 4. Valid descriptors and configuration, absent unit_id on this interface.
        let asus = CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/asus-absent".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&asus, 4, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::UnresolvedUnit { unit_id: 4 })
        );
        assert_eq!(
            check_identity_write_allowed(&asus, 99, 0x01),
            Err(UnsafeXuTarget::UnresolvedUnit { unit_id: 99 })
        );

        // 5. DFU bootloader refusal still takes precedence over empty descriptors.
        let dfu_empty = CameraIdentity {
            vid: SUNPLUS_USB_VID,
            pid: 0x0B1D,
            ..empty
        };
        assert_eq!(
            check_identity_write_allowed(&dfu_empty, 14, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::DfuBootloader {
                vid: SUNPLUS_USB_VID,
                pid: 0x0B1D,
            })
        );
    }

    #[test]
    fn duplicate_unit_ids_fail_closed_when_any_matching_unit_is_denylisted() {
        // Synthetic single-configuration descriptor where VideoControl iface 0
        // declares two Extension Units both claiming bUnitID = 14: MS-XU first,
        // Sonix Vendor XU second.
        let mut desc = vec![
            // Device descriptor (18 B), bNumConfigurations = 1
            18, 0x01, 0x00, 0x02, 0xEF, 0x02, 0x01, 64, 0x77, 0x32, 0x59, 0x00, 0x00, 0x01, 0, 0, 0,
            1, // Configuration descriptor (9 B), bConfigurationValue = 1
            9, 0x02, 0, 0, 1, 1, 0, 0x80, 50,
            // VideoControl Interface 0 descriptor (9 B): class 0x0E, subclass 0x01
            9, 0x04, 0, 0, 0, 0x0E, 0x01, 0, 0,
        ];
        for guid in [MS_CAMERA_CONTROL_XU, SONIX_VENDOR_XU] {
            let mut xu = Vec::with_capacity(27);
            xu.push(27); // bLength
            xu.push(0x24); // CS_INTERFACE
            xu.push(0x06); // VC_EXTENSION_UNIT
            xu.push(14); // bUnitID
            xu.extend_from_slice(&guid);
            xu.push(2); // bNumControls
            xu.push(1); // bNrInPins
            xu.push(1); // baSourceID[0]
            xu.push(2); // bControlSize
            xu.extend_from_slice(&[0x20, 0x01]); // selectors 0x06 and 0x09
            xu.push(0); // iExtension
            desc.extend_from_slice(&xu);
        }

        let id = CameraIdentity {
            descriptors: desc,
            active_configuration: 1,
            interface_number: 0,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/test/dup-unit".into(),
        };
        assert_eq!(
            check_identity_write_allowed(&id, 14, MSXU_FACE_AUTHENTICATION),
            Err(UnsafeXuTarget::SonixVendorXu {
                selector: MSXU_FACE_AUTHENTICATION
            })
        );
    }

    #[test]
    fn display_messages_are_share_safe_and_cite_safety_boundary() {
        let cases = [
            (
                UnsafeXuTarget::DfuBootloader {
                    vid: SUNPLUS_USB_VID,
                    pid: 0x0B1D,
                },
                &["1bcf:0b1d", "DFU bootloader", "#159"][..],
            ),
            (
                UnsafeXuTarget::DfuBootloader {
                    vid: HP_USB_VID,
                    pid: 0x714B,
                },
                &["03f0:714b", "DFU bootloader", "#159"][..],
            ),
            (
                UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0A },
                &["1229A78C-47B4-4094-B0CE-DB07386FB938", "0x0a", "#159"][..],
            ),
            (
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x0E,
                },
                &[
                    "63610682-5070-49AB-B8CC-B3855E8D221D",
                    "0x0e",
                    "SPI flash",
                    "#159",
                ][..],
            ),
            (
                UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                    guid: SUNPLUS_PRIMARY_XU_2_SWAPPED,
                    selector: 0x1B,
                },
                &[
                    "0FB885C3-68C2-4547-90F7-8F47579D95FC",
                    "0x1b",
                    "ASIC",
                    "#159",
                ][..],
            ),
            (
                UnsafeXuTarget::SonixVendorXu { selector: 0x01 },
                &["28F03370-6311-4A2E-BA2C-6890EB334016", "0x01", "#159"][..],
            ),
            (
                UnsafeXuTarget::AitDfuFlashSelector { selector: 0x04 },
                &[
                    "23E49ED0-1178-4F31-AE52-D2FB8A8D3B48",
                    "0x04",
                    "burn",
                    "#159",
                ][..],
            ),
            (
                UnsafeXuTarget::LogitechBrioEepromSelector { selector: 0x04 },
                &[
                    "1F5D4CA9-DE11-4487-840D-50933C8EC8D1",
                    "0x04",
                    "EEPROM",
                    "#159",
                ][..],
            ),
            (
                UnsafeXuTarget::LogitechBrioDeviceResetSelector { selector: 0x11 },
                &[
                    "FFE52D21-8030-4E2C-82D9-F587D00540BD",
                    "0x11",
                    "reboot",
                    "#159",
                ][..],
            ),
            (
                UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x0D,
                },
                &["413c:c015", "unit 6", "0x0d", "flash", "#159"][..],
            ),
            (
                UnsafeXuTarget::DellWb7022ResetSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x01,
                },
                &["413c:c015", "unit 6", "0x01", "resetUVC", "#159"][..],
            ),
            (
                UnsafeXuTarget::UnresolvedUnit { unit_id: 14 },
                &["unit 14", "active USB descriptors", "#159"][..],
            ),
        ];
        for (target, needles) in cases {
            let msg = target.to_string();
            assert!(!msg.contains('\u{2014}'), "no em dash in {msg}");
            for needle in needles {
                assert!(msg.contains(needle), "{target:?} missing {needle:?}: {msg}");
            }
        }
    }

    #[test]
    fn dell_wb7022_unit6_blocks_flash_and_reset_selectors_only() {
        // Exhaustive check across all 256 selectors on Dell WB7022 Unit 6.
        for selector in 0u8..=u8::MAX {
            let expected = match selector {
                0x03 | 0x04 | 0x0D => Err(UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector,
                }),
                0x01 => Err(UnsafeXuTarget::DellWb7022ResetSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector,
                }),
                _ => Ok(()),
            };
            assert_eq!(
                check_unit_id_write_allowed(
                    DELL_USB_VID,
                    DELL_WB7022_USB_PID,
                    DELL_WB7022_VENDOR_UNIT_ID,
                    selector,
                ),
                expected,
                "Dell WB7022 Unit 6 selector {selector:#04x}"
            );
        }

        // Negative controls: other units on Dell WB7022 remain unaffected.
        for unit_id in 0u8..=u8::MAX {
            if unit_id == DELL_WB7022_VENDOR_UNIT_ID {
                continue;
            }
            for selector in [0x01u8, 0x03, 0x04, 0x0D] {
                assert_eq!(
                    check_unit_id_write_allowed(
                        DELL_USB_VID,
                        DELL_WB7022_USB_PID,
                        unit_id,
                        selector,
                    ),
                    Ok(()),
                    "Dell WB7022 non-matching unit {unit_id} selector {selector:#04x} must pass"
                );
            }
        }

        // Negative controls: non-matching VID:PIDs on Unit 6 remain unaffected.
        for (vid, pid) in [
            (DELL_USB_VID, 0xC014),
            (DELL_USB_VID, 0xC016),
            (DELL_USB_VID, 0x0000),
            (0x046D, DELL_WB7022_USB_PID),
            (0x046D, 0x085E),
            (0x3277, 0x0059),
        ] {
            for selector in [0x01u8, 0x03, 0x04, 0x0D] {
                assert_eq!(
                    check_unit_id_write_allowed(vid, pid, DELL_WB7022_VENDOR_UNIT_ID, selector),
                    Ok(()),
                    "non-WB7022 {vid:04x}:{pid:04x} Unit 6 selector {selector:#04x} must pass"
                );
            }
        }
    }

    #[test]
    fn dell_wb7022_identity_check_enforces_unit6_rule_with_and_without_descriptors() {
        const CHICONY_SYNTHETIC_XU: [u8; 16] = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
            0xF0, 0x01,
        ];
        let mut desc = vec![
            // Device descriptor (18 B), bNumConfigurations = 1, VID=413C PID=C015
            18, 0x01, 0x00, 0x02, 0xEF, 0x02, 0x01, 64, 0x3C, 0x41, 0x15, 0xC0, 0x00, 0x01, 0, 0, 0,
            1, // Configuration descriptor (9 B), bConfigurationValue = 1
            9, 0x02, 0, 0, 1, 1, 0, 0x80, 50,
            // VideoControl Interface 0 descriptor (9 B): class 0x0E, subclass 0x01
            9, 0x04, 0, 0, 0, 0x0E, 0x01, 0, 0,
        ];
        for (unit_id, guid) in [
            (DELL_WB7022_VENDOR_UNIT_ID, CHICONY_SYNTHETIC_XU),
            (12u8, MS_CAMERA_CONTROL_XU),
        ] {
            let mut xu = Vec::with_capacity(27);
            xu.push(27); // bLength
            xu.push(0x24); // CS_INTERFACE
            xu.push(0x06); // VC_EXTENSION_UNIT
            xu.push(unit_id); // bUnitID
            xu.extend_from_slice(&guid);
            xu.push(4); // bNumControls
            xu.push(1); // bNrInPins
            xu.push(1); // baSourceID[0]
            xu.push(2); // bControlSize
            xu.extend_from_slice(&[0xFF, 0xFF]); // all selectors advertised
            xu.push(0); // iExtension
            desc.extend_from_slice(&xu);
        }

        let wb7022 = CameraIdentity {
            descriptors: desc.clone(),
            active_configuration: 1,
            interface_number: 0,
            vid: DELL_USB_VID,
            pid: DELL_WB7022_USB_PID,
            serial: None,
            usb_devpath: "/devices/test/dell-wb7022".into(),
        };

        // Blocked flash and reset selectors on Unit 6.
        for selector in [0x03u8, 0x04, 0x0D] {
            assert_eq!(
                check_identity_write_allowed(&wb7022, DELL_WB7022_VENDOR_UNIT_ID, selector),
                Err(UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector,
                })
            );
        }
        assert_eq!(
            check_identity_write_allowed(&wb7022, DELL_WB7022_VENDOR_UNIT_ID, 0x01),
            Err(UnsafeXuTarget::DellWb7022ResetSelector {
                unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                selector: 0x01,
            })
        );

        // Safe selectors on Unit 6 (e.g. 0x02) and MS-XU Unit 12 remain allowed.
        assert_eq!(
            check_identity_write_allowed(&wb7022, DELL_WB7022_VENDOR_UNIT_ID, 0x02),
            Ok(())
        );
        assert_eq!(
            check_identity_write_allowed(&wb7022, 12, MSXU_FACE_AUTHENTICATION),
            Ok(())
        );
        assert_eq!(check_identity_write_allowed(&wb7022, 12, 0x01), Ok(()));

        // Non-matching PID with identical descriptors is unaffected on Unit 6.
        let other_dell = CameraIdentity {
            descriptors: desc,
            active_configuration: 1,
            interface_number: 0,
            vid: DELL_USB_VID,
            pid: 0xC016,
            serial: None,
            usb_devpath: "/devices/test/dell-other".into(),
        };
        for selector in [0x01u8, 0x03, 0x04, 0x0D] {
            assert_eq!(
                check_identity_write_allowed(&other_dell, DELL_WB7022_VENDOR_UNIT_ID, selector),
                Ok(())
            );
        }

        // Even with empty/missing descriptors, WB7022 Unit 6 flash/reset rules
        // still fire before UnresolvedUnit, while safe selectors fail closed as
        // UnresolvedUnit.
        let wb7022_empty = CameraIdentity {
            descriptors: Vec::new(),
            ..wb7022
        };
        assert_eq!(
            check_identity_write_allowed(&wb7022_empty, DELL_WB7022_VENDOR_UNIT_ID, 0x03),
            Err(UnsafeXuTarget::DellWb7022FlashSelector {
                unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                selector: 0x03,
            })
        );
        assert_eq!(
            check_identity_write_allowed(&wb7022_empty, DELL_WB7022_VENDOR_UNIT_ID, 0x01),
            Err(UnsafeXuTarget::DellWb7022ResetSelector {
                unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                selector: 0x01,
            })
        );
        assert_eq!(
            check_identity_write_allowed(&wb7022_empty, DELL_WB7022_VENDOR_UNIT_ID, 0x02),
            Err(UnsafeXuTarget::UnresolvedUnit {
                unit_id: DELL_WB7022_VENDOR_UNIT_ID,
            })
        );
    }
}
