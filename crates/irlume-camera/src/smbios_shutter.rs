// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Passive, read-only Lenovo SMBIOS Type 11 (OEM Strings) camera privacy
//! shutter classification.
//!
//! Lenovo laptop firmware publishes camera shutter capability tokens in SMBIOS
//! Type 11 OEM Strings (`CAM_ST_NO`, `CAM_ST_ME`, `CAM_ST_EL`, `CAM_ST_EA`).
//! Linux exposes that table read-only at
//! `/sys/firmware/dmi/entries/11-0/raw`.
//!
//! This classification is strictly advisory (for `irlume doctor` diagnostics
//! and user-facing `Error::PrivacyShutter` guidance). It performs zero USB or
//! V4L2 I/O and never weakens or overrides live `V4L2_CID_PRIVACY` fail-closed
//! checks.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// DMTF SMBIOS structure type for OEM Strings (DSP0134 section 7.12).
pub const SMBIOS_TYPE_OEM_STRINGS: u8 = 11;

/// Minimum formatted section length of an SMBIOS Type 11 header:
/// `Type` (1) + `Length` (1) + `Handle` (2) + `Count` (1).
pub const SMBIOS_TYPE11_MIN_HEADER_LEN: usize = 5;

/// Defensive upper bound on reading `firmware/dmi/entries/11-0/raw`.
pub const MAX_SMBIOS_TYPE11_BYTES: usize = 64 * 1024;

/// Relative path under sysfs (`hostfs::sys_root()`) for SMBIOS Type 11 raw
/// structure bytes.
pub const SMBIOS_TYPE11_SYSFS_REL: &str = "firmware/dmi/entries/11-0/raw";

/// Advisory camera privacy shutter capability reported in Lenovo SMBIOS
/// Type 11 OEM Strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbiosCameraShutter {
    /// `CAM_ST_NO`: firmware reports no camera privacy shutter.
    None,
    /// `CAM_ST_ME`: physical sliding/mechanical camera privacy shutter.
    Mechanical,
    /// `CAM_ST_EL`: electronic camera privacy shutter (keyboard key or switch).
    Electronic,
    /// `CAM_ST_EA`: electronic camera privacy shutter with actuator.
    ElectronicAuto,
}

impl SmbiosCameraShutter {
    /// Canonical SMBIOS Type 11 OEM string token for this shutter class.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::None => "CAM_ST_NO",
            Self::Mechanical => "CAM_ST_ME",
            Self::Electronic => "CAM_ST_EL",
            Self::ElectronicAuto => "CAM_ST_EA",
        }
    }

    /// Short share-safe human label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mechanical => "mechanical shutter",
            Self::Electronic => "electronic shutter",
            Self::ElectronicAuto => "electronic shutter with actuator",
        }
    }

    /// Actionable user-facing guidance appended when live `V4L2_CID_PRIVACY`
    /// refuses capture. Returns `None` when firmware reports no shutter.
    #[must_use]
    pub const fn privacy_refusal_hint(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Mechanical => Some("slide the physical camera shutter open"),
            Self::Electronic | Self::ElectronicAuto => {
                Some("toggle the keyboard camera privacy key or shutter switch")
            }
        }
    }
}

fn match_lenovo_shutter_token(raw: &[u8]) -> Option<SmbiosCameraShutter> {
    let trimmed = raw.trim_ascii();
    match trimmed {
        b"CAM_ST_NO" => Some(SmbiosCameraShutter::None),
        b"CAM_ST_ME" => Some(SmbiosCameraShutter::Mechanical),
        b"CAM_ST_EL" => Some(SmbiosCameraShutter::Electronic),
        b"CAM_ST_EA" => Some(SmbiosCameraShutter::ElectronicAuto),
        _ => None,
    }
}

/// Parses an SMBIOS Type 11 (OEM Strings) raw structure buffer and returns the
/// Lenovo camera shutter classification if present.
///
/// Validates the DMTF DSP0134 structure header (`type == 11`, `length >= 5`,
/// buffer bounded to [`MAX_SMBIOS_TYPE11_BYTES`]), walks the NUL-terminated
/// unformatted string section up to the mandatory double-NUL terminator, and
/// verifies that the parsed string count matches the header `Count` byte at
/// offset 4. Any malformed, truncated, count-mismatched, non-Type-11,
/// oversized, or non-Lenovo buffer returns `None`.
#[must_use]
pub fn parse_smbios_type11_shutter(bytes: &[u8]) -> Option<SmbiosCameraShutter> {
    if bytes.len() > MAX_SMBIOS_TYPE11_BYTES || bytes.len() < SMBIOS_TYPE11_MIN_HEADER_LEN {
        return None;
    }
    if bytes[0] != SMBIOS_TYPE_OEM_STRINGS {
        return None;
    }
    let header_len = usize::from(bytes[1]);
    if header_len < SMBIOS_TYPE11_MIN_HEADER_LEN || bytes.len() < header_len + 2 {
        return None;
    }
    let declared_count = usize::from(bytes[4]);
    if declared_count == 0 {
        return None;
    }

    let mut pos = header_len;
    // Empty unformatted string-set is encoded as two NUL bytes immediately
    // following the formatted section (DMTF DSP0134 section 6.1.3).
    if bytes[pos] == 0 {
        return None;
    }

    let mut found: Option<SmbiosCameraShutter> = None;
    let mut parsed_count = 0usize;
    while pos < bytes.len() {
        let rel_nul = bytes[pos..].iter().position(|&b| b == 0)?;
        let segment = &bytes[pos..pos + rel_nul];
        parsed_count += 1;
        if let Some(shutter) = match_lenovo_shutter_token(segment) {
            if let Some(previous) = found {
                if previous != shutter {
                    // Conflicting Lenovo shutter tokens: fail closed to unknown.
                    return None;
                }
            } else {
                found = Some(shutter);
            }
        }
        pos += rel_nul + 1;
        match bytes.get(pos) {
            Some(&0) => {
                if parsed_count == declared_count {
                    return found;
                }
                return None;
            }
            Some(_) => {}
            None => return None,
        }
    }
    None
}

/// Reads and parses `<sys_root>/firmware/dmi/entries/11-0/raw` with a bounded
/// read (`<= 64 KiB`), returning `None` cleanly when the file is missing,
/// unreadable, oversized, or contains no recognized Lenovo shutter token.
#[must_use]
pub fn read_smbios_camera_shutter_from(sys_root: &Path) -> Option<SmbiosCameraShutter> {
    let path = sys_root.join(SMBIOS_TYPE11_SYSFS_REL);
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let limit = (MAX_SMBIOS_TYPE11_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_SMBIOS_TYPE11_BYTES {
        return None;
    }
    parse_smbios_type11_shutter(&buf)
}

/// Passively reads the Lenovo SMBIOS Type 11 camera privacy shutter hint from
/// sysfs (`<sys_root>/firmware/dmi/entries/11-0/raw`).
///
/// Honors `hostfs::sys_root()` so unit tests read their installed fixture tree
/// rather than the real host `/sys`. Returns `None` on non-Lenovo systems or
/// whenever DMI sysfs entries are absent or unreadable.
#[must_use]
pub fn smbios_camera_shutter() -> Option<SmbiosCameraShutter> {
    let sys_root = crate::hostfs::sys_root();
    read_smbios_camera_shutter_from(&sys_root)
}

/// Advisory reader for error-message enrichment: identical to
/// [`smbios_camera_shutter`] in production, and returns `None` cleanly in unit
/// tests that did not install a `hostfs` fixture (never reading real host
/// `/sys`).
pub(crate) fn advisory_smbios_camera_shutter() -> Option<SmbiosCameraShutter> {
    let sys_root = crate::hostfs::sys_root_if_installed()?;
    read_smbios_camera_shutter_from(&sys_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_type11_table(strings: &[&[u8]]) -> Vec<u8> {
        let count = u8::try_from(strings.len()).unwrap_or(u8::MAX);
        let mut out = vec![SMBIOS_TYPE_OEM_STRINGS, 5, 0x0B, 0x00, count];
        if strings.is_empty() {
            out.extend_from_slice(&[0, 0]);
            return out;
        }
        for s in strings {
            out.extend_from_slice(s);
            out.push(0);
        }
        out.push(0);
        out
    }

    #[test]
    fn parses_all_four_lenovo_shutter_tokens_in_multi_string_tables() {
        let cases = [
            (
                b"CAM_ST_NO".as_slice(),
                SmbiosCameraShutter::None,
                "CAM_ST_NO",
                None,
            ),
            (
                b"CAM_ST_ME".as_slice(),
                SmbiosCameraShutter::Mechanical,
                "CAM_ST_ME",
                Some("slide the physical camera shutter open"),
            ),
            (
                b"CAM_ST_EL".as_slice(),
                SmbiosCameraShutter::Electronic,
                "CAM_ST_EL",
                Some("toggle the keyboard camera privacy key or shutter switch"),
            ),
            (
                b"CAM_ST_EA".as_slice(),
                SmbiosCameraShutter::ElectronicAuto,
                "CAM_ST_EA",
                Some("toggle the keyboard camera privacy key or shutter switch"),
            ),
        ];

        for (token_bytes, expected, token_str, expected_hint) in cases {
            let table = build_type11_table(&[b"Lenovo OEM String", token_bytes, b"FPR_YES"]);
            assert_eq!(parse_smbios_type11_shutter(&table), Some(expected));
            assert_eq!(expected.token(), token_str);
            assert_eq!(expected.privacy_refusal_hint(), expected_hint);
        }
    }

    #[test]
    fn rejects_malformed_truncated_wrong_type_and_oversized_tables() {
        // Wrong SMBIOS type (Type 1 System Information instead of Type 11).
        let mut wrong_type = build_type11_table(&[b"CAM_ST_ME"]);
        wrong_type[0] = 1;
        assert_eq!(parse_smbios_type11_shutter(&wrong_type), None);

        // Truncated header (< 5 bytes).
        assert_eq!(parse_smbios_type11_shutter(&[]), None);
        assert_eq!(parse_smbios_type11_shutter(&[11, 5, 0, 0]), None);

        // Header length < 5 or exceeding total length.
        let mut short_hdr = build_type11_table(&[b"CAM_ST_ME"]);
        short_hdr[1] = 4;
        assert_eq!(parse_smbios_type11_shutter(&short_hdr), None);

        let mut huge_hdr = build_type11_table(&[b"CAM_ST_ME"]);
        huge_hdr[1] = 200;
        assert_eq!(parse_smbios_type11_shutter(&huge_hdr), None);

        // Missing final double-NUL terminator (truncated right after single NUL).
        let mut missing_double_nul = build_type11_table(&[b"CAM_ST_ME"]);
        missing_double_nul.pop();
        assert_eq!(parse_smbios_type11_shutter(&missing_double_nul), None);

        // Missing single NUL inside string payload.
        let no_nul = vec![
            11, 5, 0, 0, 1, b'C', b'A', b'M', b'_', b'S', b'T', b'_', b'M', b'E',
        ];
        assert_eq!(parse_smbios_type11_shutter(&no_nul), None);

        // Empty OEM string set and non-Lenovo OEM strings -> None.
        assert_eq!(parse_smbios_type11_shutter(&build_type11_table(&[])), None);
        assert_eq!(
            parse_smbios_type11_shutter(&build_type11_table(&[
                b"Dell System",
                b"HP Platform",
                b"CAM_ST_ME_EXTRA",
            ])),
            None
        );

        // Conflicting tokens in the same table fail closed to None.
        assert_eq!(
            parse_smbios_type11_shutter(&build_type11_table(&[b"CAM_ST_ME", b"CAM_ST_EL"])),
            None
        );

        // Declared Count mismatch (fewer, more, or zero declared strings) -> None.
        let mut fewer_than_declared = build_type11_table(&[b"CAM_ST_ME"]);
        fewer_than_declared[4] = 2;
        assert_eq!(parse_smbios_type11_shutter(&fewer_than_declared), None);

        let mut more_than_declared = build_type11_table(&[b"Lenovo OEM", b"CAM_ST_ME"]);
        more_than_declared[4] = 1;
        assert_eq!(parse_smbios_type11_shutter(&more_than_declared), None);

        let mut zero_declared = build_type11_table(&[b"CAM_ST_ME"]);
        zero_declared[4] = 0;
        assert_eq!(parse_smbios_type11_shutter(&zero_declared), None);

        // Oversized buffer (> 64 KiB) is rejected.
        let mut oversized = vec![11, 5, 0, 0, 1];
        oversized.extend(std::iter::repeat_n(b'A', MAX_SMBIOS_TYPE11_BYTES));
        oversized.extend_from_slice(b"\0CAM_ST_ME\0\0");
        assert!(oversized.len() > MAX_SMBIOS_TYPE11_BYTES);
        assert_eq!(parse_smbios_type11_shutter(&oversized), None);
    }

    #[test]
    fn hostfs_fixture_isolation_reads_fixture_and_handles_missing_or_oversized_files() {
        // Missing DMI file in an empty fixture -> None cleanly.
        {
            let _fixture = crate::hostfs::test::empty_fixture();
            assert_eq!(smbios_camera_shutter(), None);
            assert_eq!(advisory_smbios_camera_shutter(), None);
        }

        // Populated fixture with Lenovo CAM_ST_EL.
        {
            let _fixture = crate::hostfs::test::fixture_with(|_, sys| {
                let raw_path = sys.join(SMBIOS_TYPE11_SYSFS_REL);
                std::fs::create_dir_all(raw_path.parent().unwrap()).unwrap();
                std::fs::write(&raw_path, build_type11_table(&[b"ThinkPad", b"CAM_ST_EL"]))
                    .unwrap();
            });
            assert_eq!(
                smbios_camera_shutter(),
                Some(SmbiosCameraShutter::Electronic)
            );
            assert_eq!(
                advisory_smbios_camera_shutter(),
                Some(SmbiosCameraShutter::Electronic)
            );
        }

        // Oversized file (> 64 KiB) in fixture -> None without unbounded read.
        {
            let _fixture = crate::hostfs::test::fixture_with(|_, sys| {
                let raw_path = sys.join(SMBIOS_TYPE11_SYSFS_REL);
                std::fs::create_dir_all(raw_path.parent().unwrap()).unwrap();
                let mut oversized = vec![11, 5, 0, 0, 1];
                oversized.extend(std::iter::repeat_n(b'X', MAX_SMBIOS_TYPE11_BYTES + 16));
                oversized.extend_from_slice(b"\0\0");
                std::fs::write(&raw_path, oversized).unwrap();
            });
            assert_eq!(smbios_camera_shutter(), None);
        }

        // Without hostfs roots installed, smbios_camera_shutter refuses the host
        // while advisory_smbios_camera_shutter quietly returns None.
        assert_eq!(advisory_smbios_camera_shutter(), None);
        let refused = std::panic::catch_unwind(smbios_camera_shutter);
        assert!(
            refused.is_err(),
            "smbios_camera_shutter must never read host /sys without hostfs roots"
        );
    }
}
