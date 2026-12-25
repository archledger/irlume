#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The passive Lenovo SMBIOS Type 11 (OEM Strings) camera privacy shutter
//! parser (`crates/irlume-camera/src/smbios_shutter.rs`).
//!
//! `irlumed` and `irlume doctor` read `/sys/firmware/dmi/entries/11-0/raw`
//! (firmware-supplied bytes). The parser must remain bounded, deterministic,
//! and panic-free on arbitrary byte strings, and fail closed on malformed,
//! truncated, count-mismatched, oversized, or conflicting-token tables.

use irlume_camera::smbios_shutter::{
    parse_smbios_type11_shutter, SmbiosCameraShutter, MAX_SMBIOS_TYPE11_BYTES,
    SMBIOS_TYPE11_MIN_HEADER_LEN, SMBIOS_TYPE_OEM_STRINGS,
};
use libfuzzer_sys::fuzz_target;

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

fn check_raw(bytes: &[u8]) -> Option<SmbiosCameraShutter> {
    let first = parse_smbios_type11_shutter(bytes);
    let second = parse_smbios_type11_shutter(bytes);
    assert_eq!(
        first, second,
        "SMBIOS Type 11 parsing must be deterministic"
    );
    if let Some(shutter) = first {
        assert!(bytes.len() >= SMBIOS_TYPE11_MIN_HEADER_LEN + 2);
        assert!(bytes.len() <= MAX_SMBIOS_TYPE11_BYTES);
        assert_eq!(bytes[0], SMBIOS_TYPE_OEM_STRINGS);
        assert!(!shutter.token().is_empty());
        assert!(!shutter.label().is_empty());
        assert_eq!(
            shutter.privacy_refusal_hint().is_some(),
            shutter != SmbiosCameraShutter::None
        );
    }
    first
}

fuzz_target!(|data: &[u8]| {
    let _ = check_raw(data);

    // Frame bounded fuzzer bytes as valid SMBIOS Type 11 OEM strings so
    // libFuzzer reaches string-set walking, trimming, and conflict handling.
    let bounded = &data[..data.len().min(4096)];
    let raw_segments: Vec<&[u8]> = bounded
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .take(16)
        .collect();
    let framed = build_type11_table(&raw_segments);
    let _ = check_raw(&framed);

    // Independent oracle: non-matching OEM strings (`OEM:` prefix) plus one
    // known shutter token must always decode to that exact shutter class.
    let all_shutters = [
        SmbiosCameraShutter::None,
        SmbiosCameraShutter::Mechanical,
        SmbiosCameraShutter::Electronic,
        SmbiosCameraShutter::ElectronicAuto,
    ];
    let pick = usize::from(data.first().copied().unwrap_or(0)) % all_shutters.len();
    let expected = all_shutters[pick];
    let pad_before = usize::from(data.get(1).copied().unwrap_or(0) & 3);
    let pad_after = usize::from((data.get(1).copied().unwrap_or(0) >> 2) & 3);
    let mut padded_token = vec![b' '; pad_before];
    padded_token.extend_from_slice(expected.token().as_bytes());
    padded_token.extend(std::iter::repeat_n(b'\t', pad_after));

    let prefixed_storage: Vec<Vec<u8>> = raw_segments
        .iter()
        .map(|seg| {
            let mut v = Vec::with_capacity(4 + seg.len());
            v.extend_from_slice(b"OEM:");
            v.extend_from_slice(seg);
            v
        })
        .collect();
    let mut oracle_strings: Vec<&[u8]> = prefixed_storage.iter().map(Vec::as_slice).collect();
    oracle_strings.push(&padded_token);
    let oracle_buf = build_type11_table(&oracle_strings);
    assert_eq!(
        check_raw(&oracle_buf),
        Some(expected),
        "valid Type 11 table with one shutter token must decode cleanly"
    );

    // Conflicting tokens in one table must always fail closed to None.
    let other = all_shutters[(pick + 1) % all_shutters.len()];
    oracle_strings.push(other.token().as_bytes());
    let conflict_buf = build_type11_table(&oracle_strings);
    assert_eq!(
        check_raw(&conflict_buf),
        None,
        "conflicting Lenovo shutter tokens must fail closed"
    );
});
