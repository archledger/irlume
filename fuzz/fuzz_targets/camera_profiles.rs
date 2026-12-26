#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The strict schema v1/v2/v3 camera profile TOML parser
//! (`crates/irlume-camera/src/profiles.rs`, ADR-0023, ADR-0045 Phase 2).
//!
//! `irlumed` loads camera profiles at startup as root. Arbitrary UTF-8 inputs
//! must parse or fail closed deterministically without filesystem I/O, panics,
//! or stack overflows, enforcing schema bounds, unknown-key rejection, and
//! filename/identity agreement.

use irlume_camera::profiles::{
    parse_profile_str, resolve_capture_preferences, ResolvedCapturePreferences, MAX_PROFILE_BYTES,
    MAX_STRING_BYTES, PROFILE_SCHEMA_VERSION_V1, PROFILE_SCHEMA_VERSION_V2,
    PROFILE_SCHEMA_VERSION_V3,
};
use libfuzzer_sys::fuzz_target;

fn check_parse(file_name: &str, text: &str) {
    let first = parse_profile_str(file_name, text);
    let second = parse_profile_str(file_name, text);
    assert_eq!(first, second, "profile parsing must be deterministic");

    match first {
        Ok(profile) => {
            assert!(text.len() as u64 <= MAX_PROFILE_BYTES);
            assert!(matches!(
                profile.schema_version,
                PROFILE_SCHEMA_VERSION_V1 | PROFILE_SCHEMA_VERSION_V2 | PROFILE_SCHEMA_VERSION_V3
            ));
            assert_eq!(
                file_name,
                format!("{}-{}.toml", profile.identity.vid, profile.identity.pid)
            );
            assert_eq!(profile.evidence.artifact_sha256.len(), 64);
            assert!(profile
                .evidence
                .artifact_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            for field in [
                &profile.identity.vid,
                &profile.identity.pid,
                &profile.identity.model,
                &profile.evidence.method,
                &profile.evidence.artifact_sha256,
            ] {
                assert!(!field.is_empty() && field.len() <= MAX_STRING_BYTES);
            }
            if profile.schema_version == PROFILE_SCHEMA_VERSION_V1 {
                assert!(profile.capture.is_none());
            }
            if let Some(capture) = profile.capture.as_ref() {
                if profile.schema_version < PROFILE_SCHEMA_VERSION_V3 {
                    assert!(capture.preferred_rgb_blc.is_none());
                }
                if capture.preferred_rgb_bus_speed.is_some() {
                    assert!(capture.preferred_rgb_format.is_some());
                }
            }

            let vid = u16::from_str_radix(&profile.identity.vid, 16)
                .expect("validated four-hex vid parses as u16");
            let pid = u16::from_str_radix(&profile.identity.pid, 16)
                .expect("validated four-hex pid parses as u16");
            let profiles = [profile];
            for speed in [0u64, 480_000, 5_000_000] {
                let resolved = resolve_capture_preferences(&profiles, vid, pid, speed);
                assert_eq!(
                    resolved,
                    resolve_capture_preferences(&profiles, vid, pid, speed)
                );
                if profiles[0].schema_version == PROFILE_SCHEMA_VERSION_V1 {
                    assert_eq!(resolved, ResolvedCapturePreferences::default());
                }
                assert_ne!(
                    resolved.preferred_rgb_blc(),
                    Some(irlume_common::RgbBlcPolicy::Auto)
                );
                if profiles[0].schema_version < PROFILE_SCHEMA_VERSION_V3 {
                    assert!(resolved.preferred_rgb_blc().is_none());
                }
            }
        }
        Err(err) => {
            assert!(!err.reason.is_empty());
            if err.future_schema {
                assert!(text.len() as u64 <= MAX_PROFILE_BYTES);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    // Canonical filename path: drives TOML parsing, schema v1/v2/v3 validation,
    // future-schema detection, field bounds, and preference resolution.
    check_parse("04f2-b6bf.toml", text);

    // Split-line path: first line acts as fuzzed filename to exercise
    // canonical filename validation and identity/filename agreement.
    if let Some((first_line, body)) = text.split_once('\n') {
        check_parse(first_line, body);
    }
});
