// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Authentication never runs the capture-mode PROBE.
//!
//! Issue #100 asks irlume to choose a camera's capture mode on its own, and
//! states the one rule that makes automating it safe: "Never during an
//! authentication. Calibration holds the camera for tens of seconds. Firing it
//! mid-login turns a working login into a failure, which is the exact class of
//! problem this is meant to prevent."
//!
//! The automatic switch obeys that by inferring from captures that already
//! happened (during enrolment) and writing one config key, never by measuring.
//! Nothing about that is self-enforcing, though: the failure mode is a NEW call
//! site added later by someone who reaches for `measure_contention` because it
//! is right there in the re-export list. No behavioural test would notice,
//! because the probe needs a camera and CI has none. So this pins the rule
//! instead, in the idiom of `irlume-cli`'s `camera_authority.rs`.

use std::path::Path;

/// The probe entry points that hold the camera for the length of a measurement.
const PROBES: [&str; 3] = [
    "measure_contention",
    "measure_contention_with_progress",
    "measure_contention_impl",
];

/// A line that only NAMES a probe rather than calling one: the `pub use`
/// re-export that hands it to the daemon, and any comment or doc comment
/// explaining why the auth path does not use it.
fn names_without_calling(line: &str, in_reexport: bool) -> bool {
    let t = line.trim_start();
    in_reexport || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*')
}

#[test]
fn the_authentication_path_never_runs_the_capture_mode_probe() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let text = std::fs::read_to_string(&src).expect("read irlume-auth/src/lib.rs");

    let mut in_reexport = false;
    let mut offenders: Vec<String> = Vec::new();
    let mut scanned = 0usize;
    let mut mentions = 0usize;

    for (n, line) in text.lines().enumerate() {
        scanned += 1;
        // The one block allowed to name every probe: it re-exports them for the
        // daemon's `camera-tune` request, which is a deliberate, user-initiated
        // measurement and not part of authenticating anyone.
        if line.contains("pub use irlume_camera::{") {
            in_reexport = true;
        }
        let hit = PROBES.iter().any(|p| line.contains(p));
        if hit {
            mentions += 1;
            if !names_without_calling(line, in_reexport) {
                offenders.push(format!("{}:{}: {}", src.display(), n + 1, line.trim()));
            }
        }
        if in_reexport && line.contains("};") {
            in_reexport = false;
        }
    }

    // A scanner that silently read nothing would pass this test forever.
    assert!(
        scanned > 1000,
        "expected to scan the whole file, saw {scanned} lines"
    );
    assert!(
        mentions > 0,
        "the probe names vanished from this crate; if they were renamed, update PROBES \
         or this test stops guarding anything"
    );
    assert!(
        offenders.is_empty(),
        "the authentication path must never run the capture-mode probe: it holds the camera \
         for the length of a measurement, and #100 forbids that mid-login. The automatic \
         switch infers from captures that already happened instead. Offending call sites:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn one_camera_operation_spans_camera_open_and_every_authentication_retry() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let text = std::fs::read_to_string(&src).expect("read irlume-auth/src/lib.rs");
    let start = text
        .find("    pub fn authenticate_for(")
        .expect("authenticate_for exists");
    let end = text[start..]
        .find("\n    #[allow(clippy::too_many_arguments)]\n    fn authentication_attempt_loop<")
        .map(|offset| start + offset)
        .expect("authentication attempt loop follows authenticate_for");
    let body = &text[start..end];

    let acquire = body
        .find("self.acquire_account_camera(")
        .expect("authentication acquires a camera operation");
    let open_pair = body
        .find("camera_operation.open_pair")
        .expect("the leased RGB+IR camera pair is opened");
    let open_rgb = body
        .find("camera_operation.open_rgb")
        .expect("the leased RGB-only camera is opened");
    let open = open_pair.min(open_rgb);
    let retries = body
        .find("self.authentication_attempt_loop(")
        .expect("grace retry helper is called");

    assert_eq!(
        body.matches("self.acquire_account_camera(").count(),
        1,
        "authenticate_for must acquire exactly one operation"
    );
    assert!(acquire < open && open_pair < retries && open_rgb < retries);
    let acquisition = &body[acquire..open];
    assert!(acquisition.contains("self.authentication_deadline") && acquisition.contains("saturating_duration_since"), "the actual authentication lease must use its remaining window, not only a diagnostics/assessment helper");
    assert!(body.contains("&camera_operation"));

    // The request helper preserves the single lease while binding selected
    // whole pairs; only an unproven legacy ordinary path uses the old acquire.
    let preparation = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/request_preparation.rs"),
    )
    .expect("read request preparation");
    let start = preparation
        .find("pub(super) fn acquire_account_camera(")
        .expect("account acquire exists");
    let end = preparation[start..]
        .find("pub(crate) fn validate_camera_request(")
        .map(|offset| start + offset)
        .expect("request validation follows acquire");
    let acquire_helper = &preparation[start..end];
    assert!(acquire_helper.contains("selection.expected_lease()"));
    assert_eq!(
        acquire_helper
            .matches("lease::acquire_selected_camera_operation(")
            .count(),
        1
    );
    assert_eq!(
        acquire_helper
            .matches("lease::acquire_camera_operation(")
            .count(),
        1
    );
    assert!(acquire_helper.contains("Some(expected)") && acquire_helper.contains("None =>"));

    let loop_start = text[end..]
        .find("    fn authentication_attempt_loop<")
        .map(|offset| end + offset)
        .expect("authentication attempt loop exists");
    let loop_end = text[loop_start..]
        .find("\n    fn authenticate_once(")
        .map(|offset| loop_start + offset)
        .expect("authenticate_once follows the attempt loop");
    let loop_body = &text[loop_start..loop_end];
    assert!(loop_body.contains("loop {"));
    assert!(loop_body.contains("Self::run_camera_operation(camera_operation"));

    let once_start = text[loop_end..]
        .find("    fn authenticate_once(")
        .map(|offset| loop_end + offset)
        .expect("authenticate_once exists");
    let once_end = text[once_start..]
        .find("\n    fn ")
        .map(|offset| once_start + offset)
        .expect("another method follows authenticate_once");
    let once = &text[once_start..once_end];
    assert!(once.contains("if !self.ir_available"));
    assert!(once.contains("self.assess_rgb_only_with_diagnostics(diagnostics)"));
}

#[test]
fn qualification_lookup_uses_the_actual_open_pair() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let text = std::fs::read_to_string(&src).expect("read irlume-auth/src/lib.rs");
    let start = text
        .find("fn capture_mode_selection(")
        .expect("capture mode resolver exists");
    let end = text[start..]
        .find("\nfn standalone_capture_mode_selection(")
        .map(|offset| start + offset)
        .expect("standalone diagnostic resolver follows production resolver");
    let resolver = &text[start..end];

    assert!(
        resolver.contains("rgb_camera: &irlume_camera::RgbCamera"),
        "mode resolution must accept the actual RGB camera used by the operation"
    );
    assert!(
        resolver.contains("ir_camera: &irlume_camera::IrCamera"),
        "mode resolution must accept the actual IR camera used by the operation"
    );
    assert!(
        resolver.contains("stored_capture_qualification_state_from_cameras"),
        "mode resolution must derive context from the same open pair it may authorize"
    );
    assert!(
        !resolver.contains("stored_capture_qualification_state_in_operation"),
        "temporary cameras opened under the same lease still leave a path-to-fd race"
    );
}
