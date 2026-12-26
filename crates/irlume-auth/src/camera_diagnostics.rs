// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! Camera diagnostics follow the saved camera selection (ADR-0032,
//! selection-aware diagnostics amendment).
//!
//! On a split-only machine the daemon's standing camera is the first RGB node
//! it finds, usually the selected split's own RGB side, with no IR. Measuring
//! that node would report the configured pair's IR as missing. With a split
//! pair selected and no ordinary environment override, the report is the
//! selected pair's instead, measured under one split Diagnostics operation.
//! Diagnostics is not a trust kind, so the split activation gate is not
//! involved: nothing here can enroll, authenticate or grant.

use irlume_common::split_publish::SplitReadState;
use irlume_common::{CameraDiagnosticsReport, CameraRoleDiagnostic};

/// What a diagnostics request measures. The liveness self-test follows the
/// same rule (`Engine::liveness_selftest`).
pub(crate) enum Target {
    /// The standing devices, as every diagnostics request did before.
    Standing,
    /// The selected split pair, resolved exactly once in a Current view.
    Split(Box<irlume_camera::SplitPair>),
    /// A selected split pair that is not connected exactly once, with the
    /// resolver's reason for its record when it gave one.
    NotConnected(Option<irlume_camera::PinRefusal>),
    /// A split publication or inventory that cannot say what is selected.
    Unverified,
}

/// Delivered-rate diagnostics for the configured pair (#462, #568).
///
/// The configured pair is the standing `rgb`/`ir` devices unless the coherent
/// camera selection names a split pair and no ordinary environment override
/// is set. Then both original split sides are measured, RGB then IR, under
/// one split Diagnostics operation, and never the standing fallback device:
/// a selected pair that is not connected reads as missing, and split
/// configuration or inventory that cannot be verified reads as unknown, with
/// no camera opened. A `cameras.conf` with no split key at all keeps the
/// standing devices, as before, even when it is unreadable or malformed.
///
/// # Errors
/// As [`irlume_camera::camera_rate_diagnostics`] for the standing devices; a
/// split target always returns a report.
pub fn camera_diagnostics(
    rgb: &str,
    ir: Option<&str>,
) -> irlume_common::Result<CameraDiagnosticsReport> {
    camera_diagnostics_with_options(
        rgb,
        ir,
        &irlume_common::CameraDiagnosticsOptions::default(),
        &irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress()),
    )
}

/// Parameterized [`camera_diagnostics`] with explicit options and cooperative
/// cancellation/deadline control.
///
/// # Errors
/// Returns [`irlume_common::Error::Protocol`] when mutually exclusive options
/// are combined, [`irlume_common::Error::Policy`] when `concurrent: true` is
/// requested without a standing RGB+IR pair or an explicit `--rgb-format` is
/// not advertised, and [`irlume_common::Error::Preempted`] or
/// [`irlume_common::Error::DeadlineExpired`] on cancellation or budget expiry.
pub fn camera_diagnostics_with_options(
    rgb: &str,
    ir: Option<&str>,
    options: &irlume_common::CameraDiagnosticsOptions,
    control: &irlume_camera::CaptureControl,
) -> irlume_common::Result<CameraDiagnosticsReport> {
    if options.compare_formats && options.rgb_format.is_some() {
        return Err(irlume_common::Error::Protocol(
            "camera diagnostics cannot combine --compare-formats and --rgb-format".into(),
        ));
    }
    camera_diagnostics_for_target(target(), rgb, ir, options, control)
}

fn camera_diagnostics_for_target(
    selected: Target,
    rgb: &str,
    ir: Option<&str>,
    options: &irlume_common::CameraDiagnosticsOptions,
    control: &irlume_camera::CaptureControl,
) -> irlume_common::Result<CameraDiagnosticsReport> {
    let role = |state: &str| CameraRoleDiagnostic {
        known: true,
        state: state.into(),
        evidence: None,
        rgb_controls: None,
    };
    match selected {
        Target::Standing => {
            if options.concurrent && ir.is_none() {
                return Err(irlume_common::Error::Policy(
                    "concurrent camera diagnostics require an RGB+IR camera pair; no IR camera is configured"
                        .into(),
                ));
            }
            irlume_camera::camera_rate_diagnostics_with_options(rgb, ir, options, control)
        }
        Target::Split(pair) => {
            if options.concurrent {
                return Err(irlume_common::Error::Policy(
                    "concurrent camera diagnostics are not supported on split camera pairs (ADR-0032 requires sequential capture)"
                        .into(),
                ));
            }
            irlume_camera::split_camera_rate_diagnostics_with_options(&pair, options, control)
        }
        Target::NotConnected(_) => {
            if options.concurrent {
                return Err(irlume_common::Error::Policy(
                    "concurrent camera diagnostics are not supported on split camera pairs (ADR-0032 requires sequential capture)"
                        .into(),
                ));
            }
            control.check()?;
            if options.compare_formats {
                return Err(irlume_common::Error::CameraUnavailable(
                    "camera format comparison could not run because the selected split camera pair is not connected"
                        .into(),
                ));
            }
            Ok(irlume_camera::unmeasured_pair_report(role("missing")))
        }
        Target::Unverified => {
            if options.concurrent {
                return Err(irlume_common::Error::Policy(
                    "concurrent camera diagnostics are not supported on split camera pairs (ADR-0032 requires sequential capture)"
                        .into(),
                ));
            }
            control.check()?;
            if options.compare_formats {
                return Err(irlume_common::Error::CameraUnavailable(
                    "camera format comparison could not run because the split camera selection could not be verified"
                        .into(),
                ));
            }
            Ok(irlume_camera::unmeasured_pair_report(role("unknown")))
        }
    }
}

pub(crate) fn target() -> Target {
    // An explicit ordinary pair decides, as it does for every request.
    if crate::request_preparation::ordinary_environment_pair().is_some() {
        return Target::Standing;
    }
    let snapshot = irlume_common::split_publish::read_camera_selection();
    // Without any split key the configured pair is the standing one, as it
    // always was, whatever else the file holds.
    if matches!(
        snapshot.observation().split,
        irlume_common::config::SplitConfObservation::None
    ) {
        return Target::Standing;
    }
    let (records, key) = match snapshot.split() {
        SplitReadState::Absent | SplitReadState::Valid { selected: None, .. } => {
            return Target::Standing;
        }
        SplitReadState::Valid {
            records,
            selected: Some(key),
            ..
        } => (records, key),
        // Split keys are present but cannot say what is selected.
        SplitReadState::Unreadable
        | SplitReadState::Malformed
        | SplitReadState::MalformedGeneration { .. }
        | SplitReadState::UnresolvedSelection { .. }
        | SplitReadState::DigestMismatch { .. } => return Target::Unverified,
    };
    let view = irlume_camera::connected_pairs_with_split(records);
    if view.ordinary.state != irlume_common::live_camera::CameraInventoryState::Current {
        return Target::Unverified;
    }
    let reason = records
        .iter()
        .position(|record| record.pair_key() == *key)
        .and_then(|index| {
            view.split_refusals
                .iter()
                .find(|refusal| refusal.record_index == index)
        })
        .map(|refusal| refusal.reason.clone());
    let mut selected = view
        .split_pairs
        .into_iter()
        .filter(|pair| pair.pair_key().is_ok_and(|candidate| candidate == *key));
    match (selected.next(), selected.next()) {
        (Some(pair), None) => Target::Split(Box::new(pair)),
        _ => Target::NotConnected(reason),
    }
}

/// Why a selected split pair cannot be used right now, for a root-only
/// reply. A side that an ordinary RGB+IR camera claims never resolves as
/// split (ADR-0032 case 8), however connected it is.
pub(crate) fn unresolved_split(reason: Option<&irlume_camera::PinRefusal>) -> irlume_common::Error {
    use irlume_camera::{PinRefusal, SideRefusal};
    match reason {
        Some(
            PinRefusal::RgbSide(SideRefusal::OrdinaryPair)
            | PinRefusal::IrSide(SideRefusal::OrdinaryPair)
            | PinRefusal::SameDevice,
        ) => irlume_common::Error::Policy(
            "a side of the selected split camera pair belongs to an ordinary RGB+IR camera; \
             a split pair uses two separate single-role cameras"
                .into(),
        ),
        _ => {
            irlume_common::Error::Hardware("the selected split camera pair is not connected".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::{CameraDiagnosticsOptions, DiagnosticRgbFormat, Error};

    #[test]
    fn camera_diagnostics_with_options_refuses_mutually_exclusive_flags() {
        let _guard = crate::tests::env_guard();
        let control = irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress());
        let err = camera_diagnostics_with_options(
            "/dev/nonexistent-rgb",
            Some("/dev/nonexistent-ir"),
            &CameraDiagnosticsOptions {
                compare_formats: true,
                rgb_format: Some(DiagnosticRgbFormat::Mjpg),
                ..Default::default()
            },
            &control,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
    }

    #[test]
    fn camera_diagnostics_with_options_refuses_concurrent_without_ir() {
        let _guard = crate::tests::env_guard();
        let control = irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress());
        let err = camera_diagnostics_with_options(
            "/dev/nonexistent-rgb",
            None,
            &CameraDiagnosticsOptions {
                concurrent: true,
                ..Default::default()
            },
            &control,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Policy(_)), "{err:?}");
    }

    #[test]
    fn camera_diagnostics_for_target_honors_cancelled_and_expired_control_on_unmeasured_split_targets(
    ) {
        let cancelled = irlume_camera::CaptureControl::new(
            irlume_camera::no_progress(),
            std::sync::Arc::new(|| true),
        );
        let expired = irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress())
            .with_deadline(Some(
                std::time::Instant::now() - std::time::Duration::from_secs(1),
            ));
        let opts = CameraDiagnosticsOptions::default();

        for make_target in [|| Target::NotConnected(None), || Target::Unverified] {
            let err = camera_diagnostics_for_target(
                make_target(),
                "/dev/nonexistent-rgb",
                Some("/dev/nonexistent-ir"),
                &opts,
                &cancelled,
            )
            .unwrap_err();
            assert!(matches!(err, Error::Preempted(_)), "{err:?}");

            let err = camera_diagnostics_for_target(
                make_target(),
                "/dev/nonexistent-rgb",
                Some("/dev/nonexistent-ir"),
                &opts,
                &expired,
            )
            .unwrap_err();
            assert!(matches!(err, Error::DeadlineExpired), "{err:?}");
        }
    }

    #[test]
    fn camera_diagnostics_for_target_fails_compare_formats_explicitly_on_unmeasured_split_targets()
    {
        let control = irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress());
        let compare = CameraDiagnosticsOptions {
            compare_formats: true,
            ..Default::default()
        };
        for make_target in [|| Target::NotConnected(None), || Target::Unverified] {
            let err = camera_diagnostics_for_target(
                make_target(),
                "/dev/nonexistent-rgb",
                Some("/dev/nonexistent-ir"),
                &compare,
                &control,
            )
            .unwrap_err();
            assert!(
                matches!(err, Error::CameraUnavailable(_)),
                "compare-formats must fail explicitly on unmeasured split target, got {err:?}"
            );
        }
    }

    #[test]
    fn camera_diagnostics_for_target_omits_rgb_controls_on_unmeasured_split_targets() {
        let control = irlume_camera::CaptureControl::with_progress(irlume_camera::no_progress());
        let opts = CameraDiagnosticsOptions::default();
        for (target, expected_state) in [
            (Target::NotConnected(None), "missing"),
            (Target::Unverified, "unknown"),
        ] {
            let report = camera_diagnostics_for_target(
                target,
                "/dev/nonexistent-rgb",
                Some("/dev/nonexistent-ir"),
                &opts,
                &control,
            )
            .expect("unmeasured split target returns a report");
            assert_eq!(report.rgb.state, expected_state);
            assert_eq!(report.ir.state, expected_state);
            assert!(report.rgb.rgb_controls.is_none());
            assert!(report.ir.rgb_controls.is_none());
        }
    }
}
