// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::validate_split_pair_in_operation;
use crate::*;
use crate::{lease::*, test_support::*};
use std::cell::Cell;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

const RGB: &str = "/dev/split-capture-rgb";
const IR: &str = "/dev/split-capture-ir";

fn fixture() -> (Guard, SplitLeaseRequest) {
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/split-capture/{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard = Guard::install(&[camera(1, RGB, *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let side = sides.iter().find(|side| side.role == role).unwrap();
        SplitSideExpectation {
            instance_id: side.instance_id.clone(),
            generation: side.generation,
            endpoint: side.endpoint.clone(),
            identity: side.identity.clone(),
            controller: side.controller.clone(),
            domain: side.domain.clone(),
            ports: side.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    (guard, expected)
}

fn acquire(expected: &SplitLeaseRequest) -> CameraOperationSession {
    acquire_split_camera_operation(expected, CameraOperationKind::Diagnostics, Duration::ZERO)
        .unwrap()
}

fn frames(operation: &CameraOperationSession) -> (Frame, Frame, IrCaptureStats) {
    let now = Instant::now();
    (
        bound_uniform_frame(
            operation
                .lease()
                .frame_binding(RGB, contracts::StreamRole::Rgb)
                .unwrap(),
            now,
        ),
        bound_uniform_frame(
            operation
                .lease()
                .frame_binding(IR, contracts::StreamRole::Ir)
                .unwrap(),
            now + Duration::from_millis(1),
        ),
        uniform_ir_stats(),
    )
}

#[test]
fn split_capture_returns_complete_bound_pair_and_stops_rgb_before_ir() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, ir, stats) = frames(&operation);
    let control = CaptureControl::with_progress(no_progress());
    let phase = Cell::new(0);
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &control,
        || {
            operation.lease().start_stream().unwrap();
            phase.set(1);
            operation.lease().stop_stream();
            Ok(rgb)
        },
        || {
            assert_eq!(phase.get(), 1);
            operation.lease().start_stream().unwrap();
            phase.set(2);
            operation.lease().stop_stream();
            Ok((ir, stats))
        },
    )
    .unwrap();
    assert_eq!(phase.get(), 2);
    assert_ne!(
        result.rgb().provenance().binding().camera_instance_id(),
        result.ir().provenance().binding().camera_instance_id()
    );
    assert_eq!(operation.state(), CameraSessionState::Stopping);
    drop(result);
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
    assert!(
        acquire_camera_operation(&[RGB], CameraOperationKind::Diagnostics, Duration::ZERO).is_ok()
    );
    assert!(
        acquire_camera_operation(&[IR], CameraOperationKind::Diagnostics, Duration::ZERO).is_ok()
    );
}

#[test]
fn split_capture_rgb_failure_never_opens_ir_or_keeps_evidence() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &CaptureControl::with_progress(no_progress()),
        || Err(Error::PrivacyShutter("fixture shutter".into())),
        || panic!("IR must not start after an RGB failure"),
    );
    assert!(matches!(result, Err(Error::PrivacyShutter(_))));
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_ir_failure_discards_rgb_and_releases_both_reservations() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, _, _) = frames(&operation);
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &CaptureControl::with_progress(no_progress()),
        || Ok(rgb),
        || Err(Error::CameraBusy("fixture second open".into())),
    );
    assert!(matches!(result, Err(Error::CameraBusy(_))));
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_cancellation_between_sides_never_opens_ir() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, _, _) = frames(&operation);
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancelled);
    let control = CaptureControl::new(no_progress(), Arc::new(move || flag.load(Ordering::SeqCst)));
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &control,
        || {
            cancelled.store(true, Ordering::SeqCst);
            Ok(rgb)
        },
        || panic!("cancelled request must not fire IR"),
    );
    assert!(matches!(result, Err(Error::Preempted(_))));
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_invalidation_after_rgb_refuses_before_ir() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, _, _) = frames(&operation);
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &CaptureControl::with_progress(no_progress()),
        || {
            guard.invalidation_observer()();
            Ok(rgb)
        },
        || panic!("invalidated pair must not open IR"),
    );
    assert!(result.is_err());
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_invalidation_after_ir_discards_both_frames() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, ir, stats) = frames(&operation);
    let result = crate::split_capture::capture_split_pair_with(
        RGB,
        IR,
        &operation,
        &CaptureControl::with_progress(no_progress()),
        || Ok(rgb),
        || {
            guard.invalidation_observer()();
            Ok((ir, stats))
        },
    );
    assert!(result.is_err());
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_rejects_wrong_role_paths_before_any_capture() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    assert!(crate::split_capture::capture_split_pair_with(
        IR,
        RGB,
        &operation,
        &CaptureControl::with_progress(no_progress()),
        || panic!("wrong-role RGB must not open"),
        || panic!("wrong-role IR must not open"),
    )
    .is_err());
}

#[test]
fn split_capture_rejects_foreign_frame_binding() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    let (_, ir, _) = frames(&operation);
    let rgb = bound_uniform_frame(
        frame_provenance::FrameBinding::new(
            contracts::CameraInstanceId::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            contracts::CameraGeneration::INITIAL,
            contracts::StreamRole::Rgb,
        ),
        Instant::now(),
    );
    assert!(validate_split_pair_in_operation(RGB, IR, &operation, &rgb, &ir, 0).is_err());
}

#[test]
fn split_capture_rejects_evidence_from_a_prior_operation_on_the_same_incarnations() {
    let (guard, expected) = fixture();
    let original = acquire(&expected);
    let (rgb, ir, stats) = frames(&original);
    let capture = super::capture_split_pair_with(
        RGB,
        IR,
        &original,
        &CaptureControl::with_progress(no_progress()),
        || Ok(rgb),
        || Ok((ir, stats)),
    )
    .unwrap();
    drop(original);
    // A retained receipt cannot lend its frames to a later same-incarnation
    // operation: it retains the reservation and its original session expired.
    assert!(matches!(
        acquire_split_camera_operation(&expected, CameraOperationKind::Diagnostics, Duration::ZERO),
        Err(CameraLeaseError::DeadlineExpired { .. })
    ));
    assert!(capture.operation.validate().is_err());
    drop(capture);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
    drop(acquire(&expected));
}

#[test]
fn split_capture_rejects_unhealthy_delivery_or_unknown_ir_illumination() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    for (role, illumination, floor, discontinuous) in [
        (
            contracts::StreamRole::Rgb,
            contracts::IlluminationProvenance::Unknown,
            false,
            false,
        ),
        (
            contracts::StreamRole::Rgb,
            contracts::IlluminationProvenance::Unknown,
            true,
            true,
        ),
        (
            contracts::StreamRole::Ir,
            contracts::IlluminationProvenance::Unknown,
            true,
            false,
        ),
        (
            contracts::StreamRole::Ir,
            contracts::IlluminationProvenance::ActiveIr,
            false,
            false,
        ),
        (
            contracts::StreamRole::Ir,
            contracts::IlluminationProvenance::ActiveIr,
            true,
            true,
        ),
    ] {
        let (mut rgb, mut ir, _) = frames(&operation);
        let endpoint = if role == contracts::StreamRole::Rgb {
            RGB
        } else {
            IR
        };
        let at = if role == contracts::StreamRole::Rgb {
            rgb.captured.start
        } else {
            ir.captured.start
        };
        let frame = bound_uniform_frame_with(
            operation.lease().frame_binding(endpoint, role).unwrap(),
            at,
            illumination,
            floor,
            discontinuous,
        );
        if role == contracts::StreamRole::Rgb {
            rgb = frame;
        } else {
            ir = frame;
        }
        assert!(validate_split_pair_in_operation(RGB, IR, &operation, &rgb, &ir, 0).is_err());
    }
}

/// #1063: an unknown IR frame from a burst no illumination record named is
/// typed, so the engine can capture once more within the window. An unknown
/// aggregate over frames the camera did classify, and a frame recorded as
/// ambient, keep the generic refusal. All refuse, with the same prose.
#[test]
fn split_ir_frames_no_record_named_are_typed_for_a_retry() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    for (illumination, classified, unreported) in [
        (contracts::IlluminationProvenance::Unknown, 0, true),
        (contracts::IlluminationProvenance::Unknown, 4, false),
        (contracts::IlluminationProvenance::Ambient, 0, false),
        (contracts::IlluminationProvenance::Ambient, 4, false),
    ] {
        let (rgb, ir, _) = frames(&operation);
        let ir = bound_uniform_frame_with(
            operation
                .lease()
                .frame_binding(IR, contracts::StreamRole::Ir)
                .unwrap(),
            ir.captured.start,
            illumination,
            true,
            false,
        );
        let error = validate_split_pair_in_operation(RGB, IR, &operation, &rgb, &ir, classified)
            .unwrap_err();
        assert_eq!(
            matches!(error, Error::IrIlluminationUnreported(_)),
            unreported,
            "{illumination:?} with {classified} classified: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            "hardware: split IR frame lacks active illumination provenance"
        );
    }
}

/// Inverted firmware illumination metadata fails closed in `split_capture`:
/// containment zeroes provenance to `Unknown` while preserving raw
/// `camera_classified_frames > 0`, so validation returns `Error::Hardware`
/// rather than triggering `Error::IrIlluminationUnreported` retries.
#[test]
fn split_ir_inversion_fails_closed_as_hardware_not_unreported() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, ir, mut stats) = frames(&operation);
    stats.camera_classified_frames = 4;
    stats.camera_lit_frames = 2;
    stats.ambient_observed = false;
    stats.illumination_metadata_inverted = true;
    let ir_unknown = bound_uniform_frame_with(
        operation
            .lease()
            .frame_binding(IR, contracts::StreamRole::Ir)
            .unwrap(),
        ir.captured.start,
        contracts::IlluminationProvenance::Unknown,
        true,
        false,
    );
    let error = validate_split_pair_in_operation(
        RGB,
        IR,
        &operation,
        &rgb,
        &ir_unknown,
        stats.camera_classified_frames,
    )
    .unwrap_err();
    assert!(
        matches!(error, Error::Hardware(_)),
        "expected Error::Hardware for inverted burst, got {error:?}"
    );
    assert!(
        !matches!(error, Error::IrIlluminationUnreported(_)),
        "inverted burst must not trigger IrIlluminationUnreported retries"
    );
}

/// The contract refusal names the role and the first failed condition
/// (#1144), after the unchanged message.
#[test]
fn split_contract_refusal_names_the_role_and_condition() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    let refusal = |rgb: &Frame, ir: &Frame| {
        validate_split_pair_in_operation(RGB, IR, &operation, rgb, ir, 0)
            .unwrap_err()
            .to_string()
    };
    let prefix = "hardware: split frame does not match its retained capture contract";
    let (mut rgb, ir, _) = frames(&operation);
    rgb.width += 1;
    assert_eq!(refusal(&rgb, &ir), format!("{prefix} (RGB: geometry)"));
    let (rgb, ir, _) = frames(&operation);
    let slow = bound_uniform_frame_with(
        operation
            .lease()
            .frame_binding(IR, contracts::StreamRole::Ir)
            .unwrap(),
        ir.captured.start,
        contracts::IlluminationProvenance::ActiveIr,
        false,
        false,
    );
    assert_eq!(
        refusal(&rgb, &slow),
        format!("{prefix} (IR: delivered rate below floor)")
    );
    let (rgb, ir, _) = frames(&operation);
    let gapped = bound_uniform_frame_with(
        operation
            .lease()
            .frame_binding(RGB, contracts::StreamRole::Rgb)
            .unwrap(),
        rgb.captured.start,
        contracts::IlluminationProvenance::Unknown,
        true,
        true,
    );
    let text = refusal(&gapped, &ir);
    assert!(
        text.starts_with(&format!("{prefix} (RGB: continuity, ")),
        "{text}"
    );
}

#[test]
fn split_capture_rejects_mutated_geometry_role_or_window() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    for fault in ["geometry", "spectrum", "window"] {
        let (mut rgb, ir, _) = frames(&operation);
        match fault {
            "geometry" => rgb.width += 1,
            "spectrum" => rgb.spectrum = Spectrum::Ir,
            "window" => rgb.captured = CaptureWindow::at(Instant::now() + Duration::from_secs(1)),
            _ => unreachable!(),
        }
        assert!(
            validate_split_pair_in_operation(RGB, IR, &operation, &rgb, &ir, 0).is_err(),
            "{fault}"
        );
    }
}

#[test]
fn split_capture_deadline_refuses_before_any_capture() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let control = CaptureControl::with_progress(no_progress()).with_deadline(Some(Instant::now()));
    assert!(matches!(
        crate::split_capture::capture_split_pair_with(
            RGB,
            IR,
            &operation,
            &control,
            || panic!("expired request must not open RGB"),
            || panic!("expired request must not open IR"),
        ),
        Err(Error::DeadlineExpired)
    ));
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_capture_public_path_reuses_backend_under_the_original_reservation() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    assert!(capture_split_pair_with_control(
        RGB,
        IR,
        &operation,
        &CaptureControl::with_progress(no_progress())
    )
    .is_err());
    assert_eq!(
        guard.calls(),
        vec![
            Call::Lease {
                endpoints: vec![RGB.into(), IR.into()],
                kind: CameraOperationKind::Diagnostics
            },
            Call::OpenRgb(RGB.into()),
        ]
    );
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_native_open_refuses_a_foreign_fd_before_format_negotiation() {
    use std::os::unix::fs::symlink;
    let _env = crate::testenv::ENV_LOCK.lock().unwrap();
    let _virtual = crate::testenv::EnvGuard::set("IRLUME_TEST_ALLOW_VIRTUAL_CAMERA", "/dev/null");
    let _roots = crate::hostfs::test::fixture_with(|dev, sys| {
        symlink("/dev/null", dev.join("null")).unwrap();
        let usb = sys.join("devices/pci0000:00/0000:00:14.0/usb2/2-9");
        let iface = usb.join("2-9:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0009\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        let raw = [
            18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 9, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
            0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
        ];
        std::fs::write(usb.join("descriptors"), raw).unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/selected-native/{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let _guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    // The real fd collector resolves the foreign identity while the retained
    // inventory still names the selected one. No hardware camera is opened.
    let dev = crate::hostfs::open_video("/dev/null").unwrap();
    let identity = crate::uvc_descriptor::identity_from_fd(dev.handle().fd()).unwrap();
    assert_eq!(identity.pid, 9);
    drop(dev);
    let result = operation
        .run(|| crate::RgbCamera::open_uvc("/dev/null", operation.lease().clone()))
        .unwrap();
    let error = result.err().expect("foreign descriptor must refuse");
    assert!(
        error
            .to_string()
            .contains("opened descriptor differs from selected camera"),
        "must refuse at fd admission, before the foreign fd's format ioctls: {error}"
    );
}

#[test]
fn rgb_backlight_write_rechecks_the_lease_after_the_capability_query() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let restore = crate::apply_blc_with(
        irlume_common::settings::RgbBlcPolicy::Auto,
        operation.lease(),
        RGB,
        -1,
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(0),
            })
        },
        || {
            guard.endpoint_invalidation_observer(IR)();
            Ok(backlight_capability(crate::BLC_WANTED))
        },
        |_| panic!("peer loss after querying capability must not write"),
    );
    assert!(restore.is_none());
    assert!(operation.lease().validate().is_err());
}

#[test]
fn rgb_backlight_rollback_valve_skips_all_v4l2_ioctls() {
    use irlume_common::settings::RgbBlcPolicy;

    let (disabled_policy, enabled_policy) = {
        let _lock = crate::testenv::env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset_pol = crate::testenv::EnvGuard::unset("IRLUME_RGB_BLC_POLICY");
        let disabled = {
            let _off = crate::testenv::EnvGuard::set("IRLUME_RGB_BLC", "0");
            crate::effective_rgb_blc_policy()
        };
        let enabled = {
            let _unset = crate::testenv::EnvGuard::unset("IRLUME_RGB_BLC");
            crate::effective_rgb_blc_policy()
        };
        (disabled, enabled)
    };
    assert_eq!(disabled_policy, RgbBlcPolicy::Keep);
    assert_eq!(enabled_policy, RgbBlcPolicy::Auto);

    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let skipped = crate::apply_blc_gated(
        disabled_policy,
        crate::BlcKeepReason::Resolved(irlume_common::settings::RgbBlcPolicySource::KillSwitchEnv),
        operation.lease(),
        RGB,
        -1,
        None,
        || panic!("IRLUME_RGB_BLC=0 / keep must not read backlight compensation"),
        || panic!("IRLUME_RGB_BLC=0 / keep must not query backlight capability"),
        |_| panic!("IRLUME_RGB_BLC=0 / keep must not write backlight compensation"),
    );
    assert!(skipped.is_none());

    // Auto on def == 0 camera boosts 0 -> 1.
    let current = Cell::new(0_i64);
    let writes = std::cell::RefCell::new(Vec::new());
    let applied = crate::apply_blc_gated(
        enabled_policy,
        crate::BlcKeepReason::Resolved(
            irlume_common::settings::RgbBlcPolicySource::CompiledDefault,
        ),
        operation.lease(),
        RGB,
        -1,
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(backlight_capability(1)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    );
    assert_eq!(applied, Some((1, 0)));
    assert_eq!(*writes.borrow(), [1]);

    // Auto on def >= 1 camera (T480 0..=2 def=1) leaves hardware untouched with zero reads/writes.
    let mut def1_cap = backlight_capability(2);
    def1_cap.default_value = 1;
    let kept_def = crate::apply_blc_gated(
        RgbBlcPolicy::Auto,
        crate::BlcKeepReason::Resolved(
            irlume_common::settings::RgbBlcPolicySource::CompiledDefault,
        ),
        operation.lease(),
        RGB,
        -1,
        None,
        || panic!("policy=auto on def>=1 must not read BLC"),
        || Ok(def1_cap),
        |_| panic!("policy=auto on def>=1 must not write BLC"),
    );
    assert!(kept_def.is_none());

    // Zero on def=1 camera (0..=2 min=0) writes 0 and arms (target=0, displaced=1).
    let zero_cur = Cell::new(1_i64);
    let zero_writes = std::cell::RefCell::new(Vec::new());
    let zeroed = crate::apply_blc_gated(
        RgbBlcPolicy::Zero,
        crate::BlcKeepReason::Resolved(irlume_common::settings::RgbBlcPolicySource::PolicyEnv),
        operation.lease(),
        RGB,
        -1,
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(zero_cur.get()),
            })
        },
        || Ok(def1_cap),
        |value| {
            zero_writes.borrow_mut().push(value);
            zero_cur.set(value);
            Ok(())
        },
    );
    assert_eq!(zeroed, Some((0, 1)));
    assert_eq!(*zero_writes.borrow(), [0]);

    // Zero on min=36 outlier skips safely with zero writes.
    let mut min36_cap = backlight_capability(160);
    min36_cap.minimum = 36;
    min36_cap.default_value = 54;
    let skipped_min36 = crate::apply_blc_gated(
        RgbBlcPolicy::Zero,
        crate::BlcKeepReason::Resolved(irlume_common::settings::RgbBlcPolicySource::PolicyEnv),
        operation.lease(),
        RGB,
        -1,
        None,
        || panic!("policy=zero on min>0 must not read BLC"),
        || Ok(min36_cap),
        |_| panic!("policy=zero on min>0 must not write BLC"),
    );
    assert!(skipped_min36.is_none());

    // Already at target: leaves control untouched with zero writes.
    let already = crate::apply_blc_with(
        RgbBlcPolicy::Auto,
        operation.lease(),
        RGB,
        -1,
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(1),
            })
        },
        || Ok(backlight_capability(1)),
        |_| panic!("BLC already at target must not write"),
    );
    assert!(already.is_none());

    // Forward write failure: returns None without confirmation read or undo.
    let reads = Cell::new(0usize);
    let write_attempts = Cell::new(0usize);
    let failed = crate::apply_blc_with(
        RgbBlcPolicy::Auto,
        operation.lease(),
        RGB,
        -1,
        None,
        || {
            reads.set(reads.get() + 1);
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(0),
            })
        },
        || Ok(backlight_capability(1)),
        |_| {
            write_attempts.set(write_attempts.get() + 1);
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        },
    );
    assert!(failed.is_none());
    assert_eq!(reads.get(), 1);
    assert_eq!(write_attempts.get(), 1);
    drop(guard);
}

fn backlight_capability(maximum: i64) -> v4l::v4l_sys::v4l2_query_ext_ctrl {
    // SAFETY: this V4L2 query consists only of integer scalars and arrays.
    let mut query: v4l::v4l_sys::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
    query.id = crate::V4L2_CID_BACKLIGHT_COMPENSATION;
    query.type_ = v4l::v4l_sys::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER;
    query.maximum = maximum;
    query.step = 1;
    query
}

#[test]
fn split_rgb_restore_admission_survives_peer_loss_without_reopening_capture() {
    use std::os::unix::fs::symlink;
    let roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-1");
        let iface = usb.join("2-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0001\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();
    for advertised in [
        Ok(backlight_capability(0)),
        Err(std::io::Error::from_raw_os_error(libc::EIO)),
    ] {
        let restore = crate::apply_blc_with(
            irlume_common::settings::RgbBlcPolicy::Auto,
            operation.lease(),
            "/dev/null",
            dev.handle().fd(),
            None,
            || {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                    value: v4l::control::Value::Integer(0),
                })
            },
            || advertised,
            |_| panic!("an unsupported or unknown value must not enter the setter"),
        );
        assert!(restore.is_none());
    }
    let current = Cell::new(0_i64);
    let writes = std::cell::RefCell::new(Vec::new());
    let binary_guard = crate::apply_blc_with(
        irlume_common::settings::RgbBlcPolicy::Auto,
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(backlight_capability(1)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    );
    assert_eq!(binary_guard, Some((1, 0)));
    assert_eq!(*writes.borrow(), [1]);

    current.set(0);
    writes.borrow_mut().clear();
    let unchanged_guard = crate::apply_blc_with(
        irlume_common::settings::RgbBlcPolicy::Auto,
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        None,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(backlight_capability(2)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    );
    assert_eq!(unchanged_guard, Some((2, 0)));
    assert_eq!(*writes.borrow(), [crate::BLC_WANTED]);

    // New mock session for the existing clamp and peer-loss rollback.
    current.set(0);
    let reads = Cell::new(0);
    writes.borrow_mut().clear();
    let restore = crate::apply_blc_with(
        irlume_common::settings::RgbBlcPolicy::Auto,
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        None,
        || {
            reads.set(reads.get() + 1);
            if reads.get() == 2 {
                guard.endpoint_invalidation_observer(IR)();
            }
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(backlight_capability(2)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(if value == crate::BLC_WANTED { 1 } else { value });
            Ok(())
        },
    );
    assert!(
        restore.is_none(),
        "clamped control must not arm a restore guard"
    );
    assert_eq!(
        *writes.borrow(),
        vec![2, 0],
        "failed confirmation must undo the owned write after peer-only loss"
    );
    assert_eq!(current.get(), 0);
    assert!(operation.lease().validate().is_err());
    assert!(
        operation
            .lease()
            .require_restore_fd("/dev/null", dev.handle().fd())
            .is_ok(),
        "BLC restore's original RGB fd is still valid"
    );
    assert!(operation.lease().require_endpoint("/dev/null").is_err());
    assert!(
        operation.lease().start_stream().is_err(),
        "cleanup must not reactivate capture"
    );
    let product = roots
        .sys()
        .join("devices/pci0000:00/0000:00:14.0/usb2/2-1/idProduct");
    std::fs::write(&product, "0009\n").unwrap();
    assert!(
        operation
            .lease()
            .require_restore_fd("/dev/null", dev.handle().fd())
            .is_err(),
        "changed fd cannot restore"
    );
    std::fs::write(&product, "0001\n").unwrap();
    guard.endpoint_invalidation_observer("/dev/null")();
    assert!(
        operation
            .lease()
            .require_restore_fd("/dev/null", dev.handle().fd())
            .is_err(),
        "lost own incarnation cannot restore"
    );
}

fn exposure_auto_priority_capability(flags: u32) -> v4l::v4l_sys::v4l2_query_ext_ctrl {
    use v4l::v4l_sys as raw;

    // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
    let mut query: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
    query.id = crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY;
    query.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN;
    query.minimum = 0;
    query.maximum = 1;
    query.flags = flags;
    query
}

#[test]
fn rgb_exposure_auto_priority_write_checks_lease_and_rolls_back_on_unconfirmed_write() {
    use std::os::unix::fs::symlink;

    let (guard, expected) = fixture();
    let operation = acquire(&expected);

    // Lease invalidated during capability query must prevent the write.
    let restore = crate::apply_exposure_auto_priority_with(
        operation.lease(),
        RGB,
        -1,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
                value: v4l::control::Value::Boolean(true),
            })
        },
        || {
            guard.endpoint_invalidation_observer(IR)();
            Ok(exposure_auto_priority_capability(0))
        },
        |_| panic!("invalidated lease must not enter the setter"),
    );
    assert!(restore.is_none());
    drop(operation);
    drop(guard);

    // Real fd backed by matching fixture sysfs identity so require_restore_fd
    // exercises genuine fd-identity validation during unconfirmed-write rollback.
    let _roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-1");
        let iface = usb.join("2-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0001\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();

    // Happy path arms restore.
    let current = Cell::new(true);
    let writes = std::cell::RefCell::new(Vec::new());
    let armed = crate::apply_exposure_auto_priority_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
                value: v4l::control::Value::Boolean(current.get()),
            })
        },
        || Ok(exposure_auto_priority_capability(0)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    );
    assert_eq!(armed, Some(true));
    assert_eq!(*writes.borrow(), vec![false]);

    // Driver silently keeps true after write: must undo on the validated fd and return None.
    current.set(true);
    writes.borrow_mut().clear();
    let unconfirmed = crate::apply_exposure_auto_priority_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
                value: v4l::control::Value::Boolean(current.get()),
            })
        },
        || Ok(exposure_auto_priority_capability(0)),
        |value| {
            writes.borrow_mut().push(value);
            Ok(())
        },
    );
    assert!(unconfirmed.is_none());
    assert_eq!(*writes.borrow(), vec![false, true]);
    drop(guard);
}

fn zoom_capability(minimum: i64, maximum: i64) -> v4l::v4l_sys::v4l2_query_ext_ctrl {
    use v4l::v4l_sys as raw;

    // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
    let mut query: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
    query.id = crate::V4L2_CID_ZOOM_ABSOLUTE;
    query.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER;
    query.minimum = minimum;
    query.maximum = maximum;
    query.step = 1;
    query
}

#[test]
fn rgb_zoom_reset_checks_lease_undoes_clamp_and_gates_restore_on_quiescence_and_fd() {
    use std::os::unix::fs::symlink;

    let (guard, expected) = fixture();
    let operation = acquire(&expected);

    // Lease invalidated during capability query must never enter the setter.
    let armed = crate::apply_zoom_reset_with(
        operation.lease(),
        RGB,
        -1,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(200),
            })
        },
        || {
            guard.endpoint_invalidation_observer(IR)();
            Ok(zoom_capability(100, 500))
        },
        |_| panic!("invalidated lease must not write zoom"),
    );
    assert!(armed.is_none());
    drop(operation);
    drop(guard);

    // Real fd backed by matching fixture sysfs identity for restore fd checks.
    let _roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-1");
        let iface = usb.join("2-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0001\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();

    // Already at minimum: no-op, zero writes.
    let noop = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(100),
            })
        },
        || Ok(zoom_capability(100, 500)),
        |_| panic!("already-at-min zoom must not write"),
    );
    assert_eq!(noop, None);

    // Happy path: 200 -> 100 confirmed, returns (target=100, displaced=200).
    let current = Cell::new(200_i64);
    let writes = std::cell::RefCell::new(Vec::new());
    let armed = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(zoom_capability(100, 500)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(value)
        },
    );
    assert_eq!(armed, Some((100, 200)));
    assert_eq!(*writes.borrow(), vec![100]);

    // Active (non-quiescent) producer must withhold restore.
    let producer = crate::capture_shutdown::Producer::for_test();
    producer.begin().unwrap();
    writes.borrow_mut().clear();
    let restored = crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 200),
        || panic!("non-quiescent producer must withhold before reading"),
        |_| panic!("non-quiescent producer must withhold before writing"),
    );
    assert!(!restored);

    // Once quiescent, concurrent writer moving zoom to 350 prevents restore.
    producer.stopped();
    current.set(350);
    let restored = crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 200),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |_| panic!("concurrent writer value must not be overwritten"),
    );
    assert!(!restored);

    // When read-back still equals target 100, quiescent restore puts back 200.
    current.set(100);
    writes.borrow_mut().clear();
    let restored = crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 200),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    );
    assert!(restored);
    assert_eq!(*writes.borrow(), vec![200]);
    assert_eq!(current.get(), 200);

    // Driver clamps 100 to 120 -> setter returns effective 120, readback still
    // matches 120 -> immediate undo to 200 and returns None.
    current.set(200);
    writes.borrow_mut().clear();
    let clamped = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(zoom_capability(100, 500)),
        |value| {
            writes.borrow_mut().push(value);
            let effective = if value == 100 { 120 } else { value };
            current.set(effective);
            Ok(effective)
        },
    );
    assert_eq!(clamped, None);
    assert_eq!(*writes.borrow(), vec![100, 200]);
    assert_eq!(current.get(), 200);

    // Concurrent application writes 350 after our setter applied 100 (or even
    // after a driver clamp to 120): confirmation read observes 350 != applied,
    // so mismatch path must NOT roll back 200 over the concurrent writer's 350.
    current.set(200);
    writes.borrow_mut().clear();
    let raced = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(zoom_capability(100, 500)),
        |value| {
            writes.borrow_mut().push(value);
            // Setter succeeded at 100, then another app set zoom to 350 before readback.
            current.set(350);
            Ok(value)
        },
    );
    assert_eq!(raced, None);
    assert_eq!(
        *writes.borrow(),
        vec![100],
        "mismatch rollback must never overwrite a concurrent writer's newer zoom setting"
    );
    assert_eq!(current.get(), 350);

    // Lost own incarnation invalidates restore fd check and withholds restore.
    current.set(100);
    guard.endpoint_invalidation_observer("/dev/null")();
    let restored = crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 200),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |_| panic!("lost incarnation must not restore"),
    );
    assert!(!restored);
    drop(guard);
}

#[test]
fn rgb_menu_and_bool_auto_controls_respect_querymenu_lease_and_quiescence() {
    use std::os::unix::fs::symlink;
    use v4l::v4l_sys as raw;

    let _roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-1");
        let iface = usb.join("2-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0001\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();
    let menu_query = |id: u32| {
        // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
        let mut q: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
        q.id = id;
        q.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU;
        q.minimum = 0;
        q.maximum = 3;
        q
    };

    // 1. V4L2_CID_EXPOSURE_AUTO: MANUAL (1) -> APERTURE_PRIORITY (3), saving
    // companion V4L2_CID_EXPOSURE_ABSOLUTE (312) and restoring MANUAL before
    // writing back 312.
    let exposure_ctx = crate::ControlRestoreTarget {
        lease: operation.lease(),
        endpoint: "/dev/null",
        fd: dev.handle().fd(),
        label: "exposure-auto",
    };
    let saved_exposure = vec![crate::SavedManualControl {
        id: crate::V4L2_CID_EXPOSURE_ABSOLUTE,
        value: 312,
    }];
    let current = Cell::new(1_i64);
    let writes = std::cell::RefCell::new(Vec::new());
    let armed = crate::apply_exposure_auto_mode_with(
        exposure_ctx,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(menu_query(crate::V4L2_CID_EXPOSURE_AUTO)),
        |idx| idx == 3,
        || saved_exposure.clone(),
        |value| {
            writes
                .borrow_mut()
                .push((crate::V4L2_CID_EXPOSURE_AUTO, value));
            current.set(value);
            Ok(value)
        },
        |id, value| {
            writes.borrow_mut().push((id, value));
            Ok(())
        },
    );
    assert_eq!(armed, Some((3, 1, saved_exposure.clone())));
    assert_eq!(*writes.borrow(), vec![(crate::V4L2_CID_EXPOSURE_AUTO, 3)]);

    // Failed confirmation read after successful write(3) must still retain
    // cleanup ownership (3, 1, saved_exposure) rather than dropping the guard.
    current.set(1);
    writes.borrow_mut().clear();
    let read_calls = Cell::new(0usize);
    let armed_unconfirmed = crate::apply_exposure_auto_mode_with(
        exposure_ctx,
        || {
            let n = read_calls.get();
            read_calls.set(n + 1);
            if n == 0 {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_EXPOSURE_AUTO,
                    value: v4l::control::Value::Integer(current.get()),
                })
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        || Ok(menu_query(crate::V4L2_CID_EXPOSURE_AUTO)),
        |idx| idx == 3,
        || saved_exposure.clone(),
        |value| {
            writes
                .borrow_mut()
                .push((crate::V4L2_CID_EXPOSURE_AUTO, value));
            current.set(value);
            Ok(value)
        },
        |_, _| panic!("unconfirmed apply must not write manual immediately"),
    );
    assert_eq!(armed_unconfirmed, Some((3, 1, saved_exposure.clone())));
    assert_eq!(current.get(), 3);

    // Fallback to AUTO (0) when QUERYMENU(3) fails.
    current.set(1);
    writes.borrow_mut().clear();
    let fallback = crate::apply_exposure_auto_mode_with(
        exposure_ctx,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(menu_query(crate::V4L2_CID_EXPOSURE_AUTO)),
        |idx| idx == 0,
        Vec::new,
        |value| {
            writes
                .borrow_mut()
                .push((crate::V4L2_CID_EXPOSURE_AUTO, value));
            current.set(value);
            Ok(value)
        },
        |_, _| Ok(()),
    );
    assert_eq!(fallback, Some((0, 1, Vec::new())));
    assert_eq!(*writes.borrow(), vec![(crate::V4L2_CID_EXPOSURE_AUTO, 0)]);

    // Already APERTURE_PRIORITY (3): zero writes.
    current.set(3);
    let noop = crate::apply_exposure_auto_mode_with(
        exposure_ctx,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(menu_query(crate::V4L2_CID_EXPOSURE_AUTO)),
        |_| true,
        || panic!("already auto exposure must not snapshot manual controls"),
        |_| panic!("already auto exposure must not write"),
        |_, _| panic!("already auto exposure must not write manual controls"),
    );
    assert_eq!(noop, None);

    // Non-quiescent producer withholds menu and manual restore; quiescent
    // restores MANUAL (1) FIRST, then V4L2_CID_EXPOSURE_ABSOLUTE (312).
    let producer = crate::capture_shutdown::Producer::for_test();
    producer.begin().unwrap();
    assert!(!crate::restore_menu_control_with(
        Some(&producer),
        exposure_ctx,
        (3, 1),
        &saved_exposure,
        || panic!("non-quiescent producer must withhold menu restore"),
        |_| panic!("non-quiescent producer must not write"),
        |_, _| panic!("non-quiescent producer must not write manual controls"),
    ));
    producer.stopped();
    writes.borrow_mut().clear();
    // Failed menu write must not write manual exposure while still in auto mode.
    assert!(!crate::restore_menu_control_with(
        Some(&producer),
        exposure_ctx,
        (3, 1),
        &saved_exposure,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
        |_, _| panic!("failed auto->manual restore must not write manual exposure"),
    ));
    assert!(crate::restore_menu_control_with(
        Some(&producer),
        exposure_ctx,
        (3, 1),
        &saved_exposure,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |value| {
            writes
                .borrow_mut()
                .push((crate::V4L2_CID_EXPOSURE_AUTO, value));
            current.set(value);
            Ok(())
        },
        |id, value| {
            writes.borrow_mut().push((id, value));
            Ok(())
        },
    ));
    assert_eq!(
        *writes.borrow(),
        vec![
            (crate::V4L2_CID_EXPOSURE_AUTO, 1),
            (crate::V4L2_CID_EXPOSURE_ABSOLUTE, 312),
        ]
    );

    // 2. V4L2_CID_POWER_LINE_FREQUENCY: leaves 50 Hz (1) and 60 Hz (2) untouched,
    // rescues Disabled (0) -> Auto (3) only when QUERYMENU(3) succeeds, and
    // retains cleanup ownership on a failed confirmation read.
    let plf_ctx = crate::ControlRestoreTarget {
        lease: operation.lease(),
        endpoint: "/dev/null",
        fd: dev.handle().fd(),
        label: "power-line-frequency",
    };
    for kept in [1_i64, 2] {
        assert_eq!(
            crate::apply_power_line_frequency_with(
                plf_ctx,
                || {
                    Ok(v4l::control::Control {
                        id: crate::V4L2_CID_POWER_LINE_FREQUENCY,
                        value: v4l::control::Value::Integer(kept),
                    })
                },
                || Ok(menu_query(crate::V4L2_CID_POWER_LINE_FREQUENCY)),
                |_| true,
                |_| panic!("50/60 Hz mains frequency must never be overridden"),
            ),
            None
        );
    }
    current.set(0);
    writes.borrow_mut().clear();
    assert_eq!(
        crate::apply_power_line_frequency_with(
            plf_ctx,
            || {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_POWER_LINE_FREQUENCY,
                    value: v4l::control::Value::Integer(current.get()),
                })
            },
            || Ok(menu_query(crate::V4L2_CID_POWER_LINE_FREQUENCY)),
            |idx| idx == 3,
            |value| {
                writes
                    .borrow_mut()
                    .push((crate::V4L2_CID_POWER_LINE_FREQUENCY, value));
                current.set(value);
                Ok(value)
            },
        ),
        Some((3, 0))
    );
    assert_eq!(
        *writes.borrow(),
        vec![(crate::V4L2_CID_POWER_LINE_FREQUENCY, 3)]
    );
    current.set(0);
    let plf_reads = Cell::new(0usize);
    assert_eq!(
        crate::apply_power_line_frequency_with(
            plf_ctx,
            || {
                let n = plf_reads.get();
                plf_reads.set(n + 1);
                if n == 0 {
                    Ok(v4l::control::Control {
                        id: crate::V4L2_CID_POWER_LINE_FREQUENCY,
                        value: v4l::control::Value::Integer(current.get()),
                    })
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            || Ok(menu_query(crate::V4L2_CID_POWER_LINE_FREQUENCY)),
            |idx| idx == 3,
            |value| {
                current.set(value);
                Ok(value)
            },
        ),
        Some((3, 0)),
        "failed confirmation read after successful anti-flicker write must retain cleanup ownership"
    );

    // 3. Boolean auto controls (FOCUS_AUTO and AUTO_WHITE_BALANCE):
    // false -> true confirmed + quiescent restore back to false followed by
    // restoring saved manual focus/white-balance values.
    for (id, manual_id, manual_val) in [
        (
            crate::V4L2_CID_FOCUS_AUTO,
            crate::V4L2_CID_FOCUS_ABSOLUTE,
            140_i64,
        ),
        (
            crate::V4L2_CID_AUTO_WHITE_BALANCE,
            crate::V4L2_CID_WHITE_BALANCE_TEMPERATURE,
            4200_i64,
        ),
    ] {
        // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
        let mut bq: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
        bq.id = id;
        bq.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN;
        bq.minimum = 0;
        bq.maximum = 1;

        let bctx = crate::ControlRestoreTarget {
            lease: operation.lease(),
            endpoint: "/dev/null",
            fd: dev.handle().fd(),
            label: "bool-auto",
        };
        let saved_manual = vec![crate::SavedManualControl {
            id: manual_id,
            value: manual_val,
        }];
        let bcur = Cell::new(false);
        let bwrites = std::cell::RefCell::new(Vec::new());
        let armed = crate::apply_bool_enable_with(
            id,
            bctx,
            || {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Boolean(bcur.get()),
                })
            },
            || Ok(bq),
            || saved_manual.clone(),
            |v| {
                bwrites.borrow_mut().push((id, i64::from(v)));
                bcur.set(v);
                Ok(())
            },
            |mid, val| {
                bwrites.borrow_mut().push((mid, val));
                Ok(())
            },
        );
        assert_eq!(armed, Some((false, saved_manual.clone())));
        assert_eq!(*bwrites.borrow(), vec![(id, 1)]);

        // Failed auto->manual restore must not touch the companion manual control.
        assert!(!crate::restore_bool_control_with(
            Some(&producer),
            bctx,
            false,
            &saved_manual,
            || {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Boolean(bcur.get()),
                })
            },
            |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
            |_, _| panic!("failed bool restore must not write manual companion control"),
        ));

        // Quiescent restore puts back false FIRST, then restores saved manual
        // value; non-clobber skips both if already false.
        bwrites.borrow_mut().clear();
        assert!(crate::restore_bool_control_with(
            Some(&producer),
            bctx,
            false,
            &saved_manual,
            || {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Boolean(bcur.get()),
                })
            },
            |v| {
                bwrites.borrow_mut().push((id, i64::from(v)));
                bcur.set(v);
                Ok(())
            },
            |mid, val| {
                bwrites.borrow_mut().push((mid, val));
                Ok(())
            },
        ));
        assert_eq!(*bwrites.borrow(), vec![(id, 0), (manual_id, manual_val)]);
        assert!(!crate::restore_bool_control_with(
            Some(&producer),
            bctx,
            false,
            &saved_manual,
            || {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Boolean(bcur.get()),
                })
            },
            |_| panic!("already false must not write again"),
            |_, _| panic!("already false must not overwrite concurrent manual value"),
        ));

        // Failed confirmation read during apply_bool_enable_with rolls back
        // false and restores the saved manual control immediately.
        bcur.set(false);
        bwrites.borrow_mut().clear();
        let breads = Cell::new(0usize);
        let rolled_back = crate::apply_bool_enable_with(
            id,
            bctx,
            || {
                let n = breads.get();
                breads.set(n + 1);
                if n == 0 {
                    Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::Boolean(bcur.get()),
                    })
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            || Ok(bq),
            || saved_manual.clone(),
            |v| {
                bwrites.borrow_mut().push((id, i64::from(v)));
                bcur.set(v);
                Ok(())
            },
            |mid, val| {
                bwrites.borrow_mut().push((mid, val));
                Ok(())
            },
        );
        assert_eq!(rolled_back, None);
        assert_eq!(
            *bwrites.borrow(),
            vec![(id, 1), (id, 0), (manual_id, manual_val)]
        );
    }
    drop(guard);
}

#[test]
fn ir_zoom_reset_restores_on_drop_and_after_privacy_refusal_quiescence() {
    use std::os::unix::fs::symlink;

    // Bind /dev/null as the IR endpoint to exercise real fd restore validation.
    let _roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-2");
        let iface = usb.join("2-2:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 2, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, RGB, *b"YUYV"), camera(2, "/dev/null", *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();

    // Engaged privacy shutter forbids forward IR zoom writes.
    assert!(crate::privacy_permits_ir_capture(Ok(Some(true))).is_err());

    // Open shutter: IR zoom resets 250 -> 100 and arms restore.
    let current = Cell::new(250_i64);
    let writes = std::cell::RefCell::new(Vec::new());
    let armed = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        || Ok(zoom_capability(100, 400)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(value)
        },
    );
    assert_eq!(armed, Some((100, 250)));

    // Simulate privacy refusal teardown: restore is withheld while producer is
    // live, then runs cleanly once teardown confirms quiescence.
    let producer = crate::capture_shutdown::Producer::for_test();
    producer.begin().unwrap();
    assert!(!crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 250),
        || panic!("must withhold IR zoom restore until quiescence"),
        |_| panic!("must not write IR zoom before quiescence"),
    ));
    producer.stopped();
    writes.borrow_mut().clear();
    assert!(crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 250),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    ));
    assert_eq!(*writes.borrow(), vec![250]);
    assert_eq!(current.get(), 250);

    // Successful forward IR zoom reset (250 -> 100) followed by a transient
    // confirmation read error must still retain cleanup ownership (100, 250)
    // so teardown re-confirms ownership and restores 250.
    current.set(250);
    writes.borrow_mut().clear();
    let zoom_reads = Cell::new(0usize);
    let armed_unconfirmed = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            let n = zoom_reads.get();
            zoom_reads.set(n + 1);
            if n == 0 {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                    value: v4l::control::Value::Integer(current.get()),
                })
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        || Ok(zoom_capability(100, 400)),
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(value)
        },
    );
    assert_eq!(armed_unconfirmed, Some((100, 250)));
    assert_eq!(current.get(), 100);
    // Once readback recovers on teardown, restore puts 250 back cleanly.
    writes.borrow_mut().clear();
    assert!(crate::restore_zoom_with(
        Some(&producer),
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        (100, 250),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(current.get()),
            })
        },
        |value| {
            writes.borrow_mut().push(value);
            current.set(value);
            Ok(())
        },
    ));
    assert_eq!(*writes.borrow(), vec![250]);
    assert_eq!(current.get(), 250);

    // If the driver clamps our write right back to `displaced` (250) and the
    // confirmation read fails, nothing changed so no restore guard is armed.
    let noop_reads = Cell::new(0usize);
    let unchanged = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            let n = noop_reads.get();
            noop_reads.set(n + 1);
            if n == 0 {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                    value: v4l::control::Value::Integer(250),
                })
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        || Ok(zoom_capability(100, 400)),
        |_| Ok(250),
    );
    assert_eq!(unchanged, None);
    drop(guard);
}

/// `count` RGB frames then `count` IR frames, each role ordered and disjoint,
/// every IR frame after the last RGB frame (ADR-0032, amendment 2026-10-13,
/// section 8).
fn batch_frames(
    operation: &CameraOperationSession,
    count: usize,
) -> (Vec<Frame>, Vec<(Frame, IrCaptureStats)>) {
    let start = Instant::now();
    let binding = |path, role| operation.lease().frame_binding(path, role).unwrap();
    let rgb = (0..count)
        .map(|i| {
            bound_uniform_frame(
                binding(RGB, contracts::StreamRole::Rgb),
                start + Duration::from_millis(10 * i as u64),
            )
        })
        .collect();
    let ir = (0..count)
        .map(|i| {
            (
                bound_uniform_frame(
                    binding(IR, contracts::StreamRole::Ir),
                    start + Duration::from_millis(1000 + 10 * i as u64),
                ),
                uniform_ir_stats(),
            )
        })
        .collect();
    (rgb, ir)
}

fn batch_request(pairs: usize) -> crate::split_capture::SplitBatchRequest {
    crate::split_capture::SplitBatchRequest {
        pairs,
        deadline: Instant::now() + Duration::from_secs(30),
    }
}

#[test]
fn split_batch_returns_ordered_pairs_with_the_rgb_session_before_ir() {
    let (guard, expected) = fixture();
    let operation = acquire(&expected);
    let (rgb, ir) = batch_frames(&operation, 5);
    let control = CaptureControl::with_progress(no_progress());
    let phase = Cell::new(0);
    let batch = crate::split_capture::capture_split_batch_with(
        RGB,
        IR,
        &operation,
        &control,
        batch_request(5),
        |checkpoint| {
            checkpoint().unwrap();
            phase.set(1);
            Ok(rgb)
        },
        |checkpoint| {
            checkpoint().unwrap();
            assert_eq!(phase.get(), 1, "the IR session starts after the RGB one");
            phase.set(2);
            Ok(ir)
        },
    )
    .unwrap();
    assert_eq!(batch.len(), 5);
    let pairs = batch.into_pair_captures(&operation).unwrap();
    assert_eq!(pairs.len(), 5);
    for window in pairs.windows(2) {
        assert!(window[0].rgb().captured.end < window[1].rgb().captured.start);
        assert!(window[0].ir().captured.end < window[1].ir().captured.start);
    }
    for pair in &pairs {
        pair.revalidate(&operation).unwrap();
    }
    drop(pairs);
    drop(operation);
    assert_eq!(guard.lease_counts_observer()(), (0, 0));
}

#[test]
fn split_batch_refuses_partial_misordered_or_overlapping_samples() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    let control = CaptureControl::with_progress(no_progress());
    let run = |rgb: Vec<Frame>, ir: Vec<(Frame, IrCaptureStats)>| {
        crate::split_capture::capture_split_batch_with(
            RGB,
            IR,
            &operation,
            &control,
            batch_request(5),
            |_| Ok(rgb),
            |_| Ok(ir),
        )
        .map(|batch| batch.len())
    };
    // One RGB sample short: no partial batch.
    let (mut rgb, ir) = batch_frames(&operation, 5);
    rgb.pop();
    assert!(run(rgb, ir).is_err());
    // An RGB sample inside the IR phase.
    let (mut rgb, ir) = batch_frames(&operation, 5);
    let late = ir[0].0.captured.start + Duration::from_millis(1);
    rgb[4] = bound_uniform_frame(
        operation
            .lease()
            .frame_binding(RGB, contracts::StreamRole::Rgb)
            .unwrap(),
        late,
    );
    assert!(run(rgb, ir).is_err());
    // IR samples out of order.
    let (rgb, mut ir) = batch_frames(&operation, 5);
    ir.swap(1, 2);
    assert!(run(rgb, ir).is_err());
    // IR without active illumination provenance.
    let (rgb, mut ir) = batch_frames(&operation, 5);
    ir[3].0 = bound_uniform_frame_with(
        operation
            .lease()
            .frame_binding(IR, contracts::StreamRole::Ir)
            .unwrap(),
        ir[3].0.captured.start,
        contracts::IlluminationProvenance::Unknown,
        true,
        false,
    );
    assert!(run(rgb, ir).is_err());
    let (rgb, ir) = batch_frames(&operation, 5);
    assert_eq!(run(rgb, ir).unwrap(), 5, "the same frames in order pass");
}

#[test]
fn split_batch_refuses_counts_outside_one_through_five_and_expired_deadlines() {
    let (_guard, expected) = fixture();
    let operation = acquire(&expected);
    let control = CaptureControl::with_progress(no_progress());
    for pairs in [0, 6] {
        let opened = Cell::new(false);
        let result = crate::split_capture::capture_split_batch_with(
            RGB,
            IR,
            &operation,
            &control,
            batch_request(pairs),
            |_| {
                opened.set(true);
                Ok(Vec::new())
            },
            |_| Ok(Vec::new()),
        );
        assert!(result.is_err(), "{pairs} pairs");
        assert!(!opened.get(), "{pairs} pairs: refused before any capture");
    }
    let opened = Cell::new(false);
    let result = crate::split_capture::capture_split_batch_with(
        RGB,
        IR,
        &operation,
        &control,
        crate::split_capture::SplitBatchRequest {
            pairs: 5,
            deadline: Instant::now(),
        },
        |_| {
            opened.set(true);
            Ok(Vec::new())
        },
        |_| Ok(Vec::new()),
    );
    assert!(
        matches!(result, Err(Error::DeadlineExpired)),
        "expected Error::DeadlineExpired"
    );
    assert!(
        !opened.get(),
        "an expired deadline refuses before any capture"
    );
}

#[test]
fn rgb_control_write_failures_and_rollback_retentions_preserve_invariants() {
    use std::os::unix::fs::symlink;
    use v4l::v4l_sys as raw;

    let _roots = crate::hostfs::test::fixture_with(|_, sys| {
        let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
        let usb = hub.join("2-1");
        let iface = usb.join("2-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::create_dir_all(sys.join("dev/char")).unwrap();
        symlink(&iface, sys.join("dev/char/1:3")).unwrap();
        std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "0001\n").unwrap();
        std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(
            usb.join("descriptors"),
            [
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 1, 0, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0,
            ],
        )
        .unwrap();
    });
    let camera = |port, path: &str, format| Camera {
        topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
        identity: format!("1234:000{port}"),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: irlume_common::split_key::SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![Endpoint {
            path: path.into(),
            formats: vec![format],
        }],
    };
    let guard =
        Guard::install(&[camera(1, "/dev/null", *b"YUYV"), camera(2, IR, *b"GREY")]).unwrap();
    let (snapshot, sides) = camera_inventory_publication();
    let side = |role| {
        let e = sides.iter().find(|e| e.role == role).unwrap();
        SplitSideExpectation {
            instance_id: e.instance_id.clone(),
            generation: e.generation,
            endpoint: e.endpoint.clone(),
            identity: e.identity.clone(),
            controller: e.controller.clone(),
            domain: e.domain.clone(),
            ports: e.ports.clone(),
        }
    };
    let expected = SplitLeaseRequest {
        supervisor_id: snapshot.supervisor_id.unwrap(),
        revision: snapshot.revision,
        rgb: side(Role::Rgb),
        ir: side(Role::Ir),
    };
    let operation = acquire(&expected);
    let dev = v4l::Device::with_path("/dev/null").unwrap();

    // Exposure auto priority forward write failure returns None without confirmation read.
    let reads = Cell::new(0usize);
    let ae_prio_failed = crate::apply_exposure_auto_priority_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            reads.set(reads.get() + 1);
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
                value: v4l::control::Value::Boolean(true),
            })
        },
        || Ok(exposure_auto_priority_capability(0)),
        |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
    );
    assert!(ae_prio_failed.is_none());
    assert_eq!(reads.get(), 1);

    // Zoom clamped to 120 where immediate undo write fails: retains ownership of (120, 200).
    let zoom_cur = Cell::new(200_i64);
    let zoom_calls = Cell::new(0usize);
    let zoom_retained = crate::apply_zoom_reset_with(
        operation.lease(),
        "/dev/null",
        dev.handle().fd(),
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                value: v4l::control::Value::Integer(zoom_cur.get()),
            })
        },
        || Ok(zoom_capability(100, 500)),
        |_| {
            let n = zoom_calls.get();
            zoom_calls.set(n + 1);
            if n == 0 {
                zoom_cur.set(120);
                Ok(120)
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
    );
    assert_eq!(zoom_retained, Some((120, 200)));
    assert_eq!(zoom_calls.get(), 2);

    // Menu control clamped to 2 where immediate undo fails: retains ownership of (2, 1, saved).
    // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
    let mut menu_q: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
    menu_q.id = crate::V4L2_CID_EXPOSURE_AUTO;
    menu_q.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU;
    menu_q.minimum = 0;
    menu_q.maximum = 3;
    let menu_ctx = crate::ControlRestoreTarget {
        lease: operation.lease(),
        endpoint: "/dev/null",
        fd: dev.handle().fd(),
        label: "exposure-auto",
    };
    let saved = vec![crate::SavedManualControl {
        id: crate::V4L2_CID_EXPOSURE_ABSOLUTE,
        value: 250,
    }];
    let menu_cur = Cell::new(1_i64);
    let menu_writes = Cell::new(0usize);
    let menu_retained = crate::apply_exposure_auto_mode_with(
        menu_ctx,
        || {
            Ok(v4l::control::Control {
                id: crate::V4L2_CID_EXPOSURE_AUTO,
                value: v4l::control::Value::Integer(menu_cur.get()),
            })
        },
        || Ok(menu_q),
        |idx| idx == 3,
        || saved.clone(),
        |_| {
            let n = menu_writes.get();
            menu_writes.set(n + 1);
            if n == 0 {
                menu_cur.set(2);
                Ok(2)
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        |_, _| panic!("failed menu undo must not restore manual controls"),
    );
    assert_eq!(menu_retained, Some((2, 1, saved)));
    assert_eq!(menu_writes.get(), 2);

    // Bool control unconfirmed readback where immediate undo fails: retains ownership.
    // SAFETY: v4l2_query_ext_ctrl contains only integer scalars and arrays.
    let mut bool_q: raw::v4l2_query_ext_ctrl = unsafe { std::mem::zeroed() };
    bool_q.id = crate::V4L2_CID_FOCUS_AUTO;
    bool_q.type_ = raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN;
    bool_q.minimum = 0;
    bool_q.maximum = 1;
    let bool_ctx = crate::ControlRestoreTarget {
        lease: operation.lease(),
        endpoint: "/dev/null",
        fd: dev.handle().fd(),
        label: "focus-auto",
    };
    let bool_saved = vec![crate::SavedManualControl {
        id: crate::V4L2_CID_FOCUS_ABSOLUTE,
        value: 80,
    }];
    let bool_reads = Cell::new(0usize);
    let bool_writes = Cell::new(0usize);
    let bool_retained = crate::apply_bool_enable_with(
        crate::V4L2_CID_FOCUS_AUTO,
        bool_ctx,
        || {
            let n = bool_reads.get();
            bool_reads.set(n + 1);
            if n == 0 {
                Ok(v4l::control::Control {
                    id: crate::V4L2_CID_FOCUS_AUTO,
                    value: v4l::control::Value::Boolean(false),
                })
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        || Ok(bool_q),
        || bool_saved.clone(),
        |_| {
            let n = bool_writes.get();
            bool_writes.set(n + 1);
            if n == 0 {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        },
        |_, _| panic!("failed bool undo must not restore manual focus"),
    );
    assert_eq!(bool_retained, Some((false, bool_saved)));
    assert_eq!(bool_writes.get(), 2);
    drop(guard);
}
