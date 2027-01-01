// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Closed-lid camera routing, standing built-in refusal, `Engine::with_lid_state`
//! RAII scoping, and lazy post-suspend cache reset tests.

use super::*;
use crate::account_selection::{
    select_account_classified_with_lid, ClassifiedChoice, CLOSED_LID_REFUSAL,
};
use irlume_camera::test_support::{Camera, Endpoint, Guard};
use irlume_common::config::FaceSensorPolicy;
use irlume_common::split_key::SplitDomain;
use irlume_core::multi_camera::selection::LidState;
use irlume_core::multi_camera::{
    save_secondary, secondary_store_path, CameraGroupId, GroupPair, SecondaryGroup,
    SecondaryProfileScans, SecondaryStore, SECONDARY_STORE_VERSION,
};
use irlume_core::storage::{CameraBinding, Enrollment, FaceProfile, FaceScan, PrimarySnapshot};
use irlume_core::template_key::RequestTemplateKey;
use std::path::PathBuf;
use std::time::Duration;

const BUILT_IN_ID: &str = "3277:0059:builtin";
const EXTERNAL_ID: &str = "046d:085e:dock";
const BUILT_IN_RGB: &str = "/dev/irlume-lid-builtin-rgb";
const BUILT_IN_IR: &str = "/dev/irlume-lid-builtin-ir";
const EXTERNAL_RGB: &str = "/dev/irlume-lid-ext-rgb";
const EXTERNAL_IR: &str = "/dev/irlume-lid-ext-ir";

struct Sandbox {
    dir: PathBuf,
    _no_tpm: irlume_core::template_key::test_support::TpmPresence,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let no_tpm = irlume_core::template_key::test_support::TpmPresence::force(false);
        let dir = std::env::temp_dir().join(format!("irlume-lid-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir sandbox");
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_RGB_DEVICE");
        std::env::remove_var("IRLUME_IR_DEVICE");
        Self {
            dir,
            _no_tpm: no_tpm,
        }
    }

    fn write_primary(&self, user: &str, enr: &Enrollment) -> Vec<u8> {
        let bytes = serde_json::to_vec(enr).expect("serialize primary");
        std::fs::write(self.dir.join(format!("{user}.json")), &bytes).expect("write primary");
        bytes
    }

    fn snapshot(enr: &Enrollment, bytes: &[u8]) -> PrimarySnapshot {
        PrimarySnapshot {
            enrollment: enr.clone(),
            bytes: bytes.to_vec(),
            key: None,
        }
    }

    fn write_secondary_group(
        &self,
        user: &str,
        primary_bytes: &[u8],
        group_id: &str,
        pair_id: &str,
        scan: FaceScan,
    ) {
        let store = SecondaryStore {
            format_version: SECONDARY_STORE_VERSION,
            owner: user.into(),
            generation: 1,
            primary_snapshot_sha256: irlume_common::sha256_hex(primary_bytes),
            groups: vec![SecondaryGroup {
                id: CameraGroupId::new(group_id.into()).unwrap(),
                pair: GroupPair::Ordinary {
                    rgb: Some(pair_id.into()),
                    ir: Some(pair_id.into()),
                },
                profiles: vec![SecondaryProfileScans {
                    profile: "default".into(),
                    scans: vec![scan],
                    ir_calibs: Default::default(),
                }],
                ir_to_rgb_registration: None,
            }],
            last_consumed_authorization_id: None,
        };
        save_secondary(&secondary_store_path(user), &store).expect("save secondary");
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct StandingRestore<'a> {
    engine: &'a mut Engine,
    prev_rgb: String,
    prev_ir: String,
    prev_ir_available: bool,
}

impl<'a> StandingRestore<'a> {
    fn new(engine: &'a mut Engine) -> Self {
        let prev_rgb = engine.rgb_dev.clone();
        let prev_ir = engine.ir_dev.clone();
        let prev_ir_available = engine.ir_available;
        Self {
            engine,
            prev_rgb,
            prev_ir,
            prev_ir_available,
        }
    }
}

impl Drop for StandingRestore<'_> {
    fn drop(&mut self) {
        self.engine.rgb_dev = self.prev_rgb.clone();
        self.engine.ir_dev = self.prev_ir.clone();
        self.engine.ir_available = self.prev_ir_available;
        self.engine.standing_built_in_override = None;
        self.engine.built_in_devices_override.clear();
    }
}

fn ordinary_camera(
    topology: &str,
    identity: &str,
    fixed: bool,
    rgb_path: &str,
    ir_path: &str,
    port: u8,
) -> Camera {
    Camera {
        topology: topology.into(),
        identity: identity.into(),
        fixed,
        controller: "0000:00:14.0".into(),
        domain: SplitDomain::Usb2,
        ports: vec![port],
        endpoints: vec![
            Endpoint {
                path: rgb_path.into(),
                formats: vec![*b"YUYV"],
            },
            Endpoint {
                path: ir_path.into(),
                formats: vec![*b"GREY"],
            },
        ],
    }
}

fn sample_scan(embed_space: &str, ir_space: &str) -> FaceScan {
    let mut vec = vec![0.0f32; 512];
    vec[0] = 1.0;
    FaceScan {
        name: "front".into(),
        rgb: vec.clone(),
        ir: Some(vec),
        embed_space: Some(embed_space.into()),
        ir_space: Some(ir_space.into()),
        ir_center_edge_ratio: 1.5,
        ir_brightness: 120.0,
        pitch: 0.0,
        captured_at: None,
        yaw: None,
        rgb_brightness: None,
        ambient_lit: None,
        generation: None,
    }
}

fn sample_enrollment(
    user: &str,
    binding: Option<CameraBinding>,
    embed_space: &str,
    ir_space: &str,
) -> Enrollment {
    let mut enr = Enrollment::new(user);
    enr.camera_binding = binding;
    enr.profiles.push(FaceProfile {
        name: "default".into(),
        scans: vec![sample_scan(embed_space, ir_space)],
        ir_calib: None,
        ir_calibs: Default::default(),
        ir_calibs_v2: Default::default(),
    });
    enr
}

#[test]
fn select_account_classified_with_lid_maps_lid_closed_and_selects_external() {
    let _env = env_guard();
    let mut shared = shared();
    let sandbox = Sandbox::new("select-classified");
    let user = "lid-select-user";
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    // 1. Built-in primary only: LidState::Closed refuses with SetupUnavailable.
    let built_in_only = Guard::install(&[ordinary_camera(
        "/devices/lid/builtin",
        BUILT_IN_ID,
        true,
        BUILT_IN_RGB,
        BUILT_IN_IR,
        1,
    )])
    .unwrap();
    let primary_enr = sample_enrollment(
        user,
        Some(CameraBinding::Ordinary {
            rgb: Some(BUILT_IN_ID.into()),
            ir: Some(BUILT_IN_ID.into()),
        }),
        &embed_space,
        &ir_space,
    );
    let primary_bytes = sandbox.write_primary(user, &primary_enr);

    {
        let restore = StandingRestore::new(&mut shared.engine);
        let request = restore
            .engine
            .prepare_authentication_camera_request()
            .unwrap();
        let selection = request.camera_selection.as_ref().unwrap();
        let mut keys = RequestTemplateKey::for_store(request.enrollment_store());
        let refused = match select_account_classified_with_lid(
            request.enrollment_store(),
            user,
            Sandbox::snapshot(&primary_enr, &primary_bytes),
            selection,
            |_| true,
            &mut keys,
            false,
            LidState::Closed,
        ) {
            Err(outcome) => outcome,
            Ok(_) => panic!("expected closed-lid refusal for built-in-only account"),
        };
        assert_eq!(refused.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(refused.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(refused.reason, CLOSED_LID_REFUSAL);
    }
    assert!(built_in_only.calls().is_empty());
    drop(built_in_only);

    // 2. Built-in primary + enrolled external secondary: LidState::Closed selects
    //    the external secondary; forbidding external cameras fails closed.
    let both = Guard::install(&[
        ordinary_camera(
            "/devices/lid/builtin",
            BUILT_IN_ID,
            true,
            BUILT_IN_RGB,
            BUILT_IN_IR,
            1,
        ),
        ordinary_camera(
            "/devices/lid/external",
            EXTERNAL_ID,
            false,
            EXTERNAL_RGB,
            EXTERNAL_IR,
            2,
        ),
    ])
    .unwrap();
    sandbox.write_secondary_group(
        user,
        &primary_bytes,
        "cam-dock",
        EXTERNAL_ID,
        sample_scan(&embed_space, &ir_space),
    );
    {
        let restore = StandingRestore::new(&mut shared.engine);
        let request = restore
            .engine
            .prepare_authentication_camera_request()
            .unwrap();
        let selection = request.camera_selection.as_ref().unwrap();
        let mut keys = RequestTemplateKey::for_store(request.enrollment_store());
        let chosen = select_account_classified_with_lid(
            request.enrollment_store(),
            user,
            Sandbox::snapshot(&primary_enr, &primary_bytes),
            selection,
            |_| true,
            &mut keys,
            false,
            LidState::Closed,
        );
        match chosen {
            Ok(ClassifiedChoice::Ordinary { pair, .. }) => {
                assert_eq!(pair.identity, EXTERNAL_ID);
                assert_eq!(pair.rgb, EXTERNAL_RGB);
            }
            Ok(_) => panic!("expected Ordinary external choice"),
            Err(outcome) => panic!("expected external choice, got refusal: {}", outcome.reason),
        }

        // Forbidding external cameras with closed lid fails closed.
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "1");
        let denied = match select_account_classified_with_lid(
            request.enrollment_store(),
            user,
            Sandbox::snapshot(&primary_enr, &primary_bytes),
            selection,
            |_| true,
            &mut keys,
            false,
            LidState::Closed,
        ) {
            Err(outcome) => outcome,
            Ok(_) => panic!("forbid_external + closed lid must fail closed"),
        };
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        assert_eq!(denied.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(denied.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(denied.reason, CLOSED_LID_REFUSAL);
    }
    assert!(both.calls().is_empty());
}

#[test]
fn with_lid_state_restores_prior_state_on_drop_and_panic_unwind() {
    let _env = env_guard();
    let mut shared = shared();
    assert_eq!(shared.engine.lid_state(), LidState::OpenOrUnknown);

    {
        let mut outer = shared.engine.with_lid_state(LidState::Closed);
        assert_eq!(outer.lid_state(), LidState::Closed);
        {
            let inner = outer.with_lid_state(LidState::OpenOrUnknown);
            assert_eq!(inner.lid_state(), LidState::OpenOrUnknown);
        }
        assert_eq!(outer.lid_state(), LidState::Closed);
    }
    assert_eq!(shared.engine.lid_state(), LidState::OpenOrUnknown);

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let scoped = shared.engine.with_lid_state(LidState::Closed);
        assert_eq!(scoped.lid_state(), LidState::Closed);
        panic!("simulated failure inside scoped lid state");
    }));
    assert!(unwound.is_err());
    assert_eq!(shared.engine.lid_state(), LidState::OpenOrUnknown);
}

#[test]
fn standing_nodes_are_built_in_covers_dual_rgb_only_external_and_unknown() {
    assert!(standing_nodes_are_built_in("fixed", Some("fixed")));
    assert!(standing_nodes_are_built_in("fixed", None));
    assert!(standing_nodes_are_built_in("fixed", Some("removable")));
    assert!(standing_nodes_are_built_in("removable", Some("fixed")));
    assert!(standing_nodes_are_built_in("fixed", Some("unknown")));
    assert!(standing_nodes_are_built_in("unknown", Some("fixed")));
    assert!(!standing_nodes_are_built_in("removable", Some("removable")));
    assert!(!standing_nodes_are_built_in("removable", None));
    assert!(!standing_nodes_are_built_in("unknown", Some("unknown")));
    assert!(!standing_nodes_are_built_in("removable", Some("unknown")));
    assert!(!standing_nodes_are_built_in("unknown", Some("removable")));
    assert!(!standing_nodes_are_built_in("unknown", None));
}

#[test]
fn closed_lid_refuses_legacy_pinned_identify_and_ir_only_before_opening_camera() {
    let _env = env_guard();
    let mut shared = shared();
    let sandbox = Sandbox::new("standing-and-ir");
    let user = "lid-standing-user";
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let recorder = Guard::install(&[ordinary_camera(
        "/devices/lid/builtin",
        BUILT_IN_ID,
        true,
        BUILT_IN_RGB,
        BUILT_IN_IR,
        1,
    )])
    .unwrap();

    // 1. Legacy unbound enrollment (SelectionOutcome::NotApplicable) on a
    //    built-in standing camera refuses cleanly under LidState::Closed.
    let legacy_enr = sample_enrollment(user, None, &embed_space, &ir_space);
    let _ = sandbox.write_primary(user, &legacy_enr);
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let mut req = scoped.prepare_authentication_camera_request().unwrap();
        let outcome = req
            .authenticate_for(user, Some("login"), AuthenticationPurpose::Verify)
            .unwrap();
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(outcome.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(outcome.reason, CLOSED_LID_REFUSAL);
    }
    assert!(recorder.calls().is_empty());

    // 2. Pinned camera (routes_accounts == false via IRLUME_RGB_DEVICE override)
    //    on a built-in standing camera refuses cleanly under LidState::Closed.
    std::env::set_var("IRLUME_RGB_DEVICE", BUILT_IN_RGB);
    std::env::set_var("IRLUME_IR_DEVICE", BUILT_IN_IR);
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let mut req = scoped.prepare_authentication_camera_request().unwrap();
        let outcome = req
            .authenticate_for(user, Some("login"), AuthenticationPurpose::Verify)
            .unwrap();
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(outcome.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(outcome.reason, CLOSED_LID_REFUSAL);
    }
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");
    assert!(recorder.calls().is_empty());

    // 3. Identify and IdentifyFor refuse built-in standing camera under
    //    LidState::Closed without opening any camera.
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let id_any = scoped.identify().unwrap();
        assert!(!id_any.live);
        assert_eq!(id_any.reason, CLOSED_LID_REFUSAL);
        assert_eq!(id_any.cause, Some(OutcomeCause::LidClosed));

        let id_for = scoped.identify_within(user).unwrap();
        assert!(!id_for.live);
        assert_eq!(id_for.reason, CLOSED_LID_REFUSAL);
        assert_eq!(id_for.cause, Some(OutcomeCause::LidClosed));
    }
    assert!(recorder.calls().is_empty());

    // 4. Identify on an EXTERNAL standing camera under LidState::Closed does
    //    NOT return the closed-lid refusal (reaches the camera open path).
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(EXTERNAL_RGB, EXTERNAL_IR);
        restore.engine.standing_built_in_override = Some(false);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        match scoped.identify() {
            Ok(outcome) => assert_ne!(outcome.reason, CLOSED_LID_REFUSAL),
            Err(error) => assert!(!error.to_string().contains(CLOSED_LID_REFUSAL)),
        }
    }

    // 5. IR-only routed preflight and authentication skip closed built-in
    //    cameras before opening any camera.
    let bound_enr = sample_enrollment(
        user,
        Some(CameraBinding::Ordinary {
            rgb: Some(BUILT_IN_ID.into()),
            ir: Some(BUILT_IN_ID.into()),
        }),
        &embed_space,
        &ir_space,
    );
    let _ = sandbox.write_primary(user, &bound_enr);
    let recorder_ir = Guard::install(&[ordinary_camera(
        "/devices/lid/builtin",
        BUILT_IN_ID,
        true,
        BUILT_IN_RGB,
        BUILT_IN_IR,
        1,
    )])
    .unwrap();
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let preflight = scoped.ir_only_preflight_details(user);
        assert_eq!(
            preflight.readiness,
            irlume_common::IrOnlyReadiness::BindingMismatch
        );

        let mut req = scoped.prepare_authentication_camera_request().unwrap();
        let outcome = req
            .authenticate_for_in_window_with_policy(
                user,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::IrOnlyExperimental,
                &(),
            )
            .unwrap();
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(outcome.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(outcome.reason, CLOSED_LID_REFUSAL);
    }
    assert!(recorder_ir.calls().is_empty());

    // 6. Explicit external IRLUME_RGB_DEVICE/IRLUME_IR_DEVICE overrides bypass
    //    account routing and must NOT be refused as BindingMismatch/closed-lid
    //    merely because the engine's standing pair was previously built-in.
    {
        struct ClearEnvOnDrop;
        impl Drop for ClearEnvOnDrop {
            fn drop(&mut self) {
                std::env::remove_var("IRLUME_RGB_DEVICE");
                std::env::remove_var("IRLUME_IR_DEVICE");
            }
        }
        std::env::set_var("IRLUME_RGB_DEVICE", EXTERNAL_RGB);
        std::env::set_var("IRLUME_IR_DEVICE", EXTERNAL_IR);
        let _clear_env = ClearEnvOnDrop;
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);

        let preflight = scoped.ir_only_preflight_details(user);
        assert_ne!(
            preflight.readiness,
            irlume_common::IrOnlyReadiness::BindingMismatch,
            "external IR override must not be refused using built-in standing engine state"
        );

        let mut req = scoped.prepare_authentication_camera_request().unwrap();
        let outcome = req
            .authenticate_for_in_window_with_policy(
                user,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::IrOnlyExperimental,
                &(),
            )
            .unwrap();
        assert_ne!(
            outcome.reason, CLOSED_LID_REFUSAL,
            "external IR override must not trigger closed-lid refusal for built-in standing engine"
        );
    }
}

#[test]
fn clear_runtime_capture_health_and_suspend_hook_bump_changes_and_skip_jout() {
    let _lock = crate::runtime_capture_health_test_lock();

    // Ensure clean starting state.
    let _ = clear_runtime_capture_health();
    let empty_before = runtime_capture_health_changes();
    assert_eq!(clear_runtime_capture_health(), 0);
    assert_eq!(
        runtime_capture_health_changes(),
        empty_before,
        "clearing an already-empty health table must not bump the change counter"
    );

    trip_runtime_capture_health("suspend-ctx-a", RuntimeDegradation::PairArmFailure);
    trip_runtime_capture_health("suspend-ctx-b", RuntimeDegradation::ContinuityLoss);
    let after_trip = runtime_capture_health_changes();

    assert_eq!(clear_runtime_capture_health(), 2);
    assert_eq!(
        runtime_capture_health_changes(),
        after_trip + 1,
        "clearing non-empty health table must bump the change counter once"
    );
    assert!(with_runtime_capture_health(|h| h.degradation("suspend-ctx-a")).is_none());
    assert!(with_runtime_capture_health(|h| h.degradation("suspend-ctx-b")).is_none());

    // Subsequent clear on empty table is a no-op with no counter bump.
    let after_clear = runtime_capture_health_changes();
    assert_eq!(clear_runtime_capture_health(), 0);
    assert_eq!(runtime_capture_health_changes(), after_clear);

    // Suspend hook with None leaves tripped state untouched.
    trip_runtime_capture_health("suspend-ctx-c", RuntimeDegradation::DeliveredRateShortfall);
    assert_eq!(handle_suspend_resume_with(|| None), None);
    assert!(with_runtime_capture_health(|h| h.degradation("suspend-ctx-c")).is_some());

    // Suspend hook with Some(slept) clears tripped state, bumps counter, and
    // logs via dlog! only (0 journal_out lines when debug logging is off, 1
    // debug line when IRLUME_LOG=debug is enabled; never jout_info!).
    let jout_before = irlume_common::journal_out::emitted_lines();
    let changes_before = runtime_capture_health_changes();
    let _reset_resume = arm_synthetic_suspend_gap_for_test(Duration::ZERO);
    assert_eq!(
        handle_suspend_resume_with(|| Some(Duration::from_secs(42))),
        Some(Duration::from_secs(42))
    );
    assert_eq!(runtime_capture_health_changes(), changes_before + 1);
    assert!(with_runtime_capture_health(|h| h.degradation("suspend-ctx-c")).is_none());
    let expected_lines = u64::from(irlume_common::dbglog::on());
    assert_eq!(
        irlume_common::journal_out::emitted_lines() - jout_before,
        expected_lines,
        "handle_suspend_resume_if_needed must log via dlog! only, never jout_info!"
    );
}

#[test]
fn enrollment_camera_preparation_paths_trigger_suspend_invalidation() {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();

    // 1. prepare_enrollment_camera triggers suspend invalidation at entry.
    let _ = clear_runtime_capture_health();
    trip_runtime_capture_health("prep-enroll-ctx", RuntimeDegradation::PairArmFailure);
    let before_ordinary = runtime_capture_health_changes();
    {
        let _gap = arm_synthetic_suspend_gap_for_test(Duration::from_secs(30));
        let invalid_choice = irlume_common::live_camera::EnrollmentCameraChoice {
            rgb: String::new(),
            ir: String::new(),
            expected: irlume_common::live_camera::CameraSelection {
                supervisor_id: String::new(),
                candidate: irlume_common::live_camera::CameraCandidate {
                    instance_id: String::new(),
                    generation: 0,
                    endpoint_paths: Vec::new(),
                },
            },
        };
        let _ = shared.engine.prepare_enrollment_camera(&invalid_choice);
    }
    assert!(
        runtime_capture_health_changes() > before_ordinary,
        "prepare_enrollment_camera must run suspend-resume invalidation"
    );
    assert!(with_runtime_capture_health(|h| h.degradation("prep-enroll-ctx")).is_none());

    // 2. prepare_split_enrollment_camera triggers suspend invalidation at entry.
    trip_runtime_capture_health("prep-split-ctx", RuntimeDegradation::ContinuityLoss);
    let before_split = runtime_capture_health_changes();
    {
        let _gap = arm_synthetic_suspend_gap_for_test(Duration::from_secs(45));
        let empty_side = irlume_common::split_wire::SplitSideGuard {
            instance_id: String::new(),
            generation: 0,
            endpoint: String::new(),
        };
        let invalid_guard = irlume_common::split_wire::SplitMutationGuard {
            supervisor_id: String::new(),
            revision: 0,
            rgb: empty_side.clone(),
            ir: empty_side,
        };
        let published = irlume_common::split_publish::Published {
            generation: 0,
            digest: String::new(),
        };
        let _ = shared
            .engine
            .prepare_split_enrollment_camera(&invalid_guard, &published);
    }
    assert!(
        runtime_capture_health_changes() > before_split,
        "prepare_split_enrollment_camera must run suspend-resume invalidation"
    );
    assert!(with_runtime_capture_health(|h| h.degradation("prep-split-ctx")).is_none());
}

#[test]
fn resume_backoff_window_arms_without_double_extending_on_subsequent_clock_gap() {
    let slot = std::sync::Mutex::new(None);
    let t0 = std::time::Instant::now();
    let off1 = Some(Duration::from_secs(100));
    assert_eq!(crate::resume_backoff_deadline_at(&slot, t0), None);

    // PrepareForSleep(false) arms a 10 s window starting at t0.
    crate::record_host_resume_at(&slot, t0, off1, true);
    let expected_end = t0 + crate::RESUME_BACKOFF_WINDOW;
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t0),
        Some(expected_end)
    );
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t0 + Duration::from_secs(9)),
        Some(expected_end)
    );

    // Racing clock-gap detection for the SAME suspend cycle (offset unchanged)
    // inside the active window must NOT extend it.
    crate::record_host_resume_at(&slot, t0 + Duration::from_secs(3), off1, false);
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t0 + Duration::from_secs(3)),
        Some(expected_end)
    );

    // Distinct second suspend cycle (boottime - monotonic jumped by >= 5 s)
    // after only 9 s of awake monotonic time MUST re-arm a full fresh 10 s window.
    let t_second_wake = t0 + Duration::from_secs(9);
    let off2 = Some(Duration::from_secs(160));
    crate::record_host_resume_at(&slot, t_second_wake, off2, false);
    let second_end = t_second_wake + crate::RESUME_BACKOFF_WINDOW;
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t_second_wake),
        Some(second_end),
        "distinct suspend cycle must re-arm a fresh 10 s backoff window"
    );

    // At exactly 10 s after the second wake (and 11 s), the window expires.
    assert_eq!(crate::resume_backoff_deadline_at(&slot, second_end), None);
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t_second_wake + Duration::from_secs(11)),
        None
    );

    // After expiry, a lazy clock-gap detection arms a fresh 10 s window.
    let t1 = t_second_wake + Duration::from_secs(11);
    let off3 = Some(Duration::from_secs(200));
    crate::record_host_resume_at(&slot, t1, off3, false);
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t1),
        Some(t1 + crate::RESUME_BACKOFF_WINDOW)
    );

    // A fresh explicit notify_host_resumed always re-arms from the new wake time.
    let t2 = t1 + Duration::from_secs(3);
    crate::record_host_resume_at(&slot, t2, off3, true);
    assert_eq!(
        crate::resume_backoff_deadline_at(&slot, t2),
        Some(t2 + crate::RESUME_BACKOFF_WINDOW)
    );

    // Legacy single-attempt mode (auth_deadline == None): sleep cap uses the
    // resume window instead of an already-past request_window.deadline.
    let started = std::time::Instant::now();
    let resume_end = started + Duration::from_secs(8);
    assert_eq!(
        crate::resolve_resume_backoff_sleep_cap(started, Some(resume_end), None),
        resume_end
    );
    let shorter_auth = started + Duration::from_secs(3);
    assert_eq!(
        crate::resolve_resume_backoff_sleep_cap(started, Some(resume_end), Some(shorter_auth)),
        shorter_auth
    );
}

#[test]
fn transient_resume_open_error_allowlist_and_non_transient_aborts() {
    // Linux errno numbers: ENODEV=19, ENOENT=2, EIO=5, EAGAIN=11,
    // ETIMEDOUT=110, ENOSPC=28, EPIPE=32, EPROTO=71.
    for code in [19, 2, 5, 11, 110, 28, 32, 71] {
        let err = irlume_common::Error::CameraUnavailable(format!(
            "/dev/video0: open failed (os error {code})"
        ));
        assert!(
            crate::is_transient_resume_open_error(&err),
            "errno {code} must be retryable during resume backoff"
        );
    }

    for non_transient in [
        irlume_common::Error::CameraUnavailable(
            "/dev/video0: permission denied (os error 13)".into(),
        ),
        irlume_common::Error::CameraUnavailable(
            "/dev/video0: operation not permitted (os error 1)".into(),
        ),
        irlume_common::Error::CameraUnavailable("/dev/video0: missing errno".into()),
        irlume_common::Error::CameraBusy("/dev/video0: busy (os error 16)".into()),
        irlume_common::Error::Hardware("camera lease stale".into()),
        irlume_common::Error::PrivacyShutter("/dev/video0: privacy switch ON".into()),
        irlume_common::Error::Policy("blocked by policy".into()),
        irlume_common::Error::NotAuthorized("denied".into()),
        irlume_common::Error::Preempted("cancelled".into()),
        irlume_common::Error::DeadlineExpired,
    ] {
        assert!(
            !crate::is_transient_resume_open_error(&non_transient),
            "{non_transient:?} must abort resume backoff immediately"
        );
    }
}

#[test]
fn open_pair_and_rgb_resume_backoff_schedule_drop_before_sleep_cap_and_rollback() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct DropHandle(Rc<Cell<usize>>);
    impl Drop for DropHandle {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    let transient = || {
        irlume_common::Error::CameraUnavailable("/dev/video2: waking sensor (os error 19)".into())
    };

    // 1. Exact schedule 50 -> 100 -> 200 -> 250 -> 250 ms, capped at remaining budget,
    //    and drops partial Ok(rgb) handle BEFORE every sleep!
    let start = std::time::Instant::now();
    let now = Cell::new(start);
    let resume_deadline = start + Duration::from_millis(900);
    let dropped = Rc::new(Cell::new(0usize));
    let attempts = Cell::new(0usize);
    let mut sleeps = Vec::new();
    let res: irlume_common::Result<(
        irlume_common::Result<DropHandle>,
        irlume_common::Result<DropHandle>,
    )> = crate::open_pair_with_resume_backoff(
        Some(resume_deadline),
        Some(start + Duration::from_secs(5)),
        true,
        || {
            attempts.set(attempts.get() + 1);
            (Ok(DropHandle(Rc::clone(&dropped))), Err(transient()))
        },
        || now.get(),
        |d| {
            let current_attempts = attempts.get();
            assert_eq!(
                dropped.get(),
                current_attempts,
                "partial Ok handle must be dropped before sleeping on attempt {current_attempts}"
            );
            sleeps.push(d.as_millis() as u64);
            now.set(now.get() + d);
        },
        || Ok(()),
    );
    let (rgb_res, ir_res) = res.expect("no cancellation");
    assert!(rgb_res.is_ok());
    assert!(ir_res.is_err());
    // 50 + 100 + 200 + 250 + 250 = 850, then final remaining = 50 -> 900 ms cap!
    assert_eq!(sleeps, vec![50, 100, 200, 250, 250, 50]);
    assert_eq!(attempts.get(), 7);

    // 2. Succeeds on attempt 3 after [50, 100] ms sleeps.
    let now = Cell::new(start);
    let mut attempts = 0usize;
    let mut sleeps = Vec::new();
    let res = crate::open_pair_with_resume_backoff(
        Some(start + Duration::from_secs(10)),
        None,
        true,
        || {
            attempts += 1;
            if attempts < 3 {
                (Err(transient()), Err(transient()))
            } else {
                (Ok(1u8), Ok(2u8))
            }
        },
        || now.get(),
        |d| {
            sleeps.push(d.as_millis() as u64);
            now.set(now.get() + d);
        },
        || Ok(()),
    )
    .expect("no cancellation");
    assert_eq!((res.0.unwrap(), res.1.unwrap()), (1, 2));
    assert_eq!(sleeps, vec![50, 100]);

    // 3. Mixed transient + non-transient (CameraBusy / PrivacyShutter / EACCES) aborts immediately.
    let make_fatals: [fn() -> irlume_common::Error; 3] = [
        || irlume_common::Error::CameraBusy("/dev/video2: busy".into()),
        || irlume_common::Error::PrivacyShutter("/dev/video2: shutter".into()),
        || irlume_common::Error::CameraUnavailable("/dev/video2: denied (os error 13)".into()),
    ];
    for make_fatal in make_fatals {
        let mut sleeps = Vec::new();
        let mut attempts = 0usize;
        let _ = crate::open_pair_with_resume_backoff::<u8, u8>(
            Some(start + Duration::from_secs(10)),
            None,
            true,
            || {
                attempts += 1;
                (Err(transient()), Err(make_fatal()))
            },
            || start,
            |d| sleeps.push(d),
            || Ok(()),
        )
        .expect("no cancellation");
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }

    // 4. Awake (resume_deadline == None) or disabled (IRLUME_RESUME_OPEN_BACKOFF=0) -> 0 sleeps.
    for (deadline, enabled) in [(None, true), (Some(start + Duration::from_secs(10)), false)] {
        let mut sleeps = Vec::new();
        let mut attempts = 0usize;
        let _ = crate::open_pair_with_resume_backoff::<u8, u8>(
            deadline,
            None,
            enabled,
            || {
                attempts += 1;
                (Err(transient()), Err(transient()))
            },
            || start,
            |d| sleeps.push(d),
            || Ok(()),
        )
        .expect("no cancellation");
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }

    // 5. Cancellation during sleep aborts without issuing another open attempt.
    let mut attempts = 0usize;
    let mut checks = 0usize;
    let cancelled = crate::open_pair_with_resume_backoff::<u8, u8>(
        Some(start + Duration::from_secs(10)),
        None,
        true,
        || {
            attempts += 1;
            (Err(transient()), Err(transient()))
        },
        || start,
        |_| {},
        || {
            checks += 1;
            if checks >= 2 {
                Err(irlume_common::Error::Preempted("cancelled".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(cancelled, Err(irlume_common::Error::Preempted(_))));
    assert_eq!(attempts, 1);

    // 6. auth_deadline < resume_deadline binds the cap strictly.
    let now = Cell::new(start);
    let mut sleeps = Vec::new();
    let _ = crate::open_pair_with_resume_backoff::<u8, u8>(
        Some(start + Duration::from_secs(10)),
        Some(start + Duration::from_millis(120)),
        true,
        || (Err(transient()), Err(transient())),
        || now.get(),
        |d| {
            sleeps.push(d.as_millis() as u64);
            now.set(now.get() + d);
        },
        || Ok(()),
    )
    .expect("no cancellation");
    assert_eq!(sleeps, vec![50, 70]);

    // 7. RGB-only backoff follows the exact same schedule, aborts on non-transient,
    //    and skips sleep when awake or disabled.
    let now = Cell::new(start);
    let mut attempts = 0usize;
    let mut sleeps = Vec::new();
    let rgb = crate::open_rgb_with_resume_backoff(
        Some(start + Duration::from_secs(10)),
        Some(start + Duration::from_secs(2)),
        true,
        || {
            attempts += 1;
            if attempts < 3 {
                Err(transient())
            } else {
                Ok(42u8)
            }
        },
        || now.get(),
        |d| {
            sleeps.push(d.as_millis() as u64);
            now.set(now.get() + d);
        },
        || Ok(()),
    )
    .expect("no cancellation")
    .expect("rgb recovered");
    assert_eq!(rgb, 42);
    assert_eq!(sleeps, vec![50, 100]);

    let make_rgb_fatals: [fn() -> irlume_common::Error; 3] = [
        || irlume_common::Error::CameraBusy("/dev/video0: busy".into()),
        || irlume_common::Error::PrivacyShutter("/dev/video0: shutter".into()),
        || irlume_common::Error::CameraUnavailable("/dev/video0: denied (os error 13)".into()),
    ];
    for make_fatal in make_rgb_fatals {
        let mut sleeps = Vec::new();
        let mut attempts = 0usize;
        let _ = crate::open_rgb_with_resume_backoff::<u8>(
            Some(start + Duration::from_secs(10)),
            None,
            true,
            || {
                attempts += 1;
                Err(make_fatal())
            },
            || start,
            |d| sleeps.push(d),
            || Ok(()),
        )
        .expect("no cancellation");
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }
    for (deadline, enabled) in [(None, true), (Some(start + Duration::from_secs(10)), false)] {
        let mut sleeps = Vec::new();
        let mut attempts = 0usize;
        let _ = crate::open_rgb_with_resume_backoff::<u8>(
            deadline,
            None,
            enabled,
            || {
                attempts += 1;
                Err(transient())
            },
            || start,
            |d| sleeps.push(d),
            || Ok(()),
        )
        .expect("no cancellation");
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }

    // 8. sleep_cancellable exits early when cancellation flips true.
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let signal: std::sync::Arc<dyn Fn() -> bool + Send + Sync> = {
        let flag = std::sync::Arc::clone(&cancelled);
        std::sync::Arc::new(move || flag.load(std::sync::atomic::Ordering::Acquire))
    };
    let t = std::time::Instant::now();
    crate::sleep_cancellable(
        Duration::from_millis(500),
        Some(&signal),
        t + Duration::from_secs(5),
    );
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "pre-cancelled sleep_cancellable must return immediately"
    );
}

#[test]
fn identify_checks_lid_state_after_prepare_camera_request_device_overrides() {
    use irlume_camera::test_support::Call;
    use irlume_common::split_schema::{AuthorizationRecord, SideFields};

    struct ClearDeviceEnv;
    impl Drop for ClearDeviceEnv {
        fn drop(&mut self) {
            std::env::remove_var("IRLUME_RGB_DEVICE");
            std::env::remove_var("IRLUME_IR_DEVICE");
        }
    }

    let _env = env_guard();
    let mut shared = shared();
    let _sandbox = Sandbox::new("identify-lid-overrides");
    let _clear_env = ClearDeviceEnv;

    // Publish a saved split selection so `prepare_camera_request()` resolves
    // explicit `IRLUME_RGB_DEVICE`/`IRLUME_IR_DEVICE` ordinary overrides via
    // `set_devices()` instead of retaining standing engine devices unchanged.
    let side = |identity: &str, path: &str, port| SideFields {
        identity: identity.into(),
        path: path.into(),
        controller: "0000:00:14.0".into(),
        domain: SplitDomain::Usb2,
        ports: vec![port],
    };
    let split_record = AuthorizationRecord {
        rgb: side("1234:0001:rgb", "/dev/irlume-lid-split-rgb", 8),
        ir: side("1234:0002:ir", "/dev/irlume-lid-split-ir", 5),
    };
    let split_key = irlume_common::split_key::SplitPairKey::parse_canonical(
        "split1;1234:0001:rgb|0000:00:14.0|usb2|8;1234:0002:ir|0000:00:14.0|usb2|5",
    )
    .unwrap();
    irlume_common::split_publish::publish_split(&[split_record], Some(&split_key)).unwrap();

    let recorder = Guard::install(&[
        ordinary_camera(
            "/devices/lid/builtin",
            BUILT_IN_ID,
            true,
            BUILT_IN_RGB,
            BUILT_IN_IR,
            1,
        ),
        ordinary_camera(
            "/devices/lid/external",
            EXTERNAL_ID,
            false,
            EXTERNAL_RGB,
            EXTERNAL_IR,
            2,
        ),
    ])
    .unwrap();

    // 1. Standing external + env override to built-in: direct `identify()`
    //    must apply the override via `prepare_camera_request()` BEFORE checking
    //    `LidState::Closed` and refuse with `OutcomeCause::LidClosed`.
    std::env::set_var("IRLUME_RGB_DEVICE", BUILT_IN_RGB);
    std::env::set_var("IRLUME_IR_DEVICE", BUILT_IN_IR);
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(EXTERNAL_RGB, EXTERNAL_IR);
        restore.engine.standing_built_in_override = None;
        restore.engine.built_in_devices_override = vec![BUILT_IN_RGB.into(), BUILT_IN_IR.into()];
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let outcome = scoped.identify().expect("closed-lid refusal is Ok");
        assert!(!outcome.live);
        assert_eq!(outcome.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(outcome.reason, CLOSED_LID_REFUSAL);
    }
    assert!(
        recorder.calls().is_empty(),
        "built-in override under closed lid must not open any camera"
    );

    // 2. Standing built-in + env override to external: direct `identify()`
    //    must apply the override via `prepare_camera_request()` BEFORE checking
    //    `LidState::Closed`, so it does NOT falsely refuse with `LidClosed`
    //    and instead reaches the external camera open path.
    std::env::set_var("IRLUME_RGB_DEVICE", EXTERNAL_RGB);
    std::env::set_var("IRLUME_IR_DEVICE", EXTERNAL_IR);
    {
        let restore = StandingRestore::new(&mut shared.engine);
        restore.engine.set_devices(BUILT_IN_RGB, BUILT_IN_IR);
        restore.engine.standing_built_in_override = None;
        restore.engine.built_in_devices_override = vec![BUILT_IN_RGB.into(), BUILT_IN_IR.into()];
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        match scoped.identify() {
            Ok(outcome) => {
                assert_ne!(outcome.cause, Some(OutcomeCause::LidClosed));
                assert_ne!(outcome.reason, CLOSED_LID_REFUSAL);
            }
            Err(error) => assert!(!error.to_string().contains(CLOSED_LID_REFUSAL)),
        }
    }
    assert!(
        recorder
            .calls()
            .contains(&Call::OpenRgb(EXTERNAL_RGB.into())),
        "external override under closed lid must reach external RGB open: {:?}",
        recorder.calls()
    );
}
