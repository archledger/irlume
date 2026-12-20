// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Overlapped TPM unseal tests for pinned and environment-overridden
//! `!routes_accounts` ordinary authentication paths.

use super::*;
use irlume_camera::test_support::{Call, Camera, Endpoint, Guard};
use irlume_common::config::FaceSensorPolicy;
use irlume_common::diagnostics::{DiagnosticSink, ShareSafeEventKind, TraceEventKind, TraceStage};
use irlume_common::split_key::SplitDomain;
use irlume_core::multi_camera::{
    save_secondary_resolved, secondary_store_path, CameraGroupId, GroupPair, SecondaryGroup,
    SecondaryProfileScans, SecondaryStore, SECONDARY_STORE_VERSION,
};
use irlume_core::storage::{
    serialize_enrollment, CameraBinding, Enrollment, FaceProfile, FaceScan, PrimarySnapshot,
};
use irlume_core::template_key::UnsealedKey;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const OVERLAP_RGB: &str = "/dev/irlume-overlap-rgb";
const OVERLAP_IR: &str = "/dev/irlume-overlap-ir";
const OVERLAP_ID: &str = "1234:5678:overlap-unit";
const OVERLAP_USER: &str = "irlume-overlap-user";
const OVERLAP_UID: u32 = 5902;

struct OverlapRig {
    dir: PathBuf,
    saved: Vec<(&'static str, Option<OsString>)>,
    recorder: Guard,
    _no_tpm: irlume_core::template_key::test_support::TpmPresence,
}

impl OverlapRig {
    fn new(tag: &str) -> Self {
        let no_tpm = irlume_core::template_key::test_support::TpmPresence::force(false);
        let dir = std::env::temp_dir().join(format!(
            "irlume-overlap-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir overlap rig");
        let keys = [
            "IRLUME_CONFIG_DIR",
            "IRLUME_STATE_DIR",
            "IRLUME_TEMPLATE_KEY_DIR",
            "IRLUME_RGB_DEVICE",
            "IRLUME_IR_DEVICE",
            "IRLUME_FORCE_NO_IR",
            "IRLUME_GRACE_MS",
            "IRLUME_TCTI",
            "IRLUME_OVERLAP_TPM_UNSEAL",
            "IRLUME_METHOD_CONF",
            "IRLUME_CAMERA_REQUIRE_FIXED",
            "IRLUME_FORBID_EXTERNAL_CAMERAS",
        ];
        let saved = keys
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", dir.join("private-template-keys"));
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("no-method-conf"));
        std::env::set_var("IRLUME_TCTI", "device:/nonexistent/irlume-overlap-tpm");
        // Explicit device overrides select `!routes_accounts` (non-automatic).
        std::env::set_var("IRLUME_RGB_DEVICE", OVERLAP_RGB);
        std::env::set_var("IRLUME_IR_DEVICE", OVERLAP_IR);
        for key in [
            "IRLUME_FORCE_NO_IR",
            "IRLUME_GRACE_MS",
            "IRLUME_OVERLAP_TPM_UNSEAL",
            "IRLUME_CAMERA_REQUIRE_FIXED",
            "IRLUME_FORBID_EXTERNAL_CAMERAS",
        ] {
            std::env::remove_var(key);
        }
        let recorder = Guard::install(&[Camera {
            topology: "/devices/overlap/ordinary".into(),
            identity: OVERLAP_ID.into(),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![2],
            endpoints: vec![
                Endpoint {
                    path: OVERLAP_RGB.into(),
                    formats: vec![*b"YUYV"],
                },
                Endpoint {
                    path: OVERLAP_IR.into(),
                    formats: vec![*b"GREY"],
                },
            ],
        }])
        .expect("install synthetic ordinary camera");
        Self {
            dir,
            saved,
            recorder,
            _no_tpm: no_tpm,
        }
    }

    fn write_encrypted_primary(
        &self,
        enr: &Enrollment,
        key: &[u8; 32],
        key_uid: Option<u32>,
    ) -> Vec<u8> {
        let bytes = serialize_enrollment(enr, Some(key)).expect("serialize encrypted enrollment");
        std::fs::write(self.dir.join(format!("{}.json", enr.user)), &bytes)
            .expect("write encrypted primary");
        let key_path = irlume_core::template_key::key_path(&enr.user);
        std::fs::create_dir_all(key_path.parent().unwrap()).expect("mkdir key dir");
        let mut envelope: irlume_core::envelope::SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                .expect("envelope fixture");
        envelope.uid = key_uid;
        envelope.save(&key_path).expect("save key envelope");
        bytes
    }

    fn write_plaintext_primary(&self, enr: &Enrollment) -> Vec<u8> {
        let bytes = serde_json::to_vec(enr).expect("serialize plaintext enrollment");
        std::fs::write(self.dir.join(format!("{}.json", enr.user)), &bytes)
            .expect("write plaintext primary");
        bytes
    }
}

impl Drop for OverlapRig {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..) {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct EngineRestore<'a> {
    engine: &'a mut Engine,
    prev_rgb: String,
    prev_ir: String,
    prev_ir_available: bool,
}

impl<'a> EngineRestore<'a> {
    fn new(engine: &'a mut Engine) -> Self {
        let prev_rgb = engine.rgb_dev.clone();
        let prev_ir = engine.ir_dev.clone();
        let prev_ir_available = engine.ir_available;
        engine.set_devices(OVERLAP_RGB, OVERLAP_IR);
        engine.ir_available = true;
        Self {
            engine,
            prev_rgb,
            prev_ir,
            prev_ir_available,
        }
    }
}

impl Drop for EngineRestore<'_> {
    fn drop(&mut self) {
        self.engine.rgb_dev = std::mem::take(&mut self.prev_rgb);
        self.engine.ir_dev = std::mem::take(&mut self.prev_ir);
        self.engine.ir_available = self.prev_ir_available;
        self.engine.test_enrollment_loader = None;
        self.engine.request_cancelled = None;
        self.engine.standing_built_in_override = None;
    }
}

fn sample_overlap_scan(embed_space: &str, ir_space: &str) -> FaceScan {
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

fn sample_overlap_enrollment(
    user: &str,
    uid: Option<u32>,
    binding: Option<CameraBinding>,
    embed_space: &str,
    ir_space: &str,
) -> Enrollment {
    let mut enr = Enrollment::new(user);
    enr.uid = uid;
    enr.camera_binding = binding;
    enr.profiles.push(FaceProfile {
        name: "default".into(),
        scans: vec![sample_overlap_scan(embed_space, ir_space)],
        ir_calib: None,
        ir_calibs: Default::default(),
    });
    enr
}

fn ordinary_overlap_binding() -> CameraBinding {
    CameraBinding::Ordinary {
        rgb: Some(OVERLAP_ID.into()),
        ir: Some(OVERLAP_ID.into()),
    }
}

struct TraceRecorder {
    traces: Mutex<Vec<TraceEventKind>>,
    share_safe: Mutex<Vec<ShareSafeEventKind>>,
    on_camera_open: Option<Box<dyn Fn() + Send + Sync>>,
}

impl TraceRecorder {
    fn new() -> Self {
        Self {
            traces: Mutex::new(Vec::new()),
            share_safe: Mutex::new(Vec::new()),
            on_camera_open: None,
        }
    }

    fn with_on_camera_open(hook: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            traces: Mutex::new(Vec::new()),
            share_safe: Mutex::new(Vec::new()),
            on_camera_open: Some(Box::new(hook)),
        }
    }

    fn stage_timings(&self, target: TraceStage) -> Vec<u64> {
        self.traces
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                TraceEventKind::StageTiming { stage, elapsed_us } if *stage == target => {
                    Some(*elapsed_us)
                }
                _ => None,
            })
            .collect()
    }

    fn stages_in_order(&self) -> Vec<TraceStage> {
        self.traces
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                TraceEventKind::StageTiming { stage, .. } => Some(*stage),
                _ => None,
            })
            .collect()
    }

    fn reached_capture_context(&self) -> bool {
        self.share_safe.lock().unwrap().iter().any(|event| {
            matches!(
                event,
                ShareSafeEventKind::CaptureScheduleSelected { .. }
                    | ShareSafeEventKind::CaptureFallback { .. }
            )
        })
    }
}

impl DiagnosticSink for TraceRecorder {
    fn emit_trace(&self, kind: TraceEventKind) {
        let is_camera_open = matches!(
            kind,
            TraceEventKind::StageTiming {
                stage: TraceStage::CameraOpen,
                ..
            }
        );
        self.traces.lock().unwrap().push(kind);
        if is_camera_open {
            if let Some(hook) = &self.on_camera_open {
                hook();
            }
        }
    }

    fn emit_share_safe(&self, kind: ShareSafeEventKind) {
        self.share_safe.lock().unwrap().push(kind);
    }
}

#[test]
fn overlap_tpm_unseal_runs_camera_acquire_and_open_concurrently_then_joins_before_stream() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("concurrent");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    // Deny cleanly at post-join `legacy_eye_policy` right after join, before
    // `capture_mode_selection_with_diagnostics` or `STREAMON`.
    enr.require_eyes_open = true;
    let key = [0x33u8; 32];
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let camera_open_seen = Arc::new(AtomicBool::new(false));
    let observed_overlap_in_worker = Arc::new(AtomicBool::new(false));
    let sink = TraceRecorder::with_on_camera_open({
        let flag = Arc::clone(&camera_open_seen);
        move || flag.store(true, Ordering::Release)
    });

    let counts = rig.recorder.lease_counts_observer();
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let flag = Arc::clone(&camera_open_seen);
        let observed = Arc::clone(&observed_overlap_in_worker);
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            let deadline = Instant::now() + Duration::from_secs(2);
            // If execution were serial, CameraOpen would never fire while the
            // enrollment loader thread is still running.
            while !flag.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "main thread did not acquire and open cameras concurrently with loader"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(
                counts().0 > 0,
                "camera lease must still be held while worker finishes before join"
            );
            observed.store(true, Ordering::Release);
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let outcome = restore
        .engine
        .authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        )
        .expect("post-join policy deny must return Ok(Outcome)");

    assert!(!outcome.granted);
    assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
    assert!(
        outcome.reason.contains("require-eyes-open"),
        "{}",
        outcome.reason
    );
    assert!(
        observed_overlap_in_worker.load(Ordering::Acquire),
        "worker thread must observe concurrent camera open"
    );
    let calls = rig.recorder.calls();
    assert!(
        calls.contains(&Call::OpenRgb(OVERLAP_RGB.into()))
            && calls.contains(&Call::OpenIr(OVERLAP_IR.into())),
        "expected overlapped lease + pair open calls: {calls:?}"
    );
    assert_eq!(
        sink.stage_timings(TraceStage::EnrollmentLoad).len(),
        1,
        "EnrollmentLoad must emit strictly once"
    );
    assert_eq!(
        sink.stages_in_order(),
        vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad],
        "CameraOpen finishes concurrently before post-open loader join"
    );
    assert!(
        !sink.reached_capture_context(),
        "post-join refusal must stop strictly before capture_mode_selection/STREAMON"
    );
    assert_eq!(rig.recorder.lease_counts_observer()(), (0, 0));
    assert!(
        !restore.engine.request_key().holds_key(),
        "request key must be cleared after request exit"
    );
}

#[test]
fn overlap_tpm_unseal_env_rollback_forces_serial_load_before_camera_acquire() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("rollback");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    // Verify env switch parsing directly.
    std::env::remove_var("IRLUME_OVERLAP_TPM_UNSEAL");
    assert!(overlap_tpm_unseal_enabled());
    std::env::set_var("IRLUME_OVERLAP_TPM_UNSEAL", "1");
    assert!(overlap_tpm_unseal_enabled());
    std::env::set_var("IRLUME_OVERLAP_TPM_UNSEAL", " 0 ");
    assert!(!overlap_tpm_unseal_enabled());
    std::env::set_var("IRLUME_OVERLAP_TPM_UNSEAL", "0");
    assert!(!overlap_tpm_unseal_enabled());

    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    enr.require_eyes_open = true;
    let key = [0x44u8; 32];
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let counts = rig.recorder.lease_counts_observer();
    let sink = TraceRecorder::new();
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(
                counts(),
                (0, 0),
                "IRLUME_OVERLAP_TPM_UNSEAL=0 must not acquire camera lease during load"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let outcome = restore
        .engine
        .authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        )
        .expect("serial policy deny");

    assert!(!outcome.granted);
    assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
    assert!(
        rig.recorder.calls().is_empty(),
        "rollback=0 must keep zero camera calls on pre-open policy deny: {:?}",
        rig.recorder.calls()
    );
    assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
}

#[test]
fn precheck_denies_unenrolled_and_wrong_uid_before_loader_or_camera() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("precheck-deny");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let loader_calls = Arc::new(AtomicUsize::new(0));
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let calls = Arc::clone(&loader_calls);
        move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            panic!("pre-check deny must never spawn the enrollment loader");
        }
    }));

    let cases = ["missing", "wrong-uid-plaintext", "wrong-uid-sealed-key"];
    for case in cases {
        match case {
            "missing" => {
                let _ = std::fs::remove_file(rig.dir.join(format!("{OVERLAP_USER}.json")));
            }
            "wrong-uid-plaintext" => {
                let enr = sample_overlap_enrollment(
                    OVERLAP_USER,
                    Some(OVERLAP_UID - 1),
                    Some(ordinary_overlap_binding()),
                    &embed_space,
                    &ir_space,
                );
                rig.write_plaintext_primary(&enr);
            }
            "wrong-uid-sealed-key" => {
                let enr = sample_overlap_enrollment(
                    OVERLAP_USER,
                    Some(OVERLAP_UID - 1),
                    Some(ordinary_overlap_binding()),
                    &embed_space,
                    &ir_space,
                );
                rig.write_encrypted_primary(&enr, &[0x55u8; 32], Some(OVERLAP_UID - 1));
            }
            _ => unreachable!(),
        }
        let sink = TraceRecorder::new();
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("pre-check deny returns Ok(Outcome)");
        assert!(!outcome.granted, "{case}");
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable, "{case}");
        assert_eq!(
            outcome.reason,
            format!("'{OVERLAP_USER}' is not enrolled"),
            "{case}"
        );
        assert_eq!(loader_calls.load(Ordering::SeqCst), 0, "{case}: no loader");
        assert!(
            sink.stage_timings(TraceStage::EnrollmentLoad).is_empty(),
            "{case}: zero EnrollmentLoad trace events"
        );
        assert!(
            rig.recorder.calls().is_empty(),
            "{case}: zero camera acquire or open calls: {:?}",
            rig.recorder.calls()
        );
    }
}

/// A replacement record beside another uid's enrollment or key leaves the
/// decision to the serial load, whose state lock settles the replacement
/// first: the loader runs once before any camera work, and its answer
/// decides.
#[test]
fn precheck_defers_wrong_uid_to_the_serial_load_while_a_replacement_is_pending() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("precheck-replacement");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let record = irlume_core::template_key::key_path(OVERLAP_USER)
        .with_file_name(format!("{OVERLAP_USER}.replacing"));

    let loader_calls = Arc::new(AtomicUsize::new(0));
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let calls = Arc::clone(&loader_calls);
        move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }));

    for (index, case) in ["wrong-uid-plaintext", "wrong-uid-sealed-key"]
        .into_iter()
        .enumerate()
    {
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID - 1),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        if case == "wrong-uid-plaintext" {
            rig.write_plaintext_primary(&enr);
        } else {
            rig.write_encrypted_primary(&enr, &[0x56u8; 32], Some(OVERLAP_UID - 1));
        }
        std::fs::create_dir_all(record.parent().unwrap()).expect("mkdir key dir");
        std::fs::write(&record, b"pending").expect("plant replacement record");
        let sink = TraceRecorder::new();
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("serial load deny returns Ok(Outcome)");
        assert!(!outcome.granted, "{case}");
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable, "{case}");
        assert_eq!(
            loader_calls.load(Ordering::SeqCst),
            index + 1,
            "{case}: the serial load decides"
        );
        assert_eq!(
            sink.stage_timings(TraceStage::EnrollmentLoad).len(),
            1,
            "{case}"
        );
        assert!(
            rig.recorder.calls().is_empty(),
            "{case}: the serial load runs before any camera call: {:?}",
            rig.recorder.calls()
        );
        std::fs::remove_file(&record).expect("remove replacement record");
    }
}

#[test]
fn closed_lid_and_admission_refusal_deny_before_loader_or_camera_on_overlap_path() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("early-gates");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    rig.write_encrypted_primary(&enr, &[0x66u8; 32], Some(OVERLAP_UID));

    let loader_calls = Arc::new(AtomicUsize::new(0));
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let calls = Arc::clone(&loader_calls);
        move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            panic!("closed lid / admission refusal must precede loader spawn");
        }
    }));

    // 1. Built-in camera + LidState::Closed denies before loader or camera.
    {
        restore.engine.standing_built_in_override = Some(true);
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let sink = TraceRecorder::new();
        let outcome = scoped
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("closed lid returns refusal");
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(outcome.reason, account_selection::CLOSED_LID_REFUSAL);
        assert_eq!(loader_calls.load(Ordering::SeqCst), 0);
        assert!(sink.stage_timings(TraceStage::EnrollmentLoad).is_empty());
        assert!(rig.recorder.calls().is_empty());
    }
    restore.engine.standing_built_in_override = Some(false);

    // 2. Admission refusal denies before loader or camera.
    let sink = TraceRecorder::new();
    let error = restore
        .engine
        .authenticate_for_in_window_with_policy_preparing_delivering(
            OVERLAP_USER,
            Some("sudo"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
            &mut |_, _| Err(irlume_common::Error::Policy("admission blocked".into())),
            &mut |_, _| {},
        )
        .expect_err("admission refusal must fail closed");
    assert!(error.to_string().contains("admission blocked"), "{error}");
    assert_eq!(loader_calls.load(Ordering::SeqCst), 0);
    assert!(sink.stage_timings(TraceStage::EnrollmentLoad).is_empty());
    assert!(rig.recorder.calls().is_empty());
}

#[test]
fn overlap_reverse_drop_releases_camera_lease_before_draining_blocked_loader() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("reverse-drop");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    let key = [0x77u8; 32];
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    // Part A: Request cancelled after CameraOpen while loader is still blocked.
    // Camera lease MUST drop to (0, 0) BEFORE PendingEnrollmentLoad::drop
    // finishes draining the blocked loader thread.
    let cancelled = Arc::new(AtomicBool::new(false));
    let camera_open_seen = Arc::new(AtomicBool::new(false));
    let auth_returned = Arc::new(AtomicBool::new(false));
    let (loader_started_tx, loader_started_rx) = mpsc::channel::<()>();
    let (release_loader_tx, release_loader_rx) = mpsc::channel::<()>();
    let release_loader_rx = Arc::new(Mutex::new(Some(release_loader_rx)));
    let loader_started_tx = Arc::new(Mutex::new(Some(loader_started_tx)));

    let sink = TraceRecorder::with_on_camera_open({
        let cancelled = Arc::clone(&cancelled);
        let open_seen = Arc::clone(&camera_open_seen);
        move || {
            open_seen.store(true, Ordering::Release);
            cancelled.store(true, Ordering::Release);
        }
    });

    let counts = rig.recorder.lease_counts_observer();
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.request_cancelled = Some(Arc::new({
        let cancelled = Arc::clone(&cancelled);
        move || cancelled.load(Ordering::Acquire)
    }));
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let enr = enr.clone();
        let bytes = bytes.clone();
        let started = Arc::clone(&loader_started_tx);
        let release = Arc::clone(&release_loader_rx);
        move |_, _, _| {
            if let Some(tx) = started.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let result = std::thread::scope(|threads| {
        let open_seen = Arc::clone(&camera_open_seen);
        let returned = Arc::clone(&auth_returned);
        let counts_ref = &counts;
        let coordinator = threads.spawn(move || {
            loader_started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("loader started");
            let deadline = Instant::now() + Duration::from_secs(2);
            while !open_seen.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "CameraOpen never observed");
                std::thread::sleep(Duration::from_millis(2));
            }
            // Wait for camera_operation to drop while loader is STILL blocked!
            while counts_ref() != (0, 0) {
                assert!(
                    Instant::now() < deadline,
                    "camera lease did not drop before loader drain: {:?}",
                    counts_ref()
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            // Request must STILL be draining PendingEnrollmentLoad::drop.
            std::thread::sleep(Duration::from_millis(30));
            assert!(
                !returned.load(Ordering::Acquire),
                "authenticate returned without draining blocked loader"
            );
            release_loader_tx.send(()).expect("unblock loader");
        });
        let res = restore.engine.authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        );
        auth_returned.store(true, Ordering::Release);
        coordinator.join().unwrap();
        res
    });

    assert!(
        matches!(result, Err(irlume_common::Error::Preempted(_))),
        "expected Preempted cancellation error, got: {result:?}"
    );
    assert_eq!(
        sink.stage_timings(TraceStage::EnrollmentLoad).len(),
        1,
        "early-exit drain must emit EnrollmentLoad strictly once"
    );
    assert_eq!(counts(), (0, 0));

    // Part B: Camera lease acquisition fails while loader is still blocked.
    // PendingEnrollmentLoad::drop MUST drain the loader before returning Err.
    restore.engine.request_cancelled = None;
    let auth_returned_b = Arc::new(AtomicBool::new(false));
    let (started_b_tx, started_b_rx) = mpsc::channel::<()>();
    let (release_b_tx, release_b_rx) = mpsc::channel::<()>();
    let started_b_tx = Arc::new(Mutex::new(Some(started_b_tx)));
    let release_b_rx = Arc::new(Mutex::new(Some(release_b_rx)));
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            if let Some(tx) = started_b_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_b_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let held = irlume_camera::lease::acquire_camera_operation(
        &[OVERLAP_RGB],
        irlume_camera::lease::CameraOperationKind::Setup,
        Duration::ZERO,
    )
    .expect("hold competing setup lease");
    let sink_b = TraceRecorder::new();
    let err_b = std::thread::scope(|threads| {
        let returned_b = Arc::clone(&auth_returned_b);
        let counts_ref = &counts;
        let coordinator = threads.spawn(move || {
            started_b_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("loader B started");
            let deadline = Instant::now() + Duration::from_secs(2);
            // Deterministically observe acquire_account_camera registering its
            // waiter and then exiting on timeout before checking drain state.
            while counts_ref().1 == 0 {
                assert!(
                    Instant::now() < deadline,
                    "acquire_account_camera never registered its waiter"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            while counts_ref().1 > 0 {
                assert!(
                    Instant::now() < deadline,
                    "acquire_account_camera waiter never timed out"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            // Acquire has timed out and unwound into PendingEnrollmentLoad::drop;
            // authenticate must still be blocked draining the loader.
            std::thread::sleep(Duration::from_millis(20));
            assert!(
                !returned_b.load(Ordering::Acquire),
                "acquire failure returned before draining blocked loader"
            );
            release_b_tx.send(()).expect("unblock loader B");
        });
        let res = restore.engine.authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(150),
            FaceSensorPolicy::Dual,
            &sink_b,
        );
        auth_returned_b.store(true, Ordering::Release);
        coordinator.join().unwrap();
        res
    });
    drop(held);
    assert!(
        matches!(
            err_b,
            Err(irlume_common::Error::CameraUnavailable(_) | irlume_common::Error::DeadlineExpired)
        ),
        "expected CameraUnavailable/DeadlineExpired, got: {err_b:?}"
    );
    assert_eq!(
        sink_b.stage_timings(TraceStage::EnrollmentLoad).len(),
        1,
        "acquire-failure drain must emit EnrollmentLoad strictly once"
    );
    assert_eq!(counts(), (0, 0));
}

#[test]
fn panicking_loader_timing_excludes_wait_before_join_or_drain() {
    let _env = env_guard();
    let mut shared = shared();
    let restore = EngineRestore::new(&mut shared.engine);
    for join in [true, false] {
        let (tx, rx) = std::sync::mpsc::channel();
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            tx.send(()).unwrap();
            panic!("synthetic load failure");
        }));
        let sink = TraceRecorder::new();
        let window = AuthenticationWindow::new(5000);
        let mut loader = restore
            .engine
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .unwrap();
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let before_wait = Instant::now();
        std::thread::sleep(Duration::from_millis(200));
        let wait = before_wait.elapsed().as_micros();
        if join {
            assert!(matches!(
                restore
                    .engine
                    .join_request_enrollment_load(&mut loader, window),
                Err(irlume_common::Error::Protocol(_))
            ));
        }
        drop(loader);
        let timings = sink.stage_timings(TraceStage::EnrollmentLoad);
        assert_eq!(timings.len(), 1);
        assert!(u128::from(timings[0]) < wait, "join={join}: {timings:?}");
    }
}

#[test]
fn overlap_enrollment_load_trace_reports_pure_worker_duration_not_camera_wait() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("pure-timing");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();

    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    enr.require_eyes_open = true;
    let key = [0x88u8; 32];
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    // Hold a competing Setup lease for 300 ms so acquire_account_camera blocks
    // far longer than the 15 ms worker load even under CI CPU contention.
    let held = irlume_camera::lease::acquire_camera_operation(
        &[OVERLAP_RGB],
        irlume_camera::lease::CameraOperationKind::Setup,
        Duration::ZERO,
    )
    .expect("hold setup lease");
    let counts = rig.recorder.lease_counts_observer();
    let sink = TraceRecorder::new();
    let (outcome, actual_wait_us) = std::thread::scope(|threads| {
        let releaser = threads.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while counts().1 == 0 {
                assert!(
                    Instant::now() < deadline,
                    "auth never registered lease waiter"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            let wait_started = Instant::now();
            std::thread::sleep(Duration::from_millis(300));
            let waited_us = u64::try_from(wait_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            drop(held);
            waited_us
        });
        let res = restore.engine.authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        );
        let waited_us = releaser.join().unwrap();
        (res, waited_us)
    });
    let outcome = outcome.expect("post-join policy deny");

    assert!(!outcome.granted);
    let timings = sink.stage_timings(TraceStage::EnrollmentLoad);
    assert_eq!(
        timings.len(),
        1,
        "expected strictly one EnrollmentLoad timing"
    );
    assert!(
        timings[0] >= 10_000 && timings[0] < actual_wait_us / 2,
        "EnrollmentLoad elapsed_us={} must reflect pure ~15 ms worker load, well below the {} us camera lease wait",
        timings[0],
        actual_wait_us
    );
}

#[test]
fn overlap_post_join_gates_refuse_drift_binding_errors_and_preserve_single_unseal() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("post-join-gates");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0x99u8; 32];

    let restore = EngineRestore::new(&mut shared.engine);

    // 1. Camera binding mismatch refuses post-join before STREAMON and clears key.
    {
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(CameraBinding::Ordinary {
                rgb: Some("9999:9999:other-unit".into()),
                ir: Some("9999:9999:other-unit".into()),
            }),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));
        let sink = TraceRecorder::new();
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("binding mismatch returns Outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert!(!sink.reached_capture_context());
        assert!(!restore.engine.request_key().holds_key());
        assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);
    }

    // 2. Encrypted split primary binding on ordinary override refuses cleanly.
    {
        let split_binding = CameraBinding::Split(
            irlume_common::split_key::SplitPairKey::parse_canonical(
                "split1;1234:0001:rgb|0000:00:14.0|usb2|8;1234:0002:ir|0000:00:14.0|usb2|5",
            )
            .unwrap(),
        );
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(split_binding),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));
        let sink = TraceRecorder::new();
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("split binding on ordinary override returns Outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert!(outcome.reason.contains("never opens a split camera pair"));
        assert!(!sink.reached_capture_context());
        assert!(!restore.engine.request_key().holds_key());
    }

    // 3. Vanish race (Ok(None)), unseal error (Err), and loader panic all fail closed.
    {
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

        restore.engine.test_enrollment_loader = Some(Arc::new(|_, _, _| Ok(None)));
        let sink = TraceRecorder::new();
        let vanished = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("vanished store denies cleanly");
        assert_eq!(vanished.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(vanished.reason, format!("'{OVERLAP_USER}' is not enrolled"));
        assert!(!sink.reached_capture_context());
        assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);

        restore.engine.test_enrollment_loader = Some(Arc::new(|_, _, _| {
            Err(irlume_common::Error::Io(
                "simulated tpm unseal error".into(),
            ))
        }));
        let sink = TraceRecorder::new();
        let err = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect_err("unseal failure propagates as Enrollment error");
        assert!(
            matches!(err, irlume_common::Error::Enrollment(_)),
            "{err:?}"
        );
        assert!(!sink.reached_capture_context());
        assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);

        restore.engine.test_enrollment_loader = Some(Arc::new(|_, _, _| {
            panic!("simulated enrollment loader panic");
        }));
        let sink = TraceRecorder::new();
        let err = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect_err("loader panic fails closed as Protocol error");
        assert!(
            matches!(err, irlume_common::Error::Protocol(ref msg) if msg.contains("loader failed")),
            "{err:?}"
        );
        assert!(!sink.reached_capture_context());
        assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);
    }

    // 4. Single unseal (ADR-0025) + post-join `pre_open_account_refusal`:
    //    adopted key decrypts an encrypted secondary store without a second TPM
    //    unseal, pins the compatible secondary group, and `pre_open_account_refusal`
    //    refuses cleanly before STREAMON when the primary file changes on disk
    //    during the overlapped load+open!
    {
        let primary_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(CameraBinding::Ordinary {
                rgb: Some("9999:9999:other-primary".into()),
                ir: Some("9999:9999:other-primary".into()),
            }),
            &embed_space,
            &ir_space,
        );
        let primary_bytes = rig.write_encrypted_primary(&primary_enr, &key, Some(OVERLAP_UID));
        let secondary_store = SecondaryStore {
            format_version: SECONDARY_STORE_VERSION,
            owner: OVERLAP_USER.into(),
            generation: 1,
            primary_snapshot_sha256: irlume_common::sha256_hex(&primary_bytes),
            groups: vec![SecondaryGroup {
                id: CameraGroupId::new("cam-overlap".into()).unwrap(),
                pair: GroupPair::Ordinary {
                    rgb: Some(OVERLAP_ID.into()),
                    ir: Some(OVERLAP_ID.into()),
                },
                profiles: vec![SecondaryProfileScans {
                    profile: "default".into(),
                    scans: vec![sample_overlap_scan(&embed_space, &ir_space)],
                    ir_calibs: Default::default(),
                }],
                ir_to_rgb_registration: None,
            }],
        };
        save_secondary_resolved(
            &secondary_store_path(OVERLAP_USER),
            &secondary_store,
            |_| Ok(Some(UnsealedKey::new(key.to_vec()))),
        )
        .expect("save encrypted secondary store");

        let unseal_count = Arc::new(AtomicUsize::new(0));
        let primary_path = rig.dir.join(format!("{OVERLAP_USER}.json"));
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let unseal_count = Arc::clone(&unseal_count);
            let primary_enr = primary_enr.clone();
            let primary_bytes = primary_bytes.clone();
            move |_, _, _| {
                unseal_count.fetch_add(1, Ordering::SeqCst);
                // Mutate primary store on disk while in flight so
                // `resolve_attempt_snapshot` pins the encrypted secondary store
                // using the ONE adopted key, and `pre_open_account_refusal()`
                // catches the revoked primary snapshot at the boundary before
                // capture_mode_selection or STREAMON!
                std::fs::remove_file(&primary_path).expect("revoke primary on disk");
                Ok(Some(PrimarySnapshot {
                    enrollment: primary_enr.clone(),
                    bytes: primary_bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));
        let sink = TraceRecorder::new();
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("post-join pre_open_account_refusal returns Outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::SetupUnavailable));
        assert!(
            outcome
                .reason
                .contains("secondary camera preparation refused at the boundary"),
            "expected pre_open_account_refusal boundary refusal via adopted single-unseal key: {outcome:?}"
        );
        assert_eq!(
            unseal_count.load(Ordering::SeqCst),
            1,
            "strictly one unseal"
        );
        assert!(!sink.reached_capture_context());
        assert!(!restore.engine.request_key().holds_key());
        let _ = std::fs::remove_file(secondary_store_path(OVERLAP_USER));
    }

    // 5. Inventory drift during overlapped load+open refuses via post-join
    //    `validate_camera_request()?` before capture_mode_selection/STREAMON.
    {
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let invalidate = rig.recorder.invalidation_observer();
        let sink = TraceRecorder::with_on_camera_open(move || {
            invalidate();
        });
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));
        let err = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect_err("inventory drift during overlap must refuse at post-join validation");
        assert!(err.to_string().contains("no longer Current"), "{err}");
        assert!(!sink.reached_capture_context());
        assert_eq!(rig.recorder.lease_counts_observer()(), (0, 0));
        assert!(!restore.engine.request_key().holds_key());
    }
}

#[test]
fn overlap_covers_rgb_only_and_pinned_cameras_conf_without_env_override() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("rgb-only-and-pinned");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xAAu8; 32];

    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    enr.require_eyes_open = true;
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    // 1. RGB-only convenience tier (`ir_available = false`) overlaps open_rgb
    //    and never opens the IR node.
    {
        let camera_open_seen = Arc::new(AtomicBool::new(false));
        let sink = TraceRecorder::with_on_camera_open({
            let flag = Arc::clone(&camera_open_seen);
            move || flag.store(true, Ordering::Release)
        });
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let flag = Arc::clone(&camera_open_seen);
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !flag.load(Ordering::Acquire) {
                    assert!(Instant::now() < deadline, "RGB-only open did not overlap");
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(Some(PrimarySnapshot {
                    enrollment: enr.clone(),
                    bytes: bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("RGB-only post-join deny");
        assert!(!outcome.granted);
        let calls = rig.recorder.calls();
        assert!(
            calls.contains(&Call::OpenRgb(OVERLAP_RGB.into())),
            "{calls:?}"
        );
        assert!(
            !calls.contains(&Call::OpenIr(OVERLAP_IR.into())),
            "RGB-only must never open IR: {calls:?}"
        );
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
        );
    }

    // 2. Pinned `cameras.conf` (no IRLUME_RGB_DEVICE / IRLUME_IR_DEVICE env
    //    override) also enters `!routes_accounts` overlap cleanly.
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");
    std::fs::write(
        rig.dir.join("cameras.conf"),
        format!("mode=pinned\nrgb={OVERLAP_RGB}\nir={OVERLAP_IR}\nrgb_id={OVERLAP_ID}\nir_id={OVERLAP_ID}\n"),
    )
    .expect("write pinned cameras.conf");
    {
        let camera_open_seen = Arc::new(AtomicBool::new(false));
        let sink = TraceRecorder::with_on_camera_open({
            let flag = Arc::clone(&camera_open_seen);
            move || flag.store(true, Ordering::Release)
        });
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let flag = Arc::clone(&camera_open_seen);
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !flag.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "pinned cameras.conf did not overlap"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(Some(PrimarySnapshot {
                    enrollment: enr.clone(),
                    bytes: bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));
        let outcome = restore
            .engine
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("pinned cameras.conf post-join deny");
        assert!(!outcome.granted);
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
        );
    }
}

#[test]
fn overlap_open_pair_failure_with_loader_deny_or_error_emits_zero_pair_open_failure() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("no-pair-open-failure-before-join");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xBBu8; 32];

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let restore = EngineRestore::new(&mut shared.engine);

    // Non-granting fixture open_pair returns (Err, Err) -> resolved_cams == None.
    // When the overlapped loader ends with NotEnrolled or Err, PairOpenFailure
    // MUST NOT be emitted because post-join gates return before fallback reporting.
    for is_err in [false, true] {
        let sink = TraceRecorder::new();
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            if is_err {
                Err(irlume_common::Error::Io("simulated unseal failure".into()))
            } else {
                Ok(None)
            }
        }));
        let result = restore.engine.authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        );
        if is_err {
            assert!(matches!(result, Err(irlume_common::Error::Enrollment(_))));
        } else {
            let outcome = result.expect("NotEnrolled returns Outcome");
            assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        }
        assert!(
            !sink.share_safe.lock().unwrap().iter().any(|event| matches!(
                event,
                ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure
                }
            )),
            "PairOpenFailure must never emit when loader fails or denies (is_err={is_err})"
        );
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
        );
    }
}

#[test]
fn overlap_preserves_legacy_single_attempt_mode_when_grace_ms_is_zero() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("grace-zero");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xCCu8; 32];

    std::env::set_var("IRLUME_GRACE_MS", "0");
    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    enr.require_eyes_open = true;
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let camera_open_seen = Arc::new(AtomicBool::new(false));
    let sink = TraceRecorder::with_on_camera_open({
        let flag = Arc::clone(&camera_open_seen);
        move || flag.store(true, Ordering::Release)
    });
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let flag = Arc::clone(&camera_open_seen);
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !flag.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "IRLUME_GRACE_MS=0 must still overlap camera open with loader"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let mut observed_deadline = None;
    let mut observed_window_ms = None;
    let outcome = restore
        .engine
        .authenticate_for_in_window_with_policy_preparing_delivering(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(0),
            FaceSensorPolicy::Dual,
            &sink,
            &mut |engine, window| {
                observed_deadline = Some(engine.authentication_deadline);
                observed_window_ms = Some(window.milliseconds);
                Ok(())
            },
            &mut |_, _| {},
        )
        .expect("IRLUME_GRACE_MS=0 post-join deny");

    assert!(!outcome.granted);
    assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
    assert_eq!(
        observed_deadline,
        Some(None),
        "IRLUME_GRACE_MS=0 must keep authentication_deadline == None"
    );
    assert_eq!(observed_window_ms, Some(0));
    assert_eq!(
        sink.stages_in_order(),
        vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
    );
    assert!(!sink.reached_capture_context());
}

#[test]
fn routes_accounts_stays_strictly_serial_even_for_encrypted_primary() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("routes-accounts-serial");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xDDu8; 32];

    // Remove env overrides and leave cameras.conf absent (Fresh -> automatic ->
    // routes_accounts == true). Even with an encrypted primary and valid key,
    // automatic account routing must remain strictly serial (ADR-0029).
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");

    let mut enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    enr.require_eyes_open = true;
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let counts = rig.recorder.lease_counts_observer();
    let sink = TraceRecorder::new();
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(
                counts(),
                (0, 0),
                "routes_accounts must not acquire a camera lease during enrollment load"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let outcome = restore
        .engine
        .authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink,
        )
        .expect("serial automatic-routing policy deny");

    assert!(!outcome.granted);
    assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
    assert!(
        rig.recorder.calls().is_empty(),
        "routes_accounts must never open cameras before enrollment selection: {:?}",
        rig.recorder.calls()
    );
    assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
}

#[test]
fn overlap_source_shape_preserves_reverse_drop_order_and_pre_stream_join() {
    let source = include_str!("../lib.rs");
    let start = source
        .find("    fn authenticate_prepared(")
        .expect("authenticate_prepared exists");
    let end = source[start..]
        .find("\n    #[allow(clippy::too_many_arguments)]\n    fn authentication_attempt_loop<")
        .map(|offset| start + offset)
        .expect("authentication_attempt_loop follows authenticate_prepared");
    let body = &source[start..end];

    let pending_decl = body
        .find("let mut pending_loader:")
        .expect("pending_loader declared");
    let camera_op = body
        .find("let camera_operation = match self.acquire_account_camera(")
        .expect("camera_operation acquired");
    let open_cams = body
        .find("let (resolved_cams, rgb_only_cam) =")
        .expect("camera handles opened");
    let join_pos = body
        .find("self.join_request_enrollment_load(")
        .expect("join_request_enrollment_load called");
    let mode_select = body
        .find("capture_mode_selection_with_diagnostics(")
        .expect("capture_mode_selection_with_diagnostics follows join");

    assert!(
        pending_decl < camera_op && camera_op < open_cams,
        "pending_loader must be declared before camera_operation and camera handles for reverse drop order"
    );
    assert!(
        open_cams < join_pos && join_pos < mode_select,
        "overlapped loader must join after open_pair and strictly before capture_mode_selection/STREAMON"
    );
    assert!(
        body.contains("pending_loader.as_mut()"),
        "join must borrow pending_loader in place so drop order never moves past camera handles"
    );
    assert!(
        !body.contains("pending_loader.take()"),
        "moving pending_loader into an inner scope after camera handles breaks reverse drop order"
    );
    let post_join = &body[join_pos..mode_select];
    for gate in [
        "self.validate_camera_request()?;",
        "self.request_key().adopt(",
        "legacy_eye_policy(",
        "self.resolve_attempt_snapshot(",
        "self.pre_open_account_refusal()",
        "self.check_request_active()?;",
    ] {
        assert!(
            post_join.contains(gate),
            "post-join pre-stream region missing mandatory gate `{gate}`"
        );
    }
}
