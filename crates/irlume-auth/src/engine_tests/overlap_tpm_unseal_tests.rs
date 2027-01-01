// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Overlapped TPM unseal tests for pinned, environment-overridden, and
//! single-candidate automatic ordinary authentication paths across camera open
//! and managed concurrent stream startup (ADR-0025, ADR-0029 amendment
//! 2026-12-19).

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
            "IRLUME_FIRST_FRAME_TIMEOUT_MS",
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
    prev_deadline: Option<Instant>,
}

impl<'a> EngineRestore<'a> {
    fn new(engine: &'a mut Engine) -> Self {
        let prev_rgb = engine.rgb_dev.clone();
        let prev_ir = engine.ir_dev.clone();
        let prev_ir_available = engine.ir_available;
        let prev_deadline = engine.authentication_deadline;
        engine.set_devices(OVERLAP_RGB, OVERLAP_IR);
        engine.ir_available = true;
        Self {
            engine,
            prev_rgb,
            prev_ir,
            prev_ir_available,
            prev_deadline,
        }
    }
}

impl Drop for EngineRestore<'_> {
    fn drop(&mut self) {
        self.engine.rgb_dev = std::mem::take(&mut self.prev_rgb);
        self.engine.ir_dev = std::mem::take(&mut self.prev_ir);
        self.engine.ir_available = self.prev_ir_available;
        self.engine.authentication_deadline = self.prev_deadline;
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
        ir_calibs_v2: Default::default(),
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
    support_context_publishes: AtomicUsize,
    on_camera_open: Option<Box<dyn Fn() + Send + Sync>>,
}

impl TraceRecorder {
    fn new() -> Self {
        Self {
            traces: Mutex::new(Vec::new()),
            share_safe: Mutex::new(Vec::new()),
            support_context_publishes: AtomicUsize::new(0),
            on_camera_open: None,
        }
    }

    fn with_on_camera_open(hook: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            traces: Mutex::new(Vec::new()),
            share_safe: Mutex::new(Vec::new()),
            support_context_publishes: AtomicUsize::new(0),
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

    fn capture_schedule_count(&self) -> usize {
        self.share_safe
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, ShareSafeEventKind::CaptureScheduleSelected { .. }))
            .count()
    }

    fn support_context_count(&self) -> usize {
        self.support_context_publishes.load(Ordering::Acquire)
    }

    fn reached_capture_context(&self) -> bool {
        self.support_context_count() > 0
            || self.share_safe.lock().unwrap().iter().any(|event| {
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

    fn publish_support_context(
        &self,
        _capture: irlume_common::diagnostics::CaptureStatus,
        _cameras: Vec<irlume_common::diagnostics::SanitizedCameraContext>,
    ) {
        self.support_context_publishes
            .fetch_add(1, Ordering::Release);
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

    // Also verify IRLUME_OVERLAP_TPM_UNSEAL=0 keeps single-candidate
    // `routes_accounts` strictly serial with zero camera calls before load.
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");
    let sink_auto = TraceRecorder::new();
    let outcome_auto = restore
        .engine
        .authenticate_for_in_window_with_policy(
            OVERLAP_USER,
            Some("login"),
            AuthenticationPurpose::Verify,
            AuthenticationWindow::new(5000),
            FaceSensorPolicy::Dual,
            &sink_auto,
        )
        .expect("serial single-candidate automatic deny under rollback=0");
    assert!(!outcome_auto.granted);
    assert_eq!(outcome_auto.kind, OutcomeKind::SetupUnavailable);
    assert!(
        rig.recorder.calls().is_empty(),
        "rollback=0 must keep single-candidate routes_accounts serial: {:?}",
        rig.recorder.calls()
    );
    assert_eq!(
        sink_auto.stages_in_order(),
        vec![TraceStage::EnrollmentLoad]
    );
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
            last_consumed_authorization_id: None,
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

/// Run the post-load authorization unserviced: these fakes have no queues.
fn serve_inline<R, I>(
    _: &mut R,
    _: &mut I,
    authorize: &mut dyn FnMut(),
) -> irlume_common::Result<irlume_camera::StartupWait> {
    authorize();
    Ok(irlume_camera::StartupWait::Ready)
}

fn qualified_concurrent_test_mode(runtime_key: &str) -> CaptureModeSelection {
    CaptureModeSelection {
        sequential: false,
        source: STORED_CAPTURE_MODE_SOURCE,
        runtime_key: Some(runtime_key.into()),
        runtime_contract: None,
        qualification_state: irlume_common::diagnostics::QualificationState::QualifiedConcurrent,
        qualification_reason: None,
        authoritative_rate_shortfalls: None,
        latest_attempt_rate_shortfalls: None,
        operation_demoted: std::cell::Cell::new(false),
    }
}

struct TrackedFakeSession {
    label: &'static str,
    dropped: Arc<Mutex<Vec<&'static str>>>,
    control: irlume_camera::CaptureControl,
}

impl Drop for TrackedFakeSession {
    fn drop(&mut self) {
        self.dropped.lock().unwrap().push(self.label);
    }
}

#[test]
fn single_candidate_routes_accounts_overlaps_while_multi_candidate_and_split_stay_serial() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("routes-accounts-gating");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xDDu8; 32];

    // Clear explicit env overrides and leave cameras.conf absent (Fresh ->
    // automatic -> routes_accounts == true).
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

    // 1. Single Current ordinary candidate pair + 0 split candidates overlaps
    //    acquire + open concurrently with PendingEnrollmentLoad and reverts
    //    standing engine camera state on post-join refusal.
    {
        let camera_open_seen = Arc::new(AtomicBool::new(false));
        let observed_overlap = Arc::new(AtomicBool::new(false));
        let sink = TraceRecorder::with_on_camera_open({
            let flag = Arc::clone(&camera_open_seen);
            move || flag.store(true, Ordering::Release)
        });
        let counts = rig.recorder.lease_counts_observer();
        let restore = EngineRestore::new(&mut shared.engine);
        restore
            .engine
            .set_devices("/dev/standing-before-rgb", "/dev/standing-before-ir");
        restore.engine.ir_available = true;
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let flag = Arc::clone(&camera_open_seen);
            let observed = Arc::clone(&observed_overlap);
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !flag.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "single-candidate routes_accounts did not overlap open with loader"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert!(counts().0 > 0, "camera lease must be held during overlap");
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
            .expect("single-candidate post-join deny returns Outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert!(observed_overlap.load(Ordering::Acquire));
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
        );
        // Post-join refusal must revert speculative bind back to prior standing devices.
        assert_eq!(restore.engine.rgb_device(), "/dev/standing-before-rgb");
        assert_eq!(restore.engine.ir_device(), "/dev/standing-before-ir");
        assert!(restore.engine.ir_available());
    }

    // 2. Single-candidate routes_accounts with LidState::Closed on built-in
    //    camera stays strictly serial with zero camera acquire/open.
    {
        let counts = rig.recorder.lease_counts_observer();
        let before = rig.recorder.calls().len();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        let mut bound_enr = enr.clone();
        bound_enr.require_eyes_open = false;
        let bound_bytes = rig.write_encrypted_primary(&bound_enr, &key, Some(OVERLAP_UID));
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "closed lid on built-in single candidate must stay serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: bound_enr.clone(),
                bytes: bound_bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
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
        assert_eq!(outcome.reason, account_selection::CLOSED_LID_REFUSAL);
        assert_eq!(rig.recorder.calls().len(), before);
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
    }

    // 3. Single-candidate routes_accounts with Legacy (unbound) primary when
    //    standing != sole candidate refuses fail-closed and reverts standing devices.
    {
        let legacy_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        let legacy_bytes = rig.write_encrypted_primary(&legacy_enr, &key, Some(OVERLAP_UID));
        let restore = EngineRestore::new(&mut shared.engine);
        restore
            .engine
            .set_devices("/dev/standing-legacy-rgb", "/dev/standing-legacy-ir");
        restore.engine.ir_available = true;
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: legacy_enr.clone(),
                bytes: legacy_bytes.clone(),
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
            .expect("legacy standing mismatch returns Outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert!(!sink.reached_capture_context());
        assert_eq!(restore.engine.rgb_device(), "/dev/standing-legacy-rgb");
        assert_eq!(restore.engine.ir_device(), "/dev/standing-legacy-ir");
    }

    // Restore encrypted primary with require_eyes_open = true for serial tests.
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    // 4. >= 2 Current ordinary candidates stays strictly serial.
    {
        let two_cams = Guard::install(&[
            Camera {
                topology: "/devices/overlap/ordinary-a".into(),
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
            },
            Camera {
                topology: "/devices/overlap/ordinary-b".into(),
                identity: "1234:9999:second-unit".into(),
                fixed: true,
                controller: "0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![3],
                endpoints: vec![
                    Endpoint {
                        path: "/dev/irlume-overlap-rgb-2".into(),
                        formats: vec![*b"YUYV"],
                    },
                    Endpoint {
                        path: "/dev/irlume-overlap-ir-2".into(),
                        formats: vec![*b"GREY"],
                    },
                ],
            },
        ])
        .expect("install two ordinary cameras");
        let counts = two_cams.lease_counts_observer();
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
                    ">= 2 ordinary candidates must stay strictly serial"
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
            .expect("multi-candidate serial policy deny");
        assert!(!outcome.granted);
        assert!(two_cams.calls().is_empty());
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
    }

    // 5. Forbidden external single candidate stays strictly serial.
    {
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "1");
        let ext_cam = Guard::install(&[Camera {
            topology: "/devices/overlap/external".into(),
            identity: OVERLAP_ID.into(),
            fixed: false,
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![4],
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
        .expect("install external ordinary camera");
        let counts = ext_cam.lease_counts_observer();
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
                    "forbidden external single candidate must stay strictly serial"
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
            .expect("forbidden external serial deny");
        assert!(!outcome.granted);
        assert!(ext_cam.calls().is_empty());
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
    }

    // 6. Split candidate present alongside 1 ordinary camera AND pending_pin
    //    both stay strictly serial (zero camera acquire/open during loader).
    {
        use irlume_common::split_schema::{AuthorizationRecord, SideFields};
        let split_rgb = "/dev/irlume-overlap-split-rgb";
        let split_ir = "/dev/irlume-overlap-split-ir";
        let split_key_str =
            "split1;1234:0001:rgb|0000:00:14.0|usb2|8;1234:0002:ir|0000:00:14.0|usb2|5";
        let split_key =
            irlume_common::split_key::SplitPairKey::parse_canonical(split_key_str).unwrap();
        let record = AuthorizationRecord {
            rgb: SideFields {
                identity: "1234:0001:rgb".into(),
                path: split_rgb.into(),
                controller: "0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![8],
            },
            ir: SideFields {
                identity: "1234:0002:ir".into(),
                path: split_ir.into(),
                controller: "0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![5],
            },
        };
        let split_guard = Guard::install(&[
            Camera {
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
            },
            Camera {
                topology: "/devices/overlap/split-rgb".into(),
                identity: "1234:0001:rgb".into(),
                fixed: true,
                controller: "0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![8],
                endpoints: vec![Endpoint {
                    path: split_rgb.into(),
                    formats: vec![*b"YUYV"],
                }],
            },
            Camera {
                topology: "/devices/overlap/split-ir".into(),
                identity: "1234:0002:ir".into(),
                fixed: true,
                controller: "0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![5],
                endpoints: vec![Endpoint {
                    path: split_ir.into(),
                    formats: vec![*b"GREY"],
                }],
            },
        ])
        .expect("install ordinary + split cameras");

        for pinned in [false, true] {
            let _admitted = pinned.then(|| {
                split_guard
                    .admit_split_trust(&[irlume_camera::lease::CameraOperationKind::Authentication])
            });
            irlume_common::split_publish::publish_split(
                std::slice::from_ref(&record),
                pinned.then_some(&split_key),
            )
            .expect("publish split records");
            let counts = split_guard.lease_counts_observer();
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
                        "split candidates / pending_pin (pinned={pinned}) must stay strictly serial"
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
                .expect("split-present serial deny");
            assert!(!outcome.granted, "pinned={pinned}");
            assert!(
                split_guard.calls().is_empty(),
                "split-present (pinned={pinned}) must not touch cameras: {:?}",
                split_guard.calls()
            );
            assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
        }
    }
}

#[test]
fn single_candidate_routes_accounts_binds_tier_before_admission_and_reverts_on_refusal_and_unwind()
{
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("single-candidate-admission");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE1u8; 32];

    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let loader_calls = Arc::new(AtomicUsize::new(0));
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let calls = Arc::clone(&loader_calls);
        move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            panic!("admission refusal must run before loader spawn or camera open");
        }
    }));

    // Standing engine state differs from the sole candidate pair and has Tier::Secure.
    restore
        .engine
        .set_devices("/dev/standing-secure-rgb", "/dev/standing-secure-ir");
    restore.engine.ir_available = true;
    assert_eq!(restore.engine.tier(), Tier::Secure);

    // 1. With IRLUME_FORCE_NO_IR=1, the sole candidate pair resolves to
    //    Tier::Convenience. Admission must evaluate the candidate's real
    //    tier, rgb_device(), and authentication_deadline BEFORE touching
    //    /dev/video*, refuse Convenience-on-privileged, and restore prior
    //    standing state cleanly.
    std::env::set_var("IRLUME_FORCE_NO_IR", "1");
    let window = AuthenticationWindow::new(5000);
    let mut observed = None;
    let err = restore
        .engine
        .authenticate_for_in_window_with_policy_preparing_delivering(
            OVERLAP_USER,
            Some("sudo"),
            AuthenticationPurpose::Verify,
            window,
            FaceSensorPolicy::Dual,
            &(),
            &mut |engine, final_window| {
                observed = Some((
                    engine.rgb_device().to_owned(),
                    engine.ir_device().to_owned(),
                    engine.tier(),
                    engine.authentication_deadline,
                    final_window.capture_deadline(),
                ));
                assert_eq!(engine.rgb_device(), OVERLAP_RGB);
                assert_eq!(engine.ir_device(), OVERLAP_IR);
                assert_eq!(engine.tier(), Tier::Convenience);
                assert_eq!(
                    engine.authentication_deadline,
                    final_window.capture_deadline()
                );
                Err(irlume_common::Error::Policy(
                    "convenience tier refused on privileged prompt".into(),
                ))
            },
            &mut |_, _| panic!("admission refusal cannot deliver"),
        )
        .expect_err("Convenience-on-privileged must refuse before open");
    assert!(
        err.to_string().contains("convenience tier refused"),
        "{err}"
    );
    assert!(observed.is_some());
    assert_eq!(loader_calls.load(Ordering::SeqCst), 0);
    assert!(rig.recorder.calls().is_empty());
    // Prior standing camera state and tier MUST be restored.
    assert_eq!(restore.engine.rgb_device(), "/dev/standing-secure-rgb");
    assert_eq!(restore.engine.ir_device(), "/dev/standing-secure-ir");
    assert_eq!(restore.engine.tier(), Tier::Secure);
    assert!(restore.engine.camera_selection.is_none());

    // 2. Inside a nested `prepare_authentication_camera_request()` scope
    //    (where the nested CameraRequestScope has `previous == None`),
    //    SpeculativeCandidateGuard must STILL restore standing devices and tier!
    {
        let mut outer = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("outer request scope");
        let nested_err = outer
            .authenticate_for_in_window_with_policy_preparing_delivering(
                OVERLAP_USER,
                Some("sudo"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &(),
                &mut |engine, _| {
                    assert_eq!(engine.rgb_device(), OVERLAP_RGB);
                    assert_eq!(engine.tier(), Tier::Convenience);
                    Err(irlume_common::Error::Policy(
                        "nested admission refusal".into(),
                    ))
                },
                &mut |_, _| {},
            )
            .expect_err("nested admission refusal");
        assert!(nested_err.to_string().contains("nested admission refusal"));
        assert_eq!(outer.rgb_device(), "/dev/standing-secure-rgb");
        assert_eq!(outer.ir_device(), "/dev/standing-secure-ir");
        assert_eq!(outer.tier(), Tier::Secure);
        assert!(outer.camera_selection.is_some());
    }
    assert_eq!(restore.engine.rgb_device(), "/dev/standing-secure-rgb");
    assert_eq!(restore.engine.tier(), Tier::Secure);

    // 3. Panic unwind inside admission must also revert standing camera state.
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = restore
            .engine
            .authenticate_for_in_window_with_policy_preparing_delivering(
                OVERLAP_USER,
                Some("sudo"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &(),
                &mut |engine, _| {
                    assert_eq!(engine.rgb_device(), OVERLAP_RGB);
                    assert_eq!(engine.tier(), Tier::Convenience);
                    panic!("simulated admission panic");
                },
                &mut |_, _| {},
            );
    }));
    assert!(unwound.is_err());
    assert_eq!(restore.engine.rgb_device(), "/dev/standing-secure-rgb");
    assert_eq!(restore.engine.ir_device(), "/dev/standing-secure-ir");
    assert_eq!(restore.engine.tier(), Tier::Secure);
    assert!(restore.engine.camera_selection.is_none());
    assert_eq!(loader_calls.load(Ordering::SeqCst), 0);
    assert!(rig.recorder.calls().is_empty());
    std::env::remove_var("IRLUME_FORCE_NO_IR");
}

#[test]
fn overlap_capture_preserves_the_watchdog_and_restores_the_engine_deadline() {
    let _env = env_guard();
    let mut shared = shared();
    let _rig = OverlapRig::new("watchdog");
    std::env::set_var("IRLUME_FIRST_FRAME_TIMEOUT_MS", "3000");
    let previous = shared.engine.authentication_deadline;
    let timeout_matches;
    {
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.authentication_deadline = Some(Instant::now() + Duration::from_secs(10));
        let expected = restore.engine.capture_control().first_frame_timeout();
        let control = restore
            .engine
            .capture_control_with_abort(Arc::new(AtomicBool::new(false)));
        timeout_matches =
            expected == Some(Duration::from_secs(3)) && control.first_frame_timeout() == expected;
    }
    assert_eq!(shared.engine.authentication_deadline, previous);
    assert!(timeout_matches);
}

#[test]
fn stream_startup_overlap_runs_arm_and_establish_concurrently_and_joins_before_collect() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("stream-startup-overlap");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE2u8; 32];

    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let restore = EngineRestore::new(&mut shared.engine);
    restore
        .engine
        .set_devices("/dev/standing-initial-rgb", "/dev/standing-initial-ir");
    restore.engine.ir_available = true;

    let arm_started = Arc::new(AtomicBool::new(false));
    let establish_finished = Arc::new(AtomicBool::new(false));
    let worker_observed_stream_overlap = Arc::new(AtomicBool::new(false));
    let join_completed_before_collect = Arc::new(AtomicBool::new(false));
    let collect_ran = Arc::new(AtomicBool::new(false));
    let dropped_sessions = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    restore.engine.test_enrollment_loader = Some(Arc::new({
        let arm_started = Arc::clone(&arm_started);
        let establish_finished = Arc::clone(&establish_finished);
        let worker_observed = Arc::clone(&worker_observed_stream_overlap);
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            let deadline = Instant::now() + Duration::from_secs(2);
            // Wait until arm_pair has started AND establish_pair has finished,
            // proving BOTH StreamArm and RateEstablishment ran concurrently
            // while PendingEnrollmentLoad was still in flight!
            while !(arm_started.load(Ordering::Acquire)
                && establish_finished.load(Ordering::Acquire))
            {
                assert!(
                    Instant::now() < deadline,
                    "arm_pair + establish_pair did not overlap with PendingEnrollmentLoad"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            worker_observed.store(true, Ordering::Release);
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let sink = TraceRecorder::new();
    let mode = qualified_concurrent_test_mode("overlap-stream-startup-key");
    let window = AuthenticationWindow::new(5000);

    {
        let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        let candidate = req
            .camera_selection
            .as_ref()
            .and_then(request_preparation::PreparedSelection::single_ordinary_candidate)
            .expect("single ordinary candidate");
        let mut guarded = req
            .bind_speculative_ordinary_candidate(candidate.clone())
            .expect("speculative bind");
        guarded.authentication_deadline = window.capture_deadline();
        let mut pending_loader = guarded
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;

        let loader_failed = pending_loader.failed_flag();
        let mut join_fn = |engine: &mut Engine| {
            let res = engine.finish_overlapped_enrollment_load(
                OVERLAP_USER,
                &mut pending_loader,
                window,
                Some(&candidate),
            );
            assert!(
                !collect_ran.load(Ordering::Acquire),
                "join must complete strictly before collect / detection / PAD / matching"
            );
            if res.is_ok() {
                join_completed_before_collect.store(true, Ordering::Release);
            }
            res
        };
        let overlap_join = managed_pad::OverlappedStreamJoin {
            loader_failed,
            stop_draining: Arc::default(),
            finish: &mut join_fn,
        };

        let (result, release) = guarded.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            Some(overlap_join),
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                control.check()?;
                arm_started.store(true, Ordering::Release);
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                ))
            },
            |rgb, ir, _| {
                rgb.control
                    .check()
                    .map_err(|err| managed_pad::ManagedPairError::Capture(err.into()))?;
                ir.control
                    .check()
                    .map_err(|err| managed_pad::ManagedPairError::Capture(err.into()))?;
                establish_finished.store(true, Ordering::Release);
                Ok(())
            },
            serve_inline,
            |engine, _, _, enrollment, _| {
                assert!(
                    join_completed_before_collect.load(Ordering::Acquire),
                    "collect must never run before post-establish join completes"
                );
                assert!(engine.request_key().holds_key());
                assert_eq!(enrollment.user, OVERLAP_USER);
                collect_ran.store(true, Ordering::Release);
                Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                    OutcomeKind::NoFace,
                    "synthetic collect ran after join",
                )))
            },
        );
        let outcome = result.expect("post-join collect returns Outcome");
        assert_eq!(outcome.kind, OutcomeKind::NoFace);
        assert!(!held_pair_failed);
        assert!(resolved_enr.is_some());
        assert!(
            release.is_some(),
            "completed attempt defers session release"
        );
        drop(release);
    }

    assert!(worker_observed_stream_overlap.load(Ordering::Acquire));
    assert!(join_completed_before_collect.load(Ordering::Acquire));
    assert!(collect_ran.load(Ordering::Acquire));
    assert_eq!(
        *dropped_sessions.lock().unwrap(),
        vec!["rgb", "ir"],
        "sessions drop RGB then IR"
    );
    // Authorized Ordinary single candidate commits as standing pair!
    assert_eq!(restore.engine.rgb_device(), OVERLAP_RGB);
    assert_eq!(restore.engine.ir_device(), OVERLAP_IR);
    assert!(!restore.engine.request_key().holds_key());
    assert!(
        sink.capture_schedule_count() >= 2,
        "deferred emit_capture_context + emit_attempt_schedule must fire after post-establish join succeeds"
    );
    let stages = sink.stages_in_order();
    assert_eq!(
        stages,
        vec![
            TraceStage::StreamArm,
            TraceStage::RateEstablishment,
            TraceStage::EnrollmentLoad,
            TraceStage::StreamOwnerRelease,
        ],
        "StreamArm and RateEstablishment finish before EnrollmentLoad join and StreamOwnerRelease: {stages:?}"
    );
}

#[test]
fn stream_startup_loader_failure_aborts_early_without_degradation_or_sequential_fallback() {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();
    let rig = OverlapRig::new("loader-early-cancel");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE3u8; 32];

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let restore = EngineRestore::new(&mut shared.engine);
    let _ = clear_runtime_capture_health();

    #[derive(Clone, Copy)]
    enum LoaderFailureMode {
        NotEnrolled,
        UnsealErr,
        Panic,
    }
    #[derive(Clone, Copy)]
    enum AbortStage {
        DuringArm,
        DuringEstablish,
    }

    for (idx, (failure_mode, abort_stage)) in [
        (LoaderFailureMode::NotEnrolled, AbortStage::DuringArm),
        (LoaderFailureMode::UnsealErr, AbortStage::DuringArm),
        (LoaderFailureMode::Panic, AbortStage::DuringArm),
        (LoaderFailureMode::NotEnrolled, AbortStage::DuringEstablish),
        (LoaderFailureMode::UnsealErr, AbortStage::DuringEstablish),
        (LoaderFailureMode::Panic, AbortStage::DuringEstablish),
    ]
    .into_iter()
    .enumerate()
    {
        let runtime_key = format!("loader-abort-key-{idx}");
        let mode = qualified_concurrent_test_mode(&runtime_key);
        let (stage_entered_tx, stage_entered_rx) = mpsc::channel::<()>();
        let stage_entered_rx = Arc::new(Mutex::new(Some(stage_entered_rx)));
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let rx_slot = Arc::clone(&stage_entered_rx);
            move |_, _, _| {
                if let Some(rx) = rx_slot.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
                match failure_mode {
                    LoaderFailureMode::NotEnrolled => Ok(None),
                    LoaderFailureMode::UnsealErr => Err(irlume_common::Error::Io(
                        "simulated tpm unseal error".into(),
                    )),
                    LoaderFailureMode::Panic => panic!("simulated worker panic"),
                }
            }
        }));

        let sink = TraceRecorder::new();
        let dropped_sessions = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let collect_ran = Arc::new(AtomicBool::new(false));
        let window = AuthenticationWindow::new(5000);
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = window.capture_deadline();
        let mut pending_loader = req
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        let loader_failed = pending_loader.failed_flag();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let mut join_fn = |engine: &mut Engine| {
            engine.finish_overlapped_enrollment_load(
                OVERLAP_USER,
                &mut pending_loader,
                window,
                None,
            )
        };
        let overlap_join = managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::clone(&loader_failed),
            stop_draining: Arc::default(),
            finish: &mut join_fn,
        };

        let (result, release) = req.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            Some(overlap_join),
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                if matches!(abort_stage, AbortStage::DuringArm) {
                    let _ = stage_entered_tx.send(());
                    let deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        control.check()?;
                        assert!(
                            Instant::now() < deadline,
                            "loader_failed did not abort CaptureControl during arm"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                ))
            },
            |rgb, _ir, loader_aborted| {
                if matches!(abort_stage, AbortStage::DuringEstablish) {
                    let _ = stage_entered_tx.send(());
                    let deadline = Instant::now() + Duration::from_secs(2);
                    let err = loop {
                        if let Err(err) = rgb.control.check() {
                            break err;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "loader_failed did not abort CaptureControl during establish"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    };
                    return Err(managed_pad::map_managed_setup_error(
                        &mode,
                        &sink,
                        RuntimeDegradation::PairRateEstablishmentFailure,
                        err,
                        loader_aborted(),
                    ));
                }
                Ok(())
            },
            serve_inline,
            |_, _, _, _, _| {
                collect_ran.store(true, Ordering::Release);
                panic!("collect must never run after loader abort");
            },
        );

        assert!(
            release.is_none(),
            "case {idx}: no deferred release on abort"
        );
        assert!(
            !held_pair_failed,
            "case {idx}: loader abort must NEVER trip held_pair_failed"
        );
        assert!(
            !collect_ran.load(Ordering::Acquire),
            "case {idx}: collect must not run"
        );
        if matches!(abort_stage, AbortStage::DuringEstablish) {
            assert_eq!(
                *dropped_sessions.lock().unwrap(),
                vec!["rgb", "ir"],
                "case {idx}: armed sessions must drop cleanly inside with_managed_pair"
            );
        }
        assert!(
            !sink.reached_capture_context(),
            "case {idx}: loader abort must emit ZERO CaptureScheduleSelected / publish_support_context / CaptureFallback events: share_safe={:?} support_context={}",
            sink.share_safe.lock().unwrap(),
            sink.support_context_count()
        );
        assert_eq!(
            with_runtime_capture_health(|health| health.degradation(&runtime_key)),
            None,
            "case {idx}: loader abort must never poison runtime capture health"
        );
        match failure_mode {
            LoaderFailureMode::NotEnrolled => {
                let outcome = result.expect("NotEnrolled returns Ok(Outcome)");
                assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
                assert_eq!(outcome.reason, format!("'{OVERLAP_USER}' is not enrolled"));
            }
            LoaderFailureMode::UnsealErr => {
                let err = result.expect_err("unseal error propagates");
                assert!(
                    matches!(err, irlume_common::Error::Enrollment(_)),
                    "{err:?}"
                );
            }
            LoaderFailureMode::Panic => {
                let err = result.expect_err("worker panic fails closed");
                assert!(
                    matches!(err, irlume_common::Error::Protocol(ref msg) if msg.contains("loader failed")),
                    "{err:?}"
                );
            }
        }
        assert_eq!(
            sink.stage_timings(TraceStage::EnrollmentLoad).len(),
            1,
            "case {idx}: EnrollmentLoad emitted strictly once"
        );
    }

    // Contrast: a real hardware failure while loader_failed == false DOES emit
    // PairRateEstablishmentFailure degradation, trips runtime health, and sets
    // held_pair_failed = true.
    {
        let runtime_key = "real-camera-fault-key";
        let mode = qualified_concurrent_test_mode(runtime_key);
        let sink = TraceRecorder::new();
        let dropped_sessions = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let mut resolved_enr = Some(enr.clone());
        let mut held_pair_failed = false;
        let (result, release) = restore.engine.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            None,
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped_sessions),
                        control: control.clone(),
                    },
                ))
            },
            |_, _, loader_aborted| {
                Err(managed_pad::map_managed_setup_error(
                    &mode,
                    &sink,
                    RuntimeDegradation::PairRateEstablishmentFailure,
                    irlume_common::Error::Hardware("real v4l2 EIO".into()),
                    loader_aborted(),
                ))
            },
            serve_inline,
            |_, _, _, _, _| unreachable!(),
        );
        assert!(matches!(result, Err(irlume_common::Error::Hardware(_))));
        assert!(release.is_none());
        assert!(held_pair_failed, "real camera fault must trigger fallback");
        assert!(sink.share_safe.lock().unwrap().iter().any(|event| matches!(
            event,
            ShareSafeEventKind::CaptureFallback {
                reason:
                    irlume_common::diagnostics::RuntimeViolationLabel::PairRateEstablishmentFailure
            }
        )));
        assert_eq!(
            with_runtime_capture_health(|health| health.degradation(runtime_key)),
            Some(RuntimeDegradation::PairRateEstablishmentFailure)
        );
        let _ = clear_runtime_capture_health();
    }

    // Post-resume open backoff early abort: when loader fails during a
    // post-resume sleep window, `open_pair_with_resume_backoff` aborts quickly
    // and returns the loader's real NotEnrolled outcome with zero PairOpenFailure.
    {
        let _resume = ResumeBackoffTestReset;
        record_thread_local_resume_if_distinct(Instant::now(), None);
        let started = Instant::now();
        let sink = TraceRecorder::new();
        restore.engine.test_enrollment_loader = Some(Arc::new(|_, _, _| {
            std::thread::sleep(Duration::from_millis(20));
            Ok(None)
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
            .expect("fast loader NotEnrolled aborts resume backoff cleanly");
        assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
        assert_eq!(outcome.reason, format!("'{OVERLAP_USER}' is not enrolled"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "loader failure should abort open backoff early, took {:?}",
            started.elapsed()
        );
        assert!(
            !sink.share_safe.lock().unwrap().iter().any(|event| matches!(
                event,
                ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure
                }
            )),
            "PairOpenFailure must not emit on loader abort"
        );
    }
}

/// A startup wait that outlasts the shared drain bound while the loader is
/// still pending ends attempt 1 without a degradation record, sequential
/// fallback or join; a genuine camera fault, cancellation, expiry and a
/// failed loader keep their own results (ADR-0029 amendment 2026-12-19).
#[test]
fn stream_startup_wait_exhaustion_ends_attempt_without_join_degradation_or_fallback() {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();
    let rig = OverlapRig::new("startup-wait-exhausted");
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
    rig.write_encrypted_primary(&enr, &[0xE9u8; 32], Some(OVERLAP_UID));
    let restore = EngineRestore::new(&mut shared.engine);
    let _ = clear_runtime_capture_health();

    #[derive(Clone, Copy, Debug)]
    enum Case {
        Exhausted,
        CameraFault,
        LoaderFailed,
        Cancelled,
        Expired,
    }

    for (idx, case) in [
        Case::Exhausted,
        Case::CameraFault,
        Case::LoaderFailed,
        Case::Cancelled,
        Case::Expired,
    ]
    .into_iter()
    .enumerate()
    {
        let runtime_key = format!("startup-wait-key-{idx}");
        let mode = qualified_concurrent_test_mode(&runtime_key);
        // The loader stays pending until released; bounded so a failure
        // never hangs the test.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(Some(release_rx));
        let fails_now = matches!(case, Case::LoaderFailed);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            if !fails_now {
                if let Some(rx) = release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
            }
            Ok(None)
        }));
        let cancelled = Arc::new(AtomicBool::new(false));
        restore.engine.request_cancelled = Some(Arc::new({
            let cancelled = Arc::clone(&cancelled);
            move || cancelled.load(Ordering::Acquire)
        }));

        let sink = TraceRecorder::new();
        let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let collect_ran = AtomicBool::new(false);
        let joined = AtomicBool::new(false);
        let window = AuthenticationWindow::new(5000);
        let expiry = Instant::now() + Duration::from_millis(200);
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = if matches!(case, Case::Expired) {
            Some(expiry)
        } else {
            window.capture_deadline()
        };
        let mut pending_loader = req
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        // Declared after the loader so a failed assertion releases the
        // worker before the loader's drop drains it.
        let release_loader = release_tx;
        if fails_now {
            let started = Instant::now();
            while !pending_loader.has_failed() {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "loader never failed"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let loader_failed = pending_loader.failed_flag();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let mut join_fn = |engine: &mut Engine| {
            joined.store(true, Ordering::Release);
            engine.finish_overlapped_enrollment_load(
                OVERLAP_USER,
                &mut pending_loader,
                window,
                None,
            )
        };
        let overlap_join = managed_pad::OverlappedStreamJoin {
            loader_failed,
            stop_draining: Arc::default(),
            finish: &mut join_fn,
        };
        let (result, release) = req.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            Some(overlap_join),
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                ))
            },
            |_, _, loader_aborted| match case {
                Case::CameraFault => Err(managed_pad::map_managed_setup_error(
                    &mode,
                    &sink,
                    RuntimeDegradation::PairRateEstablishmentFailure,
                    irlume_common::Error::Hardware("real v4l2 EIO".into()),
                    loader_aborted(),
                )),
                Case::Cancelled => {
                    cancelled.store(true, Ordering::Release);
                    managed_pad::startup_wait_result(
                        irlume_camera::StartupWait::Exhausted,
                        loader_aborted(),
                    )
                }
                Case::Expired => {
                    while Instant::now() < expiry {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    managed_pad::startup_wait_result(
                        irlume_camera::StartupWait::Exhausted,
                        loader_aborted(),
                    )
                }
                Case::Exhausted | Case::LoaderFailed => managed_pad::startup_wait_result(
                    irlume_camera::StartupWait::Exhausted,
                    loader_aborted(),
                ),
            },
            serve_inline,
            |_, _, _, _, _| {
                collect_ran.store(true, Ordering::Release);
                panic!("collect must not run without a ready loader");
            },
        );

        assert!(release.is_none(), "{case:?}: no deferred release");
        assert!(
            !collect_ran.load(Ordering::Acquire),
            "{case:?}: no collection"
        );
        assert_eq!(
            *dropped.lock().unwrap(),
            vec!["rgb", "ir"],
            "{case:?}: sessions drop inside with_managed_pair"
        );
        let degradation = with_runtime_capture_health(|health| health.degradation(&runtime_key));
        let fallback_emitted = sink
            .share_safe
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, ShareSafeEventKind::CaptureFallback { .. }));
        assert_eq!(
            sink.capture_schedule_count() + sink.support_context_count(),
            0,
            "{case:?}: no capture schedule or support context before authorization"
        );
        if let Case::CameraFault = case {
            assert!(
                matches!(result, Err(irlume_common::Error::Hardware(_))),
                "{result:?}"
            );
            assert!(held_pair_failed, "a genuine fault keeps the fallback");
            assert_eq!(
                degradation,
                Some(RuntimeDegradation::PairRateEstablishmentFailure)
            );
            assert!(fallback_emitted);
            assert!(
                !joined.load(Ordering::Acquire),
                "the caller joins after release"
            );
        } else {
            assert!(!held_pair_failed, "{case:?}: no sequential fallback");
            assert_eq!(degradation, None, "{case:?}: capture health unchanged");
            assert!(!fallback_emitted, "{case:?}: no fallback event");
        }
        match case {
            Case::Exhausted => {
                let error = result.expect_err("exhaustion ends the attempt");
                assert!(
                    matches!(error, irlume_common::Error::EnrollmentWaitExhausted),
                    "{error:?}"
                );
                assert_eq!(error.cause(), OutcomeCause::SetupUnavailable);
                assert_eq!(
                    error.to_string(),
                    "enrollment was not ready before the camera wait ran out; use your password",
                    "legacy readers keep the prose"
                );
                assert!(
                    !joined.load(Ordering::Acquire),
                    "a pending loader is not joined while the cameras are held"
                );
                assert!(pending_loader.is_pending() && !pending_loader.has_failed());
            }
            Case::LoaderFailed => {
                let outcome = result.expect("the loader's own refusal");
                assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
                assert_eq!(outcome.reason, format!("'{OVERLAP_USER}' is not enrolled"));
                assert!(joined.load(Ordering::Acquire));
            }
            Case::Cancelled => {
                assert!(
                    matches!(result, Err(irlume_common::Error::Preempted(_))),
                    "{result:?}"
                );
                assert!(!joined.load(Ordering::Acquire));
            }
            Case::Expired => {
                assert!(
                    matches!(result, Err(irlume_common::Error::DeadlineExpired)),
                    "{result:?}"
                );
                assert_eq!(req.last_attempt_situation, Some(AttemptSituation::TimedOut));
                assert!(!joined.load(Ordering::Acquire));
            }
            Case::CameraFault => {}
        }
        drop(release_loader);
        drop(pending_loader);
        let _ = clear_runtime_capture_health();
    }
}

struct ResumeBackoffTestReset;

impl Drop for ResumeBackoffTestReset {
    fn drop(&mut self) {
        TEST_LAST_HOST_RESUME_AT.with(|cell| cell.set(None));
    }
}

#[test]
fn stream_startup_post_establish_refusal_drops_sessions_with_zero_capture_and_zero_degradation() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("post-establish-refusal");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE4u8; 32];

    let restore = EngineRestore::new(&mut shared.engine);
    let mode = qualified_concurrent_test_mode("post-establish-refusal-key");

    for case in [
        "legacy-eye-policy",
        "binding-mismatch",
        "single-candidate-refusal",
        "pre-open-secondary-revoked",
        "inventory-drift",
    ] {
        let single_candidate_mode = case == "single-candidate-refusal";
        if single_candidate_mode {
            std::env::remove_var("IRLUME_RGB_DEVICE");
            std::env::remove_var("IRLUME_IR_DEVICE");
            restore
                .engine
                .set_devices("/dev/standing-prior-rgb", "/dev/standing-prior-ir");
            restore.engine.ir_available = true;
        } else {
            std::env::set_var("IRLUME_RGB_DEVICE", OVERLAP_RGB);
            std::env::set_var("IRLUME_IR_DEVICE", OVERLAP_IR);
            restore.engine.set_devices(OVERLAP_RGB, OVERLAP_IR);
            restore.engine.ir_available = true;
        }

        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        if case == "legacy-eye-policy" {
            enr.require_eyes_open = true;
        } else if case == "binding-mismatch"
            || case == "single-candidate-refusal"
            || case == "pre-open-secondary-revoked"
        {
            enr.camera_binding = Some(CameraBinding::Ordinary {
                rgb: Some("9999:9999:other-camera".into()),
                ir: Some("9999:9999:other-camera".into()),
            });
        }
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        if case == "pre-open-secondary-revoked" {
            let secondary_store = SecondaryStore {
                format_version: SECONDARY_STORE_VERSION,
                owner: OVERLAP_USER.into(),
                generation: 1,
                primary_snapshot_sha256: irlume_common::sha256_hex(&bytes),
                groups: vec![SecondaryGroup {
                    id: CameraGroupId::new("cam-post-est".into()).unwrap(),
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
                last_consumed_authorization_id: None,
            };
            save_secondary_resolved(
                &secondary_store_path(OVERLAP_USER),
                &secondary_store,
                |_| Ok(Some(UnsealedKey::new(key.to_vec()))),
            )
            .expect("save encrypted secondary");
        } else {
            let _ = std::fs::remove_file(secondary_store_path(OVERLAP_USER));
        }

        let primary_path = rig.dir.join(format!("{OVERLAP_USER}.json"));
        let invalidate = rig.recorder.invalidation_observer();
        let drift_case = case == "inventory-drift";
        let revoke_case = case == "pre-open-secondary-revoked";
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                if revoke_case {
                    std::fs::remove_file(&primary_path).expect("revoke primary on disk");
                }
                Ok(Some(PrimarySnapshot {
                    enrollment: enr.clone(),
                    bytes: bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));

        let sink = TraceRecorder::new();
        let dropped_sessions = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let collect_ran = Arc::new(AtomicBool::new(false));
        let window = AuthenticationWindow::new(5000);

        let result = {
            let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
            let mut req = restore
                .engine
                .prepare_authentication_camera_request()
                .expect("prepare auth scope");
            let candidate = single_candidate_mode.then(|| {
                req.camera_selection
                    .as_ref()
                    .and_then(request_preparation::PreparedSelection::single_ordinary_candidate)
                    .expect("sole ordinary candidate")
            });
            let run_case =
                |engine_ref: &mut Engine, candidate: Option<&irlume_camera::ConnectedPair>| {
                    engine_ref.authentication_deadline = window.capture_deadline();
                    let mut pending_loader = engine_ref
                        .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
                        .expect("spawn loader");
                    let loader_failed = pending_loader.failed_flag();
                    let mut resolved_enr: Option<Enrollment> = None;
                    let mut held_pair_failed = false;
                    let mut join_fn = |engine: &mut Engine| {
                        engine.finish_overlapped_enrollment_load(
                            OVERLAP_USER,
                            &mut pending_loader,
                            window,
                            candidate,
                        )
                    };
                    let overlap_join = managed_pad::OverlappedStreamJoin {
                        loader_failed,
                        stop_draining: Arc::default(),
                        finish: &mut join_fn,
                    };
                    let (res, release) = engine_ref.authenticate_managed_concurrent_with(
                        &mut resolved_enr,
                        Some(overlap_join),
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        &mode,
                        &mut held_pair_failed,
                        &sink,
                        |control| {
                            Ok((
                                TrackedFakeSession {
                                    label: "rgb",
                                    dropped: Arc::clone(&dropped_sessions),
                                    control: control.clone(),
                                },
                                TrackedFakeSession {
                                    label: "ir",
                                    dropped: Arc::clone(&dropped_sessions),
                                    control: control.clone(),
                                },
                            ))
                        },
                        |_, _, _| {
                            if drift_case {
                                invalidate();
                            }
                            Ok(())
                        },
                        serve_inline,
                        |_, _, _, _, _| {
                            collect_ran.store(true, Ordering::Release);
                            panic!(
                                "case {case}: collect must never run after post-establish refusal"
                            );
                        },
                    );
                    assert!(release.is_none(), "case {case}: sessions must not defer");
                    assert!(
                        !held_pair_failed,
                        "case {case}: post-establish refusal must not trip held_pair_failed"
                    );
                    assert!(
                        resolved_enr.is_none(),
                        "case {case}: resolved_enr stays None"
                    );
                    res
                };
            if let Some(pair) = candidate {
                let mut guarded = req
                    .bind_speculative_ordinary_candidate(pair.clone())
                    .expect("bind speculative candidate");
                run_case(&mut guarded, Some(&pair))
            } else {
                run_case(&mut req, None)
            }
        };

        assert!(
            !collect_ran.load(Ordering::Acquire),
            "case {case}: zero detection/PAD/matching"
        );
        assert_eq!(
            *dropped_sessions.lock().unwrap(),
            vec!["rgb", "ir"],
            "case {case}: sessions dropped cleanly RGB then IR"
        );
        assert!(
            !sink.reached_capture_context(),
            "case {case}: post-establish refusal must emit ZERO CaptureScheduleSelected / publish_support_context / CaptureFallback events"
        );
        assert!(
            !restore.engine.request_key().holds_key(),
            "case {case}: request_key cleared"
        );
        match case {
            "legacy-eye-policy" => {
                let outcome = result.expect("Outcome");
                assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
                assert!(outcome.reason.contains("require-eyes-open"));
            }
            "binding-mismatch" | "single-candidate-refusal" => {
                let outcome = result.expect("Outcome");
                assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
                if single_candidate_mode {
                    assert_eq!(restore.engine.rgb_device(), "/dev/standing-prior-rgb");
                    assert_eq!(restore.engine.ir_device(), "/dev/standing-prior-ir");
                }
            }
            "pre-open-secondary-revoked" => {
                let outcome = result.expect("Outcome");
                assert_eq!(outcome.cause, Some(OutcomeCause::SetupUnavailable));
                assert!(outcome
                    .reason
                    .contains("secondary camera preparation refused at the boundary"));
            }
            "inventory-drift" => {
                let err = result.expect_err("inventory drift returns Policy error");
                assert!(err.to_string().contains("no longer Current"), "{err}");
            }
            _ => unreachable!(),
        }
        // Reinstall fresh inventory after invalidation case so later cases stay Current.
        if drift_case {
            drop(
                Guard::install(&[Camera {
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
                .unwrap(),
            );
        }
    }
    let _ = std::fs::remove_file(secondary_store_path(OVERLAP_USER));
}

#[test]
fn grace_retry_attempt_two_reuses_single_unsealed_enrollment_with_normal_capture_control() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("grace-retry-single-unseal");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE5u8; 32];

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let unseal_count = Arc::new(AtomicUsize::new(0));
    let restore = EngineRestore::new(&mut shared.engine);
    restore.engine.test_enrollment_loader = Some(Arc::new({
        let unseal_count = Arc::clone(&unseal_count);
        let enr = enr.clone();
        let bytes = bytes.clone();
        move |_, _, _| {
            unseal_count.fetch_add(1, Ordering::SeqCst);
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    let sink = TraceRecorder::new();
    let mode = qualified_concurrent_test_mode("grace-retry-key");
    let window = AuthenticationWindow::new(5000);
    let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
    let mut req = restore
        .engine
        .prepare_authentication_camera_request()
        .expect("prepare auth scope");
    req.authentication_deadline = window.capture_deadline();
    let mut pending_loader = req
        .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
        .expect("spawn single loader");
    let attempt1_failed_flag = pending_loader.failed_flag();
    let mut resolved_enr: Option<Enrollment> = None;
    let mut first = true;
    let mut attempts = 0usize;
    let mut costliest_attempt = Duration::ZERO;
    let dropped_sessions = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let mut overlap_join_closure = |engine: &mut Engine| {
        engine.finish_overlapped_enrollment_load(OVERLAP_USER, &mut pending_loader, window, None)
    };
    let mut overlap_join = Some(managed_pad::OverlappedStreamJoin {
        loader_failed: Arc::clone(&attempt1_failed_flag),
        stop_draining: Arc::default(),
        finish: &mut overlap_join_closure,
    });

    let (result, held_pair_failed, deferred) = req.authentication_attempt_loop_with(
        window.deadline,
        window.milliseconds,
        &mut costliest_attempt,
        |engine| {
            attempts += 1;
            let first_attempt = std::mem::take(&mut first);
            let attempt_overlap = if first_attempt {
                overlap_join.take()
            } else {
                // Simulate mutating the stale attempt-1 abort flag before
                // attempt 2: attempt 2 MUST use plain `self.capture_control()`
                // and NEVER be aborted by the old attempt-1 flag!
                attempt1_failed_flag.store(true, Ordering::Release);
                None
            };
            let mut failed = false;
            let (res, release) = engine.authenticate_managed_concurrent_with(
                &mut resolved_enr,
                attempt_overlap,
                AuthenticationPurpose::Verify,
                Some("login"),
                &mode,
                &mut failed,
                &sink,
                |control| {
                    control.check()?;
                    Ok((
                        TrackedFakeSession {
                            label: "rgb",
                            dropped: Arc::clone(&dropped_sessions),
                            control: control.clone(),
                        },
                        TrackedFakeSession {
                            label: "ir",
                            dropped: Arc::clone(&dropped_sessions),
                            control: control.clone(),
                        },
                    ))
                },
                |rgb, ir, _| {
                    rgb.control
                        .check()
                        .map_err(|err| managed_pad::ManagedPairError::Capture(err.into()))?;
                    ir.control
                        .check()
                        .map_err(|err| managed_pad::ManagedPairError::Capture(err.into()))?;
                    Ok(())
                },
                serve_inline,
                |_, _, _, enrollment, _| {
                    assert_eq!(enrollment.user, OVERLAP_USER);
                    if first_attempt {
                        Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::NoFace,
                            "no face on attempt 1",
                        )))
                    } else {
                        Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::BelowThreshold,
                            "settled on attempt 2",
                        )))
                    }
                },
            );
            (res, failed, release)
        },
        Instant::now,
    );
    drop(deferred);

    let outcome = result.expect("retry loop settles cleanly");
    assert_eq!(outcome.kind, OutcomeKind::BelowThreshold);
    assert!(!held_pair_failed);
    assert_eq!(
        attempts, 2,
        "must run both attempt 1 and grace retry attempt 2"
    );
    assert_eq!(
        unseal_count.load(Ordering::SeqCst),
        1,
        "grace retry must reuse single unsealed Enrollment with ZERO second unseal (ADR-0025)"
    );
    assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);
}

#[test]
fn stream_startup_cancellation_preserves_reverse_drop_order_sessions_handles_lease_then_loader() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("stream-cancel-reverse-drop");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE6u8; 32];

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let cancelled = Arc::new(AtomicBool::new(false));
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let auth_returned = Arc::new(AtomicBool::new(false));
    let (loader_started_tx, loader_started_rx) = mpsc::channel::<()>();
    let (release_loader_tx, release_loader_rx) = mpsc::channel::<()>();
    let loader_started_tx = Arc::new(Mutex::new(Some(loader_started_tx)));
    let release_loader_rx = Arc::new(Mutex::new(Some(release_loader_rx)));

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
        let events = Arc::clone(&events);
        move |_, _, _| {
            if let Some(tx) = started.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            events.lock().unwrap().push("loader-finished");
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }
    }));

    struct FakeHandle {
        events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Drop for FakeHandle {
        fn drop(&mut self) {
            self.events.lock().unwrap().push("handles-dropped");
        }
    }

    let sink = TraceRecorder::new();
    let mode = qualified_concurrent_test_mode("stream-cancel-reverse-drop-key");
    let window = AuthenticationWindow::new(5000);

    let result = std::thread::scope(|threads| {
        let events_coord = Arc::clone(&events);
        let returned_coord = Arc::clone(&auth_returned);
        let counts_ref = &counts;
        let coordinator = threads.spawn(move || {
            loader_started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("loader started");
            let deadline = Instant::now() + Duration::from_secs(2);
            // Wait until sessions, handles, AND the camera lease are ALL released
            // while the enrollment loader thread is still blocked!
            while counts_ref() != (0, 0)
                || !events_coord.lock().unwrap().contains(&"handles-dropped")
            {
                assert!(
                    Instant::now() < deadline,
                    "sessions/handles/lease did not drop before loader drain: events={:?} counts={:?}",
                    events_coord.lock().unwrap(),
                    counts_ref()
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(Duration::from_millis(30));
            assert!(
                !returned_coord.load(Ordering::Acquire),
                "request returned without PendingEnrollmentLoad::drop draining loader"
            );
            release_loader_tx.send(()).expect("unblock loader");
        });

        let res = (|| -> irlume_common::Result<Outcome> {
            let mut req = restore
                .engine
                .prepare_authentication_camera_request()
                .expect("prepare auth scope");
            req.authentication_deadline = window.capture_deadline();
            // Exact production declaration order:
            // pending_loader -> camera_operation -> handles -> (rgb, ir) sessions.
            let mut pending_loader = Some(req.spawn_request_enrollment_load(
                OVERLAP_USER,
                window,
                false,
                Some(&sink),
            )?);
            let _camera_operation = req
                .acquire_account_camera(
                    &[OVERLAP_RGB, OVERLAP_IR],
                    irlume_camera::lease::CameraOperationKind::Authentication,
                    Duration::from_secs(2),
                )
                .map_err(lease_unavailable)?;
            let _handles = FakeHandle {
                events: Arc::clone(&events),
            };
            let loader_failed = pending_loader
                .as_ref()
                .map(PendingEnrollmentLoad::failed_flag)
                .unwrap();
            let mut resolved_enr: Option<Enrollment> = None;
            let mut held_pair_failed = false;
            let mut join_fn = |engine: &mut Engine| {
                let loader = pending_loader.as_mut().unwrap();
                engine.finish_overlapped_enrollment_load(OVERLAP_USER, loader, window, None)
            };
            let overlap_join = managed_pad::OverlappedStreamJoin {
                loader_failed,
                stop_draining: Arc::default(),
                finish: &mut join_fn,
            };
            let (res, _release) = req.authenticate_managed_concurrent_with(
                &mut resolved_enr,
                Some(overlap_join),
                AuthenticationPurpose::Verify,
                Some("login"),
                &mode,
                &mut held_pair_failed,
                &sink,
                |control| {
                    Ok((
                        TrackedFakeSession {
                            label: "rgb-session-dropped",
                            dropped: Arc::clone(&events),
                            control: control.clone(),
                        },
                        TrackedFakeSession {
                            label: "ir-session-dropped",
                            dropped: Arc::clone(&events),
                            control: control.clone(),
                        },
                    ))
                },
                |_, _, _| {
                    // Cancel right as rate establishment completes so post-establish
                    // join observes cancellation while the loader is still blocked.
                    cancelled.store(true, Ordering::Release);
                    Ok(())
                },
                serve_inline,
                |_, _, _, _, _| unreachable!(),
            );
            res
        })();
        auth_returned.store(true, Ordering::Release);
        coordinator.join().unwrap();
        res
    });

    assert!(
        matches!(result, Err(irlume_common::Error::Preempted(_))),
        "expected Preempted on cancellation, got: {result:?}"
    );
    assert_eq!(counts(), (0, 0));
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "rgb-session-dropped",
            "ir-session-dropped",
            "handles-dropped",
            "loader-finished",
        ],
        "strict reverse drop order violated: sessions -> handles -> lease -> loader drain"
    );
    assert_eq!(sink.stage_timings(TraceStage::EnrollmentLoad).len(), 1);
}

#[test]
fn real_camera_fault_before_join_blocks_fallback_on_refusal_and_reuses_single_unseal_on_valid_enrollment(
) {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();
    let rig = OverlapRig::new("real-fault-fallback-join");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE7u8; 32];

    let restore = EngineRestore::new(&mut shared.engine);
    let _ = clear_runtime_capture_health();

    // Part A: Real camera fault during establish (`held_pair_failed == true`,
    // `loader_failed == false` while loader is still running -> loader resolves
    // with `legacy_eye_policy` refusal or unseal `Err`): fallback join MUST
    // block sequential fallback completely with zero CaptureScheduleSelected.
    for is_err in [false, true] {
        let runtime_key = format!("fault-blocks-fallback-{is_err}");
        let mode = qualified_concurrent_test_mode(&runtime_key);
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        enr.require_eyes_open = true;
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

        let (establish_failed_tx, establish_failed_rx) = mpsc::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(establish_failed_rx)));
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                if let Some(rx) = rx_slot.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
                if is_err {
                    Err(irlume_common::Error::Io("late unseal error".into()))
                } else {
                    Ok(Some(PrimarySnapshot {
                        enrollment: enr.clone(),
                        bytes: bytes.clone(),
                        key: Some(UnsealedKey::new(key.to_vec())),
                    }))
                }
            }
        }));

        let sink = TraceRecorder::new();
        let window = AuthenticationWindow::new(5000);
        let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = window.capture_deadline();
        let mut pending_loader = Some(
            req.spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
                .expect("spawn loader"),
        );
        let loader_failed = pending_loader
            .as_ref()
            .map(PendingEnrollmentLoad::failed_flag)
            .unwrap();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let (attempt_res, release) = {
            let mut join_fn = |engine: &mut Engine| {
                let loader = pending_loader.as_mut().unwrap();
                engine.finish_overlapped_enrollment_load(OVERLAP_USER, loader, window, None)
            };
            let overlap_join = managed_pad::OverlappedStreamJoin {
                loader_failed,
                stop_draining: Arc::default(),
                finish: &mut join_fn,
            };
            req.authenticate_managed_concurrent_with(
                &mut resolved_enr,
                Some(overlap_join),
                AuthenticationPurpose::Verify,
                Some("login"),
                &mode,
                &mut held_pair_failed,
                &sink,
                |control| {
                    Ok((
                        TrackedFakeSession {
                            label: "rgb",
                            dropped: Arc::clone(&dropped),
                            control: control.clone(),
                        },
                        TrackedFakeSession {
                            label: "ir",
                            dropped: Arc::clone(&dropped),
                            control: control.clone(),
                        },
                    ))
                },
                |_, _, loader_aborted| {
                    assert!(
                        !loader_aborted(),
                        "loader must still be running during real camera fault"
                    );
                    Err(managed_pad::map_managed_setup_error(
                        &mode,
                        &sink,
                        RuntimeDegradation::PairRateEstablishmentFailure,
                        irlume_common::Error::Hardware("real v4l2 fault".into()),
                        loader_aborted(),
                    ))
                },
                serve_inline,
                |_, _, _, _, _| unreachable!(),
            )
        };
        assert!(matches!(
            attempt_res,
            Err(irlume_common::Error::Hardware(_))
        ));
        assert!(release.is_none());
        assert!(held_pair_failed);
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);
        assert_eq!(sink.support_context_count(), 0);

        // Unblock loader after the real camera fault and run the fallback join gate.
        let _ = establish_failed_tx.send(());
        let fallback_gate = req.resolve_held_pair_fallback_enrollment(
            OVERLAP_USER,
            &mut resolved_enr,
            &mut pending_loader,
            window,
            None,
            &mode,
            &sink,
        );
        let stop = fallback_gate
            .expect_err("refusal/error after real camera fault must block sequential fallback");
        if is_err {
            assert!(matches!(stop, Err(irlume_common::Error::Enrollment(_))));
        } else {
            let outcome = stop.expect("legacy_eye_policy returns Ok(Outcome)");
            assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
            assert!(outcome.reason.contains("require-eyes-open"));
        }
        assert!(resolved_enr.is_none());
        assert_eq!(
            sink.capture_schedule_count(),
            0,
            "blocked sequential fallback must emit zero CaptureScheduleSelected"
        );
        assert_eq!(sink.support_context_count(), 0);
    }

    // Part B: Real camera fault during establish (`held_pair_failed == true`,
    // `loader_failed == false`) followed by a valid enrollment: fallback join
    // resolves `resolved_enr` once (`unseal_count == 1`), emits deferred
    // `emit_capture_context` once, and passes that single unsealed `Enrollment`
    // to sequential fallback with zero second unseal (ADR-0025).
    {
        let runtime_key = "fault-passes-to-sequential-fallback";
        let mode = qualified_concurrent_test_mode(runtime_key);
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let unseal_count = Arc::new(AtomicUsize::new(0));
        let (establish_failed_tx, establish_failed_rx) = mpsc::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(establish_failed_rx)));
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let unseal_count = Arc::clone(&unseal_count);
            let enr = enr.clone();
            let bytes = bytes.clone();
            move |_, _, _| {
                if let Some(rx) = rx_slot.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
                unseal_count.fetch_add(1, Ordering::SeqCst);
                Ok(Some(PrimarySnapshot {
                    enrollment: enr.clone(),
                    bytes: bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));

        let sink = TraceRecorder::new();
        let window = AuthenticationWindow::new(5000);
        let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = window.capture_deadline();
        let mut pending_loader = Some(
            req.spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
                .expect("spawn loader"),
        );
        let loader_failed = pending_loader
            .as_ref()
            .map(PendingEnrollmentLoad::failed_flag)
            .unwrap();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let (attempt_res, _) = {
            let mut join_fn = |engine: &mut Engine| {
                let loader = pending_loader.as_mut().unwrap();
                engine.finish_overlapped_enrollment_load(OVERLAP_USER, loader, window, None)
            };
            let overlap_join = managed_pad::OverlappedStreamJoin {
                loader_failed,
                stop_draining: Arc::default(),
                finish: &mut join_fn,
            };
            req.authenticate_managed_concurrent_with(
                &mut resolved_enr,
                Some(overlap_join),
                AuthenticationPurpose::Verify,
                Some("login"),
                &mode,
                &mut held_pair_failed,
                &sink,
                |control| {
                    Ok((
                        TrackedFakeSession {
                            label: "rgb",
                            dropped: Arc::clone(&dropped),
                            control: control.clone(),
                        },
                        TrackedFakeSession {
                            label: "ir",
                            dropped: Arc::clone(&dropped),
                            control: control.clone(),
                        },
                    ))
                },
                |_, _, loader_aborted| {
                    Err(managed_pad::map_managed_setup_error(
                        &mode,
                        &sink,
                        RuntimeDegradation::PairRateEstablishmentFailure,
                        irlume_common::Error::Hardware("real v4l2 fault".into()),
                        loader_aborted(),
                    ))
                },
                serve_inline,
                |_, _, _, _, _| unreachable!(),
            )
        };
        assert!(matches!(
            attempt_res,
            Err(irlume_common::Error::Hardware(_))
        ));
        assert!(held_pair_failed);
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);

        let _ = establish_failed_tx.send(());
        let resolved = req
            .resolve_held_pair_fallback_enrollment(
                OVERLAP_USER,
                &mut resolved_enr,
                &mut pending_loader,
                window,
                None,
                &mode,
                &sink,
            )
            .expect("valid enrollment authorizes sequential fallback");
        assert!(resolved);
        assert_eq!(
            sink.capture_schedule_count(),
            1,
            "deferred emit_capture_context fires once upon authorizing fallback"
        );
        let fallback_enr = resolved_enr
            .as_ref()
            .expect("resolved_enr populated for sequential fallback");
        assert_eq!(fallback_enr.user, OVERLAP_USER);
        assert_eq!(
            unseal_count.load(Ordering::SeqCst),
            1,
            "single unseal reused by sequential fallback (ADR-0025)"
        );
        // Calling the gate again after resolved_enr is populated is a no-op with zero second unseal.
        assert!(req
            .resolve_held_pair_fallback_enrollment(
                OVERLAP_USER,
                &mut resolved_enr,
                &mut pending_loader,
                window,
                None,
                &mode,
                &sink,
            )
            .unwrap());
        assert_eq!(unseal_count.load(Ordering::SeqCst), 1);
    }
    let _ = clear_runtime_capture_health();
}

#[test]
fn simultaneous_user_cancel_and_deadline_expiry_take_precedence_over_loader_failed() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("cancel-deadline-precedence");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE8u8; 32];

    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));

    let restore = EngineRestore::new(&mut shared.engine);
    let mode = qualified_concurrent_test_mode("cancel-deadline-precedence-key");

    // Part A: Simultaneous `request_cancelled == true` AND `loader_failed == true`
    // during `establish` -> user cancellation `Error::Preempted("authentication cancelled")`
    // wins over `LoaderAborted`, `last_attempt_situation_label() == None`, zero degradation.
    {
        let cancelled = Arc::new(AtomicBool::new(false));
        restore.engine.request_cancelled = Some(Arc::new({
            let cancelled = Arc::clone(&cancelled);
            move || cancelled.load(Ordering::Acquire)
        }));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(entered_rx)));
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            if let Some(rx) = rx_slot.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(2));
            }
            Ok(None)
        }));

        let sink = TraceRecorder::new();
        let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let window = AuthenticationWindow::new(5000);
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = window.capture_deadline();
        req.last_attempt_situation = None;
        let mut pending_loader = req
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        let loader_failed = pending_loader.failed_flag();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let mut join_fn = |engine: &mut Engine| {
            engine.finish_overlapped_enrollment_load(
                OVERLAP_USER,
                &mut pending_loader,
                window,
                None,
            )
        };
        let overlap_join = managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::clone(&loader_failed),
            stop_draining: Arc::default(),
            finish: &mut join_fn,
        };

        let (result, release) = req.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            Some(overlap_join),
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                ))
            },
            |rgb, _, loader_aborted| {
                let _ = entered_tx.send(());
                let deadline = Instant::now() + Duration::from_secs(2);
                while !loader_aborted() {
                    assert!(Instant::now() < deadline, "loader_failed never tripped");
                    std::thread::sleep(Duration::from_millis(2));
                }
                // User cancellation is ALSO active at the same moment.
                cancelled.store(true, Ordering::Release);
                let err = rgb.control.check().unwrap_err();
                Err(managed_pad::map_managed_setup_error(
                    &mode,
                    &sink,
                    RuntimeDegradation::PairRateEstablishmentFailure,
                    err,
                    loader_aborted(),
                ))
            },
            serve_inline,
            |_, _, _, _, _| unreachable!(),
        );
        assert!(release.is_none());
        assert!(!held_pair_failed);
        assert!(
            matches!(
                result,
                Err(irlume_common::Error::Preempted(ref msg)) if msg == "authentication cancelled"
            ),
            "user cancel must win over LoaderAborted, got: {result:?}"
        );
        assert_eq!(req.last_attempt_situation_label(), None);
        assert!(!sink.reached_capture_context());
    }

    // Part B: Simultaneous `DeadlineExpired` AND `loader_failed == true` during
    // `establish` -> `Error::DeadlineExpired` wins AND
    // `engine.last_attempt_situation_label() == Some("timed out")`.
    {
        restore.engine.request_cancelled = None;
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(entered_rx)));
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            if let Some(rx) = rx_slot.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(2));
            }
            Ok(None)
        }));

        let sink = TraceRecorder::new();
        let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        // Short live window that expires while `establish` waits for `loader_failed`.
        let window = AuthenticationWindow::new(80);
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        req.authentication_deadline = window.capture_deadline();
        req.last_attempt_situation = None;
        let mut pending_loader = req
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        let loader_failed = pending_loader.failed_flag();
        let mut resolved_enr: Option<Enrollment> = None;
        let mut held_pair_failed = false;
        let mut join_fn = |engine: &mut Engine| {
            engine.finish_overlapped_enrollment_load(
                OVERLAP_USER,
                &mut pending_loader,
                window,
                None,
            )
        };
        let overlap_join = managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::clone(&loader_failed),
            stop_draining: Arc::default(),
            finish: &mut join_fn,
        };

        let (result, release) = req.authenticate_managed_concurrent_with(
            &mut resolved_enr,
            Some(overlap_join),
            AuthenticationPurpose::Verify,
            Some("login"),
            &mode,
            &mut held_pair_failed,
            &sink,
            |control| {
                Ok((
                    TrackedFakeSession {
                        label: "rgb",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                    TrackedFakeSession {
                        label: "ir",
                        dropped: Arc::clone(&dropped),
                        control: control.clone(),
                    },
                ))
            },
            |rgb, _, loader_aborted| {
                let _ = entered_tx.send(());
                let deadline = Instant::now() + Duration::from_secs(2);
                while !loader_aborted() || Instant::now() < window.deadline {
                    assert!(
                        Instant::now() < deadline,
                        "expected both loader_failed and window expiry"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                let err = rgb.control.check().unwrap_err();
                Err(managed_pad::map_managed_setup_error(
                    &mode,
                    &sink,
                    RuntimeDegradation::PairRateEstablishmentFailure,
                    err,
                    loader_aborted(),
                ))
            },
            serve_inline,
            |_, _, _, _, _| unreachable!(),
        );
        assert!(release.is_none());
        assert!(!held_pair_failed);
        assert!(
            matches!(result, Err(irlume_common::Error::DeadlineExpired)),
            "DeadlineExpired must win over LoaderAborted, got: {result:?}"
        );
        assert_eq!(
            req.last_attempt_situation_label(),
            Some("timed out"),
            "DeadlineExpired during overlapped startup must preserve AttemptSituation::TimedOut"
        );
        assert!(!sink.reached_capture_context());
    }
}

/// ADR-0029 B3 precedence for coincident failures. A loader failure already
/// visible when a startup failure is classified returns the loader's own
/// result even when a stream, privacy or lease fault happened at the same
/// time, with no degradation, health trip or sequential fallback. User
/// cancellation and deadline expiry take priority over that result. Control:
/// the same faults while the loader is still pending keep their own typed
/// results, degradation and fallback.
#[test]
fn coincident_camera_faults_yield_to_a_visible_loader_failure_but_not_to_cancel_or_expiry() {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();
    let rig = OverlapRig::new("coincident-fault-precedence");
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
    rig.write_encrypted_primary(&enr, &[0xE9u8; 32], Some(OVERLAP_UID));
    let restore = EngineRestore::new(&mut shared.engine);
    let _ = clear_runtime_capture_health();

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Stage {
        Arm,
        Establish,
    }
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        Failed,
        FailedThenCancelled,
        FailedThenExpired,
        StillPending,
    }
    type Fault = (&'static str, fn() -> irlume_common::Error);
    let faults: [Fault; 3] = [
        ("stream", || {
            irlume_common::Error::Hardware("paired processing stream fault".into())
        }),
        ("privacy", || {
            irlume_common::Error::PrivacyShutter("privacy shutter engaged".into())
        }),
        ("lease", || {
            irlume_common::Error::CameraUnavailable("camera lease lost".into())
        }),
    ];

    for (fault_name, fault) in faults {
        for stage in [Stage::Arm, Stage::Establish] {
            for case in [
                Case::Failed,
                Case::FailedThenCancelled,
                Case::FailedThenExpired,
                Case::StillPending,
            ] {
                let tag = format!("{fault_name}/{stage:?}/{case:?}");
                let runtime_key = format!("coincident-{fault_name}-{stage:?}-{case:?}");
                let mode = qualified_concurrent_test_mode(&runtime_key);
                let reason = match stage {
                    Stage::Arm => RuntimeDegradation::PairArmFailure,
                    Stage::Establish => RuntimeDegradation::PairRateEstablishmentFailure,
                };
                let cancelled = Arc::new(AtomicBool::new(false));
                restore.engine.request_cancelled = Some(Arc::new({
                    let cancelled = Arc::clone(&cancelled);
                    move || cancelled.load(Ordering::Acquire)
                }));
                let sink = TraceRecorder::new();
                let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));
                let window = AuthenticationWindow::new(5000);
                let mut req = restore
                    .engine
                    .prepare_authentication_camera_request()
                    .expect("prepare auth scope");
                // Expiry cases end the deadline while the fault is raised; the
                // transaction's own first check runs well before it.
                let expiry = Instant::now() + Duration::from_millis(250);
                req.authentication_deadline = if case == Case::FailedThenExpired {
                    Some(expiry)
                } else {
                    window.capture_deadline()
                };
                req.last_attempt_situation = None;

                // The loader's outcome is fixed before startup: a failure
                // already queued and published, or a load still pending whose
                // sender is held until the transaction returns.
                let loader_failed = case != Case::StillPending;
                let (loaded, receiver) = mpsc::channel();
                if loader_failed {
                    loaded
                        .send((
                            Some(Err(irlume_common::Error::Io(
                                "simulated unseal failure".into(),
                            ))),
                            Duration::from_millis(1),
                        ))
                        .expect("queue the loader failure");
                }
                let failed = Arc::new(AtomicBool::new(loader_failed));
                let mut pending_loader = PendingEnrollmentLoad {
                    receiver: Some(receiver),
                    failed: Arc::clone(&failed),
                    stop_draining: Arc::new(AtomicBool::new(loader_failed)),
                    cancel: Arc::default(),
                    diagnostics: Some(&sink),
                };
                let mut resolved_enr: Option<Enrollment> = None;
                let mut held_pair_failed = false;
                let raised = Arc::new(AtomicBool::new(false));
                let raise = || {
                    assert_eq!(
                        failed.load(Ordering::Acquire),
                        loader_failed,
                        "{tag}: the loader state is visible at classification"
                    );
                    match case {
                        Case::FailedThenCancelled => cancelled.store(true, Ordering::Release),
                        Case::FailedThenExpired => {
                            while Instant::now() < expiry {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                        Case::Failed | Case::StillPending => {}
                    }
                    raised.store(true, Ordering::Release);
                    fault()
                };
                let (result, release) = {
                    let mut join_fn = |engine: &mut Engine| {
                        engine.finish_overlapped_enrollment_load(
                            OVERLAP_USER,
                            &mut pending_loader,
                            window,
                            None,
                        )
                    };
                    let overlap_join = managed_pad::OverlappedStreamJoin {
                        loader_failed: Arc::clone(&failed),
                        stop_draining: Arc::default(),
                        finish: &mut join_fn,
                    };
                    req.authenticate_managed_concurrent_with(
                        &mut resolved_enr,
                        Some(overlap_join),
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        &mode,
                        &mut held_pair_failed,
                        &sink,
                        |control| {
                            // An arm fault is classified by the transaction
                            // itself, with its own read of the loader flag.
                            if stage == Stage::Arm {
                                return Err(raise());
                            }
                            Ok((
                                TrackedFakeSession {
                                    label: "rgb",
                                    dropped: Arc::clone(&dropped),
                                    control: control.clone(),
                                },
                                TrackedFakeSession {
                                    label: "ir",
                                    dropped: Arc::clone(&dropped),
                                    control: control.clone(),
                                },
                            ))
                        },
                        |_, _, loader_aborted| {
                            // Classified as the production establish closure
                            // does: a failed establish with the flag set aborts.
                            let error = raise();
                            Err(managed_pad::map_managed_setup_error(
                                &mode,
                                &sink,
                                RuntimeDegradation::PairRateEstablishmentFailure,
                                error,
                                loader_aborted(),
                            ))
                        },
                        serve_inline,
                        |_, _, _, _, _| panic!("{tag}: collection must never run"),
                    )
                };
                drop(loaded);
                drop(pending_loader);

                assert!(
                    raised.load(Ordering::Acquire),
                    "{tag}: the fault was raised"
                );
                assert!(release.is_none(), "{tag}: no deferred release");
                if stage == Stage::Establish {
                    assert_eq!(
                        *dropped.lock().unwrap(),
                        vec!["rgb", "ir"],
                        "{tag}: armed sessions drop inside with_managed_pad"
                    );
                }
                let fell_back = sink
                    .share_safe
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|event| matches!(event, ShareSafeEventKind::CaptureFallback { .. }));
                let degradation =
                    with_runtime_capture_health(|health| health.degradation(&runtime_key));
                if case == Case::StillPending {
                    // Control: a real camera failure keeps its typed result,
                    // records degradation and requests the sequential fallback.
                    let kept = matches!(
                        (&result, fault_name),
                        (Err(irlume_common::Error::Hardware(_)), "stream")
                            | (Err(irlume_common::Error::PrivacyShutter(_)), "privacy")
                            | (Err(irlume_common::Error::CameraUnavailable(_)), "lease")
                    );
                    assert!(kept, "{tag}: the fault keeps its own result: {result:?}");
                    assert!(held_pair_failed, "{tag}: a real fault requests fallback");
                    assert!(fell_back, "{tag}: a real fault records the fallback");
                    assert_eq!(degradation, Some(reason), "{tag}: health degradation");
                    let _ = clear_runtime_capture_health();
                    continue;
                }
                assert!(!held_pair_failed, "{tag}: no sequential fallback");
                assert!(!fell_back, "{tag}: no fallback event");
                assert_eq!(degradation, None, "{tag}: capture health untouched");
                assert!(!sink.reached_capture_context(), "{tag}: no capture context");
                match case {
                    Case::Failed => {
                        assert!(
                            matches!(
                                result,
                                Err(irlume_common::Error::Enrollment(ref text)) if text.starts_with("io:")
                            ),
                            "{tag}: the loader's own result wins: {result:?}"
                        );
                        assert_eq!(req.last_attempt_situation_label(), None, "{tag}");
                    }
                    Case::FailedThenCancelled => {
                        assert!(
                            matches!(
                                result,
                                Err(irlume_common::Error::Preempted(ref msg)) if msg == "authentication cancelled"
                            ),
                            "{tag}: user cancellation wins: {result:?}"
                        );
                        assert_eq!(req.last_attempt_situation_label(), None, "{tag}");
                    }
                    Case::FailedThenExpired => {
                        assert!(
                            matches!(result, Err(irlume_common::Error::DeadlineExpired)),
                            "{tag}: deadline expiry wins: {result:?}"
                        );
                        assert_eq!(
                            req.last_attempt_situation_label(),
                            Some("timed out"),
                            "{tag}"
                        );
                    }
                    Case::StillPending => unreachable!(),
                }
            }
        }
    }
    restore.engine.request_cancelled = None;
}

/// Post-load authorization (join, account selection and policy) runs while
/// both queues are serviced (ADR-0029 amendment 2026-12-19). A refusal ends
/// the request ahead of a coincident camera fault or exhaustion; exhaustion
/// after a successful authorization is the same terminal setup error as an
/// exhausted startup wait; a genuine fault keeps the authorized enrollment for
/// the sequential fallback. Cancellation stays first, and expiry stays ahead
/// of a fault or exhaustion.
#[test]
fn post_load_authorization_runs_inside_the_pair_service_and_classifies_its_end() {
    let _env = env_guard();
    let _health_lock = crate::runtime_capture_health_test_lock();
    let mut shared = shared();
    let rig = OverlapRig::new("post-load-service");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE3u8; 32];
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");
    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        Some(ordinary_overlap_binding()),
        &embed_space,
        &ir_space,
    );
    let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
    let restore = EngineRestore::new(&mut shared.engine);
    let _ = clear_runtime_capture_health();

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Served {
        Ready,
        Exhausted,
        Fault,
        Cancelled,
        Expired,
    }
    for refused in [false, true] {
        for served in [
            Served::Ready,
            Served::Exhausted,
            Served::Fault,
            Served::Cancelled,
            Served::Expired,
        ] {
            let tag = format!("{served:?}/refused={refused}");
            let runtime_key = format!("post-load-service-{served:?}-{refused}");
            let mode = qualified_concurrent_test_mode(&runtime_key);
            restore
                .engine
                .set_devices("/dev/standing-initial-rgb", "/dev/standing-initial-ir");
            restore.engine.ir_available = true;
            let cancelled = Arc::new(AtomicBool::new(false));
            restore.engine.request_cancelled = Some(Arc::new({
                let cancelled = Arc::clone(&cancelled);
                move || cancelled.load(Ordering::Acquire)
            }));
            restore.engine.test_enrollment_loader = Some(Arc::new({
                let enr = enr.clone();
                let bytes = bytes.clone();
                move |_, _, _| {
                    if refused {
                        return Ok(None);
                    }
                    Ok(Some(PrimarySnapshot {
                        enrollment: enr.clone(),
                        bytes: bytes.clone(),
                        key: Some(UnsealedKey::new(key.to_vec())),
                    }))
                }
            }));
            let sink = TraceRecorder::new();
            let window = AuthenticationWindow::new(5000);
            let expiry = Instant::now() + Duration::from_millis(250);
            let in_service = AtomicBool::new(false);
            let authorized_in_service = AtomicBool::new(false);
            let collect_ran = AtomicBool::new(false);
            let dropped = Arc::new(Mutex::new(Vec::<&'static str>::new()));
            let (result, release, resolved, held_pair_failed, loader_pending, situation) = {
                let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
                let mut req = restore
                    .engine
                    .prepare_authentication_camera_request()
                    .expect("prepare auth scope");
                let candidate = req
                    .camera_selection
                    .as_ref()
                    .and_then(request_preparation::PreparedSelection::single_ordinary_candidate)
                    .expect("single ordinary candidate");
                let mut guarded = req
                    .bind_speculative_ordinary_candidate(candidate.clone())
                    .expect("speculative bind");
                guarded.authentication_deadline = if served == Served::Expired {
                    Some(expiry)
                } else {
                    window.capture_deadline()
                };
                guarded.last_attempt_situation = None;
                let mut pending_loader = guarded
                    .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
                    .expect("spawn loader");
                // The load has finished and released the startup wait.
                let started = Instant::now();
                while !pending_loader.stop_draining.load(Ordering::Acquire) {
                    assert!(started.elapsed() < Duration::from_secs(5), "{tag}: loader");
                    std::thread::sleep(Duration::from_millis(1));
                }
                let loader_failed = pending_loader.failed_flag();
                let mut resolved_enr: Option<Enrollment> = None;
                let mut held_pair_failed = false;
                let (result, release) = {
                    let mut join_fn = |engine: &mut Engine| {
                        assert!(
                            in_service.load(Ordering::Acquire),
                            "{tag}: authorization runs while both queues are serviced"
                        );
                        authorized_in_service.store(true, Ordering::Release);
                        engine.finish_overlapped_enrollment_load(
                            OVERLAP_USER,
                            &mut pending_loader,
                            window,
                            Some(&candidate),
                        )
                    };
                    let overlap_join = managed_pad::OverlappedStreamJoin {
                        loader_failed,
                        stop_draining: Arc::default(),
                        finish: &mut join_fn,
                    };
                    guarded.authenticate_managed_concurrent_with(
                        &mut resolved_enr,
                        Some(overlap_join),
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        &mode,
                        &mut held_pair_failed,
                        &sink,
                        |control| {
                            Ok((
                                TrackedFakeSession {
                                    label: "rgb",
                                    dropped: Arc::clone(&dropped),
                                    control: control.clone(),
                                },
                                TrackedFakeSession {
                                    label: "ir",
                                    dropped: Arc::clone(&dropped),
                                    control: control.clone(),
                                },
                            ))
                        },
                        |_, _, _| Ok(()),
                        |_, _, authorize| {
                            in_service.store(true, Ordering::Release);
                            authorize();
                            in_service.store(false, Ordering::Release);
                            match served {
                                Served::Ready => Ok(irlume_camera::StartupWait::Ready),
                                Served::Exhausted => Ok(irlume_camera::StartupWait::Exhausted),
                                Served::Fault => Err(irlume_common::Error::Hardware(
                                    "paired service stream fault".into(),
                                )),
                                Served::Cancelled => {
                                    cancelled.store(true, Ordering::Release);
                                    Err(irlume_common::Error::Preempted(
                                        "authentication cancelled".into(),
                                    ))
                                }
                                Served::Expired => {
                                    while Instant::now() < expiry {
                                        std::thread::sleep(Duration::from_millis(5));
                                    }
                                    Err(irlume_common::Error::DeadlineExpired)
                                }
                            }
                        },
                        |_, _, _, _, _| {
                            collect_ran.store(true, Ordering::Release);
                            Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                                OutcomeKind::NoFace,
                                "synthetic collect ran after the service",
                            )))
                        },
                    )
                };
                let situation = guarded.last_attempt_situation;
                (
                    result,
                    release.is_some(),
                    resolved_enr.is_some(),
                    held_pair_failed,
                    pending_loader.is_pending(),
                    situation,
                )
            };
            assert!(
                authorized_in_service.load(Ordering::Acquire),
                "{tag}: authorization ran"
            );
            assert!(!loader_pending, "{tag}: the finished load is consumed once");
            let fell_back = sink
                .share_safe
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, ShareSafeEventKind::CaptureFallback { .. }));
            let degradation =
                with_runtime_capture_health(|health| health.degradation(&runtime_key));
            let collected = collect_ran.load(Ordering::Acquire);
            let committed = restore.engine.rgb_device() == OVERLAP_RGB;
            match (served, refused) {
                (Served::Ready, false) => {
                    let outcome = result.expect("collection outcome");
                    assert_eq!(outcome.kind, OutcomeKind::NoFace, "{tag}");
                    assert!(collected && resolved && release, "{tag}");
                    assert!(sink.capture_schedule_count() >= 2, "{tag}: schedule");
                    assert!(committed, "{tag}: the authorized candidate is kept");
                }
                (Served::Fault, false) => {
                    assert!(
                        matches!(result, Err(irlume_common::Error::Hardware(_))),
                        "{tag}: {result:?}"
                    );
                    assert!(held_pair_failed, "{tag}: a genuine fault requests fallback");
                    assert!(resolved, "{tag}: the fallback reuses the enrollment");
                    assert!(fell_back, "{tag}: fallback recorded");
                    assert_eq!(
                        degradation,
                        Some(RuntimeDegradation::PairRateEstablishmentFailure),
                        "{tag}"
                    );
                    assert_eq!(
                        sink.capture_schedule_count(),
                        1,
                        "{tag}: the fallback's capture context once, no attempt schedule"
                    );
                    assert!(!collected, "{tag}: no collection");
                    let _ = clear_runtime_capture_health();
                }
                (Served::Exhausted, false) => {
                    assert!(
                        matches!(result, Err(irlume_common::Error::EnrollmentWaitExhausted)),
                        "{tag}: {result:?}"
                    );
                    assert!(!resolved && !collected && !release, "{tag}");
                    assert_eq!(
                        sink.capture_schedule_count() + sink.support_context_count(),
                        0,
                        "{tag}: no schedule or context"
                    );
                }
                (Served::Cancelled, _) => {
                    assert!(
                        matches!(result, Err(irlume_common::Error::Preempted(_))),
                        "{tag}: cancellation wins: {result:?}"
                    );
                    assert!(!resolved && !collected, "{tag}");
                }
                (Served::Expired, false) => {
                    assert!(
                        matches!(result, Err(irlume_common::Error::DeadlineExpired)),
                        "{tag}: expiry wins over the fault: {result:?}"
                    );
                    assert_eq!(situation, Some(AttemptSituation::TimedOut), "{tag}");
                    assert!(!resolved && !collected, "{tag}");
                }
                (_, true) => {
                    let outcome = result.expect("the refusal wins");
                    assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable, "{tag}");
                    assert_eq!(
                        outcome.reason,
                        format!("'{OVERLAP_USER}' is not enrolled"),
                        "{tag}"
                    );
                    assert!(!resolved && !collected && !release, "{tag}");
                    assert!(!committed, "{tag}: the speculative bind reverts");
                }
            }
            if !refused {
                // Authorization succeeded before the service ended, so the
                // authorized candidate is committed, as on the serial path.
                assert!(committed, "{tag}: the authorized candidate is kept");
            }
            if served != Served::Fault || refused {
                assert!(!held_pair_failed, "{tag}: no sequential fallback");
                assert!(!fell_back, "{tag}: no fallback event");
                assert_eq!(degradation, None, "{tag}: capture health untouched");
            }
            if served != Served::Ready || refused {
                assert_eq!(
                    *dropped.lock().unwrap(),
                    vec!["rgb", "ir"],
                    "{tag}: sessions drop inside with_managed_pair"
                );
            }
        }
    }
    restore.engine.request_cancelled = None;
    restore.engine.test_enrollment_loader = None;
}

#[test]
fn single_candidate_eligibility_and_nested_scope_state_restoration_edge_cases() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("eligibility-and-nested-restore");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xE9u8; 32];

    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");

    // 1. IRLUME_CAMERA_REQUIRE_FIXED=1 with forbid_external_cameras=0 on a
    //    single external candidate stays strictly serial (zero camera lease/open).
    {
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        let ext_cam = Guard::install(&[Camera {
            topology: "/devices/overlap/ext-req-fixed".into(),
            identity: OVERLAP_ID.into(),
            fixed: false,
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![6],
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
        .expect("install external camera");
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        enr.require_eyes_open = true;
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let counts = ext_cam.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(
                counts(),
                (0, 0),
                "IRLUME_CAMERA_REQUIRE_FIXED=1 must keep external single candidate serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("serial deny");
        assert!(!outcome.granted);
        assert!(ext_cam.calls().is_empty());
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
    }

    // 2. Single external candidate with forbid_external_cameras=0 + LidState::Closed
    //    OVERLAPS cleanly (docked laptop with external camera only).
    {
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        let ext_cam = Guard::install(&[Camera {
            topology: "/devices/overlap/ext-closed-lid".into(),
            identity: OVERLAP_ID.into(),
            fixed: false,
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![7],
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
        .expect("install external camera");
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
        let observed_overlap = Arc::new(AtomicBool::new(false));
        let sink = TraceRecorder::with_on_camera_open({
            let flag = Arc::clone(&camera_open_seen);
            move || flag.store(true, Ordering::Release)
        });
        let counts = ext_cam.lease_counts_observer();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let flag = Arc::clone(&camera_open_seen);
            let observed = Arc::clone(&observed_overlap);
            move |_, _, _| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !flag.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "allowed external single candidate under LidState::Closed must overlap"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert!(counts().0 > 0);
                observed.store(true, Ordering::Release);
                Ok(Some(PrimarySnapshot {
                    enrollment: enr.clone(),
                    bytes: bytes.clone(),
                    key: Some(UnsealedKey::new(key.to_vec())),
                }))
            }
        }));
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let outcome = scoped
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("external closed-lid overlap post-join deny");
        assert!(!outcome.granted);
        assert!(outcome.reason.contains("require-eyes-open"));
        assert!(observed_overlap.load(Ordering::Acquire));
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CameraOpen, TraceStage::EnrollmentLoad]
        );
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
    }

    // Reinstall built-in single ordinary camera for subcases 3 & 4.
    let _builtin = Guard::install(&[Camera {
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
    .expect("reinstall built-in camera");

    // 3. Legacy unbound enrollment (`camera_binding: None`) when standing == sole
    //    candidate PROCEEDS through `finish_overlapped_enrollment_load` cleanly.
    {
        let legacy_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        let legacy_bytes = rig.write_encrypted_primary(&legacy_enr, &key, Some(OVERLAP_UID));
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.set_devices(OVERLAP_RGB, OVERLAP_IR);
        restore.engine.ir_available = true;
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: legacy_enr.clone(),
                bytes: legacy_bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));

        let sink = TraceRecorder::new();
        let window = AuthenticationWindow::new(5000);
        let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
        let mut req = restore
            .engine
            .prepare_authentication_camera_request()
            .expect("prepare auth scope");
        let candidate = req
            .camera_selection
            .as_ref()
            .and_then(request_preparation::PreparedSelection::single_ordinary_candidate)
            .expect("single ordinary candidate");
        let mut guarded = req
            .bind_speculative_ordinary_candidate(candidate.clone())
            .expect("speculative bind");
        guarded.authentication_deadline = window.capture_deadline();
        let mut loader = guarded
            .spawn_request_enrollment_load(OVERLAP_USER, window, false, Some(&sink))
            .expect("spawn loader");
        let resolved = guarded
            .finish_overlapped_enrollment_load(OVERLAP_USER, &mut loader, window, Some(&candidate))
            .expect("legacy unbound enrollment matching standing camera must proceed");
        assert_eq!(resolved.user, OVERLAP_USER);
        assert!(resolved.camera_binding.is_none());
    }

    // 4. Inside a nested `CameraRequestScope`, when `finish_overlapped_enrollment_load`
    //    runs `select_account_classified_with_lid` (populating `primary_attempt`
    //    in case A and `secondary_attempt` in case B) and then `check_request_active`
    //    cancels before `commit_speculative_ordinary_candidate`, dropping the
    //    uncommitted `SpeculativeCandidateGuard` restores `primary_attempt`,
    //    `secondary_attempt`, and standing camera state to zero leaked state.
    {
        for scope_case in ["primary", "secondary"] {
            let mut enr = sample_overlap_enrollment(
                OVERLAP_USER,
                Some(OVERLAP_UID),
                Some(ordinary_overlap_binding()),
                &embed_space,
                &ir_space,
            );
            if scope_case == "secondary" {
                enr.camera_binding = Some(CameraBinding::Ordinary {
                    rgb: Some("9999:9999:other-camera".into()),
                    ir: Some("9999:9999:other-camera".into()),
                });
            }
            let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
            let secondary_path = secondary_store_path(OVERLAP_USER);
            if scope_case == "secondary" {
                let secondary_store = SecondaryStore {
                    format_version: SECONDARY_STORE_VERSION,
                    owner: OVERLAP_USER.into(),
                    generation: 1,
                    primary_snapshot_sha256: irlume_common::sha256_hex(&bytes),
                    groups: vec![SecondaryGroup {
                        id: CameraGroupId::new("cam-nested".into()).unwrap(),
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
                    last_consumed_authorization_id: None,
                };
                save_secondary_resolved(&secondary_path, &secondary_store, |_| {
                    Ok(Some(UnsealedKey::new(key.to_vec())))
                })
                .expect("save encrypted secondary");
            } else {
                let _ = std::fs::remove_file(&secondary_path);
            }

            let cancel_checks = Arc::new(AtomicUsize::new(0));
            let restore = EngineRestore::new(&mut shared.engine);
            restore
                .engine
                .set_devices("/dev/nested-standing-rgb", "/dev/nested-standing-ir");
            restore.engine.ir_available = true;
            // Allow `join_request_enrollment_load`'s two active checks (before
            // and after its first receive, which finds the queued result), then
            // cancel on the third check right after
            // `select_account_classified_with_lid` populates `primary_attempt` /
            // `secondary_attempt`.
            restore.engine.request_cancelled = Some(Arc::new({
                let cancel_checks = Arc::clone(&cancel_checks);
                move || cancel_checks.fetch_add(1, Ordering::SeqCst) >= 2
            }));

            // Outer `CameraRequestScope` stays alive across the nested refusal so
            // only `SpeculativeCandidateGuard::drop` restores `primary_attempt` /
            // `secondary_attempt` and standing camera state.
            let sink = TraceRecorder::new();
            let window = AuthenticationWindow::new(5000);
            let _request_key = RequestKeyGuard(Arc::clone(&restore.engine.request_key));
            let mut outer = restore
                .engine
                .prepare_authentication_camera_request()
                .expect("outer scope");
            assert!(outer.primary_attempt.is_none());
            assert!(outer.secondary_attempt.is_none());
            let candidate = outer
                .camera_selection
                .as_ref()
                .and_then(request_preparation::PreparedSelection::single_ordinary_candidate)
                .expect("sole candidate");
            {
                let mut guarded = outer
                    .bind_speculative_ordinary_candidate(candidate.clone())
                    .expect("speculative bind inside outer scope");
                guarded.authentication_deadline = window.capture_deadline();
                // A finished load whose result is already queued, so the join's
                // first receive returns it and no worker scheduling can add a
                // receive slice that moves the cancellation into the join.
                let (loaded, receiver) = mpsc::channel();
                loaded
                    .send((
                        Some(Ok(Some(PrimarySnapshot {
                            enrollment: enr.clone(),
                            bytes: bytes.clone(),
                            key: Some(UnsealedKey::new(key.to_vec())),
                        }))),
                        Duration::from_millis(1),
                    ))
                    .expect("queue the loader result");
                drop(loaded);
                let mut loader = PendingEnrollmentLoad {
                    receiver: Some(receiver),
                    failed: Arc::new(AtomicBool::new(false)),
                    stop_draining: Arc::new(AtomicBool::new(true)),
                    cancel: Arc::default(),
                    diagnostics: Some(&sink),
                };
                cancel_checks.store(0, Ordering::SeqCst);
                let stop = guarded
                    .finish_overlapped_enrollment_load(
                        OVERLAP_USER,
                        &mut loader,
                        window,
                        Some(&candidate),
                    )
                    .expect_err("post-selection cancel must stop before commit");
                assert!(
                    matches!(stop, Err(irlume_common::Error::Preempted(_))),
                    "case {scope_case}: expected Preempted after selection, got {stop:?}"
                );
                assert_eq!(
                    cancel_checks.load(Ordering::SeqCst),
                    3,
                    "case {scope_case}: the cancellation must be the post-selection check"
                );
                if scope_case == "primary" {
                    assert!(
                        guarded.primary_attempt.is_some(),
                        "primary_attempt must have been populated before post-selection cancel"
                    );
                } else {
                    assert!(
                        guarded.secondary_attempt.is_some(),
                        "secondary_attempt must have been populated before post-selection cancel"
                    );
                }
                // Drop `guarded` uncommitted on refusal.
            }
            assert!(
                outer.primary_attempt.is_none(),
                "case {scope_case}: SpeculativeCandidateGuard::drop must restore primary_attempt inside nested scope"
            );
            assert!(
                outer.secondary_attempt.is_none(),
                "case {scope_case}: SpeculativeCandidateGuard::drop must restore secondary_attempt inside nested scope"
            );
            assert_eq!(outer.rgb_device(), "/dev/nested-standing-rgb");
            assert_eq!(outer.ir_device(), "/dev/nested-standing-ir");
            assert!(outer.ir_available());
            let _ = std::fs::remove_file(&secondary_path);
        }
    }
}

#[test]
fn overlap_source_shape_preserves_reverse_drop_order_and_pre_capture_join() {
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
    let mode_select = body
        .find("capture_mode_selection_with_diagnostics(")
        .expect("capture_mode_selection_with_diagnostics present");

    assert!(
        pending_decl < camera_op && camera_op < open_cams && open_cams < mode_select,
        "pending_loader must be declared before camera_operation and camera handles for reverse drop order"
    );
    assert!(
        body.contains("pending_loader.as_mut()"),
        "join must borrow pending_loader in place so drop order never moves past camera handles"
    );
    assert!(
        !body.contains("pending_loader.take()"),
        "moving pending_loader into an inner scope after camera handles breaks reverse drop order"
    );
    // Single-candidate speculative binding must precede admission.
    let spec_bind = body
        .find("self.bind_speculative_ordinary_candidate(")
        .expect("single-candidate speculative bind exists");
    let admission_pos = body
        .find("admission(self, request_window)?;")
        .expect("admission exists");
    assert!(
        spec_bind < admission_pos,
        "single-candidate speculative bind must run before admission"
    );
    // Deferred capture context on overlapped stream startup must stay guarded
    // by `if !can_overlap_stream`.
    let not_overlap_guard = body
        .find("if !can_overlap_stream {")
        .expect("non-overlapped guard exists");
    let emit_ctx_in_body = body[not_overlap_guard..]
        .find("emit_capture_context(&capture_mode, self.ir_available, diagnostics);")
        .expect("emit_capture_context sits inside !can_overlap_stream guard");
    let pair_open_fallback = body[not_overlap_guard..]
        .find("if !pair_opened && self.ir_available {")
        .expect("PairOpenFailure guard follows");
    assert!(
        emit_ctx_in_body < pair_open_fallback,
        "emit_capture_context must remain gated inside !can_overlap_stream"
    );

    // Verify all mandatory post-join gates live in finish_overlapped_enrollment_load
    // without pinning lint attributes on the following function signature.
    let helper_start = body
        .find("    fn finish_overlapped_enrollment_load(")
        .expect("finish_overlapped_enrollment_load exists");
    let helper_end = body[helper_start..]
        .find("\n    fn authenticate_prepared_body(")
        .map(|offset| helper_start + offset)
        .expect("authenticate_prepared_body follows finish_overlapped_enrollment_load");
    let post_join = &body[helper_start..helper_end];
    for gate in [
        "self.join_request_enrollment_load(",
        "self.validate_camera_request()",
        "self.request_key().adopt(",
        "account_selection::select_account_classified_with_lid(",
        "legacy_eye_policy(",
        "self.resolve_attempt_snapshot(",
        "self.pre_open_account_refusal()",
        "self.check_request_active()",
        "self.commit_speculative_ordinary_candidate()",
    ] {
        assert!(
            post_join.contains(gate),
            "finish_overlapped_enrollment_load missing mandatory gate `{gate}`"
        );
    }

    // Verify managed_pad.rs intercepts loader_aborted before concurrent_setup_error,
    // joins overlap_join + emits deferred capture context/schedule strictly before
    // collect_pair, and returns LoaderAborted/PostJoinStop before finish_pair_authentication.
    let managed = include_str!("../managed_pad.rs");
    let map_fn = managed
        .split("pub(super) fn map_managed_setup_error(")
        .nth(1)
        .expect("map_managed_setup_error exists")
        .split("\n/// One startup/rate boundary")
        .next()
        .expect("map_managed_setup_error end");
    assert!(
        map_fn.find("if loader_aborted").unwrap() < map_fn.find("concurrent_setup_error(").unwrap(),
        "loader_aborted must intercept strictly before concurrent_setup_error"
    );

    let tx_start = managed
        .find("    pub(super) fn managed_concurrent_pair_transaction<")
        .expect("managed_concurrent_pair_transaction exists");
    let tx_end = managed[tx_start..]
        .find("\n    #[cfg(test)]")
        .map(|offset| tx_start + offset)
        .expect("test helper follows managed_concurrent_pair_transaction");
    let tx = &managed[tx_start..tx_end];
    let join_take = tx
        .find("if let Some(join) = overlap_join.take()")
        .expect("post-establish overlap_join.take() exists");
    let emit_ctx = tx
        .find("emit_capture_context(mode, self.ir_available, diagnostics);")
        .expect("deferred emit_capture_context exists in managed_concurrent_pair_transaction");
    let emit_sched = tx
        .find("emit_attempt_schedule(mode, self.ir_available, diagnostics);")
        .expect("deferred emit_attempt_schedule exists in managed_concurrent_pair_transaction");
    let collect_call = tx
        .find("collect_pair(self, rgb, ir, enrollment, &mut windows)")
        .expect("collect_pair follows post-establish join");
    let loader_abort_arm = tx
        .find("Err(ManagedPairError::LoaderAborted)")
        .expect("LoaderAborted arm exists");
    let post_join_stop_arm = tx
        .find("Err(ManagedPairError::PostJoinStop(stop))")
        .expect("PostJoinStop arm exists");
    let finish_pair = tx
        .find("self.finish_pair_authentication(")
        .expect("finish_pair_authentication exists");
    assert!(
        join_take < emit_ctx && emit_ctx < emit_sched && emit_sched < collect_call,
        "post-establish enrollment join -> deferred emit_capture_context -> emit_attempt_schedule -> collect_pair order violated"
    );
    assert!(
        loader_abort_arm < finish_pair && post_join_stop_arm < finish_pair,
        "LoaderAborted and PostJoinStop must return strictly before finish_pair_authentication"
    );

    // Verify grouped_auth.rs joins overlap_join strictly before emitting
    // CaptureContext/AttemptSchedule and strictly before collect_batch.
    let grouped = include_str!("../grouped_auth.rs");
    let grouped_start = grouped
        .find("    pub(super) fn grouped_rgb_only_capture_samples_with<")
        .expect("grouped_rgb_only_capture_samples_with exists");
    let grouped_end = grouped[grouped_start..]
        .find("\n    pub(super) fn authenticate_grouped_rgb_only_once(")
        .map(|offset| grouped_start + offset)
        .expect("authenticate_grouped_rgb_only_once follows grouped_rgb_only_capture_samples_with");
    let gcap = &grouped[grouped_start..grouped_end];
    let g_join = gcap
        .find("authorized = Some((join.finish)(self));")
        .expect("post-warmup join.finish exists in grouped_rgb_only_capture_samples_with");
    let g_ctx = gcap
        .find("emit_capture_context(mode, self.ir_available, diagnostics);")
        .expect("deferred emit_capture_context exists in grouped_rgb_only_capture_samples_with");
    let g_sched = gcap[g_join..]
        .find("emit_attempt_schedule(mode, self.ir_available, diagnostics);")
        .map(|offset| g_join + offset)
        .expect(
            "deferred emit_attempt_schedule follows join in grouped_rgb_only_capture_samples_with",
        );
    let g_collect = gcap[g_join..]
        .find("collect_batch(self, session, &control)")
        .map(|offset| g_join + offset)
        .expect("collect_batch follows join in grouped_rgb_only_capture_samples_with");
    assert!(
        g_join < g_ctx && g_ctx < g_sched && g_sched < g_collect,
        "grouped RGB-only post-warmup join -> emit_capture_context -> emit_attempt_schedule -> collect_batch order violated"
    );
}

#[test]
fn overlap_standing_automatic_rgb_only_respects_lid_env_and_classified_refusals() {
    let _env = env_guard();
    let mut shared = shared();
    let rig = OverlapRig::new("standing-auto-rgb-only");
    let _account = irlume_core::account::remember(OVERLAP_USER, OVERLAP_UID);
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let key = [0xD1u8; 32];

    // Automatic selection (no IRLUME_RGB_DEVICE / IRLUME_IR_DEVICE override)
    // with an RGB-only camera (0 ordinary pairs, 0 split pairs, Current).
    std::env::remove_var("IRLUME_RGB_DEVICE");
    std::env::remove_var("IRLUME_IR_DEVICE");
    let rgb_only_guard = Guard::install(&[Camera {
        topology: "/devices/overlap/rgb-only".into(),
        identity: OVERLAP_ID.into(),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: SplitDomain::Usb2,
        ports: vec![3],
        endpoints: vec![Endpoint {
            path: OVERLAP_RGB.into(),
            formats: vec![*b"YUYV"],
        }],
    }])
    .expect("install RGB-only synthetic camera");

    // 1. Automatic standing built-in RGB-only overlaps CameraOpen with
    //    EnrollmentLoad, never opens IR, and enforces legacy_eye_policy refusal.
    {
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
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
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new({
            let flag = Arc::clone(&camera_open_seen);
            move |_, _, _| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !flag.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "automatic standing RGB-only must overlap CameraOpen with EnrollmentLoad"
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
            .expect("automatic standing RGB-only post-join deny");
        assert!(!outcome.granted);
        assert!(outcome.reason.contains("require-eyes-open"));
        let calls = rgb_only_guard.calls();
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

    // 2. Complete bound dual-camera enrollment and Split primary binding when
    //    only built-in RGB-only is present both refuse post-join via
    //    select_account_classified_with_lid.
    {
        let bound_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&bound_enr, &key, Some(OVERLAP_UID));
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: bound_enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("missing bound dual camera refuses post-join");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
    }
    {
        let split_binding = CameraBinding::Split(
            irlume_common::split_key::SplitPairKey::parse_canonical(
                "split1;1234:0001:rgb|0000:00:14.0|usb2|8;1234:0002:ir|0000:00:14.0|usb2|5",
            )
            .unwrap(),
        );
        let split_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(split_binding),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&split_enr, &key, Some(OVERLAP_UID));
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            Ok(Some(PrimarySnapshot {
                enrollment: split_enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("split primary refuses post-join");
        assert!(!outcome.granted);
        assert_eq!(outcome.kind, crate::OutcomeKind::OtherDeny);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert_eq!(
            outcome.reason,
            irlume_camera::lease::CameraLeaseError::SplitActivationDisabled.to_string()
        );
    }

    // 3. IRLUME_OVERLAP_TPM_UNSEAL=0 keeps automatic standing RGB-only strictly
    //    serial (zero OpenRgb when post-load policy denies).
    {
        std::env::set_var("IRLUME_OVERLAP_TPM_UNSEAL", "0");
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        enr.require_eyes_open = true;
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let counts = rgb_only_guard.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "IRLUME_OVERLAP_TPM_UNSEAL=0 must keep automatic RGB-only strictly serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("serial deny with rollback valve");
        assert!(!outcome.granted);
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
        std::env::remove_var("IRLUME_OVERLAP_TPM_UNSEAL");
    }

    // 4. Built-in standing RGB-only under LidState::Closed stays strictly
    //    serial (zero camera lease/open, preserves closed-lid refusal).
    {
        let enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let counts = rgb_only_guard.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "closed lid on built-in standing RGB-only must stay strictly serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
        }));
        let mut scoped = restore.engine.with_lid_state(LidState::Closed);
        let outcome = scoped
            .authenticate_for_in_window_with_policy(
                OVERLAP_USER,
                Some("login"),
                AuthenticationPurpose::Verify,
                AuthenticationWindow::new(5000),
                FaceSensorPolicy::Dual,
                &sink,
            )
            .expect("closed-lid standing RGB-only deny");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::LidClosed));
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
    }

    // 5. External standing RGB-only stays strictly serial when external cameras
    //    are forbidden (IRLUME_FORBID_EXTERNAL_CAMERAS=1 or IRLUME_CAMERA_REQUIRE_FIXED=1).
    for require_fixed in [false, true] {
        if require_fixed {
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
            std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        } else {
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "1");
            std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        }
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        enr.require_eyes_open = true;
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let counts = rgb_only_guard.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(false);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "forbidden external RGB-only (require_fixed={require_fixed}) must stay strictly serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("external forbidden serial deny");
        assert!(!outcome.granted);
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
    }

    // 6. Zero cameras connected (unplugged host) stays strictly serial so
    //    classified refusals (NotEnrolledOnThisCamera / closed_split /
    //    require-eyes-open) win over CameraUnavailable.
    {
        let empty_guard = Guard::install(&[]).expect("install empty camera inventory");
        let bound_enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            Some(ordinary_overlap_binding()),
            &embed_space,
            &ir_space,
        );
        let bytes = rig.write_encrypted_primary(&bound_enr, &key, Some(OVERLAP_UID));
        let counts = empty_guard.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "0-camera inventory must stay strictly serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: bound_enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect(
                "unplugged bound dual camera must return classified Outcome, not CameraUnavailable",
            );
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
    }

    // 7. Unclassified camera present stays strictly serial (ADR-0029
    //    unclassified window).
    {
        let unclass_guard = Guard::install_unclassified(&[Camera {
            topology: "/devices/overlap/unclassified".into(),
            identity: OVERLAP_ID.into(),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![4],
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
        .expect("install unclassified camera inventory");
        let mut enr = sample_overlap_enrollment(
            OVERLAP_USER,
            Some(OVERLAP_UID),
            None,
            &embed_space,
            &ir_space,
        );
        enr.require_eyes_open = true;
        let bytes = rig.write_encrypted_primary(&enr, &key, Some(OVERLAP_UID));
        let counts = unclass_guard.lease_counts_observer();
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.standing_built_in_override = Some(true);
        restore.engine.test_enrollment_loader = Some(Arc::new(move |_, _, _| {
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                counts(),
                (0, 0),
                "unclassified camera inventory must stay strictly serial"
            );
            Ok(Some(PrimarySnapshot {
                enrollment: enr.clone(),
                bytes: bytes.clone(),
                key: Some(UnsealedKey::new(key.to_vec())),
            }))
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
            .expect("unclassified serial deny");
        assert!(!outcome.granted);
        assert_eq!(sink.stages_in_order(), vec![TraceStage::EnrollmentLoad]);
    }
}

#[test]
fn grouped_rgb_only_capture_with_overlaps_warmup_and_blocks_capture_on_abort_refusal_or_exhaustion()
{
    let _env = env_guard();
    let mut shared = shared();
    let _rig = OverlapRig::new("grouped-rgb-overlap-tx");
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        None,
        &embed_space,
        &ir_space,
    );
    let mode = crate::unavailable_capture_mode_selection();
    let deadline = Instant::now() + Duration::from_secs(5);

    struct DropTrack(Arc<AtomicBool>);
    impl Drop for DropTrack {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    // 1. Happy path + attempt-2 grace retry reuse (ADR-0025 single unseal):
    //    attempt 1 runs warm_up -> serve + join -> deferred CaptureContext &
    //    AttemptSchedule -> collect_batch; attempt 2 reuses resolved_enr with
    //    overlap_join = None and normal capture control.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let mut resolved_enr = None;
        let loader_failed = Arc::new(AtomicBool::new(false));
        let stop_draining = Arc::new(AtomicBool::new(true));
        let events = std::cell::RefCell::new(Vec::<&'static str>::new());
        let enr_for_join = enr.clone();
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                Ok(enr_for_join.clone())
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::clone(&loader_failed),
            stop_draining,
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| {
                events.borrow_mut().push("open");
                Ok(())
            },
            |_, _, _| {
                events.borrow_mut().push("warm_up");
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _, authorize| {
                events.borrow_mut().push("serve_before_auth");
                authorize();
                events.borrow_mut().push("serve_after_auth");
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _| {
                events.borrow_mut().push("collect");
                Ok(Vec::new())
            },
        );
        assert!(result.is_ok(), "authorized RGB-only overlap must succeed");
        assert!(resolved_enr.is_some());
        assert_eq!(
            *events.borrow(),
            vec![
                "open",
                "warm_up",
                "serve_before_auth",
                "serve_after_auth",
                "collect"
            ]
        );
        assert_eq!(sink.capture_schedule_count(), 2);
        assert!(sink.share_safe.lock().unwrap().iter().any(|event| matches!(
            event,
            ShareSafeEventKind::QualificationChanged {
                state: irlume_common::diagnostics::QualificationState::NoIrPair,
                reason: None,
            }
        )));
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::SequentialRgbSample]
        );

        // Attempt 2: flip stale attempt-1 loader_failed flag; non-overlapped
        // retry ignores it, reuses resolved_enr without unsealing, and emits
        // AttemptSchedule once more.
        loader_failed.store(true, Ordering::Release);
        let retry = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            None,
            &mode,
            deadline,
            &sink,
            |control| {
                control.check()?;
                Ok(())
            },
            |_, _, _| panic!("attempt 2 must not run overlapped warm_up"),
            |_, _, _| panic!("attempt 2 must not run overlapped serve"),
            |_, control| {
                control.check()?;
                Ok(Vec::new())
            },
        );
        assert!(retry.is_ok(), "attempt 2 must reuse resolved_enr cleanly");
        assert_eq!(sink.capture_schedule_count(), 3);
        assert_eq!(
            sink.stages_in_order(),
            vec![
                TraceStage::SequentialRgbSample,
                TraceStage::SequentialRgbSample
            ]
        );
    }

    // 2. Post-warmup authorization refusal drops session before returning,
    //    never runs collect_batch, and emits zero capture telemetry.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicBool::new(false));
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                Err(Ok(Outcome::deny_because(
                    OutcomeKind::SetupUnavailable,
                    OutcomeCause::NotEnrolledOnThisCamera,
                    "post-warmup refusal",
                )))
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(true)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| Ok(irlume_camera::StartupWait::Ready),
            |_, _, authorize| {
                authorize();
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _| {
                collected.store(true, Ordering::Release);
                Ok(Vec::new())
            },
        );
        let Err(stop) = result else {
            panic!("refusal must stop before capture");
        };
        let outcome = stop.expect("refusal outcome");
        assert!(!outcome.granted);
        assert_eq!(outcome.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert!(
            dropped.load(Ordering::Acquire),
            "RGB session must drop on refusal"
        );
        assert!(
            !collected.load(Ordering::Acquire),
            "zero biometric samples on refusal"
        );
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);
        assert!(sink.share_safe.lock().unwrap().is_empty());
        assert!(sink.stages_in_order().is_empty());
    }

    // 3. Loader failure during warm-up drops session BEFORE join.finish,
    //    never runs collect_batch, and returns the loader's exact stop.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_before_join = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicBool::new(false));
        let loader_failed = Arc::new(AtomicBool::new(false));
        let flag_for_warm = Arc::clone(&loader_failed);
        let dropped_check = Arc::clone(&dropped);
        let recorded_drop = Arc::clone(&dropped_before_join);
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                recorded_drop.store(dropped_check.load(Ordering::Acquire), Ordering::Release);
                Err(Err(irlume_common::Error::Enrollment(
                    "tpm unseal failed".into(),
                )))
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed,
            stop_draining: Arc::new(AtomicBool::new(false)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| {
                flag_for_warm.store(true, Ordering::Release);
                Err(irlume_common::Error::Preempted("loader aborted".into()))
            },
            |_, _, _| panic!("serve_session must not run after warm-up abort"),
            |_, _| {
                collected.store(true, Ordering::Release);
                Ok(Vec::new())
            },
        );
        let Err(stop) = result else {
            panic!("loader abort must end request");
        };
        assert!(matches!(stop, Err(irlume_common::Error::Enrollment(_))));
        assert!(
            dropped_before_join.load(Ordering::Acquire),
            "RGB session must drop BEFORE joining aborted loader"
        );
        assert!(!collected.load(Ordering::Acquire));
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);
        assert!(sink.share_safe.lock().unwrap().is_empty());
        assert!(sink.stages_in_order().is_empty());
    }

    // 4. StartupWait::Exhausted during warm-up wait drops session, never joins
    //    while camera is held, never collects, and returns EnrollmentWaitExhausted.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicBool::new(false));
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                panic!("exhausted warm-up wait must not join loader while cameras are held");
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(false)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| Ok(irlume_camera::StartupWait::Exhausted),
            |_, _, _| panic!("serve_session must not run after exhausted warm-up wait"),
            |_, _| {
                collected.store(true, Ordering::Release);
                Ok(Vec::new())
            },
        );
        let Err(stop) = result else {
            panic!("exhausted warm-up wait must stop");
        };
        assert!(matches!(
            stop,
            Err(irlume_common::Error::EnrollmentWaitExhausted)
        ));
        assert!(dropped.load(Ordering::Acquire));
        assert!(!collected.load(Ordering::Acquire));
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);
        assert!(sink.share_safe.lock().unwrap().is_empty());
        assert!(sink.stages_in_order().is_empty());
    }

    // 5. StartupWait::Exhausted during post-load service drops session, never
    //    collects, leaves resolved_enr None, and returns EnrollmentWaitExhausted.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicBool::new(false));
        let enr_for_join = enr.clone();
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                Ok(enr_for_join.clone())
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(true)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| Ok(irlume_camera::StartupWait::Ready),
            |_, _, authorize| {
                authorize();
                Ok(irlume_camera::StartupWait::Exhausted)
            },
            |_, _| {
                collected.store(true, Ordering::Release);
                Ok(Vec::new())
            },
        );
        let Err(stop) = result else {
            panic!("exhausted post-load service must stop");
        };
        assert!(matches!(
            stop,
            Err(irlume_common::Error::EnrollmentWaitExhausted)
        ));
        assert!(dropped.load(Ordering::Acquire));
        assert!(!collected.load(Ordering::Acquire));
        assert!(resolved_enr.is_none());
        assert_eq!(sink.capture_schedule_count(), 0);
        assert!(sink.share_safe.lock().unwrap().is_empty());
        assert!(sink.stages_in_order().is_empty());
    }

    // 6. User cancellation takes precedence over loader_failed during warm-up
    //    and over post-load refusal during serve_session.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let user_cancelled = Arc::new(AtomicBool::new(false));
        let user_cancelled_check = Arc::clone(&user_cancelled);
        restore.engine.request_cancelled = Some(Arc::new(move || {
            user_cancelled_check.load(Ordering::Acquire)
        }));
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let loader_failed = Arc::new(AtomicBool::new(false));
        let flag_for_warm = Arc::clone(&loader_failed);
        let cancel_for_warm = Arc::clone(&user_cancelled);
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                panic!("user cancellation must take precedence over loader_failed join");
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed,
            stop_draining: Arc::new(AtomicBool::new(false)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| {
                flag_for_warm.store(true, Ordering::Release);
                cancel_for_warm.store(true, Ordering::Release);
                Err(irlume_common::Error::Preempted("cancelled".into()))
            },
            |_, _, _| panic!("serve_session must not run after cancel"),
            |_, _| panic!("collect_batch must not run after cancel"),
        );
        let Err(stop) = result else {
            panic!("cancellation must stop before capture");
        };
        assert!(matches!(stop, Err(irlume_common::Error::Preempted(_))));
        assert!(dropped.load(Ordering::Acquire));

        // Coincident user cancellation during post-load refusal also wins.
        user_cancelled.store(false, Ordering::Release);
        let dropped2 = Arc::new(AtomicBool::new(false));
        let cancel_during_join = Arc::clone(&user_cancelled);
        let mut finish_refuse =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                cancel_during_join.store(true, Ordering::Release);
                Err(Ok(Outcome::deny_because(
                    OutcomeKind::SetupUnavailable,
                    OutcomeCause::NotEnrolledOnThisCamera,
                    "refusal beaten by cancel",
                )))
            };
        let join2 = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(true)),
            finish: &mut finish_refuse,
        };
        let result2 = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join2),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped2))),
            |_, _, _| Ok(irlume_camera::StartupWait::Ready),
            |_, _, authorize| {
                authorize();
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _| panic!("collect_batch must not run after cancel"),
        );
        let Err(stop2) = result2 else {
            panic!("coincident cancellation must stop");
        };
        assert!(matches!(stop2, Err(irlume_common::Error::Preempted(_))));
        assert!(dropped2.load(Ordering::Acquire));
    }

    // 7. Deadline expiry during warm-up takes precedence over loader_failed.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        let expiry = Instant::now() + Duration::from_millis(200);
        restore.engine.authentication_deadline = Some(expiry);
        let mut resolved_enr = None;
        let dropped = Arc::new(AtomicBool::new(false));
        let loader_failed = Arc::new(AtomicBool::new(false));
        let flag_for_warm = Arc::clone(&loader_failed);
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                panic!("expired deadline must beat loader_failed join");
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed,
            stop_draining: Arc::new(AtomicBool::new(false)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(DropTrack(Arc::clone(&dropped))),
            |_, _, _| {
                while Instant::now() < expiry + Duration::from_millis(15) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                flag_for_warm.store(true, Ordering::Release);
                Err(irlume_common::Error::Preempted("loader aborted".into()))
            },
            |_, _, _| panic!("serve_session must not run after expiry"),
            |_, _| panic!("collect_batch must not run after expiry"),
        );
        let Err(stop) = result else {
            panic!("expired deadline must stop");
        };
        assert!(matches!(stop, Err(irlume_common::Error::DeadlineExpired)));
        assert!(dropped.load(Ordering::Acquire));
        assert!(resolved_enr.is_none());
    }
}

#[test]
fn grouped_rgb_only_overlapped_capture_setup_excludes_warmup_and_defers_until_authorized() {
    let _env = env_guard();
    let mut shared = shared();
    let _rig = OverlapRig::new("grouped-rgb-setup-timing");
    let embed_space = shared.engine.embed_space().to_owned();
    let ir_space = shared.engine.ir_space().to_owned();
    let enr = sample_overlap_enrollment(
        OVERLAP_USER,
        Some(OVERLAP_UID),
        None,
        &embed_space,
        &ir_space,
    );
    let mode = crate::unavailable_capture_mode_selection();
    let deadline = Instant::now() + Duration::from_secs(5);

    // 1. Authorized overlapped RGB-only attempt: warm-up takes 120ms, yet
    //    CaptureSetup is measured immediately before stream arming (excluding
    //    warm-up and join wait) while still deferred until authorization passes.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.begin_capture_setup();
        let mut resolved_enr = None;
        let enr_for_join = enr.clone();
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                Ok(enr_for_join.clone())
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(true)),
            finish: &mut finish,
        };
        let saw_setup_before_auth = std::cell::Cell::new(false);
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(()),
            |_, _, _| {
                std::thread::sleep(Duration::from_millis(120));
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _, authorize| {
                saw_setup_before_auth.set(!sink.stage_timings(TraceStage::CaptureSetup).is_empty());
                authorize();
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _| Ok(Vec::new()),
        );
        assert!(result.is_ok());
        assert!(
            !saw_setup_before_auth.get(),
            "CaptureSetup must remain deferred until authorization completes"
        );
        let setup_timings = sink.stage_timings(TraceStage::CaptureSetup);
        assert_eq!(setup_timings.len(), 1, "CaptureSetup must be emitted once");
        assert!(
            setup_timings[0] < 80_000,
            "overlapped RGB-only CaptureSetup ({}us) must exclude 120ms stream warm-up",
            setup_timings[0]
        );
        assert_eq!(
            sink.stages_in_order(),
            vec![TraceStage::CaptureSetup, TraceStage::SequentialRgbSample]
        );
    }

    // 2. Authorization refusal must still withhold CaptureSetup completely.
    {
        let sink = TraceRecorder::new();
        let restore = EngineRestore::new(&mut shared.engine);
        restore.engine.ir_available = false;
        restore.engine.begin_capture_setup();
        let mut resolved_enr = None;
        let mut finish =
            |_engine: &mut Engine| -> Result<Enrollment, irlume_common::Result<Outcome>> {
                Err(Ok(Outcome::deny_because(
                    OutcomeKind::SetupUnavailable,
                    OutcomeCause::NotEnrolledOnThisCamera,
                    "refused",
                )))
            };
        let join = crate::managed_pad::OverlappedStreamJoin {
            loader_failed: Arc::new(AtomicBool::new(false)),
            stop_draining: Arc::new(AtomicBool::new(true)),
            finish: &mut finish,
        };
        let result = restore.engine.grouped_rgb_only_capture_with(
            &mut resolved_enr,
            Some(join),
            &mode,
            deadline,
            &sink,
            |_| Ok(()),
            |_, _, _| Ok(irlume_camera::StartupWait::Ready),
            |_, _, authorize| {
                authorize();
                Ok(irlume_camera::StartupWait::Ready)
            },
            |_, _| Ok(Vec::new()),
        );
        assert!(result.is_err());
        assert!(
            sink.stage_timings(TraceStage::CaptureSetup).is_empty(),
            "deferred CaptureSetup must not be emitted on authorization refusal"
        );
        assert!(
            restore.engine.capture_setup_started.is_none(),
            "early authorization refusal must clear capture_setup_started"
        );
    }
}
