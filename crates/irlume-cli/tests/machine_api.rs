// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#[expect(
    dead_code,
    reason = "machine_api uses a subset of the shared namespace support helpers"
)]
mod support;

use serde_json::Value;
use std::process::Command;

#[test]
fn version_json_is_one_machine_document() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["version", "--json"])
        .output()
        .expect("run irlume");

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["contract_version"], 1);
    assert_eq!(document["command"], "version");
    assert_eq!(document["ok"], true);
    assert_eq!(
        document["data"]["capabilities"],
        serde_json::json!([
            "version-json",
            "profiles-list-json",
            "status-json",
            "doctor-json",
            "login-status-json",
            "auth-test-events",
            "auth-test-guidance",
            "auth-test-detailed-guidance",
            "login-plan-json",
            "login-transactions",
            "models-list-json",
            "camera-diagnostics",
            "camera-census",
            "support-report-json",
            "config-list-json",
            "config-get-json"
        ])
    );
}

#[test]
fn version_aliases_behave_identically_across_json_contracts_and_errors() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let canonical = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["version", "--json", "--contract", "1"])
        .output()
        .expect("run canonical version");
    assert!(canonical.status.success());
    let canonical_doc: Value = serde_json::from_slice(&canonical.stdout).expect("valid JSON");

    for spelling in ["version", "--version", "-V"] {
        // Supported contract 1 (implicit and explicit) produces identical JSON.
        for extra in [&["--json"][..], &["--json", "--contract", "1"][..]] {
            let mut args = vec![spelling];
            args.extend_from_slice(extra);
            let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
                .args(&args)
                .output()
                .expect("run irlume");
            assert_eq!(output.status.code(), Some(0), "args={args:?}");
            assert!(output.stderr.is_empty(), "args={args:?}");
            assert_eq!(
                output.stdout.iter().filter(|&&b| b == b'\n').count(),
                1,
                "args={args:?}"
            );
            let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
            assert_eq!(doc, canonical_doc, "args={args:?}");
        }

        // Unsupported contract returns exit 2 + unsupported-contract JSON document.
        let unsupported = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args([spelling, "--json", "--contract", "9"])
            .output()
            .expect("run irlume");
        assert_eq!(unsupported.status.code(), Some(2), "spelling={spelling}");
        assert!(unsupported.stderr.is_empty(), "spelling={spelling}");
        let doc: Value = serde_json::from_slice(&unsupported.stdout).expect("valid JSON");
        assert_eq!(doc["command"], "version");
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "unsupported-contract");

        // Stray argument with --json returns exit 2 + usage-error JSON document.
        let usage = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args([spelling, "--json", "--extra"])
            .output()
            .expect("run irlume");
        assert_eq!(usage.status.code(), Some(2), "spelling={spelling}");
        assert!(usage.stderr.is_empty(), "spelling={spelling}");
        let doc: Value = serde_json::from_slice(&usage.stdout).expect("valid JSON");
        assert_eq!(doc["command"], "version");
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "usage-error");

        // Non-UTF-8 trailing arg routes to structured Contract 1 usage-error JSON.
        let bad_utf8 = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .arg(spelling)
            .arg("--json")
            .arg(OsStr::from_bytes(b"\xff"))
            .output()
            .expect("run irlume");
        assert_eq!(bad_utf8.status.code(), Some(2), "spelling={spelling}");
        assert!(bad_utf8.stderr.is_empty(), "spelling={spelling}");
        let doc: Value = serde_json::from_slice(&bad_utf8.stdout).expect("valid JSON");
        assert_eq!(doc["command"], "version");
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "usage-error");
    }
}

/// `irlume camera census --json` (#575): one machine document whose data is
/// the full census, every row carrying class, verdict, and the evidence it
/// keyed on. Runs CLI-side like doctor, so no daemon is needed and the test
/// needs no camera: an empty census on a cameraless CI runner is a valid
/// one.
#[test]
fn camera_census_json_is_one_document_with_evidence_rows() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "census", "--json"])
        .output()
        .expect("run irlume");

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["contract_version"], 1);
    assert_eq!(document["command"], "camera.census");
    assert_eq!(document["ok"], true);
    let entries = document["data"]["entries"]
        .as_array()
        .expect("entries is an array");
    for entry in entries {
        assert!(
            entry["class"].is_string(),
            "every row carries its class: {entry}"
        );
        assert!(
            entry["verdict"].is_string(),
            "every row carries its verdict: {entry}"
        );
        assert!(
            entry["evidence"].as_array().is_some_and(|e| !e.is_empty()),
            "a bare verdict is what the census exists to replace: {entry}"
        );
    }
}

#[test]
fn support_report_json_is_one_document_and_creates_no_file() {
    let root = std::env::temp_dir().join(format!("irlume-support-json-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["support-report", "--json", "--contract", "1"])
        .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
        .current_dir(&root)
        .output()
        .expect("run irlume");

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    // Where to report is for people: it stays out of the document, also
    // inside a string.
    let raw = String::from_utf8_lossy(&output.stdout);
    for token in [
        "security@irlume.org",
        "https://irlume.org/security/#disclosure",
        "https://github.com/archledger/irlume/issues/new/choose",
    ] {
        assert!(!raw.contains(token), "{token} in {raw}");
    }
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["command"], "support-report");
    assert_eq!(document["ok"], true);
    assert_eq!(document["data"]["report_schema"], 1);
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn machine_support_report_refuses_probe_without_creating_a_file() {
    let root = std::env::temp_dir().join(format!(
        "irlume-support-json-probe-it-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["support-report", "--json", "--probe", "--contract", "1"])
        .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
        .current_dir(&root)
        .output()
        .expect("run irlume");

    assert_eq!(output.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["error"]["code"], "usage-error");
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn support_report_json_accepts_equals_since_and_rejects_malformed_or_duplicate() {
    let root = std::env::temp_dir().join(format!(
        "irlume-support-json-since-it-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Valid `--since=<duration>` succeeds with contract-1 JSON, empty stderr, and no files.
    let ok_output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["support-report", "--json", "--since=10m", "--contract", "1"])
        .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
        .current_dir(&root)
        .output()
        .expect("run irlume");
    assert!(
        ok_output.status.success(),
        "expected exit 0, got {:?}, stdout: {}",
        ok_output.status.code(),
        String::from_utf8_lossy(&ok_output.stdout)
    );
    assert!(
        ok_output.stderr.is_empty(),
        "stderr must be empty: {}",
        String::from_utf8_lossy(&ok_output.stderr)
    );
    assert_eq!(
        ok_output
            .stdout
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count(),
        1
    );
    let ok_doc: Value = serde_json::from_slice(&ok_output.stdout).expect("valid JSON");
    assert_eq!(ok_doc["contract_version"], 1);
    assert_eq!(ok_doc["command"], "support-report");
    assert_eq!(ok_doc["ok"], true);
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());

    // Malformed, zero, duplicate `--since`, and `--output` must all return
    // `usage-error`, exit 2, empty stderr, and create no files.
    let bad_cases: [&[&str]; 7] = [
        &["support-report", "--json", "--since=", "--contract", "1"],
        &[
            "support-report",
            "--json",
            "--since=--since=10m",
            "--contract",
            "1",
        ],
        &["support-report", "--json", "--since=0m", "--contract", "1"],
        &[
            "support-report",
            "--json",
            "--since=10m",
            "--since",
            "5m",
            "--contract",
            "1",
        ],
        &[
            "support-report",
            "--json",
            "--since",
            "10m",
            "--since=5m",
            "--contract",
            "1",
        ],
        &[
            "support-report",
            "--json",
            "--since=10m",
            "--since=5m",
            "--contract",
            "1",
        ],
        &[
            "support-report",
            "--json",
            "--output",
            "out.txt",
            "--contract",
            "1",
        ],
    ];
    for args in bad_cases {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
            .current_dir(&root)
            .output()
            .expect("run irlume");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?} must exit 2, stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            output.stderr.is_empty(),
            "{args:?} stderr must be empty, got: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
            1,
            "{args:?} must emit one JSON line"
        );
        let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(document["ok"], false, "for {args:?}");
        assert_eq!(document["error"]["code"], "usage-error", "for {args:?}");
        assert!(
            std::fs::read_dir(&root).unwrap().next().is_none(),
            "{args:?} must not create any files"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn support_report_json_distinguishes_responding_daemon_errors_and_emits_summaries() {
    use std::io::{BufRead as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = std::env::temp_dir().join(format!("irlume-sr-diag4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    for (tag, reply_json, expected_section, expected_reason) in [
        (
            "op-failed",
            r#"{"OperationError":{"code":"operation-failed","retryable":false,"cause":null}}"#,
            "daemon",
            "collection_failed",
        ),
        (
            "not-authorized",
            r#"{"OperationError":{"code":"not-authorized","retryable":false,"cause":null}}"#,
            "daemon",
            "not_authorized",
        ),
        (
            "error-prose",
            r#"{"Error":"SYNTHETIC_INTERNAL_DAEMON_PROSE_771"}"#,
            "daemon",
            "collection_failed",
        ),
    ] {
        let sock = root.join(format!("{tag}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = Arc::clone(&stop);
        let reply = reply_json.to_owned();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !stop_server.load(Ordering::Acquire) {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut line = String::new();
                        let _ = std::io::BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line);
                        let response = if line.contains("SupportSnapshot") {
                            reply.as_str()
                        } else {
                            r#"{"Error":"bad request"}"#
                        };
                        let _ = writeln!(stream, "{response}");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["support-report", "--json", "--since=1h", "--contract", "1"])
            .env("IRLUME_SOCKET", &sock)
            .current_dir(&root)
            .output()
            .expect("run irlume");
        stop.store(true, Ordering::Release);
        server.join().unwrap();

        assert!(
            output.status.success(),
            "{tag}: expected exit 0, stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(output.stderr.is_empty(), "{tag}: stderr must be empty");
        let raw = String::from_utf8_lossy(&output.stdout);
        assert!(
            !raw.contains("SYNTHETIC_INTERNAL_DAEMON_PROSE_771"),
            "{tag}: daemon prose leaked into JSON: {raw}"
        );
        let doc: Value = serde_json::from_str(&raw).expect("valid JSON");
        let data = &doc["data"];
        let reachable = data["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "daemon_reachable")
            .unwrap()["state"]
            .as_str()
            .unwrap();
        assert_eq!(reachable, "pass", "{tag}: responding daemon must be pass");
        assert_eq!(
            data["unavailable"],
            serde_json::json!([{"section": expected_section, "reason": expected_reason}]),
            "{tag}: {raw}"
        );
        assert_eq!(data["event_query"]["requested_since_ms"], 3_600_000);
        assert_eq!(data["event_query"]["effective_since_ms"], 1_800_000);
        assert_eq!(data["event_query"]["clamped_to_retention"], true);
        assert_eq!(data["event_query"]["clears_on_restart"], true);
        assert!(data["readiness"].is_object());
        assert!(data["environment"].is_object());
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn support_report_json_emits_schema_exact_capture_context_age_variants() {
    use irlume_common::diagnostics::{
        CaptureContextAge, CaptureContextSource, CaptureSchedule, CaptureScheduleSource,
        CaptureStatus, QualificationState, SupportSnapshot,
    };
    use irlume_common::Response;
    use std::io::{BufRead as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = std::env::temp_dir().join(format!("irlume-sr-age-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    for (idx, (variant, expected)) in [
        (CaptureContextAge::CurrentOperation, "current_operation"),
        (CaptureContextAge::Under1m, "under_1m"),
        (CaptureContextAge::Minutes1To5, "minutes_1_to_5"),
        (CaptureContextAge::Minutes5To30, "minutes_5_to_30"),
        (CaptureContextAge::Over30m, "over_30m"),
        (CaptureContextAge::Unknown, "unknown"),
    ]
    .into_iter()
    .enumerate()
    {
        let capture = CaptureStatus {
            schedule: CaptureSchedule::Concurrent,
            source: CaptureScheduleSource::StoredQualification,
            qualification_state: QualificationState::QualifiedConcurrent,
            qualification_reason: None,
            runtime_degradation: None,
            qualification_context: None,
            runtime_context: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            context_source: Some(CaptureContextSource::Retained),
            context_age: Some(variant),
        };
        let snapshot = SupportSnapshot::bounded(
            120_000,
            1_800_000,
            Some(capture),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .with_query_metadata(600_000, false);
        let reply = serde_json::to_string(&Response::SupportSnapshot(Box::new(snapshot))).unwrap();

        let sock = root.join(format!("age-{idx}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !stop_server.load(Ordering::Acquire) {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut line = String::new();
                        let _ = std::io::BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line);
                        let response = if line.contains("SupportSnapshot") {
                            reply.as_str()
                        } else {
                            r#"{"Error":"bad request"}"#
                        };
                        let _ = writeln!(stream, "{response}");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["support-report", "--json", "--contract", "1"])
            .env("IRLUME_SOCKET", &sock)
            .current_dir(&root)
            .output()
            .expect("run irlume");
        stop.store(true, Ordering::Release);
        server.join().unwrap();

        assert!(output.status.success(), "{variant:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{variant:?}: stderr not empty");
        let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(
            doc["data"]["daemon"]["capture"]["context_age"],
            serde_json::json!(expected),
            "CLI JSON output for {variant:?} must match schema enum"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn support_report_json_treats_invalid_daemon_reply_as_collection_failed_and_collects_health() {
    use irlume_common::{PadModelStatus, Response};
    use std::io::{BufRead as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = std::env::temp_dir().join(format!("irlume-sr-invalid-reply-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let health_reply = serde_json::to_string(&Response::Health {
        tier: "secure".into(),
        rgb_dev: None,
        ir_dev: None,
        mesh: true,
        adapter: true,
        rgb_pad: Some(PadModelStatus::Loaded),
        ir_pad: Some(PadModelStatus::Loaded),
        version: "0.22.0".into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        capture_blocked: Some(false),
        debug_logging_active: None,
    })
    .unwrap();

    let sock = root.join("corrupt.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !stop_server.load(Ordering::Acquire) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut line = String::new();
                    let _ =
                        std::io::BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
                    if line.contains("SupportSnapshot") {
                        let _ = stream.write_all(b"not-valid-json-reply\n");
                    } else if line.contains("Health") {
                        let _ = writeln!(stream, "{health_reply}");
                    } else {
                        let _ = writeln!(stream, r#"{{"Error":"bad request"}}"#);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["support-report", "--json", "--contract", "1"])
        .env("IRLUME_SOCKET", &sock)
        .current_dir(&root)
        .output()
        .expect("run irlume");
    stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "stderr must be empty: {output:?}");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let data = &doc["data"];
    let reachable = data["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "daemon_reachable")
        .unwrap()["state"]
        .as_str()
        .unwrap();
    assert_eq!(
        reachable, "pass",
        "invalid reply from responding daemon must keep daemon_reachable pass: {doc}"
    );
    assert_eq!(
        data["unavailable"],
        serde_json::json!([{"section": "daemon", "reason": "collection_failed"}]),
        "invalid reply must report collection_failed instead of daemon_unavailable: {doc}"
    );
    assert_eq!(
        data["readiness"]["state"], "ready",
        "independent Health collection must still populate readiness after invalid snapshot reply: {doc}"
    );
    assert_eq!(data["readiness"]["daemon_version"], "0.22.0");

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn support_report_json_surfaces_unknown_coverage_when_daemon_omits_truncation_flag() {
    use irlume_common::diagnostics::SupportSnapshot;
    use irlume_common::Response;
    use std::io::{BufRead as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let root = std::env::temp_dir().join(format!("irlume-sr-overflow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let snapshot = SupportSnapshot::bounded(
        1_200_000,
        1_800_000,
        None,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .with_query_metadata_opt(600_000, None);
    let reply = serde_json::to_string(&Response::SupportSnapshot(Box::new(snapshot))).unwrap();

    let sock = root.join("overflow.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !stop_server.load(Ordering::Acquire) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut line = String::new();
                    let _ =
                        std::io::BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
                    let response = if line.contains("SupportSnapshot") {
                        reply.as_str()
                    } else {
                        r#"{"Error":"bad request"}"#
                    };
                    let _ = writeln!(stream, "{response}");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["support-report", "--json", "--contract", "1"])
        .env("IRLUME_SOCKET", &sock)
        .current_dir(&root)
        .output()
        .expect("run irlume");
    stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "stderr must be empty: {output:?}");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(
        doc["data"]["daemon"].get("events_truncated_by_cap"),
        None,
        "unknown daemon truncation coverage must stay omitted on wire: {doc}"
    );
    assert_eq!(
        doc["data"]["event_query"]["incomplete_reasons"],
        serde_json::json!(["eviction_tracking_overflow"]),
        "CLI must preserve unknown coverage in event_query.incomplete_reasons: {doc}"
    );
    assert_eq!(
        doc["data"]["event_query"]["truncation_coverage_unknown"],
        serde_json::json!(true),
        "CLI must emit truncation_coverage_unknown=true: {doc}"
    );

    let _ = std::fs::remove_dir_all(root);
}

/// A refusal happens before the stream begins, so it must arrive as the single
/// document every other refusal uses. A consumer that mis-invoked the command
/// should not have to parse NDJSON to discover it mis-invoked the command.
#[test]
fn auth_test_refusals_are_one_document_not_a_stream() {
    let cases: [(&[&str], &str); 5] = [
        (&["auth", "test"], "usage-error"),
        (&["auth", "test", "--guidance"], "usage-error"),
        (
            &["auth", "test", "--events=jsonl", "--guidance", "--guidance"],
            "usage-error",
        ),
        (
            &["auth", "test", "--events=jsonl", "--contract", "9"],
            "unsupported-contract",
        ),
        (
            &["auth", "test", "--events=jsonl", "--preview=ir-jpeg"],
            "usage-error",
        ),
    ];
    for (args, expected) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .output()
            .expect("run irlume");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?} must exit 2, stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
            1,
            "{args:?} must emit exactly one document"
        );
        let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(document["command"], "auth.test");
        assert_eq!(document["ok"], false);
        assert_eq!(document["error"]["code"], expected, "for {args:?}");
        // A refusal carries no stream fields: there is no stream.
        assert!(document.get("sequence").is_none());
        assert!(document.get("operation_id").is_none());
    }
}

#[test]
fn camera_machine_not_authorized_names_active_local_session() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let runtime_dir =
        std::env::temp_dir().join(format!("irlume-auth-unauth-rt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1. `auth test --events=jsonl` receiving OperationError(NotAuthorized)
    // retains code `not-authorized`, exit 1, and names both ownership and
    // active local session.
    let sock_auth = runtime_dir.join("auth.sock");
    let listener_auth = UnixListener::bind(&sock_auth).unwrap();
    let server_auth = std::thread::spawn(move || {
        let (mut stream, _) = listener_auth.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream
            .write_all(b"{\"OperationError\":{\"code\":\"not-authorized\",\"retryable\":false}}\n")
            .unwrap();
    });
    let out_auth = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["auth", "test", "--events=jsonl"])
        .env("IRLUME_SOCKET", &sock_auth)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server_auth.join().unwrap();
    assert_eq!(out_auth.status.code(), Some(1));
    assert!(out_auth.stderr.is_empty());
    let lines: Vec<Value> = String::from_utf8(out_auth.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let terminal = lines.last().expect("terminal event");
    assert_eq!(terminal["event"], "error");
    assert_eq!(terminal["terminal"], true);
    assert_eq!(terminal["error"]["code"], "not-authorized");
    assert_eq!(terminal["error"]["retryable"], false);
    assert_eq!(
        terminal["error"]["message"],
        "Not authorized. Run as the account owner in an active local session, or as root."
    );

    // 2. `camera diagnostics --json` receiving OperationError(NotAuthorized)
    // carries the same active-local-session guidance.
    let sock_diag = runtime_dir.join("diag.sock");
    let listener_diag = UnixListener::bind(&sock_diag).unwrap();
    let server_diag = std::thread::spawn(move || {
        let (mut stream, _) = listener_diag.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream
            .write_all(b"{\"OperationError\":{\"code\":\"not-authorized\",\"retryable\":false}}\n")
            .unwrap();
    });
    let out_diag = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &sock_diag)
        .output()
        .unwrap();
    server_diag.join().unwrap();
    assert_eq!(out_diag.status.code(), Some(1));
    let diag_doc: Value = serde_json::from_slice(&out_diag.stdout).expect("valid JSON");
    assert_eq!(diag_doc["error"]["code"], "not-authorized");
    assert_eq!(
        diag_doc["error"]["message"],
        "Not authorized. Run as the account owner in an active local session, or as root."
    );

    // 3. Non-camera `profiles list --json` retains the ownership-only message.
    let sock_list = runtime_dir.join("list.sock");
    let listener_list = UnixListener::bind(&sock_list).unwrap();
    let server_list = std::thread::spawn(move || {
        let (mut stream, _) = listener_list.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream
            .write_all(b"{\"OperationError\":{\"code\":\"not-authorized\",\"retryable\":false}}\n")
            .unwrap();
    });
    let out_list = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["profiles", "list", "--json"])
        .env("IRLUME_SOCKET", &sock_list)
        .output()
        .unwrap();
    server_list.join().unwrap();
    assert_eq!(out_list.status.code(), Some(1));
    let list_doc: Value = serde_json::from_slice(&out_list.stdout).expect("valid JSON");
    assert_eq!(list_doc["error"]["code"], "not-authorized");
    assert_eq!(
        list_doc["error"]["message"],
        "Not authorized. Run as the account owner or as root."
    );

    // 4. For non-root callers, an absent XDG_RUNTIME_DIR refuses before the
    // stream with exit 2 and points to a private runtime directory.
    // SAFETY: geteuid has no arguments or preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let out_no_rt = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["auth", "test", "--events=jsonl"])
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap();
        assert_eq!(out_no_rt.status.code(), Some(2));
        let doc: Value = serde_json::from_slice(&out_no_rt.stdout).expect("valid JSON");
        assert_eq!(doc["command"], "auth.test");
        assert_eq!(doc["error"]["code"], "operation-failed");
        assert!(
            doc["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("XDG_RUNTIME_DIR")),
            "expected runtime dir guidance: {doc}"
        );
    }

    let _ = std::fs::remove_dir_all(&runtime_dir);
}

/// The published fixture is a real capture, so it is also the regression test
/// for the three stream promises. Checked here as well as in the conformance
/// script, because a Rust change can break the shape while nobody runs Python.
#[test]
fn the_event_stream_fixture_keeps_its_promises() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/fixtures/v1/auth-test-events.ndjson"
    ))
    .expect("read the published stream fixture");
    let lines: Vec<Value> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("each line is a JSON document"))
        .collect();
    assert!(!lines.is_empty(), "fixture must contain events");

    for (index, line) in lines.iter().enumerate() {
        assert_eq!(line["sequence"], index as u64, "gapless from zero");
        assert_eq!(line["contract_version"], 1);
        assert_eq!(line["command"], "auth.test");
        // Asserted as a present, well-formed string rather than compared as
        // values: two ABSENT fields both index to Null and would compare equal,
        // so equality alone passes a stream that carries no operation_id.
        let id = line["operation_id"]
            .as_str()
            .unwrap_or_else(|| panic!("line {index} has no operation_id"));
        assert_eq!(id.len(), 32, "operation_id is 128 bits, hex encoded");
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id, lines[0]["operation_id"].as_str().expect("first id"));
        // No username, and no match score: a score would let a caller
        // hill-climb a presentation against the threshold.
        let text = line.to_string();
        assert!(!text.contains("score"), "line {index} leaks a score");
        assert!(!text.contains("/dev/video"), "line {index} leaks a device");
    }
    let terminals: Vec<bool> = lines
        .iter()
        .map(|line| line["terminal"].as_bool().unwrap_or(false))
        .collect();
    assert_eq!(
        terminals.iter().filter(|t| **t).count(),
        1,
        "exactly one terminal event"
    );
    assert!(*terminals.last().expect("non-empty"), "terminal is last");

    let result = lines.last().expect("non-empty");
    assert_eq!(result["event"], "result");
    assert!(matches!(
        result["data"]["reason"].as_str(),
        Some("granted") | Some("not-live") | Some("no-match")
    ));
}

#[test]
fn advertised_limits_track_the_engine_constants() {
    // Not a tautology: this runs the real binary and compares its published
    // limit against the engine's own constant, so reverting to a literal in
    // machine.rs fails here rather than silently misinforming a consumer that
    // renders this as the enrollment limit.
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["version", "--json"])
        .output()
        .expect("run irlume");
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(
        document["data"]["limits"]["max_profiles"],
        serde_json::json!(irlume_core::storage::MAX_PROFILES),
        "published max_profiles must come from irlume_core::storage::MAX_PROFILES"
    );
}

#[test]
fn unavailable_daemon_is_a_typed_json_error() {
    let socket = std::env::temp_dir().join(format!(
        "irlume-machine-api-no-daemon-{}",
        std::process::id()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["profiles", "list", "--json"])
        .env("IRLUME_SOCKET", socket)
        .output()
        .expect("run irlume");

    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["command"], "profiles.list");
    assert_eq!(document["ok"], false);
    assert_eq!(document["error"]["code"], "daemon-unavailable");
    assert_eq!(document["error"]["retryable"], true);
}

#[test]
fn unknown_machine_flags_are_a_typed_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["version", "--json", "--verbose"])
        .output()
        .expect("run irlume");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["command"], "version");
    assert_eq!(document["ok"], false);
    assert_eq!(document["error"]["code"], "usage-error");
    assert_eq!(document["error"]["retryable"], false);
}

#[test]
fn status_json_is_one_machine_document_with_no_device_paths() {
    // status is the command a desktop integration polls, so it is also the one
    // most likely to leak. It must carry camera CAPABILITY without camera
    // IDENTITY, and must not name the account.
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--json"])
        .env("IRLUME_SOCKET", "/nonexistent/irlume-status-test.sock")
        .output()
        .expect("run irlume");

    assert!(output.stderr.is_empty(), "stdout must stay machine-only");
    assert_eq!(
        output.stdout.iter().filter(|&&b| b == b'\n').count(),
        1,
        "exactly one document"
    );
    let raw = String::from_utf8(output.stdout).expect("utf-8");
    assert!(
        !raw.contains("/dev/video"),
        "device paths must not appear in machine output: {raw}"
    );

    let document: Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(document["command"], "status");
    assert_eq!(document["contract_version"], 1);
    let data = &document["data"];
    // Camera is a capability summary, so both spectra are booleans.
    assert!(data["camera"]["rgb"].is_boolean());
    assert!(data["camera"]["ir"].is_boolean());
    // With no daemon reachable, the daemon-derived facts must say they are
    // unknown rather than defaulting to a confident zero.
    assert_eq!(data["daemon"], "unreachable");
    assert_eq!(data["enrollment"]["known"], false);
    assert!(
        data["enrollment"].get("profiles").is_none(),
        "an unknown enrollment must not report a count"
    );
    assert_eq!(data["keyring"]["known"], false);
}

#[test]
fn status_json_refuses_an_unsupported_contract_before_reading_anything() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--contract", "9", "--json"])
        .env("IRLUME_SOCKET", "/nonexistent/irlume-status-test.sock")
        .output()
        .expect("run irlume");
    assert_eq!(output.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["error"]["code"], "unsupported-contract");
}

#[test]
fn every_doctor_check_id_is_documented_and_every_documented_id_exists() {
    // Check ids are public API, so an id that ships undocumented is a promise
    // nobody can read, and a documented id that no longer ships is a promise
    // broken quietly. The registry table in MACHINE-API.md is the contract; this
    // holds it to the engine in both directions.
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/reference/MACHINE-API.md"
    ))
    .expect("read docs/reference/MACHINE-API.md");
    // The registry is one table among several with the same row shape, so take
    // the rows under its header and stop at the blank line that ends it.
    let documented: std::collections::BTreeSet<&str> = doc
        .lines()
        .skip_while(|line| !line.starts_with("| Check id |"))
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once("` |"))
        .map(|(id, _)| id)
        .collect();
    assert!(
        documented.contains("tpm"),
        "the registry table was not found; did its formatting change?"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["doctor", "--json"])
        .env("IRLUME_SOCKET", "/nonexistent/irlume-doctor-doc-test.sock")
        .output()
        .expect("run irlume");
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let emitted: std::collections::BTreeSet<&str> = document["data"]["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();

    let undocumented: Vec<_> = emitted.difference(&documented).collect();
    assert!(
        undocumented.is_empty(),
        "these check ids ship without a row in the MACHINE-API.md registry: {undocumented:?}"
    );
    // Four documented ids are conditionally present rather than always
    // emitted (the registry table says so): `pam-faillock` only under root
    // with the faillock binary answering, `camera-groups` only when groups
    // exist or the secondary store cannot be read, `capture-blocked` only
    // after an unconfirmed camera stop, and `model-cache` only when
    // the running daemon reports a prepacked ONNX cache summary on `Health`.
    // They are allowed to be absent from a run; an id NOT in that allowlist
    // must report every time.
    const CONDITIONALLY_PRESENT: &[&str] = &[
        "camera-groups",
        "model-cache",
        "pam-faillock",
        "capture-blocked",
    ];
    let missing: Vec<_> = documented
        .difference(&emitted)
        .filter(|id| !CONDITIONALLY_PRESENT.contains(id))
        .collect();
    assert!(
        missing.is_empty(),
        "these ids are documented but no longer emitted: {missing:?}"
    );
    for id in CONDITIONALLY_PRESENT {
        assert!(
            documented.contains(id),
            "{id} is allowed to be conditional but must stay documented"
        );
    }
}

/// The registry says the `onnxruntime` check carries the resolved path and
/// version, and the whole point of the check is that a support tool can see
/// WHICH library was chosen (#187). A bare pass/fail with no detail is the
/// documented diagnostic silently disappearing (#304 review), so this pins
/// the detail's presence in the machine output on both verdicts: pass names
/// the path and version, fail names the path and the refusal.
#[test]
fn doctor_onnxruntime_check_names_its_resolved_candidate() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["doctor", "--json"])
        .env("IRLUME_SOCKET", "/nonexistent/irlume-doctor-ort-test.sock")
        .output()
        .expect("run irlume");
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let check = document["data"]["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "onnxruntime")
        .cloned()
        .expect("onnxruntime check present");
    assert!(
        check["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "onnxruntime must identify its resolved candidate and verdict: {check}"
    );
}

#[test]
fn doctor_model_cache_check_renders_daemon_health_summary() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let dir = std::env::temp_dir().join(format!("irlume-doctor-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let sock_path = dir.join("irlume.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind fake daemon");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = std::sync::Arc::clone(&stop);
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let server = std::thread::spawn(move || {
        while !stop_srv.load(std::sync::atomic::Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if reader.read_line(&mut line).is_ok() {
                        let resp = match serde_json::from_str::<irlume_common::Request>(&line) {
                            Ok(irlume_common::Request::Ping) => irlume_common::Response::Pong,
                            Ok(irlume_common::Request::Health) => irlume_common::Response::Health {
                                tier: "secure".into(),
                                rgb_dev: None,
                                ir_dev: None,
                                mesh: true,
                                adapter: false,
                                rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
                                ir_pad: Some(irlume_common::PadModelStatus::Loaded),
                                version: env!("CARGO_PKG_VERSION").into(),
                                apparmor: None,
                                split_trust: Some(false),
                                capture_blocked: Some(true),
                                debug_logging_active: None,
                                model_cache: Some(irlume_common::ModelCacheStatus::Active {
                                    cached_roles: vec!["recognizer".into(), "rgb_pad".into()],
                                    fsverity_active: true,
                                    disk_bytes: 950 * 1024 * 1024,
                                }),
                            },
                            _ => irlume_common::Response::Error("unsupported".into()),
                        };
                        let encoded = serde_json::to_string(&resp).unwrap();
                        let _ = writeln!(stream, "{encoded}");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let status = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--json"])
        .env("IRLUME_SOCKET", &sock_path)
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(document["data"]["camera"]["capture_blocked"], true);
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["doctor", "--json"])
        .env("IRLUME_SOCKET", &sock_path)
        .output()
        .expect("run irlume");
    stop.store(true, std::sync::atomic::Ordering::Release);
    server.join().expect("join fake daemon");
    let _ = std::fs::remove_dir_all(&dir);

    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert!(document["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "capture-blocked"
            && c["state"] == "fail"
            && c["detail"].as_str().unwrap().contains("restart irlumed")));
    let check = document["data"]["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "model-cache")
        .cloned()
        .expect("model-cache check present when daemon reports Health.model_cache");
    assert_eq!(check["state"], "pass");
    let detail = check["detail"].as_str().expect("detail string");
    assert!(detail.contains("recognizer, rgb_pad"), "{detail}");
    assert!(detail.contains("fs-verity active"), "{detail}");
    assert!(detail.contains("950 MiB"), "{detail}");
}

#[test]
fn login_status_json_lists_every_surface_by_service_name() {
    // The surface list is COMPLETE: services that do not exist on this machine
    // stay in the array with `present: false`, so a consumer reading an id it
    // knows and cannot find may conclude the engine does not wire that service
    // rather than that the service is unwired here. That distinction is the
    // whole reason this command exists, so it is asserted on a machine where
    // most of these files are certainly absent.
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "status", "--json"])
        .output()
        .expect("run irlume");

    assert!(output.stderr.is_empty(), "stdout must stay machine-only");
    assert_eq!(
        output.stdout.iter().filter(|&&b| b == b'\n').count(),
        1,
        "exactly one document"
    );
    let raw = String::from_utf8(output.stdout).expect("utf-8");
    assert!(
        !raw.contains("/etc/pam.d"),
        "machine output publishes service names, never PAM file paths: {raw}"
    );
    assert!(
        !raw.contains("[login]"),
        "the human report must not leak into machine mode: {raw}"
    );

    let document: Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(document["command"], "login.status");
    assert_eq!(document["contract_version"], 1);
    assert_eq!(document["ok"], true);

    let surfaces = document["data"]["surfaces"]
        .as_array()
        .expect("surfaces must be an array");
    // Public API: static services always appear, and the single `lock-screen`
    // entry matches the desktop lock service selected for this host.
    for required in [
        "gdm-password",
        "sddm",
        "lightdm",
        "plasmalogin",
        "cosmic-greeter",
        "greetd",
        "ly",
        "gdm-fingerprint",
        "sudo",
        "polkit-1",
    ] {
        assert!(
            surfaces.iter().any(|s| s["id"] == required),
            "surface `{required}` is missing from the array"
        );
    }
    let expected_lock = if std::path::Path::new("/usr/share/omarchy").exists() {
        "omarchy-lock-password"
    } else if std::path::Path::new("/etc/pam.d/cinnamon-screensaver").exists() {
        "cinnamon-screensaver"
    } else {
        "kde"
    };
    let lock_surfaces: Vec<&Value> = surfaces
        .iter()
        .filter(|s| s["role"] == "lock-screen")
        .collect();
    assert_eq!(
        lock_surfaces.len(),
        1,
        "expected exactly one lock-screen surface: {lock_surfaces:?}"
    );
    assert_eq!(
        lock_surfaces[0]["id"], expected_lock,
        "lock-screen surface must match the detected desktop environment"
    );

    for surface in surfaces {
        assert!(surface["present"].is_boolean(), "{surface}");
        assert!(surface["wired"].is_boolean(), "{surface}");
        let role = surface["role"].as_str().expect("role must be a string");
        assert!(
            [
                "login-screen",
                "login-screen-fingerprint",
                "lock-screen",
                "sudo",
                "polkit"
            ]
            .contains(&role),
            "unexpected role `{role}`"
        );
        match surface["mode"].as_str() {
            Some(mode) => {
                assert_eq!(
                    surface["wired"], true,
                    "a mode without wiring would describe how nothing fires: {surface}"
                );
                assert!(
                    ["face-first", "on-demand", "keyring", "verify"].contains(&mode),
                    "unexpected mode `{mode}`"
                );
            }
            // Absent, not null: there is no mode for an unwired surface.
            None => assert!(surface.get("mode").is_none(), "{surface}"),
        }
    }

    let mut ids: Vec<_> = surfaces.iter().map(|s| s["id"].as_str().unwrap()).collect();
    let before = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(before, ids.len(), "surface ids must be unique");

    // A login manager the engine could not determine says so; it never reports
    // a name it does not have.
    let manager = &document["data"]["login_manager"];
    if manager["known"] == false {
        assert!(manager.get("name").is_none(), "{manager}");
    } else {
        assert!(manager["name"].is_string(), "{manager}");
        assert!(manager["recognized"].is_boolean(), "{manager}");
    }

    assert!(["loaded", "not-loaded", "unknown"]
        .contains(&document["data"]["selinux_module"].as_str().unwrap()));
}

#[test]
fn login_status_json_refuses_an_unsupported_contract() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "status", "--contract", "9", "--json"])
        .output()
        .expect("run irlume");
    assert_eq!(output.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["command"], "login.status");
    assert_eq!(document["error"]["code"], "unsupported-contract");
}

#[test]
fn doctor_json_reports_every_check_with_a_stable_id() {
    // The array must be COMPLETE. A consumer is entitled to read a missing id as
    // "this engine does not run that check", so a check that silently drops out
    // under some condition would be read as one that passed.
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["doctor", "--json"])
        .env("IRLUME_SOCKET", "/nonexistent/irlume-doctor-test.sock")
        .output()
        .expect("run irlume");

    assert!(output.stderr.is_empty(), "stdout must stay machine-only");
    assert_eq!(
        output.stdout.iter().filter(|&&b| b == b'\n').count(),
        1,
        "exactly one document"
    );
    let raw = String::from_utf8(output.stdout).expect("utf-8");
    assert!(
        !raw.contains("[doctor]"),
        "the human report must not leak into machine mode: {raw}"
    );
    // Nor its closing lines, also inside a check's detail.
    for token in [
        "security@irlume.org",
        "https://irlume.org/security/#disclosure",
        "https://github.com/archledger/irlume/issues/new/choose",
    ] {
        assert!(!raw.contains(token), "{token} in {raw}");
    }

    let document: Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(document["command"], "doctor");
    let checks = document["data"]["checks"]
        .as_array()
        .expect("checks must be an array");

    // Ids a consumer keys off. These are public API: this list may grow, but an
    // entry may never be renamed or repurposed, so removing one here should be
    // as uncomfortable as it looks.
    for required in [
        "platform",
        "install-origin",
        "tpm",
        "tpm-firmware",
        "tpm-pcr-bank",
        "tpm-lockout",
        "tpm-storage-keys",
        "tpm-endorsement",
        "secure-boot",
        "secure-boot-certificates",
        "shim-validation",
        "pcr7-binding",
        "boot-mode",
        "signed-pcr-policy",
        "pcrlock",
        "camera-nodes",
        "models",
        "templates",
        "recovery-passphrase",
        "credential-release-challenge",
        "login-wiring",
        "display-manager",
        "install-hygiene",
        "keyring-secrets",
    ] {
        assert!(
            checks.iter().any(|c| c["id"] == required),
            "check `{required}` is missing from the array"
        );
    }

    // Every entry is well-formed and uses the published state vocabulary.
    for c in checks {
        assert!(c["id"].is_string(), "each check needs an id: {c}");
        let state = c["state"].as_str().expect("state must be a string");
        assert!(
            ["pass", "warn", "fail", "unknown", "info"].contains(&state),
            "unexpected state `{state}`"
        );
    }

    // Ids are unique: a duplicate would make a consumer's lookup ambiguous.
    let mut ids: Vec<_> = checks.iter().map(|c| c["id"].as_str().unwrap()).collect();
    let before = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(before, ids.len(), "check ids must be unique");
}

/// The transaction commands, exercised through the real binary. Their bodies
/// need root to reach the writing half, but every refusal and the read-only
/// plan run as an ordinary user, which is also how a desktop first meets them.
#[test]
fn login_plan_answers_for_both_actions() {
    for action in ["enable", "disable"] {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["login", "plan", "--action", action, "--json"])
            .output()
            .expect("run irlume");
        assert!(output.status.success(), "plan {action} should succeed");
        let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(document["command"], "login.plan");
        assert_eq!(document["data"]["action"], action);
        // Every wirable surface is listed, present or not, so a consumer that
        // knows an id can always find it.
        let changes = document["data"]["changes"]
            .as_array()
            .expect("changes is an array");
        assert!(!changes.is_empty());
        for change in changes {
            assert!(change["surface"].is_string());
            assert!(change["writes"].is_boolean());
            // A surface the apply keeps as it is (and fails on) writes nothing.
            assert!(change["kept"].is_boolean());
            if change["kept"] == serde_json::json!(true) {
                assert_eq!(change["writes"], serde_json::json!(false), "{change}");
            }
            // `--adjust-jumps` handles differently only a kept enable
            // surface, or a surface the run unwires (every surface of a
            // disable, one an enable no longer wants wired) and leaves with
            // inactive lines.
            assert!(change["jumps_adjustable"].is_boolean());
            if change["jumps_adjustable"] == serde_json::json!(true) {
                if change["kept"] == serde_json::json!(true) {
                    assert_eq!(action, "enable", "{change}");
                } else {
                    assert!(
                        change["change"] == "strip-in-place" || change["change"] == "not-wired",
                        "{change}"
                    );
                }
            }
        }
        // `login apply` unconditionally requires root for the PAM lock,
        // root-only transaction store, marker, and recipes, even when `writes`
        // is 0.
        let writes = document["data"]["writes"].as_u64().expect("writes");
        assert_eq!(document["data"]["requires_root"], serde_json::json!(true));
        let counted = changes
            .iter()
            .filter(|c| c["writes"] == serde_json::json!(true))
            .count() as u64;
        assert_eq!(writes, counted, "the count must match the entries");
        // No PAM paths: surfaces are named by service.
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            !text.contains("/etc/pam.d"),
            "a plan must not publish paths"
        );
    }
}

#[test]
fn a_plan_id_is_stable_for_an_unchanged_machine() {
    let id = |action: &str| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["login", "plan", "--action", action, "--json"])
            .output()
            .expect("run irlume");
        let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        document["data"]["plan_id"]
            .as_str()
            .expect("plan_id")
            .to_string()
    };
    let first = id("enable");
    assert_eq!(first.len(), 32);
    assert_eq!(first, id("enable"), "same machine, same intent, same id");
    assert_ne!(
        first,
        id("disable"),
        "a different intent is a different plan"
    );
}

#[test]
fn the_transaction_commands_refuse_before_they_write() {
    let cases: [(&[&str], &str, i32); 6] = [
        // apply without a plan id would act on changes nobody was shown.
        (
            &["login", "apply", "--action", "enable", "--json"],
            "usage-error",
            2,
        ),
        (
            &[
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                "nothex",
                "--json",
            ],
            "usage-error",
            2,
        ),
        // An id shaped like a path is refused, not cleaned: it becomes a filename.
        (
            &[
                "login",
                "verify",
                "--transaction-id",
                "../../etc/passwd",
                "--json",
            ],
            "usage-error",
            2,
        ),
        (
            &[
                "login",
                "rollback",
                "--transaction-id",
                "../../etc/shadow",
                "--apply",
                "--json",
            ],
            "usage-error",
            2,
        ),
        (&["login", "verify", "--json"], "usage-error", 2),
        // A well-formed id that names no record.
        (
            &[
                "login",
                "verify",
                "--transaction-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
            ],
            "not-found",
            1,
        ),
    ];
    // Point the store at an empty directory this test owns. Without it the
    // answer depends on the machine: a host whose real /var/lib/irlume store
    // exists but is not readable by this user correctly returns not-authorized
    // rather than not-found, which is the very distinction this PR added. The
    // test read the host's state and so passed here and failed on the runner.
    let store = std::env::temp_dir().join(format!("irlume-tx-empty-{}", std::process::id()));
    std::fs::create_dir_all(&store).expect("temp store");
    for (args, expected, exit) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .env("IRLUME_STATE_DIR", &store)
            .output()
            .expect("run irlume");
        let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "{args:?}: {e}, stdout {:?}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
        assert_eq!(document["ok"], false, "{args:?}");
        assert_eq!(document["error"]["code"], expected, "{args:?}");
        assert_eq!(output.status.code(), Some(exit), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&store);
}

/// Applying needs root, and that is checked BEFORE anything is written: a
/// mutating command that loses permission partway leaves a stack half-changed.
/// Skipped when the suite happens to run as root, rather than asserting the
/// opposite and quietly testing nothing.
#[test]
fn applying_without_root_is_refused_up_front() {
    // SAFETY: geteuid cannot fail and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("running as root; the unprivileged refusal cannot be exercised here");
        return;
    }
    let plan = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "plan", "--action", "enable", "--json"])
        .output()
        .expect("run irlume");
    let plan: Value = serde_json::from_slice(&plan.stdout).expect("valid JSON");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args([
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ])
        .output()
        .expect("run irlume");
    let document: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(document["command"], "login.apply");
    assert_eq!(document["error"]["code"], "not-authorized");
    assert_eq!(document["error"]["retryable"], false);
}

/// Drive verify and rollback against a record this test writes, so the paths
/// that need root to reach through apply are still exercised. The store is a
/// temporary directory, so nothing here touches a real transaction or a real
/// PAM file: rollback runs only as a dry run.
#[test]
fn verify_and_rollback_read_a_record_and_report_its_state() {
    let dir = std::env::temp_dir().join(format!("irlume-hw-rec-{}", std::process::id()));
    let store = dir.join("login-transactions");
    std::fs::create_dir_all(&store).expect("store");
    let subject = dir.join("greeter");
    std::fs::write(&subject, "as applied\n").expect("write");

    let digest = {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(b"as applied\n")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let id = "0123456789abcdef0123456789abcdef";
    let record = serde_json::json!({
        "id": id,
        "status": "applied",
        "action": "disable",
        "plan_id": "f".repeat(32),
        "engine_version": "0.0.0",
        "surfaces": [{
            "id": "kde",
            "path": subject.display().to_string(),
            "change": "wire",
            "before": "the original\n",
            "after_sha256": digest,
        }],
    });
    std::fs::write(store.join(format!("{id}.json")), record.to_string()).expect("record");

    let run = |args: &[&str]| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .env("IRLUME_STATE_DIR", &dir)
            .output()
            .expect("run irlume");
        serde_json::from_slice(&output.stdout).expect("valid JSON")
    };

    // Untouched since apply: no drift, rollback offered, status reported.
    let verified = run(&["login", "verify", "--transaction-id", id, "--json"]);
    assert_eq!(verified["data"]["status"], "applied");
    assert_eq!(verified["data"]["drifted"], 0);
    assert_eq!(verified["data"]["rollback_available"], true);
    assert_eq!(verified["data"]["surfaces"][0]["state"], "as-applied");

    // A dry run reports what it would restore and writes nothing.
    let dry = run(&["login", "rollback", "--transaction-id", id, "--json"]);
    assert_eq!(dry["data"]["applied"], false);
    assert_eq!(dry["data"]["would_restore"][0], "kde");
    assert_eq!(
        std::fs::read_to_string(&subject).expect("read"),
        "as applied\n",
        "a dry run must not write"
    );

    // Once something else edits the file, both refuse rather than clobber it.
    std::fs::write(&subject, "an admin edited this\n").expect("write");
    let drifted = run(&["login", "verify", "--transaction-id", id, "--json"]);
    assert_eq!(drifted["data"]["drifted"], 1);
    assert_eq!(drifted["data"]["rollback_available"], false);
    assert_eq!(
        drifted["data"]["surfaces"][0]["state"],
        "changed-since-apply"
    );

    let refused = run(&["login", "rollback", "--transaction-id", id, "--json"]);
    assert_eq!(refused["error"]["code"], "changed-since-apply");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A record whose writes were never confirmed cannot be rolled back silently:
/// its after-digests mean nothing, so restoring gives up the protection against
/// reverting an edit the transaction did not make.
#[test]
fn an_unconfirmed_record_needs_the_acknowledgement() {
    let dir = std::env::temp_dir().join(format!("irlume-hw-unconf-{}", std::process::id()));
    let store = dir.join("login-transactions");
    std::fs::create_dir_all(&store).expect("store");
    let subject = dir.join("greeter");
    std::fs::write(&subject, "half applied\n").expect("write");

    let id = "abcdefabcdefabcdefabcdefabcdef01";
    let record = serde_json::json!({
        "id": id,
        "status": "prepared",
        "action": "enable",
        "plan_id": "0".repeat(32),
        "engine_version": "0.0.0",
        "surfaces": [{
            "id": "kde",
            "path": subject.display().to_string(),
            "change": "wire",
            "before": "the original\n",
            "after_sha256": "absent",
        }],
    });
    std::fs::write(store.join(format!("{id}.json")), record.to_string()).expect("record");

    let run = |args: &[&str]| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .env("IRLUME_STATE_DIR", &dir)
            .output()
            .expect("run irlume");
        serde_json::from_slice(&output.stdout).expect("valid JSON")
    };

    let verified = run(&["login", "verify", "--transaction-id", id, "--json"]);
    assert_eq!(verified["data"]["status"], "prepared");
    assert_eq!(
        verified["data"]["rollback_available"], false,
        "an unconfirmed record is not offered for rollback"
    );

    let refused = run(&["login", "rollback", "--transaction-id", id, "--json"]);
    assert_eq!(refused["error"]["code"], "unconfirmed-transaction");

    // With the acknowledgement it is reachable, and a dry run still writes
    // nothing while reporting that the record is unconfirmed.
    let dry = run(&[
        "login",
        "rollback",
        "--transaction-id",
        id,
        "--accept-unconfirmed",
        "--json",
    ]);
    assert_eq!(dry["data"]["unconfirmed"], true);
    assert_eq!(dry["data"]["applied"], false);
    assert_eq!(
        std::fs::read_to_string(&subject).expect("read"),
        "half applied\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_guidance_stream_accepts_legacy_and_guided_daemons() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    for (index, (flag, replies, unexpected)) in [
        (false, false, None),
        (true, false, None),
        (true, true, None),
        (true, false, Some("\"Pong\"")),
        (true, false, Some(r#"{"AuthGuidance":"Clear"}"#)),
    ]
    .into_iter()
    .enumerate()
    {
        let dir =
            std::env::temp_dir().join(format!("irlume-guidance-{}-{index}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlume"));
        cmd.args(["auth", "test", "--events=jsonl", "--user", "fixture-user"])
            .env("IRLUME_SOCKET", &socket)
            .env("XDG_RUNTIME_DIR", &dir);
        if flag {
            cmd.arg("--guidance");
        }
        let output =
            std::thread::scope(|s| {
                let server = s.spawn(|| {
                listener.set_nonblocking(true).unwrap();
                let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < until => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => return None,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                if let Some(reply) = unexpected {
                    writeln!(stream, "{reply}").unwrap();
                } else {
                    if replies {
                        stream.write_all(b"{\"AuthGuidance\":\"LookTowardCamera\"}\n").unwrap();
                        stream.write_all(b"{\"AuthGuidance\":\"Clear\"}\n").unwrap();
                    }
                    let result = serde_json::json!({"AuthResult": {
                        "granted": true, "live": true, "reason": "private-detail", "score": 0.9123
                    }});
                    writeln!(stream, "{result}").unwrap();
                }
                Some(serde_json::from_str::<Value>(&line).unwrap())
            });
                let output = cmd.output().unwrap();
                let req = server.join().unwrap();
                std::fs::remove_dir_all(dir).unwrap();
                assert_eq!(output.status.code(), Some(i32::from(unexpected.is_some())));
                let req = req.unwrap();
                assert_eq!(
                    req["VerifyTest"].get("guidance"),
                    flag.then_some(&Value::Bool(true))
                );
                assert!(req["VerifyTest"].get("service").is_none());
                assert!(listener.accept().is_err());
                output
            });
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        for private in ["fixture-user", "private-detail", "0.9123", "score"] {
            assert!(!text.contains(private));
        }
        let lines: Vec<Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(lines.len(), if replies { 5 } else { 3 });
        for (i, event) in lines.iter().enumerate() {
            assert_eq!(event["sequence"], i);
            assert_eq!(event["operation_id"], lines[0]["operation_id"]);
            assert_eq!(event["session_id"], lines[0]["session_id"]);
            assert_eq!(event["terminal"], i == lines.len() - 1);
        }
        if replies {
            assert_eq!(lines[2]["event"], "guidance");
            assert_eq!(
                lines[2]["data"],
                serde_json::json!({"hint":"look-toward-camera"})
            );
            assert!(lines[2]["data"].get("coaching").is_none());
            assert_eq!(lines[3]["event"], "guidance");
            assert_eq!(lines[3]["data"], serde_json::json!({"hint":null}));
            assert!(lines[3]["data"].get("coaching").is_none());
        }
        let last = lines.last().unwrap();
        if unexpected.is_some() {
            assert_eq!(last["event"], "error");
            assert_eq!(last["error"]["code"], "protocol-error");
            assert_eq!(last["error"]["retryable"], false);
        } else {
            assert_eq!(last["event"], "result");
            assert_eq!(last["data"]["granted"], true);
        }
    }
}

#[test]
fn auth_detailed_guidance_streams_coaching_and_refuses_bad_flags() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;

    for bad in [
        &["auth", "test", "--guidance=detailed"][..],
        &["auth", "test", "--events=jsonl", "--guidance=bogus"][..],
        &[
            "auth",
            "test",
            "--events=jsonl",
            "--guidance",
            "--guidance=detailed",
        ][..],
        &[
            "auth",
            "test",
            "--events=jsonl",
            "--guidance=detailed",
            "--guidance",
        ][..],
        &[
            "auth",
            "test",
            "--events=jsonl",
            "--guidance=detailed",
            "--guidance=detailed",
        ][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(bad)
            .output()
            .expect("run irlume");
        assert_eq!(output.status.code(), Some(2), "{bad:?} must exit 2");
        assert!(output.stderr.is_empty());
        let doc: Value = serde_json::from_slice(&output.stdout).expect("single JSON doc");
        assert_eq!(doc["command"], "auth.test");
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "usage-error", "{bad:?}");
        assert!(doc.get("sequence").is_none());
    }

    for (index, (frames, expected_data)) in [
        (
            vec![
                "{\"AuthGuidance\":\"MoveCloser\"}\n",
                "{\"AuthGuidance\":\"CenterFace\"}\n",
                "{\"AuthGuidance\":\"Clear\"}\n",
            ],
            vec![
                serde_json::json!({"hint": "look-toward-camera", "coaching": "move-closer"}),
                serde_json::json!({"hint": "look-toward-camera", "coaching": "center-face"}),
                serde_json::json!({"hint": null, "coaching": null}),
            ],
        ),
        (
            vec![
                "{\"AuthGuidance\":\"LookTowardCamera\"}\n",
                "{\"AuthGuidance\":\"Clear\"}\n",
            ],
            vec![
                serde_json::json!({"hint": "look-toward-camera", "coaching": "look-toward-camera"}),
                serde_json::json!({"hint": null, "coaching": null}),
            ],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = std::env::temp_dir().join(format!(
            "irlume-detailed-guidance-{}-{index}",
            std::process::id()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlume"));
        cmd.args([
            "auth",
            "test",
            "--events=jsonl",
            "--guidance=detailed",
            "--user",
            "fixture-user",
        ])
        .env("IRLUME_SOCKET", &socket)
        .env("XDG_RUNTIME_DIR", &dir);
        let output = std::thread::scope(|s| {
            let server = s.spawn(|| {
                listener.set_nonblocking(true).unwrap();
                let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < until =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => return None,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                for frame in &frames {
                    stream.write_all(frame.as_bytes()).unwrap();
                }
                let result = serde_json::json!({"AuthResult": {
                    "granted": true, "live": true, "reason": "private-detail", "score": 0.9123
                }});
                writeln!(stream, "{result}").unwrap();
                Some(serde_json::from_str::<Value>(&line).unwrap())
            });
            let output = cmd.output().unwrap();
            let req = server.join().unwrap().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(req["VerifyTest"].get("guidance"), Some(&Value::Bool(true)));
            assert_eq!(
                req["VerifyTest"].get("extended_guidance"),
                Some(&Value::Bool(true))
            );
            output
        });
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(lines.len(), 3 + expected_data.len());
        for (i, want) in expected_data.iter().enumerate() {
            assert_eq!(lines[2 + i]["event"], "guidance");
            assert_eq!(lines[2 + i]["terminal"], false);
            assert_eq!(lines[2 + i]["data"], *want);
        }
        let last = lines.last().unwrap();
        assert_eq!(last["event"], "result");
        assert_eq!(last["terminal"], true);
        assert_eq!(last["data"]["granted"], true);
    }
}

/// Every published failure code is actionable; daemon prose stays private.
#[test]
fn auth_camera_busy_is_typed_retryable_and_does_not_repeat_capture() {
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixListener;
    for (index, reply, code, retryable) in [
        (
            0,
            serde_json::json!({"OperationError":{"code":"camera-busy","retryable":true}}),
            "camera-busy",
            true,
        ),
        (
            1,
            serde_json::json!({"Error":"camera busy: private fixture detail"}),
            "operation-failed",
            false,
        ),
    ] {
        let dir =
            std::env::temp_dir().join(format!("irlume-auth-busy-{}-{index}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The session lock needs a runtime directory no other account can
        // write, as systemd creates it, whatever the test's umask.
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let socket = dir.join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut request)
                .unwrap();
            writeln!(stream, "{reply}").unwrap();
            request
        });
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["auth", "test", "--events=jsonl", "--user", "root"])
            .env("IRLUME_SOCKET", &socket)
            .env("XDG_RUNTIME_DIR", &dir)
            .output()
            .unwrap();
        let request: Value = serde_json::from_str(&server.join().unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(
            output.stderr.is_empty(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let events: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2]["event"], "error");
        assert_eq!(events[2]["terminal"], true);
        assert_eq!(events[2]["error"]["code"], code);
        assert_eq!(events[2]["error"]["retryable"], retryable);
        // Every published failure code carries exactly one action line
        // (daemon prose stays private), so both cases must have a message.
        let message = events[2]["error"]["message"].as_str().unwrap();
        assert!(!message.is_empty(), "code {code} lost its action line");
        if code == "camera-busy" {
            assert!(message.contains("Close any app"));
        }
        assert!(!serde_json::to_string(&events)
            .unwrap()
            .contains("private fixture"));
        assert_eq!(request["VerifyTest"]["structured_errors"], true);
        assert_eq!(request["VerifyTest"]["user"], "root");
        assert!(request["VerifyTest"].get("service").is_none());
    }
}

#[test]
fn auth_startup_timed_out_is_typed_non_retryable_with_action_message() {
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("irlume-auth-startup-to-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let socket = dir.join("daemon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let reply = serde_json::json!({
        "OperationError": {
            "code": "startup-timed-out",
            "retryable": false,
            "cause": "startup-timed-out"
        }
    });
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut request)
            .unwrap();
        writeln!(stream, "{reply}").unwrap();
        request
    });
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["auth", "test", "--events=jsonl", "--user", "root"])
        .env("IRLUME_SOCKET", &socket)
        .env("XDG_RUNTIME_DIR", &dir)
        .output()
        .unwrap();
    let _ = server.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["event"], "error");
    assert_eq!(events[2]["terminal"], true);
    assert_eq!(events[2]["error"]["code"], "startup-timed-out");
    assert_eq!(events[2]["error"]["retryable"], false);
    let message = events[2]["error"]["message"].as_str().unwrap();
    assert!(!message.is_empty());
}

/// Every accepted connection gets a quick startup reply; status must not send
/// worker operations until the daemon says it is ready.
#[test]
fn status_does_not_queue_observations_while_starting() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;
    let path = std::env::temp_dir().join(format!(
        "irlume-status-starting-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let server_done = Arc::clone(&done);
    let observed = Arc::clone(&requests);
    let server = std::thread::spawn(move || {
        while !server_done.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    observed
                        .lock()
                        .unwrap()
                        .push(serde_json::from_str::<Value>(&line).unwrap());
                    let _ = stream.write_all(b"{\"Ok\":\"starting\"}\n");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--json"])
        .env("IRLUME_SOCKET", &path)
        .output()
        .unwrap();
    done.store(true, Ordering::Relaxed);
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["data"]["daemon"], "starting");
    assert_eq!(doc["data"]["enrollment"]["known"], false);
    assert_eq!(*requests.lock().unwrap(), vec![serde_json::json!("Ping")]);
}

#[test]
fn status_returns_within_one_budget_when_daemon_is_silent() {
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let path =
        std::env::temp_dir().join(format!("irlume-status-silent-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _listener = UnixListener::bind(&path).unwrap();
    let start = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--json"])
        .env("IRLUME_SOCKET", &path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let timed_out = loop {
        if child.try_wait().unwrap().is_some() {
            break false;
        }
        if start.elapsed() > Duration::from_secs(4) {
            child.kill().unwrap();
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = child.wait_with_output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        !timed_out,
        "status restarted or exceeded its observation budget"
    );
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["data"]["daemon"], "unreachable");
    assert_eq!(doc["data"]["enrollment"]["known"], false);
    assert_eq!(doc["data"]["keyring"]["known"], false);
    assert_eq!(doc["data"]["recovery"]["known"], false);
}

/// Upgrade compatibility must not turn status polling into live PCR diagnosis.
#[test]
fn status_uses_one_health_and_cheap_old_daemon_fallback() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;
    let path =
        std::env::temp_dir().join(format!("irlume-status-compat-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let server_done = Arc::clone(&done);
    let observed = Arc::clone(&requests);
    let server = std::thread::spawn(move || {
        while !server_done.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let reply = if request == serde_json::json!("Ping") {
                        serde_json::json!("Pong")
                    } else if request.get("HasSealedPassword").is_some() {
                        serde_json::json!({ "HasPassword": true })
                    } else {
                        serde_json::json!({ "Error": "unsupported observation" })
                    };
                    observed.lock().unwrap().push(request);
                    let mut line = serde_json::to_vec(&reply).unwrap();
                    line.push(b'\n');
                    let _ = stream.write_all(&line);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["status", "--json"])
        .env("IRLUME_SOCKET", &path)
        .output()
        .unwrap();
    done.store(true, Ordering::Relaxed);
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["data"]["daemon"], "running");
    assert_eq!(doc["data"]["enrollment"]["known"], false);
    assert_eq!(
        doc["data"]["keyring"],
        serde_json::json!({"known":true,"armed":true,"policy":null})
    );
    let names: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            r.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| r.as_object().unwrap().keys().next().unwrap().clone())
        })
        .collect();
    assert_eq!(
        names,
        [
            "Ping",
            "Health",
            "KeyringMetadata",
            "HasSealedPassword",
            "RecoveryStatus",
            "ListProfiles"
        ]
    );
}

#[test]
fn auth_test_streams_tier_omits_refusal_on_grant_and_falls_back_on_old_daemon() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let runtime_dir =
        std::env::temp_dir().join(format!("irlume-auth-test-rt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Case 1: modern daemon answers VerifyTest with tier="convenience" and granted=true.
    let sock1 = runtime_dir.join("modern.sock");
    let listener1 = UnixListener::bind(&sock1).unwrap();
    let server1 = std::thread::spawn(move || {
        let (mut stream, _) = listener1.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        assert!(
            req.get("VerifyTest").is_some(),
            "must send VerifyTest: {req}"
        );
        stream
            .write_all(
                b"{\"AuthResult\":{\"granted\":true,\"score\":0.95,\"live\":true,\"reason\":\"match (rgb)\",\"tier\":\"convenience\"}}\n",
            )
            .unwrap();
    });
    let out1 = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["auth", "test", "--events=jsonl"])
        .env("IRLUME_SOCKET", &sock1)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server1.join().unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let lines1: Vec<Value> = String::from_utf8(out1.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let terminal1 = lines1.last().unwrap();
    assert_eq!(terminal1["event"], "result");
    assert_eq!(terminal1["terminal"], true);
    assert_eq!(
        terminal1["data"],
        serde_json::json!({
            "granted": true,
            "live": true,
            "reason": "granted",
            "tier": "convenience",
        })
    );
    assert!(terminal1["data"].get("refusal").is_none());

    // Case 2: older daemon rejects VerifyTest with Error("bad request") and accepts Authenticate.
    let sock2 = runtime_dir.join("legacy.sock");
    let listener2 = UnixListener::bind(&sock2).unwrap();
    let server2 = std::thread::spawn(move || {
        let (mut first, _) = listener2.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert!(req1.get("VerifyTest").is_some());
        first.write_all(b"{\"Error\":\"bad request\"}\n").unwrap();

        let (mut second, _) = listener2.accept().unwrap();
        let mut line2 = String::new();
        BufReader::new(&second).read_line(&mut line2).unwrap();
        let req2: Value = serde_json::from_str(&line2).unwrap();
        assert!(
            req2.get("Authenticate").is_some(),
            "must fall back to Authenticate: {req2}"
        );
        second
            .write_all(
                b"{\"AuthResult\":{\"granted\":true,\"score\":0.91,\"live\":true,\"reason\":\"match\"}}\n",
            )
            .unwrap();
    });
    let out2 = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["auth", "test", "--events=jsonl"])
        .env("IRLUME_SOCKET", &sock2)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server2.join().unwrap();
    let _ = std::fs::remove_dir_all(&runtime_dir);
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let lines2: Vec<Value> = String::from_utf8(out2.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let terminal2 = lines2.last().unwrap();
    assert_eq!(
        terminal2["data"],
        serde_json::json!({
            "granted": true,
            "live": true,
            "reason": "granted",
        })
    );
    assert!(terminal2["data"].get("refusal").is_none());
    assert!(terminal2["data"].get("tier").is_none());
}

#[test]
fn camera_diagnostics_json_surfaces_additive_startup_and_warmup_and_survives_older_daemon() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let runtime_dir =
        std::env::temp_dir().join(format!("irlume-diag-timing-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();

    // Case 1: newer daemon returns --concurrent --compare-formats with startup/warmup fields.
    let sock1 = runtime_dir.join("new.sock");
    let listener1 = UnixListener::bind(&sock1).unwrap();
    let server1 = std::thread::spawn(move || {
        let (mut conn, _) = listener1.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&conn).read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        let opts = &req["CameraDiagnosticsWithOptions"];
        assert_eq!(opts["concurrent"], true);
        assert_eq!(opts["compare_formats"], true);
        let reply = serde_json::json!({
            "CameraDiagnostics": {
                "rgb": {
                    "known": true,
                    "state": "fail",
                    "evidence": {
                        "role": "rgb",
                        "requested_num": 1, "requested_den": 30,
                        "accepted_num": 1, "accepted_den": 30,
                        "floor_num": 15, "floor_den": 2,
                        "tolerance_percent": 98,
                        "window_count": 30, "window_span_us": 4_020_000,
                        "delivered_num": 7455, "delivered_den": 1000,
                        "meets_floor": false,
                        "sequence_gap": 0, "cumulative_drops": 0,
                        "clock": "monotonic", "source": "end_of_frame",
                        "latest_timestamp_us": 5_000_000, "stream_epoch": 1,
                        "fourcc": "YUYV", "width": 640, "height": 480,
                        "startup_ms": 185, "ae_warmup_frames": 6, "ae_warmup_ms": 802
                    }
                },
                "ir": {
                    "known": true,
                    "state": "measured",
                    "evidence": {
                        "role": "ir",
                        "requested_num": 1, "requested_den": 15,
                        "accepted_num": 1, "accepted_den": 15,
                        "floor_num": 15, "floor_den": 1,
                        "tolerance_percent": 98,
                        "window_count": 30, "window_span_us": 2_000_000,
                        "delivered_num": 15, "delivered_den": 1,
                        "meets_floor": true,
                        "sequence_gap": 0, "cumulative_drops": 0,
                        "clock": "monotonic", "source": "end_of_frame",
                        "latest_timestamp_us": 5_010_000, "stream_epoch": 1,
                        "fourcc": "GREY", "width": 640, "height": 360,
                        "startup_ms": 118, "ae_warmup_frames": 4, "ae_warmup_ms": 267
                    }
                },
                "skew_us": 10_000,
                "capture_strategy": "concurrent",
                "illumination": null,
                "comparisons": [
                    {
                        "rgb_format": "YUYV",
                        "rgb": {
                            "known": true,
                            "state": "fail",
                            "evidence": {
                                "role": "rgb",
                                "requested_num": 1, "requested_den": 30,
                                "accepted_num": 1, "accepted_den": 30,
                                "floor_num": 15, "floor_den": 2,
                                "tolerance_percent": 98,
                                "window_count": 30, "window_span_us": 4_020_000,
                                "delivered_num": 7455, "delivered_den": 1000,
                                "meets_floor": false,
                                "sequence_gap": 0, "cumulative_drops": 0,
                                "clock": "monotonic", "source": "end_of_frame",
                                "latest_timestamp_us": 5_000_000, "stream_epoch": 1,
                                "fourcc": "YUYV", "width": 640, "height": 480,
                                "startup_ms": 185, "ae_warmup_frames": 6, "ae_warmup_ms": 802
                            }
                        },
                        "ir": {
                            "known": true,
                            "state": "measured",
                            "evidence": {
                                "role": "ir",
                                "requested_num": 1, "requested_den": 15,
                                "accepted_num": 1, "accepted_den": 15,
                                "floor_num": 15, "floor_den": 1,
                                "tolerance_percent": 98,
                                "window_count": 30, "window_span_us": 2_000_000,
                                "delivered_num": 15, "delivered_den": 1,
                                "meets_floor": true,
                                "sequence_gap": 0, "cumulative_drops": 0,
                                "clock": "monotonic", "source": "end_of_frame",
                                "latest_timestamp_us": 5_010_000, "stream_epoch": 1,
                                "fourcc": "GREY", "width": 640, "height": 360,
                                "startup_ms": 118, "ae_warmup_frames": 4, "ae_warmup_ms": 267
                            }
                        },
                        "skew_us": 10_000,
                        "capture_strategy": "concurrent",
                        "illumination": null
                    },
                    {
                        "rgb_format": "MJPG",
                        "rgb": {
                            "known": true,
                            "state": "measured",
                            "evidence": {
                                "role": "rgb",
                                "requested_num": 1, "requested_den": 30,
                                "accepted_num": 1, "accepted_den": 30,
                                "floor_num": 15, "floor_den": 2,
                                "tolerance_percent": 98,
                                "window_count": 30, "window_span_us": 1_000_000,
                                "delivered_num": 30, "delivered_den": 1,
                                "meets_floor": true,
                                "sequence_gap": 0, "cumulative_drops": 0,
                                "clock": "monotonic", "source": "end_of_frame",
                                "latest_timestamp_us": 7_000_000, "stream_epoch": 1,
                                "fourcc": "MJPG", "width": 640, "height": 480,
                                "startup_ms": 132, "ae_warmup_frames": 6, "ae_warmup_ms": 201
                            }
                        },
                        "ir": {
                            "known": true,
                            "state": "measured",
                            "evidence": {
                                "role": "ir",
                                "requested_num": 1, "requested_den": 15,
                                "accepted_num": 1, "accepted_den": 15,
                                "floor_num": 15, "floor_den": 1,
                                "tolerance_percent": 98,
                                "window_count": 30, "window_span_us": 2_000_000,
                                "delivered_num": 15, "delivered_den": 1,
                                "meets_floor": true,
                                "sequence_gap": 0, "cumulative_drops": 0,
                                "clock": "monotonic", "source": "end_of_frame",
                                "latest_timestamp_us": 7_008_000, "stream_epoch": 1,
                                "fourcc": "GREY", "width": 640, "height": 360,
                                "startup_ms": 115, "ae_warmup_frames": 4, "ae_warmup_ms": 265
                            }
                        },
                        "skew_us": 8_000,
                        "capture_strategy": "concurrent",
                        "illumination": null
                    }
                ]
            }
        });
        writeln!(conn, "{reply}").unwrap();
    });
    let out1 = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args([
            "camera",
            "diagnostics",
            "--concurrent",
            "--compare-formats",
            "--json",
        ])
        .env("IRLUME_SOCKET", &sock1)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server1.join().unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let doc1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(doc1["command"], "camera.diagnostics");
    assert_eq!(doc1["ok"], true);
    assert_eq!(doc1["data"]["rgb"]["evidence"]["startup_ms"], 185);
    assert_eq!(doc1["data"]["rgb"]["evidence"]["ae_warmup_frames"], 6);
    assert_eq!(doc1["data"]["rgb"]["evidence"]["ae_warmup_ms"], 802);
    assert_eq!(
        doc1["data"]["comparisons"][1]["rgb"]["evidence"]["startup_ms"],
        132
    );
    assert_eq!(
        doc1["data"]["comparisons"][1]["rgb"]["evidence"]["ae_warmup_ms"],
        201
    );
    assert_eq!(
        doc1["data"]["comparisons"][1]["ir"]["evidence"]["ae_warmup_frames"],
        4
    );

    // Case 2: older daemon rejects CameraDiagnosticsWithOptions with
    // Error("bad request") and omits startup_ms / ae_warmup_frames / ae_warmup_ms
    // on the legacy fallback; CLI falls back once and deserializes cleanly.
    let sock2 = runtime_dir.join("legacy.sock");
    let listener2 = UnixListener::bind(&sock2).unwrap();
    let server2 = std::thread::spawn(move || {
        let (mut first, _) = listener2.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(
            req1["CameraDiagnosticsWithOptions"]["structured_errors"],
            true
        );
        writeln!(first, "{{\"Error\":\"bad request\"}}").unwrap();

        let (mut conn, _) = listener2.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&conn).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "\"CameraDiagnostics\"");
        let reply = serde_json::json!({
            "CameraDiagnostics": {
                "rgb": {
                    "known": true,
                    "state": "measured",
                    "evidence": {
                        "role": "rgb",
                        "requested_num": 1, "requested_den": 30,
                        "accepted_num": 1, "accepted_den": 30,
                        "floor_num": 15, "floor_den": 2,
                        "tolerance_percent": 98,
                        "window_count": 30, "window_span_us": 1_000_000,
                        "delivered_num": 30, "delivered_den": 1,
                        "meets_floor": true,
                        "sequence_gap": 0, "cumulative_drops": 0,
                        "clock": "monotonic", "source": "end_of_frame",
                        "latest_timestamp_us": 4_000_000, "stream_epoch": 1
                    }
                },
                "ir": { "known": false, "state": "missing" },
                "skew_us": null,
                "capture_strategy": "burst",
                "illumination": null
            }
        });
        writeln!(conn, "{reply}").unwrap();
    });
    let out2 = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &sock2)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server2.join().unwrap();
    let _ = std::fs::remove_dir_all(&runtime_dir);
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let doc2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    let ev2 = &doc2["data"]["rgb"]["evidence"];
    assert!(ev2.get("startup_ms").is_none(), "{ev2}");
    assert!(ev2.get("ae_warmup_frames").is_none(), "{ev2}");
    assert!(ev2.get("ae_warmup_ms").is_none(), "{ev2}");
    assert!(doc2["data"]["rgb"].get("rgb_controls").is_none());
    assert!(doc2["data"]["ir"].get("rgb_controls").is_none());
}

#[test]
fn camera_diagnostics_json_and_human_surface_additive_rgb_controls_and_survive_older_daemon() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let runtime_dir =
        std::env::temp_dir().join(format!("irlume-diag-rgb-ctrls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();

    let sock = runtime_dir.join("rgb-ctrls.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        for idx in 0..2 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line).unwrap();
            if idx == 0 {
                let req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(
                    req["CameraDiagnosticsWithOptions"]["structured_errors"],
                    true
                );
            } else {
                assert_eq!(line.trim(), "\"CameraDiagnostics\"");
            }
            let reply = serde_json::json!({
                "CameraDiagnostics": {
                    "rgb": {
                        "known": true,
                        "state": "measured",
                        "evidence": {
                            "role": "rgb",
                            "requested_num": 1, "requested_den": 30,
                            "accepted_num": 1, "accepted_den": 30,
                            "floor_num": 15, "floor_den": 2,
                            "tolerance_percent": 98,
                            "window_count": 30, "window_span_us": 1_000_000,
                            "delivered_num": 30, "delivered_den": 1,
                            "meets_floor": true,
                            "sequence_gap": 0, "cumulative_drops": 0,
                            "clock": "monotonic", "source": "end_of_frame",
                            "latest_timestamp_us": 4_000_000, "stream_epoch": 1,
                            "fourcc": "YUYV", "width": 640, "height": 480
                        },
                        "rgb_controls": [
                            {
                                "key": "blc",
                                "kind": "integer",
                                "current": 1,
                                "default": 1,
                                "minimum": 0,
                                "maximum": 2,
                                "step": 1
                            },
                            {
                                "key": "ae_prio",
                                "kind": "boolean",
                                "current": 1,
                                "default": 0,
                                "minimum": 0,
                                "maximum": 1,
                                "step": 1
                            },
                            {
                                "key": "af",
                                "kind": "boolean",
                                "current": null,
                                "default": 1,
                                "minimum": 0,
                                "maximum": 1,
                                "step": 1,
                                "flags": ["disabled", "grabbed"]
                            }
                        ]
                    },
                    "ir": { "known": false, "state": "missing" },
                    "skew_us": null,
                    "capture_strategy": "burst",
                    "illumination": null
                }
            });
            writeln!(conn, "{reply}").unwrap();
        }
    });

    let json_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &sock)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let ctrls = doc["data"]["rgb"]["rgb_controls"].as_array().unwrap();
    assert_eq!(ctrls.len(), 3);
    assert_eq!(ctrls[0]["key"], "blc");
    assert_eq!(ctrls[0]["kind"], "integer");
    assert_eq!(ctrls[0]["current"], 1);
    assert!(ctrls[0].get("flags").is_none());
    assert_eq!(ctrls[2]["key"], "af");
    assert!(ctrls[2]["current"].is_null());
    assert_eq!(
        ctrls[2]["flags"],
        serde_json::json!(["disabled", "grabbed"])
    );
    assert!(doc["data"]["ir"].get("rgb_controls").is_none());

    let human_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics"])
        .env("IRLUME_SOCKET", &sock)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        human_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        human.contains(
            "  RGB controls (pre-tune): blc=1(def=1,0..=2) ae_prio=1(def=0,0..=1) af=?(def=1,0..=1,flags=disabled|grabbed)\n"
        ),
        "{human}"
    );
    assert!(!human.contains("/dev/video"));
    assert!(!human.contains('\u{2014}'));

    // Older daemon omitting rgb_controls: both --json and human mode succeed
    // cleanly without emitting rgb_controls or the pre-tune human line.
    let legacy_sock = runtime_dir.join("legacy-rgb-ctrls.sock");
    let legacy_listener = UnixListener::bind(&legacy_sock).unwrap();
    let legacy_server = std::thread::spawn(move || {
        // First connection: --json sends CameraDiagnosticsWithOptions; older daemon rejects it.
        let (mut first, _) = legacy_listener.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(
            req1["CameraDiagnosticsWithOptions"]["structured_errors"],
            true
        );
        writeln!(first, "{{\"Error\":\"bad request\"}}").unwrap();

        // Next two connections: fallback from --json, then human mode.
        for _ in 0..2 {
            let (mut conn, _) = legacy_listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "\"CameraDiagnostics\"");
            let reply = serde_json::json!({
                "CameraDiagnostics": {
                    "rgb": {
                        "known": true,
                        "state": "measured",
                        "evidence": {
                            "role": "rgb",
                            "requested_num": 1, "requested_den": 30,
                            "accepted_num": 1, "accepted_den": 30,
                            "floor_num": 15, "floor_den": 2,
                            "tolerance_percent": 98,
                            "window_count": 30, "window_span_us": 1_000_000,
                            "delivered_num": 30, "delivered_den": 1,
                            "meets_floor": true,
                            "sequence_gap": 0, "cumulative_drops": 0,
                            "clock": "monotonic", "source": "end_of_frame",
                            "latest_timestamp_us": 4_000_000, "stream_epoch": 1
                        }
                    },
                    "ir": { "known": false, "state": "missing" },
                    "skew_us": null,
                    "capture_strategy": "burst",
                    "illumination": null
                }
            });
            writeln!(conn, "{reply}").unwrap();
        }
    });

    let legacy_json_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &legacy_sock)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    assert!(
        legacy_json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&legacy_json_out.stderr)
    );
    let legacy_doc: Value = serde_json::from_slice(&legacy_json_out.stdout).unwrap();
    assert!(legacy_doc["data"]["rgb"].get("rgb_controls").is_none());
    assert!(legacy_doc["data"]["ir"].get("rgb_controls").is_none());

    let legacy_human_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics"])
        .env("IRLUME_SOCKET", &legacy_sock)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .output()
        .unwrap();
    legacy_server.join().unwrap();
    let _ = std::fs::remove_dir_all(&runtime_dir);
    assert!(
        legacy_human_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&legacy_human_out.stderr)
    );
    let legacy_human = String::from_utf8_lossy(&legacy_human_out.stdout);
    assert!(
        legacy_human.contains("RGB: measured | 30.00 fps delivered"),
        "{legacy_human}"
    );
    assert!(
        !legacy_human.contains("RGB controls (pre-tune):"),
        "{legacy_human}"
    );
    assert!(!legacy_human.contains("/dev/video"));
    assert!(!legacy_human.contains('\u{2014}'));
}

#[test]
fn config_list_and_get_json_follow_contract_1_and_refuse_invalid_usage_and_contracts() {
    let root = std::env::temp_dir().join(format!("irlume-config-machine-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cfg_dir = root.join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("settings.conf"), "rgb_blc=0\ngrace_ms=7000\n").unwrap();

    let run_machine = |argv: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(argv)
            .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
            .env("IRLUME_CONFIG_DIR", &cfg_dir)
            .env_remove("IRLUME_RGB_BLC")
            .env_remove("IRLUME_RGB_BLC_POLICY")
            .env_remove("IRLUME_PROFILE_RGB_BLC")
            .env_remove("IRLUME_GRACE_MS")
            .env_remove("IRLUME_IR_FACE_ROI_PROACTIVE")
            .output()
            .expect("run irlume")
    };

    // 1. `config list --json` (default contract 1) and explicit `--contract 1` + `--section`.
    for (argv, expected_section, expected_len) in [
        (vec!["config", "list", "--json"], "all", 23usize),
        (
            vec!["config", "list", "--json", "--contract", "1"],
            "all",
            23usize,
        ),
        (
            vec![
                "config",
                "list",
                "--section",
                "camera",
                "--json",
                "--contract",
                "1",
            ],
            "camera",
            16usize,
        ),
        (
            vec![
                "config",
                "--contract",
                "1",
                "list",
                "--section=settings",
                "--json",
            ],
            "settings",
            7usize,
        ),
    ] {
        let out = run_machine(&argv);
        assert!(
            out.status.success(),
            "argv={argv:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "argv={argv:?}");
        assert_eq!(
            out.stdout.iter().filter(|&&b| b == b'\n').count(),
            1,
            "argv={argv:?}"
        );
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["contract_version"], 1);
        assert_eq!(doc["command"], "config.list");
        assert_eq!(doc["ok"], true);
        assert!(doc.get("error").is_none());
        assert_eq!(doc["data"]["origin"], "local_daemon_unavailable");
        assert_eq!(doc["data"]["file_state"], "readable");
        assert_eq!(doc["data"]["section"], expected_section);
        assert_eq!(
            doc["data"]["settings"].as_array().unwrap().len(),
            expected_len
        );
    }

    // 2. `config get <key> --json` (omitted contract and explicit `--contract 1`).
    for argv in [
        vec!["config", "get", "rgb_blc", "--json"],
        vec!["config", "get", "rgb_blc", "--json", "--contract", "1"],
        vec!["config", "--contract", "1", "get", "rgb_blc", "--json"],
    ] {
        let out = run_machine(&argv);
        assert!(
            out.status.success(),
            "argv={argv:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "argv={argv:?}");
        assert_eq!(out.stdout.iter().filter(|&&b| b == b'\n').count(), 1);
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["contract_version"], 1);
        assert_eq!(doc["command"], "config.get");
        assert_eq!(doc["ok"], true);
        assert!(doc.get("error").is_none());
        assert_eq!(doc["data"]["origin"], "local_daemon_unavailable");
        assert_eq!(doc["data"]["file_state"], "readable");
        assert_eq!(doc["data"]["setting"]["key"], "rgb_blc");
        assert_eq!(doc["data"]["setting"]["source"], "file");
        assert_eq!(doc["data"]["setting"]["effective_value"], "0");
    }

    let proactive_out = run_machine(&["config", "get", "ir_face_roi_proactive", "--json"]);
    assert!(
        proactive_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&proactive_out.stderr)
    );
    assert!(proactive_out.stderr.is_empty());
    let proactive_doc: Value = serde_json::from_slice(&proactive_out.stdout).expect("valid JSON");
    assert_eq!(proactive_doc["command"], "config.get");
    assert_eq!(proactive_doc["ok"], true);
    assert_eq!(
        proactive_doc["data"]["setting"]["key"],
        "ir_face_roi_proactive"
    );
    assert_eq!(proactive_doc["data"]["setting"]["section"], "camera");
    assert_eq!(proactive_doc["data"]["setting"]["category"], "camera_ir");
    assert_eq!(
        proactive_doc["data"]["setting"]["env_var"],
        "IRLUME_IR_FACE_ROI_PROACTIVE"
    );
    assert_eq!(proactive_doc["data"]["setting"]["source"], "default");
    assert_eq!(proactive_doc["data"]["setting"]["effective_value"], "1");

    let blc_policy_out = run_machine(&["config", "get", "rgb_blc_policy", "--json"]);
    assert!(
        blc_policy_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&blc_policy_out.stderr)
    );
    assert!(blc_policy_out.stderr.is_empty());
    let blc_policy_doc: Value = serde_json::from_slice(&blc_policy_out.stdout).expect("valid JSON");
    assert_eq!(blc_policy_doc["command"], "config.get");
    assert_eq!(blc_policy_doc["ok"], true);
    assert_eq!(blc_policy_doc["data"]["setting"]["key"], "rgb_blc_policy");
    assert_eq!(blc_policy_doc["data"]["setting"]["section"], "camera");
    assert_eq!(blc_policy_doc["data"]["setting"]["category"], "camera_rgb");
    assert_eq!(blc_policy_doc["data"]["setting"]["value_kind"], "enum");
    assert_eq!(
        blc_policy_doc["data"]["setting"]["env_var"],
        "IRLUME_RGB_BLC_POLICY"
    );
    assert_eq!(blc_policy_doc["data"]["setting"]["source"], "default");
    assert_eq!(blc_policy_doc["data"]["setting"]["effective_value"], "auto");
    assert_eq!(blc_policy_doc["data"]["setting"]["default_value"], "auto");
    assert_eq!(blc_policy_doc["data"]["setting"]["fail_closed"], false);

    let profile_blc_out = run_machine(&["config", "get", "profile_rgb_blc", "--json"]);
    assert!(
        profile_blc_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&profile_blc_out.stderr)
    );
    assert!(profile_blc_out.stderr.is_empty());
    let profile_blc_doc: Value =
        serde_json::from_slice(&profile_blc_out.stdout).expect("valid JSON");
    assert_eq!(profile_blc_doc["command"], "config.get");
    assert_eq!(profile_blc_doc["ok"], true);
    assert_eq!(profile_blc_doc["data"]["setting"]["key"], "profile_rgb_blc");
    assert_eq!(profile_blc_doc["data"]["setting"]["section"], "camera");
    assert_eq!(profile_blc_doc["data"]["setting"]["category"], "camera_rgb");
    assert_eq!(profile_blc_doc["data"]["setting"]["value_kind"], "enum");
    assert_eq!(
        profile_blc_doc["data"]["setting"]["env_var"],
        "IRLUME_PROFILE_RGB_BLC"
    );
    assert_eq!(profile_blc_doc["data"]["setting"]["source"], "default");
    assert_eq!(
        profile_blc_doc["data"]["setting"]["effective_value"],
        "auto"
    );
    assert_eq!(profile_blc_doc["data"]["setting"]["default_value"], "auto");
    assert_eq!(profile_blc_doc["data"]["setting"]["fail_closed"], false);
    assert_eq!(proactive_doc["data"]["setting"]["default_value"], "1");

    // 3. Unsupported contracts and invalid usage emit structured Contract 1 errors with empty stderr.
    for (argv, expected_cmd, expected_code) in [
        (
            vec!["config", "list", "--json", "--contract", "99"],
            "config.list",
            "unsupported-contract",
        ),
        (
            vec!["config", "--contract", "99", "list", "--json"],
            "config.list",
            "unsupported-contract",
        ),
        (
            vec!["config", "get", "rgb_blc", "--json", "--contract", "99"],
            "config.get",
            "unsupported-contract",
        ),
        (
            vec!["config", "--contract", "99", "get", "rgb_blc", "--json"],
            "config.get",
            "unsupported-contract",
        ),
        (
            vec!["config", "list", "--json", "--contract", "not-a-number"],
            "config.list",
            "usage-error",
        ),
        (
            vec!["config", "list", "--section", "bogus", "--json"],
            "config.list",
            "usage-error",
        ),
        (
            vec!["config", "list", "--json", "--unexpected-flag"],
            "config.list",
            "usage-error",
        ),
        (
            vec!["config", "get", "unknown_setting_key", "--json"],
            "config.get",
            "usage-error",
        ),
        (vec!["config", "get", "--json"], "config.get", "usage-error"),
        (
            vec!["config", "get", "list", "--json"],
            "config.get",
            "usage-error",
        ),
    ] {
        let out = run_machine(&argv);
        assert_eq!(
            out.status.code(),
            Some(2),
            "argv={argv:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "argv={argv:?} stderr must be empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout.iter().filter(|&&b| b == b'\n').count(), 1);
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["contract_version"], 1);
        assert_eq!(doc["command"], expected_cmd, "argv={argv:?}");
        assert_eq!(doc["ok"], false, "argv={argv:?}");
        assert!(doc.get("data").is_none(), "argv={argv:?}");
        assert_eq!(doc["error"]["code"], expected_code, "argv={argv:?}");
        assert_eq!(doc["error"]["retryable"], false, "argv={argv:?}");
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn camera_census_and_diagnostics_accept_contract_before_subcommand() {
    let dead_sock = std::env::temp_dir().join(format!(
        "irlume-cam-contract-dead-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&dead_sock);
    let run_machine = |argv: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(argv)
            .env("IRLUME_SOCKET", &dead_sock)
            .output()
            .expect("run irlume")
    };

    // Unsupported contract before subcommand must route to the machine handler
    // and emit structured JSON with empty stderr (exit 2).
    for (argv, expected_cmd) in [
        (
            vec!["camera", "--contract", "999", "census", "--json"],
            "camera.census",
        ),
        (
            vec!["camera", "--contract", "999", "diagnostics", "--json"],
            "camera.diagnostics",
        ),
    ] {
        let out = run_machine(&argv);
        assert_eq!(
            out.status.code(),
            Some(2),
            "argv={argv:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "argv={argv:?} stderr must be empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["contract_version"], 1);
        assert_eq!(doc["command"], expected_cmd);
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "unsupported-contract");
    }

    // Agreed contract 1 before `census` succeeds with contract 1 JSON.
    let census_out = run_machine(&["camera", "--contract", "1", "census", "--json"]);
    assert_eq!(
        census_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&census_out.stdout),
        String::from_utf8_lossy(&census_out.stderr)
    );
    assert!(census_out.stderr.is_empty());
    let census_doc: Value = serde_json::from_slice(&census_out.stdout).expect("valid JSON");
    assert_eq!(census_doc["contract_version"], 1);
    assert_eq!(census_doc["command"], "camera.census");
    assert_eq!(census_doc["ok"], true);

    // Agreed contract 1 before `diagnostics` passes argument validation (reaches
    // daemon-unavailable against dead socket rather than failing with usage-error).
    let diag_out = run_machine(&["camera", "--contract", "1", "diagnostics", "--json"]);
    assert_eq!(
        diag_out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&diag_out.stdout),
        String::from_utf8_lossy(&diag_out.stderr)
    );
    assert!(diag_out.stderr.is_empty());
    let diag_doc: Value = serde_json::from_slice(&diag_out.stdout).expect("valid JSON");
    assert_eq!(diag_doc["contract_version"], 1);
    assert_eq!(diag_doc["command"], "camera.diagnostics");
    assert_eq!(diag_doc["ok"], false);
    assert_eq!(diag_doc["error"]["code"], "daemon-unavailable");
}

#[test]
fn camera_diagnostics_rejects_contract_value_injection_and_equals_contract_consistently() {
    let dead_sock = std::env::temp_dir().join(format!(
        "irlume-cam-contract-inject-dead-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&dead_sock);
    let run_machine = |argv: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(argv)
            .env("IRLUME_SOCKET", &dead_sock)
            .output()
            .expect("run irlume")
    };

    // 1. `--rgb-format --contract 1 mjpg` must NOT splice `--contract 1` out and
    //    accept `mjpg`; same for `--section --contract 1 camera` on `config list`.
    // 2. `--contract=...` forms must be rejected consistently as usage-error
    //    across every machine command (docs/reference/MACHINE-API.md specifies
    //    space-separated `--contract N` only).
    for (argv, expected_cmd) in [
        (
            vec![
                "camera",
                "diagnostics",
                "--rgb-format",
                "--contract",
                "1",
                "mjpg",
                "--json",
            ],
            "camera.diagnostics",
        ),
        (
            vec![
                "camera",
                "diagnostics",
                "--rgb-format",
                "--contract",
                "999",
                "mjpg",
                "--json",
            ],
            "camera.diagnostics",
        ),
        (
            vec!["camera", "diagnostics", "--json", "--contract=1"],
            "camera.diagnostics",
        ),
        (
            vec!["camera", "diagnostics", "--json", "--contract=999"],
            "camera.diagnostics",
        ),
        (
            vec!["camera", "diagnostics", "--json", "--contract="],
            "camera.diagnostics",
        ),
        (
            vec!["camera", "--contract=999", "census", "--json"],
            "camera.census",
        ),
        (
            vec!["camera", "--contract=1", "diagnostics", "--json"],
            "camera.diagnostics",
        ),
        (
            vec![
                "config",
                "list",
                "--section",
                "--contract",
                "1",
                "camera",
                "--json",
            ],
            "config.list",
        ),
    ] {
        let out = run_machine(&argv);
        assert_eq!(
            out.status.code(),
            Some(2),
            "argv={argv:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "argv={argv:?} stderr must be empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["contract_version"], 1, "argv={argv:?}");
        assert_eq!(doc["command"], expected_cmd, "argv={argv:?}");
        assert_eq!(doc["ok"], false, "argv={argv:?}");
        assert_eq!(doc["error"]["code"], "usage-error", "argv={argv:?}");
    }

    // Valid valued flag followed by `--contract 1` still negotiates and parses cleanly
    // (reaching daemon-unavailable against dead_sock rather than usage-error).
    let valid = run_machine(&[
        "camera",
        "diagnostics",
        "--rgb-format",
        "mjpg",
        "--contract",
        "1",
        "--json",
    ]);
    assert_eq!(valid.status.code(), Some(1));
    assert!(valid.stderr.is_empty());
    let valid_doc: Value = serde_json::from_slice(&valid.stdout).expect("valid JSON");
    assert_eq!(valid_doc["command"], "camera.diagnostics");
    assert_eq!(valid_doc["error"]["code"], "daemon-unavailable");
}

struct MachineLoginFixture {
    root: std::path::PathBuf,
    etc_pam: std::path::PathBuf,
    vendor_pam: std::path::PathBuf,
    etc_irlume: std::path::PathBuf,
    etc_irlume_read_only: bool,
    pam_security: std::path::PathBuf,
    with_pam_module: bool,
    sock: std::path::PathBuf,
    os_release: std::path::PathBuf,
    tools: Vec<&'static str>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl MachineLoginFixture {
    const SDDM_STOCK: &'static str = "auth required pam_nologin.so\nauth include system-auth\naccount include system-auth\nsession include system-auth\n";
    const SYSTEM_AUTH: &'static str = "auth required pam_unix.so\naccount required pam_permit.so\nsession optional pam_permit.so\n";

    fn new(tag: &str) -> Self {
        use std::io::{BufRead as _, Write as _};
        let nonce: u64 = rand::random();
        let root = std::env::temp_dir().join(format!(
            "irlume-machine-{tag}-{}-{nonce:016x}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let etc_pam = root.join("etc-pam");
        let vendor_pam = root.join("vendor-pam");
        let etc_irlume = root.join("etc-irlume");
        for dir in [
            root.join("work"),
            root.join("bin"),
            root.join("cfg"),
            root.join("state"),
            root.join("keyring"),
            etc_pam.clone(),
            vendor_pam.clone(),
            etc_irlume.clone(),
        ] {
            std::fs::create_dir_all(&dir).expect("create sandbox dir");
        }
        let pam_security = support::stub_pam_security_dir(&root);
        let os_release = root.join("os-release");
        std::fs::write(&os_release, "NAME=\"Arch Linux\"\nID=arch\n").expect("os-release");
        std::fs::write(etc_pam.join("system-auth"), Self::SYSTEM_AUTH).expect("system-auth");
        std::fs::write(etc_pam.join("sddm"), Self::SDDM_STOCK).expect("sddm");

        // Bind under `/tmp` with a short unique filename so deep `TMPDIR`
        // prefixes never overflow the 108-byte `sockaddr_un.sun_path` limit.
        let sock_nonce: u32 = rand::random();
        let sock = std::path::PathBuf::from(format!(
            "/tmp/irlume-m-{}-{sock_nonce:08x}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::clone(&stop);

        // Serve a healthy secure-tier IR+RGB daemon on the fixture socket so
        // `wants().face_login` is true and `reconcile` can run cleanly.
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind sock");
        let server = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_flag.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = stream else { break };
                let mut line = String::new();
                if std::io::BufReader::new(&stream)
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<irlume_common::Request>(&line) else {
                    continue;
                };
                let resp = match req {
                    irlume_common::Request::Health => irlume_common::Response::Health {
                        tier: "secure".into(),
                        rgb_dev: Some("/dev/video91".into()),
                        ir_dev: Some("/dev/video92".into()),
                        mesh: true,
                        adapter: false,
                        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
                        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
                        version: env!("CARGO_PKG_VERSION").into(),
                        apparmor: None,
                        split_trust: None,
                        model_cache: None,
                        capture_blocked: None,
                        debug_logging_active: None,
                    },
                    _ => irlume_common::Response::Error("unexpected request".into()),
                };
                let mut reply = serde_json::to_string(&resp).expect("serialize reply");
                reply.push('\n');
                let _ = (&stream).write_all(reply.as_bytes());
            }
        });

        let mut fixture = Self {
            root,
            etc_pam,
            vendor_pam,
            etc_irlume,
            etc_irlume_read_only: false,
            pam_security,
            with_pam_module: true,
            sock,
            os_release,
            tools: Vec::new(),
            stop,
            server: Some(server),
        };
        fixture.fake_tool("semodule", "exit 0");
        fixture.fake_tool("systemctl", "exit 0");
        fixture.fake_tool("restorecon", "exit 0");
        fixture.fake_tool("fprintd-list", "exit 0");
        fixture.fake_tool("fprintd-verify", "exit 0");
        fixture.fake_tool("busctl", "exit 1");
        fixture
    }

    fn without_pam_module(mut self) -> Self {
        self.with_pam_module = false;
        self
    }

    fn with_read_only_etc_irlume(mut self) -> Self {
        self.etc_irlume_read_only = true;
        self
    }

    fn fake_tool(&mut self, name: &'static str, body: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.root.join("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake tool");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        if !self.tools.contains(&name) {
            self.tools.push(name);
        }
    }

    fn run(&self, args: &[&str], extra_binds: &[(&std::path::Path, &str)]) -> std::process::Output {
        let mut hidden = vec![
            "/etc/pam.d",
            "/usr/lib/pam.d",
            "/etc/systemd/system.control",
            "/etc/systemd/system",
            "/etc/systemd/system.attached",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
            "/usr/share/omarchy",
        ];
        hidden.extend_from_slice(&support::PAM_SECURITY_DIRS);
        let mut binds = vec![
            (self.etc_pam.as_path(), "/etc/pam.d"),
            (self.vendor_pam.as_path(), "/usr/lib/pam.d"),
            (self.etc_irlume.as_path(), "/etc/irlume"),
        ];
        if self.with_pam_module {
            binds.push((self.pam_security.as_path(), "/usr/lib/security"));
        }
        binds.extend_from_slice(extra_binds);
        let mut cmd = support::isolated_root_command(
            &self.root,
            env!("CARGO_BIN_EXE_irlume"),
            args,
            &self.tools,
            &hidden,
            &binds,
        );
        if self.etc_irlume_read_only {
            let mut ro_cmd = std::process::Command::new(cmd.get_program());
            let mut inserted = false;
            for arg in cmd.get_args() {
                if !inserted && arg == "--" {
                    ro_cmd.args(["--remount-ro", "/etc/irlume"]);
                    inserted = true;
                }
                ro_cmd.arg(arg);
            }
            for (k, v) in cmd.get_envs() {
                if let Some(v) = v {
                    ro_cmd.env(k, v);
                } else {
                    ro_cmd.env_remove(k);
                }
            }
            cmd = ro_cmd;
        }
        cmd.env("IRLUME_SOCKET", &self.sock)
            .env("IRLUME_OS_RELEASE", &self.os_release)
            .env("IRLUME_PAM_LOCK", self.root.join("pam-lock/pam.lock"))
            .output()
            .expect("run isolated irlume")
    }
}

impl Drop for MachineLoginFixture {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&self.sock);
        if let Some(handle) = self.server.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.sock);
        support::cleanup_sandbox(&self.root);
    }
}

/// `[T5-P2-06]`: `login status --json` selects the desktop's single `lock-screen`
/// surface dynamically across KDE fallback, Cinnamon, and Omarchy.
#[test]
fn login_status_json_selects_dynamic_lock_screen_surface_by_desktop() {
    let fixture = MachineLoginFixture::new("lock-desktops");

    let lock_id = |extra_binds: &[(&std::path::Path, &str)]| -> String {
        let out = fixture.run(&["login", "status", "--json"], extra_binds);
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        let locks: Vec<&Value> = doc["data"]["surfaces"]
            .as_array()
            .expect("surfaces")
            .iter()
            .filter(|s| s["role"] == "lock-screen")
            .collect();
        assert_eq!(locks.len(), 1, "exactly one lock-screen surface: {locks:?}");
        locks[0]["id"].as_str().expect("id").to_string()
    };

    // 1. Default (neither Omarchy nor Cinnamon): `kde`.
    assert_eq!(lock_id(&[]), "kde");

    // 2. Cinnamon lock PAM present: `cinnamon-screensaver`.
    std::fs::write(
        fixture.etc_pam.join("cinnamon-screensaver"),
        "auth include common-auth\n",
    )
    .expect("cinnamon");
    assert_eq!(lock_id(&[]), "cinnamon-screensaver");

    // 3. Omarchy directory present takes precedence: `omarchy-lock-password`.
    let omarchy_dir = fixture.root.join("omarchy-share");
    std::fs::create_dir_all(&omarchy_dir).expect("omarchy dir");
    assert_eq!(
        lock_id(&[(omarchy_dir.as_path(), "/usr/share/omarchy")]),
        "omarchy-lock-password"
    );
}

/// `[T5-P2-01]`: a zero-write plan still reports `requires_root: true`, matching
/// `login apply`'s actual non-root `not-authorized` refusal.
#[test]
fn login_plan_zero_write_requires_root_matches_non_root_apply_refusal() {
    let fixture = MachineLoginFixture::new("zero-write-root");
    // Unwired fixture: `disable` plans zero writes, yet still requires root.
    let plan_out = fixture.run(&["login", "plan", "--action", "disable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    assert!(plan_out.stderr.is_empty());
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("valid JSON");
    assert_eq!(plan["data"]["writes"], 0);
    assert_eq!(plan["data"]["requires_root"], true);

    // As a non-root caller, applying a zero-write plan must fail `not-authorized`
    // (skip only if tests are actually running as uid 0).
    // SAFETY: `geteuid` is an always-safe POSIX syscall with no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root {
        let host_plan_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["login", "plan", "--action", "disable", "--json"])
            .output()
            .expect("host plan");
        assert!(host_plan_out.status.success());
        let host_plan: Value = serde_json::from_slice(&host_plan_out.stdout).expect("valid JSON");
        assert_eq!(host_plan["data"]["requires_root"], true);
        let plan_id = host_plan["data"]["plan_id"].as_str().expect("plan_id");
        let apply_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args([
                "login",
                "apply",
                "--action",
                "disable",
                "--plan-id",
                plan_id,
                "--json",
            ])
            .output()
            .expect("non-root apply");
        assert_eq!(apply_out.status.code(), Some(1));
        assert!(apply_out.stderr.is_empty());
        let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("valid JSON");
        assert_eq!(apply_doc["ok"], false);
        assert_eq!(apply_doc["error"]["code"], "not-authorized");
    }
}

/// `[T5-P1-03]`: imperative machine login transactions (`plan`, `apply`,
/// `rollback`) refuse on NixOS with `unsupported-platform`, while read-only
/// `login status` and `login verify` stay available.
#[test]
fn login_transactions_refuse_on_nixos_while_read_only_commands_succeed() {
    let dir = std::env::temp_dir().join(format!(
        "irlume-machine-nixos-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let os_release = dir.join("os-release");
    let lock_path = dir.join("pam.lock");
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    std::fs::write(&os_release, "NAME=NixOS\nID=nixos\nVERSION_ID=\"25.11\"\n")
        .expect("os-release");

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(args)
            .env("IRLUME_OS_RELEASE", &os_release)
            .env("IRLUME_PAM_LOCK", &lock_path)
            .env("IRLUME_STATE_DIR", &state_dir)
            .output()
            .expect("run irlume")
    };

    let fake_id = "0123456789abcdef0123456789abcdef";
    for (args, expected_cmd) in [
        (
            vec!["login", "plan", "--action", "enable", "--json"],
            "login.plan",
        ),
        (
            vec!["login", "plan", "--action", "disable", "--json"],
            "login.plan",
        ),
        (
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                fake_id,
                "--json",
            ],
            "login.apply",
        ),
        (
            vec!["login", "rollback", "--transaction-id", fake_id, "--json"],
            "login.rollback",
        ),
        (
            vec![
                "login",
                "rollback",
                "--transaction-id",
                fake_id,
                "--apply",
                "--json",
            ],
            "login.rollback",
        ),
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?} out={out:?}");
        assert!(out.stderr.is_empty(), "args={args:?} stderr not empty");
        let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(doc["command"], expected_cmd);
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["error"]["code"], "unsupported-platform");
        assert_eq!(doc["error"]["retryable"], false);
        assert!(
            doc["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("NixOS")),
            "{doc}"
        );
    }
    assert!(
        !lock_path.exists(),
        "NixOS refusal must happen before acquiring the PAM lock"
    );

    // Read-only `login status` and `login verify` still operate on NixOS.
    let status_out = run(&["login", "status", "--json"]);
    assert!(status_out.status.success(), "{status_out:?}");
    assert!(status_out.stderr.is_empty());
    let status_doc: Value = serde_json::from_slice(&status_out.stdout).expect("valid JSON");
    assert_eq!(status_doc["ok"], true);

    let verify_out = run(&["login", "verify", "--transaction-id", fake_id, "--json"]);
    assert_eq!(verify_out.status.code(), Some(1));
    assert!(verify_out.stderr.is_empty());
    let verify_doc: Value = serde_json::from_slice(&verify_out.stdout).expect("valid JSON");
    assert_eq!(
        verify_doc["error"]["code"], "not-found",
        "verify must not refuse as unsupported-platform on NixOS"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `[T5-P2-02]`: dry-run `login rollback --json` consults `.progress` and omits
/// surfaces whose live and sidecar halves are already restored.
#[test]
fn login_rollback_dry_run_omits_already_restored_surfaces() {
    let dir = std::env::temp_dir().join(format!(
        "irlume-machine-rb-dryrun-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let tx_dir = dir.join("state/login-transactions");
    std::fs::create_dir_all(&tx_dir).expect("tx dir");
    let first = dir.join("sddm");
    let second = dir.join("kde");
    std::fs::write(&first, "before\n").expect("first");
    std::fs::write(&second, "wired\n").expect("second");

    use sha2::{Digest as _, Sha256};
    let wired_digest: String = Sha256::digest(b"wired\n")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let tx_id = "abcdef0123456789abcdef0123456789";
    let tx = serde_json::json!({
        "id": tx_id,
        "schema_version": 2,
        "status": "applied",
        "action": "enable",
        "plan_id": "f".repeat(32),
        "engine_version": "0.18.0",
        "surfaces": [
            {
                "id": "sddm",
                "path": first.display().to_string(),
                "change": "wire",
                "before": "before\n",
                "after_sha256": wired_digest,
            },
            {
                "id": "kde",
                "path": second.display().to_string(),
                "change": "wire",
                "before": "before\n",
                "after_sha256": wired_digest,
            }
        ]
    });
    std::fs::write(
        tx_dir.join(format!("{tx_id}.json")),
        serde_json::to_vec(&tx).unwrap(),
    )
    .expect("tx json");
    let progress = serde_json::json!({
        "started": ["sddm", "sddm\u{0}sidecar"],
        "done": ["sddm", "sddm\u{0}sidecar"]
    });
    std::fs::write(
        tx_dir.join(format!("{tx_id}.progress")),
        serde_json::to_vec(&progress).unwrap(),
    )
    .expect("progress");

    let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "rollback", "--transaction-id", tx_id, "--json"])
        .env("IRLUME_STATE_DIR", dir.join("state"))
        .output()
        .expect("run rollback preview");
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["applied"], false);
    assert_eq!(doc["data"]["would_restore"], serde_json::json!(["kde"]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `[T5-P1-01]` + `[T5-P1-04]`: full machine `plan -> apply -> verify -> rollback -> reconcile`
/// lifecycle proves machine apply writes `login-recipes.json` and `login.wired`,
/// and rolling back removes both so a subsequent `login reconcile` leaves the
/// stacks unwired instead of silently re-wiring them.
#[test]
fn login_machine_enable_persists_recipes_and_rollback_disarms_marker_for_reconcile() {
    let fixture = MachineLoginFixture::new("lifecycle");
    let marker_path = fixture.root.join("state/login.wired");
    let recipes_path = fixture.etc_irlume.join("login-recipes.json");
    assert!(!marker_path.exists());
    assert!(!recipes_path.exists());

    // 1. Plan enable.
    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    assert!(plan_out.stderr.is_empty());
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");
    assert!(plan["data"]["writes"].as_u64().unwrap() >= 1);

    // 2. Apply enable.
    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    assert!(apply_out.stderr.is_empty(), "{apply_out:?}");
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(apply_doc["ok"], true);
    let tx_id = apply_doc["data"]["transaction_id"]
        .as_str()
        .expect("transaction_id");

    // Stack is wired, self-heal marker is armed, and login-recipes.json matches sddm.
    let wired_sddm = std::fs::read_to_string(fixture.etc_pam.join("sddm")).expect("read sddm");
    assert!(wired_sddm.contains("pam_irlume.so"), "{wired_sddm}");
    assert!(marker_path.is_file(), "login.wired must be armed on enable");
    let recipes: Value =
        serde_json::from_str(&std::fs::read_to_string(&recipes_path).expect("recipes file"))
            .expect("valid recipes json");
    assert_eq!(
        recipes,
        serde_json::json!([
            { "service": "sddm", "face": true, "keyring": false, "ondemand": true }
        ])
    );

    // 3. Verify reports no drift and rollback available.
    let verify_out = fixture.run(
        &["login", "verify", "--transaction-id", tx_id, "--json"],
        &[],
    );
    assert!(verify_out.status.success(), "{verify_out:?}");
    assert!(verify_out.stderr.is_empty());
    let verify_doc: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_doc["data"]["drifted"], 0);
    assert_eq!(verify_doc["data"]["rollback_available"], true);

    // 4. Rollback --apply restores sddm, removes backup, disarms login.wired, and removes recipes.
    let rb_out = fixture.run(
        &[
            "login",
            "rollback",
            "--transaction-id",
            tx_id,
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(rb_out.status.success(), "{rb_out:?}");
    assert!(rb_out.stderr.is_empty(), "{rb_out:?}");
    let rb_doc: Value = serde_json::from_slice(&rb_out.stdout).expect("rollback json");
    assert_eq!(rb_doc["ok"], true);
    assert_eq!(rb_doc["data"]["applied"], true);
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK
    );
    assert!(!fixture.etc_pam.join("sddm.pre-irlume").exists());
    assert!(
        !marker_path.exists(),
        "rollback of enable must remove login.wired"
    );
    assert!(
        !recipes_path.exists(),
        "rollback of enable must remove newly written login-recipes.json"
    );

    // 5. Reconcile afterwards must leave the stacks unwired and login.wired absent.
    let rec_out = fixture.run(&["login", "reconcile"], &[]);
    assert!(rec_out.status.success(), "{rec_out:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "reconcile must not re-wire stacks after an enable rollback"
    );
    assert!(!marker_path.exists());
}

/// Regression for PR #1707 review: rolling back an earlier machine `enable`
/// after a separate `login enable --with-sudo --apply` wired `sudo` (outside
/// tx1's surfaces) must preserve `login.wired` so `reconcile` keeps
/// maintaining `sudo`.
#[test]
fn login_machine_rollback_preserves_marker_when_later_sudo_scope_was_wired() {
    let fixture = MachineLoginFixture::new("rollback-preserve-sudo-marker");
    let sudo_stock =
        "#%PAM-1.0\nauth include system-auth\naccount include system-auth\nsession include system-auth\n";
    std::fs::write(fixture.etc_pam.join("sudo"), sudo_stock).expect("sudo");
    let marker_path = fixture.root.join("state/login.wired");

    // 1. Machine `plan` -> `apply` enables login (`sddm` only; `sudo` untouched).
    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    let tx_id = apply_doc["data"]["transaction_id"]
        .as_str()
        .expect("transaction_id");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sudo")).unwrap(),
        sudo_stock
    );
    assert!(
        std::fs::read_to_string(&marker_path)
            .unwrap()
            .contains("with_sudo=false"),
        "tx1 should leave with_sudo=false"
    );

    // 2. Separately wire `sudo` outside tx1 (sddm stays byte-identical).
    let sudo_out = fixture.run(&["login", "enable", "--with-sudo", "--apply"], &[]);
    assert!(sudo_out.status.success(), "{sudo_out:?}");
    assert!(
        std::fs::read_to_string(fixture.etc_pam.join("sudo"))
            .unwrap()
            .contains("pam_irlume.so"),
        "sudo must now be wired"
    );
    assert!(
        std::fs::read_to_string(&marker_path)
            .unwrap()
            .contains("with_sudo=true"),
        "login.wired must now record with_sudo=true"
    );

    // 3. Roll back tx1: `sddm` reverts, `sudo` stays wired, and `login.wired`
    // is preserved rather than deleted.
    let rb_out = fixture.run(
        &[
            "login",
            "rollback",
            "--transaction-id",
            tx_id,
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(rb_out.status.success(), "{rb_out:?}");
    assert!(rb_out.stderr.is_empty(), "{rb_out:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK
    );
    assert!(
        std::fs::read_to_string(fixture.etc_pam.join("sudo"))
            .unwrap()
            .contains("pam_irlume.so"),
        "sudo outside tx1 must remain wired"
    );
    let marker_after_rb =
        std::fs::read_to_string(&marker_path).expect("login.wired must be preserved");
    assert!(
        marker_after_rb.contains("with_sudo=true"),
        "preserved login.wired must retain with_sudo=true: {marker_after_rb}"
    );
    assert!(
        marker_after_rb.contains("with_login=false"),
        "preserved login.wired must decouple rolled-back greeter intent (with_login=false): {marker_after_rb}"
    );

    // 4. Simulate a distro update stripping `/etc/pam.d/sudo`; reconcile must
    // still run and repair `sudo` WITHOUT re-wiring the rolled-back `sddm` greeter.
    std::fs::write(fixture.etc_pam.join("sudo"), sudo_stock).expect("strip sudo");
    let rec_out = fixture.run(&["login", "reconcile"], &[]);
    assert!(rec_out.status.success(), "{rec_out:?}");
    assert!(
        std::fs::read_to_string(fixture.etc_pam.join("sudo"))
            .unwrap()
            .contains("pam_irlume.so"),
        "reconcile must still maintain sudo after tx1 rollback"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "reconcile must NOT re-wire the rolled-back sddm greeter"
    );
}

/// `[T5-P1-05]`: machine `login plan` and `login apply` stay silent on stderr
/// even when an existing `.pre-irlume` backup differs from the current stack.
#[test]
fn login_machine_plan_and_apply_keep_stderr_empty_with_differing_backup() {
    let fixture = MachineLoginFixture::new("silent-backup");
    // Pre-existing differing .pre-irlume backup triggers the human stderr notice
    // unless `silent: true` is propagated through both plan and apply.
    std::fs::write(
        fixture.etc_pam.join("sddm.pre-irlume"),
        "auth required pam_unix.so\n",
    )
    .expect("backup");

    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    assert!(
        plan_out.stderr.is_empty(),
        "login plan must keep stderr empty: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    assert!(
        apply_out.stderr.is_empty(),
        "login apply must keep stderr empty: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
}

/// `[T5-P1-04]` + `[R3-16]`:
/// 1. When `/etc/irlume/login-recipes.json` is unreadable (for example, a
///    directory), machine `login apply` refuses BEFORE the first PAM write so
///    PAM files remain untouched and no transaction is created.
/// 2. When `/etc/irlume/login-recipes.json` is cleanly absent (`LoginRecipesBefore::Absent`)
///    inside a read-only `/etc/irlume` mount, post-write recipe persistence
///    failure is reported cleanly via the JSON envelope with empty stderr and a
///    rollbackable `transaction_id` whose rollback succeeds cleanly.
#[test]
fn login_machine_apply_reports_unwritable_recipes_via_json_envelope() {
    // Part 1 (R3-16): unreadable recipe metadata (directory blocker) must be
    // refused before writing any PAM file or recording a transaction.
    let unreadable = MachineLoginFixture::new("unreadable-recipes");
    std::fs::create_dir_all(unreadable.etc_irlume.join("login-recipes.json")).expect("blocker dir");

    let plan_out = unreadable.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = unreadable.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert_eq!(apply_out.status.code(), Some(1));
    assert!(apply_out.stderr.is_empty(), "{apply_out:?}");
    let doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "operation-failed");
    assert!(
        doc.get("transaction_id").is_none(),
        "pre-write refusal must not emit or save a transaction: {doc}"
    );
    assert_eq!(
        std::fs::read_to_string(unreadable.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "PAM stack must remain untouched on unreadable recipe metadata"
    );
    assert!(
        !unreadable.root.join("state/login-transactions").exists()
            || std::fs::read_dir(unreadable.root.join("state/login-transactions"))
                .unwrap()
                .next()
                .is_none(),
        "no transaction record should be created on pre-write refusal"
    );

    // Part 2 (T5-P1-04): absent recipe file in a read-only `/etc/irlume` mount
    // captures `LoginRecipesBefore::Absent`, then fails during post-write recipe
    // persistence with empty stderr and a rollbackable `transaction_id`.
    let fixture = MachineLoginFixture::new("unwritable-recipes").with_read_only_etc_irlume();

    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert_eq!(apply_out.status.code(), Some(1));
    assert!(apply_out.stderr.is_empty(), "{apply_out:?}");
    let doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "operation-failed");
    let tx_id = doc["transaction_id"]
        .as_str()
        .filter(|s| s.len() == 32)
        .unwrap_or_else(|| {
            panic!("failure envelope must carry rollbackable transaction_id: {doc}")
        });

    let rb_out = fixture.run(
        &[
            "login",
            "rollback",
            "--transaction-id",
            tx_id,
            "--accept-unconfirmed",
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(rb_out.status.success(), "{rb_out:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "rollback after unwritable recipe persistence must restore PAM cleanly"
    );
}

/// `[T5-P0-01]`: machine `login apply` refuses before writing any PAM file when
/// a pre-existing `.pre-irlume` backup contains non-UTF-8 bytes, preserving both
/// the PAM file and the raw backup bytes.
#[test]
fn login_machine_apply_refuses_non_utf8_pre_existing_backup_before_writing() {
    let fixture = MachineLoginFixture::new("non-utf8-backup");
    let raw_backup = b"# non-utf8 backup \xff\xfe\xfd\nauth required pam_unix.so\n";
    let backup_path = fixture.etc_pam.join("sddm.pre-irlume");
    std::fs::write(&backup_path, raw_backup).expect("raw backup");

    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    assert!(plan_out.stderr.is_empty());
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert_eq!(apply_out.status.code(), Some(1));
    assert!(apply_out.stderr.is_empty());
    let doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "operation-failed");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "PAM file must remain untouched"
    );
    assert_eq!(
        std::fs::read(&backup_path).unwrap(),
        raw_backup,
        "non-UTF-8 backup must remain untouched"
    );
}

/// `[T5-P2-04]` + `[T5-P2-05]`: published schema keeps `authTestGuidanceData`
/// open to additive fields and defines command-specific payloads for
/// `login.verify` and `login.rollback`.
#[test]
fn published_schema_allows_open_guidance_and_defines_verify_and_rollback() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/machine-api-v1.schema.json"
    ))
    .expect("read schema");
    let schema: Value = serde_json::from_str(&raw).expect("valid JSON schema");
    assert!(
        schema["$defs"]["authTestGuidanceData"]
            .get("additionalProperties")
            .is_none(),
        "authTestGuidanceData must remain open in the published schema"
    );
    let all_of = schema["allOf"].as_array().expect("root allOf");
    for (cmd, def_ref) in [
        ("login.verify", "#/$defs/loginVerifyData"),
        ("login.rollback", "#/$defs/loginRollbackData"),
    ] {
        assert!(
            all_of.iter().any(|branch| {
                branch["if"]["properties"]["command"]["const"] == cmd
                    && branch["then"]["properties"]["data"]["$ref"] == def_ref
            }),
            "missing root allOf dispatch for {cmd} -> {def_ref}"
        );
    }
    assert!(schema["$defs"]["loginVerifyData"].is_object());
    assert!(schema["$defs"]["loginRollbackData"]["if"].is_object());
    assert!(schema["$defs"]["loginRollbackData"]["then"].is_object());
    assert!(schema["$defs"]["loginRollbackData"]["else"].is_object());
}

/// `[C4-01 / R2-VM1-01]`: A non-UTF-8 PAM stack containing `pam_irlume.so` must
/// still report as wired (with `read_error: "non-utf8"`) in `login status` and
/// must prevent `uninstall` from deleting `pam_irlume.so`.
#[test]
fn login_status_and_uninstall_fail_closed_on_non_utf8_pam_stack() {
    let fixture = MachineLoginFixture::new("non-utf8-pam-lockout");
    let latin1_sudo = b"# \xe4\xf6\xfc\nauth required pam_irlume.so\nauth required pam_unix.so\n";
    std::fs::write(fixture.etc_pam.join("sudo"), latin1_sudo).expect("write non-utf8 sudo");

    let status_json = fixture.run(&["login", "status", "--json"], &[]);
    assert!(status_json.status.success(), "{status_json:?}");
    assert!(status_json.stderr.is_empty(), "{status_json:?}");
    let doc: Value = serde_json::from_slice(&status_json.stdout).expect("status json");
    let sudo = doc["data"]["surfaces"]
        .as_array()
        .expect("surfaces")
        .iter()
        .find(|s| s["id"] == "sudo")
        .expect("sudo surface");
    assert_eq!(sudo["present"], true, "{sudo}");
    assert_eq!(
        sudo["wired"], true,
        "non-UTF-8 sudo must report wired: {sudo}"
    );
    assert_eq!(sudo["read_error"], "non-utf8", "{sudo}");

    let status_human = fixture.run(&["login", "status"], &[]);
    assert!(status_human.status.success(), "{status_human:?}");
    let human_stdout = String::from_utf8_lossy(&status_human.stdout);
    let sudo_line = human_stdout
        .lines()
        .find(|l| l.contains("/etc/pam.d/sudo"))
        .expect("sudo line in human login status");
    assert!(
        !sudo_line.contains("not wired"),
        "non-UTF-8 wired stack must not report 'not wired': {sudo_line}"
    );
    assert!(
        sudo_line.contains("non-UTF-8"),
        "non-UTF-8 stack should be labeled distinctly: {sudo_line}"
    );

    // Uninstall attempts to unwire PAM first, fails on the non-UTF-8 stack,
    // and MUST refuse to remove `/usr/lib/security/pam_irlume.so`.
    let uninstall = fixture.run(&["uninstall", "--yes"], &[]);
    assert!(
        !uninstall.status.success(),
        "uninstall must not succeed when non-UTF-8 sudo remains wired: {uninstall:?}"
    );
    assert!(
        fixture.pam_security.join("pam_irlume.so").is_file(),
        "pam_irlume.so MUST NOT be deleted while a non-UTF-8 PAM stack still references it"
    );
    assert_eq!(
        std::fs::read(fixture.etc_pam.join("sudo")).unwrap(),
        latin1_sudo,
        "non-UTF-8 sudo stack must remain intact"
    );
}

/// `[C4-05 / R2-VM1-04]`: `login rollback --json` and `login verify --json`
/// never emit internal `\u{0}sidecar` progress keys in `restored` or
/// `already_restored`.
#[test]
fn login_rollback_and_verify_never_emit_nul_sidecar_keys() {
    let fixture = MachineLoginFixture::new("no-nul-sidecar-keys");
    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    let tx_id = apply_doc["data"]["transaction_id"]
        .as_str()
        .expect("transaction_id");

    // Simulate a persisted interrupted-rollback journal holding the internal
    // `\u{0}sidecar` key alongside `sddm` and check `login verify --json`.
    let progress_path = fixture
        .root
        .join("state/login-transactions")
        .join(format!("{tx_id}.progress"));
    std::fs::write(
        &progress_path,
        r#"{"started":["sddm","sddm\u0000sidecar"],"done":["sddm","sddm\u0000sidecar"]}"#,
    )
    .expect("write progress journal");

    let verify_out = fixture.run(
        &["login", "verify", "--transaction-id", tx_id, "--json"],
        &[],
    );
    assert!(verify_out.status.success(), "{verify_out:?}");
    assert!(verify_out.stderr.is_empty(), "{verify_out:?}");
    let verify_text = String::from_utf8_lossy(&verify_out.stdout);
    assert!(!verify_out.stdout.contains(&0), "{verify_text}");
    assert!(!verify_text.contains("\\u0000"), "{verify_text}");
    let verify_doc: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(
        verify_doc["data"]["already_restored"]["started"],
        serde_json::json!(["sddm"]),
        "{verify_doc}"
    );
    assert_eq!(
        verify_doc["data"]["already_restored"]["done"],
        serde_json::json!(["sddm"]),
        "{verify_doc}"
    );

    // Clear the synthetic progress file and perform a real rollback, asserting
    // zero NULs and clean public surface IDs in `restored`.
    std::fs::remove_file(&progress_path).expect("remove progress");
    let rb_out = fixture.run(
        &[
            "login",
            "rollback",
            "--transaction-id",
            tx_id,
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(rb_out.status.success(), "{rb_out:?}");
    assert!(rb_out.stderr.is_empty(), "{rb_out:?}");
    let rb_text = String::from_utf8_lossy(&rb_out.stdout);
    assert!(!rb_out.stdout.contains(&0), "{rb_text}");
    assert!(!rb_text.contains("\\u0000"), "{rb_text}");
    let rb_doc: Value = serde_json::from_slice(&rb_out.stdout).expect("rb json");
    let restored: Vec<&str> = rb_doc["data"]["restored"]
        .as_array()
        .expect("restored array")
        .iter()
        .map(|v| v.as_str().expect("string id"))
        .collect();
    assert_eq!(
        restored.iter().filter(|&&id| id == "sddm").count(),
        1,
        "sddm must appear once with no sidecar duplicate: {restored:?}"
    );
    let unique: std::collections::BTreeSet<&str> = restored.iter().copied().collect();
    assert_eq!(unique.len(), restored.len(), "no duplicates: {restored:?}");
    for id in &restored {
        assert!(!id.chars().any(char::is_control), "control char in {id:?}");
    }
}

/// `[C4-07 / R2-VM1-06]`: Both human `login enable --apply` and Machine API
/// `login apply --action enable` refuse to modify `/etc/pam.d/*` when
/// `pam_irlume.so` is absent from all host PAM security directories.
#[test]
fn login_enable_refuses_when_pam_module_is_not_installed() {
    let fixture = MachineLoginFixture::new("missing-pam-so").without_pam_module();

    let human = fixture.run(&["login", "enable", "--apply"], &[]);
    assert!(
        !human.status.success(),
        "human login enable --apply must refuse without pam_irlume.so: {human:?}"
    );
    let human_err = String::from_utf8_lossy(&human.stderr);
    assert!(
        human_err.contains("pam_irlume.so"),
        "stderr must name missing pam_irlume.so: {human_err}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK,
        "PAM stack must remain untouched"
    );

    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert_eq!(apply_out.status.code(), Some(1), "{apply_out:?}");
    assert!(apply_out.stderr.is_empty(), "{apply_out:?}");
    let doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["error"]["code"], "operation-failed", "{doc}");
    assert_eq!(
        std::fs::read_to_string(fixture.etc_pam.join("sddm")).unwrap(),
        MachineLoginFixture::SDDM_STOCK
    );
}

/// `[C4-08 A3]`: Rollback preserves independent newer entries added to
/// `/etc/irlume/login-recipes.json` after the rolled-back transaction while
/// reverting the transaction's own recipe entry.
#[test]
fn login_rollback_preserves_independent_newer_login_recipes_entry() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = MachineLoginFixture::new("rollback-recipe-drift");
    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");

    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    let tx_id = apply_doc["data"]["transaction_id"]
        .as_str()
        .expect("transaction_id");

    // Append an independent newer `plasmalogin` recipe entry after tx1.
    let recipes_path = fixture.etc_irlume.join("login-recipes.json");
    let mut entries: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(&recipes_path).expect("recipes")).unwrap();
    assert!(
        entries.iter().any(|e| e["service"] == "sddm"),
        "{entries:?}"
    );
    entries.push(serde_json::json!({
        "service": "plasmalogin",
        "face": true,
        "keyring": false,
        "ondemand": true
    }));
    std::fs::write(
        &recipes_path,
        serde_json::to_string_pretty(&entries).unwrap() + "\n",
    )
    .expect("write drifted recipes");
    std::fs::set_permissions(&recipes_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let rb_out = fixture.run(
        &[
            "login",
            "rollback",
            "--transaction-id",
            tx_id,
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(rb_out.status.success(), "{rb_out:?}");
    assert!(rb_out.stderr.is_empty(), "{rb_out:?}");
    let remaining: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(&recipes_path).expect("recipes after rb"))
            .unwrap();
    assert!(
        !remaining.iter().any(|e| e["service"] == "sddm"),
        "tx1's sddm recipe entry must be reverted: {remaining:?}"
    );
    assert!(
        remaining.iter().any(|e| e["service"] == "plasmalogin"),
        "independent newer plasmalogin entry must be preserved: {remaining:?}"
    );
}

/// `[C4-08 A4 + A5]`: `login disable --apply` unwires all installed lock
/// services (not only the currently detected desktop's lock service) and exits
/// nonzero when removing `login.wired` fails.
#[test]
fn login_disable_unwires_all_installed_lock_services_and_reports_marker_failure() {
    let fixture = MachineLoginFixture::new("disable-all-locks-and-marker");
    // Wire `/etc/pam.d/kde`, while `/etc/pam.d/cinnamon-screensaver` is also
    // present (so desktop detection selects Cinnamon as the primary lock).
    std::fs::write(
        fixture.etc_pam.join("kde"),
        "auth sufficient pam_irlume.so unseal ondemand\nauth include system-auth\n",
    )
    .expect("write kde");
    std::fs::write(
        fixture.etc_pam.join("cinnamon-screensaver"),
        "auth include system-auth\n",
    )
    .expect("write cinnamon-screensaver");

    let disable = fixture.run(&["login", "disable", "--apply"], &[]);
    assert!(disable.status.success(), "{disable:?}");
    let kde_after = std::fs::read_to_string(fixture.etc_pam.join("kde")).unwrap();
    assert!(
        !kde_after.contains("pam_irlume.so"),
        "secondary installed lock service kde must also be unwired: {kde_after}"
    );

    // Plant a directory at `state/login.wired` so marker removal fails even as
    // root; human `login disable --apply` must exit nonzero and report the error.
    let marker = fixture.root.join("state/login.wired");
    let _ = std::fs::remove_file(&marker);
    std::fs::create_dir_all(&marker).expect("blocker dir at login.wired");
    let failed = fixture.run(&["login", "disable", "--apply"], &[]);
    assert!(
        !failed.status.success(),
        "marker removal failure must fail login disable --apply: {failed:?}"
    );
    let err = String::from_utf8_lossy(&failed.stderr);
    assert!(
        err.contains("login.wired"),
        "stderr must report login.wired failure: {err}"
    );
}

/// `[C4-10 OC3-A7 + OC3-A9]`: `login verify --json` reports
/// `rollback_available: false` on NixOS, and option values matching subcommand
/// names (`--transaction-id plan`) route to `login.verify`, not `login.plan`.
#[test]
fn login_verify_gates_rollback_available_on_nixos_and_routes_option_values_cleanly() {
    let fixture = MachineLoginFixture::new("verify-nixos-and-routing");

    // Routing check: `--transaction-id plan` must stay on `login.verify`.
    let bad_id = fixture.run(
        &["login", "verify", "--transaction-id", "plan", "--json"],
        &[],
    );
    assert_eq!(bad_id.status.code(), Some(2), "{bad_id:?}");
    assert!(bad_id.stderr.is_empty(), "{bad_id:?}");
    let bad_doc: Value = serde_json::from_slice(&bad_id.stdout).expect("bad id json");
    assert_eq!(bad_doc["command"], "login.verify", "{bad_doc}");
    assert_eq!(bad_doc["error"]["code"], "usage-error", "{bad_doc}");

    // Apply on Arch, then switch `os-release` to NixOS and verify that
    // `rollback_available` is gated to `false`.
    let plan_out = fixture.run(&["login", "plan", "--action", "enable", "--json"], &[]);
    assert!(plan_out.status.success(), "{plan_out:?}");
    let plan: Value = serde_json::from_slice(&plan_out.stdout).expect("plan json");
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");
    let apply_out = fixture.run(
        &[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            plan_id,
            "--json",
        ],
        &[],
    );
    assert!(apply_out.status.success(), "{apply_out:?}");
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    let tx_id = apply_doc["data"]["transaction_id"]
        .as_str()
        .expect("transaction_id");

    std::fs::write(&fixture.os_release, "NAME=\"NixOS\"\nID=nixos\n").expect("nixos os-release");
    let verify_out = fixture.run(
        &["login", "verify", "--transaction-id", tx_id, "--json"],
        &[],
    );
    assert!(verify_out.status.success(), "{verify_out:?}");
    assert!(verify_out.stderr.is_empty(), "{verify_out:?}");
    let verify_doc: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_doc["ok"], true, "{verify_doc}");
    assert_eq!(
        verify_doc["data"]["rollback_available"], false,
        "NixOS must gate rollback_available to false: {verify_doc}"
    );
}

#[test]
fn status_json_exposes_tpm_present_and_recovery_setup_available() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::Duration;

    struct Case {
        tag: &'static str,
        encrypted: bool,
        recovery_set: bool,
        key_present: Option<bool>,
        tpm_present: bool,
        profiles: usize,
        expected_setup_available: Option<bool>,
    }

    let cases = [
        Case {
            tag: "tpm-absent-plaintext",
            encrypted: false,
            recovery_set: false,
            key_present: Some(false),
            tpm_present: false,
            profiles: 1,
            expected_setup_available: Some(false),
        },
        Case {
            tag: "pre-09-omitted-key-present-tpm-absent",
            encrypted: false,
            recovery_set: false,
            key_present: None,
            tpm_present: false,
            profiles: 1,
            expected_setup_available: Some(false),
        },
        Case {
            tag: "encrypted-key-present-tpm-disabled",
            encrypted: true,
            recovery_set: false,
            key_present: Some(true),
            tpm_present: false,
            profiles: 1,
            expected_setup_available: Some(false),
        },
        Case {
            tag: "encrypted-key-missing",
            encrypted: true,
            recovery_set: false,
            key_present: Some(false),
            tpm_present: true,
            profiles: 1,
            expected_setup_available: Some(false),
        },
        Case {
            tag: "encrypted-usable-key",
            encrypted: true,
            recovery_set: false,
            key_present: Some(true),
            tpm_present: true,
            profiles: 1,
            expected_setup_available: Some(true),
        },
        Case {
            tag: "plaintext-tpm-enrolled",
            encrypted: false,
            recovery_set: false,
            key_present: Some(false),
            tpm_present: true,
            profiles: 1,
            expected_setup_available: Some(true),
        },
        Case {
            tag: "plaintext-tpm-not-enrolled",
            encrypted: false,
            recovery_set: false,
            key_present: Some(false),
            tpm_present: true,
            profiles: 0,
            expected_setup_available: Some(false),
        },
    ];

    for case in cases {
        let path = std::env::temp_dir().join(format!(
            "irlume-status-rec-{}-{}.sock",
            std::process::id(),
            case.tag
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let server_done = Arc::clone(&done);
        let server = std::thread::spawn(move || {
            while !server_done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        let mut line = String::new();
                        if BufReader::new(&stream).read_line(&mut line).is_err() {
                            continue;
                        }
                        let req: Value = serde_json::from_str(&line).unwrap();
                        let reply = if req == serde_json::json!("Ping") {
                            serde_json::json!("Pong")
                        } else if req.get("RecoveryStatus").is_some() {
                            let mut body = serde_json::json!({
                                "encrypted": case.encrypted,
                                "recovery_set": case.recovery_set,
                                "tpm_present": case.tpm_present,
                            });
                            if let Some(kp) = case.key_present {
                                body["key_present"] = serde_json::json!(kp);
                            }
                            serde_json::json!({ "RecoveryStatus": body })
                        } else if req.get("ListProfiles").is_some() {
                            let profiles: Vec<Value> = (0..case.profiles)
                                .map(|i| {
                                    serde_json::json!({
                                        "id": format!("p{i}"),
                                        "name": format!("Face {i}"),
                                        "scans": [],
                                        "created_at": 0,
                                        "updated_at": 0,
                                    })
                                })
                                .collect();
                            serde_json::json!({
                                "Enrollment": {
                                    "profiles": profiles,
                                    "require_eyes_open": false,
                                    "closure_calibrated": false,
                                    "ir_ratio_calibrated": false,
                                    "camera_groups": [],
                                }
                            })
                        } else {
                            serde_json::json!({ "Error": "unsupported" })
                        };
                        let mut out = serde_json::to_vec(&reply).unwrap();
                        out.push(b'\n');
                        let _ = stream.write_all(&out);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
        });

        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["status", "--json"])
            .env("IRLUME_SOCKET", &path)
            .output()
            .unwrap();
        done.store(true, Ordering::Relaxed);
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(output.status.success(), "{}: {:?}", case.tag, output);
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rec = &doc["data"]["recovery"];
        assert_eq!(rec["known"], true, "{}: {doc}", case.tag);
        assert_eq!(rec["tpm_present"], case.tpm_present, "{}: {doc}", case.tag);
        assert_eq!(
            rec.get("recovery_setup_available").and_then(Value::as_bool),
            case.expected_setup_available,
            "{}: {doc}",
            case.tag
        );
    }
}

#[test]
fn integration_doc_lists_every_advertised_capability() {
    let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["version", "--json"])
        .output()
        .expect("run irlume version --json");
    assert!(output.status.success(), "{output:?}");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("valid version json");
    let caps = doc["data"]["capabilities"]
        .as_array()
        .expect("capabilities array");
    let integration = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/reference/INTEGRATION.md"
    ))
    .expect("read INTEGRATION.md");
    for cap in caps {
        let name = cap.as_str().expect("capability string");
        assert!(
            integration.contains(&format!("`{name}`")),
            "INTEGRATION.md must document advertised capability `{name}`"
        );
    }
    assert!(
        !integration.contains("--events/jsonl"),
        "INTEGRATION.md must spell the event flag as --events=jsonl"
    );
}

#[test]
fn status_json_emits_has_compatible_scans_and_login_status_emits_declarative_pam() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::Duration;

    // 1. status --json enrollment.has_compatible_scans: true, false, omitted (empty), omitted (legacy).
    for (tag, profiles_json, expected) in [
        (
            "compat-true",
            serde_json::json!([{
                "name": "Face Profile 1",
                "scans": ["Scan 1"],
                "scans_by_recognizer": { "glintr100": 1 },
                "live_recognizer": "glintr100",
                "scan_captured_at": []
            }]),
            Some(true),
        ),
        (
            "compat-false",
            serde_json::json!([{
                "name": "Face Profile 1",
                "scans": ["Scan 1"],
                "scans_by_recognizer": { "glintr100": 1 },
                "live_recognizer": "litert",
                "scan_captured_at": []
            }]),
            Some(false),
        ),
        ("compat-empty", serde_json::json!([]), None),
        (
            "compat-legacy",
            serde_json::json!([{
                "name": "Face Profile 1",
                "scans": ["Scan 1"],
                "scans_by_recognizer": {},
                "live_recognizer": null,
                "scan_captured_at": []
            }]),
            None,
        ),
    ] {
        let path = std::env::temp_dir().join(format!(
            "irlume-status-{tag}-{}-{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let server_done = Arc::clone(&done);
        let profiles_clone = profiles_json.clone();
        let server = std::thread::spawn(move || {
            while !server_done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        let mut line = String::new();
                        if BufReader::new(&stream).read_line(&mut line).is_err() {
                            continue;
                        }
                        let req: Value = serde_json::from_str(&line).unwrap();
                        let reply = if req == serde_json::json!("Ping") {
                            serde_json::json!("Pong")
                        } else if req.get("ListProfiles").is_some() {
                            serde_json::json!({
                                "Enrollment": {
                                    "profiles": profiles_clone,
                                    "require_eyes_open": false,
                                    "closure_calibrated": false,
                                    "ir_ratio_calibrated": false,
                                    "camera_groups": []
                                }
                            })
                        } else {
                            serde_json::json!({ "Error": "unsupported" })
                        };
                        let mut out = serde_json::to_vec(&reply).unwrap();
                        out.push(b'\n');
                        let _ = stream.write_all(&out);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
        });
        let output = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["status", "--json"])
            .env("IRLUME_SOCKET", &path)
            .output()
            .unwrap();
        done.store(true, Ordering::Relaxed);
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(output.status.success(), "{tag}: {output:?}");
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            doc["data"]["enrollment"]
                .get("has_compatible_scans")
                .and_then(Value::as_bool),
            expected,
            "{tag}: {doc}"
        );
    }

    // 2. login status --json: declarative_pam present on NixOS, omitted off NixOS.
    let nixos_os = std::env::temp_dir().join(format!(
        "irlume-nixos-os-release-{}-{}.txt",
        std::process::id(),
        rand::random::<u32>()
    ));
    let fedora_os = std::env::temp_dir().join(format!(
        "irlume-fedora-os-release-{}-{}.txt",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::write(&nixos_os, "ID=nixos\nVERSION_ID=\"25.05\"\n").unwrap();
    std::fs::write(&fedora_os, "ID=fedora\nVERSION_ID=42\n").unwrap();

    let nix_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "status", "--json"])
        .env("IRLUME_OS_RELEASE", &nixos_os)
        .output()
        .unwrap();
    assert!(nix_out.status.success());
    let nix_doc: Value = serde_json::from_slice(&nix_out.stdout).unwrap();
    assert_eq!(nix_doc["data"]["declarative_pam"], serde_json::json!(true));

    let fed_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["login", "status", "--json"])
        .env("IRLUME_OS_RELEASE", &fedora_os)
        .output()
        .unwrap();
    assert!(fed_out.status.success());
    let fed_doc: Value = serde_json::from_slice(&fed_out.stdout).unwrap();
    assert!(
        fed_doc["data"].get("declarative_pam").is_none(),
        "non-NixOS login status must omit declarative_pam: {fed_doc}"
    );
    let _ = std::fs::remove_file(&nixos_os);
    let _ = std::fs::remove_file(&fedora_os);
}

#[test]
fn camera_diagnostics_json_preserves_eacces_malformed_and_deadline_errors() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    // 1. Malformed daemon reply -> non-retryable protocol-error (never daemon-unavailable).
    let bad_sock = std::env::temp_dir().join(format!(
        "irlume-camdiag-bad-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_file(&bad_sock);
    let listener = UnixListener::bind(&bad_sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        let _ = BufReader::new(&stream).read_line(&mut line);
        let _ = stream.write_all(b"not-valid-json\n");
    });
    let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &bad_sock)
        .output()
        .unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&bad_sock);
    assert!(!out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "protocol-error", "{doc}");
    assert_eq!(doc["error"]["retryable"], false, "{doc}");
    assert!(
        !doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("systemctl enable --now"),
        "{doc}"
    );

    // 2. Socket EACCES (when running non-root) -> non-retryable not-authorized.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let denied_sock = std::env::temp_dir().join(format!(
            "irlume-camdiag-eacces-{}-{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_file(&denied_sock);
        let _listener = UnixListener::bind(&denied_sock).unwrap();
        std::fs::set_permissions(&denied_sock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["camera", "diagnostics", "--json"])
            .env("IRLUME_SOCKET", &denied_sock)
            .output()
            .unwrap();
        let _ = std::fs::set_permissions(&denied_sock, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_file(&denied_sock);
        assert!(!out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "not-authorized", "{doc}");
        assert_eq!(doc["error"]["retryable"], false, "{doc}");
    }
}

#[test]
fn camera_diagnostics_json_default_requests_structured_errors_and_falls_back_on_legacy_daemon() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let runtime_dir = std::env::temp_dir().join(format!(
        "irlume-camdiag-struct-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();

    // 1. Default `camera diagnostics --json` sends CameraDiagnosticsWithOptions
    //    with structured_errors=true so OperationError(camera-busy / not-authorized)
    //    surfaces with its structured code and retryability.
    for (wire_code, retryable, expected_code) in [
        ("camera-busy", true, "camera-busy"),
        ("not-authorized", false, "not-authorized"),
    ] {
        let sock = runtime_dir.join(format!("{wire_code}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            let opts = &req["CameraDiagnosticsWithOptions"];
            assert_eq!(opts["structured_errors"], true, "req={req}");
            assert_eq!(opts["concurrent"], false, "req={req}");
            assert_eq!(opts["compare_formats"], false, "req={req}");
            let reply = serde_json::json!({
                "OperationError": {
                    "code": wire_code,
                    "retryable": retryable,
                }
            });
            writeln!(conn, "{reply}").unwrap();
        });
        let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(["camera", "diagnostics", "--json"])
            .env("IRLUME_SOCKET", &sock)
            .output()
            .unwrap();
        server.join().unwrap();
        assert_eq!(out.status.code(), Some(1));
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["command"], "camera.diagnostics");
        assert_eq!(doc["error"]["code"], expected_code, "{doc}");
        assert_eq!(doc["error"]["retryable"], retryable, "{doc}");
    }

    // 2. Legacy daemon returning Error("bad request") triggers one fallback to
    //    Request::CameraDiagnostics and succeeds.
    let leg_sock = runtime_dir.join("legacy-fallback.sock");
    let leg_listener = UnixListener::bind(&leg_sock).unwrap();
    let leg_server = std::thread::spawn(move || {
        let (mut first, _) = leg_listener.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(
            req1["CameraDiagnosticsWithOptions"]["structured_errors"],
            true
        );
        writeln!(first, "{{\"Error\":\"bad request\"}}").unwrap();

        let (mut second, _) = leg_listener.accept().unwrap();
        let mut line2 = String::new();
        BufReader::new(&second).read_line(&mut line2).unwrap();
        assert_eq!(line2.trim(), "\"CameraDiagnostics\"");
        let reply = serde_json::json!({
            "CameraDiagnostics": {
                "rgb": { "known": false, "state": "missing" },
                "ir": { "known": false, "state": "missing" },
                "skew_us": null,
                "capture_strategy": "burst",
                "illumination": null
            }
        });
        writeln!(second, "{reply}").unwrap();
    });
    let leg_out = Command::new(env!("CARGO_BIN_EXE_irlume"))
        .args(["camera", "diagnostics", "--json"])
        .env("IRLUME_SOCKET", &leg_sock)
        .output()
        .unwrap();
    leg_server.join().unwrap();
    let _ = std::fs::remove_dir_all(&runtime_dir);
    assert!(
        leg_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&leg_out.stderr)
    );
    let leg_doc: Value = serde_json::from_slice(&leg_out.stdout).unwrap();
    assert_eq!(leg_doc["ok"], true, "{leg_doc}");
}

#[test]
fn auth_test_events_classifies_permission_denied_and_invalid_data_across_all_branches() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let runtime_dir = std::env::temp_dir().join(format!(
        "irlume-authtest-err-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let branches: [&[&str]; 3] = [
        &["auth", "test", "--events=jsonl"],
        &["auth", "test", "--events=jsonl", "--guidance"],
        &["auth", "test", "--events=jsonl", "--guidance=detailed"],
    ];

    // 1. Malformed daemon reply (InvalidData) -> non-retryable protocol-error across all 3 branches.
    for (idx, argv) in branches.iter().enumerate() {
        let sock = runtime_dir.join(format!("bad-{idx}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let _ = stream.write_all(b"not-valid-json\n");
        });
        let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
            .args(*argv)
            .env("IRLUME_SOCKET", &sock)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .output()
            .unwrap();
        server.join().unwrap();
        assert_eq!(out.status.code(), Some(1), "argv={argv:?}");
        let lines: Vec<Value> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let terminal = lines.last().expect("terminal event");
        assert_eq!(terminal["event"], "error", "argv={argv:?}");
        assert_eq!(
            terminal["error"]["code"], "protocol-error",
            "argv={argv:?} {terminal}"
        );
        assert_eq!(
            terminal["error"]["retryable"], false,
            "argv={argv:?} {terminal}"
        );
    }

    // 2. Socket EACCES (PermissionDenied, when non-root) -> non-retryable not-authorized
    //    across all 3 branches (never daemon-unavailable).
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let denied_sock = runtime_dir.join("eacces.sock");
        let _listener = UnixListener::bind(&denied_sock).unwrap();
        std::fs::set_permissions(&denied_sock, std::fs::Permissions::from_mode(0o000)).unwrap();
        for argv in branches {
            let out = Command::new(env!("CARGO_BIN_EXE_irlume"))
                .args(argv)
                .env("IRLUME_SOCKET", &denied_sock)
                .env("XDG_RUNTIME_DIR", &runtime_dir)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1), "argv={argv:?}");
            let lines: Vec<Value> = String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let terminal = lines.last().expect("terminal event");
            assert_eq!(terminal["event"], "error", "argv={argv:?}");
            assert_eq!(
                terminal["error"]["code"], "not-authorized",
                "argv={argv:?} {terminal}"
            );
            assert_eq!(
                terminal["error"]["retryable"], false,
                "argv={argv:?} {terminal}"
            );
            assert!(
                !terminal["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("irlumed is not running"),
                "EACCES must not tell user to start irlumed: {terminal}"
            );
        }
        let _ = std::fs::set_permissions(&denied_sock, std::fs::Permissions::from_mode(0o600));
    }

    let _ = std::fs::remove_dir_all(&runtime_dir);
}
