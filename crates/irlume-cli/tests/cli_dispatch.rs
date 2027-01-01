// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Black-box tests for the `irlume` binary's dispatch / usage / error arms that
//! `tests/cli.rs` does not already reach. These target the `ExitCode`-returning
//! branches that a unit test cannot assert (`std::process::ExitCode` is not
//! `PartialEq`) but a real process spawn can: exit code + stdout/stderr
//! substrings drawn verbatim from the subcommands' own source strings.
//!
//! The gap `cli.rs` leaves is the daemon-DRIVEN branches: the `Response::Error`
//! and unexpected-response arms of each command, and the state-dependent
//! rendering arms of `status` / `diag` / `identify` / `setup`. Every one is
//! reached by pointing the CLI at a per-test fake `irlumed` (a `UnixListener`
//! speaking the real line-JSON `Request`/`Response` protocol) that returns the
//! exact canned answer the arm expects.
//!
//! Isolation is identical to `cli.rs`: state paths point into a per-test temp
//! tree and shelled-out tools are fakes. Privileged fixed-path command tests add
//! a Bubblewrap user/mount namespace with a private `/usr/bin` and `/run`, so
//! they cannot reach host services. Every spawn is watchdogged: a child that
//! has not exited after 30s is killed and the test fails, naming the command.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use irlume_common::{ProfileSummary, Request, Response};

#[path = "cli_dispatch/backend.rs"]
mod backend;
#[path = "cli_dispatch/logs_debug.rs"]
mod logs_debug;
#[path = "cli_dispatch/logs_status.rs"]
mod logs_status;
#[path = "cli_dispatch/measurement_records.rs"]
mod measurement_records;
mod support;

const BIN: &str = env!("CARGO_BIN_EXE_irlume");
const SPAWN_TIMEOUT: Duration = Duration::from_secs(30);

fn is_root() -> bool {
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::geteuid() == 0
    }
}

/// Per-test sandbox tree; deleted when the test ends.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "irlume-cli-disp-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["cfg", "state", "keyring", "bin", "work"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let helper = root.join("wallet-salt-helper");
        std::fs::write(
            &helper,
            "#!/bin/sh\n[ \"$1\" = --read-salt ] && [ \"$#\" -eq 2 ] || exit 1\nexit 3\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        Sandbox { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn sock(&self) -> PathBuf {
        self.root.join("no-daemon.sock")
    }

    /// Drop a fake `#!/bin/sh` executable into the sandbox bin dir.
    fn fake_tool(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.root.join("bin").join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Give unrelated keyring-arm dispatch tests a known home without a
    /// keyring, so they test daemon replies on headless runners too.
    fn fake_tester_home_without_keyring(&self) {
        let home = self.path("home");
        std::fs::create_dir_all(&home).unwrap();
        self.fake_tool(
            "getent",
            &format!(
                "[ \"$*\" = \"passwd -- tester\" ] || exit 2\nprintf '%s\\n' 'tester:x:4242:4242::{}:/bin/sh'",
                home.display()
            ),
        );
    }

    /// A Command for the irlume binary, isolated from the host system.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("IRLUME_SOCKET", self.sock())
            .env("IRLUME_CONFIG_DIR", self.root.join("cfg"))
            .env("IRLUME_STATE_DIR", self.root.join("state"))
            .env("IRLUME_KEYRING_DIR", self.root.join("keyring"))
            .env(
                "IRLUME_TEMPLATE_KEY_DIR",
                self.root.join("state").join("template-keys"),
            )
            .env("IRLUME_METHOD_CONF", self.root.join("cfg").join("method"))
            .env("IRLUME_KWALLET_INIT", self.root.join("wallet-salt-helper"))
            // Absent, so no distribution: a test never follows the host's
            // os-release (on NixOS the keyring and login paths differ).
            .env("IRLUME_OS_RELEASE", self.root.join("no-os-release"))
            .env_remove("IRLUME_DEV")
            .env_remove("IRLUME_CONSENT_GESTURE")
            .env_remove("ORT_DYLIB_PATH")
            .env_remove("IRLUME_MODEL")
            .env_remove("IRLUME_DET_MODEL")
            .current_dir(self.root.join("work"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn cmd_with_fakes(&self, args: &[&str]) -> Command {
        let mut c = self.cmd(args);
        c.env(
            "PATH",
            format!(
                "{}:{}",
                self.root.join("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        c
    }

    fn isolated_root_cmd(&self, args: &[&str], tools: &[&str]) -> Command {
        support::isolated_root_command(&self.root, BIN, args, tools, &[], &[])
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        support::cleanup_sandbox(&self.root);
    }
}

#[test]
fn privileged_command_namespace_masks_every_resolver_prefix() {
    let sb = Sandbox::new("command-path-namespace");
    support::assert_system_command_isolation(&sb.root, &[]);
    let commands = [
        "loginctl",
        "gnome-shell",
        "semodule",
        "systemctl",
        "restorecon",
    ];
    for command in commands {
        sb.fake_tool(command, "exit 0");
    }
    support::assert_system_command_isolation(&sb.root, &commands);
}

#[test]
fn privileged_command_namespace_restores_split_bin_script_interpreter() {
    assert_eq!(
        support::shell_bind_destinations(Path::new("/usr/bin"), Path::new("/usr/bin")),
        &["/usr/bin/sh"]
    );
    assert_eq!(
        support::shell_bind_destinations(Path::new("/usr/bin"), Path::new("/bin")),
        &["/usr/bin/sh", "/bin/sh"]
    );
}

/// Drain a spawned child under a 30s watchdog. stdout/stderr are read on their
/// own threads so a full pipe buffer can never deadlock the wait, and a child
/// that overruns the deadline is killed and the test fails naming the command.
fn drive(mut child: Child, desc: &str) -> (i32, String, String) {
    let mut so = child.stdout.take().expect("piped stdout");
    let mut se = child.stderr.take().expect("piped stderr");
    let ho = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = so.read_to_string(&mut s);
        s
    });
    let he = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait().expect("try_wait irlume") {
            Some(st) => break st,
            None => {
                if start.elapsed() > SPAWN_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("TIMEOUT: `irlume {desc}` did not exit within {SPAWN_TIMEOUT:?}");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let out = ho.join().unwrap_or_default();
    let err = he.join().unwrap_or_default();
    (
        status
            .code()
            .unwrap_or_else(|| panic!("`irlume {desc}` died from a signal")),
        out,
        err,
    )
}

/// Run and collect (exit code, stdout, stderr).
fn run(cmd: &mut Command, desc: &str) -> (i32, String, String) {
    let child = cmd.spawn().expect("spawn irlume");
    drive(child, desc)
}

/// Run with `input` piped to stdin.
fn run_stdin(cmd: &mut Command, input: &str, desc: &str) -> (i32, String, String) {
    let mut child = cmd.stdin(Stdio::piped()).spawn().expect("spawn irlume");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    drive(child, desc)
}

/// Serve canned responses on `sock` (one request per connection, the same
/// line-JSON protocol `irlumed` speaks). The accept thread is detached; it ends
/// with the test process and the socket lives in the sandbox (deleted on drop).
fn serve(sock: &Path, respond: impl Fn(&Request) -> Response + Send + 'static) {
    use std::io::{BufRead, BufReader};
    let _ = std::fs::remove_file(sock);
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let Ok(req) = serde_json::from_str::<Request>(&line) else {
                continue;
            };
            let mut reply = serde_json::to_string(&respond(&req)).unwrap();
            reply.push('\n');
            let _ = (&stream).write_all(reply.as_bytes());
        }
    });
}

fn one_profile() -> Vec<ProfileSummary> {
    vec![ProfileSummary {
        name: "Face Profile 1".into(),
        scans: vec!["Scan 1".into(), "Scan 2".into()],
        scans_by_recognizer: Default::default(),
        live_recognizer: None,
        ir: None,
        scan_captured_at: Vec::new(),
        coverage: None,
    }]
}

fn write_test_seal_without_pcr_snapshot(path: &Path) {
    use irlume_core::envelope::{PolicyKind, SealedEnvelope, SecretKind, CURRENT_VERSION};

    std::fs::create_dir_all(path.parent().expect("test seal has a parent")).unwrap();
    let envelope = SealedEnvelope {
        version: CURRENT_VERSION,
        policy: PolicyKind::PcrLiteral,
        secret: SecretKind::LoginPassword,
        pcrs: vec![7],
        public: vec![1, 2, 3],
        private: vec![4, 5, 6],
        pcr_values: Vec::new(),
        password_wrap: None,
        uid: None,
        parent: None,
    };
    std::fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
}

// ------------------------------------------------ measurement report comparison

fn measurement_report_record(
    meets_floor: bool,
    gap: Option<u64>,
) -> irlume_camera::measurement::MeasurementRecord {
    use irlume_camera::measurement as m;
    let round = m::RateRound {
        deltas: 30,
        timestamp_span_us: 1_000_000,
        wall_clock_us: None,
        max_inter_frame_gap_us: gap,
        continuity_errors: 0,
        meets_floor,
    };
    let mut record = m::MeasurementRecord {
        schema_version: m::MEASUREMENT_SCHEMA_VERSION,
        policy: m::AcceptancePolicy {
            policy_version: 1,
            min_completed_rounds: 1,
            max_failed_rounds: 0,
            max_inter_frame_gap_us: None,
            require_all_rounds_meet_floor: true,
        },
        tool_revision: "synthetic".into(),
        measured_at_unix: 1,
        method: "sequential".into(),
        stages: Vec::new(),
        rates: vec![(
            m::MeasuredRole::Ir,
            m::RateEvidence::from_rounds(&[round], 0).unwrap(),
        )],
        arm_failed_rounds: 0,
        acceptance: m::Acceptance {
            accepted: false,
            failures: Vec::new(),
        },
    };
    record.acceptance = record.evaluate_acceptance().unwrap();
    record
}

fn measurement_report_compare(
    tag: &str,
    reference: irlume_camera::measurement::MeasurementRecord,
    fresh: irlume_camera::measurement::MeasurementRecord,
) -> String {
    let sb = Sandbox::new(tag);
    let path = sb.path("work/reference.json");
    let text = serde_json::to_string(&[reference]).unwrap();
    std::fs::write(&path, &text).unwrap();
    let fresh = serde_json::to_string(&[fresh]).unwrap();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = requests.clone();
    let output = std::sync::Arc::new(std::sync::Mutex::new(None));
    let emitted = output.clone();
    let state = sb.path("state");
    serve(&sb.sock(), move |request| match request {
        Request::TuneCaptureMode {
            emit_record_path: Some(path),
            ..
        } => {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = measurement_records::disk_path(&state, Path::new(path));
            *emitted.lock().unwrap() = Some(path.clone());
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(fresh.as_bytes()).unwrap();
            Response::Ok("synthetic measurement".into())
        }
        _ => Response::Error("unexpected synthetic request".into()),
    });
    let (code, _, error) = run(
        &mut measurement_records::command(
            &sb,
            &["camera-tune", "--verify-record", path.to_str().unwrap()],
        ),
        "measurement report comparison",
    );
    assert_eq!(code, 0, "{error}");
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    assert!(!output.lock().unwrap().as_ref().unwrap().exists());
    error
}

#[test]
fn measurement_report_preserves_consistent_and_additional_refusals() {
    use irlume_camera::measurement as m;
    for accepted in [true, false] {
        let record = measurement_report_record(accepted, Some(0));
        let output = measurement_report_compare("measure-valid", record.clone(), record);
        assert!(
            output.contains(&format!("accepted {accepted} -> {accepted}")),
            "{output}"
        );
        assert!(output.contains("max gap 0 -> 0 us"), "{output}");
    }
    let mut extra_refusal = measurement_report_record(true, Some(25_000));
    assert!(extra_refusal.evaluate_acceptance().unwrap().accepted);
    extra_refusal.acceptance = m::Acceptance {
        accepted: false,
        failures: vec![m::AcceptanceFailure::TooFewCompletedRounds {
            role: m::MeasuredRole::Rgb,
            completed: 0,
            required: 1,
        }],
    };
    let output = measurement_report_compare("measure-extra", extra_refusal.clone(), extra_refusal);
    assert!(output.contains("accepted false -> false"), "{output}");
}

#[test]
fn measurement_report_marks_contradictory_success_on_either_side() {
    use irlume_camera::measurement as m;
    for policy_fails in [false, true] {
        let mut bad = measurement_report_record(!policy_fails, Some(25_000));
        bad.acceptance.accepted = true;
        if policy_fails {
            // Contradict the recorded criteria while removing saved failures.
            bad.acceptance.failures.clear();
        } else {
            // Contradict a saved failure despite otherwise passing criteria.
            bad.acceptance
                .failures
                .push(m::AcceptanceFailure::TooManyFailedRounds {
                    failed: 1,
                    tolerated: 0,
                });
        }
        let good = measurement_report_record(false, Some(25_000));
        let reference = measurement_report_compare("measure-bad-ref", bad.clone(), good.clone());
        assert!(
            reference.contains("accepted inconsistent -> false"),
            "{reference}"
        );
        let fresh = measurement_report_compare("measure-bad-fresh", good, bad);
        assert!(fresh.contains("accepted false -> inconsistent"), "{fresh}");
    }
}

#[test]
fn measurement_report_rejects_unsupported_reference_before_tuning() {
    let sb = Sandbox::new("unsupported-measurement-reference");
    let mut invalid = measurement_report_record(true, Some(25_000));
    invalid.schema_version += 1;
    assert!(invalid.evaluate_acceptance().is_err());
    let path = sb.path("work/reference.json");
    std::fs::write(&path, serde_json::to_vec(&[invalid]).unwrap()).unwrap();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    serve(&sb.sock(), move |_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Response::Error("must not tune".into())
    });
    let (code, _, error) = run(
        &mut sb.cmd(&["camera-tune", "--verify-record", path.to_str().unwrap()]),
        "unsupported reference",
    );
    assert_eq!(code, 2, "{error}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn measurement_report_distinguishes_missing_gaps_from_zero() {
    for (reference, fresh, expected) in [
        (None, Some(25_000), "max gap n/a -> 25000 us"),
        (Some(25_000), None, "max gap 25000 -> n/a us"),
        (None, None, "max gap n/a -> n/a us"),
        (Some(0), Some(25_000), "max gap 0 -> 25000 us"),
    ] {
        let output = measurement_report_compare(
            "measure-gap",
            measurement_report_record(true, reference),
            measurement_report_record(true, fresh),
        );
        assert!(output.contains(expected), "{output}");
    }
}

// ---------------------------------------------------------------- status arms

// status renders one arm per daemon answer; cli.rs pins the all-green dashboard,
// so these pin the OTHER branches: a legacy eyes-open blocker, an un-armed
// KeyringInfo, plaintext/not-set recovery, and the opt-in biopolicy gate ON.
#[test]
fn status_eyes_open_unarmed_plaintext_and_biopolicy_enforcing() {
    let sb = Sandbox::new("statusA");
    std::fs::write(sb.path("cfg/settings.conf"), "enforce_biopolicy=1\n").unwrap();
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: one_profile(),
            require_eyes_open: true,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::KeyringInfo { .. } => Response::KeyringInfo {
            armed: false,
            policy: None,
            pcrs: vec![],
            drifted: None,
            kind: None,
        },
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]), "status");
    assert_eq!(code, 0, "status always reports, never gates");
    assert!(out.contains("daemon        : running"), "{out}");
    assert!(
        out.contains("legacy policy blocks authentication")
            && out.contains("sudo irlume profiles eyes-open off --user 'tester'"),
        "{out}"
    );
    assert!(out.contains("keyring unlock: not armed"), "{out}");
    assert!(out.contains("templates     : plaintext"), "{out}");
    assert!(out.contains("recovery pass : not set"), "{out}");
    assert!(out.contains("biopolicy     : ENFORCING"), "{out}");
    assert!(
        out.contains("plaintext ⚠ (run `irlume recovery setup`)"),
        "{out}"
    );
}

/// #1455: on a host without a TPM no template key is ever sealed, so
/// `irlume recovery setup` cannot succeed there. The plaintext row says why
/// instead of naming that command.
#[test]
fn status_plaintext_without_a_tpm_does_not_point_at_recovery_setup() {
    let sb = Sandbox::new("status-no-tpm");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: one_profile(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: false,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]), "status");
    assert_eq!(code, 0, "status always reports, never gates");
    let row = out
        .lines()
        .find(|line| line.contains("templates     :"))
        .unwrap_or_else(|| panic!("no templates row: {out}"));
    assert!(row.contains("plaintext"), "{row}");
    assert!(
        row.contains("irlume finds no TPM on this host to seal them"),
        "{row}"
    );
    assert!(!row.contains("recovery setup"), "{row}");
}

#[test]
fn status_empty_legacy_enrollment_keeps_the_targeted_cleanup() {
    let sb = Sandbox::new("status-empty-legacy");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: Vec::new(),
            require_eyes_open: true,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::KeyringInfo { .. } => Response::KeyringInfo {
            armed: false,
            policy: None,
            pcrs: vec![],
            drifted: None,
            kind: None,
        },
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(
        &mut sb.cmd(&["status", "--user", "tester"]),
        "status-empty-legacy",
    );
    assert_eq!(code, 0, "status always reports");
    assert!(out.contains("enrollment    : none"), "{out}");
    assert!(
        out.contains("legacy policy blocks authentication")
            && out.contains("sudo irlume profiles eyes-open off --user 'tester'"),
        "{out}"
    );
}

// enrollment-query error is a distinct arm from "none"/populated; and when the
// daemon can't answer KeyringInfo, status falls back to the plain armed bit.
#[test]
fn status_enrollment_error_and_keyring_fallback_armed() {
    let sb = Sandbox::new("statusB");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Error("db locked".into()),
        // KeyringInfo unsupported (older daemon) -> status retries HasSealedPassword.
        Request::KeyringInfo { .. } => Response::Error("no such request".into()),
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]), "status");
    assert_eq!(code, 0);
    assert!(out.contains("enrollment    : error: db locked"), "{out}");
    assert!(
        out.contains("keyring unlock: armed"),
        "the KeyringInfo->HasSealedPassword fallback must render armed: {out}"
    );
}

// The "none enrolled" enrollment arm, plus the fallback rendering "not armed".
#[test]
fn status_enrollment_none_and_keyring_fallback_not_armed() {
    let sb = Sandbox::new("statusC");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::KeyringInfo { .. } => Response::Error("no such request".into()),
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]), "status");
    assert_eq!(code, 0);
    assert!(out.contains("enrollment    : none"), "{out}");
    assert!(out.contains("keyring unlock: not armed"), "{out}");
}

// --------------------------------------------------------------- identify arms

// cli.rs covers a match and a live-but-unenrolled miss; these are the remaining
// arms: a NON-live capture, and the daemon returning an error.
#[test]
fn identify_no_live_face_and_daemon_error() {
    let sb = Sandbox::new("identnolive");
    serve(&sb.sock(), |_| Response::Identified {
        user: None,
        profile: None,
        score: 0.0,
        live: false,
        reason: "no face in frame".into(),
        cause: None,
    });
    let (code, out, _) = run(&mut sb.cmd(&["identify"]), "identify");
    assert_eq!(code, 1, "no live face is a non-match (exit 1)");
    assert!(
        out.contains("no match: no live face (no face in frame)"),
        "{out}"
    );

    let sb2 = Sandbox::new("identerr");
    serve(&sb2.sock(), |_| Response::Error("engine offline".into()));
    let (code, _, err) = run(&mut sb2.cmd(&["identify"]), "identify");
    assert_eq!(code, 1);
    assert!(err.contains("[identify] error: engine offline"), "{err}");
}

// ------------------------------------------------------------------- diag arms

// With neither root-only envelope readable in the sandbox but a reachable
// daemon, diag must name the keyring and template-key seals independently.
// Collapsing them back into one generic "seal envelope" row recreates #472:
// a healthy keyring seal can hide the broken template seal that face auth uses.
#[test]
fn diag_reports_both_seals_from_daemon_when_envelopes_are_unreadable() {
    let sb = Sandbox::new("diagarmed");
    serve(&sb.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: true,
            tpm_present: true,
            key_present: true,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");
    assert_eq!(code, 0);
    assert!(out.contains("irlume diag for 'tester'"), "{out}");
    assert!(
        out.contains("keyring seal  : armed, but not readable here"),
        "{out}"
    );
    assert!(
        out.contains("template seal : sealed, but not readable here"),
        "{out}"
    );

    let sb2 = Sandbox::new("diagunarmed");
    serve(&sb2.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: one_profile(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb2.cmd(&["diag", "--user", "tester"]), "diag");
    assert_eq!(code, 0);
    assert!(out.contains("keyring seal  : not armed"), "{out}");
    assert!(
        out.contains("template seal : not present (plaintext templates at rest"),
        "{out}"
    );

    let sb3 = Sandbox::new("diagempty");
    serve(&sb3.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb3.cmd(&["diag", "--user", "tester"]), "diag");
    assert_eq!(code, 0);
    assert!(out.contains("keyring seal  : not armed"), "{out}");
    assert!(
        out.contains("template seal : not present (no enrollment stored yet"),
        "{out}"
    );
    assert!(!out.contains("plaintext"), "{out}");
}

#[test]
fn diag_reports_keyring_and_template_states_independently() {
    let armed_keyring = Sandbox::new("diag-keyring-only");
    serve(&armed_keyring.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(
        &mut armed_keyring.cmd(&["diag", "--user", "tester"]),
        "diag",
    );
    assert_eq!(code, 0);
    assert!(out.contains("keyring seal  : armed"), "{out}");
    assert!(out.contains("template seal : MISSING ✗"), "{out}");

    let sealed_template = Sandbox::new("diag-template-only");
    serve(&sealed_template.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: true,
            tpm_present: true,
            key_present: true,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(
        &mut sealed_template.cmd(&["diag", "--user", "tester"]),
        "diag",
    );
    assert_eq!(code, 0);
    assert!(out.contains("keyring seal  : not armed"), "{out}");
    assert!(
        out.contains("template seal : sealed, but not readable here"),
        "{out}"
    );
}

#[test]
fn diag_does_not_call_a_seal_healthy_without_a_recorded_pcr_snapshot() {
    let sb = Sandbox::new("diag-no-pcr-snapshot");
    write_test_seal_without_pcr_snapshot(&sb.path("keyring/tester.json"));
    write_test_seal_without_pcr_snapshot(&sb.path("state/template-keys/tester.json"));

    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");

    assert_eq!(code, 0);
    assert!(out.contains("keyring seal  :"), "{out}");
    assert!(out.contains("template seal :"), "{out}");
    assert_eq!(
        out.matches(
            "PCR drift   : unknown ⚠ (envelope has no recorded PCR snapshot; unseal was not tested)"
        )
        .count(),
        2,
        "{out}"
    );
    assert!(!out.contains("can unseal"), "{out}");
}

#[test]
fn diag_reports_malformed_envelopes_as_corrupt_instead_of_falling_back() {
    let sb = Sandbox::new("diag-corrupt-envelopes");
    std::fs::write(sb.path("keyring/tester.json"), b"{not-json").unwrap();
    std::fs::create_dir_all(sb.path("state/template-keys")).unwrap();
    std::fs::write(
        sb.path("state/template-keys/tester.json"),
        b"{also-not-json",
    )
    .unwrap();

    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");

    assert_eq!(code, 0);
    assert!(
        out.contains(
            "keyring seal  : CORRUPT ✗ (envelope JSON is malformed; preserve the file and do not force-forget it)"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "template seal : CORRUPT ✗ (envelope JSON is malformed; preserve the file; run `irlume recovery restore` if a recovery passphrase was set, otherwise re-enroll)"
        ),
        "{out}"
    );
    assert!(!out.contains("daemon unreachable"), "{out}");
}

#[test]
fn diag_reports_an_encrypted_store_with_no_template_key_as_unrecoverable() {
    let sb = Sandbox::new("diag-missing-template-key");
    serve(&sb.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");

    assert_eq!(code, 0);
    assert!(
        out.contains("template seal : MISSING ✗ (encrypted templates cannot be opened; re-enroll)"),
        "{out}"
    );
    assert!(
        !out.contains("template seal : sealed, but not readable here"),
        "{out}"
    );
}

#[test]
fn diag_reports_a_missing_template_key_as_recoverable_when_a_recovery_wrap_exists() {
    let sb = Sandbox::new("diag-recoverable-template-key");
    serve(&sb.sock(), |request| match request {
        Request::HasSealedPassword { .. } => Response::HasPassword(false),
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: true,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");

    assert_eq!(code, 0);
    assert!(
        out.contains("template seal : MISSING ⚠ (recoverable: run `irlume recovery restore`)"),
        "{out}"
    );
    assert!(!out.contains("re-enroll"), "{out}");
}

#[test]
fn diag_does_not_call_a_reachable_daemon_unreachable_when_its_reply_is_unexpected() {
    let sb = Sandbox::new("diag-unexpected-reply");
    serve(&sb.sock(), |_| Response::Pong);

    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]), "diag");

    assert_eq!(code, 0);
    assert!(
        out.contains("keyring seal  : unknown (daemon returned an unexpected response)"),
        "{out}"
    );
    assert!(
        out.contains("template seal : unknown (daemon returned an unexpected response)"),
        "{out}"
    );
    assert!(!out.contains("daemon unreachable"), "{out}");
}

// ---------------------------------------------------------------- selinux load

// cli.rs covers `selinux status` + a bogus sub; this covers the `load` arm:
// the module file missing, the full success sequence, a failed semodule, and
// a failed relabel. The .pp is pinned through IRLUME_SELINUX_PP: the
// cwd-relative lookup is GONE (running `sudo irlume selinux load` from a
// directory holding a packaging/selinux/irlume.pp used to install the
// caller's file as system policy), and every tool the sequence runs is a
// fake at its fixed resolver path inside a private mount namespace. The
// first version of this test faked only semodule on PATH, so on a
// host with the packaged .pp installed it found the REAL module and drove
// the REAL systemctl through a try-restart of the host's daemon: a test
// that touches the machine it runs on is the bug, not the coverage.
#[test]
fn selinux_load_handles_missing_module_and_semodule_outcomes() {
    let sb = Sandbox::new("selinuxload");
    // No irlume.pp anywhere reachable: the not-found guard fires. Pin the
    // lookup with the env override so a host that really has the packaged
    // .pp installed (/usr/share/selinux/packages) cannot satisfy it.
    // A semodule fake keeps the SELinux-absence probe (which otherwise
    // short-circuits `load` on hosts without SELinux) out of the way, so
    // this still tests the .pp lookup path it was written for.
    sb.fake_tool("semodule", "exit 0");
    let mut miss = sb.isolated_root_cmd(&["selinux", "load"], &["semodule"]);
    miss.env("IRLUME_SELINUX_PP", sb.path("does-not-exist.pp"));
    let (code, _, err) = run(&mut miss, "selinux load");
    assert_eq!(code, 1);
    assert!(err.contains("irlume.pp not found"), "{err}");

    let pp = sb.path("irlume.pp");
    std::fs::write(&pp, b"\x00").unwrap();
    let with_pp = |sb: &Sandbox| {
        let mut c = sb.isolated_root_cmd(
            &["selinux", "load"],
            &["semodule", "systemctl", "restorecon"],
        );
        c.env("IRLUME_SELINUX_PP", &pp);
        c
    };

    // The whole sequence succeeds: load, restart, relabel.
    sb.fake_tool("semodule", "exit 0");
    sb.fake_tool("systemctl", "exit 0");
    sb.fake_tool("restorecon", "exit 0");
    let (code, out, _) = run(&mut with_pp(&sb), "selinux load");
    assert_eq!(code, 0);
    assert!(out.contains("loaded"), "{out}");

    // semodule fails: no success claim, and no relabel attempt behind it.
    sb.fake_tool("semodule", "exit 5");
    let (code, _, err) = run(&mut with_pp(&sb), "selinux load");
    assert_eq!(code, 1);
    assert!(err.contains("semodule exited"), "{err}");

    // The module loads but the relabel half fails: the old code claimed
    // success here (both statuses were discarded), which is the same false
    // done-report the shared sequence exists to prevent.
    sb.fake_tool("semodule", "exit 0");
    sb.fake_tool("restorecon", "exit 1");
    let (code, _, err) = run(&mut with_pp(&sb), "selinux load");
    assert_eq!(code, 1, "a failed relabel must not exit success: {err}");
    assert!(err.contains("relabel FAILED"), "{err}");
}

// ----------------------------------------------------------------- reseal arms

// cli.rs covers reseal success and the not-armed refusal. These are the armed
// paths that then go wrong: an empty piped password aborts (exit 2), and a
// nonsense seal response is reported, not trusted (exit 1).
#[test]
fn reseal_aborts_on_empty_password_and_flags_unexpected_response() {
    let metadata_ok = || Response::KeyringInfo {
        armed: true,
        policy: None,
        pcrs: Vec::new(),
        drifted: None,
        kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
    };
    let sb = Sandbox::new("resealempty");
    serve(&sb.sock(), move |req| match req {
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::KeyringMetadata { .. } => metadata_ok(),
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    // Armed, but the piped password is empty -> abort before sealing.
    let (code, out, _) = run_stdin(&mut sb.cmd(&["reseal", "--user", "tester"]), "\n", "reseal");
    assert_eq!(code, 2);
    assert!(out.contains("Re-binding 'tester'"), "{out}");

    let sb2 = Sandbox::new("resealbad");
    serve(&sb2.sock(), move |req| match req {
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::KeyringMetadata { .. } => metadata_ok(),
        _ => Response::Pong, // wrong answer to SealPassword
    });
    let (code, _, err) = run_stdin(
        &mut sb2.cmd(&["reseal", "--user", "tester"]),
        "pw\n",
        "reseal",
    );
    assert_eq!(code, 1);
    assert!(err.contains("[reseal] unexpected response"), "{err}");

    // A daemon refusal is shown as its text, which says what to do next.
    let sb3 = Sandbox::new("resealrefused");
    serve(&sb3.sock(), move |req| match req {
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::KeyringMetadata { .. } => metadata_ok(),
        Request::SealPassword { .. } => Response::Error("refused; run this".into()),
        _ => Response::Error("unexpected request".into()),
    });
    let (code, _, err) = run_stdin(
        &mut sb3.cmd(&["reseal", "--user", "tester"]),
        "pw\n",
        "reseal",
    );
    assert_eq!(code, 1);
    assert!(err.contains("[reseal] failed: refused; run this"), "{err}");
}

// ------------------------------------------------------------------ setup arms

// The already-enrolled branch (re-enroll prompt defaults to no on a non-tty),
// and the keyring-arm step reporting a daemon error (exits non-zero with
// partial-completion summary).
#[test]
fn setup_already_enrolled_skips_reenroll_and_reports_arm_failure() {
    let sb = Sandbox::new("setupenrolled");
    sb.fake_tester_home_without_keyring();
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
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
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: one_profile(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::SealPassword { .. } => Response::Error("tpm busy".into()),
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb.cmd_with_fakes(&["setup", "--user", "tester"]),
        "pw\n",
        "setup",
    );
    assert_eq!(
        code, 1,
        "a failed keyring arm during setup must exit non-zero: out={out} err={err}"
    );
    assert!(out.contains("already enrolled."), "{out}");
    assert!(
        out.contains("[6/6] PAM login wiring (manual step)"),
        "{out}"
    );
    assert!(out.contains("[failed] Keyring unlock"), "{out}");
    assert!(
        out.contains("irlume keyring arm --user 'tester'")
            && out.contains("irlume recovery setup --user 'tester'"),
        "setup follow-up commands must preserve --user: {out}"
    );
    assert!(
        !out.contains("setup complete"),
        "failed setup must not print setup complete: {out}"
    );
    assert!(
        err.contains("arm failed: tpm busy")
            && !err.contains("Error(")
            && err.contains("setup incomplete")
            && err.contains("irlume status --user 'tester'"),
        "the SealPassword error and incomplete verdict must surface cleanly: {err}"
    );
}

// The not-enrolled path where enroll MERGES into an existing face (created=false)
// vs where enroll fails outright. Both are run_enroll arms cli.rs never hits
// (its setup enroll returns created=true).
#[test]
fn setup_enroll_merge_and_enroll_failure_paths() {
    let sb = Sandbox::new("setupmerge");
    sb.fake_tester_home_without_keyring();
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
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
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::Enroll { .. } => Response::Enrolled {
            profile: "Face Profile 1".into(),
            created: false,
            added: 2,
            total: 8,
            room: Some(22),
            added_scans: Vec::new(),
            ambient_lit: None,
            coverage: None,
        },
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb.cmd_with_fakes(&["setup", "--user", "tester"]),
        "pw\n",
        "setup",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(
        out.contains("this face is already enrolled as 'Face Profile 1'"),
        "the merge arm names the existing profile: {out}"
    );
    assert!(out.contains("8 total"), "{out}");

    let sb2 = Sandbox::new("setupfail");
    sb2.fake_tester_home_without_keyring();
    serve(&sb2.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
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
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::Enroll { .. } => Response::Error("camera busy".into()),
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb2.cmd_with_fakes(&["setup", "--user", "tester"]),
        "pw\n",
        "setup",
    );
    assert_eq!(
        code, 1,
        "failed enrollment during setup must exit non-zero: out={out} err={err}"
    );
    assert!(
        err.contains("enroll failed: camera busy") && err.contains("setup incomplete"),
        "{err}"
    );
    assert!(
        out.contains("[failed] Face enrollment")
            && out.contains("irlume enroll --user 'tester'")
            && !out.contains("setup complete"),
        "failed enrollment must report partial completion and scoped retry command: {out}"
    );
}

#[test]
fn setup_handles_starting_daemon_and_unknown_enrollment_truthfully() {
    use std::sync::{Arc, Mutex};

    // 1. A starting daemon stops at preflight with wait/retry guidance and sends
    // zero enrollment or profile-listing requests.
    let sb_start = Sandbox::new("setupstarting");
    let seen_start: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let log_start = Arc::clone(&seen_start);
    serve(&sb_start.sock(), move |req| match req {
        Request::Ping => {
            log_start.lock().unwrap().push("Ping");
            Response::Ok("starting".into())
        }
        Request::ListProfiles { .. } => {
            log_start.lock().unwrap().push("ListProfiles");
            Response::Error("unexpected".into())
        }
        Request::Enroll { .. } => {
            log_start.lock().unwrap().push("Enroll");
            Response::Error("unexpected".into())
        }
        _ => Response::Error("unexpected".into()),
    });
    let (code, out, err) = run(&mut sb_start.cmd(&["setup", "--user", "tester"]), "setup");
    assert_eq!(code, 1, "starting daemon must fail preflight: {out} {err}");
    assert!(
        err.contains("still starting") && !err.contains("systemctl enable --now"),
        "starting daemon must advise waiting rather than enabling unit: {err}"
    );
    assert_eq!(
        *seen_start.lock().unwrap(),
        vec!["Ping"],
        "no enrollment or listing requests may fire before daemon readiness"
    );

    // 2. A failed `ListProfiles` keeps enrollment unknown instead of assuming
    // not-enrolled and firing a blind `Enroll`, and exits non-zero.
    let sb_unk = Sandbox::new("setupunk");
    sb_unk.fake_tester_home_without_keyring();
    let saw_enroll = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_enroll_srv = Arc::clone(&saw_enroll);
    serve(&sb_unk.sock(), move |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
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
        Request::ListProfiles { .. } => Response::Error("store metadata unreadable".into()),
        Request::Enroll { .. } => {
            saw_enroll_srv.store(true, std::sync::atomic::Ordering::SeqCst);
            Response::Error("must not enroll when listing failed".into())
        }
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb_unk.cmd_with_fakes(&["setup", "--user", "tester"]),
        "pw\n",
        "setup",
    );
    assert_eq!(
        code, 1,
        "unknown enrollment check must exit non-zero: {out} {err}"
    );
    assert!(
        !saw_enroll.load(std::sync::atomic::Ordering::SeqCst),
        "setup must not treat a failed ListProfiles as empty enrollment"
    );
    assert!(
        err.contains("could not check enrollment status: store metadata unreadable")
            && err.contains("setup incomplete"),
        "{err}"
    );
    assert!(
        out.contains("enrollment status is unknown")
            && out.contains("[failed] Face enrollment")
            && out.contains("irlume profiles list --user 'tester'")
            && out.contains("irlume enroll --user 'tester'")
            && !out.contains("setup complete"),
        "{out}"
    );

    // 3. Target usernames containing shell metacharacters are single-quoted in
    // printed follow-up commands while system-wide commands stay unscoped.
    let (code, out, err) = run_stdin(
        &mut sb_unk.cmd_with_fakes(&["setup", "--user", "o'brien"]),
        "pw\n",
        "setup",
    );
    assert_eq!(
        code, 1,
        "unknown enrollment must exit non-zero: {out} {err}"
    );
    let expected_flag = "--user 'o'\"'\"'brien'";
    assert!(
        out.contains(&format!("irlume profiles list {expected_flag}"))
            && out.contains(&format!("irlume enroll {expected_flag}"))
            && out.contains(&format!("irlume recovery setup {expected_flag}"))
            && out.contains("irlume login status")
            && !out.contains(&format!("irlume login status {expected_flag}")),
        "per-user follow-ups must quote --user while system-wide commands stay unscoped: {out}"
    );
    assert!(
        err.contains(&format!("irlume status {expected_flag}")),
        "incomplete verdict must scope status command: {err}"
    );
}

// ------------------------------------------------ per-command daemon-error arms

// A daemon that answers every request with an error: each command must surface
// its own "<action> failed" / "[cmd] <err>" line and exit 1. These are the
// Ok(Response::Error(_)) arms (distinct from the dead-socket Err arms cli.rs
// already covers).
#[test]
fn daemon_error_responses_surface_per_command() {
    let sb = Sandbox::new("allerr");
    sb.fake_tester_home_without_keyring();
    serve(&sb.sock(), |_| Response::Error("nope".into()));

    // (argv, stdin, needle in stderr)
    let cases: &[(&[&str], &str, &str)] = &[
        (&["enroll", "--user", "tester"], "", "enroll failed: nope"),
        (
            &["profiles", "list", "--user", "tester"],
            "",
            "[profiles] nope",
        ),
        (
            &["set-cameras", "/dev/video0", "/dev/video2"],
            "",
            "[set-cameras] nope",
        ),
        (&["ir-setup", "--dry-run"], "", "[ir-setup] nope"),
        (
            &["keyring", "status", "--user", "tester"],
            "",
            "status failed: nope",
        ),
        (
            &["keyring", "forget", "--user", "tester"],
            "",
            "forget failed: nope",
        ),
        (
            &["keyring", "arm", "--user", "tester"],
            "pw\n",
            "arm failed: nope",
        ),
        (
            &["recovery", "restore", "--user", "tester"],
            "pass\n",
            "restore failed: nope",
        ),
        (
            &["recovery", "forget", "--user", "tester"],
            "",
            "forget failed: nope",
        ),
    ];
    for (argv, input, needle) in cases {
        let desc = argv.join(" ");
        let (code, _, err) = if input.is_empty() {
            run(&mut sb.cmd_with_fakes(argv), &desc)
        } else {
            run_stdin(&mut sb.cmd_with_fakes(argv), input, &desc)
        };
        assert_eq!(code, 1, "`{desc}` on a daemon error must exit 1: {err}");
        assert!(err.contains(needle), "`{desc}` stderr: {err}");
    }
}

#[test]
fn profile_removal_explains_approval_and_recovery_cleanup() {
    let sb = Sandbox::new("removalapproval");
    serve(&sb.sock(), |_| Response::Ok("removed".into()));
    for args in [
        vec![
            "profiles",
            "delete",
            "--profile",
            "primary",
            "--user",
            "tester",
        ],
        vec!["profiles", "forget-model", "shipped", "--user", "tester"],
    ] {
        let (code, out, err) = run(&mut sb.cmd(&args), "profile removal");
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("OS approval"), "{out}");
        assert!(out.contains("recovery passphrase"), "{out}");
    }
    let (code, out, err) = run(
        &mut sb.cmd(&[
            "profiles",
            "delete",
            "--profile",
            "primary",
            "--scan",
            "one",
            "--user",
            "tester",
        ]),
        "scan removal",
    );
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("OS approval"), "{out}");
}

#[test]
fn forget_model_sends_the_resolved_space_over_the_wire() {
    // The CLI resolves the model NAME to its embedding-space tag; the daemon
    // only ever sees the tag. The fake daemon asserts the exact request, so a
    // resolver regression (name passed through raw, tag mangled) fails here
    // and not on a real enrollment. With the third-party lane removed
    // (ADR-0015) the resolvable names are 'shipped' and literal embed spaces.
    let sb = Sandbox::new("forgetwire");
    let want = irlume_core::storage::LEGACY_RECOGNIZER_SPACE.to_string();
    serve(&sb.sock(), move |req| match req {
        Request::ForgetRecognizer { user, space } if user == "tester" && *space == want => {
            Response::Ok(format!("forgot recognizer {space}: 2 scan(s) removed"))
        }
        other => Response::Error(format!("unexpected request {other:?}")),
    });
    let (code, out, err) = run(
        &mut sb.cmd(&["profiles", "forget-model", "shipped", "--user", "tester"]),
        "forget-model",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("2 scan(s) removed"), "{out}");
}

// The write-side commands' unexpected-response arms (keyring arm/forget,
// recovery setup/restore/forget). cli.rs's Pong sweep does not include these.
#[test]
fn unexpected_responses_for_keyring_and_recovery_writes() {
    let sb = Sandbox::new("pongwrites");
    sb.fake_tester_home_without_keyring();
    serve(&sb.sock(), |_| Response::Pong);
    let cases: &[(&[&str], &str)] = &[
        (&["keyring", "arm", "--user", "tester"], "pw\n"),
        (&["keyring", "forget", "--user", "tester"], ""),
        // Must clear the 12-character floor, or the CLI refuses it before the
        // daemon is asked and this case stops testing the response handling.
        (
            &["recovery", "setup", "--user", "tester"],
            "correct horse battery\n",
        ),
        (&["recovery", "restore", "--user", "tester"], "pass\n"),
        (&["recovery", "forget", "--user", "tester"], ""),
    ];
    for (argv, input) in cases {
        let desc = argv.join(" ");
        let (code, _, err) = if input.is_empty() {
            run(&mut sb.cmd_with_fakes(argv), &desc)
        } else {
            run_stdin(&mut sb.cmd_with_fakes(argv), input, &desc)
        };
        assert_eq!(code, 1, "`{desc}` must reject a nonsense response: {err}");
        assert!(
            err.contains("unexpected response"),
            "`{desc}` stderr: {err}"
        );
    }
}

// ------------------------------------------------------------- fingerprint arm

// `fingerprint enable` as a normal user: with no usable reader it stops at the
// capability check, and with a reader present it stops at the root guard. Either
// way it exits 1 without touching the sensor. (cli.rs covers `disable`'s guard;
// this covers `enable`'s two pre-hardware exits.)
#[test]
fn fingerprint_enable_exits_without_privilege_or_reader() {
    if is_root() {
        return; // the unprivileged guards are what is under test
    }
    let sb = Sandbox::new("fpenable");
    let (code, _, err) = run(
        &mut sb.cmd(&["fingerprint", "enable"]),
        "fingerprint enable",
    );
    assert_eq!(code, 1);
    assert!(
        err.contains("no usable reader") || err.contains("sudo irlume fingerprint enable"),
        "enable must exit at the reader check or the root guard: {err}"
    );
}

// -------------------------------------------------------------------- logs arm

// The `logs` spawn-failure arm: with journalctl absent from PATH, the exec fails
// and the command reports it (exit 1) rather than panicking. cli.rs covers the
// argv assembly and a non-zero journalctl exit, not the un-spawnable case.
#[test]
fn logs_reports_when_journalctl_cannot_be_run() {
    let sb = Sandbox::new("logsnojournal");
    // PATH is ONLY the (journalctl-free) sandbox bin dir, so the lookup fails.
    let mut cmd = sb.cmd(&["logs"]);
    cmd.env("PATH", sb.path("bin"));
    let (code, _, err) = run(&mut cmd, "logs");
    assert_eq!(code, 1);
    assert!(err.contains("could not run journalctl"), "{err}");
}

// `profiles` takes its subcommand from the arguments, not from position 1. The
// usage line documents `irlume profiles [--user U] <subcommand>`, and the
// machine path already matches on presence for exactly this reason, but the
// human path read args[1]: `profiles --user tester list` made "--user" the
// subcommand and answered usage on a well-formed command.
#[test]
fn profiles_accepts_a_flag_before_the_subcommand() {
    let sb = Sandbox::new("profiles-flag-first");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: one_profile(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        _ => Response::Error("unexpected".into()),
    });

    let (code, out, err) = run(
        &mut sb.cmd(&["profiles", "--user", "tester", "list"]),
        "profiles --user tester list",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(out.contains("Face Profile 1"), "stdout={out} stderr={err}");
    assert!(
        !err.contains("usage: irlume profiles"),
        "the documented order must not print usage; stderr={err}"
    );

    // The `--flag=value` spelling carries its own value, so the subcommand is
    // the very next argument rather than one further along.
    let (code, out, err) = run(
        &mut sb.cmd(&["profiles", "--user=tester", "list"]),
        "profiles --user=tester list",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(out.contains("Face Profile 1"), "stdout={out} stderr={err}");
}

// The flags-first grammar is documented for every per-user subcommand
// command (the global `--user U` convention plus each usage line), but the
// dispatcher bound every subcommand to position 1, so keyring, recovery, and
// fingerprint all answered usage on their own documented shape. #637 fixed
// profiles; these pin the same rule for the rest through the shared scanner.
#[test]
fn keyring_accepts_a_flag_before_the_subcommand_and_keeps_the_user() {
    let sb = Sandbox::new("keyring-flag-first");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = seen.clone();
    serve(&sb.sock(), move |req| {
        if let Request::KeyringInfo { user } = &req {
            sink.lock().unwrap().push(user.clone());
        }
        match req {
            Request::Ping => Response::Pong,
            Request::KeyringInfo { .. } => Response::KeyringInfo {
                armed: false,
                policy: None,
                pcrs: vec![],
                drifted: None,
                kind: None,
            },
            _ => Response::Error("unexpected request".into()),
        }
    });
    let (code, out, err) = run(
        &mut sb.cmd(&["keyring", "--user", "tester", "status"]),
        "keyring --user tester status",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(!err.contains("usage: irlume keyring"), "stderr={err}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["tester".to_string()],
        "the flag's value reached the daemon, not the subcommand slot"
    );
}

#[test]
fn recovery_accepts_a_flag_before_the_subcommand() {
    let sb = Sandbox::new("recovery-flag-first");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run(
        &mut sb.cmd(&["recovery", "--user", "tester", "status"]),
        "recovery --user tester status",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(!err.contains("usage: irlume recovery"), "stderr={err}");
}

#[test]
fn recovery_restore_does_not_claim_a_successful_face_authentication() {
    let sb = Sandbox::new("recovery-restore-scope");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::RecoveryRestore { user, passphrase }
            if user == "tester" && passphrase.expose() == b"synthetic passphrase" =>
        {
            Response::Ok("template key restored and re-sealed for 'tester'".into())
        }
        _ => Response::Error("unexpected recovery request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb.cmd(&["recovery", "restore", "--user", "tester"]),
        "synthetic passphrase\n",
        "recovery restore scope",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("template key restored"), "{out}");
    assert!(
        !out.contains("face unlock is restored"),
        "key restoration does not override authentication policy: {out}"
    );
}

#[test]
fn fingerprint_accepts_a_flag_before_the_subcommand() {
    // status answers without fprintd installed (it reports the absence), so
    // the discriminating assertion is the usage line: the position-1 binding
    // turned the documented order into a usage error before the scan existed.
    let sb = Sandbox::new("fingerprint-flag-first");
    let (code, out, err) = run(
        &mut sb.cmd(&["fingerprint", "--user", "tester", "status"]),
        "fingerprint --user tester status",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(!err.contains("usage: irlume fingerprint"), "stderr={err}");
    assert!(out.contains("[fingerprint]"), "stdout={out}");
}

/// The scanner's hard case: a username that IS a subcommand name. `--user
/// list` must consume `list` as the flag's value, leaving `add-scan` the
/// subcommand; a position-blind scan would send ListProfiles instead of the
/// requested AddScan.
#[test]
fn a_username_matching_a_subcommand_is_not_eaten_by_the_scan() {
    let sb = Sandbox::new("profiles-user-named-list");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let sink = seen.clone();
    serve(&sb.sock(), move |req| {
        if let Request::AddScan { user, profile, .. } = &req {
            sink.lock().unwrap().push((user.clone(), profile.clone()));
        }
        match req {
            Request::Ping => Response::Pong,
            Request::AddScan { .. } => Response::Enrolled {
                profile: "p".into(),
                created: true,
                added: 1,
                total: 1,
                room: None,
                added_scans: vec!["scan-1".into()],
                ambient_lit: None,
                coverage: None,
            },
            _ => Response::Error("unexpected request".into()),
        }
    });
    let (code, out, err) = run(
        &mut sb.cmd(&["profiles", "--user", "list", "add-scan", "--profile", "p"]),
        "profiles --user list add-scan --profile p",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("list".to_string(), "p".to_string())],
        "user 'list' was the flag value, 'add-scan' the subcommand"
    );
}

/// forget-model's model name is the one positional in the profiles family,
/// and it used to be read at a fixed index (args[2]); under the now-reachable
/// flags-first shape that index points at the flag's value. The positional
/// must be the first non-flag token after the subcommand.
#[test]
fn forget_model_finds_its_positional_after_a_leading_flag() {
    let sb = Sandbox::new("profiles-forget-flag-first");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let sink = seen.clone();
    serve(&sb.sock(), move |req| {
        if let Request::ForgetRecognizer { user, space } = &req {
            sink.lock().unwrap().push((user.clone(), space.clone()));
        }
        match req {
            Request::Ping => Response::Pong,
            Request::ForgetRecognizer { .. } => Response::Ok("forgotten".into()),
            _ => Response::Error("unexpected request".into()),
        }
    });
    let (code, out, err) = run(
        &mut sb.cmd(&["profiles", "--user", "tester", "forget-model", "shipped"]),
        "profiles --user tester forget-model shipped",
    );
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            "tester".to_string(),
            irlume_core::storage::LEGACY_RECOGNIZER_SPACE.to_string()
        )],
        "the model name after the subcommand reached the daemon"
    );
}

#[test]
fn tui_without_a_terminal_reports_failure() {
    let s = Sandbox::new("tui-no-tty");
    let out = s.cmd(&["tui"]).output().unwrap();
    assert!(
        !out.status.success(),
        "a TUI that never started must not report success"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));
}

#[test]
fn trace_summary_warns_on_stderr_when_parent_sync_fails_while_keeping_success() {
    use irlume_common::diagnostics::{
        CategoricalOutcome, OperationClass, OperationId, TraceEventKind, TraceLimits, TraceRecord,
        TraceWarning, CURRENT_TRACE_SCHEMA_VERSION,
    };
    use std::os::unix::fs::PermissionsExt as _;

    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    let sb = Sandbox::new("trace-summary-durability-warn");
    let input = sb.root.join("trace.jsonl");
    let out_dir = sb.root.join("write-only-parent");
    std::fs::create_dir(&out_dir).unwrap();
    let output = out_dir.join("summary.txt");

    let ctrl_id = OperationId::from_bytes([0x00; 16]);
    let limits = TraceLimits::bounded(60_000);
    let records = [
        TraceRecord {
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
            sequence: 0,
            monotonic_us: 0,
            utc_unix_ms: 1,
            operation_id: ctrl_id,
            operation: OperationClass::Status,
            event: TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            terminal: false,
        },
        TraceRecord {
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
            sequence: 1,
            monotonic_us: 10_000,
            utc_unix_ms: 1,
            operation_id: ctrl_id,
            operation: OperationClass::Status,
            event: TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            terminal: true,
        },
    ];
    let mut bytes = Vec::new();
    for record in &records {
        serde_json::to_writer(&mut bytes, record).unwrap();
        bytes.push(b'\n');
    }
    std::fs::write(&input, &bytes).unwrap();

    // Write+search without read (0300): non-root can create/rename inside the
    // directory, while opening the parent directory O_RDONLY for fsync fails
    // with EACCES and surfaces SecureArtifact's durability_warning.
    let _restore = RestoreDirMode(out_dir.clone());
    std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o300)).unwrap();

    let (code, stdout, stderr) = run(
        &mut sb.cmd(&[
            "trace",
            "summary",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]),
        "trace summary with unsyncable parent dir",
    );
    drop(_restore);

    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("Share-safe trace summary created:"),
        "expected publication confirmation on stdout: {stdout}"
    );
    assert!(output.is_file(), "published summary file must be visible");
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    if !is_root() {
        assert!(
            stderr.contains("irlume trace summary: durability warning:"),
            "non-root parent fsync EACCES must warn on stderr; got stderr={stderr:?}"
        );
    }
}

#[test]
fn doctor_and_logs_debug_reject_unknown_or_contradictory_args_before_rpc() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let sb = Sandbox::new("arg-validation-no-rpc");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_server = Arc::clone(&hits);
    serve(&sb.sock(), move |_| {
        hits_server.fetch_add(1, Ordering::Relaxed);
        Response::Pong
    });

    for argv in [
        &["doctor", "--chek"][..],
        &["doctor", "--check", "--check"][..],
        &["doctor", "--user"][..],
        &["doctor", "stray"][..],
        &["logs", "debug", "status", "off"][..],
        &["logs", "debug", "on", "off"][..],
        &["logs", "debug", "off", "--extra"][..],
        &["logs", "debug", "--bogus"][..],
    ] {
        let (code, _, stderr) = run(&mut sb.cmd(argv), "invalid argv");
        assert_eq!(code, 2, "expected exit 2 for {argv:?}; stderr={stderr}");
    }
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "invalid doctor or logs debug invocations must not send any daemon RPC"
    );
}

#[test]
fn status_on_socket_eacces_reports_readiness_unknown_and_skips_followup_rpcs() {
    use std::os::unix::fs::PermissionsExt as _;

    if is_root() {
        return;
    }
    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let sb = Sandbox::new("status-eacces");
    let locked_dir = sb.path("locked-sock-dir");
    std::fs::create_dir_all(&locked_dir).unwrap();
    let _restore = RestoreDirMode(locked_dir.clone());
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    let mut cmd = sb.cmd(&["status", "--user", "tester"]);
    cmd.env("IRLUME_SOCKET", locked_dir.join("irlume.sock"));
    let (code, stdout, stderr) = run(&mut cmd, "status with EACCES socket");
    drop(_restore);

    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("daemon        : socket access denied; readiness unknown"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("daemon        : running"),
        "EACCES must never claim daemon is running: {stdout}"
    );
    assert!(
        stdout.contains("enrollment    : unknown (socket access denied)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("keyring unlock: unknown (socket access denied)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("preferences   : local observation; daemon socket access denied"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("daemon unreachable"),
        "dependent observations must reuse socket access denied cause: {stdout}"
    );
}

#[test]
fn doctor_store_errors_and_tpm_requires_admin_reason_in_json() {
    let sb = Sandbox::new("doctor-store-and-admin");
    serve(&sb.sock(), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "none".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: false,
            adapter: false,
            rgb_pad: None,
            ir_pad: None,
            version: env!("CARGO_PKG_VERSION").into(),
            apparmor: None,
            split_trust: None,
            model_cache: None,
            capture_blocked: None,
            debug_logging_active: Some(false),
        },
        Request::RecoveryStatus { .. } => {
            Response::Error("template metadata store unreadable: sqlite page error".into())
        }
        Request::ListProfiles { .. } => {
            Response::Error("enrollment store corrupt for secret-user-xyz".into())
        }
        Request::TpmReadiness => {
            Response::Error("TPM readiness requires root (peer uid 1000)".into())
        }
        Request::TpmEndorsement => {
            Response::Error("TPM endorsement requires root (peer uid 1000)".into())
        }
        _ => Response::Error("bad request".into()),
    });

    // Human report must NOT misreport a store error as "daemon not reachable".
    let (code, human, err) = run(
        &mut sb.cmd(&["doctor", "--user", "secret-user-xyz"]),
        "doctor human store error",
    );
    assert_eq!(code, 0, "{human}\n{err}");
    let templates_line = human
        .lines()
        .find(|line| line.starts_with("[doctor] templates (secret-user-xyz):"))
        .unwrap_or_else(|| panic!("missing templates line: {human}"));
    assert!(
        templates_line.contains("store or metadata error"),
        "{templates_line}"
    );
    assert!(
        !templates_line.contains("daemon not reachable"),
        "{templates_line}"
    );

    // Machine JSON must mark templates/recovery-passphrase unknown without leaking
    // account names or raw store error prose, and emit `requires_admin` on actual
    // root-privilege TPM refusals.
    let (code, raw_json, err) = run(&mut sb.cmd(&["doctor", "--json"]), "doctor json");
    assert_eq!(code, 0, "{raw_json}\n{err}");
    let doc: serde_json::Value = serde_json::from_str(&raw_json).expect("valid doctor json");
    let checks = doc["data"]["checks"].as_array().expect("checks array");
    let find = |id: &str| {
        checks
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id}: {raw_json}"))
    };

    assert_eq!(find("templates")["state"], "unknown");
    assert_eq!(find("recovery-passphrase")["state"], "unknown");
    assert!(
        !raw_json.contains("sqlite page error"),
        "raw store error prose must not leak into JSON: {raw_json}"
    );
    assert!(
        !raw_json.contains("secret-user-xyz"),
        "account name must not leak into JSON: {raw_json}"
    );

    for admin_id in [
        "tpm-firmware",
        "tpm-pcr-bank",
        "tpm-lockout",
        "tpm-storage-keys",
        "tpm-endorsement",
    ] {
        let check = find(admin_id);
        assert_eq!(check["state"], "unknown", "{admin_id}: {check}");
        assert_eq!(
            check["reason"], "requires_admin",
            "{admin_id} must expose typed requires_admin reason: {check}"
        );
    }

    // With no daemon at all, none of the TPM checks may emit `requires_admin`.
    let sb_down = Sandbox::new("doctor-down-no-admin-reason");
    let (code, down_json, err) = run(&mut sb_down.cmd(&["doctor", "--json"]), "doctor json down");
    assert_eq!(code, 0, "{down_json}\n{err}");
    let down_doc: serde_json::Value = serde_json::from_str(&down_json).expect("valid json");
    let down_checks = down_doc["data"]["checks"].as_array().expect("checks");
    for id in [
        "tpm",
        "tpm-firmware",
        "tpm-pcr-bank",
        "tpm-lockout",
        "tpm-storage-keys",
        "tpm-endorsement",
    ] {
        let check = down_checks
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(
            check.get("reason").is_none(),
            "daemon-down {id} must NOT emit requires_admin: {check}"
        );
    }
}

#[test]
fn camera_census_and_camera_mode_reject_extra_and_unknown_flags() {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    let sb = Sandbox::new("camera-census-mode-extra-flags");
    let sock = sb.path("daemon.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_srv.load(Ordering::Relaxed) {
                break;
            }
            if stream.is_ok() {
                hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    for (args, expected_usage) in [
        (vec!["camera-mode", "--json"], "usage: irlume camera-mode"),
        (
            vec!["camera-mode", "--user", "alice"],
            "usage: irlume camera-mode",
        ),
        (vec!["camera-mode", "--bogus"], "usage: irlume camera-mode"),
        (
            vec!["camera", "census", "--bogus"],
            "usage: irlume camera census [--json]",
        ),
        (
            vec!["camera", "census", "--user", "alice"],
            "usage: irlume camera census [--json]",
        ),
    ] {
        let mut cmd = sb.cmd(&args);
        cmd.env("IRLUME_SOCKET", &sock);
        let (code, out, err) = run(&mut cmd, &args.join(" "));
        assert_eq!(code, 2, "{args:?}: stdout={out:?} stderr={err:?}");
        assert!(out.is_empty(), "{args:?}: unexpected stdout={out:?}");
        assert!(
            err.contains("unexpected argument") && err.contains(expected_usage),
            "{args:?}: stderr={err:?}"
        );
    }

    stop.store(true, Ordering::Relaxed);
    let _ = UnixStream::connect(&sock);
    server.join().unwrap();
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "rejected camera-mode / camera census flags must never contact the daemon"
    );
}
