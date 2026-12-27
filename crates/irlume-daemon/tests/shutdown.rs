// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The daemon must exit promptly on SIGTERM so a package-upgrade restart never
//! stalls. irlume installs no signal handler, so SIGTERM uses the default
//! disposition (immediate terminate); this test guards against a future change
//! that adds a SIGINT-only handler and accidentally swallows SIGTERM, the exact
//! bug that made a sibling project hang 90s on every restart.
//!
//! Gated: needs the ONNX models and libonnxruntime to boot the daemon. CI
//! provides both; without them the test returns early.
//!
//! `backend_startup` boots the daemon on the installed paths for the
//! inference backend record. Its cases live in a subdirectory file of this
//! target, not a target of their own, so the lane that runs this target
//! with `--ignored` runs them once.

#[path = "backend_startup/cases.rs"]
mod backend_startup;

use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Owns a spawned `irlumed` child process and its temporary directory,
/// guaranteeing kill + reap (`wait`) + directory removal on every exit path,
/// including assertion panics and timeouts.
struct DaemonGuard {
    child: Option<Child>,
    dir: PathBuf,
}

impl DaemonGuard {
    fn unique_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("irlumed-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn spawn(dir: PathBuf, mut command: Command) -> Self {
        let mut guard = Self { child: None, dir };
        guard.child = Some(command.spawn().expect("spawn irlumed"));
        guard
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("daemon child still owned").id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => {
                let status = child.try_wait()?;
                if status.is_some() {
                    self.child = None;
                }
                Ok(status)
            }
            None => Ok(None),
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ping_daemon(socket: &Path) -> std::io::Result<irlume_common::Response> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut request =
        serde_json::to_string(&irlume_common::Request::Ping).expect("serialize Request::Ping");
    request.push('\n');
    stream.write_all(request.as_bytes())?;
    let mut reply = String::new();
    if BufReader::new(stream).read_line(&mut reply)? == 0 {
        return Err(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "daemon closed connection before replying to Ping",
        ));
    }
    serde_json::from_str(reply.trim()).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))
}

#[test]
fn nss_helper_exits_without_starting_the_daemon() {
    let dir = std::env::temp_dir().join(format!("irlumed-nss-helper-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("must-not-open.sock");
    for (query, expected) in [
        (r#"{"Uid":0}"#, "Found"),
        (r#"{"Name":"root"}"#, "Found"),
        (r#"{"Name":"a\u0000b"}"#, "Absent"),
        ("malformed", "Unknown"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_irlumed"));
        command
            .arg("--internal-nss-lookup")
            .env("IRLUME_SOCKET", &socket)
            .env("IRLUME_STATE_DIR", &dir)
            .env("IRLUME_CONFIG_DIR", &dir)
            .env("IRLUME_DET_MODEL", dir.join("no-model"))
            .env("IRLUME_FORCE_NO_IR", "1")
            .env("IRLUME_RGB_DEVICE", "/nonexistent-rgb")
            .env("IRLUME_IR_DEVICE", "/nonexistent-ir");
        let output = irlume_common::process::output_with_input_until(
            &mut command,
            query.as_bytes(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        let json = text
            .lines()
            .find_map(|line| line.strip_prefix("IRLUME_NSS_REPLY:"))
            .unwrap();
        let reply: serde_json::Value = serde_json::from_str(json).unwrap();
        if expected == "Found" {
            assert_eq!(reply["Found"]["uid"], 0);
        } else {
            assert_eq!(reply, expected);
        }
        assert!(
            !socket.exists(),
            "the private helper must not bind a daemon socket"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn models_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../models")
}

fn ort_dylib() -> Option<String> {
    if let Ok(p) = std::env::var("ORT_DYLIB_PATH") {
        if PathBuf::from(&p).exists() {
            return Some(p);
        }
    }
    for c in [
        "/usr/share/irlume/onnxruntime/lib/libonnxruntime.so",
        "/usr/lib64/libonnxruntime.so",
        "/usr/lib/libonnxruntime.so",
        "/usr/lib/x86_64-linux-gnu/libonnxruntime.so",
    ] {
        if PathBuf::from(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

#[test]
#[ignore = "needs ONNX models + onnxruntime to boot the daemon (CI provides them)"]
fn daemon_exits_promptly_on_sigterm() {
    let models = models_dir();
    let det = models.join("face_detection_yunet_2023mar.onnx");
    let model = models.join("glintr100.onnx");
    let mesh = models.join("face_landmark.onnx");
    let blaze = models.join("blaze_face_short_range.onnx");
    let Some(ort) = ort_dylib() else {
        eprintln!("SKIP: no libonnxruntime found");
        return;
    };
    if !det.exists() || !model.exists() {
        eprintln!("SKIP: models not present (bash scripts/fetch-models.sh)");
        return;
    }

    let dir = DaemonGuard::unique_dir("sigterm");
    let socket = dir.join("irlumed.sock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlumed"));
    cmd.env("IRLUME_SOCKET", &socket)
        .env("IRLUME_STATE_DIR", &dir)
        .env("IRLUME_CONFIG_DIR", &dir)
        .env("IRLUME_DET_MODEL", &det)
        .env("IRLUME_MODEL", &model)
        .env("IRLUME_MESH_MODEL", &mesh)
        .env("IRLUME_BLAZE_MODEL", &blaze)
        .env("ORT_DYLIB_PATH", &ort)
        .env("IRLUME_IGNORE_LID_STATE", "1")
        .env("IRLUME_LOGIND_MONITOR", "0")
        // No real camera work: point the pair at nonexistent nodes so the
        // daemon does not contend with a running instance on this machine.
        .env("IRLUME_RGB_DEVICE", "/nonexistent-rgb")
        .env("IRLUME_IR_DEVICE", "/nonexistent-ir");
    let mut child = DaemonGuard::spawn(dir, cmd);

    // Wait for observable daemon readiness (Request::Ping -> Response::Pong)
    // rather than mere socket existence, so SIGTERM exercises an initialized
    // daemon with loaded models and a running worker.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited during startup: {status}");
        }
        if matches!(ping_daemon(&socket), Ok(irlume_common::Response::Pong)) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "daemon never reached ready state (Response::Pong)");

    // SIGTERM and require exit within 3s (default disposition is immediate;
    // this fails loudly if a handler ever swallows it).
    let pid = child.id() as libc::pid_t;
    // SAFETY: `pid` is the live child owned by `DaemonGuard` and has not been reaped.
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "kill(SIGTERM) failed: {}",
        std::io::Error::last_os_error()
    );

    let stop = Instant::now() + Duration::from_secs(3);
    let mut exit_status = None;
    while Instant::now() < stop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) if e.kind() == ErrorKind::Other => break,
            Err(e) => panic!("try_wait: {e}"),
        }
    }
    let status = exit_status
        .expect("daemon did not exit within 3s of SIGTERM (a signal handler may be swallowing it)");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "expected SIGTERM termination, got {status}"
    );
}

/// The socket must exist and accept requests before the daemon has finished
/// starting up, not after.
///
/// Startup loads models and then walks every enrollment, touching the TPM per
/// user; measured 11 seconds from exec to the old bind on a ThinkPad X13. With
/// the bind at the end of that, a greeter authenticating during the window gets
/// `connect()` refused, and a fingerprint login's keyring release never happens.
/// `pam_irlume`'s `keyring` line is `optional` and swallows the failure by
/// design, so the user meets a keyring prompt later with nothing in any log
/// (#244).
///
/// The test validates the monotonic startup state machine: the socket becomes
/// connectable promptly, `Request::Ping` yields zero or more
/// `Response::Ok("starting")` replies before `Response::Pong` (never
/// regressing back to `"starting"` or returning an unexpected reply), and
/// reaches steady `Response::Pong` once startup finishes. Deterministic
/// pre-readiness `"starting"` -> `Pong` transition coverage also lives in
/// `irlumed::tests::serve_peer_until_transitions_ping_from_starting_to_pong_on_engine_ready`,
/// so fast runners with warm caches never flake here.
#[test]
fn the_socket_is_connectable_before_startup_finishes() {
    let models = models_dir();
    let det = models.join("face_detection_yunet_2023mar.onnx");
    let model = models.join("glintr100.onnx");
    let Some(ort) = ort_dylib() else {
        eprintln!("SKIP: no libonnxruntime found");
        return;
    };
    if !det.exists() || !model.exists() {
        eprintln!("SKIP: models not present (bash scripts/fetch-models.sh)");
        return;
    }

    let dir = DaemonGuard::unique_dir("early-bind");
    let socket = dir.join("irlumed.sock");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlumed"));
    cmd.env("IRLUME_SOCKET", &socket)
        .env("IRLUME_STATE_DIR", &dir)
        .env("IRLUME_CONFIG_DIR", &dir)
        .env("IRLUME_DET_MODEL", &det)
        .env("IRLUME_MODEL", &model)
        .env("IRLUME_MESH_MODEL", models.join("face_landmark.onnx"))
        .env(
            "IRLUME_BLAZE_MODEL",
            models.join("blaze_face_short_range.onnx"),
        )
        .env("ORT_DYLIB_PATH", &ort)
        .env("IRLUME_IGNORE_LID_STATE", "1")
        .env("IRLUME_LOGIND_MONITOR", "0")
        .env("IRLUME_RGB_DEVICE", "/nonexistent-rgb")
        .env("IRLUME_IR_DEVICE", "/nonexistent-ir");
    let started = Instant::now();
    let mut child = DaemonGuard::spawn(dir, cmd);

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut first_reply_at: Option<Duration> = None;
    let mut saw_ready = false;
    let mut ready_pings = 0usize;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited during startup: {status}");
        }
        match ping_daemon(&socket) {
            Ok(irlume_common::Response::Ok(msg)) if msg == "starting" => {
                assert!(
                    !saw_ready,
                    "daemon regressed to Response::Ok(\"starting\") after reaching Response::Pong"
                );
                first_reply_at.get_or_insert_with(|| started.elapsed());
            }
            Ok(irlume_common::Response::Pong) => {
                first_reply_at.get_or_insert_with(|| started.elapsed());
                saw_ready = true;
                ready_pings += 1;
                if ready_pings >= 2 {
                    break;
                }
            }
            Ok(other) => panic!("unexpected Ping reply during startup: {other:?}"),
            Err(err) if saw_ready => {
                panic!("daemon stopped answering Ping after reaching Response::Pong: {err}");
            }
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let first_reply_at =
        first_reply_at.expect("socket never accepted a Ping within 30s of daemon start (#244)");
    // Model loading alone is over a second on every measured machine, so a bind
    // moved after startup work cannot answer its first Ping this early.
    assert!(
        first_reply_at < Duration::from_secs(1),
        "socket took {first_reply_at:?} to answer its first Ping; early bind should serve \
         clients promptly before slow model loading finishes (#244)"
    );
    assert!(
        saw_ready && ready_pings >= 2,
        "daemon must reach and stay in ready state (Response::Pong) within 30s"
    );
}

#[test]
fn daemon_startup_sweeps_split_artifacts_and_preserves_high_water() {
    use sha2::{Digest as _, Sha256};

    let dir = DaemonGuard::unique_dir("split-sweep");
    let socket = dir.join("irlumed.sock");
    let split_dir = dir.join(irlume_common::split_publish::GENERATION_DIR);
    std::fs::create_dir_all(&split_dir).expect("create split-pairs dir");

    let gen1 = "version=1\n";
    let gen3 = "version=1\n\
pair.0.rgb_identity=a:1\n\
pair.0.rgb_path=/dev/video0\n\
pair.0.rgb_controller=0000:00:14.0\n\
pair.0.rgb_domain=usb2\n\
pair.0.rgb_ports=1\n\
pair.0.ir_identity=b:2\n\
pair.0.ir_path=/dev/video2\n\
pair.0.ir_controller=0000:00:14.0\n\
pair.0.ir_domain=usb2\n\
pair.0.ir_ports=2\n";
    let digest = format!(
        "sha256:{}",
        Sha256::digest(gen3.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    std::fs::write(split_dir.join("1.conf"), gen1).unwrap();
    std::fs::write(split_dir.join("3.conf"), gen3).unwrap();
    std::fs::write(split_dir.join("4.conf"), gen3).unwrap();
    std::fs::write(split_dir.join("5.conf"), gen3).unwrap();
    std::fs::write(split_dir.join(".6.conf.tmp.99.0"), b"partial").unwrap();
    std::fs::write(split_dir.join(".notes.tmp.1.0"), b"foreign").unwrap();
    std::fs::write(
        dir.join(irlume_common::config::CAMERAS_CONF),
        format!("split_generation=3\nsplit_digest={digest}\n"),
    )
    .unwrap();

    // Nonexistent models make irlumed exit after running the startup sweep,
    // exercising the real binary without requiring model weights.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlumed"));
    cmd.env("IRLUME_SOCKET", &socket)
        .env("IRLUME_STATE_DIR", &dir)
        .env("IRLUME_CONFIG_DIR", &dir)
        .env("IRLUME_DET_MODEL", dir.join("missing-det.onnx"))
        .env("IRLUME_MODEL", dir.join("missing-face.onnx"))
        .env("IRLUME_MESH_MODEL", dir.join("missing-mesh.tflite"))
        .env("IRLUME_BLAZE_MODEL", dir.join("missing-blaze.onnx"))
        .env("IRLUME_IGNORE_LID_STATE", "1")
        .env("IRLUME_LOGIND_MONITOR", "0")
        .env("IRLUME_FORCE_NO_IR", "1")
        .env("IRLUME_RGB_DEVICE", "/nonexistent-rgb")
        .env("IRLUME_IR_DEVICE", "/nonexistent-ir");
    let mut child = DaemonGuard::spawn(dir.clone(), cmd);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut exited = None;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        exited.is_some(),
        "irlumed must exit promptly when configured model files are missing"
    );

    assert!(split_dir.join("1.conf").exists(), "older generation kept");
    assert!(
        split_dir.join("3.conf").exists(),
        "referenced generation kept"
    );
    assert!(
        !split_dir.join("4.conf").exists(),
        "orphan generation 4 must be swept at daemon startup"
    );
    assert!(
        !split_dir.join("5.conf").exists(),
        "orphan generation 5 must be swept at daemon startup"
    );
    assert!(
        !split_dir.join(".6.conf.tmp.99.0").exists(),
        "writer temporary must be swept at daemon startup"
    );
    assert!(
        split_dir.join(".notes.tmp.1.0").exists(),
        "foreign file must never be deleted by startup sweep"
    );
    assert_eq!(
        std::fs::read_to_string(split_dir.join(".high-water")).expect("high-water persisted"),
        "5\n",
        "startup sweep must record the swept high-water generation before deleting orphans"
    );
}
