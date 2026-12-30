// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Real daemon start-up on the installed paths, inside a private root.
//!
//! Each case assembles a root-owned image of the supported layout in a new
//! mount, PID, user and network namespace: the daemon and the CLI at their
//! installed paths, the stock units and drop-in, a receipt computed from
//! those exact bytes, `/etc/irlume`, the models and the runtimes. No service
//! manager, host unit, camera, TPM or account is visible, and none is used.
//! A listener bound at `/run/irlume.sock` stands in for the packaged socket
//! and reaches the daemon as fd 3. Start-up is what these cases cover; they
//! emulate no systemd transaction.
//!
//! The root is built, not bind-mounted from the host: the selector, lease and
//! receipt walks require namespace-root ownership from `/` down, and host
//! uid 0 is nobody inside an unprivileged user's namespace (the reason
//! `token_delivery`'s private-root test builds its own). The image's
//! `/usr/lib` holds only what the dynamic loader binds for these binaries, so
//! `/usr/lib/os-release` can be the fixture's regular file.
//!
//! [`Outcome::Ready`] asserts a ready engine where the models and the
//! runtimes exist, as on the self-hosted `ci` runners and in the LiteRT
//! fixture lane. Where a runtime is missing (GitHub-hosted runners ship no
//! TFLite runtime) the same cases still require that the daemon pass the
//! start-up gate, bind the stock socket and fail only later, at model load.
//!
//! The private LiteRT payload is read from `/opt/litert-test`, or from the
//! directory `IRLUME_TEST_LITERT_PAYLOAD` names, laid out as
//! `packaging/debian/build-litert-backend.sh` stages it:
//! `runtime/libtensorflowlite_c.so` beside a `models/` that holds the six
//! models and `payload-abi`, whose one line is `irlume-litert-v1 <version>`
//! with the workspace version of the build under test. The add-on build's
//! input directory lacks that last file, and the engine refuses it. That lane
//! runs this test unprivileged: a process that is root only inside a user
//! namespace cannot create the namespace these cases need.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::{
    ffi::OsStrExt as _,
    fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    net::{UnixListener, UnixStream},
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const AUTH: &str = "/run/irlume.sock";
const STATUS: &str = "/run/irlume-backend-status-v1.sock";
const SELECTION: &str = "/etc/irlume/inference-backend-v1.json";
const ENGINE_LOCK: &str = "/etc/irlume/inference-backend-engine.lock";
const WRITER_LOCK: &str = "/etc/irlume/inference-backend-writer.lock";
const RECEIPT: &str = "/usr/share/irlume/backend-activation-v1.json";
const OS_RELEASE: &str = "/usr/lib/os-release";
const DAEMON: &str = "/usr/bin/irlumed";
const CLI: &str = "/usr/bin/irlume";
const SERVICE: &str = "/usr/lib/systemd/system/irlumed.service";
const SOCKET_UNIT: &str = "/usr/lib/systemd/system/irlumed.socket";
const DROP_IN: &str = "/usr/lib/systemd/system/irlumed.service.d/10-ort.conf";
const MODELS: &str = "/usr/share/irlume/models";
const ORT: &str = "/opt/irlume/onnxruntime/lib/libonnxruntime.so";
const ORT_PROVIDERS: &str = "/opt/irlume/onnxruntime/lib/libonnxruntime_providers_shared.so";
const TFLITE: &str = "/usr/share/irlume/tflite/libtensorflowlite_c.so";
const LITERT_RUNTIME: &str = "/usr/lib/irlume/litert-v1/libtensorflowlite_c.so";
const LITERT_MODELS: &str = "/usr/share/irlume/litert-v1";
/// Where the LiteRT fixture lane mounts the private pinned payload, and
/// the override that names it when it is not mounted there.
const PRIVATE_PAYLOAD: &str = "/opt/litert-test";
const PAYLOAD: &str = "IRLUME_TEST_LITERT_PAYLOAD";
/// Where the packaging lane installs the TFLite runtime
/// (`irlume_vision::tflite::PACKAGED_TFLITE_LIBS`).
const PACKAGED_TFLITE: [&str; 4] = [
    "/usr/share/irlume/tflite/libtensorflowlite_c.so",
    "/usr/lib64/libtensorflowlite_c.so",
    "/usr/lib/libtensorflowlite_c.so",
    "/usr/lib/x86_64-linux-gnu/libtensorflowlite_c.so",
];
const HOSTNAME: &str = "irlume-backend-startup";
const CASE: &str = "IRLUME_TEST_BACKEND_STARTUP";
const CHILD: &str = "backend_startup::guest_child";
const LOG: &str = "/tmp/irlumed.log";
/// The daemon's `LISTEN_PID` entry. Its digits are written after the fork
/// by the child, which may not allocate there.
const LISTEN_PID: &str = "LISTEN_PID=0000000000";
const BOOT: Duration = Duration::from_secs(90);
/// Longer than one interval of the socket watchdog, which checks every
/// three seconds from the moment the startup thread has built the engine.
const WATCHDOG: Duration = Duration::from_secs(4);

/// The drop-in the supported package ships (`packaging/debian/10-ort.conf`).
const DROP_IN_BYTES: &str = concat!(
    "[Service]\n",
    "Environment=\"ORT_DYLIB_PATH=/opt/irlume/onnxruntime/lib/libonnxruntime.so\"\n"
);
const BOOKWORM: &str = concat!("ID=debian\n", "VERSION_ID=\"12\"\n");
const TRIXIE: &str = concat!("ID=debian\n", "VERSION_ID=\"13\"\n");
/// The record's generation, 32 hex digits (`0x2c` repeated).
const GENERATION: &str = "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c";
/// The vendor unit's effective model, socket and runtime variables.
const STOCK_ENV: [(&str, &str); 8] = [
    (
        "IRLUME_DET_MODEL",
        "/usr/share/irlume/models/face_detection_yunet_2023mar.onnx",
    ),
    ("IRLUME_MODEL", "/usr/share/irlume/models/glintr100.onnx"),
    (
        "IRLUME_MESH_MODEL",
        "/usr/share/irlume/models/face_landmarks_detector.tflite",
    ),
    (
        "IRLUME_BLAZE_MODEL",
        "/usr/share/irlume/models/blaze_face_short_range.onnx",
    ),
    (
        "IRLUME_VIT_PAD_MODEL",
        "/usr/share/irlume/models/liveness_vit.onnx",
    ),
    ("IRLUME_PAD_IR_MODEL", "/usr/share/irlume/models/flir.onnx"),
    ("IRLUME_SOCKET", AUTH),
    (
        "ORT_DYLIB_PATH",
        "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
    ),
];
/// Documented settings an administrator adds through drop-ins: `irlume logs
/// debug on`, and a socket other than the packaged one. The second moves the
/// socket watchdog's path, so an explicit LiteRT selection refuses it.
const DOCUMENTED: [(&str, &str); 2] = [
    ("IRLUME_LOG", "debug"),
    ("IRLUME_SOCKET", "/tmp/unmanaged.sock"),
];
const ABSENT_ACTIVE: &str =
    r#"{"backend":"hybrid","generation":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#;
const HYBRID_ACTIVE: &str =
    r#"{"backend":"hybrid","generation":[44,44,44,44,44,44,44,44,44,44,44,44,44,44,44,44]}"#;
const LITERT_ACTIVE: &str =
    r#"{"backend":"litert","generation":[44,44,44,44,44,44,44,44,44,44,44,44,44,44,44,44]}"#;

#[derive(Clone, Copy)]
enum Selector {
    Absent,
    Record {
        backend: &'static str,
    },
    Invalid,
    Untrusted,
    /// An exclusive engine lease is held by the guest. The record's text
    /// must never reach the decoder.
    Fenced,
}

/// How `/etc/irlume` appears in the private root.
#[derive(Clone, Copy, PartialEq)]
enum ConfigDir {
    /// A private directory, mode 0755, writable: the daemon's lock file
    /// goes there.
    Trusted,
    /// A directory that group can write, mode 0770.
    GroupWritable,
    /// A symlink to a directory elsewhere.
    Symlink,
}

#[derive(Clone, Copy)]
enum Outcome {
    /// The daemon serves `active` on the status socket, or on the stock
    /// socket alone when it holds no lease.
    Ready { active: &'static str, status: bool },
    /// The daemon exits with status 1 and this text in its log. A refusal
    /// after the start-up gate leaves the status socket's file behind.
    Refused {
        reason: &'static str,
        after_gate: bool,
    },
}

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    /// Bytes installed as `/usr/lib/os-release` beside the receipt; `None`
    /// installs no receipt.
    receipt: Option<&'static str>,
    /// Whether the receipt names the daemon under test.
    trusted_daemon: bool,
    selector: Selector,
    /// Extra daemon environment.
    env: &'static [(&'static str, &'static str)],
    /// Whether the packaged listener reaches the daemon as fd 3.
    inherited: bool,
    /// Whether the private LiteRT payload is mounted at all.
    payload: bool,
    /// How `/etc/irlume` appears.
    config: ConfigDir,
    outcome: Outcome,
}

fn case(name: &str) -> Case {
    use Outcome::{Ready, Refused};
    use Selector::{Absent, Fenced, Invalid, Record, Untrusted};
    const LITERT: Selector = Record { backend: "litert" };
    let refused = |reason| Refused {
        reason,
        after_gate: false,
    };
    match name {
        "legacy" => Case {
            name: "legacy",
            receipt: None,
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: false,
            },
        },
        "legacy-group-writable" => Case {
            name: "legacy-group-writable",
            receipt: None,
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::GroupWritable,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: false,
            },
        },
        "legacy-symlink" => Case {
            name: "legacy-symlink",
            receipt: None,
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Symlink,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: false,
            },
        },
        "absent" => Case {
            name: "absent",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: true,
            },
        },
        "absent-untrusted-config" => Case {
            name: "absent-untrusted-config",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::GroupWritable,
            outcome: refused("untrusted inference backend selection"),
        },
        "foreign-platform" => Case {
            name: "foreign-platform",
            receipt: Some(TRIXIE),
            trusted_daemon: true,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: true,
            },
        },
        "mismatched-receipt" => Case {
            name: "mismatched-receipt",
            receipt: Some(BOOKWORM),
            trusted_daemon: false,
            selector: Absent,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: true,
            },
        },
        "development-socket" => Case {
            name: "development-socket",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[DOCUMENTED[1]],
            inherited: false,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: ABSENT_ACTIVE,
                status: false,
            },
        },
        "hybrid-record" => Case {
            name: "hybrid-record",
            receipt: Some(TRIXIE),
            trusted_daemon: true,
            selector: Record { backend: "hybrid" },
            env: &[DOCUMENTED[0]],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: HYBRID_ACTIVE,
                status: true,
            },
        },
        "invalid" => Case {
            name: "invalid",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: Invalid,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("invalid inference backend selection"),
        },
        "untrusted" => Case {
            name: "untrusted",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: Untrusted,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("untrusted inference backend selection"),
        },
        "fenced" => Case {
            name: "fenced",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: Fenced,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("Resource temporarily unavailable"),
        },
        "hybrid-unpackaged" => Case {
            name: "hybrid-unpackaged",
            receipt: None,
            trusted_daemon: true,
            selector: Record { backend: "hybrid" },
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("requires the supported base package"),
        },
        "litert-unpackaged" => Case {
            name: "litert-unpackaged",
            receipt: None,
            trusted_daemon: true,
            selector: LITERT,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("requires the supported base package"),
        },
        "litert-self-bound" => Case {
            name: "litert-self-bound",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[],
            inherited: false,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("requires the packaged activation socket"),
        },
        "litert-feature-off" => Case {
            name: "litert-feature-off",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Refused {
                reason: "no LiteRT backend",
                after_gate: true,
            },
        },
        "litert" => Case {
            name: "litert",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[],
            inherited: true,
            payload: true,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: LITERT_ACTIVE,
                status: true,
            },
        },
        "litert-missing-payload" => Case {
            name: "litert-missing-payload",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: Refused {
                reason: "LiteRT open payload directory",
                after_gate: true,
            },
        },
        "litert-pad-off" => Case {
            name: "litert-pad-off",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[("IRLUME_PAD_IR", "0")],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("requires the payload environment: RGB or IR PAD disabled"),
        },
        "litert-documented-env" => Case {
            name: "litert-documented-env",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[DOCUMENTED[0]],
            inherited: true,
            payload: true,
            config: ConfigDir::Trusted,
            outcome: Ready {
                active: LITERT_ACTIVE,
                status: true,
            },
        },
        "litert-socket-override" => Case {
            name: "litert-socket-override",
            receipt: Some(BOOKWORM),
            trusted_daemon: true,
            selector: LITERT,
            env: &[DOCUMENTED[1]],
            inherited: true,
            payload: false,
            config: ConfigDir::Trusted,
            outcome: refused("requires the payload environment: IRLUME_SOCKET"),
        },
        other => panic!("unknown backend start-up case {other}"),
    }
}

/// A private directory tree with explicit modes. It is created with
/// `mkdtemp`; nothing in it depends on the umask or on a fixed name.
struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let template = std::env::temp_dir().join("irlume-backend-startup-XXXXXX");
        let mut template = CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: mkdtemp receives a writable, NUL-terminated template.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(!made.is_null(), "{}", io::Error::last_os_error());
        Self(PathBuf::from(OsStr::from_bytes(
            CStr::from_bytes_with_nul(&template).unwrap().to_bytes(),
        )))
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&path)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A directory with the mode the case needs, whatever the umask is.
    fn dir_mode(&self, relative: &str, mode: u32) -> PathBuf {
        let path = self.0.join(relative);
        DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(&path)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn file(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        path
    }

    fn executable(&self, relative: &str, source: &Path) -> PathBuf {
        let path = self.0.join(relative);
        fs::copy(source, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Cargo's profile directory of this test binary, where the workspace CLI
/// lands. Cargo up to 1.99 runs a test from `<profile>/deps`, cargo 1.100
/// from `<profile>/build/<package>/<hash>/out`, as the daemon's
/// `test_support::profile_dir` reads them. `None` anywhere else; a lane
/// with another layout names its CLI through `IRLUME_TEST_CLI`.
fn profile_dir() -> Option<PathBuf> {
    profile_dir_of(&std::env::current_exe().ok()?)
}

fn profile_dir_of(exe: &Path) -> Option<PathBuf> {
    let named = |level: usize, name: &str| {
        exe.ancestors()
            .nth(level)
            .and_then(Path::file_name)
            .is_some_and(|found| found == name)
    };
    let level = if named(1, "deps") {
        2
    } else if named(1, "out") && named(4, "build") {
        5
    } else {
        return None;
    };
    exe.ancestors().nth(level).map(Path::to_path_buf)
}

#[test]
fn profile_dir_follows_both_cargo_test_layouts() {
    assert_eq!(
        profile_dir_of(Path::new("/t/debug/deps/shutdown-0123")),
        Some(PathBuf::from("/t/debug"))
    );
    assert_eq!(
        profile_dir_of(Path::new(
            "/t/debug/build/irlume-daemon/d05b89553215dda5/out/shutdown-d05b89553215dda5"
        )),
        Some(PathBuf::from("/t/debug"))
    );
    for elsewhere in [
        "/t/debug/shutdown-0123",
        "/t/debug/build/irlume-daemon/out/shutdown-0123",
        "/t/debug/other/irlume-daemon/0123/out/shutdown-0123",
    ] {
        assert_eq!(profile_dir_of(Path::new(elsewhere)), None, "{elsewhere}");
    }
}

/// `Assets::locate` needs this unless a lane names its CLI. Checked in
/// every plain run, not only in the ignored lane that boots the daemon.
#[test]
fn this_test_runs_from_a_cargo_profile_directory() {
    if std::env::var_os("IRLUME_TEST_CLI").is_none() {
        let exe = std::env::current_exe().unwrap();
        assert!(profile_dir().is_some(), "{}", exe.display());
    }
}

/// What the outer process found on this host.
struct Assets {
    cli: PathBuf,
    ort: Option<PathBuf>,
    providers: Option<PathBuf>,
    tflite: Option<PathBuf>,
    models: Option<PathBuf>,
    payload: Option<PathBuf>,
}

impl Assets {
    fn locate() -> Self {
        let cli = match std::env::var_os("IRLUME_TEST_CLI") {
            Some(path) => PathBuf::from(path),
            None => profile_dir()
                .expect(
                    "this test executable is outside cargo's profile directory: pass \
                     IRLUME_TEST_CLI from Cargo's compiler-artifact executable receipt",
                )
                .join("irlume"),
        };
        assert!(
            cli.is_file(),
            "build the matching CLI before this test: {}",
            cli.display()
        );
        let ort = super::ort_dylib().map(PathBuf::from);
        let providers = ort
            .as_ref()
            .and_then(|ort| {
                ort.parent()
                    .map(|dir| dir.join("libonnxruntime_providers_shared.so"))
            })
            .filter(|path| path.is_file());
        let tflite = std::env::var_os("IRLUME_TFLITE_LIB")
            .map(PathBuf::from)
            .into_iter()
            .chain(PACKAGED_TFLITE.iter().map(PathBuf::from))
            .find(|path| path.is_file());
        let models = super::models_dir();
        let models = models.join("glintr100.onnx").is_file().then_some(models);
        let payload = std::env::var_os(PAYLOAD)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(PRIVATE_PAYLOAD));
        let payload = payload
            .join("runtime/libtensorflowlite_c.so")
            .is_file()
            .then_some(payload);
        Self {
            cli,
            ort,
            providers,
            tflite,
            models,
            payload,
        }
    }
}

/// The ELF interpreter of a dynamically linked ELF64 image. Panics for a
/// static image: the loader trace would otherwise run it for real.
fn interpreter(image: &Path) -> PathBuf {
    let bytes = fs::read(image).unwrap_or_else(|error| panic!("read {}: {error}", image.display()));
    let field = |range: std::ops::Range<usize>| -> Option<usize> {
        let mut raw = [0_u8; 8];
        let part = bytes.get(range)?;
        raw[..part.len()].copy_from_slice(part);
        Some(usize::from_le_bytes(raw))
    };
    assert_eq!(
        bytes.get(..6),
        Some(b"\x7fELF\x02\x01".as_slice()),
        "{}: a little-endian ELF64 image",
        image.display()
    );
    let (phoff, phentsize, phnum) = match [field(0x20..0x28), field(0x36..0x38), field(0x38..0x3a)]
    {
        [Some(phoff), Some(phentsize), Some(phnum)] => (phoff, phentsize, phnum),
        _ => panic!("{}: truncated ELF headers", image.display()),
    };
    (0..phnum)
        .find_map(|index| {
            let at = phoff + index * phentsize;
            // Program header type 3 is `PT_INTERP`.
            if field(at..at + 4)? != 3 {
                return None;
            }
            let (offset, size) = (field(at + 0x08..at + 0x10)?, field(at + 0x20..at + 0x28)?);
            let text = bytes.get(offset..offset + size)?;
            let end = text.iter().position(|&byte| byte == 0)?;
            Some(PathBuf::from(OsStr::from_bytes(&text[..end])))
        })
        .unwrap_or_else(|| {
            panic!(
                "{}: statically linked, so its loader inputs cannot be listed",
                image.display()
            )
        })
}

/// The shared objects the dynamic loader binds for `image`, by their host
/// paths. `LD_TRACE_LOADED_OBJECTS` makes the loader print this list and
/// exit before `main`.
fn traced(image: &Path, loader: &Path, executable: bool) -> Vec<PathBuf> {
    let trace = |command: &mut Command| {
        command
            .env("LD_TRACE_LOADED_OBJECTS", "1")
            .output()
            .unwrap_or_else(|error| {
                panic!("list the loader inputs of {}: {error}", image.display())
            })
    };
    let output = if executable {
        trace(&mut Command::new(image))
    } else {
        trace(Command::new(loader).arg(image))
    };
    assert!(
        output.status.success(),
        "{}: {}",
        image.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once(" => ")?;
            let (path, _) = rest.rsplit_once(" (0x")?;
            Some(PathBuf::from(path))
        })
        .collect()
}

/// The case's installed image, and the mounts that show it and the loader
/// inputs inside the namespace.
struct Image {
    /// Kept alive until the namespace ends: it owns the mounted files.
    #[expect(dead_code, reason = "it is held for its Drop")]
    fixture: Fixture,
    /// `(source, destination)` read-only mounts, in mount order.
    mounts: Vec<(PathBuf, String)>,
    /// The one writable mount, shown at `/etc/irlume`: the daemon creates
    /// its lease's lock file there. Its mode is the case's.
    writable: PathBuf,
    /// How `/etc/irlume` is shown.
    config: ConfigDir,
}

impl Image {
    fn new(case: Case, assets: &Assets) -> Self {
        let fixture = Fixture::new();
        fixture.dir("bin");
        let daemon = fixture.executable("bin/irlumed", Path::new(env!("CARGO_BIN_EXE_irlumed")));
        let cli = fixture.executable("bin/irlume", &assets.cli);
        let daemon_sha256 = irlume_common::sha256_hex(&fs::read(&daemon).unwrap());
        let own = std::env::current_exe().unwrap();
        let loader = interpreter(&daemon);
        assert_eq!(interpreter(&cli), loader, "the CLI names another loader");
        assert_eq!(interpreter(&own), loader, "this test names another loader");

        // Every shared object the loader names for the images, each at
        // `/usr/lib/<name>` where the loader's default search finds it.
        let mut libraries: Vec<(String, PathBuf)> = Vec::new();
        let library = |path: &Path| traced(path, &loader, false);
        let litert = assets
            .payload
            .as_ref()
            .map(|root| root.join("runtime/libtensorflowlite_c.so"));
        let inputs = traced(&own, &loader, true)
            .into_iter()
            .chain(traced(&daemon, &loader, true))
            .chain(traced(&cli, &loader, true))
            .chain(
                assets
                    .ort
                    .iter()
                    .chain(&assets.providers)
                    .flat_map(|path| library(path)),
            )
            .chain(assets.tflite.iter().flat_map(|path| library(path)))
            .chain(litert.iter().flat_map(|path| library(path)));
        for path in inputs {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or_else(|| panic!("{}: a library needs a name", path.display()));
            match libraries.iter().find(|(seen, _)| seen == name) {
                Some((_, source)) if source == &path => {}
                Some((_, source)) => {
                    panic!(
                        "{} and {} share the name {name}",
                        path.display(),
                        source.display()
                    )
                }
                None => libraries.push((name.to_owned(), path)),
            }
        }

        let mut mounts: Vec<(PathBuf, String)> = libraries
            .into_iter()
            .map(|(name, path)| (path, format!("/usr/lib/{name}")))
            .collect();
        mounts.push((loader.clone(), loader.to_string_lossy().into_owned()));
        mounts.push((daemon, DAEMON.into()));
        mounts.push((cli, CLI.into()));
        for file in ["/etc/passwd", "/etc/group", "/etc/nsswitch.conf"] {
            if Path::new(file).is_file() {
                mounts.push((PathBuf::from(file), file.into()));
            }
        }
        let os_release = case.receipt.unwrap_or(BOOKWORM);
        mounts.push((
            fixture.file("os-release", os_release.as_bytes()),
            OS_RELEASE.into(),
        ));
        if case.receipt.is_some() {
            let units = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
            // The stock units are copied with an explicit mode, like every
            // other fixture file: a checkout made under another umask must
            // not make them group-writable.
            let (service, socket) = (
                fixture.file(
                    "irlumed.service",
                    &fs::read(units.join("irlumed.service")).unwrap(),
                ),
                fixture.file(
                    "irlumed.socket",
                    &fs::read(units.join("irlumed.socket")).unwrap(),
                ),
            );
            let daemon_sha256 = if case.trusted_daemon {
                daemon_sha256
            } else {
                irlume_common::sha256_hex(b"another daemon image")
            };
            let receipt = fixture.file(
                "receipt.json",
                &serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "daemon_sha256": daemon_sha256,
                    "service_sha256": irlume_common::sha256_hex(&fs::read(&service).unwrap()),
                    "socket_sha256": irlume_common::sha256_hex(&fs::read(&socket).unwrap()),
                    "ort_drop_in_sha256": irlume_common::sha256_hex(DROP_IN_BYTES.as_bytes()),
                }))
                .unwrap(),
            );
            let drop_in = fixture.file("10-ort.conf", DROP_IN_BYTES.as_bytes());
            mounts.extend([
                (service, SERVICE.into()),
                (socket, SOCKET_UNIT.into()),
                (drop_in, DROP_IN.into()),
                (receipt, RECEIPT.into()),
            ]);
        }
        mounts.extend(
            assets
                .models
                .iter()
                .map(|path| (path.clone(), MODELS.into())),
        );
        mounts.extend(assets.ort.iter().map(|path| (path.clone(), ORT.into())));
        mounts.extend(
            assets
                .providers
                .iter()
                .map(|path| (path.clone(), ORT_PROVIDERS.into())),
        );
        mounts.extend(
            assets
                .tflite
                .iter()
                .map(|path| (path.clone(), TFLITE.into())),
        );
        for payload in assets.payload.iter().filter(|_| case.payload) {
            let models = payload.join("models");
            mounts.push((
                payload.join("runtime/libtensorflowlite_c.so"),
                LITERT_RUNTIME.into(),
            ));
            for entry in fs::read_dir(models).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    mounts.push((path, format!("{LITERT_MODELS}/{name}")));
                }
            }
        }
        mounts.push((own, "/fixture/startup-test".into()));
        let writable = match case.config {
            ConfigDir::GroupWritable => fixture.dir_mode("etc", 0o770),
            ConfigDir::Trusted | ConfigDir::Symlink => fixture.dir("etc"),
        };
        Self {
            fixture,
            mounts,
            writable,
            config: case.config,
        }
    }

    /// The bubblewrap command that runs the case's guest in this image.
    fn sandbox(&self, case: Case) -> Command {
        let mut command = Command::new("/usr/bin/bwrap");
        command.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--uid",
            "0",
            "--gid",
            "0",
            "--hostname",
            HOSTNAME,
            "--clearenv",
            "--tmpfs",
            "/",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var",
            "--tmpfs",
            "/sys",
            "--dir",
            "/etc",
            "--dir",
            "/usr/bin",
            "--dir",
            "/usr/lib",
            "--dir",
            "/opt",
            "--dir",
            "/fixture",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
        ]);
        for (source, destination) in &self.mounts {
            command.args(["--ro-bind", &source.to_string_lossy(), destination]);
        }
        command.arg("--bind").arg(&self.writable);
        if self.config == ConfigDir::Symlink {
            // `/etc/irlume` is a link to a directory elsewhere.
            command
                .arg("/etc/irlume-real")
                .args(["--symlink", "irlume-real", "/etc/irlume"]);
        } else {
            command.arg("/etc/irlume");
        }
        command.args([
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--chdir",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            CASE,
            case.name,
            "--",
            "/fixture/startup-test",
            "--ignored",
            "--exact",
            CHILD,
            "--nocapture",
            "--test-threads=1",
        ]);
        command
    }
}

/// Run one case in its private root and require its guest to pass.
fn run(name: &'static str) {
    let case = case(name);
    let assets = Assets::locate();
    let image = Image::new(case, &assets);
    let mut command = image.sandbox(case);
    let output = irlume_common::process::output_until(&mut command, Instant::now() + 4 * BOOT)
        .expect("bubblewrap must run the case in a private root");
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence = transcript
        .lines()
        .find(|line| line.contains("evidence:"))
        .unwrap_or("no evidence line");
    assert!(
        output.status.success() && transcript.contains("1 passed; 0 failed"),
        "{name}: the guest did not pass: {transcript}"
    );
    eprintln!("{name}: {evidence}");
}

/// The daemon under test, a child of the guest, terminated and reaped on
/// every path.
struct Daemon {
    pid: libc::pid_t,
    /// The raw wait status, once the daemon has been reaped.
    status: Option<i32>,
}

impl Daemon {
    /// Whether the daemon has exited, without waiting for it.
    fn exited(&mut self) -> bool {
        if self.status.is_some() {
            return true;
        }
        let mut status = 0;
        // SAFETY: `waitpid` is given the pid `fork` returned and a writable
        // status word; `WNOHANG` cannot block.
        let waited = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        assert!(
            waited >= 0,
            "wait for the daemon: {}",
            io::Error::last_os_error()
        );
        self.status = (waited == self.pid).then_some(status);
        self.status.is_some()
    }

    /// End the daemon if it still runs and return its exit status, or `None`
    /// when a signal ended it.
    fn finish(&mut self) -> Option<i32> {
        if self.status.is_none() {
            // SAFETY: the signal goes to this process's own child.
            unsafe { libc::kill(self.pid, libc::SIGTERM) };
            let mut status = 0;
            // SAFETY: a blocking wait for this process's own child.
            let waited = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            assert!(
                waited >= 0,
                "reap the daemon: {}",
                io::Error::last_os_error()
            );
            self.status = Some(status);
        }
        let status = self.status.unwrap_or(0);
        libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// The private root has no manager tool. The CLI must refuse before acting.
fn cli_refuses_a_backend_change_without_a_manager() {
    let output = Command::new(CLI)
        .args(["auth", "backend", "set", "litert", "--yes"])
        .env_clear()
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stderr.contains("/usr/bin/busctl"), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

fn cli_status() -> String {
    let output = Command::new(CLI)
        .args(["auth", "backend", "status"])
        .env_clear()
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The socket the case's daemon serves: the stock one, or the one its
/// environment names.
fn served_socket(case: Case) -> &'static str {
    case.env
        .iter()
        .find(|(key, _)| *key == "IRLUME_SOCKET")
        .map_or(AUTH, |(_, value)| *value)
}

/// One `Ping` reply from `socket`, or `None` while nothing accepts.
fn ping(socket: &str) -> Option<String> {
    let mut stream = BufReader::new(UnixStream::connect(socket).ok()?);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    stream.get_mut().write_all(b"\"Ping\"\n").ok()?;
    let mut line = String::new();
    stream.read_line(&mut line).ok()?;
    Some(line)
}

/// One status reply of the daemon `pid`, or `None` while the endpoint is
/// not accepting.
fn status_reply(pid: u32) -> Option<serde_json::Value> {
    let mut stream = BufReader::new(UnixStream::connect(STATUS).ok()?);
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected;
    // SAFETY: the live stream owns its descriptor, and both outputs have the
    // size `getsockopt` is told.
    let result = unsafe {
        libc::getsockopt(
            stream.get_ref().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return None;
    }
    assert_eq!(
        (credentials.pid as u32, credentials.uid),
        (pid, 0),
        "the status socket must belong to the daemon under test"
    );
    stream.get_mut().write_all(b"\"BackendStatus\"\n").ok()?;
    stream.get_mut().shutdown(std::net::Shutdown::Write).ok()?;
    let mut reply = Vec::new();
    stream.take(513).read_to_end(&mut reply).ok()?;
    serde_json::from_slice(reply.strip_suffix(b"\n")?).ok()
}

fn log() -> String {
    fs::read_to_string(LOG).unwrap_or_default()
}

fn write_private(path: &str, bytes: &[u8], mode: u32) -> File {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    file
}

/// What tells the selector's entries apart: type and permission bits,
/// length, device and inode. `None` when no entry is there.
fn fingerprint(path: &str) -> Option<(u32, u64, u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.mode(), meta.len(), meta.dev(), meta.ino()))
}

/// Install the case's selector. A fenced case returns the exclusive lease
/// the guest holds until the daemon has exited.
fn install_selector(selector: Selector) -> Option<File> {
    match selector {
        Selector::Absent => None,
        Selector::Record { backend } => {
            write_private(
                SELECTION,
                format!(r#"{{"version":1,"backend":"{backend}","generation":"{GENERATION}"}}"#)
                    .as_bytes(),
                0o644,
            );
            None
        }
        Selector::Invalid => {
            write_private(SELECTION, b"not a selection\n", 0o644);
            None
        }
        Selector::Untrusted => {
            std::os::unix::fs::symlink("/etc/passwd", SELECTION).unwrap();
            None
        }
        Selector::Fenced => {
            write_private(
                SELECTION,
                b"must not be read before the lease is held\n",
                0o644,
            );
            let lock = write_private(ENGINE_LOCK, b"", 0o600);
            // SAFETY: the held file owns a live descriptor; flock takes flags only.
            let held = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            assert_eq!(held, 0);
            Some(lock)
        }
    }
}

/// Start the daemon as a child of the guest with exactly the environment
/// the case names, through `fork` and `execve`. No shell stands between: a
/// shell exports variables of its own, and the daemon's environment is part
/// of what these cases check.
fn launch(case: Case, listener: &UnixListener) -> Daemon {
    let null = File::open("/dev/null").unwrap();
    let log = File::create(LOG).unwrap();
    let listener = listener.try_clone().unwrap();
    let mut environment: Vec<Vec<u8>> = STOCK_ENV
        .into_iter()
        .map(|(key, value)| {
            // A case's setting replaces the stock entry it names: with two
            // entries of one name, `getenv` answers the first.
            let value = case
                .env
                .iter()
                .find(|(name, _)| *name == key)
                .map_or(value, |(_, value)| *value);
            format!("{key}={value}").into_bytes()
        })
        .collect();
    environment.extend(
        case.env
            .iter()
            .filter(|(key, _)| !STOCK_ENV.iter().any(|(name, _)| name == key))
            .map(|(key, value)| format!("{key}={value}").into_bytes()),
    );
    if case.inherited {
        environment.push(b"LISTEN_FDS=1".to_vec());
        environment.push(b"LISTEN_FDNAMES=irlumed.socket".to_vec());
        environment.push(LISTEN_PID.as_bytes().to_vec());
    }
    for entry in &mut environment {
        entry.push(0);
    }
    let program = CString::new(DAEMON).unwrap();
    let argv = [program.as_ptr(), std::ptr::null()];
    let mut pointers: Vec<*mut libc::c_char> = environment
        .iter_mut()
        .map(|entry| entry.as_mut_ptr().cast())
        .collect();
    pointers.push(std::ptr::null_mut());
    let listen_pid = if case.inherited {
        Some(environment.len() - 1)
    } else {
        None
    };
    // SAFETY: the child this fork creates runs only the calls it makes below,
    // each async-signal-safe, on memory prepared before the fork. The parent
    // continues with its own copy of that memory.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork the daemon: {}", io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: `dup2`, `getpid`, the integer writes into the prepared
        // `LISTEN_PID` entry, `execve` and `_exit` are async-signal-safe, and
        // every descriptor used here is live in this child.
        unsafe {
            libc::dup2(null.as_raw_fd(), 0);
            libc::dup2(null.as_raw_fd(), 1);
            libc::dup2(log.as_raw_fd(), 2);
            if let Some(entry) = listen_pid {
                libc::dup2(listener.as_raw_fd(), 3);
                let digits = LISTEN_PID.len() - 10;
                let mut value = libc::getpid();
                // The ten digit places, never the terminating NUL after them.
                for slot in environment[entry][digits..digits + 10].iter_mut().rev() {
                    *slot = b'0' + (value % 10) as u8;
                    value /= 10;
                }
            }
            libc::execve(program.as_ptr(), argv.as_ptr(), pointers.as_ptr().cast());
            libc::_exit(127);
        }
    }
    Daemon { pid, status: None }
}

fn assert_private() {
    let mut host = [0_u8; 65];
    // SAFETY: `geteuid` takes no argument; `gethostname` writes at most the
    // buffer it is given.
    unsafe {
        assert_eq!(libc::geteuid(), 0);
        assert_eq!(libc::gethostname(host.as_mut_ptr().cast(), host.len()), 0);
    }
    assert_eq!(
        host.split(|byte| *byte == 0).next().unwrap_or_default(),
        HOSTNAME.as_bytes()
    );
    for absent in [
        "/run/systemd",
        "/usr/bin/systemctl",
        "/usr/bin/busctl",
        "/usr/bin/dpkg",
        "/dev/tpm0",
        "/dev/tpmrm0",
        "/dev/video0",
        "/sys/class/video4linux",
    ] {
        assert!(!Path::new(absent).exists(), "{absent} is visible");
    }
}

/// What one probe of the daemon saw: the case's engine, another status
/// reply, or nothing. A status reply with a readiness this fixture does not
/// know fails the case.
enum Probe {
    Serving,
    Reply(String),
    NoReply,
}

impl Probe {
    /// What it saw, for a failure to say.
    fn seen(&self) -> String {
        match self {
            Self::Serving => "the case's engine".into(),
            Self::Reply(reply) => format!("another status reply, {reply}"),
            Self::NoReply => "no reply".into(),
        }
    }
}

fn probe(case: Case, status: bool, pid: u32, expected: &serde_json::Value) -> Probe {
    if status {
        match status_reply(pid) {
            Some(reply) => {
                let reply = &reply["BackendStatus"];
                assert!(
                    reply["readiness"] == "starting" || reply["readiness"] == "ready",
                    "{}: a status reply with a readiness this fixture does not know: {reply}",
                    case.name
                );
                if reply["readiness"] == "ready" && reply["active"] == *expected {
                    Probe::Serving
                } else {
                    Probe::Reply(reply.to_string())
                }
            }
            None => Probe::NoReply,
        }
    } else if ping(served_socket(case)).as_deref() == Some("\"Pong\"\n") {
        Probe::Serving
    } else {
        Probe::NoReply
    }
}

/// Require the daemon to stay up for longer than the socket watchdog's
/// interval after a ready engine was seen.
fn outlive_watchdog(daemon: &mut Daemon, name: &str) {
    let until = Instant::now() + WATCHDOG;
    while Instant::now() < until {
        assert!(
            !daemon.exited(),
            "{name}: the daemon left within the socket watchdog interval: {}",
            log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The guest: PID 1 of the case's namespace.
fn guest(case: Case) {
    assert_private();
    cli_refuses_a_backend_change_without_a_manager();
    let name = case.name;
    let listener = UnixListener::bind(AUTH).unwrap();
    let before = cli_status();
    assert!(before.contains("Active: unconfirmed"), "{name}: {before}");
    listener.set_nonblocking(true).unwrap();
    assert!(
        matches!(listener.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
        "{name}: a status read reached the activation socket: {before}"
    );
    // The daemon is given the listener blocking, as systemd gives it one
    // (`NonBlocking=` is off by default): left nonblocking, each of its
    // accepts fails at once.
    listener.set_nonblocking(false).unwrap();
    let _fence = install_selector(case.selector);
    let selector = fingerprint(SELECTION);
    let mut daemon = launch(case, &listener);
    let evidence: String;

    match case.outcome {
        Outcome::Refused { reason, .. } => {
            let deadline = Instant::now() + BOOT;
            while !daemon.exited() {
                assert!(
                    Instant::now() < deadline,
                    "{name}: the daemon did not refuse: {}",
                    log()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            let log = log();
            assert_eq!(daemon.finish(), Some(1), "{name}: {log}");
            assert!(
                log.contains(reason),
                "{name}: the log must name {reason:?}: {log}"
            );
            if matches!(case.selector, Selector::Fenced) {
                // Contention means a switch transaction holds the lock file
                // exclusively. The line says so and names no repair:
                // removing the file then would let the next start lock a new
                // inode while the transaction still holds the old one.
                assert!(
                    log.contains("a backend change is in progress"),
                    "{name}: a lease refusal for contention must say a backend change is in progress: {log}"
                );
                assert!(
                    !log.contains("remove it as root"),
                    "{name}: a lease refusal for contention must name no repair: {log}"
                );
            }
            let after = cli_status();
            assert!(after.contains("Active: unconfirmed"), "{name}: {after}");
            evidence = format!("refused: {reason}");
        }
        Outcome::Ready { active, status } => {
            let expected: serde_json::Value = serde_json::from_str(active).unwrap();
            let deadline = Instant::now() + BOOT;
            let (mut ready, mut exited) = (false, false);
            // What the last probe saw, for a failure to say.
            let mut last = Probe::NoReply;
            while Instant::now() < deadline {
                if daemon.exited() {
                    exited = true;
                    break;
                }
                last = probe(case, status, daemon.pid as u32, &expected);
                if matches!(last, Probe::Serving) {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if ready {
                // The socket watchdog, older than this branch, exits the
                // daemon three seconds after the startup thread builds the
                // engine whenever the `IRLUME_SOCKET` path is missing,
                // whichever listener is served. A ready engine must outlive
                // it.
                outlive_watchdog(&mut daemon, name);
                let seen = probe(case, status, daemon.pid as u32, &expected);
                assert!(
                    matches!(seen, Probe::Serving),
                    "{name}: not serving after the watchdog interval; the probe saw {}: {}",
                    seen.seen(),
                    log()
                );
                let after = cli_status();
                assert_eq!(after.contains("engine ready"), status, "{name}: {after}");
                evidence = "engine ready".into();
            } else {
                // No engine only where this host lacks one of the engine's
                // inputs (the module doc). With all of them mounted a daemon
                // that never became ready failed, whatever else it logged.
                let present = |path: String| std::path::Path::new(&path).is_file();
                let inputs = if expected["backend"] == "litert" {
                    present(LITERT_RUNTIME.to_owned())
                        && present(format!(
                            "{LITERT_MODELS}/face_detection_yunet_2023mar_float32.tflite"
                        ))
                        && present(format!("{LITERT_MODELS}/liveness_vit_float32.tflite"))
                } else {
                    present(ORT.to_owned())
                        && present(ORT_PROVIDERS.to_owned())
                        && present(TFLITE.to_owned())
                        && present(format!("{MODELS}/face_detection_yunet_2023mar.onnx"))
                        && present(format!("{MODELS}/glintr100.onnx"))
                };
                assert!(
                    !inputs,
                    "{name}: the daemon served but never became ready with every engine input mounted; the last probe saw {}: {}",
                    last.seen(),
                    log()
                );
                // The start-up gate must still have passed, and the stock
                // socket been bound before the one allowed failure, model load.
                assert!(
                    exited,
                    "{name}: the daemon served but never became ready; the last probe saw {}: {}",
                    last.seen(),
                    log()
                );
                let log = log();
                assert!(
                    log.contains(&format!("socket ready at {}", served_socket(case))),
                    "{name}: the daemon exited before it bound its socket: {log}"
                );
                assert!(
                    log.contains("failed to load models:")
                        && log.contains("No such file or directory"),
                    "{name}: without an engine input the daemon must fail at model load on the missing input, not before or elsewhere: {log}"
                );
                evidence = "gate passed; no engine on this host".into();
            }
            // Read here, after the waits: a failure below prints it as it is.
            let log = log();
            if expected["backend"] == "hybrid" {
                assert!(
                    !log.contains("backend selection refused"),
                    "{name}: a default-engine start was refused: {log}"
                );
            }
        }
    }
    daemon.finish();

    // The listener is blocking, as the one systemd hands over, so an accept
    // that fails is a daemon spinning on an idle socket.
    let log = log();
    let failed = log
        .lines()
        .filter(|line| line.contains("accept error"))
        .collect::<Vec<_>>();
    assert!(
        failed.is_empty(),
        "{name}: the daemon failed {} times to accept its socket; first: {}",
        failed.len(),
        failed.first().copied().unwrap_or_default()
    );

    // A lease requires the stock socket, a receipt and a trusted directory.
    let leased = case.receipt.is_some()
        && matches!(case.config, ConfigDir::Trusted)
        && (case.inherited || served_socket(case) == AUTH);
    assert_eq!(
        Path::new(ENGINE_LOCK).exists(),
        leased,
        "{name}: a start on a leased path creates the engine lock file"
    );
    if leased {
        let meta = fs::symlink_metadata(ENGINE_LOCK).unwrap();
        assert!(meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600);
    }
    assert!(
        !Path::new(WRITER_LOCK).exists(),
        "{name}: only a writer transaction creates the writer lock"
    );
    assert_eq!(
        Path::new(STATUS).exists(),
        matches!(case.outcome, Outcome::Ready { status: true, .. })
            || matches!(
                case.outcome,
                Outcome::Refused {
                    after_gate: true,
                    ..
                }
            ),
        "{name}: the status socket runs only behind a held lease"
    );
    assert_eq!(
        fingerprint(SELECTION),
        selector,
        "{name}: start-up changed the selector"
    );
    println!("{name}: evidence: {evidence}");
}

#[test]
#[ignore = "private child of the backend start-up cases"]
fn guest_child() {
    let Some(name) = std::env::var_os(CASE) else {
        return;
    };
    guest(case(&name.to_string_lossy()));
}

macro_rules! case_test {
    ($(#[$meta:meta])* $name:ident => $case:literal) => {
        $(#[$meta])*
        #[test]
        #[ignore = "needs bubblewrap and the built binaries; boots the daemon where the models and runtimes are present (the shutdown lane in CI runs it)"]
        fn $name() {
            run($case);
        }
    };
}

case_test!(
    /// A host that never received the receipt keeps today's start-up: no
    /// lease, no status socket, the stock engine.
    legacy_install_without_a_receipt_runs_the_stock_engine => "legacy"
);
case_test!(
    /// Without a receipt no record can be honoured, so a configuration
    /// directory the trusted walk would refuse must not stop a host that
    /// never opted in: one lookup of the record path, as the shipped daemon
    /// did.
    legacy_install_without_a_receipt_starts_on_a_group_writable_configuration_directory => "legacy-group-writable"
);
case_test!(
    /// The same for a configuration directory that is a symlink.
    legacy_install_without_a_receipt_starts_on_a_symlinked_configuration_directory => "legacy-symlink"
);
case_test!(
    /// With the receipt installed and no selector, the lease is held, the
    /// status socket runs and the default engine answers.
    receipt_without_a_selector_holds_the_lease_and_runs_the_default_engine => "absent"
);
case_test!(
    /// A receipt requires a trusted configuration directory even when
    /// there is no selector. The ordinary no-receipt case permits this layout.
    receipt_without_a_selector_refuses_a_group_writable_configuration_directory => "absent-untrusted-config"
);
case_test!(
    /// A synthetic receipt on a foreign platform still triggers the lease
    /// and trusted walk. No platform check runs without a selector.
    receipt_on_another_platform_without_a_selector_runs_the_default_engine => "foreign-platform"
);
case_test!(
    /// A receipt for another daemon image, as during an upgrade, must not
    /// stop a host that never opted in.
    mismatched_receipt_without_a_selector_runs_the_default_engine => "mismatched-receipt"
);
case_test!(
    /// A daemon started on another socket keeps the stock path and never
    /// reads the record.
    development_socket_keeps_the_stock_path => "development-socket"
);
case_test!(
    /// A valid Hybrid record binds its generation under the default path's
    /// checks only: no platform check and no environment gate beyond the
    /// payload contract.
    hybrid_record_binds_its_generation_without_the_litert_gates => "hybrid-record"
);
case_test!(invalid_selector_fails_closed => "invalid");
case_test!(untrusted_selector_fails_closed => "untrusted");
case_test!(
    /// The lease is taken before the selector is read: an exclusive fence is
    /// reported, never the record's text.
    an_exclusive_engine_fence_precedes_the_selector_read => "fenced"
);
case_test!(
    litert_record_without_the_base_package_fails_closed => "litert-unpackaged"
);
case_test!(
    /// A Hybrid record needs the base package as much as a LiteRT one, and
    /// takes no lease.
    hybrid_record_without_the_base_package_fails_closed => "hybrid-unpackaged"
);
case_test!(
    litert_record_on_a_self_bound_socket_fails_closed => "litert-self-bound"
);
#[cfg(not(feature = "litert-backend"))]
case_test!(
    litert_record_on_a_build_without_litert_fails_closed => "litert-feature-off"
);
#[cfg(feature = "litert-backend")]
case_test!(litert_record_runs_the_selected_engine => "litert");
#[cfg(feature = "litert-backend")]
case_test!(
    litert_record_without_the_payload_fails_closed => "litert-missing-payload"
);
case_test!(
    /// The payload contract keeps the PAD switches: LiteRT is refused while
    /// one is off.
    litert_record_with_a_pad_switch_off_fails_closed => "litert-pad-off"
);
#[cfg(feature = "litert-backend")]
case_test!(
    /// A documented setting outside the contract, `irlume logs debug on`,
    /// is admitted under an explicit LiteRT selection.
    litert_record_with_documented_settings_is_admitted => "litert-documented-env"
);
case_test!(
    /// `IRLUME_SOCKET` is part of an explicit LiteRT selection's contract:
    /// it moves the socket watchdog's path, so any other value is refused,
    /// naming the key. The default path and a Hybrid record keep their
    /// rules.
    litert_record_with_a_socket_override_is_refused => "litert-socket-override"
);
