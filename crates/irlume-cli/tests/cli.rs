// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Black-box tests of the `irlume` binary: argument dispatch, usage errors,
//! exit codes, and the offline failure paths of every daemon-backed command.
//!
//! Every invocation runs inside a sandbox: `IRLUME_SOCKET` points at a path
//! nothing listens on (so no request can ever reach a real `irlumed`),
//! `IRLUME_CONFIG_DIR` / `IRLUME_STATE_DIR` / `IRLUME_KEYRING_DIR` point at a
//! per-test temp tree, and system tools the CLI shells out to are fake scripts.
//! Privileged fixed-path probes run in a Bubblewrap namespace with private
//! `/usr/bin` and `/run`. No test touches the network, a camera, the TPM, or the
//! machine's package database.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

mod support;

const BIN: &str = env!("CARGO_BIN_EXE_irlume");

#[test]
fn split_help_documents_json_without_contacting_a_daemon() {
    let sb = Sandbox::new("split-help");
    for args in [
        vec!["split", "--help"],
        vec!["split", "add", "--rgb={}", "--help"],
    ] {
        let output = Command::new(BIN)
            .args(&args)
            .env("IRLUME_SOCKET", sb.path("missing.sock"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("--guard JSON") && text.contains("--rgb JSON"),
            "{text}"
        );
        assert!(text.contains("--name=VALUE"));
    }
    let output = Command::new(BIN).arg("--help").output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("split <list|status|setup|add|remove|select|experimental>"),
        "{help}"
    );
    assert!(
        help.contains("(split requires split_camera_pairs=experimental)"),
        "{help}"
    );
}

fn is_root() -> bool {
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::geteuid() == 0
    }
}

/// Per-test sandbox tree; dropped (deleted) when the test ends.
struct Sandbox {
    root: PathBuf,
    /// Host directories `isolated_root_cmd` covers with an empty tmpfs.
    hidden: Vec<&'static str>,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("irlume-cli-it-{tag}-{}", std::process::id()));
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
        Sandbox {
            root,
            hidden: Vec::new(),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// These PAM fixtures have no installed daemon. Hide every persistent
    /// system-unit layer; namespace_command already supplies a private /run.
    /// A test may bind its own /etc/systemd/system over the empty directory.
    fn hide_system_units(&mut self) {
        self.hidden.extend([
            "/etc/systemd/system.control",
            "/etc/systemd/system",
            "/etc/systemd/system.attached",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
        ]);
    }

    /// Where a test points `IRLUME_PAM_LOCK`: in a directory the lock creates
    /// at 0700, because it refuses one that group or others can write, as the
    /// sandbox root is under a umask of 002.
    fn pam_lock(&self) -> PathBuf {
        self.path("pam-lock/pam.lock")
    }

    /// Drop a fake `#!/bin/sh` executable into the sandbox bin dir.
    fn fake_tool(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.root.join("bin").join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Build a synthetic `/etc/passwd` that appends a `tester` entry pointing
    /// at `home`, for `bwrap` integration tests where in-process `getpwnam_r`
    /// resolves `tester` without invoking `getent`.
    fn fake_passwd_for_tester(&self, home: &std::path::Path) -> PathBuf {
        std::fs::create_dir_all(home).unwrap();
        let existing = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let mut passwd = String::with_capacity(existing.len() + 64);
        for line in existing.lines() {
            if !line.starts_with("tester:") {
                passwd.push_str(line);
                passwd.push('\n');
            }
        }
        passwd.push_str(&format!("tester:x:4242:4242::{}:/bin/sh\n", home.display()));
        let path = self.path("etc-passwd");
        std::fs::write(&path, passwd).unwrap();
        path
    }

    /// A Command for the irlume binary, isolated from the host system.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("IRLUME_SOCKET", self.root.join("no-daemon.sock"))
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
            // os-release (on NixOS the keyring and login paths differ), and
            // one that wants NixOS sets its own.
            .env("IRLUME_OS_RELEASE", self.root.join("no-os-release"))
            // Absent, so no pcrlock policy: doctor and the sealed-storage
            // guidance never follow the host's.
            .env("IRLUME_PCRLOCK_JSON", self.root.join("no-pcrlock.json"))
            .env_remove("IRLUME_DEV")
            .env_remove("ORT_DYLIB_PATH")
            .env_remove("IRLUME_MODEL")
            .env_remove("IRLUME_DET_MODEL")
            .current_dir(self.root.join("work"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// Like `cmd`, but with the sandbox bin dir prepended to PATH so fake
    /// tools shadow the real ones.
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
        support::isolated_root_command(&self.root, BIN, args, tools, &self.hidden, &[])
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        support::cleanup_sandbox(&self.root);
    }
}

/// Run and collect (exit code, stdout, stderr).
fn run(cmd: &mut Command) -> (i32, String, String) {
    let out = cmd.output().expect("spawn irlume");
    (
        out.status.code().expect("no exit code (signal?)"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn assert_machine_startup_error(
    sandbox: &Sandbox,
    args: &[&str],
    code: i32,
    command: &str,
    error: &str,
) {
    let (actual_code, stdout, stderr) = run(&mut sandbox.cmd(args));
    assert_eq!(actual_code, code, "{args:?}: {stdout} {stderr}");
    assert!(stderr.is_empty(), "{args:?}: unexpected stderr: {stderr}");
    assert_eq!(stdout.lines().count(), 1, "{args:?}: {stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["contract_version"], 1, "{args:?}: {document}");
    assert_eq!(document["command"], command, "{args:?}: {document}");
    assert_eq!(document["ok"], false, "{args:?}: {document}");
    assert_eq!(document["error"]["code"], error, "{args:?}: {document}");
}

#[test]
fn machine_startup_json_commands_keep_user_notes_off_stderr() {
    const MISSING: &str = "irlume-f097-missing-account";
    assert!(!irlume_common::platform::user_exists(MISSING));
    let sandbox = Sandbox::new("machine-startup-json");
    for (args, code, command, error) in [
        (
            vec!["profiles", "list", "--user", MISSING, "--json"],
            1,
            "profiles.list",
            "daemon-unavailable",
        ),
        (
            vec![
                "profiles",
                "list",
                "--user=irlume-f097-missing-account",
                "--json",
            ],
            2,
            "profiles.list",
            "usage-error",
        ),
        (
            vec!["profiles", "list", "--user", "--json"],
            2,
            "profiles.list",
            "usage-error",
        ),
        (
            vec!["profiles", "list", "--json", "--user"],
            2,
            "profiles.list",
            "usage-error",
        ),
        (
            vec![
                "profiles",
                "list",
                "--user",
                MISSING,
                "--contract",
                "999",
                "--json",
            ],
            2,
            "profiles.list",
            "unsupported-contract",
        ),
        (
            vec!["status", "--user", MISSING, "--contract", "bad", "--json"],
            2,
            "status",
            "usage-error",
        ),
        (
            vec!["version", "--json", "--user", MISSING],
            2,
            "version",
            "usage-error",
        ),
        (
            vec!["camera", "census", "--json", "--user", MISSING],
            2,
            "camera.census",
            "usage-error",
        ),
        (
            vec!["camera", "diagnostics", "--json", "--user", MISSING],
            2,
            "camera.diagnostics",
            "usage-error",
        ),
        (
            vec!["models", "list", "--json", "--user", MISSING],
            2,
            "models.list",
            "usage-error",
        ),
        (
            vec!["doctor", "--json", "--user", MISSING, "--contract", "999"],
            2,
            "doctor",
            "unsupported-contract",
        ),
        (
            vec![
                "support-report",
                "--json",
                "--user",
                MISSING,
                "--contract",
                "999",
            ],
            2,
            "support-report",
            "unsupported-contract",
        ),
        (
            vec![
                "login",
                "status",
                "--json",
                "--user",
                MISSING,
                "--contract",
                "999",
            ],
            2,
            "login.status",
            "unsupported-contract",
        ),
    ] {
        assert_machine_startup_error(&sandbox, &args, code, command, error);
    }
}

#[test]
fn machine_startup_implicit_commands_keep_user_notes_off_stderr() {
    const MISSING: &str = "irlume-f097-missing-account";
    assert!(!irlume_common::platform::user_exists(MISSING));
    let sandbox = Sandbox::new("machine-startup-implicit");
    for (args, command, error) in [
        (
            vec!["auth", "test", "--user", MISSING],
            "auth.test",
            "usage-error",
        ),
        (
            vec![
                "auth",
                "test",
                "--events=jsonl",
                "--user",
                MISSING,
                "--contract",
                "999",
            ],
            "auth.test",
            "unsupported-contract",
        ),
        (
            vec!["login", "plan", "--user", MISSING],
            "login.plan",
            "usage-error",
        ),
        (
            vec!["login", "apply", "--user", MISSING],
            "login.apply",
            "usage-error",
        ),
        (
            vec!["login", "verify", "--user", MISSING],
            "login.verify",
            "usage-error",
        ),
        (
            vec!["login", "rollback", "--user", MISSING],
            "login.rollback",
            "usage-error",
        ),
    ] {
        assert_machine_startup_error(&sandbox, &args, 2, command, error);
    }
}

#[test]
fn machine_startup_human_commands_retain_the_user_note() {
    const MISSING: &str = "irlume-f097-missing-account";
    assert!(!irlume_common::platform::user_exists(MISSING));
    let sandbox = Sandbox::new("machine-startup-human");
    let (code, _, stderr) = run(&mut sandbox.cmd(&["profiles", "list", "--user", MISSING]));
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains(&format!("no user '{MISSING}'")), "{stderr}");
    assert!(stderr.contains("irlumed is not running"), "{stderr}");
}

#[test]
fn machine_startup_preserves_human_dispatch_precedence() {
    const MISSING: &str = "irlume-f097-missing-account";
    assert!(!irlume_common::platform::user_exists(MISSING));
    let sandbox = Sandbox::new("machine-startup-precedence");
    for args in [
        vec!["auth", "consent", "test", "--user", MISSING],
        vec!["auth", "sensor", "test", "--user", MISSING],
        vec!["not-a-command", "--json", "--user", MISSING],
    ] {
        let (code, stdout, stderr) = run(&mut sandbox.cmd(&args));
        assert_eq!(code, 2, "{args:?}: {stdout} {stderr}");
        assert!(
            stderr.contains(&format!("no user '{MISSING}'")),
            "{args:?}: {stderr}"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&stdout).is_err(),
            "{args:?}: {stdout}"
        );
    }
}

#[test]
fn machine_startup_version_control_remains_quiet() {
    let sandbox = Sandbox::new("machine-startup-control");
    let (code, stdout, stderr) = run(&mut sandbox.cmd(&["version", "--json"]));
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["command"], "version");
    assert_eq!(document["ok"], true);
}

#[test]
fn support_report_publishes_one_private_inspectable_text_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let sandbox = Sandbox::new("support-report");
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sandbox.fake_tool(tool, "exit 1");
    }
    let output = sandbox.path("work/report.txt");
    // A home that holds neither the sandbox nor the report, so the report's
    // path prints in full whatever the host's HOME and TMPDIR.
    let home = sandbox.path("home");
    let (code, stdout, stderr) = run(sandbox
        .cmd_with_fakes(&[
            "support-report",
            "--output",
            output.to_str().unwrap(),
            "--since",
            "5m",
        ])
        .env("HOME", &home));

    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains(output.to_str().unwrap()));
    let text = std::fs::read_to_string(&output).unwrap();
    assert!(text.starts_with("IRLUME SUPPORT REPORT\nPrivacy:"));
    assert!(text.contains("Unavailable sections"));
    assert!(text.contains("SHA-256 (body):"));
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Where to report follows, the private route first.
    let security = stdout
        .find(
            "\nsecurity@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n",
        )
        .unwrap_or_else(|| panic!("no security line: {stdout}"));
    let issues = stdout
        .find("\nAnything else: https://github.com/archledger/irlume/issues/new/choose\n")
        .unwrap_or_else(|| panic!("no issue chooser line: {stdout}"));
    assert!(security < issues, "{stdout}");
    assert!(
        stdout.contains(
            "\nirlume never blocks your password; a failed face sign-in falls back to it.\n"
        ),
        "{stdout}"
    );
    assert_eq!(stdout.contains("made as root"), is_root(), "{stdout}");
    assert_eq!(
        stdout.contains("\nYour own words are fine; attach this report file.\n"),
        !is_root(),
        "{stdout}"
    );
    assert!(!stderr.contains("https://"), "{stderr}");
    assert!(!stderr.contains("security@irlume.org"), "{stderr}");

    let (second_code, second_stdout, second_stderr) =
        run(&mut sandbox.cmd_with_fakes(&["support-report", "--output", output.to_str().unwrap()]));
    assert_ne!(second_code, 0, "an existing report must never be replaced");
    // A failed report says what failed, without where to report.
    for stream in [&second_stdout, &second_stderr] {
        assert!(!stream.contains("https://"), "{stream}");
    }

    // DIAG-BUG-020: repeated inline prefixes must be rejected without creating files.
    let nested_out = sandbox.path("work/nested-case.txt");
    for bad_args in [
        vec!["support-report", "--since=--since=10m"],
        vec!["support-report", "--output=--output=case.txt"],
        vec![
            "support-report",
            "--since=--since=10m",
            "--output=--output=case.txt",
        ],
    ] {
        let (code, _, stderr) = run(&mut sandbox.cmd_with_fakes(&bad_args));
        assert_eq!(code, 2, "{bad_args:?}: stderr={stderr}");
    }
    assert!(!sandbox.path("case.txt").exists());
    assert!(!nested_out.exists());
}

/// A report made as root (here root of a user namespace, with no daemon)
/// says that only root can read it and how to make one with only your
/// account, and asks for that one; its path prints in full even inside
/// HOME. The file lists no other account's events, so the note names none.
#[test]
fn a_root_support_report_says_who_can_read_it() {
    let sandbox = Sandbox::new("support-report-root");
    let output = sandbox.path("work/r.txt");
    let (code, stdout, stderr) = run(sandbox
        .isolated_root_cmd(
            &["support-report", "--output", output.to_str().unwrap()],
            &[],
        )
        .env("HOME", sandbox.path("work")));
    assert_eq!(code, 0, "{stdout} {stderr}");
    assert!(
        stdout.starts_with(&format!(
            "Support report created: {}\nInspect it before sharing.\n",
            output.display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "This report was made as root, so only root can read the file.\n\
             Run it as your own user, not as root or with sudo, to include only\n\
             your account.\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("\nYour own words are fine; attach a report made as your own user.\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("attach this report file"), "{stdout}");
    assert!(!stdout.contains("every account"), "{stdout}");
    assert!(
        stdout.contains(
            "\nsecurity@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n"
        ),
        "{stdout}"
    );
    let text = std::fs::read_to_string(&output).unwrap();
    assert!(text.contains("  privilege: root\n"), "{text}");
}

/// A report path inside the running account's home prints as `~/...` for
/// an ordinary user, and in full for root.
#[test]
fn support_report_shows_a_path_in_the_running_home_as_tilde() {
    let sandbox = Sandbox::new("support-report-tilde");
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sandbox.fake_tool(tool, "exit 1");
    }
    let output = sandbox.path("work/r.txt");
    let (code, stdout, stderr) = run(sandbox
        .cmd_with_fakes(&["support-report", "--output", output.to_str().unwrap()])
        .env("HOME", sandbox.path("work")));
    assert_eq!(code, 0, "{stdout} {stderr}");
    let expected = if is_root() {
        format!("Support report created: {}\n", output.display())
    } else {
        "Support report created: ~/r.txt\n".to_owned()
    };
    assert!(stdout.starts_with(&expected), "{stdout}");
    assert!(output.is_file());
}

/// An ordinary user's report from an irlumed that withholds nothing (one
/// older than this irlume, still running after an upgrade) lists every
/// account's authentications, as its checklist says; the lines after it
/// say so, say how to restart irlumed and ask for the new report, not for
/// this file. Without an authentication or status event such a report can
/// still list other accounts' events, here an enrollment, and the lines
/// say that, while its checklist names no authentication. From an irlumed
/// that withholds the other accounts, the report lists only this
/// account's and is the one to attach.
#[test]
fn a_user_report_from_an_older_irlumed_asks_for_one_made_after_a_restart() {
    use irlume_common::diagnostics::{
        CategoricalOutcome, OperationClass, OperationId, ShareSafeEvent, ShareSafeEventKind,
        SupportSection, SupportSnapshot, SupportUnavailable, UnavailableReason,
    };
    for (name, withholds, operation) in [
        (
            "support-report-older-daemon",
            false,
            OperationClass::Authentication,
        ),
        (
            "support-report-current-daemon",
            true,
            OperationClass::Authentication,
        ),
        (
            "support-report-older-daemon-enrollment",
            false,
            OperationClass::Enrollment,
        ),
    ] {
        let authentication = operation == OperationClass::Authentication;
        let sb = Sandbox::new(name);
        for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
            sb.fake_tool(tool, "exit 1");
        }
        let mut snapshot: SupportSnapshot =
            serde_json::from_value(served_support_snapshot()).unwrap();
        snapshot.events = vec![ShareSafeEvent {
            sequence: 1,
            age_ms: 1_000,
            operation_id: OperationId::from_bytes([1; 16]),
            operation,
            kind: ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Denied,
            },
        }];
        if withholds {
            snapshot.unavailable = vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::NotAuthorized,
            }];
        }
        serve(&sock(&sb), move |request| match request {
            Request::SupportSnapshot { .. } => {
                Response::SupportSnapshot(Box::new(snapshot.clone()))
            }
            _ => Response::Error("bad request".into()),
        });
        let output = sb.path("work/report.txt");
        let (code, stdout, stderr) = run(sb
            .cmd_with_fakes(&["support-report", "--output", output.to_str().unwrap()])
            .env("HOME", sb.path("home")));
        assert_eq!(code, 0, "{stdout} {stderr}");
        let text = std::fs::read_to_string(&output).unwrap();
        let checklist = text.split_once("Privacy checklist\n").unwrap().1;
        assert!(
            stdout.contains(
                "\nsecurity@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n"
            ),
            "{stdout}"
        );
        if is_root() {
            // Root reads every account's events from any irlumed.
            assert!(stdout.contains("made as root"), "{stdout}");
            assert!(
                stdout.contains("attach a report made as your own user"),
                "{stdout}"
            );
            continue;
        }
        if withholds {
            assert!(
                checklist.contains("[!] this account's recent authentications"),
                "{checklist}"
            );
            assert!(
                stdout.contains("\nYour own words are fine; attach this report file.\n"),
                "{stdout}"
            );
            assert!(!stdout.contains("older than this"), "{stdout}");
            assert!(!stdout.contains("every account"), "{stdout}");
        } else {
            let (lists, checklist_line) = if authentication {
                (
                    "It lists every account's recent authentications: when each happened\n\
                     and its outcome.\n",
                    "[!] recent authentications of every account",
                )
            } else {
                (
                    "It can list other accounts' recent events: when each happened and\n\
                     its outcome.\n",
                    "[x] no authentication times or outcomes",
                )
            };
            assert!(checklist.contains(checklist_line), "{checklist}");
            assert!(
                stdout.contains(&format!(
                    "\nThis report was made with a running irlumed that is older than this\n\
                     irlume and does not keep other accounts' events out of a report.\n\
                     {lists}\
                     Restart irlumed (`sudo systemctl restart irlumed`), or finish the upgrade,\n\
                     and make the report again.\n\n"
                )),
                "{stdout}"
            );
            assert!(
                stdout
                    .contains("\nYour own words are fine; attach the new report, not this one.\n"),
                "{stdout}"
            );
            assert!(!stdout.contains("attach this report file"), "{stdout}");
            if !authentication {
                assert!(!stdout.contains("every account"), "{stdout}");
            }
        }
        assert!(!stdout.contains("made as root"), "{stdout}");
    }
}

/// Run with raw `input` bytes piped to stdin.
fn run_stdin_bytes(cmd: &mut Command, input: &[u8]) -> (i32, String, String) {
    let mut child = cmd.stdin(Stdio::piped()).spawn().expect("spawn irlume");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().expect("wait irlume");
    (
        out.status.code().expect("no exit code (signal?)"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run with `input` piped to stdin.
fn run_stdin(cmd: &mut Command, input: &str) -> (i32, String, String) {
    run_stdin_bytes(cmd, input.as_bytes())
}

// ---------------------------------------------------------------- version/help

#[test]
fn version_prints_the_crate_version_for_all_spellings() {
    let sb = Sandbox::new("version");
    for spelling in ["version", "--version", "-V"] {
        let (code, out, _) = run(&mut sb.cmd(&[spelling]));
        assert_eq!(code, 0, "`irlume {spelling}` exit code");
        assert_eq!(
            out.trim(),
            format!("irlume {}", env!("CARGO_PKG_VERSION")),
            "`irlume {spelling}` output"
        );
    }
}

#[test]
fn task2_review_help_keeps_the_eyes_open_migration_note_attached() {
    let sb = Sandbox::new("help-profile-migration-note");
    let (code, out, _) = run(&mut sb.cmd(&["--help"]));
    assert_eq!(code, 0);
    let lines: Vec<_> = out.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with("profiles [list|"))
        .unwrap();
    assert!(
        lines[at + 1].starts_with("(one-release migration only:"),
        "{out}"
    );
    assert!(lines[at + 2].ends_with("see issue #386)"), "{out}");
    assert!(lines[at + 3].starts_with("profiles delete --all "), "{out}");
}

#[test]
fn help_lists_every_public_command_and_hides_dev_tools() {
    let sb = Sandbox::new("help");
    // `help`, `--help`, `-h`, and no arguments all print the same listing.
    for args in [&["help"][..], &["--help"], &["-h"], &[]] {
        let (code, out, _) = run(&mut sb.cmd(args));
        assert_eq!(code, 0, "help exit code for {args:?}");
        for cmd in [
            "tui",
            "setup",
            "status",
            "detect",
            "doctor",
            "deps",
            "enroll",
            "profiles",
            "identify",
            "keyring",
            "reseal",
            "recovery",
            "retry",
            "diag",
            "login",
            "logs",
            "fingerprint",
            "selinux",
            "ir-setup",
            "set-cameras",
            "models",
            "update",
            "uninstall",
            "version",
        ] {
            assert!(out.contains(cmd), "help must list `{cmd}`");
        }
        assert!(
            out.contains("IRLUME_DEV=1"),
            "help must mention the dev gate"
        );
        for hidden in ["calcapture", "irbench", "padcapture", "normprobe"] {
            assert!(
                !out.contains(hidden),
                "help must not leak the dev tool `{hidden}`"
            );
        }
    }
}

#[test]
fn help_exposes_no_eye_challenge_or_calibration() {
    let sandbox = Sandbox::new("head-only-help");
    let (code, help, stderr) = run(&mut sandbox.cmd(&["--help"]));
    assert_eq!(code, 0, "{stderr}");
    for retired in ["calibrate-closure", "eyes-open on", "eye-closure gesture"] {
        assert!(
            !help.contains(retired),
            "retired surface remains: {retired}"
        );
    }
    assert!(!help.contains("keep nodding to approve"));
    assert!(!help.contains("shake your head to decline"));
}

#[test]
fn retired_closure_calibration_is_not_dispatched() {
    let sandbox = Sandbox::new("retired-calibration");
    let (code, _, stderr) = run(&mut sandbox.cmd(&["calibrate-closure"]));
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("unknown command 'calibrate-closure'"),
        "{stderr}"
    );
}

#[test]
fn retired_meshprobe_is_not_dispatched() {
    let sandbox = Sandbox::new("retired-meshprobe");
    let (code, _, stderr) = run(sandbox.cmd(&["meshprobe"]).env("IRLUME_DEV", "1"));
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("unknown command 'meshprobe'"), "{stderr}");
}

#[test]
fn unknown_command_errors_with_exit_2() {
    let sb = Sandbox::new("unknown");
    let (code, _, err) = run(&mut sb.cmd(&["frobnicate"]));
    assert_eq!(code, 2);
    assert!(
        err.contains("unknown command 'frobnicate'"),
        "stderr: {err}"
    );
    assert!(err.contains("irlume help"), "must point at help: {err}");
}

// ------------------------------------------------------------------ dev gating

const DEV_CMDS: &[&str] = &[
    "capture",
    "eval",
    "irbench",
    "genuine",
    "calcapture",
    "normprobe",
    "liveness",
    "selftest",
    "padcapture",
    "padreport",
    "verify",
    "enrolldev",
    "suncal",
];

#[test]
fn dev_commands_are_gated_without_irlume_dev() {
    let sb = Sandbox::new("devgate");
    for cmd in DEV_CMDS {
        let (code, _, err) = run(&mut sb.cmd(&[cmd]));
        assert_eq!(code, 2, "`{cmd}` must be blocked without IRLUME_DEV");
        assert!(
            err.contains(cmd) && err.contains("developer/benchmark tool"),
            "`{cmd}` gate message: {err}"
        );
        assert!(
            err.contains("IRLUME_DEV=1"),
            "`{cmd}` gate must name the unlock env: {err}"
        );
        assert!(
            !err.contains("usage:"),
            "`{cmd}` must not reach its own arg parsing when gated: {err}"
        );
    }
}

#[test]
fn dev_commands_with_env_reach_their_usage_errors() {
    let sb = Sandbox::new("devusage");
    // (argv, expected exit code, fragment the usage line must carry). Every
    // fragment is a real flag or literal from the command's own usage text.
    let table: &[(&[&str], i32, &str)] = &[
        (&["capture"], 2, "usage: irlume capture --det"),
        (&["eval"], 2, "usage: irlume eval --image"),
        (&["irbench"], 2, "usage: irlume irbench --dir"),
        (&["genuine"], 2, "usage: irlume genuine --det"),
        (&["calcapture"], 2, "--out <cal.jsonl>"),
        (&["normprobe"], 2, "usage: irlume normprobe --dir"),
        (&["liveness"], 2, "usage: irlume liveness --det"),
        (&["verify"], 2, "usage: irlume verify --user U --det"),
        (&["enrolldev"], 2, "usage: irlume enrolldev --user U --det"),
        (&["padcapture"], 2, "usage: irlume padcapture --species"),
        (&["padreport"], 2, "usage: irlume padreport --in"),
        (&["suncal"], 2, "usage: IRLUME_DEV=1 irlume suncal"),
        (
            &["selftest", "align"],
            2,
            "usage: irlume selftest align --model",
        ),
    ];
    for (argv, want, fragment) in table {
        let (code, _, err) = run(sb.cmd(argv).env("IRLUME_DEV", "1"));
        assert_eq!(code, *want, "exit code for {argv:?}: {err}");
        assert!(err.contains(fragment), "{argv:?} usage text: {err}");
    }
}

#[test]
fn selftest_without_align_is_an_unknown_command() {
    let sb = Sandbox::new("selftest");
    let (code, _, err) = run(sb.cmd(&["selftest"]).env("IRLUME_DEV", "1"));
    assert_eq!(code, 2);
    assert!(err.contains("unknown command 'selftest'"), "stderr: {err}");
}

#[test]
fn padcapture_validates_kind_and_path_values() {
    let sb = Sandbox::new("padargs");
    let (code, _, err) = run(sb
        .cmd(&[
            "padcapture",
            "--species",
            "s",
            "--kind",
            "maybe",
            "--det",
            "d",
            "--out",
            "o",
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 2);
    assert!(
        err.contains("--kind must be 'attack' or 'bonafide'"),
        "{err}"
    );

    let (code, _, err) = run(sb
        .cmd(&[
            "padcapture",
            "--species",
            "s",
            "--kind",
            "attack",
            "--det",
            "d",
            "--out",
            "o",
            "--path",
            "weird",
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 2);
    assert!(err.contains("--path must be 'full' or 'ir-only'"), "{err}");
}

#[test]
fn irbench_rejects_an_empty_dataset_before_loading_models() {
    let sb = Sandbox::new("irbench");
    let empty = sb.path("work");
    let dir = empty.to_str().unwrap();
    let (code, _, err) = run(sb
        .cmd(&["irbench", "--dir", dir, "--det", "x", "--model", "y"])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1);
    assert!(err.contains("no jpg/png/bmp images under"), "{err}");

    // Impostor-only (farbench) mode has its own floor: at least two images.
    let (code, _, err) = run(sb
        .cmd(&[
            "irbench",
            "--dir",
            dir,
            "--det",
            "x",
            "--model",
            "y",
            "--impostor-only",
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1);
    assert!(err.contains("need >=2 images"), "{err}");
}

#[test]
fn eval_and_capture_report_an_unreadable_image() {
    let sb = Sandbox::new("badimage");
    let missing = sb.path("work/nope.jpg");
    let img = missing.to_str().unwrap();
    for argv in [
        vec!["eval", "--image", img, "--det", "d", "--model", "m"],
        vec!["capture", "--image", img, "--det", "d", "--model", "m"],
    ] {
        let (code, _, err) = run(sb.cmd(&argv).env("IRLUME_DEV", "1"));
        assert_eq!(code, 1, "{argv:?}");
        assert!(err.contains("image load failed"), "{argv:?}: {err}");
    }
}

#[test]
fn suncal_reports_a_missing_detector_model() {
    let sb = Sandbox::new("suncal");
    let dataset = sb.path("work");
    let (code, _, err) = run(sb
        .cmd(&["suncal", "/nonexistent/det.onnx", dataset.to_str().unwrap()])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1);
    assert!(err.contains("load detector"), "{err}");
}

// -------------------------------------------------------------------- profiles

#[test]
fn profiles_usage_errors_exit_2() {
    let sb = Sandbox::new("profusage");
    let cases: &[&[&str]] = &[
        &["profiles", "bogus"],
        &["profiles", "add-scan"],
        &["profiles", "delete"],
        &["profiles", "rename", "--profile", "P"],
        &["profiles", "eyes-open"],
        &["profiles", "eyes-open", "on", "off"],
        &["profiles", "challenge"],
        // forget-model with no model name; a flag must not be read as one.
        // (A dangling `--user` gets its own specific error, tested in
        // a_dangling_user_flag_never_reaches_the_daemon.)
        &["profiles", "forget-model"],
    ];
    for argv in cases {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "{argv:?} should be a usage error: {err}");
        assert!(err.contains("usage:"), "{argv:?}: {err}");
    }
    // The full usage text names the real subcommands and flags.
    let (_, _, err) = run(&mut sb.cmd(&["profiles", "bogus"]));
    for frag in [
        "add-scan --profile P [--scans N]",
        "rename --profile P [--scan S] --name N",
        "delete --profile P [--scan S]",
        "forget-model <model>",
        "eyes-open off",
    ] {
        assert!(
            err.contains(frag),
            "profiles usage must name `{frag}`: {err}"
        );
    }
    // #386: the daemon refuses to turn this gate on, so the usage must not
    // offer it. Whoever makes the gate work again changes this line
    // deliberately, which is the point of pinning it.
    assert!(
        !err.contains("eyes-open <on|off>"),
        "usage must not advertise an enable the daemon refuses: {err}"
    );
    assert!(
        err.contains("#386"),
        "usage must say where the refusal is recorded: {err}"
    );
}

#[test]
fn profiles_eyes_open_usage_is_off_only_migration() {
    let sb = Sandbox::new("eyes-open-usage");
    for argv in [
        &["profiles", "eyes-open"][..],
        &["profiles", "eyes-open", "yes"],
        &["profiles", "eyes-open", "off", "on"],
    ] {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "{argv:?}: {err}");
        assert!(
            err.contains("usage: irlume profiles eyes-open off [--user U]")
                && err.contains("one-release migration"),
            "{argv:?}: {err}"
        );
        assert!(!err.contains("<on|off>"), "{argv:?}: {err}");
    }
}

#[test]
fn add_scan_rejects_a_non_positive_or_unparseable_count() {
    // A state-changing biometric command must refuse an invalid count rather
    // than silently capturing one scan instead (#290 review). Exit 2 is the
    // usage code, and it must happen before any daemon request: with no
    // daemon running, a request attempt would exit 1.
    let sb = Sandbox::new("addscanbad");
    for bad in ["0", "-1", "abc", ""] {
        let (code, _, err) =
            run(&mut sb.cmd(&["profiles", "add-scan", "--profile", "P", "--scans", bad]));
        assert_eq!(code, 2, "--scans {bad:?} must be a usage error: {err}");
        assert!(
            err.contains("--scans must be a positive integer"),
            "--scans {bad:?}: {err}"
        );
    }
    // A valid count parses and reaches the (dead) socket instead.
    let (code, _, err) =
        run(&mut sb.cmd(&["profiles", "add-scan", "--profile", "P", "--scans", "5"]));
    assert_eq!(code, 1, "a valid count must build a request: {err}");
    assert!(err.contains("adding 5 scans"), "{err}");
}

#[test]
fn profiles_valid_subcommands_build_requests_and_fail_without_a_daemon() {
    let sb = Sandbox::new("profreq");
    // Each of these parses cleanly, constructs the daemon request, and then
    // fails at the (dead) socket with exit 1, never a usage error.
    let cases: &[&[&str]] = &[
        &["profiles"],
        &["profiles", "list"],
        &["profiles", "add-scan", "--profile", "P"],
        &["profiles", "delete", "--profile", "P"],
        &["profiles", "delete", "--profile", "P", "--scan", "S"],
        &["profiles", "rename", "--profile", "P", "--name", "N"],
        &[
            "profiles",
            "rename",
            "--profile",
            "P",
            "--scan",
            "S",
            "--name",
            "N",
        ],
        &["profiles", "eyes-open", "off"],
        &["profiles", "forget-model", "shipped"],
    ];
    for argv in cases {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 1, "{argv:?}: {err}");
        assert!(
            err.contains("irlumed is not running"),
            "{argv:?} must have reached the socket: {err}"
        );
        assert!(!err.contains("usage:"), "{argv:?} parsed fine: {err}");
    }
}

#[test]
fn profiles_eyes_open_on_rejects_before_the_daemon() {
    let sb = Sandbox::new("eyes-open-on");
    let (code, _, err) = run(&mut sb.cmd(&["profiles", "eyes-open", "on"]));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("can only be turned off"), "{err}");
    assert!(!err.contains("irlumed is not running"), "{err}");
}

#[test]
fn forget_model_refuses_a_name_that_is_not_a_recognizer() {
    // Refused at resolution, before any daemon request: with no daemon
    // running, a request attempt would exit 1, so exit 2 proves the order.
    let sb = Sandbox::new("forgetbad");
    let (code, _, err) = run(&mut sb.cmd(&["profiles", "forget-model", "nonsense"]));
    assert_eq!(code, 2, "an unknown model must be a usage error: {err}");
    assert!(
        err.contains("unknown model") && err.contains("nonsense") && err.contains("shipped"),
        "the error must name the argument and what is accepted: {err}"
    );
    let (code, _, err) = run(&mut sb.cmd(&["profiles", "forget-model", "embed:nothex"]));
    assert_eq!(
        code, 2,
        "a malformed space tag must be a usage error: {err}"
    );
    assert!(err.contains("64 hex"), "{err}");
}

#[test]
fn a_dangling_user_flag_never_reaches_the_daemon() {
    // `--user` with no value used to fall back to SUDO_USER/$USER, so
    // `sudo irlume profiles forget-model shipped --user` would have deleted
    // the INVOKING user's own enrollment (Codex, #292). The request must die
    // as a usage error before the socket: with no daemon running, reaching
    // the socket shows as exit 1 and "irlumed is not running".
    let sb = Sandbox::new("dangleuser");
    let cases: &[&[&str]] = &[
        &["profiles", "forget-model", "shipped", "--user"],
        &["profiles", "delete", "--profile", "P", "--user"],
        // A flag where the username should be is the same omission.
        &["profiles", "forget-model", "shipped", "--user", "--json"],
    ];
    for argv in cases {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "{argv:?} must be a usage error: {err}");
        assert!(
            err.contains("--user requires a username"),
            "{argv:?}: {err}"
        );
        assert!(
            !err.contains("irlumed is not running"),
            "{argv:?} must not build a request: {err}"
        );
    }
}

// ---------------------------------------------------------- daemon-backed cmds

#[test]
fn doctor_json_keeps_system_probe_output_private() {
    for (exit, enabled_exit, expected_state) in [
        (0, 0, "pass"),
        (3, 0, "warn"),
        (3, 1, "warn"),
        (1, 0, "unknown"),
    ] {
        let sb = Sandbox::new(&format!("doctor-quiet-probes-{exit}-{enabled_exit}"));
        let pam = sb.path("pam");
        let vendor = sb.path("vendor-pam");
        std::fs::create_dir_all(&pam).unwrap();
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::write(pam.join("sudo"), "auth sufficient pam_fprintd.so\n").unwrap();
        std::fs::write(pam.join("gdm-password"), "auth sufficient pam_irlume.so\n").unwrap();
        let calls = sb.path("systemctl-calls");
        sb.fake_tool(
            "systemctl",
            &format!(
                "printf '%s\\n' \"$*\" >> '{}'\n\
                 printf 'probe stdout\\n'\n\
                 printf 'probe stderr\\n' >&2\n\
                 [ \"$1\" = is-enabled ] && exit {enabled_exit}\nexit {exit}",
                calls.display()
            ),
        );
        sb.fake_tool("authselect", "exit 0");
        sb.fake_tool("fprintd-verify", "exit 1");
        sb.fake_tool("fprintd-list", "exit 1");
        let mut command = support::isolated_root_command(
            &sb.root,
            BIN,
            &["doctor", "--json"],
            &["systemctl", "authselect", "fprintd-verify", "fprintd-list"],
            &[],
            &[(&pam, "/etc/pam.d"), (&vendor, "/usr/lib/pam.d")],
        );
        let (code, out, err) = run(&mut command);
        assert_eq!(code, 0, "{out} {err}");
        assert!(err.is_empty(), "probe output escaped: {err}");
        let document: serde_json::Value = serde_json::from_str(&out).unwrap();
        let check = document["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "pam-regeneration-guard")
            .unwrap();
        assert_eq!(check["state"], expected_state, "{check}");
        let calls = std::fs::read_to_string(calls).unwrap();
        let called = |expected| calls.lines().any(|line| line == expected);
        assert!(called("is-active --quiet sshd"), "{calls}");
        assert!(called("is-active --quiet irlume-reconcile.path"), "{calls}");
        if exit != 0 {
            assert!(called("is-enabled --quiet sshd"), "{calls}");
            assert_eq!(
                called("is-active --quiet ssh"),
                enabled_exit != 0,
                "{calls}"
            );
            assert_eq!(
                called("is-enabled --quiet ssh"),
                enabled_exit != 0,
                "{calls}"
            );
        }
    }
}

/// `doctor --json` names no account in any `detail` (docs/reference/MACHINE-API.md,
/// "Security and privacy"), while the human report names the account it
/// checked, which `--user` can make an account other than the caller's: here
/// doctor runs as root, `USER` names one account and the human run's `--user`
/// another. Without a daemon `sealed-storage` is unknown, a reading whose
/// detail refers to the account, and the root-only TPM checks have no report
/// to name an account from. Namespace root with a private /dev, so no camera
/// or TPM node: camera device paths are pinned by the `doctor_report` and
/// `ir_node_access_rows` unit tests.
#[test]
fn doctor_json_details_name_no_account() {
    const ACCOUNT: &str = "doctorjsonprobe";
    const OTHER: &str = "doctorjsonother";
    const TOOLS: [&str; 4] = ["systemctl", "authselect", "fprintd-verify", "fprintd-list"];
    let sb = Sandbox::new("doctor-json-no-account");
    for tool in TOOLS {
        sb.fake_tool(tool, "exit 1");
    }
    let doctor = |args: &[&str]| {
        let mut command = support::isolated_root_command(&sb.root, BIN, args, &TOOLS, &[], &[]);
        command
            .env("USER", ACCOUNT)
            .env_remove("SUDO_USER")
            .env("IRLUME_OS_RELEASE", sb.path("no-os-release"));
        run(&mut command)
    };
    let (code, out, err) = doctor(&["doctor", "--json"]);
    assert_eq!(code, 0, "{out} {err}");
    let document: serde_json::Value = serde_json::from_str(&out).unwrap();
    let checks = document["data"]["checks"].as_array().unwrap();
    let sealed = checks
        .iter()
        .find(|check| check["id"] == "sealed-storage")
        .unwrap();
    assert_eq!(sealed["state"], "unknown", "{sealed}");
    assert_eq!(
        sealed["detail"], "irlumed did not say what is sealed for this account",
        "{sealed}"
    );
    for check in checks {
        let detail = check["detail"].as_str().unwrap_or_default();
        assert!(!detail.contains(ACCOUNT), "{check}");
    }
    let (_, out, err) = doctor(&["doctor", "--user", OTHER]);
    assert!(
        out.contains(&format!(
            "sealed storage ({OTHER}): irlumed did not say what is sealed for {OTHER}\n"
        )),
        "{out} {err}"
    );
}

#[test]
fn enroll_fails_cleanly_without_a_daemon() {
    let sb = Sandbox::new("enroll");
    let (code, _, err) = run(&mut sb.cmd(&[
        "enroll", "--user", "tester", "--name", "Work", "--scans", "3", "--reset",
    ]));
    assert_eq!(code, 1);
    assert!(
        err.contains("[enroll] --reset: replacing 'tester'"),
        "{err}"
    );
    assert!(err.contains("capturing a new face profile"), "{err}");
    assert!(err.contains("irlumed is not running"), "{err}");
}

#[test]
fn enrollment_approval_notice_is_only_shown_to_non_root_callers() {
    let sb = Sandbox::new("enrollment-approval-notice");
    for args in [
        vec!["enroll", "--user", "tester"],
        vec!["enroll", "--user", "tester", "--add-camera"],
        vec![
            "profiles",
            "add-scan",
            "--user",
            "tester",
            "--profile",
            "Work",
        ],
    ] {
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 1, "{err}");
        assert_eq!(
            err.contains("approve the system authentication dialog"),
            !is_root(),
            "{args:?}: {err}"
        );

        let (code, _, err) = run(&mut sb.isolated_root_cmd(&args, &[]));
        assert_eq!(code, 1, "{err}");
        assert!(err.contains("irlumed is not running"), "{err}");
        assert!(
            !err.contains("approve the system authentication dialog"),
            "root does not request polkit approval: {args:?}: {err}"
        );
    }
}

#[test]
fn keyring_usage_and_daemon_failures() {
    let sb = Sandbox::new("keyring");
    let (code, _, err) = run(&mut sb.cmd(&["keyring"]));
    assert_eq!(code, 2);
    assert!(
        err.contains("usage: irlume keyring <arm|status|forget>"),
        "{err}"
    );

    // Piped empty stdin: the arm aborts before any request is built.
    let (code, _, err) = run_stdin(&mut sb.cmd(&["keyring", "arm", "--user", "nobody"]), "");
    assert_eq!(code, 2);
    assert!(err.contains("empty password; aborted"), "{err}");

    // A piped password reaches the (dead) socket and reports the failure.
    let (code, out, err) = run_stdin(
        &mut sb.cmd(&["keyring", "arm", "--user", "nobody"]),
        "sekrit\n",
    );
    assert_eq!(code, 1);
    assert!(
        out.contains("Arming face-driven keyring unlock for 'nobody'"),
        "{out}"
    );
    assert!(
        err.contains("arm failed") && err.contains("irlumed is not running"),
        "{err}"
    );

    let (code, _, err) = run(&mut sb.cmd(&["keyring", "status", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(err.contains("status failed"), "{err}");

    let (code, _, err) = run(&mut sb.cmd(&["keyring", "forget", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(err.contains("forget failed"), "{err}");
}

#[test]
fn recovery_usage_and_daemon_failures() {
    let sb = Sandbox::new("recovery");
    let (code, _, err) = run(&mut sb.cmd(&["recovery", "bogus"]));
    assert_eq!(code, 2);
    assert!(
        err.contains("usage: irlume recovery <status|setup|restore|forget>"),
        "{err}"
    );

    let (code, _, err) = run(&mut sb.cmd(&["recovery", "status", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(err.contains("status failed"), "{err}");

    let (code, _, err) = run_stdin(
        &mut sb.cmd(&["recovery", "setup", "--user", "tester"]),
        "correct horse battery\n",
    );
    assert_eq!(code, 1);
    assert!(err.contains("setup failed"), "{err}");

    // Restore with an empty piped passphrase aborts before any request.
    let (code, _, err) = run_stdin(
        &mut sb.cmd(&["recovery", "restore", "--user", "tester"]),
        "",
    );
    assert_eq!(code, 2);
    assert!(err.contains("empty passphrase; aborted"), "{err}");

    let (code, _, err) = run_stdin(
        &mut sb.cmd(&["recovery", "restore", "--user", "tester"]),
        "passphrase\n",
    );
    assert_eq!(code, 1);
    assert!(err.contains("restore failed"), "{err}");

    let (code, _, err) = run(&mut sb.cmd(&["recovery", "forget", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(err.contains("forget failed"), "{err}");
}

#[test]
fn set_cameras_usage_and_daemon_failure() {
    let sb = Sandbox::new("setcam");
    let (code, _, err) = run(&mut sb.cmd(&["set-cameras"]));
    assert_eq!(code, 2);
    assert!(
        err.contains("usage: irlume set-cameras <rgb-node> <ir-node>"),
        "{err}"
    );
    // One node is not enough either.
    let (code, _, _) = run(&mut sb.cmd(&["set-cameras", "/dev/video0"]));
    assert_eq!(code, 2);

    let (code, _, err) = run(&mut sb.cmd(&["set-cameras", "/dev/video0", "/dev/video2"]));
    assert_eq!(code, 1);
    assert!(
        err.contains("[set-cameras]") && err.contains("irlumed is not running"),
        "{err}"
    );
}

/// The real run tells the user it writes to their camera; the dry run must not,
/// because it does not. Getting that backwards would either hide a write or
/// warn about one that never happens, and after #159 neither is acceptable.
#[test]
fn ir_setup_warns_about_writing_and_dry_run_does_not() {
    let sb = Sandbox::new("irsetup");
    let (code, _, err) = run(&mut sb.cmd(&["ir-setup"]));
    assert_eq!(code, 1);
    assert!(err.contains("writes to your camera"), "{err}");
    assert!(err.contains("descriptor documents"), "{err}");
    assert!(err.contains("[ir-setup]"), "{err}");

    let (code, _, err) = run(&mut sb.cmd(&["ir-setup", "--dry-run"]));
    assert_eq!(code, 1);
    assert!(
        !err.contains("writes to your camera"),
        "--dry-run sends the camera nothing and must not claim otherwise: {err}"
    );
}

#[test]
fn identify_reports_the_daemon_error() {
    let sb = Sandbox::new("identify");
    let (code, _, err) = run(&mut sb.cmd(&["identify"]));
    assert_eq!(code, 1);
    assert!(err.contains("irlumed is not running"), "{err}");
}

#[test]
fn reseal_requires_a_reachable_daemon() {
    let sb = Sandbox::new("reseal");
    let (code, _, err) = run(&mut sb.cmd(&["reseal", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(
        err.contains("[reseal] failed to inspect armed secret:")
            && err.contains("irlumed is not running"),
        "{err}"
    );
}

#[test]
fn setup_stops_at_the_preflight_without_a_daemon() {
    let sb = Sandbox::new("setup");
    let (code, out, err) = run(&mut sb.cmd(&["setup", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(out.contains("=== irlume setup for 'tester' ==="), "{out}");
    assert!(
        err.contains("daemon not reachable; start it first"),
        "{err}"
    );
}

#[test]
fn status_reports_an_unreachable_daemon_and_defaults() {
    let sb = Sandbox::new("status");
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]));
    assert_eq!(
        code, 0,
        "status always exits 0 (it reports, it doesn't gate)"
    );
    assert!(out.contains("irlume status for 'tester'"), "{out}");
    assert!(out.contains("NOT reachable"), "{out}");
    assert!(
        out.contains("Auto"),
        "method file absent must read Auto: {out}"
    );
    assert!(
        out.contains("enrollment    : unknown (daemon unreachable)"),
        "{out}"
    );
    assert!(out.contains("keyring unlock: unknown"), "{out}");
    assert!(out.contains("biopolicy     : off (default)"), "{out}");
}

#[test]
fn detect_never_reports_ready_without_a_daemon() {
    let sb = Sandbox::new("detect");
    let (code, out, _) = run(&mut sb.cmd(&["detect", "--user", "tester"]));
    // 20 = irlumed binary absent from this machine, 10 = installed but the
    // daemon is down; either way a dead socket must never yield 0/"ready".
    match code {
        10 => assert!(out.starts_with("partial:"), "{out}"),
        20 => assert!(out.starts_with("absent:"), "{out}"),
        other => panic!("detect returned {other} with a dead daemon: {out}"),
    }
}

#[test]
fn detect_distinguishes_starting_unknown_empty_and_enrolled_states() {
    use irlume_common::ProfileSummary;

    // 1. Daemon starting: report starting + enrollment unknown, and do not
    // queue ListProfiles while starting (exactly 1 RPC: Ping).
    let sb = Sandbox::new("detect-starting");
    let log = serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Ok("starting: loading models".into()),
        other => Response::Error(format!("unexpected request while starting: {other:?}")),
    });
    let (code, out, err) = run(&mut sb.cmd(&["detect", "--user", "tester"]));
    assert_eq!(code, 10, "stdout={out} stderr={err}");
    assert!(
        out.contains("daemon starting") && out.contains("enrollment unknown"),
        "{out}"
    );
    assert!(
        !out.contains("daemon down") && !out.contains("not enrolled"),
        "{out}"
    );
    assert_eq!(
        log.lock().unwrap().len(),
        1,
        "starting daemon must only receive Ping: {:?}",
        log.lock().unwrap()
    );

    // 2. Daemon running, ListProfiles fails (busy): report daemon up +
    // enrollment unknown, never "not enrolled".
    let sb = Sandbox::new("detect-busy");
    let log = serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Error("daemon busy".into()),
        other => Response::Error(format!("unexpected request: {other:?}")),
    });
    let (code, out, err) = run(&mut sb.cmd(&["detect", "--user", "tester"]));
    assert_eq!(code, 10, "stdout={out} stderr={err}");
    assert!(
        out.contains("daemon up") && out.contains("enrollment unknown"),
        "{out}"
    );
    assert!(!out.contains("not enrolled"), "{out}");
    assert_eq!(log.lock().unwrap().len(), 2);

    // 3. Daemon running, ListProfiles returns empty list -> not enrolled.
    let sb = Sandbox::new("detect-empty");
    let log = serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
            backend_generation: None,
        },
        other => Response::Error(format!("unexpected request: {other:?}")),
    });
    let (code, out, err) = run(&mut sb.cmd(&["detect", "--user", "tester"]));
    assert_eq!(code, 10, "stdout={out} stderr={err}");
    assert!(
        out.contains("daemon up") && out.contains("not enrolled"),
        "{out}"
    );
    assert_eq!(log.lock().unwrap().len(), 2);

    // 4. Daemon running, ListProfiles returns a profile -> ready (exit 0).
    let sb = Sandbox::new("detect-ready");
    let log = serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            profiles: vec![ProfileSummary {
                name: "Primary".into(),
                scans: vec!["Scan 1".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                scan_captured_at: Vec::new(),
                ir: None,
                coverage: None,
            }],
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
            backend_generation: None,
        },
        other => Response::Error(format!("unexpected request: {other:?}")),
    });
    let (code, out, err) = run(&mut sb.cmd(&["detect", "--user", "tester"]));
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert!(out.starts_with("ready:"), "{out}");
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[test]
fn diag_falls_back_to_the_daemon_summary_and_reports_unknown() {
    let sb = Sandbox::new("diag");
    let (code, out, _) = run(&mut sb.cmd(&["diag", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("irlume diag for 'tester'"), "{out}");
    // Neither envelope exists in the sandbox + dead socket. They must stay
    // distinct: a generic seal summary can hide the broken template key behind
    // a healthy keyring credential (#472).
    assert!(
        out.contains("keyring seal  : unknown (daemon unreachable)"),
        "{out}"
    );
    assert!(
        out.contains("template seal : unknown (daemon unreachable)"),
        "{out}"
    );
}

#[test]
fn doctor_runs_fully_offline_with_a_source_origin() {
    let sb = Sandbox::new("doctor");
    // No package manager owns irlume in the sandbox: fake canonical
    // not-installed replies so doctor confirms a source install rather than
    // collapsing an opaque query failure into Source (R2-DIAG-BUG-009).
    sb.fake_tool("rpm", "printf 'package irlume is not installed\\n'; exit 1");
    sb.fake_tool(
        "dpkg-query",
        "printf 'dpkg-query: no packages found matching irlume\\n' >&2; exit 1",
    );
    sb.fake_tool(
        "pacman",
        "printf \"error: package 'irlume' was not found\\n\" >&2; exit 1",
    );
    for tool in ["dnf", "apt-cache"] {
        sb.fake_tool(tool, "exit 1");
    }
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["doctor"]));
    assert_eq!(code, 0);
    assert!(out.contains("[doctor] platform:"), "{out}");
    assert!(
        out.contains("install origin: source / dev install"),
        "fake package managers reporting not-installed must yield a source origin: {out}"
    );
    assert!(out.contains("TPM 2.0:"), "{out}");
    assert!(out.contains("camera nodes"), "{out}");
    assert!(out.contains("[doctor] models:"), "{out}");
    assert!(out.contains("glintr100.onnx"), "{out}");
    assert!(out.contains("face_detection_yunet_2023mar.onnx"), "{out}");
    assert!(out.contains("ORT_DYLIB_PATH: (unset)"), "{out}");
    assert!(out.contains("unknown (daemon not reachable"), "{out}");
}

#[test]
fn doctor_distinguishes_package_manager_query_failure_from_source_origin() {
    // R2-DIAG-BUG-009: when the host package manager exits non-zero without a
    // clean not-installed reply, doctor must report install origin as unknown
    // rather than misclassifying it as a confirmed source install.
    let sb = Sandbox::new("doctor-origin-fail");
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sb.fake_tool(tool, "exit 1");
    }
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["doctor"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("install origin: unknown (package manager query failed or timed out)")
            || out.contains("install origin: source / dev install"),
        "{out}"
    );
    if !out.contains("[doctor] platform: Linux (") {
        assert!(
            out.contains("install origin: unknown (package manager query failed or timed out)"),
            "supported distro family must not collapse opaque package-manager failure into source: {out}"
        );
    }
}

/// #1455: on a host without a TPM no template key is sealed, so the doctor
/// names the missing TPM instead of `irlume recovery setup`.
#[test]
fn doctor_without_a_tpm_does_not_point_at_recovery_setup() {
    let sb = Sandbox::new("doctor-no-tpm");
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sb.fake_tool(tool, "exit 1");
    }
    serve(&sock(&sb), |req| match req {
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: false,
            key_present: false,
        },
        _ => Response::Error("fixture unavailable".into()),
    });
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["doctor", "--user", "tester"]));
    assert_eq!(code, 0, "{out}");
    let row = out
        .lines()
        .find(|line| line.starts_with("[doctor] templates (tester):"))
        .unwrap_or_else(|| panic!("no templates row: {out}"));
    assert!(row.contains("plaintext at rest"), "{row}");
    assert!(
        row.contains("irlume finds no TPM on this host to seal a template key"),
        "{row}"
    );
    assert!(!row.contains("recovery setup"), "{row}");
}

fn pcrlock_diagnostic_lines(tag: &str, prediction: &serde_json::Value) -> Vec<String> {
    let sb = Sandbox::new(tag);
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sb.fake_tool(tool, "exit 1");
    }
    let path = sb.path("pcrlock.json");
    std::fs::write(&path, serde_json::to_vec(prediction).unwrap()).unwrap();
    ["diag", "doctor"]
        .into_iter()
        .map(|command| {
            let (code, out, err) = run(sb
                .cmd_with_fakes(&[command, "--user", "tester"])
                .env("IRLUME_PCRLOCK_JSON", &path));
            assert_eq!(code, 0, "{command}: {err}");
            out.lines()
                .find(|line| {
                    line.trim_start().starts_with("pcrlock ")
                        || line.starts_with("[doctor] pcrlock:")
                })
                .unwrap_or_else(|| panic!("missing {command} pcrlock result: {out}"))
                .to_string()
        })
        .collect()
}

#[test]
fn pcrlock_diagnostics_do_not_call_invalid_pcr7_policies_os_only() {
    let entry = serde_json::json!({"pcr": 7, "values": ["ab".repeat(32)]});
    for (index, entries) in [
        (
            0x0181_C859,
            serde_json::json!([{"pcr": 7, "values": ["aa"]}]),
        ),
        (
            0x0181_C859,
            serde_json::json!([entry.clone(), entry.clone()]),
        ),
        (1, serde_json::json!([entry])),
    ] {
        let prediction = serde_json::json!({
            "pcrBank": "sha256", "pcrValues": entries, "nvIndex": index,
        });
        for line in pcrlock_diagnostic_lines("pcrlock-invalid", &prediction) {
            assert!(!line.contains("over no firmware-measured PCR"), "{line}");
            assert!(line.contains("invalid policy"), "{line}");
            assert!(line.contains("not eligible for new seals"), "{line}");
            assert!(line.contains("literal"), "{line}");
        }
    }
}

#[test]
fn pcrlock_diagnostics_explain_os_only_policy_is_not_eligible() {
    let prediction = serde_json::json!({
        "pcrBank": "sha256", "nvIndex": 0x0181_C859,
        "pcrValues": [{"pcr": 11, "values": ["ab".repeat(32)]}],
    });
    for line in pcrlock_diagnostic_lines("pcrlock-os-only", &prediction) {
        assert!(line.contains("not eligible for new seals"), "{line}");
        assert!(line.contains("no firmware-measured PCR"), "{line}");
        assert!(line.contains("literal"), "{line}");
    }
}

#[test]
fn pcrlock_diagnostics_keep_healthy_pcr7_as_a_tier2_candidate() {
    let prediction = serde_json::json!({
        "pcrBank": "sha256", "nvIndex": 0x0181_C859,
        "pcrValues": [{"pcr": 7, "values": ["ab".repeat(32)]}],
    });
    for line in pcrlock_diagnostic_lines("pcrlock-healthy", &prediction) {
        assert!(line.contains("provisioned"), "{line}");
        assert!(line.contains("Tier 2"), "{line}");
        assert!(line.contains("if it unseals on this boot"), "{line}");
        assert!(
            !line.contains("not eligible") && !line.contains("invalid"),
            "{line}"
        );
    }
}

#[test]
fn deps_reports_every_probe() {
    let sb = Sandbox::new("deps");
    let (code, out, _) = run(&mut sb.cmd(&["deps"]));
    assert!(code == 0 || code == 1, "deps exits 0 or 1, got {code}");
    for probe in ["onnxruntime", "glintr100.onnx", "TPM", "camera (v4l)"] {
        assert!(out.contains(probe), "deps must report `{probe}`: {out}");
    }
    assert!(out.contains("deps:"), "{out}");
}

// --------------------------------------------------- irlumed's TPM (#1460)

/// What a fake irlumed answers about its TPM. The commands run in
/// bubblewrap's private `/dev`, which has no TPM device node, so only
/// irlumed's answer can find one, as on a host that reaches its TPM through
/// `IRLUME_TCTI` alone.
#[derive(Clone, Copy, Debug)]
enum FakeTpm {
    /// irlumed read the TPM's identity.
    Read,
    /// irlumed has a TPM configured and could not read it.
    Unreadable,
    /// `TpmReadiness` is refused; `RecoveryStatus` says a TPM is configured.
    Unverified,
    /// `TpmReadiness` is refused; `RecoveryStatus` says there is none.
    Absent,
    /// irlumed refuses both requests, `RecoveryStatus` as irlumed does an
    /// account it will not report on: `not authorized to query '<user>'`.
    Denied,
    /// No irlumed at all.
    NoDaemon,
}

const FAKE_TPM_CASES: [FakeTpm; 6] = [
    FakeTpm::Read,
    FakeTpm::Unreadable,
    FakeTpm::Unverified,
    FakeTpm::Absent,
    FakeTpm::Denied,
    FakeTpm::NoDaemon,
];

const SYNTHETIC_TPM_REASON: &str = "synthetic TPM transport failure";

/// The invoking account of these runs (`USER`), a marker no report may
/// carry. irlumed's refusal names it.
const SYNTHETIC_ACCOUNT: &str = "synthetic-1460-account";

/// Serve `tpm` on the sandbox socket, logging the requests; `Health`
/// answers too, so `deps` counts the models and runtime as loaded.
fn serve_tpm(sb: &Sandbox, tpm: FakeTpm) -> std::sync::Arc<std::sync::Mutex<Vec<Request>>> {
    use irlume_common::tpm_readiness::TpmIdentity;
    let readiness = |identity: Result<TpmIdentity, String>| Response::TpmReadiness {
        identity,
        pcr_bank: Err("not read".into()),
        storage_key: Err("not read".into()),
        lockout: Err("not read".into()),
        da_exempt_key: Err("not read".into()),
        storage_keys: Err("not read".into()),
    };
    let status = |tpm_present| Response::RecoveryStatus {
        encrypted: false,
        recovery_set: false,
        tpm_present,
        key_present: true,
    };
    serve(&sock(sb), move |request| match (tpm, request) {
        (FakeTpm::NoDaemon, _) => unreachable!("no irlumed is served"),
        (_, Request::Health) => Response::Health {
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
            debug_logging_active: None,
        },
        (FakeTpm::Read, Request::TpmReadiness) => readiness(Ok(TpmIdentity {
            manufacturer: "SW".into(),
            vendor: String::new(),
            firmware: (1, 0),
        })),
        (FakeTpm::Unreadable, Request::TpmReadiness) => readiness(Err(SYNTHETIC_TPM_REASON.into())),
        (_, Request::TpmReadiness) => {
            Response::Error("TPM readiness requires root (peer uid 1000)".into())
        }
        (FakeTpm::Unverified, Request::RecoveryStatus { .. }) => status(true),
        (FakeTpm::Absent, Request::RecoveryStatus { .. }) => status(false),
        (FakeTpm::Denied, Request::RecoveryStatus { user }) => {
            Response::Error(format!("not authorized to query '{user}'"))
        }
        _ => Response::Error("bad request".into()),
    })
}

/// Run `args` with no TPM device node, against `tpm`. Returns the exit
/// code, stdout and the TPM requests the CLI sent.
fn run_without_tpm_node(tag: &str, tpm: FakeTpm, args: &[&str]) -> (i32, String, Vec<Request>) {
    let sb = Sandbox::new(&format!("{tag}-{tpm:?}"));
    let log = match tpm {
        FakeTpm::NoDaemon => None,
        _ => Some(serve_tpm(&sb, tpm)),
    };
    let (code, out, _) = run(sb
        .isolated_root_cmd(args, &[])
        .env("USER", SYNTHETIC_ACCOUNT)
        .env_remove("SUDO_USER")
        .env_remove("IRLUME_TCTI"));
    let sent = log
        .map(|log| {
            log.lock()
                .unwrap()
                .iter()
                .filter(|r| matches!(r, Request::TpmReadiness | Request::RecoveryStatus { .. }))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    (code, out, sent)
}

/// The TPM requests a run with no device node sends first: `TpmReadiness`
/// once, then, without a read or a "no TPM", `RecoveryStatus` for the
/// invoking account (`diag` included, whatever its `--user`). `diag` asks `RecoveryStatus` again later for its
/// templates row, so only the leading requests are compared.
fn assert_tpm_requests(tpm: FakeTpm, sent: &[Request]) {
    let status = Request::RecoveryStatus {
        user: SYNTHETIC_ACCOUNT.into(),
    };
    let expected = match tpm {
        FakeTpm::NoDaemon => vec![],
        FakeTpm::Read | FakeTpm::Unreadable => vec![Request::TpmReadiness],
        _ => vec![Request::TpmReadiness, status],
    };
    let leading = &sent[..expected.len().min(sent.len())];
    assert_eq!(
        serde_json::to_value(leading).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "{tpm:?}: {sent:?}"
    );
    let readiness = sent
        .iter()
        .filter(|r| matches!(r, Request::TpmReadiness))
        .count();
    assert_eq!(readiness, expected.len().min(1), "{tpm:?}: {sent:?}");
}

/// #1460: with no TPM device node, `irlume diag`'s TPM line is irlumed's
/// answer, as the doctor's `tpm` check reads it, and no answer is unknown,
/// not none. The TPM is a host fact: irlumed is asked about the invoking
/// account, not `--user`.
#[test]
fn diag_tpm_line_follows_irlumed_without_a_device_node() {
    for tpm in FAKE_TPM_CASES {
        let (code, out, sent) =
            run_without_tpm_node("tpm-diag", tpm, &["diag", "--user", "tester"]);
        assert_eq!(code, 0, "{tpm:?}: {out}");
        let line = out
            .lines()
            .find(|line| line.starts_with("  TPM           : "))
            .unwrap_or_else(|| panic!("{tpm:?}: no TPM line: {out}"));
        let expected = match tpm {
            FakeTpm::Read => "read by irlumed, with no device node here (irlumed reaches it \
                              another way, an IRLUME_TCTI transport for example) \u{2705}"
                .to_owned(),
            FakeTpm::Unreadable => format!(
                "no device node here, and irlumed could not read its TPM \
                 ({SYNTHETIC_TPM_REASON}) \u{2717}"
            ),
            FakeTpm::Unverified => "irlumed has a TPM configured (an IRLUME_TCTI transport, for \
                                    example), with no device node here; not verified here \
                                    \u{26a0} (run `sudo irlume diag`)"
                .to_owned(),
            FakeTpm::Absent => {
                "none \u{2717} (no device node, and irlumed has no TPM configured)".to_owned()
            }
            FakeTpm::Denied => format!(
                "unknown: no device node here, and irlumed gave no TPM answer \
                 (irlumed: not authorized to query '{SYNTHETIC_ACCOUNT}')"
            ),
            FakeTpm::NoDaemon => "unknown: no device node here, and irlumed gave no TPM answer \
                                  (irlumed is not running)"
                .to_owned(),
        };
        assert_eq!(line, format!("  TPM           : {expected}"), "{tpm:?}");
        assert_tpm_requests(tpm, &sent);
    }
}

/// #1460: with no TPM device node, `irlume deps`' TPM row is irlumed's
/// TPM. Only irlumed's own "none" or a TPM it could not read is missing
/// for irlumed's reason; without an answer the row keeps the local probe's
/// "missing" and says so.
#[test]
fn deps_tpm_row_follows_irlumed_without_a_device_node() {
    for tpm in FAKE_TPM_CASES {
        let (code, out, sent) = run_without_tpm_node("tpm-deps", tpm, &["deps"]);
        // The sandbox's /dev has no camera node either, so deps fails on
        // that row whatever the TPM row says.
        assert_eq!(code, 1, "{tpm:?}: {out}");
        let row = out
            .lines()
            .find(|line| line.starts_with("  TPM           : "))
            .unwrap_or_else(|| panic!("{tpm:?}: no TPM row: {out}"));
        let expected = match tpm {
            FakeTpm::Read => "\u{2705}".to_owned(),
            FakeTpm::Unreadable => format!(
                "\u{2717} irlumed could not read its TPM ({SYNTHETIC_TPM_REASON}); sealing unavailable"
            ),
            FakeTpm::Unverified => "\u{26a0} irlumed has a TPM configured (an IRLUME_TCTI \
                                    transport, for example), with no device node here; not \
                                    verified here (root can)"
                .to_owned(),
            FakeTpm::Absent => {
                "\u{2717} no /dev/tpmrm0, and irlumed has no TPM configured (sealing unavailable)"
                    .to_owned()
            }
            FakeTpm::Denied => format!(
                "\u{2717} no /dev/tpmrm0 on this host, and irlumed gave no TPM answer (irlumed: \
                 not authorized to query '{SYNTHETIC_ACCOUNT}'); a TPM irlumed reaches another \
                 way (an IRLUME_TCTI transport, for example) is not ruled out"
            ),
            FakeTpm::NoDaemon => "\u{2717} no /dev/tpmrm0 on this host, and irlumed gave no TPM \
                                  answer (irlumed is not running); a TPM irlumed reaches another \
                                  way (an IRLUME_TCTI transport, for example) is not ruled out"
                .to_owned(),
        };
        assert_eq!(row, format!("  TPM           : {expected}"), "{tpm:?}");
        assert_tpm_requests(tpm, &sent);
    }
}

/// #1460: with no TPM device node, the support report's `tpm_present` is
/// irlumed's TPM: no answer is `unknown`, not `fail`. Neither the account
/// asked about (which irlumed's refusal names) nor irlumed's reason enters
/// the report.
#[test]
fn support_report_tpm_present_follows_irlumed_without_a_device_node() {
    for tpm in FAKE_TPM_CASES {
        let (code, out, sent) =
            run_without_tpm_node("tpm-report", tpm, &["support-report", "--json"]);
        assert_eq!(code, 0, "{tpm:?}: {out}");
        let document: serde_json::Value = serde_json::from_str(&out).unwrap();
        let state = document["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "tpm_present")
            .unwrap_or_else(|| panic!("{tpm:?}: no tpm_present: {out}"))["state"]
            .clone();
        let expected = match tpm {
            FakeTpm::Read => "pass",
            FakeTpm::Unreadable | FakeTpm::Absent => "fail",
            FakeTpm::Unverified | FakeTpm::Denied | FakeTpm::NoDaemon => "unknown",
        };
        assert_eq!(state, expected, "{tpm:?}");
        assert_tpm_requests(tpm, &sent);
        // irlumed's refusal names the account; the report carries neither.
        assert!(!out.contains(SYNTHETIC_ACCOUNT), "{tpm:?}: {out}");
        assert!(!out.contains(SYNTHETIC_TPM_REASON), "{tpm:?}: {out}");
    }
}

// ------------------------------------------------------------------------ logs

#[test]
fn logs_assembles_the_journalctl_argv() {
    let sb = Sandbox::new("logsargv");
    let log_file = sb.path("argv.log");
    // The fake journalctl records its argv and emits structured JSON records
    // covering source-only irlume warnings (A), Plasma 6 pam_kwallet6,
    // oo7-daemon.service, irlume-fprintd, unrelated substring noise (E/F),
    // and >10 unrelated tail entries after a matching auth record during `-f`.
    sb.fake_tool(
        "journalctl",
        &format!(
            r#"printf '%s\n' "$@" > '{}'
mode="normal"
for a in "$@"; do
  if [ "$a" = "-r" ]; then mode="reverse"; fi
  if [ "$a" = "-f" ]; then mode="follow"; fi
done
if [ "$mode" = "reverse" ]; then
  i=15
  while [ $i -ge 1 ]; do
    printf '{{"__CURSOR":"s=1;i=%d","__REALTIME_TIMESTAMP":"170000001%02d000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"qa-unrelated","_PID":"11","PRIORITY":"6","MESSAGE":"unrelated noise %d"}}\n' "$i" "$i" "$i"
    i=$((i - 1))
  done
  printf '%s\n' '{{"__CURSOR":"s=1;i=0","__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-reconcile","_PID":"10","PRIORITY":"4","MESSAGE":"T5A maintenance reminder"}}'
elif [ "$mode" = "follow" ]; then
  printf '%s\n' '{{"__CURSOR":"s=1;i=16","__REALTIME_TIMESTAMP":"1700000020000000","_HOSTNAME":"box","UNIT":"irlumed.service","SYSLOG_IDENTIFIER":"irlumed","_PID":"12","PRIORITY":"6","MESSAGE":"live follow event"}}'
else
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-reconcile","_PID":"10","PRIORITY":"4","MESSAGE":"T5A maintenance reminder"}}'
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000000100000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"pam_kwallet6","_PID":"12","PRIORITY":"6","MESSAGE":"Plasma 6 kwallet unlocked"}}'
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000000200000","_HOSTNAME":"box","_SYSTEMD_UNIT":"oo7-daemon.service","SYSLOG_IDENTIFIER":"systemd","_PID":"13","PRIORITY":"6","MESSAGE":"Started Secret Service"}}'
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000000300000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-fprintd","_PID":"14","PRIORITY":"6","MESSAGE":"fingerprint verified"}}'
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000000400000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-qa","_PID":"15","PRIORITY":"4","MESSAGE":"synthetic harness noise"}}'
  printf '%s\n' '{{"__REALTIME_TIMESTAMP":"1700000001000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"qa-unrelated","_PID":"11","PRIORITY":"4","MESSAGE":"T5F irlumedemo"}}'
fi"#,
            log_file.display()
        ),
    );
    const FIELDS: &str = "--output-fields=__REALTIME_TIMESTAMP,_HOSTNAME,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT,_PID,PRIORITY,MESSAGE";

    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["logs"]));
    assert_eq!(code, 0);
    let recorded = std::fs::read_to_string(&log_file).unwrap();
    let args: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        args,
        ["--no-pager", "--all", "--output=json", FIELDS, "-b"],
        "default view = structured JSON with --all for this boot (never -g)"
    );
    assert!(
        out.contains("T5A maintenance reminder")
            && out.contains("Plasma 6 kwallet unlocked")
            && out.contains("Started Secret Service")
            && out.contains("fingerprint verified")
            && !out.contains("synthetic harness noise")
            && !out.contains("T5F irlumedemo"),
        "CLI logs must keep source-only/Plasma 6/oo7/fprintd records and exclude irlume-qa/irlumedemo: {out}"
    );

    for follow in ["-f", "--follow"] {
        let (code, out, _) = run(&mut sb.cmd_with_fakes(&["logs", follow]));
        assert_eq!(code, 0);
        let recorded = std::fs::read_to_string(&log_file).unwrap();
        let args: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            args,
            [
                "--no-pager",
                "--all",
                "--output=json",
                FIELDS,
                "--after-cursor=s=1;i=15",
                "-f"
            ],
            "{follow} live handoff must preserve --all and --after-cursor"
        );
        assert!(
            out.contains("T5A maintenance reminder")
                && out.contains("live follow event")
                && !out.contains("unrelated noise"),
            "{follow} must display matching initial history past >10 unrelated lines plus live events: {out}"
        );
    }

    let (code, _, _) = run(&mut sb.cmd_with_fakes(&["logs", "--since", "10 min ago"]));
    assert_eq!(code, 0);
    let recorded = std::fs::read_to_string(&log_file).unwrap();
    let args: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        args,
        [
            "--no-pager",
            "--all",
            "--output=json",
            FIELDS,
            "--since",
            "10 min ago"
        ],
        "--since must forward its value with --all and drop the -b default"
    );
}

#[test]
fn logs_option_errors_never_run_journalctl() {
    let sb = Sandbox::new("logserr");
    sb.fake_tool("journalctl", r#"printf 'JOURNALCTL RAN\n'"#);

    let (code, out, err) = run(&mut sb.cmd_with_fakes(&["logs", "--since"]));
    // A bad option is a usage error (2), not a runtime failure (1).
    assert_eq!(code, 2);
    assert!(err.contains("--since needs a value"), "{err}");
    assert!(
        !out.contains("JOURNALCTL RAN"),
        "must not have run journalctl"
    );

    let (code, out, err) = run(&mut sb.cmd_with_fakes(&["logs", "--bogus"]));
    assert_eq!(code, 2);
    assert!(err.contains("unknown option '--bogus'"), "{err}");
    assert!(
        !out.contains("JOURNALCTL RAN"),
        "must not have run journalctl"
    );
}

#[test]
fn logs_propagates_a_journalctl_failure() {
    let sb = Sandbox::new("logsfail");
    sb.fake_tool("journalctl", "exit 3");
    let (code, _, _) = run(&mut sb.cmd_with_fakes(&["logs"]));
    assert_eq!(code, 1);
}

#[test]
fn logs_since_failure_hint_is_conditional_for_unrelated_journalctl_exit() {
    let sb = Sandbox::new("logssincefail");
    sb.fake_tool("journalctl", "echo 'journal unavailable' >&2; exit 3");
    let (code, _, err) = run(&mut sb.cmd_with_fakes(&["logs", "--since", "5m"]));
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("journal unavailable"),
        "child diagnostic must be preserved: {err}"
    );
    assert!(
        err.contains("'5 min ago'") && err.contains("irlume logs --since"),
        "hint must name the normalized window and retry command: {err}"
    );
    assert!(
        err.contains("if "),
        "hint must be phrased conditionally when cause is unknown: {err}"
    );
    assert!(
        !err.contains("journalctl rejected"),
        "must not assert timestamp rejection for unrelated failures: {err}"
    );
}

#[test]
fn logs_debug_status_and_root_guards() {
    let sb = Sandbox::new("logsdebug");
    let (code, out, _) = run(&mut sb.cmd(&["logs", "debug"]));
    assert_eq!(code, 0);
    assert!(out.contains("daemon diagnostic tracing"), "{out}");

    if !is_root() {
        for action in ["on", "off"] {
            let (code, _, err) = run(&mut sb.cmd(&["logs", "debug", action]));
            assert_eq!(code, 1, "debug {action} must need root");
            assert!(err.contains("needs root"), "{err}");
        }
    }

    // 2, the usage-error code the rest of the CLI uses and that this command's
    // own option handler already returned for a bad option. It answered 1 here,
    // which tells a wrapper the command ran and failed rather than that it was
    // never a valid invocation.
    let (code, _, err) = run(&mut sb.cmd(&["logs", "debug", "bogus"]));
    assert_eq!(code, 2);
    assert!(err.contains("unknown: 'debug bogus'"), "{err}");
}

// ---------------------------------------------------------------------- models

#[test]
fn models_command_answers_the_removal_notice() {
    // The third-party/BYOM lane is removed (ADR-0015): every invocation gets
    // the same clear refusal, never silence and never a stale catalog.
    let sb = Sandbox::new("modelslist");
    for argv in [
        &["models"][..],
        &["models", "list"][..],
        &["models", "enable", "flir"][..],
    ] {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "`{argv:?}` must refuse: {err}");
        assert!(
            err.contains("third-party model support was removed"),
            "{err}"
        );
    }
}

// ----------------------------------------------------------- uninstall/selinux

#[test]
fn uninstall_requires_root() {
    if is_root() {
        return; // the guard under test only exists for unprivileged callers
    }
    let sb = Sandbox::new("uninstall");
    let (code, _, err) = run(&mut sb.cmd(&["uninstall"]));
    assert_eq!(code, 1);
    assert!(err.contains("needs root: sudo irlume uninstall"), "{err}");
}

#[test]
fn selinux_status_classifies_module_state_from_probe_output() {
    let sb = Sandbox::new("selinux");
    // Loaded: semodule lists the module and the socket carries our label.
    sb.fake_tool("semodule", r#"printf 'irlume\nother\n'"#);
    sb.fake_tool(
        "ls",
        r#"printf 'system_u:object_r:irlume_runtime_t:s0 /run/irlume.sock\n'"#,
    );
    support::assert_system_command_isolation(&sb.root, &["semodule", "ls"]);
    let (code, out, _) =
        run(&mut sb.isolated_root_cmd(&["selinux", "status"], &["semodule", "ls"]));
    assert_eq!(code, 0);
    assert!(out.contains("module 'irlume': loaded"), "{out}");

    // Listed modules but ours absent, and no socket label: not loaded.
    sb.fake_tool("semodule", r#"printf 'somethingelse\n'"#);
    sb.fake_tool("ls", "exit 2");
    let (code, out, _) =
        run(&mut sb.isolated_root_cmd(&["selinux", "status"], &["semodule", "ls"]));
    assert_eq!(code, 0);
    assert!(out.contains("not loaded"), "{out}");

    // semodule prints nothing (non-root): state is unknown, not "not loaded".
    sb.fake_tool("semodule", "exit 1");
    let (code, out, _) =
        run(&mut sb.isolated_root_cmd(&["selinux", "status"], &["semodule", "ls"]));
    assert_eq!(code, 0);
    assert!(out.contains("unknown"), "{out}");

    let (code, _, err) = run(&mut sb.cmd(&["selinux", "bogus"]));
    // A bad subcommand is a usage error (2), not a runtime failure (1).
    assert_eq!(code, 2);
    assert!(err.contains("unknown subcommand 'bogus'"), "{err}");
}

// ----------------------------------------------------------------------- login

/// `--with-sudo` and `--with-polkit` are requests. On a machine that ships
/// neither service (both PAM directories empty) the preview names each flag
/// it cannot honour and exits 1; without the flags the same preview exits 0.
/// A preview writes nothing, so it needs neither the PAM lock nor any tool.
#[test]
fn login_enable_fails_when_a_requested_service_is_missing() {
    let mut sb = Sandbox::new("login-unmet-scope");
    sb.hidden = vec!["/etc/pam.d", "/usr/lib/pam.d"];
    let enable = |flags: &[&str]| {
        let mut args = vec!["login", "enable"];
        args.extend_from_slice(flags);
        run(&mut sb.isolated_root_cmd(&args, &[]))
    };

    let (code, out, err) = enable(&[]);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("DRY RUN"), "{out}");
    assert!(!err.contains("not wired"), "{err}");

    for (flag, service) in [("--with-sudo", "sudo"), ("--with-polkit", "polkit-1")] {
        let (code, out, err) = enable(&[flag]);
        assert_eq!(code, 1, "{flag}: stdout: {out}\nstderr: {err}");
        assert!(
            out.contains(&format!("/etc/pam.d/{service}: not installed (skipped)")),
            "{flag}: {out}"
        );
        assert!(
            err.contains(&format!(
                "[login] {flag}: not wired (this machine has no {service} PAM service)"
            )),
            "{flag}: {err}"
        );
    }

    let (code, _, err) = enable(&["--with-sudo", "--with-polkit"]);
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("--with-sudo: not wired") && err.contains("--with-polkit: not wired"),
        "{err}"
    );
}

// ----------------------------------------------------------------- fingerprint

#[test]
fn fingerprint_status_and_usage() {
    let sb = Sandbox::new("fingerprint");
    let (code, _, err) = run(&mut sb.cmd(&["fingerprint", "bogus"]));
    assert_eq!(code, 2);
    assert!(
        err.contains(
            "usage: irlume fingerprint [--user U] <status|add|verify|reset|enable|disable>"
        ),
        "{err}"
    );

    let (code, out, _) = run(&mut sb.cmd(&["fingerprint", "status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("fprintd tooling"), "{out}");
    assert!(out.contains("active method"), "{out}");

    // Without a reader (or without fprintd at all), verify and reset both fail
    // cleanly instead of hanging or deleting anything. reset additionally
    // refuses non-interactive use without --yes, so a script can never wipe
    // prints by accident; with no reader present every path still exits 1.
    let (code, _, err) = run(&mut sb.cmd(&["fingerprint", "verify", "--user", "tester"]));
    assert_eq!(code, 1, "{err}");
    let (code, _, err) = run(&mut sb.cmd(&["fingerprint", "reset", "--user", "tester"]));
    assert_eq!(code, 1, "{err}");

    if !is_root() {
        let (code, _, err) = run(&mut sb.cmd(&["fingerprint", "disable"]));
        assert_eq!(code, 1);
        assert!(
            err.contains("run with: sudo irlume fingerprint disable"),
            "{err}"
        );
    }
}

// ---------------------------------------------------------------------- update

#[test]
fn update_uses_fake_probes_and_reports_per_scenario() {
    let sb = Sandbox::new("update");
    // No package manager owns irlume: origin resolves to source on any distro.
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sb.fake_tool(tool, "exit 1");
    }

    // Scenario 1: a newer release is out.
    sb.fake_tool(
        "curl",
        r#"printf '%s' '{"tag_name": "v99.99.99", "assets": [{"name": "irlume_99.99.99_amd64.deb"}]}'"#,
    );
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
    assert_eq!(code, 0);
    assert!(
        out.contains(&format!(
            "[update] installed: {}",
            env!("CARGO_PKG_VERSION")
        )),
        "source installs fall back to the binary's own version: {out}"
    );
    assert!(
        out.contains("install method: source / dev install"),
        "{out}"
    );
    assert!(out.contains("available: v99.99.99"), "{out}");
    assert!(
        out.contains("Source install. Update the checkout at the tag:"),
        "{out}"
    );
    assert!(
        out.contains(
            "cargo build --release --package irlume-vision --example tflite_runtime_probe"
        ),
        "source update instructions must build tflite_runtime_probe: {out}"
    );
    assert!(out.contains("git checkout v99.99.99"), "{out}");
    assert!(out.contains("Release notes:"), "{out}");

    // Scenario 2: already up to date.
    sb.fake_tool("curl", r#"printf '%s' '{"tag_name": "v0.0.1"}'"#);
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("up to date (latest release is v0.0.1)"),
        "{out}"
    );

    // Scenario 3: offline; degrade without updating anything.
    sb.fake_tool("curl", "exit 7");
    let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
    assert_eq!(code, 0);
    assert!(out.contains("couldn't reach the release feed"), "{out}");
}

// ------------------------------------------------------------------- padreport

const PAD_FIXTURE: &str = r#"{"species":"print_matte","kind":"attack","path":"full","verdict":"Spoof","caught":["ir_reflectance"]}
{"species":"print_matte","kind":"attack","path":"full","verdict":"Spoof","caught":["ir_reflectance"]}
{"species":"print_matte","kind":"attack","path":"full","verdict":"Live","caught":[]}
{"species":"phone_replay","kind":"attack","path":"ir-only","verdict":"Uncertain","caught":[]}
{"species":"bonafide","kind":"bonafide","path":"full","verdict":"Live","caught":[]}
{"species":"bonafide","kind":"bonafide","path":"full","verdict":"Live","caught":[]}
{"species":"bonafide","kind":"bonafide","path":"full","verdict":"Live","caught":[]}
{"species":"bonafide","kind":"bonafide","path":"full","verdict":"Spoof","caught":[]}
this line is not json
{"species":"x","kind":"weird","verdict":"Live"}
"#;

#[test]
fn padreport_aggregates_a_fixture_into_iso_metrics() {
    let sb = Sandbox::new("padreport");
    let jsonl = sb.path("work/pad.jsonl");
    std::fs::write(&jsonl, PAD_FIXTURE).unwrap();
    let md = sb.path("work/pad.md");

    let (code, out, err) = run(sb
        .cmd(&[
            "padreport",
            "--in",
            jsonl.to_str().unwrap(),
            "--md",
            md.to_str().unwrap(),
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 0, "stderr: {err}");

    // Malformed lines are skipped loudly, not silently.
    assert!(err.contains("skipping malformed line 9"), "{err}");
    assert!(err.contains("skipping line 10"), "{err}");

    // 4 attacks / 4 bona fide, both gate paths seen.
    assert!(out.contains("attack presentations: 4"), "{out}");
    assert!(out.contains("bona-fide: 4"), "{out}");
    assert!(out.contains("full, ir-only"), "{out}");

    // print_matte: 1 accepted of 3 -> APCER 33.3%, caught twice by reflectance.
    assert!(out.contains("print_matte"), "{out}");
    assert!(out.contains("33.3%"), "{out}");
    assert!(out.contains("ir_reflectance:2"), "{out}");
    // phone_replay: the Uncertain outcome is non-response, not acceptance.
    assert!(out.contains("100.0%"), "phone_replay non-response: {out}");
    // Headlines: worst APCER, BPCER 1/4, ACER (33.3 + 25.0)/2.
    assert!(out.contains("WORST-CASE APCER: print_matte"), "{out}");
    assert!(out.contains("25.0%"), "BPCER: {out}");
    assert!(out.contains("(n=4)"), "{out}");
    assert!(out.contains("29.2%"), "ACER: {out}");

    // The markdown twin carries the same numbers plus the honesty note.
    let md_text = std::fs::read_to_string(&md).unwrap();
    assert!(md_text.contains("| print_matte | 3 | 33.3% |"), "{md_text}");
    assert!(md_text.contains("**Worst-case APCER:**"), "{md_text}");
    assert!(md_text.contains("**BPCER:** 25.0%"), "{md_text}");
    assert!(md_text.contains("**ACER:** 29.2%"), "{md_text}");
    assert!(md_text.contains("not a lab-accredited"), "{md_text}");
    assert!(out.contains("wrote markdown report"), "{out}");
}

fn assert_padreport_preserves_corpus(
    tag: &str,
    destination: impl FnOnce(&std::path::Path) -> PathBuf,
) {
    let sb = Sandbox::new(tag);
    let input = sb.path("work/pad.jsonl");
    std::fs::write(&input, PAD_FIXTURE).unwrap();
    let output = destination(&input);
    let (code, out, err) = run(sb
        .cmd(&[
            "padreport",
            "--in",
            input.to_str().unwrap(),
            "--md",
            output.to_str().unwrap(),
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(std::fs::read(&input).unwrap(), PAD_FIXTURE.as_bytes());
    assert_eq!(code, 1, "stdout: {out}\nstderr: {err}");
    assert!(err.contains("refusing to overwrite input corpus"), "{err}");
    assert!(!out.contains("wrote markdown report"), "{out}");
}

#[test]
fn padreport_preserves_input_when_markdown_uses_the_same_path() {
    assert_padreport_preserves_corpus("pad-same-path", |input| input.to_owned());
}

#[test]
fn padreport_preserves_input_when_markdown_is_a_symlink() {
    assert_padreport_preserves_corpus("pad-symlink-output", |input| {
        let alias = input.with_extension("md");
        std::os::unix::fs::symlink(input, &alias).unwrap();
        alias
    });
}

#[test]
fn padreport_preserves_input_when_markdown_is_a_hard_link() {
    assert_padreport_preserves_corpus("pad-hardlink-output", |input| {
        let alias = input.with_extension("md");
        std::fs::hard_link(input, &alias).unwrap();
        alias
    });
}

#[test]
fn padreport_replaces_a_distinct_existing_markdown_report() {
    let sb = Sandbox::new("pad-replace-report");
    let input = sb.path("work/pad.jsonl");
    let output = sb.path("work/pad.md");
    std::fs::write(&input, PAD_FIXTURE).unwrap();
    let old_report = "stale report data\n".repeat(1000);
    std::fs::write(&output, &old_report).unwrap();
    let (code, out, err) = run(sb
        .cmd(&[
            "padreport",
            "--in",
            input.to_str().unwrap(),
            "--md",
            output.to_str().unwrap(),
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("wrote markdown report"), "{out}");
    assert_eq!(std::fs::read(&input).unwrap(), PAD_FIXTURE.as_bytes());
    let report = std::fs::read_to_string(output).unwrap();
    assert!(report.starts_with("## IR liveness PAD self-test results"));
    assert!(!report.contains("stale report data"));
    assert!(report.len() < old_report.len());
}

#[test]
fn padreport_keeps_null_and_pipe_outputs_working() {
    let sb = Sandbox::new("pad-stream-report");
    let input = sb.path("work/pad.jsonl");
    std::fs::write(&input, PAD_FIXTURE).unwrap();
    for output in ["/dev/null", "/dev/stdout"] {
        let (code, out, err) = run(sb
            .cmd(&["padreport", "--in", input.to_str().unwrap(), "--md", output])
            .env("IRLUME_DEV", "1"));
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        assert!(out.contains("wrote markdown report"), "{out}\n{err}");
        assert!(!err.contains("cannot write"), "{err}");
        assert_eq!(std::fs::read(&input).unwrap(), PAD_FIXTURE.as_bytes());
        if output == "/dev/stdout" {
            assert!(
                out.contains("## IR liveness PAD self-test results"),
                "{out}"
            );
        }
    }
}

#[test]
fn padreport_with_attacks_only_flags_the_missing_bonafide_baseline() {
    let sb = Sandbox::new("padnobf");
    let jsonl = sb.path("work/attacks.jsonl");
    std::fs::write(
        &jsonl,
        r#"{"species":"cutout","kind":"attack","path":"full","verdict":"Spoof","caught":["center_edge"]}
"#,
    )
    .unwrap();
    let md = sb.path("work/attacks.md");
    let (code, out, err) = run(sb
        .cmd(&[
            "padreport",
            "--in",
            jsonl.to_str().unwrap(),
            "--md",
            md.to_str().unwrap(),
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("no bona-fide presentations captured"), "{out}");
    assert!(out.contains("n/a"), "BPCER with den=0 renders n/a: {out}");
    assert!(out.contains("WORST-CASE APCER: cutout"), "{out}");
    assert!(out.contains("ACER: n/a"), "{out}");
    let markdown = std::fs::read_to_string(md).unwrap();
    assert!(!markdown.contains("**ACER:**"), "{markdown}");
}

#[test]
fn padreport_markdown_keeps_bonafide_nonresponse_rate_and_denominator() {
    for (tag, outcomes, expected) in [
        (
            "pad-nonresponse-all",
            &["Uncertain", "Uncertain"][..],
            "100.0% (n=2)",
        ),
        (
            "pad-nonresponse-mixed",
            &["Live", "Spoof", "Uncertain", "Uncertain"][..],
            "50.0% (n=4)",
        ),
        ("pad-nonresponse-absent", &[][..], "n/a (n=0)"),
    ] {
        let sb = Sandbox::new(tag);
        let input = sb.path("work/pad.jsonl");
        let output = sb.path("work/pad.md");
        let mut records = vec![serde_json::json!({
            "species": "synthetic", "kind": "attack", "verdict": "Spoof"
        })];
        records.extend(outcomes.iter().map(|verdict| {
            serde_json::json!({"species": "baseline", "kind": "bonafide", "verdict": verdict})
        }));
        let jsonl = records.iter().map(|r| format!("{r}\n")).collect::<String>();
        std::fs::write(&input, &jsonl).unwrap();
        let (code, out, err) = run(sb
            .cmd(&[
                "padreport",
                "--in",
                input.to_str().unwrap(),
                "--md",
                output.to_str().unwrap(),
            ])
            .env("IRLUME_DEV", "1"));
        assert_eq!(code, 0, "{out}\n{err}");
        assert_eq!(std::fs::read_to_string(input).unwrap(), jsonl);
        let markdown = std::fs::read_to_string(output).unwrap();
        assert!(
            markdown.contains(&format!("- **Bona-fide non-response:** {expected}")),
            "{markdown}"
        );
    }
}

fn assert_padreport_export_fails(tag: &str, destination: impl FnOnce(&std::path::Path) -> PathBuf) {
    let sb = Sandbox::new(tag);
    let input = sb.path("work/pad.jsonl");
    std::fs::write(&input, PAD_FIXTURE).unwrap();
    let output = destination(&input);
    let (code, out, err) = run(sb
        .cmd(&[
            "padreport",
            "--in",
            input.to_str().unwrap(),
            "--md",
            output.to_str().unwrap(),
        ])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("padreport: cannot write"), "{err}");
    assert!(!out.contains("wrote markdown report"), "{out}");
    assert!(out.contains("WORST-CASE APCER:"), "{out}");
    assert_eq!(std::fs::read_to_string(input).unwrap(), PAD_FIXTURE);
}

#[test]
fn padreport_fails_when_markdown_destination_is_a_directory() {
    assert_padreport_export_fails("pad-export-directory", |input| {
        let directory = input.with_extension("directory");
        std::fs::create_dir(&directory).unwrap();
        directory
    });
}

#[test]
fn padreport_fails_when_markdown_parent_is_missing() {
    assert_padreport_export_fails("pad-export-parent", |input| {
        let output = input.parent().unwrap().join("absent/report.md");
        assert!(!output.parent().unwrap().exists());
        output
    });
}

#[test]
fn padreport_fails_when_markdown_write_is_full() {
    assert_padreport_export_fails("pad-export-full", |_| {
        let output = PathBuf::from("/dev/full");
        assert!(output.exists());
        output
    });
}

#[test]
fn padreport_input_errors() {
    let sb = Sandbox::new("paderr");
    let (code, _, err) = run(sb
        .cmd(&["padreport", "--in", "/nonexistent/pad.jsonl"])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1);
    assert!(err.contains("cannot read"), "{err}");

    let empty = sb.path("work/empty.jsonl");
    std::fs::write(&empty, "").unwrap();
    let (code, _, err) = run(sb
        .cmd(&["padreport", "--in", empty.to_str().unwrap()])
        .env("IRLUME_DEV", "1"));
    assert_eq!(code, 1);
    assert!(err.contains("no usable records"), "{err}");
}

// ------------------------------------------------------------- fake daemon

use irlume_common::{ProfileSummary, Request, Response};

/// Serve canned responses on the sandbox socket (same line-JSON protocol as
/// `irlumed`: one request per connection). Returns a log of every parsed
/// request so tests can assert exactly what the CLI sent. The accept thread
/// is detached; it ends with the test process, and the socket file lives in
/// the sandbox, which is deleted on drop.
fn serve(
    sock: &std::path::Path,
    respond: impl Fn(&Request) -> Response + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<Request>>> {
    use std::io::{BufRead, BufReader};
    let _ = std::fs::remove_file(sock);
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let thread_log = log.clone();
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
            thread_log.lock().unwrap().push(req);
            let _ = (&stream).write_all(reply.as_bytes());
        }
    });
    log
}

/// The socket path a Sandbox's commands connect to.
fn sock(sb: &Sandbox) -> PathBuf {
    sb.path("no-daemon.sock")
}

const SERVED_RGB_DESCRIPTOR: &str = "1212121212121212";
const SERVED_IR_DESCRIPTOR: &str = "abababababababab";
const SERVED_QUALIFICATION: &str = "3434343434343434";
const SERVED_RUNTIME: &str = "5656565656565656";

/// The support snapshot the fake daemon serves: an RGB and an IR camera row
/// sharing one qualification token, as irlumed publishes a pair, and a
/// capture section with that token and a runtime context.
fn served_support_snapshot() -> serde_json::Value {
    let stream = |height: u32, fourcc: &str| {
        serde_json::json!({
            "width": 640,
            "height": height,
            "fourcc": fourcc,
            "interval": { "numerator": 1, "denominator": 30 },
        })
    };
    let camera = |role: &str, interface: u8, descriptor: &str, stream: serde_json::Value| {
        serde_json::json!({
            "vid": 0x046d,
            "pid": 0x085e,
            "role": role,
            "interface_number": interface,
            "driver": "uvcvideo",
            "backend": "uvc-v4l2",
            "speed_millimbps": 5_000_000,
            "controller": "0000:00:14.0",
            "usb_bus": 4,
            "usb_port_chain": [2],
            "lifecycle_generation": 3,
            "serial_present": true,
            "descriptor_token": descriptor,
            "qualification_token": SERVED_QUALIFICATION,
            "requested": stream.clone(),
            "accepted": stream,
        })
    };
    serde_json::json!({
        "support_schema": 1,
        "daemon_uptime_ms": 42_000,
        "retained_history_ms": 60_000,
        "capture": {
            "schedule": "sequential",
            "source": "stored_qualification",
            "runtime_context": SERVED_RUNTIME,
            "qualification_state": "measured_sequential",
            "qualification_context": SERVED_QUALIFICATION,
        },
        "cameras": [
            camera("rgb", 0, SERVED_RGB_DESCRIPTOR, stream(480, "YUYV")),
            camera("ir", 2, SERVED_IR_DESCRIPTOR, stream(400, "GREY")),
        ],
        "events": [],
        "unavailable": [],
    })
}

/// The descriptor values, the camera rows' qualification values and the
/// capture section's runtime and qualification values of a text report.
fn printed_report_tokens(text: &str) -> (Vec<String>, Vec<String>, String, String) {
    let mut descriptors = Vec::new();
    let mut qualifications = Vec::new();
    let mut contexts = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("    tokens: descriptor=") {
            let (descriptor, qualification) = rest.split_once(" qualification=").unwrap();
            descriptors.push(descriptor.to_owned());
            qualifications.push(qualification.to_owned());
        } else if let Some(rest) = line.trim_start().strip_prefix("contexts: runtime=") {
            let (runtime, rest) = rest.split_once(" qualification=").unwrap();
            let (qualification, _) = rest.split_once(" degradation=").unwrap();
            contexts.push((runtime.to_owned(), qualification.to_owned()));
        }
    }
    assert_eq!(contexts.len(), 1, "one contexts line: {text}");
    let (runtime, qualification) = contexts.remove(0);
    (descriptors, qualifications, runtime, qualification)
}

/// Each support report keys the daemon's context tokens for that report
/// alone (ADR-0008, amendment 2026-11-12). Within one report the camera
/// rows and the capture section carry one qualification value; two reports
/// carry different values, and none carries the daemon's. The descriptor
/// tokens are the daemon's.
///
/// Run as root of a user namespace, whose private `/dev` has no TPM node,
/// so each report asks irlumed its read-only TPM questions for
/// `tpm_present` (#1460) on every host, whatever TPM the host has. The
/// keying does not depend on the caller's privilege.
#[test]
fn support_report_keys_context_tokens_for_each_report() {
    const PACKAGE_TOOLS: [&str; 5] = ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"];
    const ACCOUNT: &str = "synthetic-1460-token-account";
    let sb = Sandbox::new("support-report-tokens");
    for tool in PACKAGE_TOOLS {
        sb.fake_tool(tool, "exit 1");
    }
    let report = |args: &[&str]| {
        run(sb
            .isolated_root_cmd(args, &PACKAGE_TOOLS)
            .env("USER", ACCOUNT)
            .env_remove("SUDO_USER")
            .env_remove("IRLUME_TCTI"))
    };
    let snapshot: irlume_common::diagnostics::SupportSnapshot =
        serde_json::from_value(served_support_snapshot()).unwrap();
    let log = serve(&sock(&sb), move |request| match request {
        Request::SupportSnapshot { .. } => Response::SupportSnapshot(Box::new(snapshot.clone())),
        _ => Response::Error("bad request".into()),
    });

    let mut seen = Vec::new();
    for _ in 0..2 {
        let (code, stdout, stderr) = report(&["support-report", "--json", "--contract", "1"]);
        assert_eq!(code, 0, "stderr: {stderr}");
        let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(document["ok"], true, "{stdout}");
        let daemon = &document["data"]["daemon"];
        let cameras = daemon["cameras"].as_array().expect("camera rows");
        assert_eq!(cameras.len(), 2, "{stdout}");
        assert_eq!(cameras[0]["descriptor_token"], SERVED_RGB_DESCRIPTOR);
        assert_eq!(cameras[1]["descriptor_token"], SERVED_IR_DESCRIPTOR);
        let qualification = daemon["capture"]["qualification_context"]
            .as_str()
            .expect("a qualification context")
            .to_owned();
        let runtime = daemon["capture"]["runtime_context"]
            .as_str()
            .expect("a runtime context")
            .to_owned();
        for camera in cameras {
            assert_eq!(camera["qualification_token"], qualification.as_str());
        }
        assert_eq!(qualification.len(), 16);
        assert_eq!(runtime.len(), 16);
        for served in [SERVED_QUALIFICATION, SERVED_RUNTIME] {
            assert!(!stdout.contains(served), "{served} in {stdout}");
        }
        seen.push(qualification);
        seen.push(runtime);
    }

    let output = sb.path("work/report.txt");
    let (code, _, stderr) = report(&["support-report", "--output", output.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let text = std::fs::read_to_string(&output).unwrap();
    let (descriptors, qualifications, runtime, qualification) = printed_report_tokens(&text);
    assert_eq!(
        descriptors,
        [SERVED_RGB_DESCRIPTOR, SERVED_IR_DESCRIPTOR],
        "{text}"
    );
    assert_eq!(
        qualifications,
        [qualification.as_str(), qualification.as_str()],
        "{text}"
    );
    for served in [SERVED_QUALIFICATION, SERVED_RUNTIME] {
        assert!(!text.contains(served), "{served} in {text}");
    }
    seen.push(qualification);
    seen.push(runtime);

    // Two values from each of the three reports, all different.
    let mut distinct = seen.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), seen.len(), "{seen:?}");
    // Each of the three reports asks, in order, irlumed's TPM readiness,
    // the running account's recovery status, one snapshot, then passive
    // memory-only Health; nothing else (zero camera probes).
    let requests = log.lock().unwrap();
    assert_eq!(requests.len(), 12, "{requests:?}");
    for asked in requests.chunks(4) {
        assert!(
            matches!(
                asked,
                [
                    Request::TpmReadiness,
                    Request::RecoveryStatus { user },
                    Request::SupportSnapshot { .. },
                    Request::Health,
                ] if user == ACCOUNT
            ),
            "{requests:?}"
        );
    }
}

/// A probe report, run as root in a user namespace against the fake daemon,
/// prints the probe snapshot's context tokens keyed for that report, as a
/// report without a probe does. The probe's own copy of the snapshot is
/// not printed; the unit tests in `support_report.rs` cover it.
#[test]
fn support_report_probe_prints_keyed_context_tokens() {
    let sb = Sandbox::new("support-report-probe-tokens");
    let result: irlume_common::diagnostics::SupportProbeResult =
        serde_json::from_value(serde_json::json!({
            "snapshot": served_support_snapshot(),
            "schedule": "sequential",
            "source": "stored_qualification",
            "outcome": "captured",
            "rgb": "captured",
            "ir": "captured",
        }))
        .unwrap();
    let log = serve(&sock(&sb), move |request| match request {
        Request::SupportProbe { .. } => Response::SupportProbe(Box::new(result.clone())),
        _ => Response::Error("bad request".into()),
    });
    let output = sb.path("work/probe-report.txt");
    let (code, stdout, stderr) = run(&mut sb.isolated_root_cmd(
        &[
            "support-report",
            "--probe",
            "--output",
            output.to_str().unwrap(),
        ],
        &[],
    ));
    assert_eq!(code, 0, "stderr: {stderr}");
    // A probe needs root, and root's snapshot is not filtered by account:
    // the lines after the report say that it can list other accounts'
    // events and how to make one with only your account, and ask for this
    // one or one made as your own user.
    assert!(
        stdout.contains(
            "\nIt can list other accounts' recent events: when each happened and\n\
             its outcome.\n\
             A probe needs root. To include only your account, run it as your own\n\
             user without --probe, not as root or with sudo.\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "\nYour own words are fine; attach this report file, or one made as your own user.\n"
        ),
        "{stdout}"
    );
    assert!(
        !stdout.contains("attach a report made as your own user"),
        "{stdout}"
    );
    let text = std::fs::read_to_string(&output).unwrap();
    assert!(
        text.contains("  probe: sequential via stored_qualification (captured)\n"),
        "{text}"
    );
    let (descriptors, qualifications, runtime, qualification) = printed_report_tokens(&text);
    assert_eq!(
        descriptors,
        [SERVED_RGB_DESCRIPTOR, SERVED_IR_DESCRIPTOR],
        "{text}"
    );
    assert_eq!(
        qualifications,
        [qualification.as_str(), qualification.as_str()],
        "{text}"
    );
    assert_ne!(qualification, runtime);
    for served in [SERVED_QUALIFICATION, SERVED_RUNTIME] {
        assert!(!text.contains(served), "{served} in {text}");
    }
    // With no TPM device node in the namespace, the report also asks
    // irlumed's read-only TPM questions for `tpm_present` (#1460) and passive
    // Health for readiness; the support request itself is the one probe.
    let requests = log.lock().unwrap();
    let (tpm, rest): (Vec<_>, Vec<_>) = requests
        .iter()
        .partition(|r| matches!(r, Request::TpmReadiness | Request::RecoveryStatus { .. }));
    assert!(
        matches!(rest[..], [Request::SupportProbe { .. }, Request::Health]),
        "{requests:?}"
    );
    assert!(
        matches!(
            tpm[..],
            [Request::TpmReadiness, Request::RecoveryStatus { .. }]
        ),
        "{requests:?}"
    );
}

#[test]
fn split_json_flags_preserve_serials_and_older_daemon_never_triggers_fallback() {
    let guard = r#"{"supervisor_id":"0123456789abcdef0123456789abcdef","revision":7,"rgb":{"instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":1,"endpoint":"/dev/video0"},"ir":{"instance_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":2,"endpoint":"/dev/video1"}}"#;
    let rgb = r#"{"identity":"5986:2113:comma,equals=quote\"serial","path":"/dev/video0","controller":"0000:00:14.0","domain":"usb2","ports":[8]}"#;
    let ir = r#"{"identity":"5986:1141:serial","path":"/dev/video1","controller":"0000:00:14.0","domain":"usb2","ports":[5]}"#;
    for equals in [false, true] {
        let sb = Sandbox::new(if equals {
            "split-json-equals"
        } else {
            "split-json-space"
        });
        let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
        let mut args = vec!["split".to_owned(), "add".to_owned()];
        for (name, value) in [("--guard", guard), ("--rgb", rgb), ("--ir", ir)] {
            if equals {
                args.push(format!("{name}={value}"));
            } else {
                args.extend([name.into(), value.into()]);
            }
        }
        let borrowed: Vec<_> = args.iter().map(String::as_str).collect();
        let (status, _, err) = run(&mut sb.cmd(&borrowed));
        assert_ne!(status, 0);
        assert!(err.contains("unsupported"), "{err}");
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 1, "no legacy retry after bad request");
        let Request::AddSplitAuthorization { guard, rgb, ir } = &requests[0] else {
            panic!("unexpected fallback request");
        };
        assert_eq!(guard.revision, 7);
        assert_eq!(rgb.identity, "5986:2113:comma,equals=quote\"serial");
        assert_eq!(ir.ports, [5]);
    }
}

#[test]
fn split_setup_rejects_flags_and_non_root_or_non_tty_without_contacting_daemon() {
    let sb = Sandbox::new("split-setup-gates");
    let log = serve(&sock(&sb), |_| {
        panic!("split setup flag/root/TTY rejections must never contact the daemon")
    });

    for args in [
        &["split", "setup", "--yes"][..],
        &["split", "setup", "--json"][..],
        &["split", "setup", "--contract=1"][..],
        &["split", "setup", "extra"][..],
    ] {
        let (status, _, err) = run(&mut sb.cmd(args));
        assert_eq!(status, 2, "{args:?}: {err}");
        assert!(err.contains("usage:"), "{args:?}: {err}");
    }

    // Bare `irlume split setup` under piped stdio must fail before contacting
    // the daemon: non-root refuses for privilege, root refuses for non-TTY.
    let (status, _, err) = run(&mut sb.cmd(&["split", "setup"]));
    assert_ne!(status, 0);
    if is_root() {
        assert!(err.contains("interactive terminal"), "{err}");
    } else {
        assert!(err.contains("requires root"), "{err}");
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "no daemon request may be sent on flag, root, or non-TTY refusal"
    );
}

#[test]
fn wallet_forget_refuses_failed_or_unexpected_inspection_even_with_force() {
    for (tag, response) in [
        ("error", Response::Error("fixture kind query failed".into())),
        ("unexpected", Response::Pong),
    ] {
        let sb = Sandbox::new(&format!("forget-inspection-{tag}"));
        let log = serve(&sock(&sb), move |request| match request {
            Request::KeyringMetadata { .. } => response.clone(),
            Request::ForgetPassword { .. } => Response::PasswordForgotten,
            _ => panic!("unexpected request"),
        });
        let (code, _, err) = run(&mut sb.cmd(&["keyring", "forget", "--user", "tester"]));
        assert_ne!(code, 0);
        assert!(err.contains("refusing to erase"), "{err}");
        assert!(
            matches!(log.lock().unwrap().as_slice(), [Request::KeyringMetadata { user }] if user == "tester")
        );
        let (code, out, err) =
            run(&mut sb.cmd(&["keyring", "forget", "--force", "--user", "tester"]));
        assert_ne!(code, 0, "{out} {err}");
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .all(|request| matches!(request, Request::KeyringMetadata { .. })));
    }
}

#[test]
fn biopolicy_write_refuses_unknown_content_and_preserves_other_preferences() {
    let sb = Sandbox::new("biopolicy-preserve");
    let original = "face_sensor_policy=ir-only-experimental\nprivileged_face_consent=0\n";
    std::fs::write(sb.path("cfg/settings.conf"), original).unwrap();
    let (code, _, _) = run(sb
        .cmd(&["biopolicy", "on"])
        .env_remove("IRLUME_ENFORCE_BIOPOLICY"));
    let saved = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    if is_root() {
        assert_eq!(code, 0);
        assert!(
            saved.contains(original) && saved.contains("enforce_biopolicy=1"),
            "{saved}"
        );
    } else {
        assert_ne!(code, 0);
        assert_eq!(saved, original);
    }
    std::fs::remove_file(sb.path("cfg/settings.conf")).unwrap();
    std::fs::create_dir(sb.path("cfg/settings.conf")).unwrap();
    let (code, _, _) = run(&mut sb.cmd(&["biopolicy", "off"]));
    assert_ne!(code, 0);
    assert!(sb.path("cfg/settings.conf").is_dir());
}

#[test]
fn wallet_forget_refuses_a_token_before_asking_or_sending_anything() {
    let sb = Sandbox::new("forget-token");
    let runtime = sb.path("run");
    std::fs::create_dir_all(runtime.join("keyring")).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(
        irlume_common::gkr_wire::control_socket_path(&runtime),
    )
    .unwrap();
    listener.set_nonblocking(true).unwrap();
    let log = serve(&sock(&sb), |request| match request {
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: Some(irlume_common::KeyringSecretKind::GnomeKeyringToken),
        },
        // Answered and logged, so the assertions below see any request
        // beyond the kind query.
        _ => Response::Error("fixture: only KeyringMetadata is expected".into()),
    });
    for (sent, args) in [
        (1, &["keyring", "forget", "--user", "tester"][..]),
        (2, &["keyring", "forget", "--force", "--user", "tester"][..]),
    ] {
        // Stdin is closed: a password prompt would end "empty password".
        let (code, out, err) = run(sb.cmd(args).env("XDG_RUNTIME_DIR", &runtime));
        assert_eq!(code, 1, "{args:?}: {out} {err}");
        assert!(
            err.contains("token envelope is kept") && err.contains("stays armed"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("empty password"), "{args:?}: {err}");
        let log = log.lock().unwrap();
        assert_eq!(log.len(), sent, "{args:?}: {log:?}");
        assert!(
            log.iter()
                .all(|request| matches!(request, Request::KeyringMetadata { .. })),
            "{args:?}: {log:?}"
        );
    }
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "nothing connects to the gnome-keyring control socket"
    );
}

#[test]
fn wallet_forget_requires_new_daemon_and_never_retries_legacy_delete() {
    for kind in [
        irlume_common::KeyringSecretKind::LoginPassword,
        irlume_common::KeyringSecretKind::KdeWalletKey,
    ] {
        let sb = Sandbox::new("forget-old-daemon");
        let log = serve(&sock(&sb), move |request| match request {
            Request::KeyringMetadata { .. } => Response::KeyringInfo {
                armed: true,
                policy: None,
                pcrs: Vec::new(),
                drifted: None,
                kind: Some(kind),
            },
            Request::DisarmKeyring { .. } => Response::Error("bad request".into()),
            Request::ForgetPassword { .. } => Response::PasswordForgotten,
            _ => panic!("unexpected request"),
        });
        let (code, _, err) = run(&mut sb.cmd(&["keyring", "forget", "--user", "tester"]));
        assert_ne!(code, 0);
        assert!(err.contains("newer irlumed"), "{err}");
        assert!(matches!(
            log.lock().unwrap().as_slice(),
            [
                Request::KeyringMetadata { .. },
                Request::DisarmKeyring { .. }
            ]
        ));
    }
}

#[test]
fn wallet_forget_stale_non_token_snapshot_cannot_bypass_daemon_refusal() {
    let sb = Sandbox::new("forget-stale-kind");
    let log = serve(&sock(&sb), |request| match request {
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
        },
        Request::DisarmKeyring { .. } => Response::Error("token now armed; kept".into()),
        Request::ForgetPassword { .. } => panic!("must not bypass current-envelope guard"),
        _ => panic!("unexpected request"),
    });
    let (code, _, err) = run(&mut sb.cmd(&["keyring", "forget", "--user", "tester"]));
    assert_ne!(code, 0);
    assert!(err.contains("token now armed; kept"), "{err}");
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[test]
fn keyring_success_paths_with_a_live_daemon() {
    let sb = Sandbox::new("keyringok");
    let log = serve(&sock(&sb), |req| match req {
        Request::SealPassword { .. } => Response::PasswordSealed,
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        Request::DisarmKeyring { .. } => Response::PasswordForgotten,
        // `forget` asks what is armed before erasing it (via KeyringMetadata),
        // and `status` asks KeyringInfo; both answer with the armed kind.
        Request::KeyringMetadata { .. } | Request::KeyringInfo { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run_stdin(
        &mut sb.cmd(&["keyring", "arm", "--user", "nobody"]),
        "hunter2\n",
    );
    assert_eq!(code, 0);
    assert!(out.contains("armed. After a face login"), "{out}");
    assert!(
        out.contains("if you change your login password"),
        "the re-arm note must be shown: {out}"
    );

    let (code, out, _) = run(&mut sb.cmd(&["keyring", "status", "--user", "nobody"]));
    assert_eq!(code, 0);
    assert!(out.contains("ARMED"), "{out}");

    let (code, out, _) = run(&mut sb.cmd(&["keyring", "forget", "--user", "nobody"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("sealed secret erased; keyring unlock disarmed"),
        "{out}"
    );

    // The wire request carried the piped password for the right user.
    let log = log.lock().unwrap();
    let sealed = log
        .iter()
        .find_map(|r| match r {
            Request::SealPassword { user, password, .. } => {
                Some((user.clone(), password.expose().to_vec()))
            }
            _ => None,
        })
        .expect("a SealPassword request was sent");
    assert_eq!(sealed.0, "nobody");
    assert_eq!(sealed.1, b"hunter2");
}

/// A stand-in gnome-keyring control socket at `runtime_dir/keyring/control`
/// that answers every request `ok`, so a GNOME token arm can finish its re-key
/// and the check after it without a keyring daemon. The accept thread is
/// detached, as in `serve`.
fn serve_keyring_control(runtime_dir: &std::path::Path) {
    use std::io::Read as _;
    let path = runtime_dir.join("keyring/control");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            // The credentials byte, then the request's total length, which
            // counts its own four bytes.
            let mut head = [0u8; 5];
            if stream.read_exact(&mut head).is_err() {
                continue;
            }
            let total = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            let mut rest = vec![0u8; total.saturating_sub(4)];
            if stream.read_exact(&mut rest).is_err() {
                continue;
            }
            // Length 8, result 0 (ok).
            let _ = stream.write_all(&[0, 0, 0, 8, 0, 0, 0, 0]);
        }
    });
}

/// On Fedora 45 the login screen unlocks the login keyring through oo7, which
/// migrates it with the login password, so a keyring keyed to an irlume token
/// does not carry over. On Fedora 43 and 44 a token arm is told, by
/// `keyring arm`, `keyring status` and both doctor reports, to retain the token
/// and postpone migration while token disarm is unavailable. Other answers and releases
/// stay quiet, each with the check state that says why.
#[test]
fn a_token_arm_on_fedora_43_or_44_is_told_to_retain_before_upgrading_to_45() {
    use irlume_common::KeyringSecretKind as K;
    const FEDORA_44: &str = "NAME=\"Fedora Linux\"\nVERSION=\"44 (Workstation Edition)\"\n\
                       ID=fedora\nVERSION_ID=44\nVARIANT_ID=workstation\n";
    const FEDORA_43: &str = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=43\n";
    const FEDORA_45: &str = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=45\n";
    const DEBIAN: &str = "ID=debian\nVERSION_ID=\"13\"\n";
    const NOTICE: &str = "Before upgrading to Fedora 45";
    const FORGET: &str = "GNOME token disarm is currently unavailable";
    const STATUS: &[&str] = &["keyring", "status", "--user", "tester"];
    // The fake daemon reports `armed` and `kind`, and answers a seal with a
    // fresh token. Failing package probes keep doctor's install-origin step
    // off the host's package database.
    let sandbox = |tag: &str, os_release: &str, armed: bool, kind: Option<K>| {
        let sb = Sandbox::new(tag);
        for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
            sb.fake_tool(tool, "exit 1");
        }
        std::fs::write(sb.path("os-release"), os_release).unwrap();
        serve(&sock(&sb), move |request| match request {
            Request::KeyringInfo { .. } | Request::KeyringMetadata { .. } => {
                Response::KeyringInfo {
                    armed,
                    policy: None,
                    pcrs: Vec::new(),
                    drifted: None,
                    kind,
                }
            }
            Request::SealPassword { .. } => Response::TokenSealed {
                token: irlume_common::SecretBytes::new(b"fixture-token".to_vec()),
                minted: true,
            },
            _ => Response::Error("fixture unavailable".into()),
        });
        sb
    };
    let command = |sb: &Sandbox, args: &[&str]| {
        let mut command = sb.cmd_with_fakes(args);
        command.env("IRLUME_OS_RELEASE", sb.path("os-release"));
        command
    };
    let status = |sb: &Sandbox| -> String {
        let (code, out, err) = run(&mut command(sb, STATUS));
        assert_eq!(code, 0, "{out} {err}");
        out
    };
    // The account `doctor --json` asks about; its detail never names it
    // (docs/reference/MACHINE-API.md, "Security and privacy").
    const PROBE: &str = "doctorjsonprobe";
    let upgrade_check = |sb: &Sandbox| -> serde_json::Value {
        let (_, out, err) = run(command(sb, &["doctor", "--json"])
            .env("USER", PROBE)
            .env_remove("SUDO_USER"));
        let report: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out} {err}"));
        report["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "keyring-os-upgrade")
            .cloned()
            .unwrap_or_else(|| panic!("no keyring-os-upgrade check: {out}"))
    };

    let sb = sandbox(
        "fedora44-token",
        FEDORA_44,
        true,
        Some(K::GnomeKeyringToken),
    );
    let out = status(&sb);
    assert!(
        out.contains(NOTICE) && out.contains(FORGET),
        "keyring status must give the pre-upgrade step: {out}"
    );
    let runtime_dir = sb.path("run");
    serve_keyring_control(&runtime_dir);
    let (code, out, err) = run_stdin(
        command(&sb, &["keyring", "arm", "--user", "nobody"]).env("XDG_RUNTIME_DIR", &runtime_dir),
        "hunter2\n",
    );
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("armed with a keyring token"), "{out} {err}");
    assert!(
        out.contains(NOTICE) && out.contains(FORGET),
        "a token arm must give the pre-upgrade step: {out}"
    );
    // A token arm also says what protects the sealed token at rest. The fake
    // names no policy, and that sentence is in both the warning and the
    // information, so this holds whatever the host's storage.
    assert!(
        out.contains("irlume could not read which policy the keyring secret"),
        "a token arm must give the sealed-storage note: {out}"
    );
    let (_, out, err) = run(&mut command(&sb, &["doctor", "--user", "tester"]));
    assert!(
        out.contains(NOTICE) && out.contains(FORGET),
        "doctor must give the pre-upgrade step: {out} {err}"
    );
    // The human report names the account it checked, which `--user` can make
    // an account other than the caller's.
    assert!(out.contains("retain tester's sealed token"), "{out}");
    // The warning makes doctor end with where to report, after its summary
    // line, the private route first.
    let summary = out
        .find("\n[doctor] summary: ")
        .unwrap_or_else(|| panic!("no summary line: {out}"));
    let security = out
        .find(
            "\nsecurity@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n",
        )
        .unwrap_or_else(|| panic!("no security line: {out}"));
    let issues = out
        .find("\nAnything else: https://github.com/archledger/irlume/issues/new/choose\n")
        .unwrap_or_else(|| panic!("no issue chooser line: {out}"));
    assert!(summary < security && security < issues, "{out}");
    assert!(
        out[issues..].contains(
            "\nDoctor output shows your account name and an added camera's serial\n\
             number; you may replace both before posting.\n"
        ),
        "{out}"
    );
    assert!(!err.contains("https://"), "{err}");
    assert!(!err.contains("security@irlume.org"), "{err}");
    // `--check` keeps its exit code for the warning and still ends with
    // where to report, as the output stays human.
    let (code, out, err) = run(&mut command(
        &sb,
        &["doctor", "--check", "--user", "tester"],
    ));
    assert!(code == 1 || code == 2, "{code}: {out} {err}");
    let summary = out
        .find("\n[doctor] summary: ")
        .unwrap_or_else(|| panic!("no summary line: {out}"));
    assert!(
        out[summary..].contains(
            "\nsecurity@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n"
        ),
        "{out}"
    );
    let check = upgrade_check(&sb);
    assert_eq!(check["state"], "warn", "{check}");
    let detail = check["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains(NOTICE) && detail.contains(FORGET),
        "{check}"
    );
    assert!(
        detail.contains("retain this account's sealed token") && !detail.contains(PROBE),
        "{check}"
    );

    // Fedora 43 upgrades straight to Fedora 45 too.
    let sb = sandbox(
        "fedora43-token",
        FEDORA_43,
        true,
        Some(K::GnomeKeyringToken),
    );
    let out = status(&sb);
    assert!(out.contains(NOTICE) && out.contains(FORGET), "{out}");

    // A password arm on the same release migrates with the password.
    let sb = sandbox("fedora44-password", FEDORA_44, true, Some(K::LoginPassword));
    assert!(!status(&sb).contains(NOTICE));

    // Nothing armed, and an armed secret this daemon does not name.
    for (tag, armed, state) in [
        ("fedora44-unarmed", false, "pass"),
        ("fedora44-kind-unreported", true, "unknown"),
    ] {
        let sb = sandbox(tag, FEDORA_44, armed, None);
        assert!(!status(&sb).contains(NOTICE), "{tag}");
        assert_eq!(upgrade_check(&sb)["state"], state, "{tag}");
    }

    // A token on a release with no known upgrade concern.
    let sb = sandbox(
        "fedora45-token",
        FEDORA_45,
        true,
        Some(K::GnomeKeyringToken),
    );
    assert!(!status(&sb).contains(NOTICE));
    assert_eq!(upgrade_check(&sb)["state"], "info");
    let sb = sandbox("debian-token", DEBIAN, true, Some(K::GnomeKeyringToken));
    assert!(!status(&sb).contains(NOTICE));

    // doctor reads the envelope's metadata, and asks KeyringInfo, with its
    // live PCR diagnosis, only of a daemon from before that query (it
    // answers "bad request"); a failed query leaves the check unknown.
    for (tag, metadata, state) in [
        ("fedora44-metadata-only", true, "warn"),
        ("fedora44-no-metadata", false, "unknown"),
    ] {
        let sb = Sandbox::new(tag);
        for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
            sb.fake_tool(tool, "exit 1");
        }
        std::fs::write(sb.path("os-release"), FEDORA_44).unwrap();
        let log = serve(&sock(&sb), move |request| match request {
            Request::KeyringMetadata { .. } if metadata => Response::KeyringInfo {
                armed: true,
                policy: None,
                pcrs: Vec::new(),
                drifted: None,
                kind: Some(K::GnomeKeyringToken),
            },
            _ => Response::Error("fixture unavailable".into()),
        });
        assert_eq!(upgrade_check(&sb)["state"], state, "{tag}");
        let requests = log.lock().unwrap();
        assert!(
            !requests
                .iter()
                .any(|request| matches!(request, Request::KeyringInfo { .. })),
            "{tag}: {requests:?}"
        );
    }
}

/// What protects the sealed secrets at rest is reported by `keyring arm`
/// after an arm and by doctor's `sealed-storage` check on every run: a
/// warning with the remedies where no dm-crypt layer is found under a
/// directory irlumed keeps a sealed secret in or under the installed system,
/// or the storage cannot be established, whatever the policy and whether the
/// keyring secret, the template key or both are sealed; information on
/// encrypted storage when a sealed secret's policy may be one another
/// operating system reproduces (the literal PCR 7 one, an unnamed one, or the
/// template key's, which is not reported); nothing, or `pass`, otherwise.
/// Doctor's `pcrlock` check keeps its meaning and carries no detail. The
/// storage is irlumed's `SealedStorage` report, here a fixed one for
/// encrypted and for unencrypted storage, and the guidance names the
/// daemon's directories. A daemon from before `KeyringMetadata` is asked
/// `KeyringInfo` instead and answers `SealedStorage` with "bad request" too,
/// so the CLI probes the storage itself; that expectation comes from the same
/// read-only probe the binary runs, so it holds on any host. Any other daemon
/// error leaves the storage unknown and names the error once, and a daemon
/// that describes nothing after an arm still gets the note.
#[test]
fn sealed_secrets_off_encrypted_storage_are_told_the_remedies() {
    use irlume_common::storage_encryption::{directory_encryption, StorageEncryption};
    use irlume_common::StorageDirectory;
    /// How the fake daemon answers `KeyringMetadata` and `SealedStorage`.
    #[derive(Clone, Copy, PartialEq)]
    enum Metadata {
        /// Both answered, the storage with `storage_reply`.
        Answered,
        /// As a daemon from before both: "bad request", then `KeyringInfo`.
        Older,
        /// Any other error: neither the keyring secret nor the storage is
        /// described.
        Failing,
    }
    /// irlumed's storage report: every directory on dm-crypt, or `/usr`
    /// without it.
    fn storage_reply(encrypted: bool) -> Response {
        let dir = |path: &str, encryption| StorageDirectory {
            path: path.into(),
            encryption,
            reason: None,
        };
        let usr = if encrypted {
            StorageEncryption::Encrypted
        } else {
            StorageEncryption::NotEncrypted
        };
        Response::SealedStorage {
            keyring: dir("/daemon/keyring", StorageEncryption::Encrypted),
            template_key: dir("/daemon/template-keys", StorageEncryption::Encrypted),
            system: vec![
                dir("/", StorageEncryption::Encrypted),
                dir("/usr", usr),
                dir("/etc", StorageEncryption::Encrypted),
            ],
        }
    }
    const TIER_3: (&str, &[u32]) = ("literal PolicyPCR (Tier 3)", &[7]);
    // A pcrlock policy that covers the boot loader (PCR 4).
    const TIER_2: (&str, &[u32]) = ("pcrlock NV 0x1a2b (Tier 2)", &[0, 2, 4, 7]);
    const OFFLINE: &str = "can change the installed system offline";
    const DIRECT: &str = "another operating system signed with the same keys reproduces it";
    const REMEDY: &str = "full-disk encryption unlocked by a passphrase or PIN";
    const UNLOCK: &str = "only if those volumes ask for a passphrase or PIN to unlock";
    const BOTH: &str = "The keyring secret and the template key that protects the face \
                        templates are sealed by the TPM";
    const TEMPLATE_KEY: &str = "The template key that protects the face templates is sealed";
    const TEMPLATE_POLICY: &str = "The template key is sealed under the policy chosen when it \
                                   was sealed";
    const UNNAMED: &str = "irlume could not read which policy the keyring secret";
    // The directory irlumed reports without dm-crypt, as the warning names it.
    const PLAIN_USR: &str = "irlume found no dm-crypt encryption under /usr ";
    const NOT_REPORTED: &str = "irlumed could not report storage";
    // A daemon holding a keyring secret under `policy` (None: nothing armed)
    // and, with `template_key`, a sealed template key; one that answers
    // `SealedStorage` reports the storage `encrypted` or not.
    let sandbox = |tag: &str,
                   policy: Option<(&'static str, &'static [u32])>,
                   template_key: bool,
                   metadata: Metadata,
                   encrypted: bool| {
        let sb = Sandbox::new(tag);
        for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
            sb.fake_tool(tool, "exit 1");
        }
        let log = serve(&sock(&sb), move |request| match request {
            Request::KeyringMetadata { .. } | Request::SealedStorage
                if metadata == Metadata::Older =>
            {
                Response::Error("bad request".into())
            }
            Request::KeyringMetadata { .. }
            | Request::KeyringInfo { .. }
            | Request::SealedStorage
                if metadata == Metadata::Failing =>
            {
                Response::Error("fixture unavailable".into())
            }
            Request::SealedStorage => storage_reply(encrypted),
            Request::KeyringMetadata { .. } | Request::KeyringInfo { .. } => {
                Response::KeyringInfo {
                    armed: policy.is_some(),
                    policy: policy.map(|(name, _)| name.to_string()),
                    pcrs: policy.map(|(_, pcrs)| pcrs.to_vec()).unwrap_or_default(),
                    drifted: None,
                    kind: policy.map(|_| irlume_common::KeyringSecretKind::LoginPassword),
                }
            }
            Request::RecoveryStatus { .. } => Response::RecoveryStatus {
                encrypted: template_key,
                recovery_set: false,
                tpm_present: true,
                key_present: template_key,
            },
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("fixture unavailable".into()),
        });
        (sb, log)
    };
    let asked = |log: &std::sync::Arc<std::sync::Mutex<Vec<Request>>>,
                 wanted: fn(&Request) -> bool| {
        log.lock().unwrap().iter().any(wanted)
    };
    let keyring_info: fn(&Request) -> bool =
        |request| matches!(request, Request::KeyringInfo { .. });
    let sealed_storage: fn(&Request) -> bool = |request| matches!(request, Request::SealedStorage);
    let arm = |sb: &Sandbox| -> String {
        let (code, out, err) = run_stdin(
            &mut sb.cmd_with_fakes(&["keyring", "arm", "--user", "nobody"]),
            "hunter2\n",
        );
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains("armed. After a face login"), "{out}");
        out
    };
    let checks = |sb: &Sandbox| -> (serde_json::Value, serde_json::Value) {
        let (_, out, err) = run(sb
            .cmd_with_fakes(&["doctor", "--json"])
            .env("USER", "tester")
            .env_remove("SUDO_USER"));
        let report: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out} {err}"));
        let find = |id: &str| {
            report["data"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|check| check["id"] == id)
                .cloned()
                .unwrap_or_else(|| panic!("no {id} check: {out}"))
        };
        let pcrlock = find("pcrlock");
        assert!(
            ["pass", "info"].contains(&pcrlock["state"].as_str().unwrap_or_default())
                && pcrlock.get("detail").is_none(),
            "pcrlock keeps its meaning: {pcrlock}"
        );
        (find("sealed-storage"), pcrlock)
    };
    let detail =
        |check: &serde_json::Value| check["detail"].as_str().unwrap_or_default().to_string();

    for encrypted in [true, false] {
        let tag = |name: &str| format!("{name}-{}", if encrypted { "enc" } else { "plain" });
        let state = if encrypted { "info" } else { "warn" };

        // A Tier 3 keyring secret and a template key: a warning naming both,
        // the offline change and the direct unseal off encrypted storage, and
        // information on it, since the storage does not show whether it asks
        // for a passphrase. The storage is irlumed's, named by its paths.
        let (sb, log) = sandbox(
            &tag("seal-tier3-both"),
            Some(TIER_3),
            true,
            Metadata::Answered,
            encrypted,
        );
        let out = arm(&sb);
        if encrypted {
            assert!(
                out.contains(
                    "[keyring] NOTE: The keyring secret is sealed under the literal PCR 7"
                ) && out.contains(TEMPLATE_POLICY)
                    && out.contains(DIRECT)
                    && out.contains(UNLOCK)
                    && out.contains("/daemon/keyring and the installed system")
                    && !out.contains("can unseal both"),
                "{out}"
            );
        } else {
            assert!(
                out.contains(&format!("[keyring] WARNING: {BOTH}"))
                    && out.contains(PLAIN_USR)
                    && out.contains(OFFLINE)
                    && out.contains(DIRECT)
                    && out.contains(REMEDY),
                "{out}"
            );
        }
        let (_, out, err) = run(&mut sb.cmd_with_fakes(&["doctor", "--user", "tester"]));
        assert!(
            out.contains("sealed storage (tester): ") && out.contains(DIRECT),
            "{out} {err}"
        );
        let (check, _) = checks(&sb);
        assert_eq!(check["state"], state, "{check}");
        assert!(detail(&check).contains(DIRECT), "{check}");
        assert!(
            detail(&check).contains(if encrypted { UNLOCK } else { BOTH }),
            "{check}"
        );
        assert!(!detail(&check).contains(NOT_REPORTED), "{check}");
        assert!(!asked(&log, keyring_info), "{:?}", log.lock().unwrap());
        assert!(asked(&log, sealed_storage), "{:?}", log.lock().unwrap());

        // A template key alone, which no keyring check covered: with no
        // pcrlock policy that seals use, it is under the literal PCR policy,
        // so it is warned off encrypted storage and information on it, with
        // no word on the keyring or its directory.
        let (sb, _) = sandbox(
            &tag("seal-template-key"),
            None,
            true,
            Metadata::Answered,
            encrypted,
        );
        let (check, _) = checks(&sb);
        assert_eq!(check["state"], state, "{check}");
        assert!(
            detail(&check).contains(TEMPLATE_POLICY) && !detail(&check).contains("keyring"),
            "{check}"
        );
        if encrypted {
            assert!(
                detail(&check).contains("/daemon/template-keys and the installed system"),
                "{check}"
            );
        } else {
            assert!(
                detail(&check).contains(TEMPLATE_KEY)
                    && detail(&check).contains(OFFLINE)
                    && detail(&check).contains(PLAIN_USR),
                "{check}"
            );
        }

        // A keyring secret under a pcrlock (Tier 2) policy that covers the
        // boot loader is still warned off encrypted storage, without the
        // point on another operating system, and is information on it, with
        // the caveat on what PCR 4 measures.
        let (sb, _) = sandbox(
            &tag("seal-tier2"),
            Some(TIER_2),
            false,
            Metadata::Answered,
            encrypted,
        );
        let out = arm(&sb);
        assert!(!out.contains("another operating system"), "{out}");
        assert_eq!(out.contains(OFFLINE), !encrypted, "{out}");
        let (check, _) = checks(&sb);
        assert_eq!(check["state"], state, "{check}");
        assert!(
            !detail(&check).contains("another operating system"),
            "{check}"
        );
        if encrypted {
            assert!(
                detail(&check).contains(UNLOCK) && detail(&check).contains("PCRs 9 and 8"),
                "{check}"
            );
        }
    }

    // Nothing sealed: information that says so, no note after an arm the
    // fake does not record, and no storage asked about.
    let (sb, log) = sandbox("seal-nothing", None, false, Metadata::Answered, false);
    let out = arm(&sb);
    assert!(
        !out.contains("sealed by the TPM") && !out.contains(DIRECT),
        "{out}"
    );
    let (check, _) = checks(&sb);
    assert_eq!(check["state"], "info", "{check}");
    // `doctor --json` names no account (docs/reference/MACHINE-API.md, "Security and
    // privacy"); `seal_storage::tests::the_doctor_check_states` and
    // `doctor_json_details_name_no_account` pin the human wording.
    assert!(
        detail(&check).contains("nothing is sealed for this account")
            && !detail(&check).contains("tester"),
        "{check}"
    );
    assert!(!asked(&log, sealed_storage), "{:?}", log.lock().unwrap());

    // A daemon from before `KeyringMetadata` and `SealedStorage` is asked
    // `KeyringInfo`, and its Tier 3 secret is still reported, against the
    // storage the CLI probes itself: the sandbox's keyring directory and the
    // installed system, the least protected of them named and each unknown
    // one given with its reason.
    let (sb, log) = sandbox(
        "seal-older-daemon",
        Some(TIER_3),
        false,
        Metadata::Older,
        true,
    );
    let local: Vec<StorageDirectory> =
        [sb.path("keyring"), "/".into(), "/usr".into(), "/etc".into()]
            .iter()
            .map(|dir| directory_encryption(dir))
            .collect();
    let named = local
        .iter()
        .min_by_key(|dir| match dir.encryption {
            StorageEncryption::NotEncrypted => 0,
            StorageEncryption::Unknown => 1,
            StorageEncryption::Encrypted => 2,
        })
        .unwrap();
    let phrase = match named.encryption {
        StorageEncryption::Encrypted => format!("{} and the installed system", named.path),
        StorageEncryption::NotEncrypted => {
            format!("irlume found no dm-crypt encryption under {} ", named.path)
        }
        StorageEncryption::Unknown => format!(
            "irlume could not confirm that {} is on encrypted storage",
            named.path
        ),
    };
    let probed_locally = |text: &str| {
        text.contains(DIRECT)
            && text.contains(&phrase)
            && !text.contains(NOT_REPORTED)
            && local
                .iter()
                .filter(|dir| dir.encryption == StorageEncryption::Unknown)
                .all(|dir| {
                    text.contains(&dir.path) && text.contains(dir.reason.as_deref().unwrap())
                })
    };
    let out = arm(&sb);
    assert!(probed_locally(&out), "{local:?}: {out}");
    assert!(asked(&log, keyring_info), "{:?}", log.lock().unwrap());
    assert!(asked(&log, sealed_storage), "{:?}", log.lock().unwrap());
    let (check, _) = checks(&sb);
    assert_eq!(
        check["state"],
        if named.encryption == StorageEncryption::Encrypted {
            "info"
        } else {
            "warn"
        },
        "{check}"
    );
    assert!(probed_locally(&detail(&check)), "{local:?}: {check}");

    // The arm just sealed a keyring secret: a daemon that then describes
    // neither it nor the storage still gets the note, for a policy it did
    // not name, as a warning: the daemon's answer stands, so the storage is
    // unknown, and its error is given once. Doctor, which has not just armed
    // one, cannot say.
    let (sb, log) = sandbox(
        "seal-undescribed",
        Some(TIER_3),
        false,
        Metadata::Failing,
        true,
    );
    let out = arm(&sb);
    assert!(
        out.contains("[keyring] WARNING: ")
            && out.contains(UNNAMED)
            && out.contains(
                "irlume could not confirm that keyring directory (IRLUME_KEYRING_DIR) is on \
                 encrypted storage"
            )
            && out
                .matches(&format!("{NOT_REPORTED}: fixture unavailable"))
                .count()
                == 1,
        "{out}"
    );
    assert!(asked(&log, sealed_storage), "{:?}", log.lock().unwrap());
    let (check, _) = checks(&sb);
    assert_eq!(check["state"], "unknown", "{check}");

    // No daemon: the check could not be carried out.
    let sb = Sandbox::new("seal-no-daemon");
    for tool in ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"] {
        sb.fake_tool(tool, "exit 1");
    }
    let (check, _) = checks(&sb);
    assert_eq!(check["state"], "unknown", "{check}");
}

/// A sandbox whose fake `busctl` names `provider` as the owner of
/// `org.freedesktop.secrets`, and a command for it that sees a session bus.
fn secret_service_sandbox(tag: &str, provider: &str) -> Sandbox {
    let sb = Sandbox::new(tag);
    sb.fake_tool(
        "busctl",
        &format!(
            "case \"$*\" in\n  *\"status org.freedesktop.secrets\") printf 'Comm={provider}\\n' ;;\n  *) exit 1 ;;\nesac"
        ),
    );
    sb
}

fn with_session_bus(cmd: &mut Command) -> &mut Command {
    cmd.env(
        "DBUS_SESSION_BUS_ADDRESS",
        "unix:path=/nonexistent-irlume-test-bus",
    )
    .env_remove("SUDO_USER")
}

/// Where oo7-daemon provides the caller's Secret Service, `keyring arm` asks
/// for the login password, which pam_oo7 hands on, instead of leaving the
/// kind to irlumed: a token would re-key a keyring oo7 cannot open with it.
/// Any other provider still leaves the choice to irlumed. The probe reads the
/// caller's own session bus, so a root caller, whose bus is not the target
/// account's, always leaves it to irlumed. `reseal` re-binds the kind that is
/// armed, here a login password, whatever the provider and the caller.
#[test]
fn keyring_arm_asks_for_the_login_password_where_oo7_provides_secrets() {
    for (provider, want) in [
        (
            "oo7-daemon",
            (!is_root()).then_some(irlume_common::KeyringSecretKind::LoginPassword),
        ),
        ("gnome-keyring-d", None),
    ] {
        for command in [&["keyring", "arm"][..], &["reseal"]] {
            let label = format!("{provider}, {}", command.join(" "));
            let sb = secret_service_sandbox(
                &format!("arm-kind-{provider}-{}", command.join("-")),
                provider,
            );
            let passwd = sb.fake_passwd_for_tester(&sb.path("home"));
            let log = serve(&sock(&sb), |req| match req {
                Request::SealPassword { .. } => Response::PasswordSealed,
                Request::KeyringMetadata { .. } | Request::KeyringInfo { .. } => {
                    Response::KeyringInfo {
                        armed: true,
                        policy: None,
                        pcrs: Vec::new(),
                        drifted: None,
                        kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
                    }
                }
                _ => Response::Error("unexpected request".into()),
            });
            let args = [command, &["--user", "tester"][..]].concat();
            let mut cmd = support::isolated_user_command(
                &sb.root,
                BIN,
                &args,
                &["busctl"],
                &sb.hidden,
                &[(&passwd, "/etc/passwd")],
            );
            cmd.env("IRLUME_SOCKET", sock(&sb))
                .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
                .env("IRLUME_KWALLET_INIT", sb.path("wallet-salt-helper"))
                .env("IRLUME_PCRLOCK_JSON", sb.path("no-pcrlock.json"));
            let (code, out, err) = run_stdin(with_session_bus(&mut cmd), "hunter2\n");
            assert_eq!(code, 0, "{label}: {out} {err}");
            let kind = log.lock().unwrap().iter().find_map(|r| match r {
                Request::SealPassword { kind, .. } => Some(*kind),
                _ => None,
            });
            let want = if command == ["reseal"] {
                Some(irlume_common::KeyringSecretKind::LoginPassword)
            } else {
                want
            };
            assert_eq!(kind, Some(want), "{label}");
        }
    }
}

/// Where oo7-daemon provides the caller's Secret Service and a GNOME keyring
/// token is armed, `keyring arm` stops before sending anything: an older
/// irlumed would seal the login password over the token, the only copy of
/// what the login keyring is keyed to. The message names the way back. A
/// root caller does not probe its bus and leaves the choice to irlumed, which
/// refuses to replace the token itself.
#[test]
fn keyring_arm_keeps_an_armed_token_where_oo7_provides_secrets() {
    let sb = secret_service_sandbox("arm-oo7-token", "oo7-daemon");
    let passwd = sb.fake_passwd_for_tester(&sb.path("home"));
    let log = serve(&sock(&sb), |req| match req {
        Request::SealPassword { .. } => Response::PasswordSealed,
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: Some(irlume_common::KeyringSecretKind::GnomeKeyringToken),
        },
        _ => Response::Error("unexpected request".into()),
    });
    let mut cmd = support::isolated_user_command(
        &sb.root,
        BIN,
        &["keyring", "arm", "--user", "tester"],
        &["busctl"],
        &sb.hidden,
        &[(&passwd, "/etc/passwd")],
    );
    cmd.env("IRLUME_SOCKET", sock(&sb))
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_KWALLET_INIT", sb.path("wallet-salt-helper"))
        .env("IRLUME_PCRLOCK_JSON", sb.path("no-pcrlock.json"));
    let (code, out, err) = run_stdin(with_session_bus(&mut cmd), "hunter2\n");
    let sent = log.lock().unwrap().iter().find_map(|r| match r {
        Request::SealPassword { kind, .. } => Some(*kind),
        _ => None,
    });
    if is_root() {
        assert_eq!(code, 0, "{out} {err}");
        assert_eq!(sent, Some(None), "root leaves the kind to irlumed");
        return;
    }
    assert_ne!(code, 0, "{out} {err}");
    assert_eq!(sent, None, "nothing may reach irlumed's seal");
    assert!(
        !out.contains("Enter this user's LOGIN password"),
        "preflight refusal must happen before prompting for the password: {out}"
    );
    for part in [
        "GNOME keyring token armed",
        "nothing was changed",
        "GNOME token disarm is currently unavailable",
        "retain the envelope and do not replace it",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
}

const NIXOS_OS_RELEASE: &str = "NAME=NixOS\nID=nixos\nVERSION_ID=\"25.11\"\n";

/// A wallet-salt helper that finds a KDE wallet salt for every account, so the
/// daemon's kind detection would pick the KDE wallet key.
fn kde_salt_helper(sb: &Sandbox) {
    use std::os::unix::fs::PermissionsExt as _;
    let helper = sb.path("wallet-salt-helper");
    std::fs::write(
        &helper,
        "#!/bin/sh\n[ \"$1\" = --read-salt ] && [ \"$#\" -eq 2 ] || exit 1\n\
         printf '%056d' 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Each `SealPassword` a fake daemon received: its forced kind and whether it
/// carried a wallet salt.
fn sealed(
    log: &std::sync::Mutex<Vec<Request>>,
) -> Vec<(Option<irlume_common::KeyringSecretKind>, bool)> {
    log.lock()
        .unwrap()
        .iter()
        .filter_map(|request| match request {
            Request::SealPassword {
                kind, wallet_salt, ..
            } => Some((*kind, wallet_salt.is_some())),
            _ => None,
        })
        .collect()
}

/// The NixOS module's PAM rules were written for a sealed login password and
/// add no session `reseal` rule (docs/user/NIXOS.md). On NixOS `keyring arm`
/// refuses an account that has or would get a KDE wallet key or a GNOME
/// keyring token, before it asks for the password, and asks for the login
/// password by name otherwise. Everywhere else the daemon still picks the
/// kind.
#[test]
fn keyring_arm_on_nixos_seals_only_the_login_password() {
    use irlume_common::KeyringSecretKind as K;
    let fedora = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n";
    // The account does not exist, so neither side finds a home: a KDE wallet
    // salt alone decides the kind, as in irlumed's SealPassword arm.
    let user = "irlume-no-such-account";
    let arm = |sb: &Sandbox, os_release: &str| {
        std::fs::write(sb.path("os-release"), os_release).unwrap();
        let mut command = sb.cmd(&["keyring", "arm", "--user", user]);
        command.env("IRLUME_OS_RELEASE", sb.path("os-release"));
        command
    };
    // A daemon holding `armed` for the account (None: nothing) that seals
    // whatever it is asked to.
    let daemon = |sb: &Sandbox, armed: Option<K>| {
        serve(&sock(sb), move |req| match req {
            Request::KeyringMetadata { .. } => Response::KeyringInfo {
                armed: armed.is_some(),
                policy: None,
                pcrs: Vec::new(),
                drifted: None,
                kind: armed,
            },
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("unexpected request".into()),
        })
    };

    // NixOS, a KDE wallet salt, nothing armed yet or a wallet key armed:
    // refused before the password prompt, and nothing is sealed.
    for armed in [None, Some(K::KdeWalletKey)] {
        let sb = Sandbox::new(&format!("keyring-nixos-kde-{}", armed.is_some()));
        kde_salt_helper(&sb);
        let log = daemon(&sb, armed);
        let (code, out, err) = run(&mut arm(&sb, NIXOS_OS_RELEASE));
        assert_eq!(code, 1, "{armed:?}\n{out}\n{err}");
        let has = if armed.is_some() { "has" } else { "would get" };
        assert!(
            err.contains(&format!("{has} a KDE wallet key")) && err.contains("docs/user/NIXOS.md"),
            "{err}"
        );
        // `forget` is named only when there is an arm for it to remove.
        assert_eq!(
            err.contains("irlume keyring forget"),
            armed.is_some(),
            "{err}"
        );
        assert!(
            !err.contains("empty password"),
            "asked for a password: {err}"
        );
        assert!(sealed(&log).is_empty(), "{armed:?}: sealed anyway");
    }

    // NixOS, a login password already armed: re-armed as one, although a
    // first arm with this wallet salt would get the wallet key.
    let sb = Sandbox::new("keyring-nixos-rearm");
    kde_salt_helper(&sb);
    let log = daemon(&sb, Some(K::LoginPassword));
    let (code, out, err) = run_stdin(&mut arm(&sb, NIXOS_OS_RELEASE), "hunter2\n");
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(sealed(&log), [(Some(K::LoginPassword), false)]);

    // NixOS, no wallet salt: the login password, asked for by name and with
    // no salt (irlumed refuses one beside a forced kind other than the key).
    let sb = Sandbox::new("keyring-nixos-lp");
    let log = daemon(&sb, None);
    let (code, out, err) = run_stdin(&mut arm(&sb, NIXOS_OS_RELEASE), "hunter2\n");
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(sealed(&log), [(Some(K::LoginPassword), false)]);

    // Off NixOS nothing changes: the daemon judges, with the salt it needs,
    // and is asked nothing else before the seal. After it, the arm asks what
    // is sealed (the new envelope's policy and the template key) once each,
    // for the sealed-storage note.
    let sb = Sandbox::new("keyring-fedora-kde");
    kde_salt_helper(&sb);
    let log = daemon(&sb, None);
    let (code, out, err) = run_stdin(&mut arm(&sb, fedora), "hunter2\n");
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(sealed(&log), [(None, true)]);
    let requests = log.lock().unwrap();
    assert!(
        matches!(
            requests.as_slice(),
            [
                Request::SealPassword { .. },
                Request::KeyringMetadata { .. },
                Request::RecoveryStatus { .. }
            ]
        ),
        "{requests:?}"
    );
}

/// On NixOS `reseal` decides before its GNOME token early return, and keeps
/// to the login password as `keyring arm` does: a KDE wallet key, a GNOME
/// keyring token or a sealed secret irlumed cannot read is refused before the
/// password prompt, and a login password is re-bound as one, with no wallet
/// salt. Off NixOS a token still re-binds itself and nothing else is asked.
#[test]
fn reseal_on_nixos_keeps_to_the_login_password() {
    use irlume_common::KeyringSecretKind as K;
    let fedora = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n";
    let user = "irlume-no-such-account";
    let reseal = |sb: &Sandbox, os_release: &str| {
        std::fs::write(sb.path("os-release"), os_release).unwrap();
        let mut command = sb.cmd(&["reseal", "--user", user]);
        command.env("IRLUME_OS_RELEASE", sb.path("os-release"));
        command
    };
    // A daemon holding `kind` for the account (None: an envelope it cannot
    // read) that seals whatever it is asked to.
    let daemon = |sb: &Sandbox, kind: Option<K>| {
        serve(&sock(sb), move |req| match req {
            Request::HasSealedPassword { .. } => Response::HasPassword(true),
            Request::KeyringMetadata { .. } | Request::KeyringInfo { .. } => {
                Response::KeyringInfo {
                    armed: true,
                    policy: None,
                    pcrs: Vec::new(),
                    drifted: None,
                    kind,
                }
            }
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("unexpected request".into()),
        })
    };

    // A wallet key or token names `forget` and docs/user/NIXOS.md. An unreadable
    // envelope gets irlumed's own advice instead: keep the file as it is.
    for (tag, kind, refusal, forget) in [
        (
            "gt",
            Some(K::GnomeKeyringToken),
            "has a GNOME keyring token",
            true,
        ),
        ("kk", Some(K::KdeWalletKey), "has a KDE wallet key", true),
        (
            "unknown",
            None,
            "a sealed secret irlumed cannot read",
            false,
        ),
    ] {
        let sb = Sandbox::new(&format!("reseal-nixos-{tag}"));
        let log = daemon(&sb, kind);
        let (code, out, err) = run_stdin(&mut reseal(&sb, NIXOS_OS_RELEASE), "hunter2\n");
        assert_eq!(code, 1, "{tag}\n{out}\n{err}");
        assert!(
            err.contains(refusal) && err.contains("Nothing was sealed"),
            "{tag}: {err}"
        );
        for needle in ["irlume keyring forget", "docs/user/NIXOS.md"] {
            assert_eq!(err.contains(needle), forget, "{tag}: {needle:?} in {err}");
        }
        if !forget {
            assert!(
                err.contains("as it is: if a newer irlume wrote it"),
                "{err}"
            );
        }
        assert!(!out.contains("re-binds itself"), "{tag}: {out}");
        assert!(
            !out.contains("Re-binding"),
            "{tag}: asked for a password: {out}"
        );
        assert!(sealed(&log).is_empty(), "{tag}: sealed anyway");
    }

    // A login password is re-bound as one, although this wallet salt would
    // give a first arm the wallet key.
    let sb = Sandbox::new("reseal-nixos-lp");
    kde_salt_helper(&sb);
    let log = daemon(&sb, Some(K::LoginPassword));
    let (code, out, err) = run_stdin(&mut reseal(&sb, NIXOS_OS_RELEASE), "hunter2\n");
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("re-bound to current PCRs"), "{out}");
    assert_eq!(sealed(&log), [(Some(K::LoginPassword), false)]);

    // Off NixOS: unchanged. A token re-binds itself, and reseal asks only
    // KeyringMetadata (without a redundant HasSealedPassword probe).
    let sb = Sandbox::new("reseal-fedora-gt");
    let log = daemon(&sb, Some(K::GnomeKeyringToken));
    let (code, out, err) = run_stdin(&mut reseal(&sb, fedora), "hunter2\n");
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("re-binds itself"), "{out}");
    let asked = log.lock().unwrap().clone();
    assert!(
        matches!(asked.as_slice(), [Request::KeyringMetadata { .. }]),
        "{asked:?}"
    );
}

/// Off NixOS `reseal` re-binds the kind that is armed, as irlumed reports it,
/// instead of letting irlumed judge afresh as a first arm does: a GNOME-only
/// home armed with its login password was sent a request with no kind and
/// got a new GNOME keyring token, sealed and never keyed into the keyring. A
/// login password goes without a wallet salt even where a wallet exists, a
/// KDE wallet key with it; a KDE wallet key whose salt is gone is refused
/// before the password prompt. An irlumed that cannot identify what is armed
/// (`armed: true, kind: None`), even over legacy `KeyringInfo`, is also
/// refused before the password prompt so a GNOME keyring token cannot be
/// overwritten or stranded.
#[test]
fn reseal_rebinds_the_kind_that_is_armed() {
    use irlume_common::KeyringSecretKind as K;
    let fedora = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n";
    let user = "irlume-no-such-account";
    let run_reseal = |tag: &str, armed: Option<K>, salt: bool| {
        let sb = Sandbox::new(&format!("reseal-armed-{tag}"));
        if salt {
            kde_salt_helper(&sb);
        }
        std::fs::write(sb.path("os-release"), fedora).unwrap();
        let log = serve(&sock(&sb), move |req| match req {
            Request::HasSealedPassword { .. } => Response::HasPassword(true),
            // An older daemon predating KeyringMetadata rejects it with
            // "bad request" and omits `kind` in its KeyringInfo reply.
            Request::KeyringMetadata { .. } if armed.is_none() => {
                Response::Error("bad request".into())
            }
            Request::KeyringMetadata { .. } | Request::KeyringInfo { .. } => {
                Response::KeyringInfo {
                    armed: true,
                    policy: None,
                    pcrs: Vec::new(),
                    drifted: None,
                    kind: armed,
                }
            }
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("unexpected request".into()),
        });
        let mut command = sb.cmd(&["reseal", "--user", user]);
        command.env("IRLUME_OS_RELEASE", sb.path("os-release"));
        let (code, out, err) = run_stdin(&mut command, "hunter2\n");
        (code, out, err, sealed(&log))
    };

    for (tag, armed, salt, want) in [
        (
            "lp",
            Some(K::LoginPassword),
            false,
            (Some(K::LoginPassword), false),
        ),
        (
            "lp-kde",
            Some(K::LoginPassword),
            true,
            (Some(K::LoginPassword), false),
        ),
        (
            "kk",
            Some(K::KdeWalletKey),
            true,
            (Some(K::KdeWalletKey), true),
        ),
    ] {
        let (code, out, err, sealed) = run_reseal(tag, armed, salt);
        assert_eq!(code, 0, "{tag}\n{out}\n{err}");
        assert!(out.contains("re-bound to current PCRs"), "{tag}: {out}");
        assert_eq!(sealed, [want], "{tag}");
    }

    // Legacy fallback KeyringInfo with `armed: true, kind: None` must refuse
    // before prompting instead of sealing with `kind: None`.
    let (code, out, err, sealed) = run_reseal("older", None, false);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("cannot read or identify") && err.contains("Nothing was sealed"),
        "{err}"
    );
    assert!(!out.contains("Re-binding"), "asked for a password: {out}");
    assert!(sealed.is_empty());

    let (code, out, err, sealed) = run_reseal("kk-no-salt", Some(K::KdeWalletKey), false);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("armed with a KDE wallet key") && err.contains("Nothing was sealed"),
        "{err}"
    );
    assert!(!out.contains("Re-binding"), "asked for a password: {out}");
    assert!(sealed.is_empty());
}

/// On NixOS the module owns the PAM stacks, so `login enable`, `disable` and
/// `reconcile` change nothing and name `services.irlume.pam.services`
/// instead. They refuse before the root check, the PAM lock and the camera
/// reading. The fake daemon answers, so even a build without the refusal
/// reads capabilities from it and never probes a camera.
#[test]
fn login_changes_on_nixos_name_the_module_and_touch_nothing() {
    let sb = Sandbox::new("login-nixos");
    std::fs::write(sb.path("os-release"), NIXOS_OS_RELEASE).unwrap();
    serve(&sock(&sb), |req| match req {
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
            debug_logging_active: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let lock = sb.pam_lock();
    let mut cases: Vec<(&[&str], i32)> =
        vec![(&["login", "enable"], 1), (&["login", "disable"], 1)];
    // Unprivileged, a build without the refusal cannot write a PAM stack; as
    // root it could, so the writing forms run only unprivileged.
    if !is_root() {
        cases.extend([
            (&["login", "enable", "--apply"][..], 1),
            (
                &["login", "enable", "--with-sudo", "--with-polkit", "--apply"],
                1,
            ),
            (&["login", "disable", "--apply"], 1),
            (&["login", "reconcile"], 0),
        ]);
    }
    for (args, want) in cases {
        let (code, out, err) = run(sb
            .cmd(args)
            .env("IRLUME_OS_RELEASE", sb.path("os-release"))
            .env("IRLUME_PAM_LOCK", &lock));
        assert_eq!(code, want, "{args:?}\n{out}\n{err}");
        assert!(
            err.contains("services.irlume.pam.services") && err.contains("docs/user/NIXOS.md"),
            "{args:?}: {err}"
        );
        assert!(!out.contains("DRY RUN"), "{args:?} planned a change: {out}");
        assert!(!lock.exists(), "{args:?} took the PAM lock");
    }
}

/// `--force` is a person overriding a refusal (`enable` rebuilding overrides
/// an administrator edited, `disable` going ahead although a keyring token
/// depends on it), so only those two take it: the unattended reconcile and a
/// status read refuse it with a usage error before anything is read or locked.
#[test]
fn login_force_is_refused_outside_enable_and_disable() {
    let sb = Sandbox::new("login-force-scope");
    let lock = sb.pam_lock();
    for args in [
        &["login", "reconcile", "--force"][..],
        &["login", "status", "--force"],
        &["login", "--force"],
    ] {
        let (code, out, err) = run(sb.cmd(args).env("IRLUME_PAM_LOCK", &lock));
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert!(
            err.contains("--force applies to login enable and disable only"),
            "{err}"
        );
        assert!(!lock.exists(), "{args:?} took the PAM lock");
    }
    // `disable` takes it without a note, and the run goes on (a dry run
    // here, which reads PAM files and writes nothing).
    let (_, out, err) = run(sb
        .cmd(&["login", "disable", "--force"])
        .env("IRLUME_PAM_LOCK", &lock));
    assert!(!err.contains("note: --force"), "{out}\n{err}");
    assert!(out.contains("DRY RUN"), "{out}\n{err}");
    assert!(!lock.exists(), "a dry run takes no lock");
}

/// `--adjust-jumps` is a person agreeing to a change of a numeric jump in a
/// line irlume did not write, so, like `--force`, only `login enable` and
/// `login disable` take it: the unattended reconcile, a status read and a
/// bare `login` refuse it with a usage error before anything is read or
/// locked, rather than run without it.
#[test]
fn login_adjust_jumps_is_refused_outside_enable_and_disable() {
    let sb = Sandbox::new("login-adjust-jumps-scope");
    let lock = sb.pam_lock();
    for args in [
        &["login", "reconcile", "--adjust-jumps"][..],
        &["login", "status", "--adjust-jumps"],
        &["login", "--adjust-jumps"],
    ] {
        let (code, out, err) = run(sb.cmd(args).env("IRLUME_PAM_LOCK", &lock));
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert!(
            err.contains("--adjust-jumps applies to login enable and disable only"),
            "{err}"
        );
        assert!(
            err.contains("[--adjust-jumps]"),
            "the usage names it: {err}"
        );
        assert!(!lock.exists(), "{args:?} took the PAM lock");
    }
    // `disable` takes it, and the run goes on (a dry run here, which reads
    // PAM files and writes nothing).
    let (_, out, err) = run(sb
        .cmd(&["login", "disable", "--adjust-jumps"])
        .env("IRLUME_PAM_LOCK", &lock));
    assert!(
        !err.contains("applies to login enable and disable only"),
        "{out}\n{err}"
    );
    assert!(out.contains("DRY RUN"), "{out}\n{err}");
    assert!(!lock.exists(), "a dry run takes no lock");
}

/// Without `IRLUME_PAM_LOCK`, the PAM lock is `pam.lock` in the root-only
/// `/run/irlume`. `/run/lock/irlume-pam.lock`, the lock earlier releases
/// created at 0644, is taken too: created at 0600 when it is missing, and one
/// an earlier release left loses its group and other permissions. The
/// namespace's `/run` is its own tmpfs, with a sandbox directory at
/// `/run/lock`.
#[test]
fn the_pam_lock_is_kept_where_only_root_can_open_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut sb = Sandbox::new("pam-lock-place");
    sb.hidden = vec!["/etc/pam.d", "/usr/lib/pam.d"];
    let run_lock = sb.path("run-lock");
    std::fs::create_dir(&run_lock).unwrap();
    let legacy = run_lock.join("irlume-pam.lock");
    let reconcile = |sb: &Sandbox| {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            &["login", "reconcile"],
            &[],
            &sb.hidden,
            &[(&run_lock, "/run/lock")],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release")))
    };

    let (code, out, err) = reconcile(&sb);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!err.contains("cannot serialise"), "{err}");
    let mode = std::fs::symlink_metadata(&legacy)
        .expect("the lock of earlier releases was not created")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        mode, 0o600,
        "the lock of earlier releases was created {mode:o}"
    );

    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, out, err) = reconcile(&sb);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!err.contains("cannot serialise"), "{err}");
    let mode = std::fs::metadata(&legacy).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "an earlier release's lock kept mode {mode:o}");
}

/// The harness can bind a fixture directory at a system path the host does
/// not have (Debian and Ubuntu ship no `/usr/lib/pam.d`), without hiding the
/// parent's other entries. Proved with a path no host has.
#[test]
fn the_namespace_binds_a_directory_the_host_lacks() {
    let sb = Sandbox::new("bind-missing");
    let fixture = sb.path("probe");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("marker"), "bound\n").unwrap();
    let destination = "/usr/lib/irlume-test-bind-probe";
    assert!(!std::path::Path::new(destination).exists());
    let sibling = std::fs::read_dir("/usr/lib")
        .unwrap()
        .flatten()
        .find(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .expect("a directory under /usr/lib")
        .path();
    let script = format!(
        "read line < {destination}/marker && [ \"$line\" = bound ] && [ -d {} ] && \
         echo ok > {destination}/written",
        sibling.display()
    );
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &["-c", &script],
        &[],
        &[],
        &[(&fixture, destination)],
    )
    .output()
    .expect("spawn the namespace");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.join("written")).unwrap(),
        "ok\n",
        "the bind is writable"
    );
}

/// The same bind below a parent with thousands of entries. Re-binding each
/// host entry took three bubblewrap arguments per entry and failed past
/// bubblewrap's 9000 on hosts whose `/usr/lib` holds 5000 to 6000 entries
/// (the Arch nightly runner); the rebuilt parent must keep every entry
/// reachable at a constant argument count.
#[test]
fn the_namespace_binds_below_a_parent_with_thousands_of_entries() {
    let sb = Sandbox::new("bind-wide-parent");
    let parent =
        std::env::temp_dir().join(format!("irlume-cli-it-wide-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(parent.join("kept-dir")).unwrap();
    for i in 0..4000 {
        std::fs::write(parent.join(format!("entry-{i}")), "host\n").unwrap();
    }
    // A host symlink whose relative target leaves the parent, as
    // `/usr/lib/ld-linux.so.2 -> ../lib32/ld-linux.so.2` does, must still
    // resolve from the parent.
    let sibling =
        std::env::temp_dir().join(format!("irlume-cli-it-wide-sibling-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sibling);
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(sibling.join("target"), "sibling\n").unwrap();
    std::os::unix::fs::symlink(
        std::path::Path::new("..")
            .join(sibling.file_name().unwrap())
            .join("target"),
        parent.join("escape"),
    )
    .unwrap();
    // And one deeper in a host directory that climbs above the parent, as
    // `/usr/lib/bfd-plugins/liblto_plugin.so -> ../../libexec/...` does.
    std::os::unix::fs::symlink(
        std::path::Path::new("../..")
            .join(sibling.file_name().unwrap())
            .join("target"),
        parent.join("kept-dir").join("deep-escape"),
    )
    .unwrap();
    let fixture = sb.path("probe");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("marker"), "bound\n").unwrap();
    let destination = parent.join("probe");
    let dest = destination.to_str().unwrap();
    let wide = parent.display();
    // Shell builtins only: the namespace's /usr/bin holds just the shell.
    let script = format!(
        "set -- {wide}/*; [ $# = 4003 ] || {{ echo \"$# entries\" >&2; exit 1; }}; \
         read line < {dest}/marker && [ \"$line\" = bound ] && \
         read host < {wide}/entry-3999 && [ \"$host\" = host ] && [ -d {wide}/kept-dir ] && \
         read far < {wide}/escape && [ \"$far\" = sibling ] && \
         read deep < {wide}/kept-dir/deep-escape && [ \"$deep\" = sibling ] && \
         echo ok > {dest}/written"
    );
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &["-c", &script],
        &[],
        &[],
        &[(&fixture, dest)],
    )
    .output()
    .expect("spawn the namespace");
    let _ = std::fs::remove_dir_all(&parent);
    let _ = std::fs::remove_dir_all(&sibling);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.join("written")).unwrap(),
        "ok\n"
    );
}

/// Missing destinations whose parents nest, as `/etc/pam.d` and
/// `/etc/systemd/system` do on a host that has neither: the outer parent is
/// rebuilt first and keeps a real directory for the inner one, so the inner
/// rebuild has somewhere to mount and both binds land.
#[test]
fn the_namespace_binds_below_nested_missing_parents() {
    let sb = Sandbox::new("bind-nested-parents");
    let outer = std::env::temp_dir().join(format!(
        "irlume-cli-it-nested-parent-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&outer);
    std::fs::create_dir_all(outer.join("inner")).unwrap();
    std::fs::write(outer.join("inner").join("kept"), "inner\n").unwrap();
    std::fs::write(outer.join("kept"), "outer\n").unwrap();
    let (first, second) = (sb.path("first"), sb.path("second"));
    for (dir, text) in [(&first, "first\n"), (&second, "second\n")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), text).unwrap();
    }
    let top = outer.join("probe");
    let nested = outer.join("inner").join("probe");
    let (top, nested) = (top.to_str().unwrap(), nested.to_str().unwrap());
    let o = outer.display();
    let script = format!(
        "read a < {top}/marker && [ \"$a\" = first ] && \
         read b < {nested}/marker && [ \"$b\" = second ] && \
         read c < {o}/kept && [ \"$c\" = outer ] && \
         read d < {o}/inner/kept && [ \"$d\" = inner ]"
    );
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &["-c", &script],
        &[],
        &[],
        &[(&first, top), (&second, nested)],
    )
    .output()
    .expect("spawn the namespace");
    let _ = std::fs::remove_dir_all(&outer);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// An installed irlume package on the developer's host (such as
/// `/usr/share/irlume/backend-activation-v1.json`) must not leak through the
/// read-only host root bind, while explicit binds onto or inside a hidden
/// directory must still land on both installed and clean hosts.
#[test]
fn the_namespace_hides_installed_irlume_directories_without_breaking_binds() {
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let sb = Sandbox::new("hide-installed-irlume");
    let hide_check = r#"
        for d in /usr/share/irlume /usr/local/share/irlume /usr/lib/irlume /etc/irlume; do
            [ -d "$d" ] || continue
            set -- "$d"/* "$d"/.[!.]* "$d"/..?*
            for entry do
                if [ -e "$entry" ] || [ -L "$entry" ]; then
                    echo "leaked host entry: $entry" >&2
                    exit 1
                fi
            done
        done
    "#;
    let output =
        support::isolated_root_command(&sb.root, "/usr/bin/sh", &["-c", hide_check], &[], &[], &[])
            .output()
            .expect("spawn the namespace");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (share_fixture, etc_fixture) = (sb.path("share-fixture"), sb.path("etc-fixture"));
    for dir in [&share_fixture, &etc_fixture] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), "bound\n").unwrap();
    }
    let direct_bind_check = r#"
        read a < /usr/share/irlume/marker && [ "$a" = bound ] &&
        read b < /etc/irlume/marker && [ "$b" = bound ] &&
        [ ! -e /usr/share/irlume/backend-activation-v1.json ] &&
        [ ! -e /etc/irlume/inference-backend-v1.json ] &&
        echo ok > /usr/share/irlume/written &&
        echo ok > /etc/irlume/written
    "#;
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &["-c", direct_bind_check],
        &[],
        &[],
        &[
            (&share_fixture, "/usr/share/irlume"),
            (&etc_fixture, "/etc/irlume"),
        ],
    )
    .output()
    .expect("spawn the namespace with direct binds");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(share_fixture.join("written")).unwrap(),
        "ok\n"
    );
    assert_eq!(
        std::fs::read_to_string(etc_fixture.join("written")).unwrap(),
        "ok\n"
    );

    let host_dir = TempDir(std::env::temp_dir().join(format!(
        "irlume-cli-it-hidden-parent-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&host_dir.0);
    std::fs::create_dir_all(host_dir.0.join("existing")).unwrap();
    std::fs::write(host_dir.0.join("backend-activation-v1.json"), "host\n").unwrap();
    std::fs::write(host_dir.0.join("existing/host-file"), "host\n").unwrap();
    let (missing_sub, existing_sub, deep_sub) = (
        sb.path("missing-sub"),
        sb.path("existing-sub"),
        sb.path("deep-sub"),
    );
    for (dir, label) in [
        (&missing_sub, "missing\n"),
        (&existing_sub, "existing\n"),
        (&deep_sub, "deep\n"),
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), label).unwrap();
    }
    let missing_dest = host_dir.0.join("missing-sub");
    let existing_dest = host_dir.0.join("existing");
    let deep_dest = host_dir.0.join("deep/nested");
    let nested_check = "[ ! -e \"$1/backend-activation-v1.json\" ] && \
         [ ! -e \"$1/existing/host-file\" ] && \
         read m < \"$1/missing-sub/marker\" && [ \"$m\" = missing ] && \
         read e < \"$1/existing/marker\" && [ \"$e\" = existing ] && \
         read d < \"$1/deep/nested/marker\" && [ \"$d\" = deep ] && \
         echo ok > \"$1/missing-sub/written\"";
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &["-c", nested_check, "_", host_dir.0.to_str().unwrap()],
        &[],
        &[host_dir.0.to_str().unwrap()],
        &[
            (&missing_sub, missing_dest.to_str().unwrap()),
            (&existing_sub, existing_dest.to_str().unwrap()),
            (&deep_sub, deep_dest.to_str().unwrap()),
        ],
    )
    .output()
    .expect("spawn the namespace with binds inside a hidden dir");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(missing_sub.join("written")).unwrap(),
        "ok\n"
    );

    // Rebuilding an ancestor of a hidden directory must keep intermediate
    // ancestors real directories rather than symlinks into HOST_VIEW so
    // --tmpfs mounts on a real directory on both Arch and Ubuntu bubblewrap.
    let ancestor_root = TempDir(std::env::temp_dir().join(format!(
        "irlume-test-ancestor-rebuild-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&ancestor_root.0);
    std::fs::create_dir_all(ancestor_root.0.join("deep/hidden")).unwrap();
    std::fs::write(ancestor_root.0.join("deep/hidden/secret"), "host\n").unwrap();
    std::fs::write(ancestor_root.0.join("deep/keep"), "kept\n").unwrap();
    let ancestor_bind = sb.path("ancestor-missing-bind");
    std::fs::create_dir_all(&ancestor_bind).unwrap();
    std::fs::write(ancestor_bind.join("marker"), "ancestor-ok\n").unwrap();
    let missing_sibling = ancestor_root.0.join("missing-sibling");
    let nested_hidden = ancestor_root.0.join("deep/hidden");
    let ancestor_script = "read m < \"$1/missing-sibling/marker\" && [ \"$m\" = ancestor-ok ] && \
        [ ! -L \"$1/deep\" ] && [ -d \"$1/deep\" ] && \
        read k < \"$1/deep/keep\" && [ \"$k\" = kept ] && \
        [ ! -e \"$1/deep/hidden/secret\" ]";
    let output = support::isolated_root_command(
        &sb.root,
        "/usr/bin/sh",
        &[
            "-c",
            ancestor_script,
            "_",
            ancestor_root.0.to_str().unwrap(),
        ],
        &[],
        &[nested_hidden.to_str().unwrap()],
        &[(&ancestor_bind, missing_sibling.to_str().unwrap())],
    )
    .output()
    .expect("spawn the namespace with a missing bind rebuilding an ancestor of a hidden dir");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The lines of a PAM file that are irlume's, sorted: what reconcile's
/// maintenance step must carry over when it rebuilds an override.
fn irlume_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| l.contains("pam_irlume.so") || l.contains("# irlume-landing"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    lines.sort();
    lines
}

/// A sandbox whose `plasmalogin` stack holds the login recipe of an earlier
/// release, under the marker that has `login reconcile` examine it.
struct LegacyLogin {
    sb: Sandbox,
    etc: PathBuf,
    vendor: PathBuf,
}

impl LegacyLogin {
    const BASE: &'static str = "auth required pam_nologin.so\nauth include system-auth\naccount include system-auth\nsession include system-auth\n";

    /// `managed`: the stack is irlume's override of the vendor file. `face`:
    /// it holds the face line, where the fingerprint method holds the reseal
    /// lines alone. `admin`: lines an administrator put above the rest.
    fn new(tag: &str, managed: bool, face: bool, admin: &str) -> Self {
        let old = "auth required pam_nologin.so\nauth sufficient pam_irlume.so unseal ondemand kr\nauth include system-auth\nauth optional pam_irlume.so reseal\naccount include system-auth\nsession include system-auth\nsession optional pam_irlume.so reseal\n";
        let old = if face {
            old.to_owned()
        } else {
            old.replace("auth sufficient pam_irlume.so unseal ondemand kr\n", "")
        };
        Self::with_stack(tag, managed, face, &format!("{admin}{old}"))
    }

    /// As [`Self::new`], with the whole stack given.
    fn with_stack(tag: &str, managed: bool, face: bool, old: &str) -> Self {
        use sha2::{Digest as _, Sha256};
        let mut sb = Sandbox::new(tag);
        sb.hide_system_units();
        sb.fake_tool("semodule", "exit 0");
        sb.fake_tool("systemctl", "exit 0");
        sb.fake_tool("restorecon", "exit 0");
        sb.fake_tool("fprintd-list", "exit 0");
        sb.fake_tool("fprintd-verify", "exit 0");
        sb.fake_tool(
            "busctl",
            if face {
                "exit 1"
            } else {
                "printf '/net/reactivated/Fprint/Device/0\\n'"
            },
        );
        let etc = sb.path("pam-etc");
        let vendor = sb.path("pam-vendor");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&vendor).unwrap();
        if !face {
            std::fs::write(sb.path("cfg/method"), "fingerprint\n").unwrap();
        }
        std::fs::write(vendor.join("system-auth"), "auth required pam_unix.so\naccount required pam_permit.so\nsession optional pam_permit.so\n").unwrap();
        std::fs::write(vendor.join("plasmalogin"), Self::BASE).unwrap();
        let current = if managed {
            let digest: String = Sha256::digest(Self::BASE.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("# irlume: created from /usr/lib/pam.d/plasmalogin; delete this file to restore the vendor copy\n# irlume: override v1 vendor-sha256={digest} body-sha256={digest}\n{old}")
        } else {
            old.to_owned()
        };
        std::fs::write(etc.join("plasmalogin"), current).unwrap();
        std::fs::write(
            sb.path("state/login.wired"),
            "with_sudo=false\nwith_polkit=false\nwith_lock=false\nface_lock_intent=false\n",
        )
        .unwrap();
        serve(&sock(&sb), |req| match req {
            Request::Health => Response::Health {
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
            _ => Response::Error("unexpected request".into()),
        });
        Self { sb, etc, vendor }
    }

    /// `irlume login reconcile` as root: exit code, stdout, stderr.
    fn reconcile(&self) -> (i32, String, String) {
        self.run(&["login", "reconcile"])
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let pam_security = support::stub_pam_security_dir(&self.sb.root);
        let mut hidden = self.sb.hidden.clone();
        hidden.extend_from_slice(&support::PAM_SECURITY_DIRS);
        run(support::isolated_root_command(
            &self.sb.root,
            BIN,
            args,
            &[
                "semodule",
                "systemctl",
                "restorecon",
                "fprintd-list",
                "fprintd-verify",
                "busctl",
            ],
            &hidden,
            &[
                (&self.etc, "/etc/pam.d"),
                (&self.vendor, "/usr/lib/pam.d"),
                (&self.sb.path("cfg"), "/etc/irlume"),
                (&pam_security, "/usr/lib/security"),
            ],
        )
        .env("IRLUME_OS_RELEASE", self.sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", self.sb.pam_lock()))
    }

    fn stack(&self) -> String {
        std::fs::read_to_string(self.etc.join("plasmalogin")).unwrap()
    }
}

#[test]
fn login_enable_reports_a_recipe_write_failure_after_wiring() {
    let login = LegacyLogin::new("enable-recipe-error", false, true, "");
    let marker = login.sb.path("state/login.wired");
    let recipe = login.sb.path("cfg/login-recipes.json");
    std::fs::remove_file(&marker).unwrap();
    std::fs::write(login.etc.join("plasmalogin"), LegacyLogin::BASE).unwrap();
    std::fs::create_dir(&recipe).unwrap();

    let (code, out, err) = login.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("could not write /etc/irlume/login-recipes.json"),
        "{err}"
    );
    assert!(login.stack().contains("pam_irlume.so unseal"));
    assert!(marker.is_file(), "the applied wiring retains self-heal");
    assert!(!out.contains("[login] done"), "{out}");
    assert!(err.contains("Password remains the fallback"), "{err}");

    std::fs::remove_dir(&recipe).unwrap();
    let (code, out, err) = login.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let record = std::fs::read_to_string(&recipe).unwrap();
    assert!(record.contains(r#""service":"plasmalogin""#), "{record}");
}

#[test]
fn login_disable_reports_a_recipe_removal_failure_without_rearming_reconcile() {
    let login = LegacyLogin::new("disable-recipe-error", false, true, "");
    let marker = login.sb.path("state/login.wired");
    let recipe = login.sb.path("cfg/login-recipes.json");
    std::fs::create_dir(&recipe).unwrap();

    let (code, out, err) = login.run(&["login", "disable", "--apply"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("could not remove /etc/irlume/login-recipes.json"),
        "{err}"
    );
    assert_eq!(login.stack(), LegacyLogin::BASE);
    assert!(!marker.exists(), "successful unwiring clears self-heal");
    assert!(!out.contains("[login] done"), "{out}");
    assert!(err.contains("Password remains the fallback"), "{err}");

    let (code, out, err) = login.reconcile();
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(login.stack(), LegacyLogin::BASE);
    assert!(!marker.exists());
}

#[test]
fn login_reconcile_reports_a_recipe_write_failure_after_repair() {
    let login = LegacyLogin::new("reconcile-recipe-error", false, true, "");
    let marker = login.sb.path("state/login.wired");
    std::fs::create_dir(login.sb.path("cfg/login-recipes.json")).unwrap();

    let (code, out, err) = login.reconcile();
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("could not write /etc/irlume/login-recipes.json"),
        "{err}"
    );
    let stack = login.stack();
    assert!(stack.contains("defer_wallet") && stack.contains("auth include system-auth"));
    assert!(marker.is_file(), "existing self-heal intent is retained");
    assert!(!out.contains("[login] done"), "{out}");
    assert!(err.contains("Password remains the fallback"), "{err}");
}

/// What `login reconcile` prints when it acts on a login stack for its
/// recipe alone, and the part every re-apply line shares.
const EARLIER_RECIPE: &str = "a login stack holds an earlier irlume recipe";
const REAPPLYING: &str = "re-applying irlume wiring";

#[test]
fn login_reconcile_upgrades_legacy_wallet_arguments_without_moving_gates() {
    for (managed, face, edited) in [
        (false, true, false),
        (true, true, false),
        (false, false, false),
        (true, false, false),
        (true, true, true),
        (true, false, true),
    ] {
        let admin = if edited {
            "auth required pam_local_policy.so\n"
        } else {
            ""
        };
        let login = LegacyLogin::new(
            &format!("wallet-upgrade-{managed}-{face}-{edited}"),
            managed,
            face,
            admin,
        );
        let (code, out, err) = login.reconcile();
        assert_eq!(code, 0, "{out}\n{err}");
        assert!(err.contains(EARLIER_RECIPE), "{out}\n{err}");
        let after = login.stack();
        assert_eq!(
            after.contains("defer_wallet"),
            face,
            "legacy recipe was not upgraded: {after}\n{err}"
        );
        // The attempt boundary is the first authentication line and names
        // the service that owns the file.
        let first_auth = after
            .lines()
            .find(|line| line.starts_with("auth"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        assert_eq!(
            first_auth,
            [
                "auth",
                "optional",
                "pam_irlume.so",
                "begin",
                "reseal",
                "service=plasmalogin"
            ],
            "managed={managed}, face={face}\n{after}\n{out}\n{err}"
        );
        let gate = after.find("auth required pam_nologin.so").unwrap();
        if face {
            let face_at = after.find("pam_irlume.so unseal").unwrap();
            assert!(
                gate < face_at,
                "the required gate must stay before face authentication"
            );
            if edited {
                assert!(after.find("auth required pam_local_policy.so").unwrap() < face_at);
            }
        }
        assert_eq!(
            std::fs::read_to_string(login.vendor.join("plasmalogin")).unwrap(),
            LegacyLogin::BASE
        );
        let (code, out, err) = login.reconcile();
        assert_eq!(code, 0, "{out}\n{err}");
        assert!(
            !err.contains(REAPPLYING),
            "the upgraded stack must read as current: {out}\n{err}"
        );
        assert_eq!(
            login.stack(),
            after,
            "second reconciliation must not rewrite"
        );
    }
}

/// A login stack the writer declines to change keeps its earlier recipe:
/// reconcile leaves the file byte for byte, succeeds, and examines the stack
/// again on its next run. Here an administrator's override holds the face
/// line above a line of its own and has no auth reseal line, so the recipe's
/// lines have no place to take without moving past that line.
#[test]
fn login_reconcile_keeps_a_login_stack_the_writer_declines() {
    let login = LegacyLogin::with_stack(
        "wallet-upgrade-declined",
        true,
        true,
        "auth sufficient pam_irlume.so unseal ondemand kr\nauth required pam_local_policy.so\nauth required pam_nologin.so\nauth include system-auth\naccount include system-auth\nsession include system-auth\nsession optional pam_irlume.so reseal\n",
    );
    let before = login.stack();
    for run in 0..2 {
        let (code, out, err) = login.reconcile();
        assert_eq!(code, 0, "run {run}: {out}\n{err}");
        assert!(err.contains(EARLIER_RECIPE), "run {run}: {out}\n{err}");
        assert!(
            out.contains(
                "/etc/pam.d/plasmalogin: kept as it is, because updating irlume's lines would \
                 move one of them past line 4, which irlume did not write"
            ),
            "run {run}: {out}\n{err}"
        );
        assert_eq!(login.stack(), before, "run {run}: {out}\n{err}");
    }
}

/// Upgrading an existing `ly` stack wired under the old `facefirst` profile
/// (even when `begin`, `reseal`, and `defer_wallet` are already current)
/// migrates it to `ondemand` during `irlume login reconcile`, and a second
/// reconcile is a no-op.
#[test]
fn login_reconcile_migrates_ly_facefirst_to_ondemand() {
    let login = LegacyLogin::with_stack(
        "ly-facefirst-to-ondemand",
        false,
        true,
        "auth optional pam_irlume.so begin reseal service=plasmalogin\nauth required pam_nologin.so\nauth sufficient pam_irlume.so unseal ondemand kr defer_wallet\nauth include system-auth\nauth optional pam_irlume.so reseal\naccount include system-auth\nsession include system-auth\nsession optional pam_irlume.so reseal\n",
    );
    let ly_path = login.etc.join("ly");
    std::fs::write(
        &ly_path,
        "#%PAM-1.0\n\
         auth optional pam_irlume.so begin reseal service=ly\n\
         auth sufficient pam_irlume.so unseal facefirst kr defer_wallet\n\
         auth include system-auth\n\
         auth optional pam_irlume.so reseal\n\
         account include system-auth\n\
         session include system-auth\n\
         session optional pam_irlume.so reseal\n",
    )
    .unwrap();

    let (code, out, err) = login.reconcile();
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(err.contains(EARLIER_RECIPE), "{out}\n{err}");
    let after = std::fs::read_to_string(&ly_path).unwrap();
    assert!(
        after.contains("pam_irlume.so unseal ondemand kr defer_wallet")
            && !after.contains("facefirst"),
        "reconcile must migrate ly from facefirst to ondemand:\n{after}\n{out}\n{err}"
    );

    let (code, out, err) = login.reconcile();
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        !err.contains(REAPPLYING),
        "second reconcile must not rewrite migrated ly:\n{out}\n{err}"
    );
    assert_eq!(std::fs::read_to_string(&ly_path).unwrap(), after);
}

/// `login reconcile` as root keeps irlume's own overrides in step with their
/// vendor files, and touches nothing else: a file an administrator edited
/// stays byte for byte, one written by an older release that still matches
/// its vendor copy only gains the tracking line, and one nobody edited is
/// rebuilt when its vendor file changes. These fixtures use the current
/// wallet argument and entry marker; legacy-recipe migration has its own regression above.
/// The intact check passes, so this
/// needs no daemon and runs no re-apply.
#[test]
fn login_reconcile_rewrites_only_the_override_whose_vendor_copy_changed() {
    let mut sb = Sandbox::new("reconcile-overrides");
    // The host's display manager must not point the check at a greeter the
    // fixture does not have.
    sb.hidden.push("/etc/systemd/system");
    let etc = sb.path("pam-etc");
    let vendor = sb.path("pam-vendor");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    for (name, content) in [
        ("password-auth", "auth required pam_unix.so\n"),
        ("postlogin", "session optional pam_permit.so\n"),
        ("system-auth", "auth required pam_unix.so\n"),
        ("common-auth", "auth required pam_unix.so\n"),
    ] {
        std::fs::write(vendor.join(name), content).unwrap();
    }
    let header = |service: &str| {
        format!(
            "# irlume: created from /usr/lib/pam.d/{service}; delete this file to restore the \
             vendor copy\n"
        )
    };

    // plasmalogin: written by an older irlume, with a line an admin added.
    let plasma_vendor = "auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\n\
auth        substack      password-auth\n\
-auth        optional      pam_kwallet5.so\n\
-auth        optional      pam_oo7.so\n\
auth        include       postlogin\n\
account     include       password-auth\n\
session     include       password-auth\n\
-session     optional      pam_kwallet5.so auto_start\n\
-session     optional      pam_oo7.so auto_start\n";
    let plasma = format!(
        "{}auth       optional                     pam_irlume.so begin reseal service=plasmalogin\n\
auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\n\
auth       [success=2 default=ignore]   pam_fprintd.so max-tries=1 timeout=15   # local\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand defer_wallet\n\
auth        substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so keyring\n\
auth       optional                     pam_irlume.so reseal\n\
-auth        optional      pam_kwallet5.so\n\
auth        include       postlogin\n\
account     include       password-auth\n\
session     include       password-auth\n\
session    optional                     pam_irlume.so reseal\n\
-session     optional      pam_kwallet5.so auto_start\n",
        header("plasmalogin")
    );

    // polkit-1: written by an older irlume, still matching its vendor copy.
    let polkit_vendor = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\nsession    include      system-auth\n";
    let polkit = format!(
        "{}#%PAM-1.0\n\
auth       [success=done new_authtok_reqd=done abort=die default=ignore]   pam_irlume.so\n\
auth       include      system-auth\n\
account    include      system-auth\n\
session    include      system-auth\n",
        header("polkit-1")
    );

    // sddm: the same, until its vendor file changes below.
    let sddm_vendor = "#%PAM-1.0\nauth     substack       common-auth\naccount  include        common-account\nsession  include        common-session\n";
    let sddm = format!(
        "{}#%PAM-1.0\n\
auth       optional                     pam_irlume.so begin reseal service=sddm\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand defer_wallet\n\
auth     substack       common-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so keyring\n\
auth       optional                     pam_irlume.so reseal\n\
account  include        common-account\n\
session  include        common-session\n\
session    optional                     pam_irlume.so reseal\n",
        header("sddm")
    );
    for (dir, name, text) in [
        (&vendor, "plasmalogin", plasma_vendor),
        (&vendor, "polkit-1", polkit_vendor),
        (&vendor, "sddm", sddm_vendor),
        (&etc, "plasmalogin", plasma.as_str()),
        (&etc, "polkit-1", polkit.as_str()),
        (&etc, "sddm", sddm.as_str()),
    ] {
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(
        sb.path("state/login.wired"),
        "with_sudo=false\nwith_polkit=true\nwith_lock=false\nface_lock_intent=false\n",
    )
    .unwrap();
    let reconcile = |sb: &Sandbox| {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            &["login", "reconcile"],
            &[],
            &sb.hidden,
            &[
                (&etc, "/etc/pam.d"),
                (&vendor, "/usr/lib/pam.d"),
                (&sb.path("cfg"), "/etc/irlume"),
            ],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()))
    };
    let read = |name: &str| std::fs::read_to_string(etc.join(name)).unwrap();
    let digest = |text: &str| {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let without_line_2 = |text: &str| {
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1);
        format!("{}\n", lines.join("\n"))
    };

    // The first run records the two files that match their vendor copies.
    let (code, out, err) = reconcile(&sb);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(read("plasmalogin"), plasma, "the edited file is untouched");
    for (name, old, vendor_text) in [
        ("polkit-1", &polkit, polkit_vendor),
        ("sddm", &sddm, sddm_vendor),
    ] {
        let now = read(name);
        assert_eq!(without_line_2(&now), *old, "{name}: no PAM line changed");
        assert!(
            now.lines().nth(1).unwrap().starts_with(&format!(
                "# irlume: override v1 vendor-sha256={} ",
                digest(vendor_text)
            )),
            "{name}: {now}"
        );
        assert!(
            err.contains(&format!(
                "[login] /etc/pam.d/{name}: recorded /usr/lib/pam.d/{name} in the override \
                 header; no PAM line changed"
            )),
            "{err}"
        );
    }
    assert!(!err.contains("plasmalogin"), "{err}");
    assert!(!err.contains("re-applying"), "no re-apply: {err}");

    // sddm's vendor file changes; only sddm follows it.
    let sddm_v2 = format!("{sddm_vendor}session  optional       pam_keyinit.so revoke\n");
    std::fs::write(vendor.join("sddm"), &sddm_v2).unwrap();
    let polkit_recorded = read("polkit-1");
    let sddm_recorded = read("sddm");
    let (code, out, err) = reconcile(&sb);
    assert_eq!(code, 0, "{out}\n{err}");
    let sddm_now = read("sddm");
    assert!(sddm_now.contains("pam_keyinit.so revoke"), "{sddm_now}");
    assert_eq!(irlume_lines(&sddm_now), irlume_lines(&sddm_recorded));
    assert!(
        sddm_now.lines().nth(1).unwrap().starts_with(&format!(
            "# irlume: override v1 vendor-sha256={} ",
            digest(&sddm_v2)
        )),
        "{sddm_now}"
    );
    assert!(
        err.contains(
            "[login] /etc/pam.d/sddm: rebuilt from /usr/lib/pam.d/sddm, which changed since \
             irlume created this override; irlume's lines keep their settings"
        ),
        "{err}"
    );
    assert_eq!(read("polkit-1"), polkit_recorded);
    assert_eq!(read("plasmalogin"), plasma);

    // Nothing is left to do.
    let (code, out, err) = reconcile(&sb);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!err.contains("[login] /etc/pam.d/"), "{err}");
    assert_eq!(read("sddm"), sddm_now);
    assert_eq!(read("polkit-1"), polkit_recorded);
    assert_eq!(read("plasmalogin"), plasma);
    assert_eq!(
        std::fs::read_to_string(vendor.join("sddm")).unwrap(),
        sddm_v2,
        "vendor files are never written"
    );
}

/// The run that adopts a missing marker (an upgrade, or a state directory
/// recovered without it) keeps irlume's overrides in step as a marked run
/// does, instead of leaving that to the next reconcile.
#[test]
fn login_reconcile_that_adopts_the_marker_maintains_overrides_too() {
    let mut sb = Sandbox::new("reconcile-adopt-overrides");
    sb.hidden.push("/etc/systemd/system");
    let etc = sb.path("pam-etc");
    let vendor = sb.path("pam-vendor");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    let sddm_vendor = "#%PAM-1.0\nauth     substack       common-auth\naccount  include        common-account\nsession  include        common-session\n";
    let sddm =
        "# irlume: created from /usr/lib/pam.d/sddm; delete this file to restore the vendor copy\n\
#%PAM-1.0\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth     substack       common-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so keyring\n\
auth       optional                     pam_irlume.so reseal\n\
account  include        common-account\n\
session  include        common-session\n\
session    optional                     pam_irlume.so reseal\n";
    std::fs::write(vendor.join("sddm"), sddm_vendor).unwrap();
    std::fs::write(etc.join("sddm"), sddm).unwrap();
    assert!(!sb.path("state/login.wired").exists());
    let (code, out, err) = run(support::isolated_root_command(
        &sb.root,
        BIN,
        &["login", "reconcile"],
        &[],
        &sb.hidden,
        &[
            (&etc, "/etc/pam.d"),
            (&vendor, "/usr/lib/pam.d"),
            (&sb.path("cfg"), "/etc/irlume"),
        ],
    )
    .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
    .env("IRLUME_PAM_LOCK", sb.pam_lock()));
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        err.contains("adopted the existing face-login wiring"),
        "{err}"
    );
    assert!(
        err.contains(
            "[login] /etc/pam.d/sddm: recorded /usr/lib/pam.d/sddm in the override header; \
             no PAM line changed"
        ),
        "{err}"
    );
    let now = std::fs::read_to_string(etc.join("sddm")).unwrap();
    assert!(
        now.lines()
            .nth(1)
            .unwrap()
            .starts_with("# irlume: override v1 vendor-sha256="),
        "{now}"
    );
}

/// The auth line `n` modules after the first auth line containing `needle`:
/// where a `default=n` on that line lands.
fn auth_lands_after(text: &str, needle: &str, n: usize) -> String {
    let chain: Vec<&str> = text
        .lines()
        .filter(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            first.trim_start_matches('-') == "auth"
        })
        .collect();
    let at = chain
        .iter()
        .position(|l| l.contains(needle))
        .expect("the jump line");
    chain.get(at + n + 1).map_or("(end)", |l| l).to_string()
}

/// `login disable --apply` as root on an override with an administrator's
/// failure jump above irlume's face line (`default=1` skips the face line and
/// lands on the password stack). The run keeps inactive lines in irlume's
/// places, so the jump still lands on the password stack.
#[test]
fn login_disable_keeps_a_failure_jump_on_the_password_stack() {
    let mut sb = Sandbox::new("disable-fail-jump");
    sb.hide_system_units();
    let etc = sb.path("pam-etc");
    let vendor = sb.path("pam-vendor");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    let plasma_vendor = "auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\n\
auth        substack      password-auth\n\
-auth        optional      pam_gnome_keyring.so\n\
-auth        optional      pam_kwallet5.so\n\
auth        include       postlogin\n\
account     include       password-auth\n\
session     include       password-auth\n\
-session     optional      pam_kwallet5.so auto_start\n";
    let fail_jump = "auth       [success=done default=1]   pam_fprintd.so max-tries=1   # local";
    let plasma = format!(
        "# irlume: created from /usr/lib/pam.d/plasmalogin; delete this file to restore the \
         vendor copy\n\
auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\n\
{fail_jump}\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth        substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so keyring\n\
auth       optional                     pam_irlume.so reseal\n\
-auth        optional      pam_gnome_keyring.so\n\
-auth        optional      pam_kwallet5.so\n\
auth        include       postlogin\n\
account     include       password-auth\n\
session     include       password-auth\n\
session    optional                     pam_irlume.so reseal\n\
-session     optional      pam_kwallet5.so auto_start\n"
    );
    std::fs::write(vendor.join("plasmalogin"), plasma_vendor).unwrap();
    std::fs::write(etc.join("plasmalogin"), &plasma).unwrap();
    let password = "auth        substack      password-auth";
    assert_eq!(auth_lands_after(&plasma, "pam_fprintd.so", 1), password);
    // On a Fedora host disable also removes the SELinux module; a semodule
    // that lists nothing reports it not loaded.
    sb.fake_tool("semodule", "exit 0");
    let units = sb.path("units");
    std::fs::create_dir_all(&units).unwrap();
    let unit = units.join("irlumed.service");
    std::fs::write(&unit, "[Service]\nExecStart=/usr/bin/irlumed\n").unwrap();
    let disable = || {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            &["login", "disable", "--apply"],
            &["semodule"],
            &sb.hidden,
            &[
                (&etc, "/etc/pam.d"),
                (&vendor, "/usr/lib/pam.d"),
                (&units, "/etc/systemd/system"),
                (&sb.path("cfg"), "/etc/irlume"),
            ],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()))
    };
    // Missing manager evidence must still protect an installed daemon's
    // unknown store, even when this fixture's default store is empty.
    let (code, out, err) = disable();
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("store selection is unknown"), "{out}\n{err}");
    assert_eq!(
        std::fs::read_to_string(etc.join("plasmalogin")).unwrap(),
        plasma
    );
    std::fs::remove_file(unit).unwrap();
    let (code, out, err) = disable();
    assert_eq!(code, 0, "{out}\n{err}");
    let after = std::fs::read_to_string(etc.join("plasmalogin")).unwrap();
    assert!(
        !after
            .lines()
            .any(|l| l.split('#').next().unwrap().contains("pam_irlume.so")),
        "no live irlume line: {after}"
    );
    assert!(after.contains(fail_jump), "{after}");
    assert_eq!(
        auth_lands_after(&after, "pam_fprintd.so", 1),
        password,
        "{after}"
    );
    assert!(
        out.contains("/etc/pam.d/plasmalogin: turned irlume's lines into inactive"),
        "{out}\n{err}"
    );
    assert_eq!(
        std::fs::read_to_string(vendor.join("plasmalogin")).unwrap(),
        plasma_vendor,
        "vendor files are never written"
    );
}

/// `login disable --apply` as root on a `sudo` stack irlume edits in place
/// (no vendor copy, as on Debian), where a rule that ends in `\` sits
/// directly above irlume's line, with and without a backup that no longer
/// matches it. PAM joins that rule with irlume's line, and taking the line
/// out would join it with `@include common-auth`, so the stack stays byte
/// for byte and the run exits 1 and says why.
#[test]
fn login_disable_keeps_an_in_place_stack_with_a_continued_line() {
    let stock = "#%PAM-1.0\n\nsession    required   pam_limits.so\n\n@include common-auth\n\
                 @include common-account\n@include common-session-noninteractive\n";
    let sudo = "#%PAM-1.0\n\nsession    required   pam_limits.so\n\n\
                auth       required   pam_faillock.so preauth \\\n\
                auth       sufficient                   pam_irlume.so\n\
                @include common-auth\n@include common-account\n\
                @include common-session-noninteractive\n";
    for with_backup in [false, true] {
        let mut sb = Sandbox::new(if with_backup {
            "disable-continued-bak"
        } else {
            "disable-continued"
        });
        sb.hidden.push("/etc/systemd/system");
        let etc = sb.path("pam-etc");
        let vendor = sb.path("pam-vendor");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::write(etc.join("sudo"), sudo).unwrap();
        if with_backup {
            std::fs::write(etc.join("sudo.pre-irlume"), stock).unwrap();
        }
        sb.fake_tool("semodule", "exit 0");
        let (code, out, err) = run(support::isolated_root_command(
            &sb.root,
            BIN,
            &["login", "disable", "--apply"],
            &["semodule"],
            &sb.hidden,
            &[(&etc, "/etc/pam.d"), (&vendor, "/usr/lib/pam.d")],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()));
        assert_eq!(code, 1, "{out}\n{err}");
        assert_eq!(std::fs::read_to_string(etc.join("sudo")).unwrap(), sudo);
        assert_eq!(
            std::fs::read_to_string(etc.join("sudo.pre-irlume")).ok(),
            with_backup.then(|| stock.to_string())
        );
        assert!(
            out.contains(
                "⚠ /etc/pam.d/sudo: kept as it is: a line in it ends in `\\`, which PAM joins \
                 with the next line, and irlume does not change such a file line by line; join \
                 those lines or take irlume's lines out by hand\n"
            ),
            "{out}\n{err}"
        );
        assert!(
            err.contains("[login] /etc/pam.d/sudo: not updated (see the ⚠ line above)"),
            "{out}\n{err}"
        );
    }
}

/// `login disable --apply` as root refuses while an account's GNOME keyring is
/// keyed to an irlume token and a login stack carries the session line that
/// delivers it: the stack stays byte for byte. `--force` goes ahead.
#[test]
fn login_disable_refuses_while_a_keyring_token_depends_on_it() {
    let mut sb = Sandbox::new("disable-token");
    sb.hide_system_units();
    let etc = sb.path("pam-etc");
    let vendor = sb.path("pam-vendor");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    let plasma_vendor = "auth        substack      password-auth\n\
account     include       password-auth\n\
session     include       password-auth\n";
    let plasma = "# irlume: created from /usr/lib/pam.d/plasmalogin; delete this file to restore \
the vendor copy\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth        substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so reseal\n\
account     include       password-auth\n\
session     include       password-auth\n\
session    optional                     pam_irlume.so reseal\n";
    std::fs::write(vendor.join("plasmalogin"), plasma_vendor).unwrap();
    std::fs::write(etc.join("plasmalogin"), plasma).unwrap();
    // A sealed GNOME keyring token for alice, in the keyring directory the
    // harness points irlume at. Only its kind is read.
    std::fs::write(
        sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    sb.fake_tool("semodule", "exit 0");
    let disable = |args: &[&str]| {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            args,
            &["semodule"],
            &sb.hidden,
            &[
                (&etc, "/etc/pam.d"),
                (&vendor, "/usr/lib/pam.d"),
                (&sb.path("cfg"), "/etc/irlume"),
            ],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()))
    };
    let (code, out, err) = disable(&["login", "disable", "--apply"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("login keyring of alice is keyed to an irlume-held token")
            && err.contains("token disarm is unavailable")
            && err.contains("does not migrate the keyrings or authorize token deletion")
            && err.contains("--force"),
        "{out}\n{err}"
    );
    assert_eq!(
        std::fs::read_to_string(etc.join("plasmalogin")).unwrap(),
        plasma,
        "a refused disable writes nothing"
    );
    // The dry run names the same refusal.
    let (code, _, err) = disable(&["login", "disable"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("keyring of alice"), "{err}");
    // A panel's disable has no --force: the machine API refuses it with its
    // own code, before anything is recorded or written.
    let (_, plan, err) = disable(&["login", "plan", "--action", "disable", "--json"]);
    let plan: serde_json::Value = serde_json::from_str(&plan).expect(&err);
    let plan_id = plan["data"]["plan_id"].as_str().expect("plan_id");
    let (code, applied, err) = disable(&[
        "login",
        "apply",
        "--action",
        "disable",
        "--plan-id",
        plan_id,
        "--json",
    ]);
    assert_eq!(code, 1, "{applied}\n{err}");
    let applied: serde_json::Value = serde_json::from_str(&applied).expect(&err);
    assert_eq!(applied["error"]["code"], "keyring-token-armed", "{applied}");
    assert_eq!(applied["error"]["retryable"], false, "{applied}");
    assert_eq!(
        std::fs::read_to_string(etc.join("plasmalogin")).unwrap(),
        plasma,
        "a refused machine disable writes nothing"
    );

    let (code, out, err) = disable(&["login", "disable", "--apply", "--force"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let live = std::fs::read_to_string(etc.join("plasmalogin")).unwrap_or_default();
    assert!(
        !live
            .lines()
            .any(|l| l.split('#').next().unwrap().contains("pam_irlume.so")),
        "no live irlume line: {live}"
    );
}

/// `login enable --apply` refuses too when the configuration no longer wants
/// a login stack that delivers a GNOME keyring token (here the daemon reports
/// no camera, so nothing wants face there), since unwiring it removes the
/// session line; `--force` goes ahead.
#[test]
fn login_enable_refuses_to_unwire_a_token_delivery() {
    let mut sb = Sandbox::new("enable-token");
    sb.hide_system_units();
    let etc = sb.path("pam-etc");
    let vendor = sb.path("pam-vendor");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    let plasma_vendor = "auth        substack      password-auth\n\
account     include       password-auth\n\
session     include       password-auth\n";
    let plasma = "# irlume: created from /usr/lib/pam.d/plasmalogin; delete this file to restore \
the vendor copy\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth        substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so reseal\n\
account     include       password-auth\n\
session     include       password-auth\n\
session    optional                     pam_irlume.so reseal\n";
    std::fs::write(vendor.join("plasmalogin"), plasma_vendor).unwrap();
    std::fs::write(etc.join("plasmalogin"), plasma).unwrap();
    std::fs::write(
        sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    serve(&sock(&sb), |req| match req {
        Request::Health => Response::Health {
            tier: "none".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: false,
            adapter: false,
            rgb_pad: None,
            ir_pad: None,
            version: String::new(),
            apparmor: None,
            split_trust: None,
            model_cache: None,
            capture_blocked: None,
            debug_logging_active: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    // Enabling where SELinux is on also loads the module and relabels the
    // socket.
    sb.fake_tool("semodule", "exit 0");
    sb.fake_tool("systemctl", "exit 0");
    sb.fake_tool("restorecon", "exit 0");
    let pam_security = support::stub_pam_security_dir(&sb.root);
    let mut enable_hidden = sb.hidden.clone();
    enable_hidden.extend_from_slice(&support::PAM_SECURITY_DIRS);
    let enable = |args: &[&str]| {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            args,
            &["semodule", "systemctl", "restorecon"],
            &enable_hidden,
            &[
                (&etc, "/etc/pam.d"),
                (&vendor, "/usr/lib/pam.d"),
                (&sb.path("cfg"), "/etc/irlume"),
                (&pam_security, "/usr/lib/security"),
            ],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()))
    };
    let (code, out, err) = enable(&["login", "enable", "--apply"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("login keyring of alice is keyed to an irlume-held token"),
        "{out}\n{err}"
    );
    assert_eq!(
        std::fs::read_to_string(etc.join("plasmalogin")).unwrap(),
        plasma,
        "a refused enable writes nothing"
    );
    let (code, out, err) = enable(&["login", "enable", "--apply", "--force"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let live = std::fs::read_to_string(etc.join("plasmalogin")).unwrap_or_default();
    assert!(
        !live.lines().any(|l| l
            .split('#')
            .next()
            .unwrap()
            .contains("pam_irlume.so reseal")),
        "{live}"
    );
}

/// A machine `login rollback --apply` that would restore a stack from before
/// an enable removes the session line a GNOME keyring token armed since
/// depends on, so it refuses as `keyring-token-armed` and writes nothing.
/// Without a token it restores the stack.
#[test]
fn login_rollback_refuses_while_a_keyring_token_depends_on_it() {
    let mut sb = Sandbox::new("rollback-token");
    sb.hide_system_units();
    let etc = sb.path("pam-etc");
    std::fs::create_dir_all(&etc).unwrap();
    let before = "auth        substack      password-auth\n\
session     include       password-auth\n";
    let wired = "auth        substack      password-auth\n\
auth       optional                     pam_irlume.so reseal\n\
session     include       password-auth\n\
session    optional                     pam_irlume.so reseal\n";
    std::fs::write(etc.join("lightdm"), wired).unwrap();
    let digest = {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(wired.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let id = "0123456789abcdef0123456789abcdef";
    let store = sb.path("state/login-transactions");
    std::fs::create_dir_all(&store).unwrap();
    let record = serde_json::json!({
        "id": id,
        "status": "applied",
        "action": "enable",
        "plan_id": "f".repeat(32),
        "engine_version": "0.0.0",
        "surfaces": [{
            "id": "lightdm",
            "path": "/etc/pam.d/lightdm",
            "change": "wire",
            "before": before,
            "after_sha256": digest,
        }],
    });
    std::fs::write(store.join(format!("{id}.json")), record.to_string()).unwrap();
    std::fs::write(
        sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    let rollback = || {
        run(support::isolated_root_command(
            &sb.root,
            BIN,
            &[
                "login",
                "rollback",
                "--transaction-id",
                id,
                "--apply",
                "--json",
            ],
            &[],
            &sb.hidden,
            &[(&etc, "/etc/pam.d")],
        )
        .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", sb.pam_lock()))
    };
    // A rollback that cannot proceed anyway says why, not to forget a token:
    // the same record left unconfirmed needs --accept-unconfirmed first.
    let mut prepared = record.clone();
    prepared["status"] = "prepared".into();
    std::fs::write(store.join(format!("{id}.json")), prepared.to_string()).unwrap();
    let (code, out, err) = rollback();
    assert_eq!(code, 1, "{out}\n{err}");
    let document: serde_json::Value = serde_json::from_str(&out).expect(&err);
    assert_eq!(
        document["error"]["code"], "unconfirmed-transaction",
        "{out}"
    );
    std::fs::write(store.join(format!("{id}.json")), record.to_string()).unwrap();

    let (code, out, err) = rollback();
    assert_eq!(code, 1, "{out}\n{err}");
    let document: serde_json::Value = serde_json::from_str(&out).expect(&err);
    assert_eq!(document["error"]["code"], "keyring-token-armed", "{out}");
    assert_eq!(
        std::fs::read_to_string(etc.join("lightdm")).unwrap(),
        wired,
        "a refused rollback writes nothing"
    );

    std::fs::remove_file(sb.path("keyring/alice.json")).unwrap();
    let (code, out, err) = rollback();
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(
        std::fs::read_to_string(etc.join("lightdm")).unwrap(),
        before
    );
}

/// A LightDM fixture in a root namespace: `/etc/pam.d/lightdm` in Debian's
/// include layout, `/etc/lightdm/lightdm.conf`, LightDM as the active login
/// manager, and a daemon reporting the Secure tier, so face login is wanted.
struct LightdmBed {
    sb: Sandbox,
    pam: PathBuf,
    conf: PathBuf,
    units: PathBuf,
}

impl LightdmBed {
    fn new(tag: &str) -> Self {
        Self::with_tier(tag, "secure")
    }

    fn with_tier(tag: &str, tier: &'static str) -> Self {
        let mut sb = Sandbox::new(tag);
        sb.hide_system_units();
        let (pam, conf, units) = (sb.path("pam-etc"), sb.path("lightdm-etc"), sb.path("units"));
        for dir in [&pam, &conf, &units] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            pam.join("lightdm"),
            "#%PAM-1.0\n@include common-auth\n@include common-account\n@include common-session\n",
        )
        .unwrap();
        for (name, content) in [
            ("common-auth", "auth required pam_unix.so\n"),
            ("common-account", "account required pam_unix.so\n"),
            ("common-session", "session required pam_unix.so\n"),
        ] {
            std::fs::write(pam.join(name), content).unwrap();
        }
        std::fs::write(
            units.join("lightdm.service"),
            "[Service]\nExecStart=/usr/sbin/lightdm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("lightdm.service", units.join("display-manager.service"))
            .unwrap();
        serve(&sock(&sb), move |req| match req {
            Request::Health => Response::Health {
                tier: tier.into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: true,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: String::new(),
                apparmor: None,
                split_trust: None,
                model_cache: None,
                capture_blocked: None,
                debug_logging_active: None,
            },
            _ => Response::Error("unexpected request".into()),
        });
        // Enabling where SELinux is on also loads the module and relabels.
        for tool in ["semodule", "systemctl", "restorecon"] {
            sb.fake_tool(tool, "exit 0");
        }
        LightdmBed {
            sb,
            pam,
            conf,
            units,
        }
    }

    fn xdmcp(&self, on: bool) {
        std::fs::write(
            self.conf.join("lightdm.conf"),
            format!("[Seat:*]\ngreeter-session=lightdm-gtk-greeter\n[XDMCPServer]\nenabled={on}\n"),
        )
        .unwrap();
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let pam_security = support::stub_pam_security_dir(&self.sb.root);
        let mut hidden = self.sb.hidden.clone();
        hidden.extend_from_slice(&support::PAM_SECURITY_DIRS);
        run(support::isolated_root_command(
            &self.sb.root,
            BIN,
            args,
            &["semodule", "systemctl", "restorecon"],
            &hidden,
            &[
                (&self.pam, "/etc/pam.d"),
                (&self.conf, "/etc/lightdm"),
                (&self.units, "/etc/systemd/system"),
                (&self.sb.path("cfg"), "/etc/irlume"),
                (&pam_security, "/usr/lib/security"),
            ],
        )
        .env("IRLUME_OS_RELEASE", self.sb.path("no-os-release"))
        .env("IRLUME_PAM_LOCK", self.sb.pam_lock()))
    }

    fn stack(&self) -> String {
        std::fs::read_to_string(self.pam.join("lightdm")).unwrap()
    }

    /// irlume's face line is in the stack.
    fn face(&self) -> bool {
        self.stack().contains("pam_irlume.so unseal")
    }

    /// irlume's session line, the keyring hand-off, is in the stack.
    fn reseal(&self) -> bool {
        self.stack()
            .contains("session    optional                     pam_irlume.so reseal")
    }

    /// The check `id` from `doctor --json`.
    fn doctor_check(&self, id: &str) -> serde_json::Value {
        let (_, out, err) = self.run(&["doctor", "--json"]);
        let report: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out}\n{err}"));
        report["data"]["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("no {id} check: {out}"))
    }
}

/// While LightDM's XDMCP server is on, `login enable` keeps irlume's face and
/// fingerprint lines out of `lightdm`: a remote X server gets a login screen
/// through that same service, with no PAM_RHOST, and the camera here would
/// answer for it. The reseal lines, which never reach the camera, go in as
/// usual. With the server off, the same run wires face.
#[test]
fn login_enable_keeps_face_out_of_lightdm_while_it_serves_xdmcp() {
    let bed = LightdmBed::new("lightdm-xdmcp");
    bed.xdmcp(true);
    let (code, out, err) = bed.run(&["login", "enable"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        out.contains(
            "/etc/pam.d/lightdm: face and fingerprint left out: LightDM's XDMCP \
             (/etc/lightdm/lightdm.conf) server is on"
        ),
        "{out}\n{err}"
    );
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());

    bed.xdmcp(false);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!out.contains("left out"), "{out}\n{err}");
    assert!(bed.face() && bed.reseal(), "{}", bed.stack());
}

/// A LightDM that must keep face off but whose stack has lost the line
/// irlume places its reseal lines next to is unwired whole, so no face line
/// stays behind; `login status` then reports it unwired, as it does a
/// reseal-only one.
#[test]
fn a_lightdm_the_reseal_lines_cannot_land_on_is_unwired_whole() {
    let bed = LightdmBed::new("lightdm-no-anchor");
    bed.xdmcp(true);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());
    let (_, status, err) = bed.run(&["login", "status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&status).expect(&err);
    let lightdm = status["data"]["surfaces"]
        .as_array()
        .expect("surfaces")
        .iter()
        .find(|s| s["id"] == "lightdm")
        .expect("lightdm")
        .clone();
    assert_eq!(lightdm["wired"], false, "{lightdm}");

    // Face wired, then the anchor goes: an administrator replaced the
    // include irlume placed its lines around.
    bed.xdmcp(false);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(bed.face(), "{}", bed.stack());
    let edited = bed.stack().replace("@include common-auth\n", "");
    std::fs::write(bed.pam.join("lightdm"), &edited).unwrap();
    bed.xdmcp(true);
    // A keyring token does not keep the face line there: removing it from a
    // login screen remote users reach comes first, and the run says what
    // that costs the token.
    std::fs::write(
        bed.sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        out.contains("no longer delivered at this login screen"),
        "{out}\n{err}"
    );
    assert!(
        !bed.stack().contains("pam_irlume.so"),
        "no irlume line stays: {}",
        bed.stack()
    );
}

/// With nothing wanted on LightDM (no camera here), a run that would unwire a
/// stack handing a keyring token over is refused as anywhere else, even
/// while LightDM serves remote login screens: there is no face line to take
/// off, so the token guard's answer stands.
#[test]
fn a_lightdm_nothing_wants_keeps_the_token_guard() {
    let bed = LightdmBed::with_tier("lightdm-no-camera", "none");
    let stack = "#%PAM-1.0\n@include common-auth\n\
                 auth       optional                     pam_irlume.so reseal\n\
                 @include common-account\n@include common-session\n\
                 session    optional                     pam_irlume.so reseal\n";
    std::fs::write(bed.pam.join("lightdm"), stack).unwrap();
    bed.xdmcp(true);
    std::fs::write(
        bed.sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("login keyring of alice"), "{out}\n{err}");
    assert_eq!(bed.stack(), stack, "a refused run writes nothing");
}

/// A LightDM that still carries a face line while nothing wants a factor
/// (the camera away for a moment) loses that line once it serves remote login
/// screens, keeping its reseal lines, so the token guard has nothing to stop:
/// left there, the line would serve the remote screens once the camera is
/// back.
#[test]
fn a_lightdm_nothing_wants_still_loses_its_face_line() {
    // The stack an enable wrote while the camera was there.
    let earlier = LightdmBed::new("lightdm-stale-face-wired");
    earlier.xdmcp(false);
    let (code, out, err) = earlier.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(earlier.face(), "{}", earlier.stack());

    let bed = LightdmBed::with_tier("lightdm-stale-face", "none");
    std::fs::write(bed.pam.join("lightdm"), earlier.stack()).unwrap();
    bed.xdmcp(true);
    std::fs::write(
        bed.sb.path("keyring/alice.json"),
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
    )
    .unwrap();
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!bed.face() && bed.reseal(), "{}\n{out}\n{err}", bed.stack());
}

/// The reconcile unit strips the face lines from a LightDM irlume had wired
/// once its XDMCP server is turned on, keeping the reseal lines; counts that
/// as intact afterwards; puts the face lines back once the server is off;
/// and does the same on the run that adopts the marker after an upgrade.
#[test]
fn reconcile_keeps_face_off_lightdm_while_it_serves_xdmcp() {
    let bed = LightdmBed::new("lightdm-reconcile");
    bed.xdmcp(false);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(bed.face(), "{}", bed.stack());

    bed.xdmcp(true);
    let (code, out, err) = bed.run(&["login", "reconcile"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        err.contains("removing LightDM's face and fingerprint lines"),
        "{err}"
    );
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());

    let (code, out, err) = bed.run(&["login", "reconcile"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        !err.contains("LightDM") && !err.contains("re-applying"),
        "{err}"
    );

    bed.xdmcp(false);
    let (code, out, err) = bed.run(&["login", "reconcile"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(err.contains("restoring its face lines"), "{err}");
    assert!(bed.face(), "{}", bed.stack());

    // An upgrade from a release without the marker: the adopting run strips
    // the face lines too.
    std::fs::remove_file(bed.sb.path("state/login.wired")).unwrap();
    bed.xdmcp(true);
    let (code, out, err) = bed.run(&["login", "reconcile"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        err.contains("adopted the existing face-login wiring"),
        "{err}"
    );
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());
}

/// Doctor's `login-wiring` check reads the active greeter's authentication
/// mode, as `login status` does: a LightDM left with only irlume's reseal
/// lines while it serves remote login screens authenticates nothing, so it
/// is not wired, although irlume's module is in its stack. Reconcile still
/// counts that stack as intact. With the face lines back, the check passes
/// (#859).
#[test]
fn doctor_counts_a_reseal_only_lightdm_as_not_wired() {
    let bed = LightdmBed::new("lightdm-doctor");
    bed.xdmcp(true);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());
    let (_, status, err) = bed.run(&["login", "status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&status).expect(&err);
    let lightdm = status["data"]["surfaces"]
        .as_array()
        .expect("surfaces")
        .iter()
        .find(|s| s["id"] == "lightdm")
        .expect("lightdm")
        .clone();
    assert_eq!(lightdm["wired"], false, "{lightdm}");
    let wiring = bed.doctor_check("login-wiring");
    assert_ne!(wiring["state"], "pass", "{wiring}");
    let (code, out, err) = bed.run(&["login", "reconcile"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        !err.contains("LightDM") && !err.contains("re-applying"),
        "reconcile counts the reseal-only stack as intact: {err}"
    );
    assert!(!bed.face() && bed.reseal(), "{}", bed.stack());

    bed.xdmcp(false);
    let (code, out, err) = bed.run(&["login", "enable", "--apply"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(bed.face(), "{}", bed.stack());
    let wiring = bed.doctor_check("login-wiring");
    assert_eq!(wiring["state"], "pass", "{wiring}");
}

/// A stand-in for the gnome-keyring that `pam_gnome_keyring auto_start`
/// starts: a process whose argv reads `gnome-keyring-daemon ... --login`,
/// listening on `runtime_dir/keyring/control` and answering every request
/// DENIED, as that daemon does until something initializes it. It is this
/// test binary run again under that argv; dropping it kills it.
struct FakeLoginKeyring(std::process::Child);

impl FakeLoginKeyring {
    fn start(runtime_dir: &std::path::Path) -> Self {
        use std::os::unix::process::CommandExt as _;
        let socket = runtime_dir.join("keyring/control");
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        // After `--`, libtest reads `--login` as one more name filter, which
        // matches no test.
        let child = Command::new(std::env::current_exe().unwrap())
            .arg0("gnome-keyring-daemon")
            .args([
                "--exact",
                "fake_login_gnome_keyring_child",
                "--nocapture",
                "--",
                "--login",
            ])
            .env("IRLUME_TEST_FAKE_LOGIN_KEYRING", &socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let fake = FakeLoginKeyring(child);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the fake gnome-keyring never listened"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        fake
    }
}

impl Drop for FakeLoginKeyring {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn fake_login_gnome_keyring_child() {
    use std::io::Read as _;
    let Some(socket) = std::env::var_os("IRLUME_TEST_FAKE_LOGIN_KEYRING") else {
        return;
    };
    // The parent kills this process when its test ends. A parent killed
    // outright cannot, so bound the stand-in's life on its own.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(120));
        std::process::exit(0);
    });
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        // A bare connect, which reads the peer's credentials, closes first.
        let mut head = [0u8; 5];
        if stream.read_exact(&mut head).is_err() {
            continue;
        }
        let total = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut rest = vec![0u8; total.saturating_sub(4)];
        if stream.read_exact(&mut rest).is_err() {
            continue;
        }
        // Length 8, result 1 (denied).
        let _ = stream.write_all(&[0, 0, 0, 8, 0, 0, 0, 1]);
    }
}

/// A token arm from a session whose gnome-keyring the login screen started
/// and nothing initialized, as in a Plasma session on an account whose only
/// keyring is GNOME's, would re-key the keyring to a token that is never
/// delivered at login. `keyring arm` refuses it before `SealPassword`, so
/// nothing is minted or replaced. Where irlumed would seal no token, the arm
/// goes ahead, and a token sealed anyway is retained without a re-key.
#[test]
fn a_token_arm_is_refused_before_sealing_where_gnome_keyring_was_never_initialized() {
    let mut sb = Sandbox::new("gkr-uninitialized");
    sb.hidden.push("/etc/gdm");
    let home = sb.path("home");
    let keyrings = home.join(".local/share/keyrings");
    std::fs::create_dir_all(&keyrings).unwrap();
    let passwd = sb.fake_passwd_for_tester(&home);
    // org.gnome.keyring has an owner only when the test says so. Any other
    // bus call fails: the oo7 probe of `keyring arm` then finds no
    // oo7-daemon, and any other call fails the arm loudly.
    sb.fake_tool(
        "busctl",
        "case \"$*\" in\n  *'--auto-start=no call org.freedesktop.DBus /org/freedesktop/DBus \
         org.freedesktop.DBus NameHasOwner s org.gnome.keyring') \
         echo \"b $IRLUME_TEST_KEYRING_OWNED\" ;;\n  *) exit 64 ;;\nesac",
    );
    // Supply the selected non-Debian GDM unit instead of borrowing the host's
    // service manager; this test concerns the later keyring session check.
    sb.fake_tool(
        "systemctl",
        "[ \"$*\" = '--system --no-pager --no-ask-password show display-manager.service --property=Id --property=LoadState --property=ExecStart' ] || exit 64\nprintf '%s\\n' 'Id=gdm.service' 'LoadState=loaded' 'ExecStart={ path=/usr/sbin/gdm ; argv[]=/usr/sbin/gdm ; ignore_errors=no ; pid=0 ; }'",
    );
    let log = serve(&sock(&sb), |request| match request {
        Request::SealPassword { .. } => Response::TokenSealed {
            token: irlume_common::SecretBytes::new(b"fixture-token".to_vec()),
            minted: true,
        },
        Request::ForgetPassword { .. } => Response::PasswordForgotten,
        _ => Response::Error("fixture unavailable".into()),
    });
    let runtime_dir = sb.path("run");
    let _keyring = FakeLoginKeyring::start(&runtime_dir);
    // Both GDM login paths must deliver, including their referenced stacks,
    // before the session check can decide. Keep the complete PAM graph in the
    // fixture; no host vendor stack supplies a missing prerequisite.
    let pam = sb.path("pam-etc");
    let units = sb.path("units");
    std::fs::create_dir_all(&pam).unwrap();
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(
        pam.join("gdm-password"),
        "auth     substack      password-auth\n\
         session  include       password-auth\n\
         session    optional                     pam_irlume.so reseal\n",
    )
    .unwrap();
    std::fs::write(
        pam.join("password-auth"),
        "auth required pam_unix.so\nsession required pam_unix.so\n",
    )
    .unwrap();
    std::fs::write(
        pam.join("gdm-fingerprint"),
        "auth required pam_fprintd.so\n\
         session include password-auth\n\
         session optional pam_irlume.so reseal\n",
    )
    .unwrap();
    std::fs::write(
        units.join("gdm.service"),
        "[Service]\nExecStart=/usr/sbin/gdm\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("gdm.service", units.join("display-manager.service")).unwrap();
    let arm = |owned: &str| {
        // Non-root user namespace in the host's PID namespace: the session
        // check reads the fake gnome-keyring's pid from its socket and its
        // argv from /proc, and queries the user session bus via fixed-prefix
        // `/usr/bin/busctl` (root skips user session bus probes).
        let (code, out, err) = run_stdin(
            support::isolated_user_command_with_host_pids(
                &sb.root,
                BIN,
                &["keyring", "arm", "--user", "tester"],
                &["busctl", "systemctl"],
                &["/etc/gdm", "/etc/gdm3", "/usr/lib/pam.d"],
                &[
                    (&pam, "/etc/pam.d"),
                    (&units, "/etc/systemd/system"),
                    (&passwd, "/etc/passwd"),
                ],
            )
            .env("IRLUME_KWALLET_INIT", sb.path("wallet-salt-helper"))
            .env("IRLUME_OS_RELEASE", sb.path("no-os-release"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("IRLUME_TEST_KEYRING_OWNED", owned),
            "fixture-password\n",
        );
        let requests = std::mem::take(&mut *log.lock().unwrap());
        (code, format!("{out}{err}"), requests)
    };

    // No login keyring in the home: irlumed seals a login password, so the
    // arm is not stopped here. The fixture daemon answers with a token all
    // the same, and the arm then retains it without sending a re-key.
    let (code, text, requests) = arm("false");
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("not a GNOME session"), "{text}");
    assert!(text.contains("kept"), "{text}");
    assert!(
        matches!(requests.as_slice(), [Request::SealPassword { .. }]),
        "{requests:?}"
    );

    // A GNOME-only home, where irlumed would mint a token: refused, and
    // irlumed never asked.
    std::fs::write(keyrings.join("login.keyring"), b"fixture").unwrap();
    // An initialized session cannot bypass either missing delivery path.
    // Hide vendor stacks above so each missing file is genuinely absent.
    for (file, service) in [
        ("password-auth", "gdm-password"),
        ("gdm-fingerprint", "gdm-fingerprint"),
    ] {
        let path = pam.join(file);
        let saved = pam.join(format!("{file}.saved"));
        std::fs::rename(&path, &saved).unwrap();
        let (code, text, requests) = arm("true");
        std::fs::rename(saved, path).unwrap();
        assert_ne!(code, 0, "{text}");
        assert!(requests.is_empty(), "nothing reaches irlumed: {requests:?}");
        assert!(
            text.contains(&format!("the {service} login stack")),
            "{text}"
        );
        assert!(text.contains("Nothing was changed"), "{text}");
    }
    let (code, text, requests) = arm("false");
    assert!(requests.is_empty(), "nothing reaches irlumed: {requests:?}");
    assert_ne!(code, 0, "{text}");
    assert!(
        text.contains("not armed") && text.contains("not a GNOME session"),
        "{text}"
    );
    assert!(text.contains("Nothing was changed"), "{text}");

    // The same daemon once a GNOME session initialized it: the arm goes to
    // irlumed (this fixture keyring then refuses the re-key).
    let (code, text, requests) = arm("true");
    assert_ne!(code, 0, "{text}");
    assert!(!text.contains("not a GNOME session"), "{text}");
    assert!(
        matches!(requests.first(), Some(Request::SealPassword { .. })),
        "{requests:?}"
    );
}

/// An encrypted store whose template key is gone is the one state the old
/// `encrypted` bool could not express, because it was computed FROM the key's
/// presence. It reported "plaintext at rest", which understates the posture and
/// hides that the enrollment can no longer be opened by anything, then pointed
/// the user at `recovery setup`. It happened for real on 2026-08-05 when a
/// sandboxed root command deleted the live key directory.
#[test]
fn an_encrypted_store_with_no_key_says_so_instead_of_plaintext() {
    let sb = Sandbox::new("orphanedkey");
    serve(&sock(&sb), |req| match req {
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: false,
            tpm_present: true,
            key_present: false,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["recovery", "status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(
        !out.contains("plaintext at rest"),
        "an encrypted store must never be called plaintext: {out}"
    );
    assert!(
        out.contains("TEMPLATE KEY IS GONE"),
        "the user must be told the enrollment cannot be opened: {out}"
    );
    assert!(
        out.contains("Re-enroll"),
        "and told the only remaining move: {out}"
    );
}

/// A flag with nothing after it must never silently become a different, wider
/// operation.
///
/// `flag()` answers None both for "absent" and for "present with no value", and
/// two resolvers read that None as a default: `--user` fell back to SUDO_USER,
/// and `profiles delete`'s missing `--scan` meant "the whole profile". So
/// `sudo irlume enroll --reset --user` deleted the enrollment, the template key
/// and the recovery envelope of the person typing it, unconfirmed, and
/// `profiles delete --profile P --scan` deleted P. The guard existed but only
/// inside `profiles`, so it covered one of four commands.
///
/// The fixture serves nothing: every case here must be refused BEFORE any
/// request reaches a daemon, which the empty request log proves.
#[test]
fn a_flag_with_no_value_is_refused_before_anything_is_destroyed() {
    let sb = Sandbox::new("danglingflag");
    let log = serve(&sock(&sb), |_| Response::Ok("must not be reached".into()));

    let destructive: &[&[&str]] = &[
        &["enroll", "--reset", "--user"],
        &["recovery", "forget", "--user"],
        &["recovery", "forget", "--user="],
        &["recovery", "forget", "--usr", "bob"],
        &["keyring", "forget", "--user"],
        &["keyring", "forget", "--user="],
        &["keyring", "forget", "--usr", "bob"],
        &["reseal", "--user"],
        &["reseal", "--user="],
        &["reseal", "--usr", "bob"],
        &["profiles", "delete", "--profile", "P", "--user"],
        &["profiles", "forget-model", "shipped", "--user"],
        &["profiles", "delete", "--profile", "P", "--scan"],
    ];
    for argv in destructive {
        let (code, _, err) = run(sb.cmd(argv).env("SUDO_USER", "victim"));
        assert_eq!(code, 2, "`{}` must be a usage error: {err}", argv.join(" "));
        assert!(
            err.contains("requires a") || err.contains("unknown option"),
            "`{}` must say what is wrong: {err}",
            argv.join(" ")
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "nothing may reach the daemon: {:?}",
        log.lock().unwrap()
    );

    // The ordinary forms are untouched.
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("tester"), "{out}");
}

#[test]
fn backend_delete_all_rejects_mixed_scope_before_contacting_daemon() {
    let sb = Sandbox::new("mixed-face-removal");
    let log = serve(&sock(&sb), |_| Response::Ok("must not be reached".into()));
    for args in [
        &["profiles", "delete", "--all", "--profile", "P"][..],
        &["profiles", "delete", "--profile=P", "--all"],
        &["profiles", "delete", "--all", "--scan=S"],
        &["profiles", "delete", "--all", "--profile"],
        &["profiles", "delete", "--all", "--scan"],
    ] {
        let (code, _, err) = run(&mut sb.cmd(args));
        let requests = log.lock().unwrap();
        assert!(
            code == 2 && requests.is_empty(),
            "{}: expected a usage error and no request, got {code}, {requests:?}: {err}",
            args.join(" ")
        );
    }
}

#[test]
fn backend_delete_all_refuses_any_other_argument_before_contacting_daemon() {
    // An account is chosen with `--user` only. A bare name or an unknown option
    // beside `--all` used to be dropped, and the removal then went to the
    // fallback user: the administrator's own account under sudo, or `root` in a
    // plain root shell, with nothing removed and success reported.
    let sb = Sandbox::new("stray-argument-face-removal");
    let log = serve(&sock(&sb), |_| Response::Ok("must not be reached".into()));
    for args in [
        &["profiles", "delete", "--all", "alice"][..],
        &["profiles", "delete", "alice", "--all"],
        &["profiles", "delete", "--all", "--bogus"],
        &["profiles", "delete", "--all", "--json"],
        &["profiles", "delete", "--all", "--user", "alice", "bob"],
        &["profiles", "--user", "alice", "delete", "--all", "bob"],
        &["profiles", "delete", "--all=all"],
        // One account, named once: with two --user flags the first was used.
        &[
            "profiles", "delete", "--all", "--user", "alice", "--user", "bob",
        ],
        &["profiles", "delete", "--user=alice", "--all", "--user=bob"],
        // The command words in their places only: a repeated one names no account.
        &["profiles", "delete", "--all", "delete"],
        &["profiles", "delete", "--all", "--user", "alice", "delete"],
        &["profiles", "profiles", "delete", "--all"],
    ] {
        let (code, _, err) = run(&mut sb.cmd(args));
        let requests = log.lock().unwrap();
        assert!(
            code == 2 && requests.is_empty(),
            "{}: expected a usage error and no request, got {code}, {requests:?}: {err}",
            args.join(" ")
        );
    }
}

#[test]
fn backend_delete_all_sends_the_named_account_in_every_documented_form() {
    let sb = Sandbox::new("documented-face-removal");
    let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
    for args in [
        &["profiles", "delete", "--all", "--user", "alice"][..],
        &["profiles", "--user", "alice", "delete", "--all"],
        &["profiles", "delete", "--user=alice", "--all"],
    ] {
        log.lock().unwrap().clear();
        let (_, _, _) = run(&mut sb.cmd(args));
        assert!(
            matches!(
                log.lock().unwrap().as_slice(),
                [Request::DeleteAllFaceData { user }] if user == "alice"
            ),
            "{}: {:?}",
            args.join(" "),
            log.lock().unwrap()
        );
    }
}

#[test]
fn backend_delete_all_never_falls_back_on_an_older_daemon() {
    let sb = Sandbox::new("older-daemon-face-removal");
    let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
    let (code, _, stderr) = run(&mut sb.cmd(&["profiles", "delete", "--all", "--user", "tester"]));
    assert_eq!(code, 1);
    assert!(stderr.contains("removal did not complete"), "{stderr}");
    assert!(stderr.contains("needs a newer irlumed"), "{stderr}");
    assert!(matches!(
        log.lock().unwrap().as_slice(),
        [Request::DeleteAllFaceData { user }] if user == "tester"
    ));
}

/// A slow daemon is not an absent daemon.
///
/// `caps()` and `camera_pair()` fall back to a local probe when the socket poll
/// fails, and that probe OPENS every video node. The short poll allows 1.2s to
/// connect and 1.5s to read. A daemon busy mid-capture is exactly what blowing
/// that budget looks like, and it is also exactly when it holds the nodes, so
/// treating any failure as absence put the probe at the worst possible moment
/// (#187 again, by a different route). Only an error that PROVES nobody is
/// listening licenses the probe.
///
/// The fixture accepts the connection and then never answers, which no
/// existing test did: every other one either serves promptly or has no socket
/// at all, so both took the success path or the proven-absent path. The
/// cameras.conf pair is reported back, proving the answer came from
/// configuration rather than from enumerating hardware.
#[test]
fn a_daemon_that_accepts_but_never_answers_is_not_treated_as_absent() {
    let sb = Sandbox::new("slowdaemon");
    std::fs::create_dir_all(sb.path("cfg")).unwrap();
    std::fs::write(
        sb.path("cfg").join("cameras.conf"),
        "rgb=/dev/video81
ir=/dev/video82
",
    )
    .unwrap();

    // Accept, read the request, then hold the connection open and answer
    // nothing. The client must time out rather than see a closed socket.
    let sock_path = sock(&sb);
    let _ = std::fs::remove_file(&sock_path);
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                let mut line = String::new();
                let _ = BufReader::new(&stream).read_line(&mut line);
                // Outlive the client's 1.5s read budget, holding the fd so the
                // peer sees a timeout and not an EOF.
                std::thread::sleep(std::time::Duration::from_secs(6));
                drop(stream);
            });
        }
    });

    let (_, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]));
    assert!(
        out.contains("/dev/video81") && out.contains("/dev/video82"),
        "a timed-out poll must fall back to the CONFIGURED pair, never to \
         enumeration, which opens the nodes the daemon may be holding: {out}"
    );
}

/// #187: classifying a video node means OPENING it, and on a UVC module that
/// answers EBUSY to a second open, doing that while the daemon streams fails the
/// user's enrollment. #300 stopped the TUI doing it; `status` was still
/// enumerating, measured with strace as four opens of /dev/video0..3 with the
/// daemon running. The daemon already reports the pair it selected, so a running
/// daemon is the authority here too.
///
/// The fixture reports device paths that exist on no machine, so seeing them in
/// the output proves the answer came over the socket rather than from a probe.
#[test]
fn status_takes_the_camera_pair_from_the_daemon_not_a_local_probe() {
    let sb = Sandbox::new("statuscam");
    serve(&sock(&sb), |req| match req {
        Request::Health => Response::Health {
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
        _ => Response::Error("unexpected request".into()),
    });

    let (_, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]));
    assert!(
        out.contains("/dev/video91") && out.contains("/dev/video92"),
        "status must report the daemon's pair, not one it probed: {out}"
    );
}

#[test]
fn recovery_success_paths_with_a_live_daemon() {
    let sb = Sandbox::new("recoveryok");
    serve(&sock(&sb), |req| match req {
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: false,
            tpm_present: true,
            key_present: true,
        },
        Request::RecoverySetup { .. } => Response::Ok("recovery passphrase set".into()),
        Request::RecoveryRestore { .. } => Response::Ok("template key restored".into()),
        Request::RecoveryForget { .. } => Response::Ok("recovery envelope erased".into()),
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["recovery", "status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("templates encrypted : yes"), "{out}");
    assert!(out.contains("recovery passphrase : not set"), "{out}");
    assert!(out.contains("TPM present         : yes"), "{out}");
    assert!(
        out.contains("no backstop") && out.contains("irlume recovery setup"),
        "encrypted-but-no-passphrase must warn and name the fix: {out}"
    );

    let (code, out, _) = run_stdin(
        &mut sb.cmd(&["recovery", "setup", "--user", "tester"]),
        "correct horse\n",
    );
    assert_eq!(code, 0);
    assert!(out.contains("recovery passphrase set"), "{out}");

    let (code, out, _) = run_stdin(
        &mut sb.cmd(&["recovery", "restore", "--user", "tester"]),
        "correct horse\n",
    );
    assert_eq!(code, 0);
    assert!(out.contains("template key restored"), "{out}");
    assert!(!out.contains("face unlock is restored"), "{out}");

    let (code, out, _) = run(&mut sb.cmd(&["recovery", "forget", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("recovery envelope erased"), "{out}");
}

/// The recovery passphrase is the only barrier on the template-key envelope
/// against someone holding the disk, and the strength floor used to live inside
/// the interactive branch. `irlume recovery setup </dev/null` therefore wrapped
/// the key under an EMPTY passphrase and reported success. Both piped rejections
/// must happen in the CLI, before any request reaches the daemon.
#[test]
fn recovery_setup_enforces_the_strength_floor_on_the_piped_path() {
    let sb = Sandbox::new("recoveryfloor");
    // A daemon that would happily accept whatever arrives, so a passing test
    // means the CLI stopped it rather than the socket being dead.
    let log = serve(&sock(&sb), |_| Response::Ok("recovery set".into()));

    for (piped, want) in [("", "empty passphrase"), ("short\n", "too short")] {
        let (code, _, err) = run_stdin(
            &mut sb.cmd(&["recovery", "setup", "--user", "tester"]),
            piped,
        );
        assert_eq!(code, 2, "must exit 2 on a refused passphrase: {err}");
        assert!(err.contains(want), "expected {want:?} in: {err}");
        assert!(
            err.contains("nothing set"),
            "the user must be told no envelope was written: {err}"
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "a refused passphrase must not reach the daemon: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn recovery_setup_and_restore_report_invalid_utf8_input_without_request() {
    let sb = Sandbox::new("recoverybadutf8");
    let log = serve(&sock(&sb), |_| Response::Ok("must not run".into()));
    let bad_bytes = b"\xff\xfeinvalid-secret-payload\n";

    for sub in ["setup", "restore"] {
        let (code, _, err) = run_stdin_bytes(
            &mut sb.cmd(&["recovery", sub, "--user", "tester"]),
            bad_bytes,
        );
        assert_ne!(code, 0, "recovery {sub} must fail on invalid UTF-8");
        assert!(
            err.contains("could not read passphrase"),
            "recovery {sub} must print a diagnostic on read failure: {err}"
        );
        assert!(
            !err.contains("invalid-secret-payload"),
            "recovery {sub} diagnostic must be fixed and input-free: {err}"
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "failed passphrase reads must not reach the daemon: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn recovery_setup_error_names_the_enroll_first_remedy() {
    let sb = Sandbox::new("recoveryerr");
    serve(&sock(&sb), |_| {
        Response::Error("no template key for tester".into())
    });
    let (code, _, err) = run_stdin(
        &mut sb.cmd(&["recovery", "setup", "--user", "tester"]),
        "correct horse battery\n",
    );
    assert_eq!(code, 1);
    assert!(err.contains("setup failed: no template key"), "{err}");
    assert!(
        err.contains("enroll a face first"),
        "the no-template-key error must add the remedy hint: {err}"
    );
}

#[test]
fn profiles_listing_renders_profiles_and_toggle_state() {
    let sb = Sandbox::new("proflist");
    serve(&sock(&sb), |req| match req {
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: vec![ProfileSummary {
                name: "Face Profile 1".into(),
                scans: vec!["Scan 1".into(), "Glasses".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            require_eyes_open: true,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::SetRequireEyesOpen { on: false, .. } => Response::Ok("eyes-open now off".into()),
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("legacy policy blocks authentication")
            && out.contains("sudo irlume profiles eyes-open off --user 'tester'"),
        "{out}"
    );
    assert!(out.contains("Face Profile 1 (2 scans)"), "{out}");
    assert!(out.contains("- Scan 1"), "{out}");
    assert!(out.contains("- Glasses"), "{out}");

    let (code, out, _) = run(&mut sb.cmd(&["profiles", "eyes-open", "off", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("[profiles] eyes-open now off"), "{out}");
}

#[test]
fn profile_ir_listing_text_and_json_keep_counts_and_targeted_refresh_command() {
    let sb = Sandbox::new("profile-ir-guidance");
    serve(&sock(&sb), |req| match req {
        Request::ListProfiles { user, .. } => {
            assert_eq!(user, "tester");
            Response::Enrollment {
                backend_generation: None,
                profiles: vec![ProfileSummary {
                    name: "Person's glasses".into(),
                    scans: vec!["s".into()],
                    scans_by_recognizer: Default::default(),
                    live_recognizer: None,
                    ir: Some(irlume_common::ProfileIrSummary {
                        compatible_scans: 2,
                        missing_scans: 1,
                        unknown_scans: 1,
                        incompatible_scans: 1,
                        calibration_withheld: true,
                    }),
                    scan_captured_at: Vec::new(),
                    coverage: None,
                }],
                require_eyes_open: false,
                closure_calibrated: false,
                ir_ratio_calibrated: false,
                camera_groups: Vec::new(),
                camera_store_error: None,
                primary_camera: None,
            }
        }
        _ => panic!("listing must not mutate or capture"),
    });
    let (code, out, err) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester"]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("IR for loaded recognizer: 2 compatible scans."),
        "{out}"
    );
    assert!(out.contains("IR: 1 missing, 1 unknown, 1 incompatible scans."));
    assert!(out.contains("IR calibration is paused while unknown IR scans remain."));
    assert!(out.contains("--user 'tester'"));
    // Verify the advertised shell quoting preserves the exact display name.
    let command = out
        .lines()
        .find(|l| l.contains("irlume profiles add-scan"))
        .unwrap();
    assert!(
        command.contains(r#"--profile 'Person'"'"'s glasses' --user 'tester'"#),
        "{command}"
    );
    let (code, out, err) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester", "--json"]));
    assert_eq!(code, 0, "{err}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        doc["data"]["profiles"][0]["ir"],
        serde_json::json!({
        "compatible_scans":2,"missing_scans":1,"unknown_scans":1,
        "incompatible_scans":1,"calibration_withheld":true })
    );
}

#[test]
fn profile_recognizer_refresh_hint_keeps_the_selected_account() {
    let sb = Sandbox::new("profile-recognizer-target");
    serve(&sock(&sb), |req| match req {
        Request::ListProfiles { user, .. } => {
            assert_eq!(user, "tester");
            Response::Enrollment {
                backend_generation: None,
                profiles: vec![ProfileSummary {
                    name: "Other model".into(),
                    scans: vec!["s".into()],
                    scans_by_recognizer: [("embed:old".into(), 1)].into(),
                    live_recognizer: Some("embed:current".into()),
                    ir: None,
                    scan_captured_at: Vec::new(),
                    coverage: None,
                }],
                require_eyes_open: false,
                closure_calibrated: false,
                ir_ratio_calibrated: false,
                camera_groups: Vec::new(),
                camera_store_error: None,
                primary_camera: None,
            }
        }
        _ => panic!("listing must not mutate"),
    });
    let (code, out, err) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester"]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("irlume profiles add-scan --profile 'Other model' --user 'tester'"),
        "{out}"
    );
    assert!(out.contains("IR compatibility: not reported by this daemon."));
}

#[test]
fn profiles_empty_listing_says_none_enrolled() {
    let sb = Sandbox::new("profempty");
    serve(&sock(&sb), |_| Response::Enrollment {
        backend_generation: None,
        profiles: Vec::new(),
        require_eyes_open: false,
        closure_calibrated: false,
        ir_ratio_calibrated: false,
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
    });
    // Bare `profiles` (no subcommand) defaults to the listing. Note: a flag
    // directly after `profiles` is read as the subcommand word, so --user
    // only combines with an explicit `list`.
    let (code, out, _) = run(&mut sb.cmd(&["profiles"]));
    assert_eq!(code, 0);
    assert!(out.contains("[profiles] none enrolled"), "{out}");
    let (code, out, _) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("[profiles] none enrolled"), "{out}");
}

#[test]
fn profiles_empty_legacy_listing_keeps_the_targeted_cleanup() {
    let sb = Sandbox::new("profempty-legacy");
    serve(&sock(&sb), |_| Response::Enrollment {
        backend_generation: None,
        profiles: Vec::new(),
        require_eyes_open: true,
        closure_calibrated: false,
        ir_ratio_calibrated: false,
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
    });

    let (code, out, _) = run(&mut sb.cmd(&["profiles", "list", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("[profiles] none enrolled"), "{out}");
    assert!(
        out.contains("legacy policy blocks authentication")
            && out.contains("sudo irlume profiles eyes-open off --user 'tester'"),
        "{out}"
    );
}

const ENROLLMENT_CHOICE: &str = r#"{"rgb":"/dev/video0","ir":"/dev/video1","expected":{"supervisor_id":"11111111111111111111111111111111","candidate":{"instance_id":"22222222222222222222222222222222","generation":7,"endpoint_paths":["/dev/video0","/dev/video1"]}}}"#;

#[test]
fn operation_camera_choice_cli_sends_exact_guard_and_never_retries_old_daemon() {
    for add in [false, true] {
        let sb = Sandbox::new(if add {
            "operation-choice-add"
        } else {
            "operation-choice-enroll"
        });
        let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
        let mut args = vec![
            "enroll",
            "--user",
            "tester",
            "--camera-choice",
            ENROLLMENT_CHOICE,
        ];
        if add {
            args.push("--add-camera");
        }
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 1);
        let verb = if add { "add-camera" } else { "enroll" };
        let unsupported = format!(
            "{verb} failed: operation-scoped camera choice needs a newer irlumed; restart it \
             after the upgrade (no fallback attempted)"
        );
        assert!(err.lines().any(|line| line == unsupported), "{err}");
        let log = log.lock().unwrap();
        assert_eq!(
            log.len(),
            1,
            "an unsupported choice must never retry another operation"
        );
        let value = serde_json::to_value(&log[0]).unwrap();
        let name = if add { "AddCameraGroupOn" } else { "EnrollOn" };
        assert_eq!(
            value[name]["pair"],
            serde_json::from_str::<serde_json::Value>(ENROLLMENT_CHOICE).unwrap()
        );
        assert!(!sb.path("cfg/cameras.conf").exists());
    }
}

#[test]
fn enrollment_without_a_choice_prints_a_daemon_bad_request_as_is() {
    // Only a choice request reads `bad request` as an older daemon; a plain
    // enroll or add-camera prints the daemon's text unchanged.
    for add in [false, true] {
        let sb = Sandbox::new(if add {
            "choice-free-bad-request-add"
        } else {
            "choice-free-bad-request-enroll"
        });
        let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
        let mut args = vec!["enroll", "--user", "tester"];
        if add {
            args.push("--add-camera");
        }
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 1, "{args:?}: {err}");
        let verb = if add { "add-camera" } else { "enroll" };
        let reported = format!("{verb} failed: bad request");
        assert!(err.lines().any(|line| line == reported), "{err}");
        assert!(!err.contains("newer irlumed"), "{err}");
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 1, "a refusal must never retry another operation");
        let value = serde_json::to_value(&log[0]).unwrap();
        let name = if add { "AddCameraGroup" } else { "Enroll" };
        assert_eq!(value[name]["user"], "tester", "{value}");
    }
}

#[test]
fn operation_camera_choice_cli_refuses_malformed_missing_and_repeated_values_before_request() {
    let sb = Sandbox::new("operation-choice-usage");
    let log = serve(&sock(&sb), |_| Response::Error("unexpected capture".into()));
    for flags in [
        vec!["--camera-choice"],
        vec!["--camera-choice", "{}"],
        vec![
            "--camera-choice",
            ENROLLMENT_CHOICE,
            "--camera-choice",
            ENROLLMENT_CHOICE,
        ],
    ] {
        let mut args = vec!["enroll", "--user", "tester"];
        args.extend(flags);
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 2, "{err}");
    }
    assert!(log.lock().unwrap().is_empty());
}

const SPLIT_ENROLLMENT_CHOICE: &str = r#"{"expected":{"supervisor_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":3,"rgb":{"instance_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":7,"endpoint":"/dev/video0"},"ir":{"instance_id":"cccccccccccccccccccccccccccccccc","generation":7,"endpoint":"/dev/video1"}},"authorization":{"generation":9,"token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}"#;

const SPLIT_ENROLLMENT_CHOICE_ZERO_REVISION: &str = r#"{"expected":{"supervisor_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":0,"rgb":{"instance_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":7,"endpoint":"/dev/video0"},"ir":{"instance_id":"cccccccccccccccccccccccccccccccc","generation":7,"endpoint":"/dev/video1"}},"authorization":{"generation":9,"token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}"#;

/// The same choice as a non-root `irlume split list` shows it: both endpoints
/// are 16-hex daemon-keyed tokens, not node paths.
fn split_enrollment_choice_with_endpoint_tokens() -> String {
    SPLIT_ENROLLMENT_CHOICE
        .replace("/dev/video0", "0123456789abcdef")
        .replace("/dev/video1", "fedcba9876543210")
}

#[test]
fn split_camera_choice_cli_sends_exact_guard_and_never_retries_old_daemon() {
    let joined = format!("--split-camera-choice={SPLIT_ENROLLMENT_CHOICE}");
    for add in [false, true] {
        for equals in [false, true] {
            let sb = Sandbox::new(&format!("split-choice-{add}-{equals}"));
            let log = serve(&sock(&sb), |_| Response::Error("bad request".into()));
            let mut args = vec!["enroll", "--user", "tester"];
            if equals {
                args.push(joined.as_str());
            } else {
                args.extend(["--split-camera-choice", SPLIT_ENROLLMENT_CHOICE]);
            }
            if add {
                args.push("--add-camera");
            } else {
                args.push("--reset");
            }
            let (code, _, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 1, "{args:?}: {err}");
            let verb = if add { "add-camera" } else { "enroll" };
            let unsupported = format!(
                "{verb} failed: split enrollment needs a newer irlumed; restart it after the \
                 upgrade (no fallback attempted)"
            );
            assert!(err.lines().any(|line| line == unsupported), "{err}");
            let log = log.lock().unwrap();
            assert_eq!(
                log.len(),
                1,
                "an unsupported split choice must never retry another operation"
            );
            let value = serde_json::to_value(&log[0]).unwrap();
            let name = if add {
                "AddSplitCameraGroupOn"
            } else {
                "EnrollSplitOn"
            };
            assert_eq!(
                value[name]["pair"],
                serde_json::from_str::<serde_json::Value>(SPLIT_ENROLLMENT_CHOICE).unwrap(),
                "{args:?}"
            );
            if !add {
                assert_eq!(value[name]["reset"], true);
            }
            assert!(!sb.path("cfg/cameras.conf").exists());
        }
    }
}

#[test]
fn split_camera_choice_cli_forwards_user_profile_and_scans_without_reset() {
    let pair = serde_json::from_str::<serde_json::Value>(SPLIT_ENROLLMENT_CHOICE).unwrap();
    let sb = Sandbox::new("split-choice-forward-enroll");
    let log = serve(&sock(&sb), |_| Response::Enrolled {
        profile: "Night".into(),
        created: true,
        added: 3,
        total: 3,
        room: Some(27),
        added_scans: vec!["Scan 1".into(), "Scan 2".into(), "Scan 3".into()],
        ambient_lit: None,
        coverage: None,
    });
    let (code, out, err) = run(&mut sb.cmd(&[
        "enroll",
        "--user",
        "tester",
        "--name",
        "Night",
        "--scans",
        "3",
        "--split-camera-choice",
        SPLIT_ENROLLMENT_CHOICE,
    ]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("[enroll] enrolled 'Night' with 3 scans"),
        "{out}"
    );
    let log = log.lock().unwrap();
    match log.as_slice() {
        [Request::EnrollSplitOn {
            user,
            profile,
            scans,
            reset,
            pair: sent,
        }] => {
            assert_eq!(user, "tester");
            assert_eq!(profile.as_deref(), Some("Night"));
            assert_eq!(*scans, Some(3));
            assert!(!reset, "--reset was not passed");
            assert_eq!(serde_json::to_value(sent).unwrap(), pair);
        }
        other => panic!("expected one EnrollSplitOn request, got {other:?}"),
    }

    let sb = Sandbox::new("split-choice-forward-add");
    let log = serve(&sock(&sb), |_| {
        Response::Ok("split camera group enrolled; it can now authenticate this account".into())
    });
    let (code, out, err) = run(&mut sb.cmd(&[
        "enroll",
        "--user",
        "tester",
        "--add-camera",
        "--name",
        "Night",
        "--scans",
        "2",
        "--split-camera-choice",
        SPLIT_ENROLLMENT_CHOICE,
    ]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(
            "[add-camera] split camera group enrolled; it can now authenticate this account"
        ),
        "{out}"
    );
    let log = log.lock().unwrap();
    match log.as_slice() {
        [Request::AddSplitCameraGroupOn {
            user,
            profile,
            scans,
            pair: sent,
        }] => {
            assert_eq!(user, "tester");
            assert_eq!(profile.as_deref(), Some("Night"));
            assert_eq!(*scans, Some(2));
            assert_eq!(serde_json::to_value(sent).unwrap(), pair);
        }
        other => panic!("expected one AddSplitCameraGroupOn request, got {other:?}"),
    }
}

#[test]
fn split_camera_choice_cli_reports_daemon_refusals_as_is() {
    let choice = split_enrollment_choice_with_endpoint_tokens();
    let pair = serde_json::from_str::<serde_json::Value>(&choice).unwrap();
    for add in [false, true] {
        // The closed activation gate, a stale or unknown choice, and the fixed
        // text a non-root caller gets when the split enrollment itself fails.
        let fixed = if add {
            "split camera group enrollment did not complete"
        } else {
            "split camera enrollment did not complete"
        };
        for (tag, reply) in [
            (
                "closed",
                "policy: split enrollment and authentication are not enabled",
            ),
            (
                "stale",
                "split enrollment choice changed or is unavailable; list and confirm the pair again",
            ),
            ("fixed", fixed),
        ] {
            let sb = Sandbox::new(&format!("split-choice-refusal-{tag}-{add}"));
            let log = serve(&sock(&sb), move |_| Response::Error(reply.into()));
            let mut args = vec![
                "enroll",
                "--user",
                "tester",
                "--split-camera-choice",
                choice.as_str(),
            ];
            if add {
                args.push("--add-camera");
            }
            let (code, _, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 1, "{args:?}: {err}");
            let verb = if add { "add-camera" } else { "enroll" };
            let reported = format!("{verb} failed: {reply}");
            assert!(err.lines().any(|line| line == reported), "{err}");
            assert!(!err.contains("newer irlumed"), "{err}");
            let log = log.lock().unwrap();
            assert_eq!(log.len(), 1, "a refusal must never retry another operation");
            let value = serde_json::to_value(&log[0]).unwrap();
            let name = if add {
                "AddSplitCameraGroupOn"
            } else {
                "EnrollSplitOn"
            };
            assert_eq!(value[name]["pair"], pair, "{value}");
        }
    }
}

#[test]
fn enrollment_notices_describe_the_pair_each_choice_captures_on() {
    let sb = Sandbox::new("choice-notices");
    let measured_enroll = "[enroll] if this camera pair has no measured capture mode yet, \
                           irlume measures it first (one time, up to a minute; the IR emitter \
                           fires)";
    let measured_add = "[add-camera] an unmeasured pair is measured first (one time, up to a \
                        minute; the IR emitter fires)";
    let standing_add = "[add-camera] 'tester': capturing this face on the CURRENT camera pair;";
    let chosen_add = "[add-camera] 'tester': capturing this face on the chosen pair;";
    let split_enroll =
        "[enroll] capturing RGB then IR on the chosen split pair (no capture-mode measurement)";
    let split_add =
        "[add-camera] capturing RGB then IR on the chosen split pair (no capture-mode measurement)";
    for (flags, add, shown) in [
        (vec![], false, vec![measured_enroll]),
        (vec![], true, vec![standing_add, measured_add]),
        (
            vec!["--camera-choice", ENROLLMENT_CHOICE],
            false,
            vec![measured_enroll],
        ),
        (
            vec!["--camera-choice", ENROLLMENT_CHOICE],
            true,
            vec![chosen_add, measured_add],
        ),
        (
            vec!["--split-camera-choice", SPLIT_ENROLLMENT_CHOICE],
            false,
            vec![split_enroll],
        ),
        (
            vec!["--split-camera-choice", SPLIT_ENROLLMENT_CHOICE],
            true,
            vec![chosen_add, split_add],
        ),
    ] {
        let mut args = vec!["enroll", "--user", "tester"];
        args.extend(flags.iter().copied());
        if add {
            args.push("--add-camera");
        }
        // No daemon listens: every notice precedes the request.
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 1, "{args:?}: {err}");
        assert!(err.contains("irlumed is not running"), "{args:?}: {err}");
        for notice in [
            measured_enroll,
            measured_add,
            standing_add,
            chosen_add,
            split_enroll,
            split_add,
        ] {
            assert_eq!(
                err.lines().any(|line| line.starts_with(notice)),
                shown.contains(&notice),
                "{args:?}: {notice}: {err}"
            );
        }
    }
}

#[test]
fn split_camera_choice_cli_refuses_malformed_missing_repeated_and_combined_values_before_request() {
    let sb = Sandbox::new("split-choice-usage");
    let log = serve(&sock(&sb), |_| Response::Error("unexpected capture".into()));
    let joined = format!("--split-camera-choice={SPLIT_ENROLLMENT_CHOICE}");
    let ordinary_joined = format!("--camera-choice={ENROLLMENT_CHOICE}");
    let missing = "[enroll] --split-camera-choice needs a JSON choice";
    // The invalid reason is fixed. A choice that fails the choice's own
    // top-level check (revision 0, same endpoint) has no position; every
    // other decode failure, including a bad authorization token, adds it.
    let invalid = "[enroll] invalid --split-camera-choice: not a valid split choice";
    let invalid_empty = format!("{invalid} (JSON line 1, column 2)");
    let invalid_member = format!("{invalid} (JSON line 1, column 18)");
    let repeated = "[enroll] --split-camera-choice may be given only once";
    let combined = "[enroll] --camera-choice and --split-camera-choice cannot be combined";
    let cases = [
        (vec!["--split-camera-choice"], missing),
        (vec!["--split-camera-choice="], missing),
        // A following flag is not the choice, as in `irlume split`.
        (vec!["--split-camera-choice", "--reset"], missing),
        (vec!["--split-camera-choice", "{}"], invalid_empty.as_str()),
        (
            vec!["--split-camera-choice", r#"{"unlisted_member":1}"#],
            invalid_member.as_str(),
        ),
        (
            vec![
                "--split-camera-choice",
                SPLIT_ENROLLMENT_CHOICE_ZERO_REVISION,
            ],
            invalid,
        ),
        (
            vec![
                "--split-camera-choice",
                SPLIT_ENROLLMENT_CHOICE,
                "--split-camera-choice",
                SPLIT_ENROLLMENT_CHOICE,
            ],
            repeated,
        ),
        (
            vec![
                "--split-camera-choice",
                SPLIT_ENROLLMENT_CHOICE,
                joined.as_str(),
            ],
            repeated,
        ),
        (
            vec![
                "--camera-choice",
                ENROLLMENT_CHOICE,
                "--split-camera-choice",
                SPLIT_ENROLLMENT_CHOICE,
            ],
            combined,
        ),
        (vec![ordinary_joined.as_str(), joined.as_str()], combined),
    ];
    for add in [false, true] {
        for (flags, reason) in &cases {
            let mut args = vec!["enroll", "--user", "tester"];
            if add {
                args.push("--add-camera");
            }
            args.extend(flags.iter().copied());
            let (code, _, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 2, "{args:?}: {err}");
            assert!(err.lines().any(|line| line == *reason), "{args:?}: {err}");
        }
    }
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn help_lists_both_enrollment_camera_choice_flags() {
    let sb = Sandbox::new("help-enroll-choices");
    let (code, out, err) = run(&mut sb.cmd(&["--help"]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("[--camera-choice JSON] [--split-camera-choice JSON]"),
        "{out}"
    );
    assert!(out.contains("capture a face profile"), "{out}");
}

#[test]
fn enroll_reports_a_new_profile_and_forwards_the_flags() {
    let sb = Sandbox::new("enrollnew");
    let log = serve(&sock(&sb), |_| Response::Enrolled {
        profile: "Night".into(),
        created: true,
        added: 3,
        total: 3,
        room: Some(27),
        added_scans: vec!["Scan 1".into(), "Scan 2".into(), "Scan 3".into()],
        ambient_lit: None,
        coverage: None,
    });
    let (code, out, _) = run(&mut sb.cmd(&[
        "enroll", "--user", "tester", "--name", "Night", "--scans", "3",
    ]));
    assert_eq!(code, 0);
    assert!(
        out.contains(
            "[enroll] enrolled 'Night' with 3 scans\n\
             [enroll] if face sign-in stops working, `irlume tui` shows why.\n"
        ),
        "{out}"
    );

    let log = log.lock().unwrap();
    match &log[0] {
        Request::Enroll {
            user,
            profile,
            scans,
            reset,
        } => {
            assert_eq!(user, "tester");
            assert_eq!(profile.as_deref(), Some("Night"));
            assert_eq!(*scans, Some(3));
            assert!(!reset, "--reset was not passed");
        }
        other => panic!("expected an Enroll request, got {other:?}"),
    }
}

#[test]
fn enroll_rejects_missing_name_and_conflicting_modes_and_preserves_hyphenated_equals_name() {
    let sb = Sandbox::new("enroll-validate");
    let log = serve(&sock(&sb), |req| match req {
        Request::Enroll { profile, .. } => Response::Enrolled {
            profile: profile.clone().unwrap_or_else(|| "Default".into()),
            created: true,
            added: 2,
            total: 2,
            room: Some(28),
            added_scans: vec!["Scan 1".into(), "Scan 2".into()],
            ambient_lit: None,
            coverage: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    for invalid in [
        &["enroll", "--user", "tester", "--name"][..],
        &["enroll", "--user", "tester", "--name="][..],
        &["enroll", "--user", "tester", "--name", "--reset"][..],
        &["enroll", "--user", "tester", "--name", "A", "--name", "B"][..],
        &["enroll", "--user", "tester", "--reset", "--add-camera"][..],
        &["enroll", "--user", "tester", "--add-camera", "--reset"][..],
        &["enroll", "--user", "tester", "--bogus"][..],
        &["enroll", "--user", "tester", "extra"][..],
    ] {
        let (code, _, err) = run(&mut sb.cmd(invalid));
        assert_eq!(code, 2, "invalid={invalid:?} stderr={err}");
        assert!(err.contains("[enroll]"), "invalid={invalid:?} stderr={err}");
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "invalid enroll arguments must never dispatch an RPC: {:?}",
        log.lock().unwrap()
    );

    // Literal leading hyphens continue to work via `--name=VALUE`.
    for literal in ["--leading-hyphen", "-short"] {
        let flag = format!("--name={literal}");
        let (code, out, err) =
            run(&mut sb.cmd(&["enroll", "--user", "tester", flag.as_str(), "--scans=2"]));
        assert_eq!(code, 0, "literal={literal} stdout={out} stderr={err}");
        let req = log.lock().unwrap().pop().expect("Enroll request");
        match req {
            Request::Enroll {
                user,
                profile,
                scans,
                reset,
            } => {
                assert_eq!(user, "tester");
                assert_eq!(profile.as_deref(), Some(literal));
                assert_eq!(scans, Some(2));
                assert!(!reset);
            }
            other => panic!("expected Enroll for {literal}, got {other:?}"),
        }
    }
}

#[test]
fn enroll_improve_guides_coverage_and_rejects_incompatible_flags() {
    use irlume_common::{
        LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage, ProfileSummary,
    };

    let sb = Sandbox::new("enrollimprove");
    // Incompatible, duplicate, and unknown flags/positionals fail closed with
    // exit code 2 without contacting the daemon.
    let (code, _, err) = run(&mut sb.cmd(&["enroll", "--improve", "--reset"]));
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("--improve cannot be combined with --reset"),
        "{err}"
    );
    for bad in [
        &["enroll", "--improve", "--scnas", "5"][..],
        &["enroll", "--improve", "Main"][..],
        &["enroll", "--improve", "--scans", "3", "--scans", "5"][..],
    ] {
        let (code, _, err) = run(&mut sb.cmd(bad));
        assert_eq!(code, 2, "{bad:?}: {err}");
    }

    let pre = ProfileCoverage {
        total_scans: 5,
        max_scans: 30,
        classified_scans: 5,
        yaw: PoseYawBuckets {
            left: 0,
            center: 5,
            right: 0,
        },
        pitch: PosePitchBuckets {
            up: 0,
            level: 5,
            down: 0,
        },
        lighting: LightingBuckets {
            dim: 0,
            normal: 5,
            bright: 0,
        },
        yaw_bins_6: None,
        pitch_bins_6: None,
    };
    let post = ProfileCoverage {
        total_scans: 10,
        max_scans: 30,
        classified_scans: 10,
        yaw: PoseYawBuckets {
            left: 2,
            center: 6,
            right: 2,
        },
        pitch: PosePitchBuckets {
            up: 1,
            level: 8,
            down: 1,
        },
        lighting: LightingBuckets {
            dim: 2,
            normal: 6,
            bright: 2,
        },
        yaw_bins_6: Some([0, 2, 3, 3, 2, 0]),
        pitch_bins_6: Some([1, 0, 4, 4, 0, 1]),
    };
    let pre_c = pre.clone();
    let post_c = post.clone();
    let log = serve(&sock(&sb), move |req| match req {
        Request::ListProfiles { .. } => Response::Enrollment {
            profiles: vec![ProfileSummary {
                name: "Main".into(),
                scans: vec!["Face Scan 1".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: Some(pre_c.clone()),
            }],
            backend_generation: None,
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::AddScan { .. } => Response::Enrolled {
            profile: "Main".into(),
            created: false,
            added: 5,
            total: 10,
            room: Some(20),
            added_scans: vec!["Face Scan 6".into()],
            ambient_lit: Some(0),
            coverage: Some(post_c.clone()),
        },
        other => panic!("unexpected request: {other:?}"),
    });

    let (code, out, err) = run(&mut sb.cmd(&["enroll", "--improve", "--user", "tester"]));
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        out.contains("improving 'Main': coverage: 5/30 scans"),
        "{out}"
    );
    assert!(out.contains("suggested next conditions:"), "{out}");
    assert!(
        out.contains("improved 'Main': added 5 scan(s) (10 total)"),
        "{out}"
    );
    assert!(
        out.contains("coverage: 10/30 scans | yaw L:2 C:6 R:2"),
        "{out}"
    );
    assert!(
        out.contains("pose spread yaw 4/6 [0,2,3,3,2,0] pitch 4/6 [1,0,4,4,0,1]"),
        "{out}"
    );
    assert!(
        out.contains("next: wider frontal left and right turns"),
        "{out}"
    );

    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(matches!(
        &log[0],
        Request::ListProfiles {
            user,
            report_backend_generation: true,
            ..
        } if user == "tester"
    ));
    assert!(matches!(
        &log[1],
        Request::AddScan {
            user,
            profile,
            scans: Some(5),
            report_enrollment: true,
        } if user == "tester" && profile == "Main"
    ));
}

#[test]
fn enroll_refresh_requires_improve_and_sends_refresh_scan() {
    use irlume_common::ProfileSummary;

    let sb = Sandbox::new("enrollrefresh");
    // Bare `irlume enroll --refresh` without `--improve` is a usage error (exit 2).
    let (code, _, err) = run(&mut sb.cmd(&["enroll", "--refresh", "--user", "tester"]));
    assert_eq!(code, 2, "bare --refresh must exit 2: {err}");
    assert!(
        err.contains("--refresh is only valid with --improve"),
        "{err}"
    );

    // `irlume enroll --improve --refresh` sends Request::RefreshScan.
    let log = serve(&sock(&sb), move |req| match req {
        Request::ListProfiles { .. } => Response::Enrollment {
            profiles: vec![ProfileSummary {
                name: "Main".into(),
                scans: vec!["Face Scan 1".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            backend_generation: None,
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::RefreshScan { .. } => Response::Enrolled {
            profile: "Main".into(),
            created: false,
            added: 5,
            total: 30,
            room: Some(0),
            added_scans: vec!["Face Scan 11".into()],
            ambient_lit: Some(0),
            coverage: None,
        },
        other => panic!("unexpected request: {other:?}"),
    });
    let (code, out, err) =
        run(&mut sb.cmd(&["enroll", "--improve", "--refresh", "--user", "tester"]));
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        err.contains("older daemon") && err.contains("refresh history"),
        "{err}"
    );
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(matches!(
        &log[1],
        Request::RefreshScan {
            user,
            profile,
            scans: Some(5),
            report_enrollment: true,
        } if user == "tester" && profile == "Main"
    ));
}

#[test]
fn refresh_spelling_in_a_name_is_not_an_option() {
    let sb = Sandbox::new("refresh-operand");
    let requests = serve(&sock(&sb), |_| Response::Error("fixture reached".into()));
    for name in ["--refresh", "--refresh=no"] {
        for mut args in [
            vec!["enroll", "--user", "tester"],
            vec![
                "profiles",
                "rename",
                "--profile",
                "Main",
                "--user",
                "tester",
            ],
        ] {
            args.extend(["--name", name]);
            let (code, _, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 1, "{args:?}: {err}");
            let request = requests.lock().unwrap().pop().unwrap();
            match (args[0], request) {
                ("enroll", Request::Enroll { profile, .. }) => {
                    assert_eq!(profile.as_deref(), Some(name))
                }
                (
                    "profiles",
                    Request::RenameProfile {
                        profile, new_name, ..
                    },
                ) => {
                    assert_eq!(profile, "Main");
                    assert_eq!(new_name, name);
                }
                other => panic!("unexpected request: {other:?}"),
            }
            args.push("--refresh");
            let (code, _, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 2, "{args:?}: {err}");
            assert!(requests.lock().unwrap().is_empty());
        }
        let (code, _, err) = run(&mut sb.cmd(&[
            "profiles",
            "rename",
            "--profile",
            "Main",
            "--scan",
            "Front",
            "--name",
            name,
            "--user",
            "tester",
        ]));
        assert_eq!(code, 1, "{err}");
        assert!(matches!(
            requests.lock().unwrap().pop(),
            Some(Request::RenameScan { profile, scan, new_name, .. })
                if profile == "Main" && scan == "Front" && new_name == name
        ));
    }
}

#[test]
fn refresh_rejects_ambiguous_arguments_before_dispatch() {
    let sb = Sandbox::new("refresh-invalid");
    for extra in [
        &["false"][..],
        &["--unknown"],
        &["--profile=Other"],
        &["--user=alice", "--user", "bob"],
        &["--scans=3", "--scans", "4"],
    ] {
        let mut args = vec!["profiles", "add-scan", "--profile", "Main", "--refresh"];
        args.extend_from_slice(extra);
        let (code, _, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 2, "{args:?}: {err}");
    }
}

#[test]
fn add_scan_distinguishes_an_inline_profile_name_from_a_refresh_flag() {
    let sb = Sandbox::new("scan-name");
    let requests = serve(&sock(&sb), |_| Response::Ok("added".into()));
    let (code, _, err) = run(&mut sb.cmd(&[
        "profiles",
        "--user=tester",
        "--profile=--refresh",
        "add-scan",
    ]));
    assert_eq!(code, 0, "{err}");
    assert!(matches!(
        requests.lock().unwrap().as_slice(),
        [Request::AddScan { profile, scans: None, .. }] if profile == "--refresh"
    ));
}

#[test]
fn refresh_scan_on_an_older_daemon_explains_the_upgrade_without_retrying() {
    let sb = Sandbox::new("refresh-old");
    let requests = serve(&sock(&sb), |_| Response::Error("bad request".into()));
    let (code, _, err) = run(&mut sb.cmd(&[
        "profiles",
        "add-scan",
        "--profile",
        "Main",
        "--refresh",
        "--user",
        "tester",
    ]));
    assert_eq!(code, 1);
    assert!(matches!(
        requests.lock().unwrap().as_slice(),
        [Request::RefreshScan { .. }]
    ));
    assert!(err.contains("needs a newer irlumed"), "{err}");
}

#[test]
fn profiles_add_scan_refresh_wires_flag_and_rejects_misuse() {
    let sb = Sandbox::new("profilesrefresh");
    let (code, _, err) = run(&mut sb.cmd(&["profiles", "list", "--refresh", "--user", "tester"]));
    assert_eq!(code, 2, "profiles list --refresh must exit 2: {err}");
    assert!(err.contains("--refresh"), "{err}");

    let (code, _, err) = run(&mut sb.cmd(&[
        "profiles",
        "add-scan",
        "--profile",
        "Main",
        "--refresh=yes",
        "--user",
        "tester",
    ]));
    assert_eq!(
        code, 2,
        "profiles add-scan --refresh=yes must exit 2: {err}"
    );

    let (code, _, err) = run(&mut sb.cmd(&[
        "profiles",
        "add-scan",
        "--profile",
        "--refresh",
        "--user",
        "tester",
    ]));
    assert_eq!(
        code, 2,
        "profiles add-scan --profile --refresh must exit 2 instead of using --refresh as name: {err}"
    );

    let (code, _, err) = run(&mut sb.cmd(&[
        "profiles",
        "add-scan",
        "--profile",
        "Main",
        "--refresh",
        "--refresh",
        "--user",
        "tester",
    ]));
    assert_eq!(
        code, 2,
        "duplicate --refresh on profiles add-scan must exit 2: {err}"
    );

    let log = serve(&sock(&sb), move |req| match req {
        Request::RefreshScan { .. } => Response::Enrolled {
            profile: "Main".into(),
            created: false,
            added: 3,
            total: 30,
            room: Some(0),
            added_scans: vec!["Face Scan 11".into()],
            ambient_lit: Some(0),
            coverage: None,
        },
        other => panic!("unexpected request: {other:?}"),
    });
    let (code, out, err) = run(&mut sb.cmd(&[
        "profiles",
        "add-scan",
        "--profile",
        "Main",
        "--scans",
        "3",
        "--refresh",
        "--user",
        "tester",
    ]));
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        err.contains("older daemon") && err.contains("refresh history"),
        "{err}"
    );
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(matches!(
        &log[0],
        Request::RefreshScan {
            user,
            profile,
            scans: Some(3),
            report_enrollment: true,
        } if user == "tester" && profile == "Main"
    ));
}

#[test]
fn enroll_improve_binds_listed_backend_generation_without_relisting() {
    use irlume_common::{BackendProfileMutation, ProfileSummary};

    let sb = Sandbox::new("enrollimprovegen");
    let listed_gen = [0x42; 16];
    let log = serve(&sock(&sb), move |req| match req {
        Request::ListProfiles { .. } => Response::Enrollment {
            profiles: vec![ProfileSummary {
                name: "Main".into(),
                scans: vec!["Face Scan 1".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            backend_generation: Some(listed_gen),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::BackendProfileMutation {
            generation,
            mutation: BackendProfileMutation::AddScan { .. },
        } if *generation == listed_gen => Response::Error(
            "the inference backend changed; list face profiles and confirm again".into(),
        ),
        other => panic!("unexpected request: {other:?}"),
    });

    let (code, _, err) = run(&mut sb.cmd(&["enroll", "--improve", "--user", "tester"]));
    assert_eq!(code, 1, "changed backend must fail closed: {err}");
    assert!(
        err.contains("the inference backend changed"),
        "expected backend-change refusal in stderr: {err}"
    );

    let log = log.lock().unwrap();
    assert_eq!(
        log.len(),
        2,
        "must not issue a second ListProfiles or retry with a fresh generation: {log:?}"
    );
    assert!(matches!(
        &log[0],
        Request::ListProfiles {
            user,
            report_backend_generation: true,
            ..
        } if user == "tester"
    ));
    assert!(matches!(
        &log[1],
        Request::BackendProfileMutation {
            generation,
            mutation: BackendProfileMutation::AddScan {
                user,
                profile,
                scans: Some(5),
                report_enrollment: true,
            },
        } if *generation == listed_gen && user == "tester" && profile == "Main"
    ));
}

#[test]
fn enroll_merge_points_at_add_scan() {
    let sb = Sandbox::new("enrollmerge");
    serve(&sock(&sb), |_| Response::Enrolled {
        profile: "Face Profile 1".into(),
        created: false,
        added: 2,
        total: 8,
        room: Some(22),
        added_scans: vec!["Scan 7".into(), "Scan 8".into()],
        ambient_lit: None,
        coverage: None,
    });
    let (code, out, _) = run(&mut sb.cmd(&["enroll", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("already enrolled as 'Face Profile 1'"),
        "{out}"
    );
    assert!(out.contains("added 2 scans"), "{out}");
    assert!(out.contains("(8 total)"), "{out}");
    assert!(
        out.contains("profiles add-scan --profile 'Face Profile 1'"),
        "the merge message must name the follow-up command: {out}"
    );
    assert!(
        out.ends_with("\n[enroll] if face sign-in stops working, `irlume tui` shows why.\n"),
        "{out}"
    );
}

#[test]
fn identify_reports_match_and_no_match() {
    let sb = Sandbox::new("identok");
    serve(&sock(&sb), |_| Response::Identified {
        user: Some("tester".into()),
        profile: Some("Face Profile 1".into()),
        score: 0.87,
        live: true,
        reason: "match".into(),
        cause: None,
    });
    let (code, out, _) = run(&mut sb.cmd(&["identify"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("tester (profile 'Face Profile 1', score 0.870)"),
        "{out}"
    );

    let sb2 = Sandbox::new("identmiss");
    serve(&sock(&sb2), |_| Response::Identified {
        user: None,
        profile: None,
        score: 0.1,
        live: true,
        reason: "below threshold".into(),
        cause: None,
    });
    let (code, out, _) = run(&mut sb2.cmd(&["identify"]));
    assert_eq!(code, 1, "a live but unenrolled face is exit 1");
    assert!(
        out.contains("no match: live face, not enrolled (below threshold)"),
        "{out}"
    );
}

#[test]
fn status_renders_the_full_dashboard_from_daemon_answers() {
    let sb = Sandbox::new("statusok");
    serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Pong,
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: vec![ProfileSummary {
                name: "Face Profile 1".into(),
                scans: vec!["Scan 1".into(), "Scan 2".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        Request::KeyringInfo { .. } => Response::KeyringInfo {
            armed: true,
            policy: Some("Tier 2 (pcrlock)".into()),
            pcrs: vec![7],
            drifted: Some(true),
            kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
        },
        Request::RecoveryStatus { .. } => Response::RecoveryStatus {
            encrypted: true,
            recovery_set: true,
            tpm_present: true,
            key_present: true,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run(&mut sb.cmd(&["status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(out.contains("daemon        : running"), "{out}");
    assert!(out.contains("1 profile(s), 2 scan(s)"), "{out}");
    assert!(out.contains("Face Profile 1 (2 scan(s))"), "{out}");
    assert!(out.contains("keyring unlock: armed"), "{out}");
    assert!(out.contains("Tier 2 (pcrlock)"), "{out}");
    let keyring_row = out
        .lines()
        .find(|line| line.contains("keyring unlock:"))
        .unwrap();
    assert!(
        keyring_row.contains("PCR DRIFT")
            && keyring_row.contains("keyring arm")
            && !keyring_row.contains('\u{2705}'),
        "drift must be flagged with kind-aware remedy and no green checkmark: {keyring_row}"
    );
    assert!(out.contains("templates     : encrypted at rest"), "{out}");
    assert!(out.contains("recovery pass : set"), "{out}");

    // R2-DIAG-BUG-002: GNOME keyring token drift recommends typed-password
    // sign-in (keeping the existing envelope), and unknown kind stops at
    // inspection without prescribing `keyring arm`.
    for (tag, kind, must_have, must_not_have) in [
        (
            "status-drift-token",
            Some(irlume_common::KeyringSecretKind::GnomeKeyringToken),
            "typed password",
            "irlume keyring arm",
        ),
        (
            "status-drift-unknown",
            None,
            "irlume diag",
            "irlume keyring arm",
        ),
    ] {
        let sb_kind = Sandbox::new(tag);
        serve(&sock(&sb_kind), move |req| match req {
            Request::Ping => Response::Pong,
            Request::KeyringInfo { .. } => Response::KeyringInfo {
                armed: true,
                policy: Some("Tier 3 (literal PCR 7)".into()),
                pcrs: vec![7],
                drifted: Some(true),
                kind,
            },
            _ => Response::Error("unexpected".into()),
        });
        let (code, out, _) = run(&mut sb_kind.cmd(&["status", "--user", "tester"]));
        assert_eq!(code, 0);
        let row = out
            .lines()
            .find(|line| line.contains("keyring unlock:"))
            .unwrap_or_else(|| panic!("{tag}: missing keyring row in {out}"));
        assert!(
            row.contains(must_have) && !row.contains(must_not_have) && !row.contains('\u{2705}'),
            "{tag}: {row}"
        );
    }

    // Store I/O error on KeyringInfo must NOT fall back to HasSealedPassword;
    // it must remain "unknown" rather than masking a store read failure.
    let sb_io = Sandbox::new("status-keyring-io-err");
    let log_io = serve(&sock(&sb_io), |req| match req {
        Request::Ping => Response::Pong,
        Request::KeyringInfo { .. } => Response::Error("sealed store permission denied".into()),
        Request::HasSealedPassword { .. } => Response::HasPassword(true),
        _ => Response::Error("unexpected".into()),
    });
    let (code, out, _) = run(&mut sb_io.cmd(&["status", "--user", "tester"]));
    assert_eq!(code, 0);
    assert!(
        out.contains("keyring unlock: unknown"),
        "store I/O error must stay unknown: {out}"
    );
    assert!(
        !log_io
            .lock()
            .unwrap()
            .iter()
            .any(|r| matches!(r, Request::HasSealedPassword { .. })),
        "store I/O error must not fall back to HasSealedPassword"
    );
}

#[test]
fn reseal_rebinds_when_armed_and_refuses_when_not() {
    let sb = Sandbox::new("resealok");
    let log = serve(&sock(&sb), |req| match req {
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
        },
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run_stdin(&mut sb.cmd(&["reseal", "--user", "tester"]), "pw\n");
    assert_eq!(code, 0);
    assert!(out.contains("re-bound to current PCRs"), "{out}");
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|r| matches!(r, Request::HasSealedPassword { .. })),
        "reseal must not issue a redundant HasSealedPassword probe"
    );

    let sb2 = Sandbox::new("resealnone");
    serve(&sock(&sb2), |req| match req {
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: false,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, _, err) = run(&mut sb2.cmd(&["reseal", "--user", "tester"]));
    assert_eq!(code, 2, "nothing sealed = usage-class refusal");
    assert!(err.contains("has no sealed secret"), "{err}");
    assert!(
        err.contains("keyring arm"),
        "must name the setup command: {err}"
    );

    // Authorization / NSS errors from KeyringMetadata must surface directly,
    // never masquerading as "daemon unreachable".
    let sb3 = Sandbox::new("resealautherr");
    let log3 = serve(&sock(&sb3), |req| match req {
        Request::KeyringMetadata { .. } => Response::Error("not authorized to inspect bob".into()),
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(&mut sb3.cmd(&["reseal", "--user", "bob"]), "pw\n");
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("not authorized to inspect bob") && !err.contains("daemon unreachable"),
        "{err}"
    );
    assert!(
        matches!(
            log3.lock().unwrap().as_slice(),
            [Request::KeyringMetadata { .. }]
        ),
        "{:?}",
        log3.lock().unwrap()
    );
}

#[test]
fn reseal_aborts_on_transient_metadata_failure_without_sealing_or_prompting() {
    use irlume_common::KeyringSecretKind as K;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;

    // 1. Non-legacy error from KeyringMetadata must fail immediately, without
    //    prompting for a password, falling back to KeyringInfo, or sending
    //    SealPassword { kind: None }.
    let sb_err = Sandbox::new("reseal-meta-busy");
    let log_err = serve(&sock(&sb_err), |req| match req {
        Request::KeyringMetadata { .. } => Response::Error("daemon busy".into()),
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(&mut sb_err.cmd(&["reseal", "--user", "tester"]), "pw\n");
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("daemon busy"), "{err}");
    assert!(!out.contains("Re-binding"), "must not prompt: {out}");
    let sent_err = log_err.lock().unwrap().clone();
    assert!(
        !sent_err.iter().any(|r| matches!(
            r,
            Request::SealPassword { .. } | Request::KeyringInfo { .. }
        )),
        "transient KeyringMetadata error must not fall back or seal: {sent_err:?}"
    );

    // 2. Transport failure on KeyringMetadata (peer closes connection without reply)
    //    must abort without sending SealPassword.
    let sb_eof = Sandbox::new("reseal-meta-eof");
    let sock_eof = sock(&sb_eof);
    let listener = UnixListener::bind(&sock_eof).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Request>::new()));
    let seen_srv = std::sync::Arc::clone(&seen);
    let server = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let req: Request = serde_json::from_str(&line).unwrap();
            seen_srv.lock().unwrap().push(req);
            // Drop KeyringMetadata connection with no reply (transport failure).
        }
    });
    let (code, out, err) = run_stdin(&mut sb_eof.cmd(&["reseal", "--user", "tester"]), "pw\n");
    server.join().unwrap();
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(!out.contains("Re-binding"), "must not prompt: {out}");
    assert!(err.contains("failed to inspect armed secret"), "{err}");
    let sent_eof = seen.lock().unwrap().clone();
    assert!(
        !sent_eof
            .iter()
            .any(|r| matches!(r, Request::SealPassword { .. })),
        "transport failure must never send SealPassword: {sent_eof:?}"
    );

    // 3. Exact legacy "bad request" / "no such request" on KeyringMetadata falls
    //    back to KeyringInfo, preserving the armed kind when KeyringInfo succeeds
    //    and refusing cleanly when KeyringInfo fails.
    for legacy_err in ["bad request", "no such request"] {
        let sb_leg = Sandbox::new(&format!("reseal-leg-{}", legacy_err.replace(' ', "-")));
        let log_leg = serve(&sock(&sb_leg), move |req| match req {
            Request::KeyringMetadata { .. } => Response::Error(legacy_err.into()),
            Request::KeyringInfo { .. } => Response::KeyringInfo {
                armed: true,
                policy: None,
                pcrs: Vec::new(),
                drifted: None,
                kind: Some(K::LoginPassword),
            },
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("unexpected request".into()),
        });
        let (code, out, err) = run_stdin(&mut sb_leg.cmd(&["reseal", "--user", "tester"]), "pw\n");
        assert_eq!(code, 0, "{legacy_err}: {out}\n{err}");
        let sent = log_leg.lock().unwrap().clone();
        assert!(
            matches!(
                sent.as_slice(),
                [
                    Request::KeyringMetadata { .. },
                    Request::KeyringInfo { .. },
                    Request::SealPassword {
                        kind: Some(K::LoginPassword),
                        ..
                    },
                    ..
                ]
            ),
            "{legacy_err}: {sent:?}"
        );
    }

    let sb_leg_fail = Sandbox::new("reseal-leg-fail");
    let log_leg_fail = serve(&sock(&sb_leg_fail), |req| match req {
        Request::KeyringMetadata { .. } => Response::Error("bad request".into()),
        Request::KeyringInfo { .. } => Response::Error("tpm busy".into()),
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb_leg_fail.cmd(&["reseal", "--user", "tester"]),
        "pw\n",
    );
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("tpm busy"), "{err}");
    assert!(!out.contains("Re-binding"), "must not prompt: {out}");
    assert!(
        !log_leg_fail
            .lock()
            .unwrap()
            .iter()
            .any(|r| matches!(r, Request::SealPassword { .. })),
        "failed KeyringInfo fallback must never send SealPassword"
    );

    // 4. KeyringMetadata reporting armed=true, kind=None (an envelope irlumed
    //    cannot read, which may hold a GNOME keyring token) must fail closed
    //    BEFORE prompting and send zero KeyringInfo or SealPassword requests.
    let sb_unreadable = Sandbox::new("reseal-meta-unreadable");
    let log_unreadable = serve(&sock(&sb_unreadable), |req| match req {
        Request::KeyringMetadata { .. } => Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: Vec::new(),
            drifted: None,
            kind: None,
        },
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb_unreadable.cmd(&["reseal", "--user", "tester"]),
        "pw\n",
    );
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("sealed secret irlumed cannot read")
            && err.contains("Nothing was sealed")
            && err.contains(
                &sb_unreadable
                    .path("keyring/tester.json")
                    .display()
                    .to_string()
            ),
        "{err}"
    );
    assert!(!out.contains("Re-binding"), "must not prompt: {out}");
    let sent_unreadable = log_unreadable.lock().unwrap().clone();
    assert!(
        !sent_unreadable.iter().any(|r| matches!(
            r,
            Request::SealPassword { .. } | Request::KeyringInfo { .. }
        )),
        "unreadable KeyringMetadata must not fall back or seal: {sent_unreadable:?}"
    );

    // 5. Legacy KeyringInfo fallback with `armed: true, kind: None` (even on an
    //    oo7-daemon session) refuses BEFORE prompting or sealing.
    if !is_root() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sb_oo7 = secret_service_sandbox("reseal-oo7-fail-before-prompt", "oo7-daemon");
        let passwd = sb_oo7.fake_passwd_for_tester(&sb_oo7.path("home"));
        let info_calls = AtomicUsize::new(0);
        let log_oo7 = serve(&sock(&sb_oo7), move |req| match req {
            Request::KeyringMetadata { .. } => Response::Error("bad request".into()),
            Request::KeyringInfo { .. } => {
                let n = info_calls.fetch_add(1, Ordering::SeqCst);
                let kind = if n == 0 {
                    None
                } else {
                    Some(K::GnomeKeyringToken)
                };
                Response::KeyringInfo {
                    armed: true,
                    policy: None,
                    pcrs: Vec::new(),
                    drifted: None,
                    kind,
                }
            }
            Request::SealPassword { .. } => Response::PasswordSealed,
            _ => Response::Error("unexpected request".into()),
        });
        let mut cmd = support::isolated_user_command(
            &sb_oo7.root,
            BIN,
            &["reseal", "--user", "tester"],
            &["busctl"],
            &sb_oo7.hidden,
            &[(&passwd, "/etc/passwd")],
        );
        cmd.env("IRLUME_SOCKET", sock(&sb_oo7))
            .env("IRLUME_OS_RELEASE", sb_oo7.path("no-os-release"))
            .env("IRLUME_KWALLET_INIT", sb_oo7.path("wallet-salt-helper"))
            .env("IRLUME_PCRLOCK_JSON", sb_oo7.path("no-pcrlock.json"));
        let (code, out, err) = run_stdin(with_session_bus(&mut cmd), "pw\n");
        assert_eq!(code, 1, "{out}\n{err}");
        assert!(
            !out.contains("Re-binding"),
            "unidentified legacy KeyringInfo must abort before password prompt: {out}"
        );
        assert!(
            err.contains("cannot read or identify") && err.contains("GNOME keyring token"),
            "{err}"
        );
        assert_eq!(
            log_oo7
                .lock()
                .unwrap()
                .iter()
                .filter(|r| matches!(r, Request::KeyringInfo { .. }))
                .count(),
            1,
            "must refuse on the first unidentified KeyringInfo without calling arm_kind_hint"
        );
        assert!(
            !log_oo7
                .lock()
                .unwrap()
                .iter()
                .any(|r| matches!(r, Request::SealPassword { .. })),
            "unidentified legacy KeyringInfo must never send SealPassword"
        );
    }
}

#[test]
fn uninstall_refuses_on_nixos_with_declarative_instructions() {
    let sb = Sandbox::new("uninstall-nixos");
    std::fs::write(sb.path("os-release"), NIXOS_OS_RELEASE).unwrap();
    let mut cmd = sb.cmd(&["uninstall", "--yes"]);
    cmd.env("IRLUME_OS_RELEASE", sb.path("os-release"));
    let (code, out, err) = run(&mut cmd);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        err.contains("services.irlume.enable = false")
            && err.contains("nixos-rebuild switch")
            && err.contains("/var/lib/irlume")
            && err.contains("Nothing was changed."),
        "NixOS uninstall must print declarative teardown instructions: {err}"
    );
}

#[test]
fn set_cameras_and_ir_setup_success_paths() {
    let sb = Sandbox::new("camok");
    let log = serve(&sock(&sb), |req| match req {
        Request::SetCameras { .. } => Response::Ok("cameras saved".into()),
        Request::SetupIrEmitter { .. } => Response::Ok("emitter enabled".into()),
        _ => Response::Error("unexpected request".into()),
    });

    let (code, out, _) = run(&mut sb.cmd(&["set-cameras", "/dev/video0", "/dev/video2"]));
    assert_eq!(code, 0);
    assert!(out.contains("[set-cameras] cameras saved"), "{out}");

    let (code, out, _) = run(&mut sb.cmd(&["ir-setup", "--dry-run"]));
    assert_eq!(code, 0);
    assert!(out.contains("[ir-setup] emitter enabled"), "{out}");

    let log = log.lock().unwrap();
    assert!(
        matches!(&log[0], Request::SetCameras { rgb, ir } if rgb == "/dev/video0" && ir == "/dev/video2"),
        "cameras request must carry both nodes: {:?}",
        log[0]
    );
    assert!(
        matches!(&log[1], Request::SetupIrEmitter { dry_run: true }),
        "--dry-run must be forwarded: {:?}",
        log[1]
    );
}

#[test]
fn setup_walks_every_step_noninteractively() {
    let sb = Sandbox::new("setupok");
    serve(&sock(&sb), |req| match req {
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
            created: true,
            added: 6,
            total: 6,
            room: Some(24),
            added_scans: Vec::new(),
            ambient_lit: None,
            coverage: None,
        },
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    // Piped stdin: yes/no prompts take their defaults (enroll: yes, arm: yes),
    // and the keyring arm reads this line as the login password.
    let (code, out, _) = run_stdin(
        &mut sb.cmd_with_fakes(&["setup", "--user", "nobody"]),
        "pw\n",
    );
    assert_eq!(code, 0);
    assert!(out.contains("[1/6] Preflight"), "{out}");
    // The third-party offer step is REMOVED (ADR-0015: shipped cues are
    // default-on), so setup must neither fetch external weights nor print the
    // old offer or skipped step numbers.
    assert!(!out.contains("[3/7] Anti-spoof model"), "{out}");
    assert!(!out.contains("models enable"), "{out}");
    assert!(
        out.contains("[2/6]")
            && out.contains("[3/6]")
            && out.contains("[4/6] Recovery passphrase (manual step")
            && !out.contains("Set a recovery passphrase now?"),
        "setup must number steps cleanly and mark manual follow-ups honestly: {out}"
    );
    assert!(
        out.contains("enrolled 'Face Profile 1' with 6 scans"),
        "{out}"
    );
    assert!(out.contains("armed"), "{out}");
    assert!(
        out.contains("[6/6] PAM login wiring (manual step)"),
        "{out}"
    );
    assert!(out.contains("[manual] Recovery passphrase"), "{out}");
    assert!(out.contains("irlume login status"), "{out}");
    assert!(out.contains("setup complete"), "{out}");
}

#[test]
fn setup_capture_blocked_suppresses_enroll_and_rgb_only_limits_scope() {
    // R2-DIAG-BUG-024 / R2-OVL-012 / R2-DIAG-IMP-006: when daemon reports
    // capture_blocked=true, setup must fail preflight cleanly, surface the
    // precaution, and never issue Request::Enroll.
    let sb_blocked = Sandbox::new("setupblocked");
    let log = serve(&sock(&sb_blocked), |req| match req {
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
            capture_blocked: Some(true),
            debug_logging_active: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run_stdin(
        &mut sb_blocked.cmd_with_fakes(&["setup", "--user", "tester"]),
        "y\n",
    );
    assert_eq!(code, 1, "capture_blocked must fail setup preflight: {out}");
    assert!(
        out.contains("Camera stop unconfirmed")
            && out.contains("integrated camera")
            && out.contains("[failed] Camera readiness"),
        "{out}"
    );
    let requests = log.lock().unwrap();
    assert!(
        !requests.iter().any(|r| matches!(r, Request::Enroll { .. })),
        "capture_blocked must suppress Enroll requests: {requests:?}"
    );

    // R2-PARITY-014: RGB-only (tier="convenience") setup tailors keyring and
    // PAM guidance to live-session lock-screen scope without promising login
    // or wallet unlock.
    let sb_rgb = Sandbox::new("setuprgb");
    serve(&sock(&sb_rgb), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "convenience".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: false,
            rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
            ir_pad: None,
            version: env!("CARGO_PKG_VERSION").into(),
            apparmor: None,
            split_trust: None,
            model_cache: None,
            capture_blocked: Some(false),
            debug_logging_active: None,
        },
        Request::ListProfiles { .. } => Response::Enrollment {
            backend_generation: None,
            profiles: vec![irlume_common::ProfileSummary {
                name: "Face Profile 1".into(),
                scans: vec!["Scan 1".into()],
                scans_by_recognizer: std::collections::BTreeMap::new(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, _) = run_stdin(
        &mut sb_rgb.cmd_with_fakes(&["setup", "--user", "nobody"]),
        "n\n",
    );
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("RGB-only camera") && out.contains("live-session lock"),
        "{out}"
    );
    assert!(
        out.contains("[skipped] Keyring unlock"),
        "RGB-only setup must skip keyring arming: {out}"
    );
}

#[test]
fn setup_fingerprint_only_without_camera_succeeds() {
    let sb = Sandbox::new("setupfponly");
    std::fs::create_dir_all(sb.path("cfg")).unwrap();
    std::fs::write(sb.path("cfg/method"), "fingerprint\n").unwrap();
    serve(&sock(&sb), |req| match req {
        Request::Ping => Response::Pong,
        Request::Health => Response::Health {
            tier: "none".into(),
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
            capture_blocked: Some(false),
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
        Request::SealPassword { .. } => Response::PasswordSealed,
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run_stdin(
        &mut sb.cmd_with_fakes(&["setup", "--user", "nobody"]),
        "pw\n",
    );
    assert_eq!(
        code, 0,
        "fingerprint-only setup without a camera must succeed: out={out}\nerr={err}"
    );
    assert!(
        out.contains("[skipped] Camera readiness")
            && out.contains("[skipped] Face enrollment")
            && out.contains("setup complete"),
        "{out}"
    );
}

#[test]
fn support_report_slow_tpm_readiness_does_not_starve_snapshot() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    const PACKAGE_TOOLS: [&str; 5] = ["rpm", "dnf", "dpkg-query", "apt-cache", "pacman"];
    let sb = Sandbox::new("sr-slow-tpm");
    for tool in PACKAGE_TOOLS {
        sb.fake_tool(tool, "exit 1");
    }
    let snapshot: irlume_common::diagnostics::SupportSnapshot =
        serde_json::from_value(served_support_snapshot()).unwrap();

    let sock_path = sock(&sb);
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_server.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let snap = snapshot.clone();
                    workers.push(std::thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut line = String::new();
                        if BufReader::new(&stream).read_line(&mut line).is_err() {
                            return;
                        }
                        let Ok(req) = serde_json::from_str::<Request>(&line) else {
                            return;
                        };
                        let reply = match req {
                            Request::TpmReadiness => {
                                // Exceed the 1.5 s TPM sub-budget so the client
                                // must time out TPM without starving SupportSnapshot.
                                std::thread::sleep(std::time::Duration::from_millis(2_500));
                                Response::Error("late".into())
                            }
                            Request::SupportSnapshot { .. } => {
                                Response::SupportSnapshot(Box::new(snap))
                            }
                            Request::Health => Response::Health {
                                tier: "secure".into(),
                                rgb_dev: None,
                                ir_dev: None,
                                mesh: true,
                                adapter: true,
                                rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
                                ir_pad: Some(irlume_common::PadModelStatus::Loaded),
                                version: env!("CARGO_PKG_VERSION").into(),
                                apparmor: None,
                                split_trust: Some(false),
                                model_cache: None,
                                capture_blocked: Some(false),
                                debug_logging_active: None,
                            },
                            _ => Response::Error("bad request".into()),
                        };
                        if let Ok(mut out) = serde_json::to_vec(&reply) {
                            out.push(b'\n');
                            let _ = stream.write_all(&out);
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let started = std::time::Instant::now();
    let (code, stdout, stderr) = run(sb
        .isolated_root_cmd(
            &["support-report", "--json", "--contract", "1"],
            &PACKAGE_TOOLS,
        )
        .env_remove("IRLUME_TCTI"));
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "support-report must complete within passive budget even when TpmReadiness stalls (took {elapsed:?})"
    );
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(doc["ok"], true, "{stdout}");
    let checks = doc["data"]["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "daemon_reachable" && c["state"] == "pass"),
        "live daemon must stay reachable when TpmReadiness times out: {stdout}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "tpm_present" && c["state"] == "unknown"),
        "timed-out TpmReadiness must report tpm_present=unknown: {stdout}"
    );
    assert!(
        doc["data"]["daemon"].is_object(),
        "SupportSnapshot must still be collected within remaining passive budget: {stdout}"
    );
}

#[test]
fn unexpected_daemon_responses_are_reported_not_trusted() {
    let sb = Sandbox::new("pongdaemon");
    // A daemon that answers everything with Pong: every command must fail
    // loudly rather than treat it as success.
    serve(&sock(&sb), |_| Response::Pong);
    let cases: &[&[&str]] = &[
        &["keyring", "status", "--user", "tester"],
        &["profiles", "list", "--user", "tester"],
        &["enroll", "--user", "tester"],
        &["identify"],
        &["set-cameras", "/dev/video0", "/dev/video2"],
        &["ir-setup", "--dry-run"],
        &["recovery", "status", "--user", "tester"],
    ];
    for argv in cases {
        let (code, _, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 1, "{argv:?} must fail on a nonsense response");
        assert!(
            err.contains("unexpected response"),
            "{argv:?} stderr: {err}"
        );
    }
}

// --------------------------------------------------- repo-backed update paths

/// Minimal mirror of irlume_common::platform::distro_family (ID + ID_LIKE),
/// so this test can pick the branch that will actually run on this host.
fn host_family() -> &'static str {
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let field = |key: &str| -> String {
        os.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().trim_matches('"').to_lowercase())
            .unwrap_or_default()
    };
    let hay = format!("{} {}", field("ID="), field("ID_LIKE="));
    if ["debian", "ubuntu", "mint", "pop", "raspbian"]
        .iter()
        .any(|d| hay.contains(d))
    {
        "debian"
    } else if ["fedora", "rhel", "centos", "rocky", "alma"]
        .iter()
        .any(|d| hay.contains(d))
    {
        "fedora"
    } else if ["arch", "manjaro", "endeavouros", "garuda"]
        .iter()
        .any(|d| hay.contains(d))
    {
        "arch"
    } else {
        "other"
    }
}

/// Origin detection reads /etc/os-release (no seam), so each host exercises
/// its own family's branch: Copr on Fedora, PPA on Debian/Ubuntu, AUR on
/// Arch. Every probe and package-manager step is PATH-shadowed.
#[test]
fn update_uses_the_repo_channel_of_the_owning_package_manager() {
    let sb = Sandbox::new("updatechan");
    sb.fake_tool("curl", r#"printf '%s' '{"tag_name": "v99.99.99"}'"#);
    match host_family() {
        "fedora" => {
            sb.fake_tool("rpm", "printf '0.0.1'");
            sb.fake_tool(
                "dnf",
                r#"case "$1" in
  repoquery) printf 'copr:copr.fedorainfracloud.org:archledger:irlume\n' ;;
  *) exit 4 ;;
esac"#,
            );
            sb.fake_tool("sudo", r#"prog=${1##*/}; shift; exec "$prog" "$@""#);

            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains("install method: Fedora Copr (archledger/irlume)"),
                "{out}"
            );
            assert!(out.contains("[update] installed: 0.0.1"), "{out}");
            assert!(out.contains("available: v99.99.99"), "{out}");
            assert!(
                out.contains("would run: sudo dnf upgrade --refresh irlume"),
                "--check must not run the upgrade: {out}"
            );

            // Without --check the dnf step runs (through sudo when unprivileged)
            // and its failure stops the update with exit 1.
            let (code, _, err) = run(&mut sb.cmd_with_fakes(&["update"]));
            assert_eq!(code, 1);
            assert!(
                err.contains("`dnf upgrade --refresh irlume` exited with"),
                "{err}"
            );

            // And a succeeding step completes the update.
            sb.fake_tool(
                "dnf",
                r#"case "$1" in
  repoquery) printf 'copr:copr.fedorainfracloud.org:archledger:irlume\n' ;;
  *) exit 0 ;;
esac"#,
            );
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update"]));
            assert_eq!(code, 0);
            assert!(out.contains("[update] done."), "{out}");
        }
        "debian" => {
            sb.fake_tool(
                "dpkg-query",
                r#"case "$*" in
  *Status*) printf 'install ok installed' ;;
  *) printf '0.0.1-0ppa1' ;;
esac"#,
            );
            sb.fake_tool(
                "apt-cache",
                r#"printf '     500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages\n'"#,
            );
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains("install method: Launchpad PPA (ppa:archledger/irlume)"),
                "{out}"
            );
            assert!(out.contains("[update] installed: 0.0.1-0ppa1"), "{out}");
            assert!(
                out.contains(
                    "would run: sudo apt update && sudo apt install --only-upgrade irlume"
                ),
                "{out}"
            );
        }
        "arch" => {
            sb.fake_tool("pacman", "printf 'irlume 0.0.1-1\\n'");
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains("install method: pacman package (AUR / makepkg)"),
                "{out}"
            );
            assert!(out.contains("[update] installed: 0.0.1-1"), "{out}");
            assert!(out.contains("yay -Syu irlume"), "{out}");
            assert!(out.contains("aur.archlinux.org/irlume.git"), "{out}");
        }
        _ => {} // unknown family resolves to Source, covered elsewhere
    }
}

/// ADR-0037 §4: a nightly lane upgrades through itself every time, since a
/// nightly build is at or past the latest release; the release feed says a
/// newer release is out, and the update still goes to the nightly lane.
#[test]
fn update_on_a_nightly_lane_upgrades_through_that_lane() {
    let sb = Sandbox::new("updatenightly");
    sb.fake_tool("curl", r#"printf '%s' '{"tag_name": "v99.99.99"}'"#);
    match host_family() {
        "fedora" => {
            sb.fake_tool("rpm", "printf '0.15.0-1.20261017.main.139.g3c162b83.fc44'");
            sb.fake_tool(
                "dnf",
                r#"case "$1" in
  repoquery) printf 'copr:copr.fedorainfracloud.org:archledger:irlume-nightly\n' ;;
  *) exit 0 ;;
esac"#,
            );
            sb.fake_tool("sudo", r#"prog=${1##*/}; shift; exec "$prog" "$@""#);
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains("install method: Fedora Copr nightly (archledger/irlume-nightly)"),
                "{out}"
            );
            assert!(out.contains("nightly channel"), "{out}");
            assert!(!out.contains("available:"), "{out}");
            assert!(
                out.contains("would run: sudo dnf upgrade --refresh irlume"),
                "{out}"
            );
            assert!(
                out.contains("copr disable archledger/irlume-nightly"),
                "{out}"
            );
            assert!(
                out.contains(
                    "sudo dnf distro-sync --skip-unavailable irlume irlume-selinux irlume-kcm"
                ),
                "{out}"
            );
            // The upgrade itself is followed by the way back, too.
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update"]));
            assert_eq!(code, 0);
            assert!(out.contains("[update] done."), "{out}");
            assert!(
                out.contains(
                    "sudo dnf distro-sync --skip-unavailable irlume irlume-selinux irlume-kcm"
                ),
                "{out}"
            );
        }
        "debian" => {
            sb.fake_tool(
                "dpkg-query",
                r#"case "$*" in
  *Status*) printf 'install ok installed' ;;
  *) printf '0.15.0+git139.g3c162b83-0ppa1~resolute1' ;;
esac"#,
            );
            sb.fake_tool(
                "apt-cache",
                r#"printf 'irlume:\n  Version table:\n *** 0.15.0+git139.g3c162b83-0ppa1~resolute1 500\n        500 https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu resolute/main amd64 Packages\n        100 /var/lib/dpkg/status\n     0.15.0-0ppa1~resolute1 500\n        500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages\n'"#,
            );
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains(
                    "install method: Launchpad PPA nightly (ppa:archledger/irlume-nightly)"
                ),
                "{out}"
            );
            assert!(!out.contains("available:"), "{out}");
            assert!(
                out.contains(
                    "would run: sudo apt update && sudo apt install --only-upgrade irlume"
                ),
                "{out}"
            );
            assert!(
                out.contains("--remove ppa:archledger/irlume-nightly"),
                "{out}"
            );
            assert!(
                out.contains("add irlume-kcm/<your Ubuntu codename> when irlume-kcm is installed"),
                "{out}"
            );
            // The upgrade itself is followed by the way back, too.
            sb.fake_tool("sudo", r#"prog=${1##*/}; shift; exec "$prog" "$@""#);
            sb.fake_tool("apt", "exit 0");
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update"]));
            assert_eq!(code, 0);
            assert!(out.contains("[update] done."), "{out}");
            assert!(
                out.contains("--remove ppa:archledger/irlume-nightly"),
                "{out}"
            );
        }
        "arch" => {
            sb.fake_tool(
                "pacman",
                r#"case "$1" in
  -Qq) printf 'irlume-git\n' ;;
  *) printf 'irlume-git 0.15.0.r139.g3c162b83-1\n' ;;
esac"#,
            );
            let (code, out, _) = run(&mut sb.cmd_with_fakes(&["update", "--check"]));
            assert_eq!(code, 0);
            assert!(
                out.contains("install method: AUR irlume-git (nightly, builds main)"),
                "{out}"
            );
            assert!(
                out.contains("[update] installed: 0.15.0.r139.g3c162b83-1"),
                "{out}"
            );
            assert!(!out.contains("available:"), "{out}");
            assert!(out.contains("yay -Syu --devel"), "{out}");
            assert!(out.contains("aur.archlinux.org/irlume-git.git"), "{out}");
            assert!(out.contains("yay -S irlume"), "{out}");
        }
        _ => {}
    }
}

#[test]
fn retired_blinkcap_is_not_dispatchable() {
    let sandbox = Sandbox::new("blinkcap-retired");
    let (code, _, stderr) = run(&mut sandbox.cmd(&["blinkcap", "replay", "anything"]));
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("unknown command 'blinkcap'"), "{stderr}");
}

#[test]
fn removed_gesture_commands_are_unknown() {
    let sandbox = Sandbox::new("retired-gestures");
    for args in [
        vec!["credential-release-challenge", "on"],
        vec!["gesturecap", "capture"],
    ] {
        let mut cmd = sandbox.cmd(&args);
        cmd.env("IRLUME_DEV", "1");
        let (code, _, _) = run(&mut cmd);
        assert_eq!(code, 2);
    }
}

// Consent control must use the same default and opt-out policy as PAM/daemon.
#[test]
fn auth_sensor_status_distinguishes_default_explicit_invalid_and_unreadable() {
    let sb = Sandbox::new("sensor-status");
    for (contents, expected) in [
        (None, "dual (default)"),
        (
            Some(b"face_sensor_policy=ir-only-experimental\n".as_slice()),
            "EXPERIMENTAL IR-only",
        ),
        (Some(b"face_sensor_policy=\n".as_slice()), "invalid"),
        (Some(b"face_sensor_policy=typo\n".as_slice()), "invalid"),
        (
            Some(b"face_sensor_policy=dual\nface_sensor_policy=ir-only-experimental\n".as_slice()),
            "invalid",
        ),
        (Some(b"\xff".as_slice()), "unreadable"),
    ] {
        if let Some(contents) = contents {
            std::fs::write(sb.path("cfg/settings.conf"), contents).unwrap();
        }
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "status"]));
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains(expected), "{out} {err}");
        assert!(
            out.contains("local saved"),
            "offline state must not claim daemon observation: {out}"
        );
    }
}

#[test]
fn auth_sensor_malformed_key_cannot_silently_select_dual() {
    let sb = Sandbox::new("sensor-malformed-key");
    for contents in [
        "face_sensor_policy ir-only-experimental\n",
        "face_sensor_policy: ir-only-experimental\n",
        "face_sensor_policy\tir-only-experimental\n",
        "face_sensor_policy : ir-only-experimental\n",
        "face_sensor_policy:=ir-only-experimental\n",
        "face_sensor_policy ir-only-experimental=1\n",
        "face_sensor_policy=dual\nface_sensor_policy: ir-only-experimental\n",
    ] {
        std::fs::write(sb.path("cfg/settings.conf"), contents).unwrap();
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "status"]));
        assert_eq!(code, 0, "{out} {err}");
        assert!(
            out.contains("invalid sensor policy"),
            "{contents:?}: {out} {err}"
        );
        assert!(!out.contains("dual (default)"), "{out}");
        let (code, _, _) = run(&mut sb.isolated_root_cmd(&["auth", "sensor", "dual"], &[]));
        assert_ne!(
            code, 0,
            "owner update must not silently retain malformed policy"
        );
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            contents
        );
    }
    for contents in [
        "face_sensor_policy_extra=ir-only-experimental\n",
        "face_sensor_policy_extra ir-only-experimental\n",
        "# face_sensor_policy: ir-only-experimental\n",
    ] {
        std::fs::write(sb.path("cfg/settings.conf"), contents).unwrap();
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "status"]));
        assert_eq!(code, 0, "{out} {err}");
        assert!(
            out.contains("dual (default)"),
            "distinct key/comment: {out}"
        );
    }
}

#[test]
fn diagnostics_missing_key_guidance_agrees_across_cli_views() {
    for recovery_set in [true, false] {
        let sb = Sandbox::new(if recovery_set {
            "missing-key-recoverable"
        } else {
            "missing-key-no-backup"
        });
        serve(&sock(&sb), move |request| match request {
            Request::Ping => Response::Pong,
            Request::RecoveryStatus { .. } => Response::RecoveryStatus {
                encrypted: true,
                key_present: false,
                recovery_set,
                tpm_present: true,
            },
            _ => Response::Error("fixture unavailable".into()),
        });
        for args in [vec!["recovery", "status"], vec!["status"]] {
            let (code, out, err) = run(&mut sb.cmd(&args));
            assert_eq!(code, 0, "{out} {err}");
            assert!(
                out.contains(if recovery_set {
                    "irlume recovery restore"
                } else {
                    "Re-enroll"
                }),
                "{out}"
            );
            assert!(
                !out.contains("Set one now"),
                "cannot create a backup from a missing key: {out}"
            );
        }
        let (_, out, err) = run(&mut sb.cmd(&["doctor", "--json"]));
        let report: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out} {err}"));
        let check = report["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "templates")
            .unwrap();
        assert_eq!(check["state"], "fail");
        assert!(check["detail"].as_str().unwrap().contains(if recovery_set {
            "recovery restore"
        } else {
            "Re-enroll"
        }));
    }
}

#[test]
fn preference_status_reads_daemon_instead_of_unreadable_local_settings() {
    let sb = Sandbox::new("preferences-daemon");
    std::fs::create_dir(sb.path("cfg/settings.conf")).unwrap();
    let requests = serve(&sock(&sb), |request| {
        assert!(matches!(request, Request::PreferencesStatus));
        Response::PreferencesStatus(irlume_common::PreferencesState {
            face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
            privileged_face_consent: Some(false),
            enforce_biopolicy: Some(true),
            consent_overridden: true,
            biopolicy_overridden: true,
            forbid_external_cameras: None,
        })
    });
    for (args, expected) in [
        (vec!["auth", "consent", "status"], "hands-free"),
        (vec!["biopolicy", "status"], "ENFORCING"),
    ] {
        let (code, out, err) = run(&mut sb.cmd(&args));
        assert_eq!(code, 0, "{out} {err}");
        assert!(
            out.contains(expected)
                && out.contains("daemon observed")
                && out.contains("environment override"),
            "{out}"
        );
    }
    assert_eq!(requests.lock().unwrap().len(), 2);
    assert!(sb.path("cfg/settings.conf").is_dir());
}

#[test]
fn sensor_preflight_rejects_ambiguous_or_missing_users_before_daemon_contact() {
    let sb = Sandbox::new("sensor-invalid-users");
    let requests = serve(&sock(&sb), |_| {
        panic!("invalid arguments must not contact daemon")
    });
    for tail in [
        vec!["--user"],
        vec!["--user", ""],
        vec!["--user="],
        vec!["alice", "--user", "bob"],
        vec!["--user", "--yes"],
        vec!["--user=alice", "--user=bob"],
    ] {
        let mut args = vec!["auth", "sensor", "preflight"];
        args.extend(tail);
        let (code, _, _) = run(&mut sb.cmd(&args));
        assert_eq!(code, 2, "{args:?}");
    }
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn auth_sensor_preflight_accepts_selected_user_flag() {
    let sb = Sandbox::new("sensor-user-flag");
    let requests = serve(&sock(&sb), |_| Response::FaceSensorStatus {
        policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        ir_readiness: Some(irlume_common::IrOnlyReadiness::Unavailable),
        ir_target_issue: None,
        ir_readiness_detail: None,
        ir_scope: None,
        ir_scope_index: None,
    });
    let (_, _, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", "--user", "alice"]));
    let requests = requests.lock().unwrap();
    assert!(
        matches!(requests.as_slice(), [Request::FaceSensorStatus { user: Some(user) }] if user == "alice"),
        "{requests:?} {err}"
    );
}

#[test]
fn auth_sensor_status_uses_daemon_observation_and_preflight_is_explicit() {
    use irlume_common::config::{FaceSensorPolicy, FaceSensorPolicyObservation};
    let sb = Sandbox::new("sensor-daemon");
    std::fs::write(sb.path("cfg/settings.conf"), "face_sensor_policy=dual\n").unwrap();
    let requests = serve(&sock(&sb), |req| match req {
        Request::FaceSensorStatus { user } => Response::FaceSensorStatus {
            policy: FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::IrOnlyExperimental),
            ir_target_issue: None,
            ir_readiness_detail: None,
            ir_scope: None,
            ir_scope_index: None,
            ir_readiness: user
                .as_ref()
                .map(|_| irlume_common::IrOnlyReadiness::Unavailable),
        },
        _ => Response::Error("unexpected request".into()),
    });
    let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "status"]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("daemon observed: EXPERIMENTAL IR-only"),
        "{out}"
    );
    assert!(out.contains("not qualified"), "{out}");
    let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", "alice"]));
    assert_ne!(code, 0);
    assert!(err.contains("preflight unavailable"), "{out} {err}");
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(matches!(
        &requests[0],
        Request::FaceSensorStatus { user: None }
    ));
    assert!(
        matches!(&requests[1], Request::FaceSensorStatus { user: Some(user) } if user == "alice")
    );
    assert_eq!(
        std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
        "face_sensor_policy=dual\n"
    );
}

#[test]
fn auth_sensor_preflight_renders_each_readiness_without_exposing_the_account() {
    use irlume_common::config::{FaceSensorPolicy, FaceSensorPolicyObservation};
    use irlume_common::IrOnlyReadiness;

    let sb = Sandbox::new("sensor-preflight-readiness");
    let requests = serve(&sock(&sb), |req| {
        let Request::FaceSensorStatus { user: Some(user) } = req else {
            return Response::Error("unexpected request".into());
        };
        let ir_readiness = match user.as_str() {
            "ready-account" => IrOnlyReadiness::ReadyForExperimentalAttempt,
            "unavailable-account" => IrOnlyReadiness::Unavailable,
            "invalid-policy-account" => IrOnlyReadiness::InvalidPolicy,
            "target-account" => IrOnlyReadiness::TargetUnavailable,
            "binding-absent-account" => IrOnlyReadiness::BindingUnavailable,
            "binding-mismatch-account" => IrOnlyReadiness::BindingMismatch,
            "models-account" => IrOnlyReadiness::ModelsUnavailable,
            "pad-account" => IrOnlyReadiness::PadUnavailable,
            "enrollment-account" => IrOnlyReadiness::EnrollmentUnavailable,
            "incompatible-account" => IrOnlyReadiness::IncompatibleEnrollment,
            // ADR-0028: a new daemon widens these to binding_mismatch in
            // the old field and names the cause and scope beside it.
            "inactive-account" => IrOnlyReadiness::SecondaryInactive,
            "unvalidated-account" => IrOnlyReadiness::SecondaryUnvalidated,
            _ => return Response::Error("unknown fixture account".into()),
        };
        let secondary = matches!(
            ir_readiness,
            IrOnlyReadiness::SecondaryInactive | IrOnlyReadiness::SecondaryUnvalidated
        );
        Response::FaceSensorStatus {
            policy: FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::IrOnlyExperimental),
            ir_readiness: Some(ir_readiness.wire_compatible()),
            ir_target_issue: None,
            ir_readiness_detail: Some(ir_readiness),
            ir_scope: Some(if secondary {
                irlume_common::IrScope::Secondary
            } else {
                irlume_common::IrScope::Primary
            }),
            ir_scope_index: secondary.then_some(2),
        }
    });

    for (account, success, expected) in [
        ("ready-account", true, "prerequisites are ready"),
        ("unavailable-account", false, "preflight unavailable"),
        ("invalid-policy-account", false, "policy is invalid"),
        (
            "target-account",
            false,
            "configured IR target is unavailable",
        ),
        (
            "binding-absent-account",
            false,
            "IR enrollment has no camera binding",
        ),
        (
            "binding-mismatch-account",
            false,
            "neither the enrolled pair nor an added camera",
        ),
        ("models-account", false, "face models are unavailable"),
        ("pad-account", false, "IR anti-spoofing is unavailable"),
        (
            "enrollment-account",
            false,
            "face enrollment is unavailable",
        ),
        ("incompatible-account", false, "compatible IR scans"),
        (
            "inactive-account",
            false,
            "inactive since the primary enrollment changed",
        ),
        (
            "unvalidated-account",
            false,
            "not yet validated on this build",
        ),
    ] {
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", account]));
        assert_eq!(code == 0, success, "{account}: {out} {err}");
        let rendered = format!("{out}{err}");
        assert!(rendered.contains(expected), "{account}: {rendered}");
        assert!(!rendered.contains(account), "{account}: {rendered}");
        assert!(
            rendered.contains("daemon observed: EXPERIMENTAL IR-only"),
            "{account}: {rendered}"
        );
        // The scope line names the scope by ordinal only.
        let scope = if account.starts_with("inactive") || account.starts_with("unvalidated") {
            "scope: added camera #2"
        } else {
            "scope: primary enrollment"
        };
        assert!(rendered.contains(scope), "{account}: {rendered}");
        if success {
            assert!(rendered.contains("EXPERIMENTAL"), "{rendered}");
            assert!(rendered.contains("does not prove capture"), "{rendered}");
            assert!(rendered.contains("not qualified"), "{rendered}");
        } else {
            assert!(rendered.contains("password"), "{account}: {rendered}");
        }
    }
    assert_eq!(requests.lock().unwrap().len(), 12);
}

#[test]
fn auth_sensor_preflight_fails_closed_for_missing_or_future_readiness() {
    use irlume_common::config::{FaceSensorPolicy, FaceSensorPolicyObservation};

    let sb = Sandbox::new("sensor-preflight-unknown");
    let requests = serve(&sock(&sb), |_| Response::FaceSensorStatus {
        policy: FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::IrOnlyExperimental),
        ir_readiness: None,
        ir_target_issue: None,
        ir_readiness_detail: None,
        ir_scope: None,
        ir_scope_index: None,
    });
    let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", "missing-account"]));
    assert_ne!(code, 0, "{out} {err}");
    assert!(err.contains("could not establish"), "{out} {err}");
    assert!(!format!("{out}{err}").contains("missing-account"));
    drop(requests);

    use std::io::{BufRead, BufReader};
    let socket = sock(&sb);
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        BufReader::new(&stream).read_line(&mut request).unwrap();
        let reply = serde_json::to_string(&Response::FaceSensorStatus {
            policy: FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::IrOnlyExperimental),
            ir_readiness: Some(irlume_common::IrOnlyReadiness::Unavailable),
            ir_target_issue: None,
            ir_readiness_detail: None,
            ir_scope: None,
            ir_scope_index: None,
        })
        .unwrap()
        .replace("unavailable", "future_readiness");
        writeln!(stream, "{reply}").unwrap();
    });
    let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", "future-account"]));
    assert_ne!(code, 0, "{out} {err}");
    // ADR-0028: an unknown readiness no longer rejects the whole status; it
    // decodes to the fallback and still fails closed, without echoing the
    // value.
    assert!(err.contains("does not know"), "{out} {err}");
    let rendered = format!("{out}{err}");
    assert!(!rendered.contains("future-account"), "{rendered}");
    assert!(!rendered.contains("future_readiness"), "{rendered}");
}

#[test]
fn auth_sensor_owner_change_requires_ack_and_preserves_unrelated_settings() {
    let sb = Sandbox::new("sensor-owner");
    let original = "# retained\nprivileged_face_consent=1\ncapture_mode=sequential\n";
    std::fs::write(sb.path("cfg/settings.conf"), original).unwrap();
    let (code, _, err) = run(&mut sb.isolated_root_cmd(&["auth", "sensor", "ir-only"], &[]));
    assert_eq!(code, 2, "{err}");
    assert_eq!(
        std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
        original
    );
    for (args, expected) in [
        (
            vec!["auth", "sensor", "ir-only", "--yes"],
            "ir-only-experimental",
        ),
        (vec!["auth", "sensor", "dual"], "dual"),
    ] {
        let (code, out, err) = run(&mut sb.isolated_root_cmd(&args, &[]));
        assert_eq!(code, 0, "{out} {err}");
        let saved = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
        assert_eq!(saved, format!("{original}face_sensor_policy={expected}\n"));
        assert!(out.contains("Readiness is not established"), "{out}");
        assert!(!sb.path("cfg/cameras.conf").exists());
        assert!(!sb.path("state/retry").exists());
    }
}

#[test]
fn auth_sensor_target_details_are_actionable_and_do_not_upgrade_readiness() {
    use irlume_common::config::{FaceSensorPolicy as Policy, FaceSensorPolicyObservation as Seen};
    use irlume_common::{IrOnlyReadiness as Ready, IrTargetIssue as Issue};
    let sb = Sandbox::new("sensor-target-detail");
    let _requests = serve(&sock(&sb), |req| {
        let Request::FaceSensorStatus { user: Some(user) } = req else {
            return Response::Error("unexpected fixture request".into());
        };
        let (readiness, issue) = match user.as_str() {
            "missing" => (Ready::TargetUnavailable, Some(Issue::Unconfigured)),
            "topology" => (Ready::TargetUnavailable, Some(Issue::UnsupportedTopology)),
            "endpoint" => (Ready::TargetUnavailable, Some(Issue::Unavailable)),
            "identity" => (Ready::TargetUnavailable, Some(Issue::BindingUnavailable)),
            "changed" => (Ready::TargetUnavailable, Some(Issue::Changed)),
            "future" => (Ready::TargetUnavailable, Some(Issue::Unknown)),
            "contradiction" => (
                Ready::ReadyForExperimentalAttempt,
                Some(Issue::Unconfigured),
            ),
            _ => unreachable!(),
        };
        Response::FaceSensorStatus {
            policy: Seen::Explicit(Policy::IrOnlyExperimental),
            ir_readiness: Some(readiness),
            ir_target_issue: issue,
            ir_readiness_detail: None,
            ir_scope: None,
            ir_scope_index: None,
        }
    });
    for (account, expected) in [
        ("missing", "sudo irlume set-cameras"),
        ("topology", "layout is unsupported"),
        ("endpoint", "missing, unreadable"),
        ("identity", "identity could not be established"),
        ("changed", "changed during validation"),
        ("future", "unavailable or unsupported"),
        ("contradiction", "inconsistent target readiness"),
    ] {
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", account]));
        assert_ne!(code, 0);
        assert!(err.contains(expected), "{out} {err}");
        assert!(!out.contains("prerequisites are ready"));
        if account == "topology" {
            assert!(!err.contains("sudo irlume set-cameras"));
        }
    }
}

#[test]
fn auth_sensor_refuses_nonroot_invalid_args_and_unreadable_updates() {
    let sb = Sandbox::new("sensor-refusals");
    if !is_root() {
        let (code, _, err) = run(&mut sb.cmd(&["auth", "sensor", "ir-only", "--yes"]));
        assert_ne!(code, 0);
        assert!(err.contains("root"), "{err}");
        assert!(!sb.path("cfg/settings.conf").exists());
    }
    for args in [
        vec!["auth", "sensor", "unknown"],
        vec!["auth", "sensor", "dual", "--yes"],
        vec!["auth", "sensor", "preflight", "--yes"],
        vec!["auth", "sensor", "ir-only", "--yes", "extra"],
    ] {
        assert_eq!(run(&mut sb.cmd(&args)).0, 2);
        assert!(!sb.path("cfg/settings.conf").exists());
    }
    let original = [0xff, 0xfe];
    std::fs::write(sb.path("cfg/settings.conf"), original).unwrap();
    let (code, _, _) = run(&mut sb.isolated_root_cmd(&["auth", "sensor", "dual"], &[]));
    assert_ne!(code, 0);
    assert_eq!(
        std::fs::read(sb.path("cfg/settings.conf")).unwrap(),
        original
    );
    let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight"]));
    assert_ne!(code, 0);
    assert!(err.contains("could not establish"), "{out} {err}");
}

#[test]
fn auth_sensor_and_consent_concurrent_writes_preserve_both_policies() {
    let sb = Sandbox::new("sensor-concurrent");
    let sensor = sb
        .isolated_root_cmd(&["auth", "sensor", "ir-only", "--yes"], &[])
        .spawn()
        .unwrap();
    let consent = sb
        .isolated_root_cmd(&["auth", "consent", "hands-free", "--yes"], &[])
        .spawn()
        .unwrap();
    for child in [sensor, consent] {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let saved = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert!(
        saved.contains("face_sensor_policy=ir-only-experimental\n"),
        "{saved}"
    );
    assert!(saved.contains("privileged_face_consent=0\n"), "{saved}");
}

#[test]
fn auth_consent_status_labels_local_fallback_when_daemon_is_unavailable() {
    let sb = Sandbox::new("consent-status");
    for (value, label) in [
        (None, "required"),
        (Some("0"), "hands-free"),
        (Some("typo"), "required"),
    ] {
        if let Some(v) = value {
            std::fs::write(
                sb.path("cfg/settings.conf"),
                format!("privileged_face_consent={v}\n"),
            )
            .unwrap();
        }
        let (code, out, err) = run(sb
            .cmd(&["auth", "consent", "status"])
            .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains(label) && out.contains("privileged"), "{out}");
    }
}

#[test]
fn auth_consent_rejects_unknown_arguments_without_writing() {
    let sb = Sandbox::new("consent-args");
    for args in [
        vec!["auth", "consent", "unknown"],
        vec!["auth", "consent", "required", "--yes"],
        vec!["auth", "consent", "hands-free", "--yes", "--user", "root"],
    ] {
        let (code, _, _) = run(&mut sb.cmd(&args));
        assert_eq!(code, 2);
        assert!(!sb.path("cfg/settings.conf").exists());
    }
}

#[test]
fn auth_consent_updates_are_authorized_explicit_and_preserve_other_settings() {
    let sb = Sandbox::new("consent-write");
    let original = "# keep this\nenforce_biopolicy=1\nprivileged_face_consent=1\n";
    std::fs::write(sb.path("cfg/settings.conf"), original).unwrap();
    let (code, _, _) = run(sb
        .cmd(&["auth", "consent", "hands-free"])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    assert_ne!(code, 0);
    assert_eq!(
        std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
        original
    );
    let (code, out, err) = run(sb
        .cmd(&["auth", "consent", "hands-free", "--yes"])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    if !is_root() {
        assert_ne!(code, 0);
        assert!(err.contains("root"), "{out} {err}");
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            original
        );
        return;
    }
    assert_eq!(code, 0, "{out} {err}");
    let saved = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert!(
        saved.contains("enforce_biopolicy=1")
            && saved.contains("# keep this")
            && saved.contains("privileged_face_consent=0"),
        "{saved}"
    );
    let (code, out, err) = run(sb
        .cmd(&["auth", "consent", "required"])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(std::fs::read_to_string(sb.path("cfg/settings.conf"))
        .unwrap()
        .contains("privileged_face_consent=1"));
}

#[test]
fn auth_consent_override_is_visible_and_blocks_misleading_writes() {
    let sb = Sandbox::new("consent-override");
    let (code, out, err) = run(sb
        .cmd(&["auth", "consent", "status"])
        .env("IRLUME_PRIVILEGED_FACE_CONSENT", "0"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("hands-free") && out.contains("environment override"),
        "{out}"
    );
    let (code, _, err) = run(sb
        .cmd(&["auth", "consent", "required"])
        .env("IRLUME_PRIVILEGED_FACE_CONSENT", "0"));
    assert_ne!(code, 0);
    assert!(err.contains("override"), "{err}");
    assert!(!sb.path("cfg/settings.conf").exists());
}

#[test]
fn auth_consent_never_overwrites_unreadable_settings() {
    let sb = Sandbox::new("consent-unreadable");
    let original = [0xff, 0x00, 0xfe];
    std::fs::write(sb.path("cfg/settings.conf"), original).unwrap();
    let (code, out, err) = run(sb
        .cmd(&["auth", "consent", "status"])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("unknown"), "{out}");
    let (code, _, _) = run(sb
        .cmd(&["auth", "consent", "hands-free", "--yes"])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    assert_ne!(code, 0);
    assert_eq!(
        std::fs::read(sb.path("cfg/settings.conf")).unwrap(),
        original
    );
}

// ------------------------------------------------------------- retry recovery

fn retry_available() -> Response {
    Response::RetryStatus {
        face_budget: None, // Legacy daemon: cumulative enforcement is unknown.
        failures: 4,
        cooldown_seconds: 12,
        recovery_failures: 2,
        recovery_cooldown_seconds: 0,
        recovery_required: false,
        password_reset_available: true,
    }
}

/// Execute the actual password prompt on a private controlling terminal. Input
/// is synthetic and sent only after the prompt is visible AND ECHO is disabled.
/// Waiting for ECHO avoids a race between rpassword's prompt write and tcsetattr.
fn retry_terminal(cmd: &mut Command, input: Option<&str>) -> (i32, String) {
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    let (mut master_fd, mut slave_fd) = (-1, -1);
    assert_eq!(
        // SAFETY: both output pointers are valid; null optional arguments select
        // default terminal settings and no requested slave pathname.
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    // SAFETY: successful openpty transfers two valid, distinct descriptors.
    let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
    // SAFETY: slave_fd is owned here exactly once, independently of master_fd.
    let slave = unsafe { std::fs::File::from_raw_fd(slave_fd) };
    for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
        assert_eq!(
            // SAFETY: the descriptors remain open throughout this call.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
    }
    cmd.stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap());
    // SAFETY: pre_exec uses only async-signal-safe libc operations. Descriptor
    // zero has already been installed from the slave before this closure runs.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(slave);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut transcript = Vec::new();
    let mut sent = false;
    let mut status = None;
    loop {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("retry command exceeded private terminal fixture deadline");
        }
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized entry and the fd remains open.
        let ready = unsafe { libc::poll(&mut poll, 1, 25) };
        assert!(ready >= 0);
        if ready > 0 && poll.revents & libc::POLLIN != 0 {
            let mut buffer = [0; 1024];
            match master.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => transcript.extend_from_slice(&buffer[..n]),
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(error) => panic!("private terminal read: {error}"),
            }
        }
        if !sent && String::from_utf8_lossy(&transcript).contains("Current login password: ") {
            let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
            assert_eq!(
                // SAFETY: tcgetattr initializes the valid output buffer on success.
                unsafe { libc::tcgetattr(master.as_raw_fd(), termios.as_mut_ptr()) },
                0
            );
            // SAFETY: the successful tcgetattr call initialized termios.
            if unsafe { termios.assume_init() }.c_lflag & libc::ECHO == 0 {
                if let Some(input) = input {
                    master.write_all(input.as_bytes()).unwrap();
                    sent = true;
                }
            }
        }
        status = status.or_else(|| child.try_wait().unwrap());
        if status.is_some() && ready == 0 {
            break;
        }
    }
    let status = status.unwrap_or_else(|| child.wait().unwrap());
    (
        status.code().expect("fixture child terminated by signal"),
        String::from_utf8(transcript).unwrap(),
    )
}

#[test]
fn retry_status_reports_daemon_state_without_camera_access() {
    let sb = Sandbox::new("retry-status");
    let requests = serve(&sock(&sb), |_| retry_available());
    let (code, text, error) = run(&mut sb.cmd(&["retry", "--user", "alice", "status"]));
    assert_eq!(code, 0, "{error}");
    assert!(
        text.contains("'alice': 4 recorded failures, 12s cooldown"),
        "{text}"
    );
    assert!(text.contains("2 failed checks, 0s cooldown"), "{text}");
    assert!(text.contains("Ordinary password login remains available"));
    assert!(
        text.contains("Cumulative face budget unavailable from this daemon; enforcement unknown.")
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(matches!(&requests[0], Request::RetryStatus { user } if user == "alice"));
}

#[test]
fn retry_reset_old_daemon_does_not_prompt_or_send_a_password() {
    let sb = Sandbox::new("retry-old-daemon");
    let requests = serve(&sock(&sb), |_| Response::Error("bad request".into()));
    let (code, transcript) =
        retry_terminal(&mut sb.cmd(&["retry", "reset", "--user", "alice"]), None);
    assert_eq!(code, 1);
    assert!(transcript.contains("support"), "{transcript}");
    assert!(!transcript.contains("Current login password:"));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(matches!(&requests[0], Request::RetryStatus { .. }));
}

#[test]
fn retry_status_distinguishes_prospective_and_exhausted_face_budget() {
    for (tag, count, expected) in [
        ("prospective", None, "earlier history unknown"),
        (
            "face-exhausted",
            Some(50),
            "50/50 consecutive unsuccessful; password-verified retry reset required",
        ),
    ] {
        let sb = Sandbox::new(&format!("retry-{tag}"));
        let _requests = serve(&sock(&sb), move |_| {
            let Response::RetryStatus {
                failures,
                cooldown_seconds,
                recovery_failures,
                recovery_cooldown_seconds,
                recovery_required,
                password_reset_available,
                ..
            } = retry_available()
            else {
                unreachable!()
            };
            Response::RetryStatus {
                failures,
                cooldown_seconds,
                recovery_failures,
                recovery_cooldown_seconds,
                recovery_required,
                password_reset_available,
                face_budget: Some(irlume_common::FaceRetryBudget {
                    unsuccessful_requests: count,
                    limit: 50,
                    reset_required: count == Some(50),
                }),
            }
        });
        let (code, text, error) = run(&mut sb.cmd(&["retry", "status", "--user", "alice"]));
        assert_eq!(code, 0, "{error}");
        assert!(text.contains(expected), "{text}");
        assert!(
            text.contains("Password-verified retry reset: available"),
            "{text}"
        );
        assert!(!text.contains("administrator reset required"), "{text}");
    }
}

#[test]
fn retry_reset_refuses_unavailable_limited_and_denied_status_before_prompting() {
    if is_root() {
        eprintln!("SKIP: non-root retry admission fixture; run default suite unprivileged");
        return;
    }
    for (tag, response) in [
        (
            "unavailable",
            Response::RetryStatus {
                face_budget: None,
                password_reset_available: false,
                failures: 0,
                cooldown_seconds: 0,
                recovery_failures: 0,
                recovery_cooldown_seconds: 0,
                recovery_required: false,
            },
        ),
        (
            "cooldown",
            Response::RetryStatus {
                face_budget: None,
                password_reset_available: true,
                failures: 0,
                cooldown_seconds: 0,
                recovery_failures: 5,
                recovery_cooldown_seconds: 30,
                recovery_required: false,
            },
        ),
        (
            "exhausted",
            Response::RetryStatus {
                face_budget: None,
                password_reset_available: true,
                failures: 0,
                cooldown_seconds: 0,
                recovery_failures: 50,
                recovery_cooldown_seconds: 0,
                recovery_required: true,
            },
        ),
        (
            "denied",
            Response::Error("permission denied: another account".into()),
        ),
    ] {
        let sb = Sandbox::new(&format!("retry-{tag}"));
        let requests = serve(&sock(&sb), move |_| response.clone());
        let (code, transcript) =
            retry_terminal(&mut sb.cmd(&["retry", "reset", "--user", "alice"]), None);
        assert_eq!(code, 1, "{tag}: {transcript}");
        assert!(!transcript.contains("Current login password:"), "{tag}");
        assert_eq!(requests.lock().unwrap().len(), 1, "{tag}");
    }
}

#[test]
fn retry_reset_reads_password_without_echo_and_sends_exact_request() {
    if is_root() {
        eprintln!("SKIP: non-root password fixture; run default suite unprivileged");
        return;
    }
    let sb = Sandbox::new("retry-password-pty");
    let requests = serve(&sock(&sb), |request| match request {
        Request::RetryStatus { .. } => retry_available(),
        Request::RetryReset { .. } => Response::Ok("Retry state reset.".into()),
        _ => Response::Error("unexpected".into()),
    });
    let (code, transcript) = retry_terminal(
        &mut sb.cmd(&["retry", "reset", "--user", "alice"]),
        Some("synthetic-retry-secret\n"),
    );
    assert_eq!(code, 0, "{transcript}");
    assert!(transcript.contains("Current login password: "));
    assert!(transcript.contains("Retry state reset."));
    assert!(!transcript.contains("synthetic-retry-secret"));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(matches!(&requests[0], Request::RetryStatus { user } if user == "alice"));
    assert!(
        matches!(&requests[1], Request::RetryReset { user, password } if user == "alice" && password.expose() == b"synthetic-retry-secret")
    );
}

#[test]
fn retry_reset_rejection_and_unexpected_reply_never_report_success() {
    if is_root() {
        eprintln!("SKIP: non-root password fixture; run default suite unprivileged");
        return;
    }
    for (tag, response) in [
        (
            "rejected",
            Response::Error("password verification failed".into()),
        ),
        ("unexpected", Response::HasPassword(true)),
    ] {
        let sb = Sandbox::new(&format!("retry-reset-{tag}"));
        let requests = serve(&sock(&sb), move |request| match request {
            Request::RetryStatus { .. } => retry_available(),
            _ => response.clone(),
        });
        let (code, out, error) = run_stdin(
            &mut sb.cmd(&["retry", "reset", "--user", "alice"]),
            "synthetic-retry-secret\n",
        );
        assert_eq!(code, 1, "{out} {error}");
        assert!(out.is_empty());
        assert!(!error.contains("synthetic-retry-secret"));
        assert_eq!(requests.lock().unwrap().len(), 2);
    }
}

#[test]
fn retry_root_override_is_explicit_and_sends_no_password() {
    if !is_root() {
        eprintln!("SKIP: root-only synthetic fixture; rerun this exact test as root");
        return;
    }
    let sb = Sandbox::new("retry-root");
    let requests = serve(&sock(&sb), |request| match request {
        Request::RetryStatus { .. } => Response::RetryStatus {
            face_budget: None,
            failures: 5,
            cooldown_seconds: 30,
            recovery_failures: 50,
            recovery_cooldown_seconds: 30,
            recovery_required: true,
            password_reset_available: false,
        },
        Request::RetryReset { .. } => Response::Ok("Administrator retry reset.".into()),
        _ => Response::Error("unexpected".into()),
    });
    let (code, transcript) =
        retry_terminal(&mut sb.cmd(&["retry", "reset", "--user", "alice"]), None);
    assert_eq!(code, 0, "{transcript}");
    assert!(transcript.contains("Administrator reset for 'alice'"));
    assert!(!transcript.contains("Current login password:"));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        matches!(&requests[1], Request::RetryReset { user, password } if user == "alice" && password.is_empty())
    );
}

#[test]
fn retry_rejects_ambiguous_arguments_before_contacting_daemon() {
    let sb = Sandbox::new("retry-invalid-args");
    let requests = serve(&sock(&sb), |_| retry_available());
    for args in [
        vec!["retry", "reset", "--user", ""],
        vec!["retry", "reset", "--user=alice", "--user=bob"],
        vec!["retry", "reset", "status"],
        vec!["retry", "reset", "--uesr", "alice"],
        vec!["retry", "--user"],
    ] {
        let (code, _, _) = run(&mut sb.cmd(&args));
        assert_eq!(code, 2, "{args:?}");
    }
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn retry_password_bounds_are_checked_before_reset_request() {
    if is_root() {
        eprintln!("SKIP: non-root password fixture; run default suite unprivileged");
        return;
    }
    for (tag, input, valid) in [
        ("empty", "\n".into(), false),
        ("nul", "synthetic\0secret\n".into(), false),
        ("long", format!("{}\n", "x".repeat(4097)), false),
        ("maximum", format!("{}\n", "x".repeat(4096)), true),
    ] {
        let sb = Sandbox::new(&format!("retry-password-{tag}"));
        let requests = serve(&sock(&sb), |request| match request {
            Request::RetryStatus { .. } => retry_available(),
            Request::RetryReset { .. } => Response::Ok("Retry state reset.".into()),
            _ => Response::Error("unexpected".into()),
        });
        let (code, _, _) = run_stdin(&mut sb.cmd(&["retry", "reset", "--user=alice"]), &input);
        assert_eq!(code, i32::from(!valid), "{tag}");
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), if valid { 2 } else { 1 }, "{tag}");
        if valid {
            assert!(
                matches!(&requests[1], Request::RetryReset { password, .. } if password.len() == 4096)
            );
        }
    }
}

#[test]
fn retry_bare_status_reports_unavailable_and_exhausted_recovery() {
    for (tag, required, label) in [
        ("unavailable", false, "unavailable on this installation"),
        ("exhausted", true, "administrator reset required"),
    ] {
        let sb = Sandbox::new(&format!("retry-bare-status-{tag}"));
        let requests = serve(&sock(&sb), move |_| Response::RetryStatus {
            face_budget: None,
            failures: 0,
            cooldown_seconds: 0,
            recovery_failures: if required { 50 } else { 0 },
            recovery_cooldown_seconds: 0,
            recovery_required: required,
            password_reset_available: false,
        });
        let (code, out, err) = run(sb
            .cmd(&["retry"])
            .env("USER", "alice")
            .env_remove("SUDO_USER"));
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains(label), "{out}");
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(matches!(&requests[0], Request::RetryStatus { user } if user == "alice"));
    }
}

#[test]
fn auth_sensor_preflight_requires_ir_policy_even_if_readiness_claims_ready() {
    use irlume_common::config::{FaceSensorPolicy as Policy, FaceSensorPolicyObservation as State};
    let sb = Sandbox::new("sensor-preflight-policy-consistency");
    let requests = serve(&sock(&sb), |req| {
        let Request::FaceSensorStatus { user: Some(user) } = req else {
            return Response::Error("unexpected request".into());
        };
        let policy = match user.as_str() {
            "default-account" => State::DefaultDual,
            "dual-account" => State::Explicit(Policy::Dual),
            "invalid-account" => State::Invalid,
            "unreadable-account" => State::Unreadable,
            _ => unreachable!("fixture account"),
        };
        Response::FaceSensorStatus {
            policy,
            ir_readiness: Some(irlume_common::IrOnlyReadiness::ReadyForExperimentalAttempt),
            ir_target_issue: None,
            ir_readiness_detail: None,
            ir_scope: None,
            ir_scope_index: None,
        }
    });
    for (account, expected) in [
        ("default-account", "IR-only is not selected"),
        ("dual-account", "IR-only is not selected"),
        ("invalid-account", "sensor policy is invalid or unreadable"),
        (
            "unreadable-account",
            "sensor policy is invalid or unreadable",
        ),
    ] {
        let (code, out, err) = run(&mut sb.cmd(&["auth", "sensor", "preflight", account]));
        assert_ne!(code, 0, "{out} {err}");
        assert!(err.contains(expected), "{out} {err}");
        assert!(err.contains("password"), "{out} {err}");
        assert!(!out.contains("prerequisites are ready"), "{out}");
        assert!(!format!("{out}{err}").contains(account));
    }
    assert_eq!(requests.lock().unwrap().len(), 4);
}

/// `irlume logs debug on` leaves a drop-in that survives reboots, and while
/// it is there the journal gets exact scores. doctor warns about it (and
/// passes without it), and `irlume status` names it.
#[test]
fn doctor_and_status_report_persistent_debug_tracing() {
    const DROPIN_DIR: &str = "/etc/systemd/system/irlumed.service.d";
    let sb = Sandbox::new("debug-tracing");
    let dropins = sb.path("dropins");
    std::fs::create_dir_all(&dropins).unwrap();
    let in_namespace = |args: &[&str]| {
        run(&mut support::isolated_root_command(
            &sb.root,
            BIN,
            args,
            &[],
            &sb.hidden,
            &[(&dropins, DROPIN_DIR)],
        ))
    };
    let tracing_check = || -> serde_json::Value {
        let (_, out, err) = in_namespace(&["doctor", "--json"]);
        let report: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out} {err}"));
        report["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "debug-tracing")
            .cloned()
            .unwrap_or_else(|| panic!("no debug-tracing check: {out}"))
    };
    assert_eq!(tracing_check()["state"], "pass");
    let (_, out, _) = in_namespace(&["status"]);
    assert!(!out.contains("debug tracing"), "{out}");

    std::fs::write(
        dropins.join("50-irlume-debug.conf"),
        "[Service]\nEnvironment=IRLUME_LOG=debug\n",
    )
    .unwrap();
    let check = tracing_check();
    assert_eq!(check["state"], "warn", "{check}");
    assert!(
        check["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("sudo irlume logs debug off")),
        "{check}"
    );
    let (_, out, err) = in_namespace(&["status"]);
    assert!(out.contains("debug tracing : ON"), "{out} {err}");
}

#[test]
fn config_list_and_get_query_daemon_first_and_fall_back_on_older_daemon() {
    use irlume_common::settings::{
        SettingApplyMode, SettingCategory, SettingKey, SettingObservation, SettingSafety,
        SettingSection, SettingSource, SettingValueKindWire, SettingsFileState, SettingsSnapshot,
        ALL_SETTINGS, SETTINGS_SNAPSHOT_SCHEMA,
    };

    // 1. Daemon answers SettingsStatus even when local settings.conf is unreadable.
    let sb = Sandbox::new("config-daemon-read");
    std::fs::create_dir(sb.path("cfg/settings.conf")).unwrap();
    let mut daemon_settings: Vec<SettingObservation> = ALL_SETTINGS
        .iter()
        .map(|def| SettingObservation {
            key: def.name.to_owned(),
            section: def.section(),
            category: def.category,
            value_kind: def.value_kind.wire_kind(),
            apply_mode: def.apply_mode,
            safety: def.safety,
            env_var: def.env_var.map(str::to_owned),
            active_env_var: None,
            source: SettingSource::Default,
            effective_value: def.default_value.map(str::to_owned),
            file_value: None,
            file_invalid: false,
            default_value: def.default_value.map(str::to_owned),
            env_overridden: false,
            fail_closed: false,
        })
        .collect();
    let blc = daemon_settings
        .iter_mut()
        .find(|s| s.key == SettingKey::RgbBlc.as_str())
        .unwrap();
    blc.source = SettingSource::EnvOverride;
    blc.active_env_var = Some("IRLUME_RGB_BLC".into());
    blc.effective_value = Some("0".into());
    blc.file_value = Some("1".into());
    blc.env_overridden = true;

    let snap = SettingsSnapshot {
        schema_version: SETTINGS_SNAPSHOT_SCHEMA,
        file_state: SettingsFileState::Readable,
        settings: daemon_settings,
    };
    let served = snap.clone();
    let requests = serve(&sock(&sb), move |req| {
        assert!(matches!(req, Request::SettingsStatus));
        Response::SettingsStatus(served.clone())
    });

    let (code, out, err) = run(&mut sb.cmd(&["config", "list", "--json"]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(err.is_empty(), "json mode keeps stderr clean: {err}");
    let doc: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(doc["contract_version"], 1);
    assert_eq!(doc["command"], "config.list");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["origin"], "daemon");
    assert_eq!(doc["data"]["file_state"], "readable");
    assert_eq!(doc["data"]["section"], "all");
    assert_eq!(doc["data"]["settings"].as_array().unwrap().len(), 23);

    // Filter by --section camera (16 keys) and --section settings (7 keys).
    let (code, cam_out, err) =
        run(&mut sb.cmd(&["config", "list", "--section", "camera", "--json"]));
    assert_eq!(code, 0, "{cam_out} {err}");
    let cam_doc: serde_json::Value = serde_json::from_str(cam_out.trim()).unwrap();
    assert_eq!(cam_doc["command"], "config.list");
    assert_eq!(cam_doc["ok"], true);
    assert_eq!(cam_doc["data"]["section"], "camera");
    let cam_settings = cam_doc["data"]["settings"].as_array().unwrap();
    assert_eq!(cam_settings.len(), 16);
    assert!(cam_settings
        .iter()
        .any(|s| s["key"] == "rgb_blc_policy" && s["category"] == "camera_rgb"));
    assert!(cam_settings
        .iter()
        .any(|s| s["key"] == "profile_rgb_blc" && s["category"] == "camera_rgb"));
    assert!(cam_settings
        .iter()
        .any(|s| s["key"] == "ir_face_roi_proactive" && s["category"] == "camera_ir"));

    let (code, set_out, err) =
        run(&mut sb.cmd(&["config", "list", "--section=settings", "--json"]));
    assert_eq!(code, 0, "{set_out} {err}");
    let set_doc: serde_json::Value = serde_json::from_str(set_out.trim()).unwrap();
    assert_eq!(set_doc["command"], "config.list");
    assert_eq!(set_doc["ok"], true);
    assert_eq!(set_doc["data"]["section"], "settings");
    assert_eq!(set_doc["data"]["settings"].as_array().unwrap().len(), 7);

    // `config get rgb_blc --json` returns daemon-observed env override.
    let (code, get_out, err) = run(&mut sb.cmd(&["config", "get", "rgb_blc", "--json"]));
    assert_eq!(code, 0, "{get_out} {err}");
    let get_doc: serde_json::Value = serde_json::from_str(get_out.trim()).unwrap();
    assert_eq!(get_doc["contract_version"], 1);
    assert_eq!(get_doc["command"], "config.get");
    assert_eq!(get_doc["ok"], true);
    assert_eq!(get_doc["data"]["origin"], "daemon");
    assert_eq!(get_doc["data"]["setting"]["key"], "rgb_blc");
    assert_eq!(get_doc["data"]["setting"]["source"], "env_override");
    assert_eq!(
        get_doc["data"]["setting"]["active_env_var"],
        "IRLUME_RGB_BLC"
    );
    assert_eq!(get_doc["data"]["setting"]["effective_value"], "0");
    assert_eq!(get_doc["data"]["setting"]["file_value"], "1");

    // Human `config get` shows detailed metadata.
    let (code, human_get, err) = run(&mut sb.cmd(&["config", "get", "rgb_blc"]));
    assert_eq!(code, 0, "{human_get} {err}");
    assert!(
        human_get.contains("daemon observed") && human_get.contains("IRLUME_RGB_BLC"),
        "{human_get}"
    );
    assert_eq!(requests.lock().unwrap().len(), 5);

    // 2. Older daemon returning Error("bad request") falls back to local observation.
    let sb_old = Sandbox::new("config-older-daemon");
    std::fs::write(sb_old.path("cfg/settings.conf"), "grace_ms=4500\n").unwrap();
    let _old_reqs = serve(&sock(&sb_old), |req| {
        assert!(matches!(req, Request::SettingsStatus));
        Response::Error("bad request".into())
    });
    let (code, out, err) = run(sb_old
        .cmd(&["config", "get", "grace_ms", "--json"])
        .env_remove("IRLUME_GRACE_MS"));
    assert_eq!(code, 0, "{out} {err}");
    let old_doc: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(old_doc["contract_version"], 1);
    assert_eq!(old_doc["command"], "config.get");
    assert_eq!(old_doc["ok"], true);
    assert_eq!(old_doc["data"]["origin"], "local_older_daemon");
    assert_eq!(old_doc["data"]["setting"]["source"], "file");
    assert_eq!(old_doc["data"]["setting"]["effective_value"], "4500");

    // Ensure unused imports stay exercised via typed values.
    assert_eq!(SettingCategory::CameraRgb.section(), SettingSection::Camera);
    assert_eq!(SettingApplyMode::Live.as_str(), "live");
    assert_eq!(SettingSafety::Standard, SettingSafety::default());
    assert_eq!(SettingValueKindWire::Bool, SettingValueKindWire::default());
}

#[test]
fn config_set_and_reset_enforce_validation_root_nixos_and_security_gates() {
    let sb = Sandbox::new("config-writes");

    // Invalid key and invalid value exit 2 without touching settings.conf.
    for bad in [
        vec!["config", "get", "not_a_key"],
        vec!["config", "set", "not_a_key", "1"],
        vec!["config", "set", "split_camera_pairs", "experimental"],
        vec!["config", "set", "rgb_blc", "maybe"],
        vec!["config", "set", "rgb_blc_policy", "off"],
        vec!["config", "set", "rgb_blc_policy", "0"],
        vec!["config", "set", "rgb_blc_policy", "1"],
        vec!["config", "set", "grace_ms", "60001"],
        vec!["config", "set", "grace_ms", "-5"],
        vec!["config", "set", "profile_rgb_format", "false"],
        vec!["config", "set", "profile_rgb_blc", "false"],
        vec!["config", "set", "profile_rgb_blc", "off"],
        vec!["config", "set", "parallel_stream_start", "fast"],
        vec!["config", "set", "face_sensor_policy", "ir-only"],
        vec!["config", "reset"],
        vec!["config", "reset", "rgb_blc", "--all"],
        vec!["config", "reset", "--section", "all"],
    ] {
        let (code, _, _) = run(&mut sb.cmd(&bad));
        assert_eq!(code, 2, "{bad:?}");
        assert!(!sb.path("cfg/settings.conf").exists(), "{bad:?}");
    }

    // Security-impacting changes require --yes (exit 2, no write even as root).
    for guarded in [
        vec!["config", "set", "privileged_face_consent", "0"],
        vec![
            "config",
            "set",
            "face_sensor_policy",
            "ir-only-experimental",
        ],
        vec!["config", "set", "allow_external_split_cameras", "1"],
        vec!["config", "set", "ignore_lid_state", "1"],
        vec!["config", "set", "privileged_grouped_pad_evidence", "0"],
        vec!["config", "set", "forbid_external_cameras", "0"],
        vec!["config", "set", "enforce_biopolicy", "0"],
        vec!["config", "reset", "forbid_external_cameras"],
        vec!["config", "reset", "enforce_biopolicy"],
        vec!["config", "reset", "--section", "camera"],
        vec!["config", "reset", "--all"],
    ] {
        let (code, _, err) = run(&mut sb.isolated_root_cmd(&guarded, &[]));
        assert_eq!(code, 2, "{guarded:?}: {err}");
        assert!(err.contains("--yes"), "{guarded:?}: {err}");
        assert!(!sb.path("cfg/settings.conf").exists(), "{guarded:?}");
    }

    // Non-root set prints clear sudo guidance and does not write.
    if !is_root() {
        let (code, _, err) = run(&mut sb.cmd(&["config", "set", "rgb_blc", "0"]));
        assert_ne!(code, 0);
        assert!(
            err.contains("sudo irlume config set rgb_blc 0"),
            "expected sudo hint: {err}"
        );
        assert!(!sb.path("cfg/settings.conf").exists());
    }

    // Root writes: seed comments and unrelated keys, then verify canonical writes,
    // restart notices, pam_irlume+irlumed note, and comment/key preservation on reset.
    let seed = "# keep comment\nsplit_camera_pairs=experimental\npad_vit=0\n";
    std::fs::write(sb.path("cfg/settings.conf"), seed).unwrap();

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "rgb_blc", "off"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved rgb_blc=0"), "{out}");
    assert!(out.contains("no daemon restart required"), "{out}");

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "rgb_blc_policy", "zero"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved rgb_blc_policy=zero"), "{out}");
    assert!(out.contains("no daemon restart required"), "{out}");

    let (code, get_pol_out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "get", "rgb_blc_policy", "--json"], &[]));
    assert_eq!(code, 0, "{get_pol_out} {err}");
    let pol_doc: serde_json::Value = serde_json::from_str(get_pol_out.trim()).unwrap();
    assert_eq!(pol_doc["data"]["setting"]["key"], "rgb_blc_policy");
    assert_eq!(pol_doc["data"]["setting"]["value_kind"], "enum");
    assert_eq!(pol_doc["data"]["setting"]["source"], "file");
    assert_eq!(pol_doc["data"]["setting"]["effective_value"], "zero");
    assert_eq!(pol_doc["data"]["setting"]["default_value"], "auto");

    let (code, reset_pol_out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "reset", "rgb_blc_policy"], &[]));
    assert_eq!(code, 0, "{reset_pol_out} {err}");
    let after_reset_pol = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert!(
        !after_reset_pol.contains("rgb_blc_policy="),
        "{after_reset_pol}"
    );

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "rgb_blc_policy", "keep"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved rgb_blc_policy=keep"), "{out}");

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "profile_rgb_blc", "0"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved profile_rgb_blc=ignore"), "{out}");
    assert!(out.contains("no daemon restart required"), "{out}");

    let (code, get_pblc_out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "get", "profile_rgb_blc", "--json"], &[]));
    assert_eq!(code, 0, "{get_pblc_out} {err}");
    let pblc_doc: serde_json::Value = serde_json::from_str(get_pblc_out.trim()).unwrap();
    assert_eq!(pblc_doc["data"]["setting"]["key"], "profile_rgb_blc");
    assert_eq!(pblc_doc["data"]["setting"]["value_kind"], "enum");
    assert_eq!(pblc_doc["data"]["setting"]["source"], "file");
    assert_eq!(pblc_doc["data"]["setting"]["effective_value"], "ignore");
    assert_eq!(pblc_doc["data"]["setting"]["default_value"], "auto");

    let (code, reset_pblc_out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "reset", "profile_rgb_blc"], &[]));
    assert_eq!(code, 0, "{reset_pblc_out} {err}");
    let after_reset_pblc = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert!(
        !after_reset_pblc.contains("profile_rgb_blc="),
        "{after_reset_pblc}"
    );

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "profile_rgb_blc", "ignore"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved profile_rgb_blc=ignore"), "{out}");

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "ir_face_roi_proactive", "0"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved ir_face_roi_proactive=0"), "{out}");
    assert!(out.contains("no daemon restart required"), "{out}");

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "model_cache", "0"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("sudo systemctl restart irlumed"),
        "model_cache must tell operator to restart irlumed: {out}"
    );

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "ignore_lid_state", "1", "--yes"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("no daemon restart required"),
        "ignore_lid_state must explain live apply without daemon restart: {out}"
    );

    let (code, out, err) = run(&mut sb.isolated_root_cmd(
        &["config", "set", "privileged_face_consent", "0", "--yes"],
        &[],
    ));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("pam_irlume") && out.contains("irlumed"),
        "privileged_face_consent must retain pam_irlume + irlumed agreement note: {out}"
    );

    let (code, out, err) = run(&mut sb.isolated_root_cmd(
        &[
            "config",
            "set",
            "face_sensor_policy",
            "ir-only-experimental",
            "--yes",
        ],
        &[],
    ));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("Readiness is not established") && out.contains("EXPERIMENTAL: IR-only"),
        "face_sensor_policy must enforce sensor_policy readiness/warning notes: {out}"
    );

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "grace_ms", "8000"], &[]));
    assert_eq!(code, 0, "{out} {err}");

    let saved = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    for expected in [
        "# keep comment",
        "split_camera_pairs=experimental",
        "pad_vit=0",
        "rgb_blc=0",
        "rgb_blc_policy=keep",
        "profile_rgb_blc=ignore",
        "ir_face_roi_proactive=0",
        "model_cache=0",
        "ignore_lid_state=1",
        "privileged_face_consent=0",
        "face_sensor_policy=ir-only-experimental",
        "grace_ms=8000",
    ] {
        assert!(
            saved.contains(expected),
            "missing {expected:?} in:\n{saved}"
        );
    }

    // Reset single key (no --yes needed for grace_ms) and bulk reset with --yes.
    let (code, out, err) = run(&mut sb.isolated_root_cmd(&["config", "reset", "grace_ms"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("15000") && out.contains("10000"), "{out}");
    let after_grace = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert!(!after_grace.contains("grace_ms="), "{after_grace}");

    let (code, out, err) =
        run(&mut sb.isolated_root_cmd(&["config", "reset", "--all", "--yes"], &[]));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("sudo systemctl restart irlumed"), "{out}");
    assert!(
        out.contains("pam_irlume") && out.contains("irlumed"),
        "bulk reset covering privileged_face_consent must print pam_irlume + irlumed agreement note: {out}"
    );
    let after_all = std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap();
    assert_eq!(
        after_all, seed,
        "reset --all must preserve comments and unrelated keys verbatim"
    );

    // face_sensor_policy gate parity: malformed line refuses both set and reset.
    let malformed = "face_sensor_policy: ir-only-experimental\nrgb_blc=0\n";
    std::fs::write(sb.path("cfg/settings.conf"), malformed).unwrap();
    let (code, _, err) =
        run(&mut sb.isolated_root_cmd(&["config", "set", "face_sensor_policy", "dual"], &[]));
    assert_ne!(code, 0, "must refuse malformed face_sensor_policy: {err}");
    assert_eq!(
        std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
        malformed
    );
    let (code, _, err) =
        run(&mut sb.isolated_root_cmd(&["config", "reset", "face_sensor_policy"], &[]));
    assert_ne!(
        code, 0,
        "reset must refuse malformed face_sensor_policy: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
        malformed
    );

    // allow_external_split_cameras strict-key parity: malformed and duplicate
    // lines must refuse both set and reset without mutating settings.conf.
    for bad_split in [
        "allow_external_split_cameras: 1\nrgb_blc=0\n",
        "allow_external_split_cameras=1\nallow_external_split_cameras=0\n",
    ] {
        std::fs::write(sb.path("cfg/settings.conf"), bad_split).unwrap();
        let (code, _, err) =
            run(&mut sb
                .isolated_root_cmd(&["config", "set", "allow_external_split_cameras", "0"], &[]));
        assert_ne!(
            code, 0,
            "set must refuse malformed/duplicate allow_external_split_cameras ({bad_split:?}): {err}"
        );
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            bad_split
        );
        let (code, _, err) =
            run(&mut sb
                .isolated_root_cmd(&["config", "reset", "allow_external_split_cameras"], &[]));
        assert_ne!(
            code, 0,
            "reset must refuse malformed/duplicate allow_external_split_cameras ({bad_split:?}): {err}"
        );
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            bad_split
        );
        let (code, _, err) =
            run(&mut sb.isolated_root_cmd(&["config", "reset", "--all", "--yes"], &[]));
        assert_ne!(
            code, 0,
            "reset --all must refuse malformed/duplicate allow_external_split_cameras ({bad_split:?}): {err}"
        );
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            bad_split
        );
    }

    // config get under active env override still reports invalid or unreadable
    // settings.conf accurately instead of claiming "(not set in settings.conf)".
    std::fs::write(sb.path("cfg/settings.conf"), "rgb_blc=not_a_bool\n").unwrap();
    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "get", "rgb_blc"], &[])
        .env("IRLUME_RGB_BLC", "0"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("saved file  : invalid in settings.conf"),
        "expected invalid file notice under env override: {out}"
    );
    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "get", "rgb_blc", "--json"], &[])
        .env("IRLUME_RGB_BLC", "0"));
    assert_eq!(code, 0, "{out} {err}");
    let get_invalid_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(get_invalid_json["contract_version"], 1);
    assert_eq!(get_invalid_json["command"], "config.get");
    assert_eq!(get_invalid_json["ok"], true);
    assert_eq!(
        get_invalid_json["data"]["setting"]["source"],
        "env_override"
    );
    assert_eq!(get_invalid_json["data"]["setting"]["file_invalid"], true);
    assert!(get_invalid_json["data"]["setting"]
        .get("file_value")
        .is_none());

    std::fs::remove_file(sb.path("cfg/settings.conf")).unwrap();
    std::fs::create_dir(sb.path("cfg/settings.conf")).unwrap();
    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "get", "rgb_blc"], &[])
        .env("IRLUME_RGB_BLC", "0"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("saved file  : unknown (settings.conf unreadable)"),
        "expected unreadable file notice under env override: {out}"
    );
    std::fs::remove_dir(sb.path("cfg/settings.conf")).unwrap();

    // Local process env override refuses both set and reset (single + bulk) without mutating settings.conf.
    let clean = "# clean\nrgb_blc=1\n";
    std::fs::write(sb.path("cfg/settings.conf"), clean).unwrap();
    for argv in [
        vec!["config", "set", "rgb_blc", "0"],
        vec!["config", "reset", "rgb_blc"],
        vec!["config", "reset", "--section", "camera", "--yes"],
        vec!["config", "reset", "--all", "--yes"],
    ] {
        let (code, _, err) = run(sb.isolated_root_cmd(&argv, &[]).env("IRLUME_RGB_BLC", "1"));
        assert_ne!(code, 0, "local env override must refuse {argv:?}: {err}");
        assert!(
            err.contains("IRLUME_RGB_BLC") && err.contains("unset"),
            "expected local env refusal naming IRLUME_RGB_BLC for {argv:?}: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(sb.path("cfg/settings.conf")).unwrap(),
            clean,
            "settings.conf must stay untouched when local env override refuses {argv:?}"
        );
    }

    // Older daemon returning Error("bad request") on set saves the file and notes
    // that upgrading or restarting irlumed is required for live settings.
    let sb_old_write = Sandbox::new("config-older-daemon-write");
    let _old_write_reqs = serve(&sock(&sb_old_write), |req| {
        assert!(matches!(req, Request::SettingsStatus));
        Response::Error("bad request".into())
    });
    let (code, out, err) = run(sb_old_write
        .isolated_root_cmd(&["config", "set", "rgb_blc", "0"], &[])
        .env_remove("IRLUME_RGB_BLC"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("predates SettingsStatus") && out.contains("upgrading or restarting irlumed"),
        "expected older-daemon upgrade/restart notice: {out}"
    );
}

#[test]
fn config_set_refuses_nixos_readonly_symlink_with_declarative_guidance() {
    use std::os::unix::fs::PermissionsExt as _;

    let sb = Sandbox::new("config-nixos-ro");
    let os_rel = sb.path("nixos-os-release");
    std::fs::write(&os_rel, "NAME=NixOS\nID=nixos\n").unwrap();
    let store_target = sb.path("nix-store-settings.conf");
    std::fs::write(&store_target, "rgb_blc=1\n").unwrap();
    std::fs::set_permissions(&store_target, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::os::unix::fs::symlink(&store_target, sb.path("cfg/settings.conf")).unwrap();

    let (code, _, err) = run(sb
        .isolated_root_cmd(&["config", "set", "rgb_blc", "0"], &[])
        .env("IRLUME_OS_RELEASE", &os_rel));
    assert_ne!(code, 0);
    assert!(
        err.contains("NixOS") && err.contains("environment.etc") && err.contains("NIXOS.md"),
        "expected declarative NixOS guidance: {err}"
    );
    assert_eq!(
        std::fs::read_link(sb.path("cfg/settings.conf")).unwrap(),
        store_target
    );
    assert_eq!(
        std::fs::read_to_string(&store_target).unwrap(),
        "rgb_blc=1\n"
    );
}

#[test]
fn config_set_warns_when_running_daemon_env_override_masks_saved_value() {
    use irlume_common::settings::{
        SettingKey, SettingObservation, SettingSource, SettingsFileState, SettingsSnapshot,
        ALL_SETTINGS, SETTINGS_SNAPSHOT_SCHEMA,
    };

    let sb = Sandbox::new("config-daemon-env-warn");
    let mut entries: Vec<SettingObservation> = ALL_SETTINGS
        .iter()
        .map(|def| SettingObservation {
            key: def.name.to_owned(),
            section: def.section(),
            category: def.category,
            value_kind: def.value_kind.wire_kind(),
            apply_mode: def.apply_mode,
            safety: def.safety,
            env_var: def.env_var.map(str::to_owned),
            active_env_var: None,
            source: SettingSource::Default,
            effective_value: def.default_value.map(str::to_owned),
            file_value: None,
            file_invalid: false,
            default_value: def.default_value.map(str::to_owned),
            env_overridden: false,
            fail_closed: false,
        })
        .collect();
    let blc = entries
        .iter_mut()
        .find(|s| s.key == SettingKey::RgbBlc.as_str())
        .unwrap();
    blc.source = SettingSource::EnvOverride;
    blc.active_env_var = Some("IRLUME_RGB_BLC".into());
    blc.effective_value = Some("1".into());
    blc.file_value = Some("0".into());
    blc.env_overridden = true;

    let snap = SettingsSnapshot {
        schema_version: SETTINGS_SNAPSHOT_SCHEMA,
        file_state: SettingsFileState::Readable,
        settings: entries,
    };
    let _reqs = serve(&sock(&sb), move |req| {
        assert!(matches!(req, Request::SettingsStatus));
        Response::SettingsStatus(snap.clone())
    });

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "set", "rgb_blc", "0"], &[])
        .env_remove("IRLUME_RGB_BLC"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        err.contains("running irlumed currently applies")
            && err.contains("IRLUME_RGB_BLC")
            && err.contains("sudo systemctl edit irlumed"),
        "expected daemon env override warning: {err}"
    );
}

#[test]
fn config_set_and_reset_warn_when_running_daemon_omits_setting_key() {
    use irlume_common::settings::{
        SettingKey, SettingObservation, SettingSource, SettingsFileState, SettingsSnapshot,
        ALL_SETTINGS, SETTINGS_SNAPSHOT_SCHEMA,
    };

    let sb = Sandbox::new("config-daemon-omits-key-warn");
    // Simulate an older irlumed that supports SettingsStatus but predates rgb_blc_policy.
    let entries: Vec<SettingObservation> = ALL_SETTINGS
        .iter()
        .filter(|def| def.key != SettingKey::RgbBlcPolicy)
        .map(|def| SettingObservation {
            key: def.name.to_owned(),
            section: def.section(),
            category: def.category,
            value_kind: def.value_kind.wire_kind(),
            apply_mode: def.apply_mode,
            safety: def.safety,
            env_var: def.env_var.map(str::to_owned),
            active_env_var: None,
            source: SettingSource::Default,
            effective_value: def.default_value.map(str::to_owned),
            file_value: None,
            file_invalid: false,
            default_value: def.default_value.map(str::to_owned),
            env_overridden: false,
            fail_closed: false,
        })
        .collect();
    let snap = SettingsSnapshot {
        schema_version: SETTINGS_SNAPSHOT_SCHEMA,
        file_state: SettingsFileState::Readable,
        settings: entries,
    };
    let _reqs = serve(&sock(&sb), move |req| {
        assert!(matches!(req, Request::SettingsStatus));
        Response::SettingsStatus(snap.clone())
    });

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "set", "rgb_blc_policy", "zero"], &[])
        .env_remove("IRLUME_RGB_BLC_POLICY"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("saved rgb_blc_policy=zero"), "{out}");
    assert!(
        err.contains("does not yet recognize")
            && err.contains("rgb_blc_policy")
            && err.contains("restart irlumed"),
        "expected unrecognized-key warning on set: {err}"
    );

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "reset", "rgb_blc_policy"], &[])
        .env_remove("IRLUME_RGB_BLC_POLICY"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("reset rgb_blc_policy"), "{out}");
    assert!(
        err.contains("does not yet recognize")
            && err.contains("rgb_blc_policy")
            && err.contains("restart irlumed"),
        "expected unrecognized-key warning on reset: {err}"
    );
}

#[test]
fn config_get_rgb_blc_policy_notes_when_rgb_blc_kill_switch_overrides_it() {
    let sb = Sandbox::new("config-get-rgb-blc-policy-note");
    std::fs::create_dir_all(sb.path("cfg")).unwrap();
    std::fs::write(
        sb.path("cfg/settings.conf"),
        "rgb_blc=0\nrgb_blc_policy=zero\n",
    )
    .unwrap();

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "get", "rgb_blc_policy"], &[])
        .env_remove("IRLUME_RGB_BLC")
        .env_remove("IRLUME_RGB_BLC_POLICY"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains("effective   : zero"), "{out}");
    assert!(
        out.contains("note        : rgb_blc=0")
            && out.contains("overrides rgb_blc_policy to 'keep'"),
        "expected kill-switch override note in human config get output:\n{out}"
    );

    // Contract 1 JSON output stays strictly unchanged (no extra fields).
    let (code, out, err) = run(sb
        .isolated_root_cmd(&["config", "get", "rgb_blc_policy", "--json"], &[])
        .env_remove("IRLUME_RGB_BLC")
        .env_remove("IRLUME_RGB_BLC_POLICY"));
    assert_eq!(code, 0, "{out} {err}");
    let doc: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(doc["data"]["setting"]["key"], "rgb_blc_policy");
    assert_eq!(doc["data"]["setting"]["effective_value"], "zero");
    assert!(doc["data"]["note"].is_null());
}

#[test]
fn legacy_settings_writers_refuse_readonly_symlink_and_warn_on_daemon_env_override() {
    use irlume_common::settings::{
        SettingKey, SettingObservation, SettingSource, SettingsFileState, SettingsSnapshot,
        SETTINGS_SNAPSHOT_SCHEMA,
    };
    use std::os::unix::fs::PermissionsExt as _;

    // 1. Declarative read-only symlink target: all 4 legacy settings.conf
    //    writers must refuse cleanly via check_settings_writable without writing.
    let sb_ro = Sandbox::new("legacy-writers-readonly");
    let target = sb_ro.path("readonly-settings.conf");
    let original = "enforce_biopolicy=0\nprivileged_face_consent=1\nface_sensor_policy=dual\nsplit_camera_pairs=off\n";
    std::fs::write(&target, original).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::os::unix::fs::symlink(&target, sb_ro.path("cfg/settings.conf")).unwrap();

    for argv in [
        vec!["biopolicy", "on"],
        vec!["auth", "consent", "hands-free", "--yes"],
        vec!["auth", "sensor", "dual"],
        vec!["split", "experimental", "off"],
    ] {
        let (code, _out, err) = run(sb_ro
            .cmd(&argv)
            .env_remove("IRLUME_ENFORCE_BIOPOLICY")
            .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
        assert_ne!(code, 0, "readonly symlink must block {argv:?}");
        assert!(
            err.contains("refusing:") && err.contains("read-only"),
            "{argv:?} expected read-only refusal, got stderr={err:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            original,
            "{argv:?} must not alter read-only target"
        );
    }

    // 2. Daemon env override shadowing newly saved settings: biopolicy and
    //    auth consent must warn on stderr naming the active drop-in env var.
    let sb = Sandbox::new("legacy-writers-daemon-override");
    std::fs::write(sb.path("cfg/settings.conf"), "").unwrap();

    let make_override = |key: SettingKey, env_var: &str, effective: &str| {
        let def = key.def();
        SettingObservation {
            key: def.name.to_owned(),
            section: def.section(),
            category: def.category,
            value_kind: def.value_kind.wire_kind(),
            apply_mode: def.apply_mode,
            safety: def.safety,
            env_var: def.env_var.map(str::to_owned),
            source: SettingSource::EnvOverride,
            effective_value: Some(effective.to_owned()),
            default_value: def.default_value.map(str::to_owned),
            file_value: None,
            file_invalid: false,
            active_env_var: Some(env_var.to_owned()),
            env_overridden: true,
            fail_closed: false,
        }
    };
    let snap = SettingsSnapshot {
        schema_version: SETTINGS_SNAPSHOT_SCHEMA,
        file_state: SettingsFileState::Readable,
        settings: vec![
            make_override(
                SettingKey::EnforceBiopolicy,
                "IRLUME_ENFORCE_BIOPOLICY",
                "0",
            ),
            make_override(
                SettingKey::PrivilegedFaceConsent,
                "IRLUME_PRIVILEGED_FACE_CONSENT",
                "0",
            ),
        ],
    };
    let _reqs = serve(&sock(&sb), move |req| match req {
        Request::SettingsStatus => Response::SettingsStatus(snap.clone()),
        other => panic!("unexpected request: {other:?}"),
    });

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["biopolicy", "on"], &[])
        .env_remove("IRLUME_ENFORCE_BIOPOLICY"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        err.contains("IRLUME_ENFORCE_BIOPOLICY") && err.contains("sudo systemctl edit irlumed"),
        "biopolicy must warn on daemon env override: stderr={err:?}"
    );

    let (code, out, err) = run(sb
        .isolated_root_cmd(&["auth", "consent", "required"], &[])
        .env_remove("IRLUME_PRIVILEGED_FACE_CONSENT"));
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        err.contains("IRLUME_PRIVILEGED_FACE_CONSENT")
            && err.contains("sudo systemctl edit irlumed"),
        "auth consent must warn on daemon env override: stderr={err:?}"
    );
}

#[test]
fn retry_help_prints_retry_usage_instead_of_top_level_help() {
    let sb = Sandbox::new("retry-help");
    for flag in ["--help", "-h"] {
        let (code, out, err) = run(&mut sb.cmd(&["retry", flag]));
        assert_eq!(code, 0, "flag={flag} stdout={out} stderr={err}");
        assert!(err.is_empty(), "flag={flag} stderr={err}");
        assert!(
            out.contains("usage: irlume retry <status|reset> [--user U]"),
            "flag={flag} must print retry usage, got: {out}"
        );
        assert!(
            out.contains("Reset verifies your current local login password"),
            "flag={flag} must print retry password note, got: {out}"
        );
    }
}

#[test]
fn camera_unknown_or_missing_subcommand_prints_camera_usage() {
    let sb = Sandbox::new("camera-usage");
    for argv in [&["camera"][..], &["camera", "bogus"][..]] {
        let (code, out, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "argv={argv:?} stdout={out} stderr={err}");
        assert!(out.is_empty(), "argv={argv:?} stdout={out}");
        assert!(
            err.contains("usage: irlume camera <census|diagnostics> [options]"),
            "argv={argv:?} expected camera usage, got stderr={err:?}"
        );
        assert!(
            !err.contains("unknown command 'camera'"),
            "argv={argv:?} must not claim camera is unknown: {err:?}"
        );
    }
}

#[test]
fn ir_setup_rejects_unknown_flags_with_usage_exit_and_no_daemon_request() {
    let sb = Sandbox::new("irsetup-badflag");
    let log = serve(&sock(&sb), |_| Response::Ok("should not run".into()));
    for argv in [
        &["ir-setup", "--dryrun"][..],
        &["ir-setup", "--check"][..],
        &["ir-setup", "extra"][..],
    ] {
        let (code, out, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "argv={argv:?} stdout={out} stderr={err}");
        assert!(out.is_empty(), "argv={argv:?} stdout={out}");
        assert!(
            err.contains("unknown option") && err.contains("usage: irlume ir-setup [--dry-run]"),
            "argv={argv:?} stderr={err}"
        );
        assert!(
            !err.contains("writes to your camera"),
            "argv={argv:?} must fail before write warning: {err}"
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "unknown flags must never send SetupIrEmitter to the daemon"
    );
}

#[test]
fn camera_tune_rejects_unknown_options_and_positionals_with_zero_rpcs() {
    let sb = Sandbox::new("cameratune-badflag");
    let log = serve(&sock(&sb), |_| Response::Ok("should not run".into()));
    let export = sb.path("work/never-created.json");
    let export_arg = format!("--emit-record={}", export.display());
    for argv in [
        &["camera-tune", "--dry-run"][..],
        &["camera-tune", "--round", "1"][..],
        &["camera-tune", "--rounds", "3", "--dry-run"][..],
        &["camera-tune", "extra"][..],
        &["camera-tune", "--rounds=2", "extra"][..],
        &["camera-tune", "--rounds"][..],
        &["camera-tune", "--rounds="][..],
        &["camera-tune", "--rounds", "0"][..],
        &["camera-tune", "--rounds", "2", "--rounds", "3"][..],
        &["camera-tune", export_arg.as_str(), "--dry-run"][..],
    ] {
        let (code, out, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "argv={argv:?} stdout={out} stderr={err}");
        assert!(out.is_empty(), "argv={argv:?} stdout={out}");
        assert!(err.contains("[camera-tune]"), "argv={argv:?} stderr={err}");
        assert!(
            !err.contains("tuning uses RGB and IR"),
            "argv={argv:?} must fail before tuning notice: {err}"
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "invalid camera-tune options must never send TuneCaptureMode: {:?}",
        log.lock().unwrap()
    );
    assert!(!export.exists());
}

#[test]
fn update_rejects_unknown_flags_with_usage_exit_and_no_side_effects() {
    let sb = Sandbox::new("update-badflag");
    let marker = sb.path("tool-ran");
    let body = format!("printf '%s\\n' \"$0 $*\" >> '{}'\nexit 0", marker.display());
    for tool in [
        "rpm",
        "dnf",
        "dpkg-query",
        "apt-cache",
        "apt",
        "pacman",
        "curl",
        "sudo",
    ] {
        sb.fake_tool(tool, &body);
    }
    for argv in [
        &["update", "--dryrun"][..],
        &["update", "--check-only"][..],
        &["update", "extra"][..],
    ] {
        let (code, out, err) = run(&mut sb.cmd_with_fakes(argv));
        assert_eq!(code, 2, "argv={argv:?} stdout={out} stderr={err}");
        assert!(out.is_empty(), "argv={argv:?} stdout={out}");
        assert!(
            err.contains("unknown option") && err.contains("usage: irlume update [--check|-n]"),
            "argv={argv:?} stderr={err}"
        );
    }
    assert!(
        !marker.exists(),
        "unknown update flags must never probe package managers or curl"
    );
}

#[test]
fn root_commands_ignore_hostile_path_entries() {
    let sb = Sandbox::new("root-path-isolation");
    let hostile = sb.path("hostile-bin");
    std::fs::create_dir_all(&hostile).unwrap();
    let marker = sb.path("hostile-ran");
    for tool in [
        "rpm",
        "dnf",
        "dpkg",
        "dpkg-query",
        "apt-cache",
        "apt",
        "pacman",
        "curl",
        "gzip",
        "journalctl",
        "systemctl",
        "authselect",
        "faillock",
        "ls",
        "getent",
        "semodule",
        "restorecon",
        "pkaction",
        "busctl",
    ] {
        use std::os::unix::fs::PermissionsExt;
        let path = hostile.join(tool);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{tool}' >> '{}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let hostile_path = format!("{}:/usr/bin", hostile.display());
    for argv in [
        &["update", "--check"][..],
        &["doctor"][..],
        &["logs"][..],
        &["selinux", "status"][..],
    ] {
        let mut cmd = sb.isolated_root_cmd(argv, &[]);
        cmd.env("PATH", &hostile_path);
        let _ = run(&mut cmd);
    }
    assert!(
        !marker.exists(),
        "root CLI invocations must never execute binaries from PATH (ran: {:?})",
        std::fs::read_to_string(&marker).ok()
    );
}

/// `[C4-08 A6]`: Human `login` commands validate the complete argument list and
/// reject unknown or contradictory flags with exit code 2 without side effects.
#[test]
fn login_rejects_unknown_and_contradictory_flags_with_exit_2() {
    let sb = Sandbox::new("login-bad-flags");
    for argv in [
        &["login", "enable", "--apply", "--dry-run"][..],
        &["login", "disable", "--apply", "--dry-run"][..],
        &["login", "enable", "--bogus-flag"][..],
        &["login", "status", "--apply"][..],
        &["login", "reconcile", "--apply"][..],
    ] {
        let (code, out, err) = run(&mut sb.cmd(argv));
        assert_eq!(code, 2, "argv={argv:?} stdout={out} stderr={err}");
        assert!(out.is_empty(), "argv={argv:?} stdout={out}");
        assert!(!err.is_empty(), "argv={argv:?} expected diagnostic stderr");
    }
}

/// `[C4-10 OC3-A8]`: Non-UTF-8 OS arguments never panic and return structured
/// usage-error output (exit 2; Contract 1 JSON with empty stderr for Machine
/// API commands).
#[test]
fn non_utf8_cli_arguments_return_usage_error_without_panicking() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let sb = Sandbox::new("non-utf8-argv");
    let bad = OsStr::from_bytes(b"--bad-\xff");

    // Human command: exit 2, diagnostic on stderr, no panic.
    let mut human = sb.cmd(&["status"]);
    human.arg(bad);
    let (code, _out, err) = run(&mut human);
    assert_eq!(code, 2, "human stderr={err}");
    assert!(err.contains("UTF-8"), "human stderr={err}");
    assert!(!err.contains("panicked"), "human stderr={err}");

    // Machine API command: exit 2, empty stderr, Contract 1 JSON usage-error.
    let mut machine = sb.cmd(&["login", "status", "--json"]);
    machine.arg(bad);
    let (code, out, err) = run(&mut machine);
    assert_eq!(code, 2, "machine stdout={out} stderr={err}");
    assert!(err.is_empty(), "machine stderr must stay empty: {err}");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("valid JSON envelope");
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["error"]["code"], "usage-error", "{doc}");
}
