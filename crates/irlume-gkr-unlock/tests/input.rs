// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Exercise the real entry point without looking up a real target account or
//! starting any keyring daemon. Accepted input stops at a nonexistent user.

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

const NO_SUCH_USER: &str = "irlume-test-no-such-user-5c1e";

fn helper(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_irlume-gkr-unlock"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn explicit_password_mode_accepts_pam_bytes_without_ever_starting_a_daemon() {
    for input in [
        &b" synthetic password \xc3\xa9\xff\n"[..],
        &vec![b' '; 4096][..],
    ] {
        let out = helper(&["--password", NO_SUCH_USER], input);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("no such user"));
        assert!(!out.stderr.windows(input.len()).any(|part| part == input));
    }
}

#[test]
fn default_token_and_invalid_passwords_fail_before_account_lookup() {
    for (args, input, why) in [
        (
            vec![NO_SUCH_USER],
            &b"synthetic password"[..],
            "non-printable",
        ),
        (
            vec![NO_SUCH_USER],
            &b"synthetic\xc3\xa9"[..],
            "non-printable",
        ),
        (vec![NO_SUCH_USER], &vec![b'a'; 257][..], "longer than 256"),
        (vec!["--password", NO_SUCH_USER], &b""[..], "empty password"),
        (
            vec!["--password", NO_SUCH_USER],
            &b"synthetic\0password"[..],
            "contains NUL",
        ),
        (
            vec!["--password", NO_SUCH_USER],
            &vec![b'a'; 4097][..],
            "longer than 4096",
        ),
    ] {
        let out = helper(&args, input);
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(why), "unexpected error: {stderr}");
        assert!(
            !stderr.contains("no such user"),
            "input was not refused first"
        );
    }
}

#[test]
fn unknown_flags_are_usage_errors() {
    let out = helper(&["--password-typo", NO_SUCH_USER], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option"));
}

#[test]
fn hardens_process_before_reading_secret_from_stdin() {
    use std::time::{Duration, Instant};

    let mut child = Command::new(env!("CARGO_BIN_EXE_irlume-gkr-unlock"))
        .args(["--password", NO_SUCH_USER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let limits_path = format!("/proc/{pid}/limits");
    let mem_path = format!("/proc/{pid}/mem");
    // SAFETY: `geteuid` takes no arguments and always succeeds.
    let non_root = unsafe { libc::geteuid() } != 0;

    // Wait until the helper has entered `main()`, run `harden_process()`, and
    // blocked waiting for stdin (before any secret byte has been written).
    // Poll both `RLIMIT_CORE == 0 0` and (when non-root) `PermissionDenied` on
    // `/proc/<pid>/mem` so an inherited `ulimit -c 0` cannot exit the loop
    // before `PR_SET_DUMPABLE=0` takes effect.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut core_zero = false;
    let mut mem_denied = !non_root;
    while Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "helper exited prematurely before stdin secret was written"
        );
        if let Ok(limits) = std::fs::read_to_string(&limits_path) {
            core_zero = limits.lines().any(|line| {
                let Some(rest) = line.strip_prefix("Max core file size") else {
                    return false;
                };
                let mut cols = rest.split_whitespace();
                cols.next() == Some("0") && cols.next() == Some("0")
            });
        }
        if non_root {
            // With PR_SET_DUMPABLE=0, a same-uid unprivileged parent cannot
            // open `/proc/<pid>/mem` (kernel enforces dumpability check before
            // returning).
            mem_denied = matches!(
                std::fs::File::open(&mem_path),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied
            );
        }
        if core_zero && mem_denied {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        core_zero,
        "RLIMIT_CORE must be lowered to 0 before stdin secret is read"
    );
    if non_root {
        assert!(
            mem_denied,
            "PR_SET_DUMPABLE=0 must deny same-uid /proc/<pid>/mem before stdin"
        );
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "helper must still be blocked on stdin after hardening took effect"
    );

    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"synthetic-pre-harden-check")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no such user"));
}

fn current_non_root_username() -> Option<String> {
    let uid_out = Command::new("id").arg("-u").output().ok()?;
    if !uid_out.status.success() {
        return None;
    }
    let uid: u32 = std::str::from_utf8(&uid_out.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if uid == 0 {
        return None;
    }
    let name_out = Command::new("id").arg("-un").output().ok()?;
    if !name_out.status.success() {
        return None;
    }
    let name = std::str::from_utf8(&name_out.stdout).ok()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

fn helper_with_env(args: &[&str], input: &[u8], envs: &[(&str, &std::path::Path)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_irlume-gkr-unlock"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn pam_password_mode_skips_oo7_and_absent_cleanly_while_foreground_and_token_refuse() {
    use std::os::unix::fs::PermissionsExt as _;

    let Some(user) = current_non_root_username() else {
        return;
    };
    let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let base = tmp.join(format!("irlume-gkr-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(base.clone());

    let missing_runtime = base.join("no-runtime-dir");
    let present_runtime = base.join("runtime");
    std::fs::create_dir_all(&present_runtime).unwrap();

    let mk_home = |name: &str, files: &[&str], dirs: &[&str]| {
        let home = base.join(name);
        if files.is_empty() && dirs.is_empty() {
            std::fs::create_dir_all(&home).unwrap();
        } else {
            let kr = home.join(".local/share/keyrings");
            std::fs::create_dir_all(&kr).unwrap();
            for d in dirs {
                std::fs::create_dir_all(kr.join(d)).unwrap();
            }
            for f in files {
                std::fs::write(kr.join(f), b"x").unwrap();
            }
        }
        home
    };

    let oo7_v1_home = mk_home("oo7-v1", &["login.keyring"], &["v1"]);
    let oo7_migrated_home = mk_home(
        "oo7-migrated",
        &["login.keyring", "login.keyring.migrated"],
        &[],
    );
    let kde_only_home = mk_home("kde-only", &[], &[]);

    // 1. PAM `--password` mode skips cleanly (exit 0, empty stderr) on oo7 and
    //    KDE-only/absent accounts, even before XDG_RUNTIME_DIR exists.
    for home in [&oo7_v1_home, &oo7_migrated_home, &kde_only_home] {
        let out = helper_with_env(
            &["--password", &user],
            b"synthetic-login-password",
            &[
                ("IRLUME_GKR_HOME", home.as_path()),
                ("IRLUME_GKR_RUNTIME_DIR", missing_runtime.as_path()),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}: expected clean skip exit 0, stderr={}",
            home.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert!(
            out.stderr.is_empty(),
            "{}: clean skip must not print warnings: {}",
            home.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(
        !kde_only_home
            .join(".local/share/keyrings/login.keyring")
            .exists(),
        "skip path must never create login.keyring"
    );

    // 2. `--foreground --password` strictly refuses oo7 and absent keyrings.
    for home in [&oo7_v1_home, &oo7_migrated_home] {
        let out = helper_with_env(
            &["--foreground", "--password", &user],
            b"synthetic-login-password",
            &[
                ("IRLUME_GKR_HOME", home.as_path()),
                ("IRLUME_GKR_RUNTIME_DIR", present_runtime.as_path()),
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("oo7"), "expected oo7 refusal: {stderr}");
    }
    let out = helper_with_env(
        &["--foreground", "--password", &user],
        b"synthetic-login-password",
        &[
            ("IRLUME_GKR_HOME", kde_only_home.as_path()),
            ("IRLUME_GKR_RUNTIME_DIR", present_runtime.as_path()),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refusing to UNLOCK"),
        "foreground absent password must refuse: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Default PAM token mode (no `--password`) still strictly refuses when
    //    `login.keyring` is absent.
    let out = helper_with_env(
        &[&user],
        b"synthetic-ascii-token-0123456789",
        &[
            ("IRLUME_GKR_HOME", kde_only_home.as_path()),
            ("IRLUME_GKR_RUNTIME_DIR", present_runtime.as_path()),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refusing to UNLOCK"),
        "token mode must refuse absent login.keyring: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Symlinked keyrings directory (`HomeKeyringProbe::Rejected`) fails
    //    closed in both PAM `--password` and `--foreground --password` modes
    //    rather than falling through to `keyring.exists()`.
    let symlink_target = base.join("symlink-target-keyrings");
    std::fs::create_dir_all(&symlink_target).unwrap();
    std::fs::write(symlink_target.join("login.keyring"), b"dummy").unwrap();
    let symlink_home = base.join("symlink-home");
    std::fs::create_dir_all(symlink_home.join(".local/share")).unwrap();
    std::os::unix::fs::symlink(&symlink_target, symlink_home.join(".local/share/keyrings"))
        .unwrap();
    for args in [
        vec!["--password", user.as_str()],
        vec!["--foreground", "--password", user.as_str()],
    ] {
        let out = helper_with_env(
            &args,
            b"synthetic-login-password",
            &[
                ("IRLUME_GKR_HOME", symlink_home.as_path()),
                ("IRLUME_GKR_RUNTIME_DIR", present_runtime.as_path()),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "rejected keyring tree must fail closed for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("failed ownership or symlink verification"),
            "expected verification refusal for {args:?}, got: {stderr}"
        );
    }
}
