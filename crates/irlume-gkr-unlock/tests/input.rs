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
