// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! End-to-end tests of the real `pam_irlume.so` driven through a real PAM
//! stack, no root and no daemon binary required.
//!
//! How: `pamtester` (a small CLI that calls `pam_authenticate` etc.) is spawned
//! with cwrap's pam_wrapper LD_PRELOADed. pam_wrapper redirects libpam's
//! service-file lookup to `PAM_WRAPPER_SERVICE_DIR`, where each test writes a
//! stack whose lines reference the ABSOLUTE path of the freshly built
//! `libpam_irlume.so`. The module's daemon socket is pointed (via
//! `IRLUME_SOCKET`) at an in-process fake speaking the real line-JSON
//! `irlume_common` protocol, the same pattern as the swtpm and v4l2loopback
//! harnesses elsewhere in this repo. So the full production path runs: libpam
//! dlopens the cdylib, the stack executes, the module talks JSON over a Unix
//! socket, and the test asserts pamtester's exit status plus the exact requests
//! the fake daemon received.
//!
//! Tool contract (all userspace, no privileges):
//!   * Fedora: `dnf install pam_wrapper pamtester`
//!     wrapper at /usr/lib64/libpam_wrapper.so
//!   * Ubuntu/Debian: `apt-get install libpam-wrapper pamtester`
//!     wrapper at /usr/lib/x86_64-linux-gnu/libpam_wrapper.so
//!   * Anywhere else: set `PAM_WRAPPER_SO=/path/to/libpam_wrapper.so`.
//!     `pam_set_items.so` (ships in the same package) is found in the
//!     `pam_wrapper/` directory next to the wrapper library.
//!
//! The tests that need the tools are `#[ignore]`d so a bare `cargo test`
//! stays green on boxes without them; CI (and anyone with them installed) runs
//! `cargo test -p irlume-pam -- --include-ignored --test-threads=1`. One
//! at a time: pam_wrapper 1.1.5 (Ubuntu 24.04) can give two pamtester runs
//! that start together the same config directory, and one of them then
//! fails (see `write_kde_fake_helper`). If the tools are missing, most
//! tests return early with a note on stderr, unless `IRLUME_REQUIRE_PAM_TOOLS`
//! is set to anything but empty or `0` (the CI lanes use `1`): then they
//! fail. `pamwrap_reseal_clears_before_locality_check_and_recovers` and the
//! COSMIC ones in `pamwrap/cosmic.rs` fail either way.
//!
//! What pamtester cannot drive: `pam_sm_setcred` (pamtester has no `setcred`
//! operation; the module's is a constant `SUCCESS` one-liner) and the
//! greeter-buffered conversations of a real display manager. Everything else
//! (authenticate in every module mode, open_session, close_session) is covered.

use irlume_common::{IntentAttestation, Request, Response};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsFd as _;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "pamwrap/cosmic.rs"]
mod cosmic;

// ---------------------------------------------------------------- harness

/// Everything a test needs: tool paths, a per-test scratch dir with the
/// pam_wrapper service dir, and the socket path the fake daemon binds.
struct Harness {
    /// libpam_wrapper.so, to LD_PRELOAD into pamtester.
    wrapper: PathBuf,
    /// pam_wrapper's pam_set_items.so: pre-sets PAM items (e.g. PAM_AUTHTOK)
    /// from pamtester's environment, standing in for a greeter/earlier module.
    set_items: PathBuf,
    /// The freshly built pam_irlume.so under test.
    module: PathBuf,
    /// Directory of per-service stack files (PAM_WRAPPER_SERVICE_DIR).
    service_dir: PathBuf,
    /// IRLUME_CONFIG_DIR for the module: keeps a run from reading the HOST's
    /// /etc/irlume/settings.conf, which would make a test's verdict depend on how
    /// the developer's own machine is configured.
    config_dir: PathBuf,
    /// Where this test's fake daemon listens (IRLUME_SOCKET).
    socket: PathBuf,
    /// Closed machine-protocol salt helper; absent is the default fixture.
    salt_helper: PathBuf,
    /// Overrides `salt_helper` as `IRLUME_KWALLET_INIT` when set, via
    /// [`Harness::set_kwallet_init`].
    kwallet_init: Option<PathBuf>,
    /// `IRLUME_GKR_UNLOCK` when set, via [`Harness::set_gkr_unlock`]; by
    /// default a path that does not exist, so no run can reach an installed
    /// helper.
    gkr_unlock: Option<PathBuf>,
    root: PathBuf,
}

impl Harness {
    /// `None` (after a note on stderr) when pam_wrapper or pamtester is not
    /// installed, so tests early-return and `--include-ignored` passes on a
    /// box without the tools. With [`REQUIRE_TOOLS_VAR`] set, as in the CI
    /// lanes, a missing tool panics instead: see [`tool_missing`].
    fn try_new(name: &str) -> Option<Self> {
        let Some(wrapper) = wrapper_lib() else {
            tool_missing(
                "libpam_wrapper.so not found \
                 (Fedora: dnf install pam_wrapper; Ubuntu: apt-get install libpam-wrapper; \
                 or set PAM_WRAPPER_SO)",
            );
            return None;
        };
        let set_items = wrapper
            .parent()
            .expect("wrapper lib has a parent dir")
            .join("pam_wrapper/pam_set_items.so");
        assert!(
            set_items.exists(),
            "pam_set_items.so not next to {}; pam_wrapper installs it",
            wrapper.display()
        );
        if !pamtester_available() {
            tool_missing("pamtester not on PATH (dnf/apt-get install pamtester)");
            return None;
        }

        let root = short_temp_dir().join(format!("irlume-pamwrap-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let service_dir = root.join("services");
        std::fs::create_dir_all(&service_dir).unwrap();
        let config_dir = root.join("cfg");
        std::fs::create_dir_all(&config_dir).unwrap();
        // The agent behind a consent prompt (polkit-1) is pamtester's parent,
        // this test process. Give it a local login session so the polkit
        // tests reach the daemon; the consent-origin test replaces it.
        agent_session(
            &root,
            "0::/user.slice/user-1000.slice/session-7.scope\n",
            Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"),
        );
        // An elevation service (sudo, su, doas) is judged by the process
        // running it, pamtester itself. Give it a local session of its own,
        // so the elevation tests reach the daemon; the elevation-origin test
        // replaces it.
        caller_session(
            &root,
            "0::/user.slice/user-1000.slice/session-8.scope\n",
            Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"),
        );
        let salt_helper = root.join("wallet-salt-helper");
        std::fs::write(
            &salt_helper,
            "#!/bin/sh\n[ \"$1\" = --read-salt ] && [ \"$2\" = tester ] && [ \"$#\" -eq 2 ] || exit 1\nexit 3\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&salt_helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let getent = root.join("getent");
        std::fs::write(
            &getent,
            "#!/bin/sh\n[ \"$1\" = passwd ] && [ \"$2\" = tester ] && [ \"$#\" -eq 2 ] || exit 2\nprintf 'tester:x:4242:4242::/nonexistent:/bin/sh\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&getent, std::fs::Permissions::from_mode(0o700)).unwrap();
        Some(Harness {
            wrapper,
            set_items,
            module: built_module(),
            socket: root.join("irlumed.sock"),
            service_dir,
            config_dir,
            root,
            salt_helper,
            kwallet_init: None,
            gkr_unlock: None,
        })
    }

    /// Point `IRLUME_KWALLET_INIT` at `path` instead of the default salt-only
    /// fixture, for tests that need a fake helper handling both the salt probe
    /// and an actual key delivery.
    fn set_kwallet_init(&mut self, path: PathBuf) {
        self.kwallet_init = Some(path);
    }

    /// Point `IRLUME_GKR_UNLOCK` at `path`.
    fn set_gkr_unlock(&mut self, path: PathBuf) {
        self.gkr_unlock = Some(path);
    }

    /// Write this run's settings.conf (the module reads it live). `None` removes
    /// it, which is the default-everything state a fresh install has.
    fn write_settings(&self, body: Option<&str>) {
        let p = self.config_dir.join("settings.conf");
        match body {
            Some(b) => std::fs::write(&p, b).unwrap(),
            None => {
                let _ = std::fs::remove_file(&p);
            }
        }
    }

    /// Write a pam_wrapper service file. `lines` are ordinary pam.d lines;
    /// system modules may use bare names (libpam resolves them in its default
    /// module dir), ours must be the absolute path.
    fn write_service(&self, service: &str, lines: &[String]) {
        let mut body = lines.join("\n");
        body.push('\n');
        std::fs::write(self.service_dir.join(service), body).unwrap();
    }

    /// Run `pamtester <service> <user> <ops...>` under pam_wrapper, feeding
    /// `stdin` to the PAM conversation. `authtok_env` sets `PAM_AUTHTOK` in
    /// pamtester's environment for a leading pam_set_items.so line. Returns
    /// (succeeded, combined stdout+stderr).
    fn run(
        &self,
        service: &str,
        ops: &[&str],
        stdin: &str,
        authtok_env: Option<&str>,
    ) -> (bool, String) {
        self.run_with_env(service, ops, stdin, authtok_env, &[])
    }

    /// [`Harness::run`] with extra `env` pairs, set after
    /// [`remove_remote_env`], so a test can pass a remote marker or
    /// `PAM_RHOST` through on purpose.
    fn run_with_env(
        &self,
        service: &str,
        ops: &[&str],
        stdin: &str,
        authtok_env: Option<&str>,
        env: &[(&str, &str)],
    ) -> (bool, String) {
        let mut cmd = self.pamtester(service, ops, authtok_env, env);
        let mut child = cmd.spawn().expect("spawn pamtester");
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).ok();
        let out = child.wait_with_output().expect("wait for pamtester");
        combined_output(&out)
    }

    /// [`Self::run`] under an outer deadline, for a fixture that must not be
    /// trusted to return: a wait loop that lost its budget would otherwise
    /// hold this serial lane until the job timed out. The command is the one
    /// [`Self::run_with_env`] builds with no extra environment, and a run
    /// that ends in time reports exactly what that one reports.
    fn run_bounded(
        &self,
        service: &str,
        ops: &[&str],
        stdin: &str,
        limit: Duration,
    ) -> Result<(bool, String), TimedOut> {
        let command = self.pamtester(service, ops, None, &[]);
        run_bounded(command, stdin.as_bytes(), limit).map(|out| combined_output(&out))
    }

    /// The pamtester run every fixture here starts: `pamtester <service>
    /// tester <ops>` under the wrapper, with the module's directories and the
    /// remote markers set as [`Harness::run_with_env`] describes.
    fn pamtester(
        &self,
        service: &str,
        ops: &[&str],
        authtok_env: Option<&str>,
        env: &[(&str, &str)],
    ) -> Command {
        let mut cmd = Command::new("pamtester");
        cmd.arg(service).arg("tester").args(ops);
        cmd.env("LD_PRELOAD", &self.wrapper)
            .env("PAM_WRAPPER", "1")
            .env("PAM_WRAPPER_SERVICE_DIR", &self.service_dir)
            .env("IRLUME_SOCKET", &self.socket)
            .env("IRLUME_CONFIG_DIR", &self.config_dir)
            .env("IRLUME_PROC_DIR", self.root.join("proc"))
            .env("IRLUME_LOGIND_DIR", self.root.join("logind"))
            .env("IRLUME_GETENT", self.root.join("getent"))
            .env(
                "IRLUME_KWALLET_INIT",
                self.kwallet_init.as_ref().unwrap_or(&self.salt_helper),
            )
            .env(
                "IRLUME_GKR_UNLOCK",
                self.gkr_unlock
                    .clone()
                    .unwrap_or_else(|| self.root.join("no-gkr-unlock")),
            )
            .env_remove("IRLUME_CREDENTIAL_RELEASE_CHALLENGE")
            .env_remove("IRLUME_CONSENT_GESTURE")
            // A Plasma session exports this, and pam_kwallet5 falls back to
            // the process environment for it. The KDE wallet tests must see
            // it only from a pam_env line in their stack or from the module.
            .env_remove("PAM_KWALLET5_LOGIN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        remove_remote_env(&mut cmd);
        match authtok_env {
            Some(tok) => cmd.env("PAM_AUTHTOK", tok),
            None => cmd.env_remove("PAM_AUTHTOK"),
        };
        cmd.envs(env.iter().copied());
        cmd
    }

    /// `auth <control> <pam_irlume.so> <args>` line for this build's module.
    fn auth_line(&self, control: &str, args: &str) -> String {
        format!("auth {control} {} {args}", self.module.display())
    }

    /// Write a silent pam_exec helper that accepts exactly one fixed test
    /// token from stdin. Test tokens are restricted to shell-safe bytes so the
    /// helper never needs quoting logic that could obscure what it validates.
    fn token_checker(&self, name: &str, expected: &str) -> PathBuf {
        self.write_token_checker(name, expected, false)
    }

    /// Optionally create a private `.passed` marker only after a token match.
    fn write_token_checker(&self, name: &str, expected: &str, mark_success: bool) -> PathBuf {
        assert!(expected
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'));
        let path = self.root.join(format!("check-{name}.sh"));
        let record = if mark_success {
            ": > \"${0%.sh}.passed\"\n"
        } else {
            ""
        };
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nIFS= read -r value || :\n[ \"$value\" = '{expected}' ] || exit 1\n{record}"
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A finished process as the tests read it: whether it succeeded, and its
/// text, stdout then stderr with undecodable bytes replaced.
fn combined_output(output: &std::process::Output) -> (bool, String) {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

// --------------------------------------------------------- bounded child run

/// A run that did not finish both execution and output capture by its deadline.
#[derive(Debug)]
struct TimedOut(Duration);

const FIXTURE_POLL: Duration = Duration::from_millis(5);

fn nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: fd is borrowed from an open pipe end owned by this runner.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same descriptor; F_SETFL takes the integer status flags.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_fixture_output(pipe: &mut Option<impl Read>, output: &mut Vec<u8>) -> io::Result<()> {
    let Some(reader) = pipe else { return Ok(()) };
    // One nonblocking read per stream per poll, even with a continuous writer.
    let mut chunk = [0; 8192];
    match reader.read(&mut chunk) {
        Ok(0) => *pipe = None,
        Ok(n) => {
            if output.len() + n > 1024 * 1024 {
                return Err(io::Error::other("fixture output exceeded 1 MiB per stream"));
            }
            output.extend_from_slice(&chunk[..n]);
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Observe the leader without reaping it. Only the runner waits for this
/// child, so holding it unreaped prevents its PID/PGID from being recycled.
fn fixture_exited(child: &Child) -> io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: info is writable and waitid only observes this runner's child.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id(),
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: waitid succeeded; si_pid is zero if no child was waitable.
    Ok(unsafe { info.assume_init().si_pid() } != 0)
}

/// Signal only the owned group, before any operation that can reap its leader.
fn stop_fixture(child: &mut Child) -> ExitStatus {
    fixture_exited(child).expect("the fixture leader must still be ours");
    // SAFETY: process_group(0) made the unreaped child's PID its group ID.
    let rc = unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    if rc == -1 {
        let error = io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ESRCH),
            "kill fixture group: {error}"
        );
        child.kill().expect("kill the fixture leader");
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(status) = child.try_wait().expect("reap the fixture leader") {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "fixture leader did not exit after SIGKILL"
        );
        std::thread::sleep(FIXTURE_POLL);
    }
}

/// Bound both exit and pipe EOF. A descendant can keep the pipe open after the
/// leader exits. On either outcome, signal the fixture group before reaping
/// the leader, with a separate one-second allowance to reap after SIGKILL.
///
/// This is for small test input and output. A descendant that moves to
/// another group is outside cleanup, but cannot block nonblocking capture.
fn run_bounded(
    mut command: Command,
    stdin: &[u8],
    limit: Duration,
) -> Result<std::process::Output, TimedOut> {
    assert!(stdin.len() <= libc::PIPE_BUF);
    let deadline = Instant::now() + limit;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the fixture");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let finished = (|| -> io::Result<bool> {
        let mut input = child.stdin.take().unwrap();
        nonblocking(input.as_fd())?;
        // One atomic write to our empty pipe; the fixture can also exit
        // without reading any input. Close it before collecting output.
        match input.write(stdin) {
            Ok(n) if n == stdin.len() => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
        }
        drop(input);
        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        nonblocking(out_pipe.as_ref().unwrap().as_fd())?;
        nonblocking(err_pipe.as_ref().unwrap().as_fd())?;
        while Instant::now() < deadline {
            read_fixture_output(&mut out_pipe, &mut stdout)?;
            read_fixture_output(&mut err_pipe, &mut stderr)?;
            if out_pipe.is_none() && err_pipe.is_none() && fixture_exited(&child)? {
                return Ok(true);
            }
            std::thread::sleep(
                FIXTURE_POLL.min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        Ok(false)
    })();
    let status = stop_fixture(&mut child);
    if !finished.expect("collect the fixture output") {
        return Err(TimedOut(limit));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// The environment variables `is_remote_session` (src/lib.rs) reads as a
/// remote session, each with a value an ssh shell exports. Either one makes
/// the module's authenticate return PAM_IGNORE before any mode runs.
const REMOTE_ENV_MARKERS: [(&str, &str); 2] = [
    ("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22"),
    ("SSH_TTY", "/dev/pts/9"),
];

/// Describe this test process, pamtester's parent and so the agent behind a
/// consent prompt, to the module under `root`: its `cgroup` text in a fake
/// `/proc`, and session 7 in a fake logind directory (`None` removes it).
fn agent_session(root: &Path, cgroup: &str, session: Option<&str>) {
    process_session(root, &std::process::id().to_string(), cgroup, "7", session);
}

/// Describe pamtester, the process running an elevation service's
/// transaction, to the module under `root`: its `cgroup` text as
/// `/proc/self` in a fake `/proc`, and session 8 in a fake logind directory
/// (`None` removes it).
fn caller_session(root: &Path, cgroup: &str, session: Option<&str>) {
    process_session(root, "self", cgroup, "8", session);
}

fn process_session(root: &Path, entry: &str, cgroup: &str, id: &str, session: Option<&str>) {
    let proc_dir = root.join("proc").join(entry);
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(proc_dir.join("cgroup"), cgroup).unwrap();
    let sessions = root.join("logind/sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    match session {
        Some(text) => std::fs::write(sessions.join(id), text).unwrap(),
        None => {
            let _ = std::fs::remove_file(sessions.join(id));
        }
    }
}

/// Write logind's state file for uid 1000 under `root`, which names the
/// user's display session (`None` removes it).
fn logind_user(root: &Path, text: Option<&str>) {
    let users = root.join("logind/users");
    std::fs::create_dir_all(&users).unwrap();
    match text {
        Some(text) => std::fs::write(users.join("1000"), text).unwrap(),
        None => {
            let _ = std::fs::remove_file(users.join("1000"));
        }
    }
}

/// Keep the caller's session out of a run that loads the module: remove
/// [`REMOTE_ENV_MARKERS`], which a run over ssh inherits, and `PAM_RHOST`,
/// which a pam_set_items.so line copies into the PAM item the module also
/// checks. A test that wants a remote run sets one again afterwards.
fn remove_remote_env(cmd: &mut Command) {
    for (name, _) in REMOTE_ENV_MARKERS {
        cmd.env_remove(name);
    }
    cmd.env_remove("PAM_RHOST");
    cmd.env_remove("PAM_XDISPLAY");
    cmd.env_remove("PAM_TTY");
}

/// Set to anything but empty or `0`, a missing pamtester or libpam_wrapper.so
/// fails each test instead of skipping it. The PAM lanes in ci.yml and
/// hardware-suite.yml set it to `1`, and `pamwrap_ci_lanes_require_the_tools`
/// checks that they do.
const REQUIRE_TOOLS_VAR: &str = "IRLUME_REQUIRE_PAM_TOOLS";

/// Report a missing PAM tool: a panic when [`REQUIRE_TOOLS_VAR`] is set, so
/// the lane fails instead of passing having run no PAM stack, otherwise a
/// skip note on stderr (libtest hides it from a passing test unless run with
/// `--nocapture`).
fn tool_missing(what: &str) {
    let required =
        std::env::var_os(REQUIRE_TOOLS_VAR).is_some_and(|value| !value.is_empty() && value != "0");
    assert!(
        !required,
        "{what}; {REQUIRE_TOOLS_VAR} is set, so a missing tool fails instead of skipping"
    );
    eprintln!("skipping: {what}; set {REQUIRE_TOOLS_VAR}=1 to fail instead");
}

/// Find libpam_wrapper.so: `PAM_WRAPPER_SO` override first, then the packaged
/// locations on Fedora/RHEL, Debian/Ubuntu, and Arch.
fn wrapper_lib() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PAM_WRAPPER_SO") {
        let p = PathBuf::from(p);
        return p.exists().then_some(p);
    }
    [
        "/usr/lib64/libpam_wrapper.so",
        "/usr/lib/x86_64-linux-gnu/libpam_wrapper.so",
        "/usr/lib/aarch64-linux-gnu/libpam_wrapper.so",
        "/usr/lib/libpam_wrapper.so",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

fn pamtester_available() -> bool {
    // Bare `pamtester` prints usage and exits non-zero; all we need is that it
    // spawns (i.e. exists on PATH).
    Command::new("pamtester")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// The module to load: `libpam_irlume.so` as cargo built it for this run.
///
/// Cargo up to 1.99 builds the library beside this test executable. That file
/// is taken first, which also keeps a `cargo llvm-cov` run on the
/// instrumented module in its own target directory. Cargo 1.100 builds every
/// unit in its own directory (`build/<package>/<hash>/out`) and says to read
/// its JSON messages rather than that layout, so there cargo names the file.
/// Nothing else is tried: a module that an earlier `cargo build` left in the
/// target directory may come from other sources.
fn built_module() -> PathBuf {
    static MODULE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    MODULE
        .get_or_init(|| {
            let beside = std::env::current_exe()
                .ok()
                .and_then(|exe| Some(exe.parent()?.join("libpam_irlume.so")));
            match beside {
                Some(module) if module.is_file() => module,
                _ => cargo_cdylib(env!("CARGO_PKG_NAME"), "pam_irlume"),
            }
        })
        .clone()
}

/// The file cargo names for `package`'s cdylib: the `.so` in the
/// `compiler-artifact` message of a build of that library alone, read the way
/// the ASan lane reads it (`.github/workflows/asan.yml`). The build uses this
/// test's target directory and profile. It reuses the library this run built
/// when both builds select the same features, and builds it again from the
/// same sources when they do not. A run with `--target` names no profile this
/// way and stops with cargo's message.
/// `crates/irlume-cli/tests/lightdm_enforce.rs` has the same function.
fn cargo_cdylib(package: &str, library: &str) -> PathBuf {
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("cargo's directory for test data is inside the target directory");
    // `<target>/debug` belongs to the dev profile; every other profile's
    // directory has the profile's name.
    let exe = std::env::current_exe().expect("this test executable's path");
    let profile = match exe
        .strip_prefix(target_dir)
        .ok()
        .and_then(|below| below.components().next())
    {
        Some(first) if first.as_os_str() == "debug" => "dev".to_owned(),
        Some(first) => first.as_os_str().to_string_lossy().into_owned(),
        None if cfg!(debug_assertions) => "dev".to_owned(),
        None => "release".to_owned(),
    };
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["build", "--lib", "--message-format=json"])
        .args(["--package", package, "--profile", &profile, "--target-dir"])
        .arg(target_dir)
        // The workspace root, where cargo was started for this run.
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run cargo to find the built library");
    assert!(
        output.status.success(),
        "cargo could not build {package}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let target = &message["target"];
        let is_cdylib = target["kind"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == "cdylib"));
        if message["reason"] != "compiler-artifact" || target["name"] != library || !is_cdylib {
            continue;
        }
        found.extend(
            message["filenames"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .filter(|name| name.ends_with(".so"))
                .map(PathBuf::from),
        );
    }
    assert_eq!(
        found.len(),
        1,
        "cargo named {found:?} as the cdylib of {package}"
    );
    found.remove(0)
}

// ------------------------------------------------------------- fake daemon

struct ExitFlag(Arc<AtomicBool>);

impl Drop for ExitFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Owned fake-daemon guard: dropping it signals the listener loop to exit via
/// an in-process wake pair (so teardown succeeds even if the socket file was
/// already unlinked), closes the listener descriptor, joins the worker thread,
/// and propagates any mock-responder panic unless the test is already
/// unwinding.
#[must_use = "dropping MockServer immediately stops the fake daemon listener"]
struct MockServer<T> {
    state: T,
    shutdown: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    wake_tx: Option<UnixStream>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl<T> std::ops::Deref for MockServer<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl<T> MockServer<T> {
    fn exit_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.exited)
    }

    fn stop_catching_panic(mut self) -> std::thread::Result<()> {
        self.shutdown.store(true, Ordering::Release);
        drop(self.wake_tx.take());
        match self.handle.take() {
            Some(handle) => handle.join(),
            None => Ok(()),
        }
    }
}

impl<T> Drop for MockServer<T> {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        drop(self.wake_tx.take());
        if let Some(handle) = self.handle.take() {
            if let Err(payload) = handle.join() {
                if !std::thread::panicking() {
                    std::panic::resume_unwind(payload);
                }
            }
        }
    }
}

fn spawn_mock_server<T>(
    sock: &Path,
    state: T,
    mut handle_conn: impl FnMut(UnixStream) + Send + 'static,
) -> MockServer<T> {
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_shutdown = Arc::clone(&shutdown);
    let exited = Arc::new(AtomicBool::new(false));
    let thread_exited = Arc::clone(&exited);
    let (wake_tx, wake_rx) = UnixStream::pair().unwrap();
    let handle = std::thread::spawn(move || {
        let _exit_flag = ExitFlag(thread_exited);
        while !thread_shutdown.load(Ordering::Acquire) {
            let mut fds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_rx.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `fds` points to 2 initialized `pollfd` structs backed by
            // descriptors owned for the duration of this loop.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if thread_shutdown.load(Ordering::Acquire) || fds[1].revents != 0 {
                break;
            }
            if (fds[0].revents & libc::POLLIN) != 0 {
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            handle_conn(stream);
                            if thread_shutdown.load(Ordering::Acquire) {
                                return;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    }
                }
            }
        }
    });
    MockServer {
        state,
        shutdown,
        exited,
        wake_tx: Some(wake_tx),
        handle: Some(handle),
    }
}

/// Serve canned responses on `sock` with the daemon's line-JSON protocol (one
/// request per connection), logging every parsed request BEFORE invoking the
/// responder so tests observe the request even if the responder panics, and
/// joining the server thread on drop so panics are never silently lost.
fn serve(
    sock: &Path,
    respond: impl Fn(&Request) -> Response + Send + 'static,
) -> MockServer<Arc<Mutex<Vec<Request>>>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let thread_log = log.clone();
    spawn_mock_server(sock, log, move |stream| {
        let mut line = String::new();
        if BufReader::new(&stream).read_line(&mut line).is_err() {
            return;
        }
        let Ok(req) = serde_json::from_str::<Request>(&line) else {
            return;
        };
        thread_log.lock().unwrap().push(req.clone());
        let mut reply = serde_json::to_string(&respond(&req)).unwrap();
        reply.push('\n');
        let _ = (&stream).write_all(reply.as_bytes());
    })
}

/// A daemon that answers every request with a non-JSON line.
fn serve_garbage(sock: &Path) -> MockServer<()> {
    spawn_mock_server(sock, (), |stream| {
        let mut line = String::new();
        let _ = BufReader::new(&stream).read_line(&mut line);
        let _ = (&stream).write_all(b"segfault in sector 7G\n");
    })
}

/// A daemon that reads each request line whole and then closes the
/// connection without a reply, as one that stops mid-request does. Counts
/// the connections it accepted.
fn serve_then_close(sock: &Path) -> MockServer<Arc<AtomicUsize>> {
    let connections = Arc::new(AtomicUsize::new(0));
    let thread_connections = connections.clone();
    spawn_mock_server(sock, connections, move |stream| {
        thread_connections.fetch_add(1, Ordering::SeqCst);
        let mut line = String::new();
        let _ = BufReader::new(&stream).read_line(&mut line);
        drop(stream);
    })
}

/// A daemon that waits until a request has arrived and then closes the
/// connection with most of it unread, so the module sees a reset rather than
/// an orderly close. It reads one byte to know the request is queued. Counts
/// the connections it accepted.
fn serve_then_reset(sock: &Path) -> MockServer<Arc<AtomicUsize>> {
    let connections = Arc::new(AtomicUsize::new(0));
    let thread_connections = connections.clone();
    spawn_mock_server(sock, connections, move |mut stream| {
        thread_connections.fetch_add(1, Ordering::SeqCst);
        let mut first = [0u8; 1];
        let _ = stream.read(&mut first);
        drop(stream);
    })
}

/// Starts a daemon on the socket that fails every connection, returning its
/// owned server guard and connection counter.
type FailingDaemon = fn(&Path) -> MockServer<Arc<AtomicUsize>>;

/// The two ways a daemon fails a request, each with the verb a failed
/// assertion names it by.
const FAILING_DAEMONS: [(&str, FailingDaemon); 2] =
    [("closes", serve_then_close), ("resets", serve_then_reset)];

fn grant() -> Response {
    Response::AuthResult {
        granted: true,
        score: 0.93,
        live: true,
        reason: "match".into(),
        declined_by_gesture: false,
        refused_by_policy: false,
        situation: String::new(),
        cause: None,
        tier: None,
    }
}

fn unsealed(pw: &str) -> Response {
    Response::PasswordUnsealed {
        kind: irlume_common::KeyringSecretKind::LoginPassword,
        secret: irlume_common::SecretBytes::new(pw.as_bytes().to_vec()),
        uid: None,
    }
}

// ------------------------------------------------------------------ tests
//
// All #[ignore] strings are identical: needs pam_wrapper + pamtester
// (attribute literals cannot reference a const).

/// A lane that sets [`REQUIRE_TOOLS_VAR`] must fail when a PAM tool is
/// missing instead of passing having run no PAM stack, and a run without it
/// must still skip. This reruns a grant test in a child test process once
/// per tool, whatever the host has installed: first with `PAM_WRAPPER_SO`
/// naming a file that does not exist, then with empty stand-ins for the
/// wrapper and `pam_set_items.so` and a `PATH` that holds no pamtester. With
/// the variable set to `1` the child must fail, naming the tool and the
/// variable; unset or `0`, it must pass. It needs no PAM tools itself, so it
/// is not ignored.
#[test]
fn pamwrap_missing_tools_fail_when_required_and_skip_otherwise() {
    const CHILD: &str = "pamwrap_granting_daemon_face_path";
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    // Never created: no pamtester can be found on it, and there is nothing
    // to clean up.
    let no_tools = tmp.join("pamwrap-no-tools-path");
    let no_wrapper = no_tools.join("libpam_wrapper.so");
    // The child only checks that these exist, then stops at the missing
    // pamtester before anything would load them.
    let stand_in = tmp.join("pamwrap-stand-in");
    let stand_in_wrapper = stand_in.join("libpam_wrapper.so");
    std::fs::create_dir_all(stand_in.join("pam_wrapper")).unwrap();
    std::fs::write(&stand_in_wrapper, b"").unwrap();
    std::fs::write(stand_in.join("pam_wrapper/pam_set_items.so"), b"").unwrap();

    let rerun = |wrapper: &Path, require: Option<&str>| {
        let mut cmd = Command::new(std::env::current_exe().expect("test binary path"));
        cmd.args([CHILD, "--exact", "--ignored", "--test-threads=1"])
            .env("PATH", &no_tools)
            .env("PAM_WRAPPER_SO", wrapper);
        match require {
            Some(value) => cmd.env(REQUIRE_TOOLS_VAR, value),
            None => cmd.env_remove(REQUIRE_TOOLS_VAR),
        };
        let out = cmd.output().expect("rerun the test");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    };

    let required =
        format!("{REQUIRE_TOOLS_VAR} is set, so a missing tool fails instead of skipping");
    for (wrapper, tool) in [
        (no_wrapper.as_path(), "libpam_wrapper.so not found"),
        (stand_in_wrapper.as_path(), "pamtester not on PATH"),
    ] {
        let (ok, out) = rerun(wrapper, Some("1"));
        assert!(
            !ok && out.contains(&format!("test {CHILD} ... FAILED"))
                && out.contains(tool)
                && out.contains(&required),
            "with {REQUIRE_TOOLS_VAR}=1 and {tool}, the test must fail:\n{out}"
        );
        for require in [None, Some("0")] {
            let (ok, out) = rerun(wrapper, require);
            // The test's own line as well as the exit status: libtest exits 0
            // when a filter matches nothing.
            assert!(
                ok && out.contains(&format!("test {CHILD} ... ok")),
                "with {REQUIRE_TOOLS_VAR}={require:?} and {tool}, the test must skip:\n{out}"
            );
        }
    }
}

/// The CI steps that run these tests set [`REQUIRE_TOOLS_VAR`]. Without it a
/// runner that lost pamtester or pam_wrapper skips each test and the lane
/// still passes, so dropping the line would go unnoticed.
#[test]
fn pamwrap_ci_lanes_require_the_tools() {
    let env_line = format!("{REQUIRE_TOOLS_VAR}: \"1\"");
    for (name, workflow) in [
        ("ci.yml", include_str!("../../../.github/workflows/ci.yml")),
        (
            "hardware-suite.yml",
            include_str!("../../../.github/workflows/hardware-suite.yml"),
        ),
    ] {
        // A step runs from its `- name:` or `- uses:` line to the next one.
        let mut steps: Vec<Vec<&str>> = Vec::new();
        for line in workflow.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("- name:") || trimmed.starts_with("- uses:") {
                steps.push(Vec::new());
            }
            if let Some(step) = steps.last_mut() {
                step.push(line.trim());
            }
        }
        let pam_steps: Vec<_> = steps
            .iter()
            .filter(|step| {
                step.iter()
                    .any(|l| l.contains("-p irlume-pam ") && l.contains("--include-ignored"))
            })
            .collect();
        assert!(
            !pam_steps.is_empty(),
            "{name}: no step runs `-p irlume-pam ... --include-ignored`"
        );
        for step in pam_steps {
            assert!(
                step.contains(&env_line.as_str()),
                "{name}: the step {:?} runs the pamwrap tests without `{env_line}` in its env",
                step[0]
            );
        }
    }
}

/// Fail-closed floor: with irlumed unreachable (no socket at all) the module
/// returns IGNORE, and a stack containing only it can grant nobody. The second
/// half proves the failure really was the dead daemon: the identical stack
/// with a granting daemon succeeds.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_dead_daemon_is_pam_ignore_fail_closed() {
    let Some(h) = Harness::try_new("dead") else {
        return;
    };
    h.write_service("irlume-dead", &[h.auth_line("required", "")]);

    // No listener bound: connect fails, module IGNOREs, nothing granted.
    let (ok, out) = h.run("irlume-dead", &["authenticate"], "", None);
    assert!(!ok, "dead daemon must not authenticate anyone: {out}");

    // Control: same stack, live granting daemon.
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    let (ok, out) = h.run("irlume-dead", &["authenticate"], "", None);
    assert!(ok, "granting daemon must authenticate: {out}");
    assert_eq!(log.lock().unwrap().len(), 1, "exactly one capture");
}

/// The default verify path (sudo / in-session unlock): no typed password, so
/// the module sends one `Authenticate` carrying the user and the PAM service
/// name, and a grant becomes PAM success.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_granting_daemon_face_path() {
    let Some(h) = Harness::try_new("verify") else {
        return;
    };
    h.write_service("irlume-face", &[h.auth_line("required", "")]);
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });

    let (ok, out) = h.run("irlume-face", &["authenticate"], "", None);
    assert!(ok, "live match must grant: {out}");

    let reqs = log.lock().unwrap();
    assert_eq!(reqs.len(), 1, "one capture, no retries: {reqs:?}");
    match &reqs[0] {
        Request::Authenticate { user, service, .. } => {
            assert_eq!(user, "tester");
            assert_eq!(
                service.as_deref(),
                Some("irlume-face"),
                "the PAM service name must reach the daemon for tier gating"
            );
        }
        other => panic!("expected Authenticate, daemon saw {other:?}"),
    }
}

/// Every runner that loads the module must drop what [`remove_remote_env`]
/// drops, or a test that expects a daemon request fails when run from an
/// ssh shell. This reruns tests from both runners, pamtester and the COSMIC
/// conversation driver, in a child test process that inherits both markers
/// and a remote `PAM_RHOST`. The last two tests each run a stack with a
/// pam_set_items.so line, which copies `PAM_RHOST` into the PAM item.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_runners_remove_inherited_remote_variables() {
    if Harness::try_new("remote-env").is_none() {
        return;
    }
    let tests = [
        "pamwrap_granting_daemon_face_path",
        "pamwrap_keyring_mode_reports_whether_a_password_is_present",
        "cosmic::cosmic_cached_empty_token_requires_a_fresh_nonempty_choice",
    ];
    let out = Command::new(std::env::current_exe().expect("test binary path"))
        .args(tests)
        .args(["--exact", "--ignored", "--test-threads=1"])
        .envs(REMOTE_ENV_MARKERS)
        .env("PAM_RHOST", "192.0.2.7")
        .output()
        .expect("rerun the tests");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Each test's own result line as well as the exit status: libtest exits 0
    // when a filter matches nothing, so a renamed test would pass here unseen.
    let each_passed = tests
        .iter()
        .all(|name| stdout.contains(&format!("test {name} ... ok")));
    assert!(
        out.status.success() && each_passed,
        "the tests must pass with the remote variables inherited:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `sudo` in an ssh shell sets no PAM_RHOST, so the module finds the remote
/// session from `SSH_CONNECTION` or `SSH_TTY` alone. Each marker on its own
/// must keep every request from the daemon and fail a stack that only the
/// module can grant, and the typed password must still authenticate, with
/// no face prompt. The control runs without a marker reach the daemon.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_ssh_markers_make_no_request_and_leave_the_password_path() {
    let Some(h) = Harness::try_new("ssh-markers") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service("irlume-face-ssh", &[h.auth_line("required", "")]);
    let checker = h.token_checker("ssh-markers", FIXED_TEST_TOKEN);
    h.write_service(
        "sudo",
        &[
            h.auth_line("sufficient", ""),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );
    let password = format!("{FIXED_TEST_TOKEN}\n");

    for marker in REMOTE_ENV_MARKERS {
        let name = marker.0;
        let (ok, out) = h.run_with_env("irlume-face-ssh", &["authenticate"], "", None, &[marker]);
        assert!(!ok, "{name} must stand the module down: {out}");
        let (ok, out) = h.run_with_env("sudo", &["authenticate"], &password, None, &[marker]);
        assert!(
            ok,
            "with {name} set the typed password must authenticate: {out}"
        );
        assert!(
            !out.contains(FACE_INTENT_INFO),
            "with {name} set the module must not offer face: {out}"
        );
        let reqs = log.lock().unwrap();
        assert!(
            reqs.is_empty(),
            "{name} must keep every request from the daemon: {reqs:?}"
        );
    }

    // Control: the same stacks without a marker reach the daemon.
    let (ok, out) = h.run("irlume-face-ssh", &["authenticate"], "", None);
    assert!(
        ok,
        "without a marker the granting daemon must authenticate: {out}"
    );
    let (ok, out) = h.run("sudo", &["authenticate"], "yes\n", None);
    assert!(
        ok,
        "without a marker a confirmed face path must grant: {out}"
    );
    assert_eq!(out.matches(FACE_INTENT_INFO).count(), 1, "{out}");
    assert!(matches!(
        log.lock().unwrap().as_slice(),
        [
            Request::Authenticate { .. },
            Request::Health,
            Request::Authenticate { .. }
        ]
    ));
}

/// `PAM_RHOST` decides local or remote on its own, set by a pam_set_items.so
/// line as a network service sets it. Empty, `localhost` (any case) and the
/// two loopback literals are local, surrounding blanks trimmed; anything else
/// is remote and keeps every request from the daemon. `::ffff:127.0.0.1` and
/// `127.0.0.2` are loopback too, and are pinned as remote: the list is exact,
/// and failing closed there only costs the password prompt.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_rhost_decides_local_or_remote() {
    let Some(h) = Harness::try_new("rhost-table") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-face-rhost",
        &[
            format!("auth [default=ignore] {}", h.set_items.display()),
            h.auth_line("required", ""),
        ],
    );
    let local = [
        "",
        "localhost",
        "LOCALHOST",
        "localhost.localdomain",
        "127.0.0.1",
        "::1",
        " 127.0.0.1 ",
    ];
    let remote = ["192.0.2.7", "host.example", "::ffff:127.0.0.1", "127.0.0.2"];
    for rhost in local.iter().chain(remote.iter()) {
        let is_local = local.contains(rhost);
        let before = log.lock().unwrap().len();
        let (ok, out) = h.run_with_env(
            "irlume-face-rhost",
            &["authenticate"],
            "",
            None,
            &[("PAM_RHOST", rhost)],
        );
        let requests = log.lock().unwrap().len() - before;
        assert_eq!(
            (ok, requests),
            if is_local { (true, 1) } else { (false, 0) },
            "PAM_RHOST {rhost:?}: {out}"
        );
    }
}

/// A login screen on an X server at another host (XDMCP) sets no PAM_RHOST;
/// its display, in PAM_XDISPLAY or PAM_TTY, is what says it is remote. A
/// local display, the local socket and a tty device reach the daemon.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_a_remote_x_display_makes_no_request() {
    let Some(h) = Harness::try_new("xdisplay-table") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-face-xdisplay",
        &[
            format!("auth [default=ignore] {}", h.set_items.display()),
            h.auth_line("required", ""),
        ],
    );
    let cases = [
        ("PAM_XDISPLAY", "remote.example:0", false),
        ("PAM_XDISPLAY", "192.0.2.7:1.0", false),
        ("PAM_XDISPLAY", "localhost:10.0", false),
        ("PAM_TTY", "remote.example:0", false),
        ("PAM_XDISPLAY", ":0", true),
        ("PAM_XDISPLAY", "unix:0", true),
        ("PAM_TTY", ":0", true),
        ("PAM_TTY", "/dev/tty1", true),
    ];
    for (item, value, local) in cases {
        let before = log.lock().unwrap().len();
        let (ok, out) = h.run_with_env(
            "irlume-face-xdisplay",
            &["authenticate"],
            "",
            None,
            &[(item, value)],
        );
        let requests = log.lock().unwrap().len() - before;
        assert_eq!(
            (ok, requests),
            if local { (true, 1) } else { (false, 0) },
            "{item}={value:?}: {out}"
        );
    }
}

/// The remote rows of the shared service table (`sshd`, `remote`,
/// `cockpit`) stand the module down by name, whatever PAM_RHOST says: a web
/// console behind a local reverse proxy reports a loopback client.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_remote_class_services_make_no_request() {
    let Some(h) = Harness::try_new("remote-class") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    for service in ["sshd", "remote", "cockpit"] {
        h.write_service(service, &[h.auth_line("required", "")]);
        let (ok, out) = h.run(service, &["authenticate"], "", None);
        assert!(!ok, "{service} must stand the module down: {out}");
        assert!(
            log.lock().unwrap().is_empty(),
            "{service} must keep every request from the daemon"
        );
    }
    // Control: a local name reaches the daemon.
    h.write_service("irlume-face-local", &[h.auth_line("required", "")]);
    let (ok, out) = h.run("irlume-face-local", &["authenticate"], "", None);
    assert!(ok, "{out}");
    assert_eq!(log.lock().unwrap().len(), 1);
}

/// A consent prompt (polkit) never reaches the camera when the agent that
/// asked is in a remote login session, or when its session cannot be
/// resolved: polkit's agent helper carries no PAM_RHOST and no SSH marker, so
/// an administrator in an SSH session answering pkttyagent looks local
/// otherwise. The agent here is this test process, described through the
/// module's `/proc` and logind overrides.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_consent_from_a_remote_or_unknown_session_makes_no_request() {
    let Some(h) = Harness::try_new("consent-origin") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service("polkit-1", &[h.auth_line("required", "")]);
    let scope = "0::/user.slice/user-1000.slice/session-7.scope\n";
    for (why, cgroup, session) in [
        (
            "a remote session",
            scope,
            Some("UID=1000\nREMOTE=1\nTYPE=tty\n"),
        ),
        ("a session logind does not know", scope, None),
        (
            "a session with no REMOTE= line",
            scope,
            Some("UID=1000\nTYPE=tty\n"),
        ),
        (
            "another user's local session",
            scope,
            Some("UID=1001\nREMOTE=0\n"),
        ),
        (
            "no login session at all",
            "0::/system.slice/some.service\n",
            Some("UID=1000\nREMOTE=0\n"),
        ),
        (
            // A scope the user named after a local session, below their own
            // service manager, with no display session to fall back on.
            "a user-made scope named like a session",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/session-7.scope\n",
            Some("UID=1000\nREMOTE=0\n"),
        ),
    ] {
        agent_session(&h.root, cgroup, session);
        let (ok, out) = h.run("polkit-1", &["authenticate"], "yes\n", None);
        assert!(!ok, "{why} must stand the module down: {out}");
        assert!(
            log.lock().unwrap().is_empty(),
            "{why} must keep every request from the daemon"
        );
    }
    // Control: the same prompt from a local session reaches the daemon.
    agent_session(&h.root, scope, Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"));
    let (ok, out) = h.run("polkit-1", &["authenticate"], "yes\n", None);
    assert!(ok, "{out}");
    assert!(matches!(
        log.lock().unwrap().as_slice(),
        [Request::Health, Request::Authenticate { .. }]
    ));
    // A non-consent service does not ask where the agent is.
    agent_session(&h.root, scope, Some("UID=1000\nREMOTE=1\n"));
    h.write_service("sudo", &[h.auth_line("required", "")]);
    let (ok, out) = h.run("sudo", &["authenticate"], "yes\n", None);
    assert!(ok, "{out}");
    assert!(matches!(
        log.lock().unwrap().as_slice(),
        [
            Request::Health,
            Request::Authenticate { .. },
            Request::Health,
            Request::Authenticate { .. }
        ]
    ));
}

/// An elevation command (`sudo`, `su`, `doas`) never reaches the camera when
/// the process running it is in a remote login session, or in one that
/// cannot be resolved, with no ssh variable and no `PAM_RHOST` set: the
/// module reads that process's own session. A typed `yes` then goes to the
/// password module like any other input, the typed password authenticates,
/// and no face offer is shown. The process is pamtester, described through
/// the module's `/proc` and logind overrides. The controls from a local
/// session, and from a terminal under the user's service manager while the
/// user's display session is local, reach the daemon.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_elevation_from_a_remote_or_unknown_session_makes_no_request() {
    let Some(h) = Harness::try_new("elevation-origin") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    let checker = h.token_checker("elevation-origin", FIXED_TEST_TOKEN);
    let services = ["sudo", "su", "doas"];
    for service in services {
        h.write_service(
            service,
            &[
                h.auth_line("sufficient", ""),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
    }
    let password = format!("{FIXED_TEST_TOKEN}\n");
    let scope = "0::/user.slice/user-1000.slice/session-8.scope\n";
    // A shell in a KDE Plasma terminal tab, which the user's service
    // manager runs, so it belongs to no session.
    let terminal = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole-4929.scope/tab(6712).scope\n";
    let local = "UID=1000\nREMOTE=0\nTYPE=wayland\n";
    let remote = "UID=1000\nREMOTE=1\nTYPE=tty\n";
    let display = "NAME=tester\nSTATE=active\nDISPLAY=8\n";
    for (why, cgroup, session, user) in [
        ("a remote session", scope, Some(remote), None),
        ("a session logind does not know", scope, None, None),
        (
            "a session with no REMOTE= line",
            scope,
            Some("UID=1000\nTYPE=tty\n"),
            None,
        ),
        (
            "another user's local session",
            scope,
            Some("UID=1001\nREMOTE=0\n"),
            None,
        ),
        (
            "no login session at all",
            "0::/system.slice/cron.service\n",
            Some(local),
            Some(display),
        ),
        (
            "a terminal whose user has a remote display session",
            terminal,
            Some(remote),
            Some(display),
        ),
        (
            "a terminal whose user has no display session",
            terminal,
            Some(local),
            None,
        ),
    ] {
        caller_session(&h.root, cgroup, session);
        logind_user(&h.root, user);
        for service in services {
            let (ok, out) = h.run(service, &["authenticate"], "yes\n", None);
            assert!(!ok, "{service} from {why}: yes must not grant: {out}");
            let (ok, out) = h.run(service, &["authenticate"], &password, None);
            assert!(
                ok,
                "{service} from {why}: the typed password must authenticate: {out}"
            );
            assert!(
                !out.contains(FACE_INTENT_INFO),
                "{service} from {why}: the module must not offer face: {out}"
            );
        }
        let reqs = log.lock().unwrap();
        assert!(
            reqs.is_empty(),
            "{why} must keep every request from the daemon: {reqs:?}"
        );
    }

    // Controls: a local session, and a terminal under the user's service
    // manager whose display session is local, reach the daemon.
    for (why, cgroup, user) in [
        ("a local session", scope, None),
        (
            "a terminal with a local display session",
            terminal,
            Some(display),
        ),
    ] {
        caller_session(&h.root, cgroup, Some(local));
        logind_user(&h.root, user);
        for service in services {
            let before = log.lock().unwrap().len();
            let (ok, out) = h.run(service, &["authenticate"], "yes\n", None);
            assert!(
                ok,
                "{service} from {why}: a confirmed face path must grant: {out}"
            );
            assert_eq!(out.matches(FACE_INTENT_INFO).count(), 1, "{out}");
            assert_eq!(
                log.lock().unwrap().len(),
                before + 2,
                "{service} from {why}: one status and one face request"
            );
            assert!(matches!(
                &log.lock().unwrap()[before..],
                [Request::Health, Request::Authenticate { .. }]
            ));
        }
    }
}

/// A screen locker (`kde`, `swaylock`, `hyprlock`) running inside a remote
/// graphical session (`REMOTE=1`, such as xrdp / TigerVNC / WayVNC / headless
/// RDP where `PAM_RHOST` is unset, `SSH_*` is absent, and `PAM_XDISPLAY` is
/// local-shaped like `:10`) or an unresolvable session must NOT contact the
/// daemon, while local lockers in either `session-<id>.scope` or
/// `user@<uid>.service` keep authenticating normally.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_screen_unlock_from_a_remote_or_unknown_session_makes_no_request() {
    let Some(h) = Harness::try_new("screen-unlock-origin") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    let checker = h.token_checker("screen-unlock-origin", FIXED_TEST_TOKEN);
    let services = ["kde", "swaylock", "hyprlock"];
    for service in services {
        h.write_service(
            service,
            &[
                format!("auth required {}", h.set_items.display()),
                h.auth_line("sufficient", ""),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
    }
    let password = format!("{FIXED_TEST_TOKEN}\n");
    let scope = "0::/user.slice/user-1000.slice/session-8.scope\n";
    let user_mgr =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/kscreenlocker.scope\n";
    let local = "UID=1000\nREMOTE=0\nTYPE=wayland\n";
    let remote = "UID=1000\nREMOTE=1\nTYPE=x11\n";
    let display = "NAME=tester\nSTATE=active\nDISPLAY=8\n";

    for (why, cgroup, session, user) in [
        (
            "a remote graphical session (xrdp/VNC)",
            scope,
            Some(remote),
            None,
        ),
        ("a session logind does not know", scope, None, None),
        (
            "a locker under user manager with a remote display session",
            user_mgr,
            Some(remote),
            Some(display),
        ),
        (
            "no login session at all",
            "0::/system.slice/headless.service\n",
            Some(local),
            Some(display),
        ),
    ] {
        caller_session(&h.root, cgroup, session);
        logind_user(&h.root, user);
        for service in services {
            let (ok, out) = h.run_with_env(
                service,
                &["authenticate"],
                &password,
                None,
                &[("PAM_XDISPLAY", ":10")],
            );
            assert!(
                ok,
                "{service} from {why}: password fallback must still authenticate: {out}"
            );
        }
        let reqs = log.lock().unwrap();
        assert!(
            reqs.is_empty(),
            "{why} must keep screen-unlock requests from the daemon: {reqs:?}"
        );
    }

    // Controls: local session-<id>.scope and local user@<uid>.service lockers
    // reach the daemon and grant normally.
    for (why, cgroup, user) in [
        ("a local session", scope, None),
        ("a local user-manager locker", user_mgr, Some(display)),
    ] {
        caller_session(&h.root, cgroup, Some(local));
        logind_user(&h.root, user);
        for service in services {
            let before = log.lock().unwrap().len();
            let (ok, out) = h.run(service, &["authenticate"], "", None);
            assert!(ok, "{service} from {why}: local locker must grant: {out}");
            assert!(matches!(
                &log.lock().unwrap()[before..],
                [Request::Authenticate { .. }]
            ));
        }
    }
}

const FACE_INTENT_INFO: &str = "Type yes to use face authentication";

const FIXED_TEST_TOKEN: &str = "fixed-test-token";
const WRONG_TEST_TOKEN: &str = "wrong-fixed-token";

/// RGB-only elevation must leave the first input to the password provider,
/// including a password that happens to be the face-intent word.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_rgb_only_privileged_prompt_leaves_password_untouched() {
    let Some(h) = Harness::try_new("rgb-only-privileged") else {
        return;
    };
    let log = serve(&h.socket, |req| {
        match req {
        Request::Health => serde_json::from_str(
            r#"{"Health":{"tier":"convenience","rgb_dev":null,"ir_dev":null,"mesh":false,"adapter":false}}"#,
        )
        .unwrap(),
        Request::FaceSensorStatus { user: None } => Response::FaceSensorStatus {
            policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
            ir_readiness: None,
            ir_target_issue: None,
            ir_readiness_detail: None,
            ir_scope: None,
            ir_scope_index: None,
        },
        _ => Response::Error("RGB-only convenience: face limited to screen unlock".into()),
    }
    });
    for consent in ["1", "0"] {
        h.write_settings(Some(&format!("privileged_face_consent={consent}\n")));
        for service in ["sudo", "polkit-1"] {
            for password in [FIXED_TEST_TOKEN, "yes"] {
                let checker = h.token_checker("rgb-only", password);
                h.write_service(
                    service,
                    &[
                        h.auth_line("sufficient", ""),
                        format!(
                            "auth required pam_exec.so expose_authtok {}",
                            checker.display()
                        ),
                    ],
                );
                let (ok, out) = h.run(service, &["authenticate"], &format!("{password}\n"), None);
                assert!(
                    !out.contains(FACE_INTENT_INFO),
                    "impossible face invitation: {out}"
                );
                assert!(
                    ok,
                    "one password input must work: {service}, consent={consent}: {out}"
                );
            }
        }
    }
    let requests = log.lock().unwrap();
    assert_eq!(requests.len(), 16, "two status reads per transaction");
    for pair in requests.chunks_exact(2) {
        assert!(matches!(
            pair,
            [Request::Health, Request::FaceSensorStatus { user: None }]
        ));
    }
}

/// IR-only policy is distinct from the published hardware tier. Unknown
/// health replies retain the old consent path; a known RGB-only tier without
/// an explicit IR-only policy leaves the password provider in charge.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_privileged_tier_observation_preserves_policy_and_older_daemons() {
    use irlume_common::config::{
        FaceSensorPolicy as Policy, FaceSensorPolicyObservation as Observed,
    };
    // `split_trust` is the daemon's latched experimental split opt-in
    // (ADR-0032, amendment 2026-10-13): on a split-only host the standing
    // tier is convenience, yet account routing can still pick the split pair,
    // so only an absent or false report keeps the RGB-only suppression.
    for (tier, policy, split_trust, offered) in [
        ("secure", Some(Observed::DefaultDual), None, true),
        (
            "convenience",
            Some(Observed::Explicit(Policy::IrOnlyExperimental)),
            None,
            true,
        ),
        (
            "convenience",
            Some(Observed::Explicit(Policy::Dual)),
            None,
            false,
        ),
        ("convenience", Some(Observed::Invalid), None, false),
        ("convenience", Some(Observed::Unreadable), None, false),
        ("convenience", None, None, false),
        ("convenience", Some(Observed::DefaultDual), Some(true), true),
        ("convenience", None, Some(true), true),
        (
            "convenience",
            Some(Observed::DefaultDual),
            Some(false),
            false,
        ),
        ("older-no-health", None, None, true),
        ("future-tier", None, None, true),
    ] {
        let Some(h) = Harness::try_new("privileged-tier-compat") else {
            return;
        };
        let log = serve(&h.socket, move |request| match request {
            Request::Health if tier == "older-no-health" => Response::Error("bad request".into()),
            Request::Health => Response::Health {
                tier: tier.into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: false,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: String::new(),
                apparmor: None,
                split_trust,
                model_cache: None,
                capture_blocked: None,
                debug_logging_active: None,
            },
            Request::FaceSensorStatus { user: None } => match policy {
                Some(policy) => Response::FaceSensorStatus {
                    policy,
                    ir_readiness: None,
                    ir_target_issue: None,
                    ir_readiness_detail: None,
                    ir_scope: None,
                    ir_scope_index: None,
                },
                None => Response::Error("bad request".into()),
            },
            Request::Authenticate { .. } => grant(),
            _ => Response::Error("unexpected request".into()),
        });
        for consent in ["1", "0"] {
            h.write_settings(Some(&format!("privileged_face_consent={consent}\n")));
            // No password provider: only the daemon's face grant can succeed.
            h.write_service("sudo", &[h.auth_line("required", "")]);
            let before = log.lock().unwrap().len();
            let (ok, out) = h.run("sudo", &["authenticate"], "yes\n", None);
            assert_eq!(
                ok, offered,
                "{tier}, {policy:?}, {split_trust:?}, consent={consent}: {out}"
            );
            assert_eq!(
                out.contains(FACE_INTENT_INFO),
                offered && consent == "1",
                "{out}"
            );
            let requests = log.lock().unwrap();
            let requests = &requests[before..];
            assert!(matches!(requests[0], Request::Health));
            // Reported split trust settles the tier question without the
            // sensor-policy query.
            let face_index = if tier == "convenience" && split_trust != Some(true) {
                assert!(matches!(
                    requests[1],
                    Request::FaceSensorStatus { user: None }
                ));
                2
            } else {
                1
            };
            assert_eq!(requests.len(), face_index + usize::from(offered));
            if offered {
                let expected = if consent == "1" {
                    IntentAttestation::PamConversation
                } else {
                    IntentAttestation::PolicyWaived
                };
                assert!(matches!(&requests[face_index], Request::Authenticate {
                    user, service: Some(service), intent_confirmation: Some(intent), ..
                } if user == "tester" && service == "sudo" && *intent == expected));
            }
        }
        // RGB-only screen unlock must still reach authentication, without a
        // privileged status query or intent prompt.
        let before = log.lock().unwrap().len();
        h.write_service("kde", &[h.auth_line("required", "")]);
        let (ok, out) = h.run("kde", &["authenticate"], "", None);
        assert!(ok && !out.contains(FACE_INTENT_INFO), "{out}");
        assert!(matches!(
            &log.lock().unwrap()[before..],
            [Request::Authenticate {
                intent_confirmation: None,
                ..
            }]
        ));
    }
}

/// Every privileged spelling comes from the shared service table. A hidden
/// `yes` authorizes exactly one request, and that request carries the typed
/// assertion rather than relying on its service string alone.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_privileged_yes_prompts_once_and_attests_every_service() {
    let Some(h) = Harness::try_new("intent-yes") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => grant(),
        _ => Response::Error("unexpected request".into()),
    });
    let services = [
        "sudo",
        "sudo-i",
        "su",
        "su-l",
        "runuser",
        "runuser-l",
        "doas",
        "polkit-1",
        "polkit",
    ];

    for service in services {
        h.write_service(service, &[h.auth_line("required", "")]);
        let (ok, out) = h.run(service, &["authenticate"], "yes\n", None);
        assert!(ok, "{service} confirmed face path must grant: {out}");
        assert_eq!(
            out.matches(FACE_INTENT_INFO).count(),
            1,
            "{service} must show exactly one hidden confirmation: {out}"
        );
    }

    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        services.len() * 2,
        "status then face per service"
    );
    for (pair, expected_service) in reqs.chunks_exact(2).zip(services) {
        assert!(matches!(pair[0], Request::Health));
        match &pair[1] {
            Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                brightness_boost_opt_in: false,
                structured_errors: true,
                user,
                service,
                intent_confirmation,
            } => {
                assert_eq!(user, "tester");
                assert_eq!(service.as_deref(), Some(expected_service));
                assert_eq!(
                    *intent_confirmation,
                    Some(IntentAttestation::PamConversation)
                );
            }
            other => panic!("expected Authenticate, daemon saw {other:?}"),
        }
    }
}

/// Any response other than bounded ASCII `yes`, including EOF/conversation
/// failure, chooses the ordinary fallback after the camera-free tier query.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_privileged_fallback_responses_send_no_request() {
    let Some(h) = Harness::try_new("intent-fallback") else {
        return;
    };
    let log = serve(&h.socket, |_| grant());
    h.write_service(
        "sudo",
        &[
            h.auth_line("sufficient", ""),
            "auth required pam_permit.so".into(),
        ],
    );

    for input in ["\n", "no\n", "junk\n", ""] {
        let (ok, out) = h.run("sudo", &["authenticate"], input, None);
        assert!(
            ok,
            "fallback must reach the password-module stand-in: {out}"
        );
        assert!(out.contains(FACE_INTENT_INFO), "prompt missing: {out}");
    }
    assert!(
        matches!(
            log.lock().unwrap().as_slice(),
            [
                Request::Health,
                Request::Health,
                Request::Health,
                Request::Health
            ]
        ),
        "fallback responses must not start a face request"
    );
}

/// Privileged PAM stacks must never turn one response into a retry loop or a
/// credential-release request, even when an administrator miswires arguments.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_privileged_wait_and_unseal_send_no_request() {
    let Some(h) = Harness::try_new("intent-miswired") else {
        return;
    };
    let log = serve(&h.socket, |request| match request {
        Request::Authenticate { .. } => grant(),
        Request::UnsealPassword { .. } => unsealed("hunter2"),
        _ => Response::Error("unexpected request".into()),
    });

    for (args, input) in [("wait", "yes\n"), ("unseal", "\n")] {
        h.write_service(
            "sudo",
            &[
                h.auth_line("sufficient", args),
                "auth required pam_permit.so".into(),
            ],
        );
        let (ok, out) = h.run("sudo", &["authenticate"], input, None);
        assert!(ok, "{args} must fall through without face auth: {out}");
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "miswired privileged modes must not reach the daemon"
    );
}

/// A non-yes value is the ordinary PAM token. A one-line input can therefore
/// satisfy a required downstream module without another conversation.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_password_input_is_reused_once() {
    let Some(h) = Harness::try_new("intent-authtok") else {
        return;
    };
    let log = serve(&h.socket, |_| Response::Error("must not be called".into()));
    let checker = h.token_checker("one-entry", FIXED_TEST_TOKEN);
    h.write_service(
        "sudo",
        &[
            h.auth_line("sufficient", ""),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );

    let (ok, out) = h.run(
        "sudo",
        &["authenticate"],
        &format!("{FIXED_TEST_TOKEN}\n"),
        None,
    );
    assert!(ok, "one input must reach the password verifier: {out}");
    assert_eq!(out.matches(FACE_INTENT_INFO).count(), 1, "{out}");
    assert!(
        !out.contains(FIXED_TEST_TOKEN),
        "echo-off input must not be displayed: {out}"
    );
    assert!(
        matches!(log.lock().unwrap().as_slice(), [Request::Health]),
        "password input permits only the camera-free tier query"
    );
}

/// Empty Enter is not a password and never starts face auth. Clearing it lets
/// the downstream provider own the one fresh password prompt.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_empty_input_clears_before_password_fallback() {
    let Some(h) = Harness::try_new("intent-empty") else {
        return;
    };
    let log = serve(&h.socket, |_| Response::Error("must not be called".into()));
    let checker = h.token_checker("empty", FIXED_TEST_TOKEN);
    h.write_service(
        "sudo",
        &[
            h.auth_line("sufficient", ""),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );

    let (ok, out) = h.run(
        "sudo",
        &["authenticate"],
        &format!("\n{FIXED_TEST_TOKEN}\n"),
        None,
    );
    assert!(ok, "empty input must reach a fresh password prompt: {out}");
    assert_eq!(out.matches(FACE_INTENT_INFO).count(), 1, "{out}");
    assert!(!out.contains(FIXED_TEST_TOKEN), "secret displayed: {out}");
    assert!(
        matches!(log.lock().unwrap().as_slice(), [Request::Health]),
        "empty input permits only the camera-free tier query"
    );
}

/// A failed face attempt cannot leave the reserved word cached as a Unix
/// password. The downstream provider must ask for and receive a fresh token.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_face_denial_clears_yes_before_password_fallback() {
    for situation in ["", "timed out", "unavailable"] {
        let Some(h) = Harness::try_new("intent-face-denial") else {
            return;
        };
        let log = serve(&h.socket, move |_| Response::AuthResult {
            granted: false,
            score: 0.0,
            live: false,
            reason: "no match".into(),
            declined_by_gesture: false,
            refused_by_policy: false,
            situation: situation.into(),
            cause: None,
            tier: None,
        });
        let checker = h.token_checker("face-denial", FIXED_TEST_TOKEN);
        h.write_service(
            "sudo",
            &[
                h.auth_line("sufficient", ""),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );

        let (ok, out) = h.run(
            "sudo",
            &["authenticate"],
            &format!("yes\n{FIXED_TEST_TOKEN}\n"),
            None,
        );
        assert!(
            ok,
            "face denial must preserve fresh password fallback: {out}"
        );
        assert_eq!(out.matches(FACE_INTENT_INFO).count(), 1, "{out}");
        assert!(!out.contains(FIXED_TEST_TOKEN), "secret displayed: {out}");
        assert_eq!(
            out.matches("authentication timed out; use your password")
                .count(),
            usize::from(situation == "timed out"),
            "{out}"
        );
        assert_eq!(
            out.matches("face authentication unavailable; use your password")
                .count(),
            usize::from(situation == "unavailable"),
            "{out}"
        );
        let requests = log.lock().unwrap();
        assert_eq!(
            requests.len(),
            2,
            "status then one face request: {requests:?}"
        );
        assert!(matches!(requests[0], Request::Health));
        assert!(matches!(
            &requests[1],
            Request::Authenticate {
                intent_confirmation: Some(IntentAttestation::PamConversation),
                ..
            }
        ));
    }
}

/// A password supplied by an earlier PAM module is not fresh face intent. It
/// skips the info message and camera and reaches the downstream verifier.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_cached_password_skips_face_offer() {
    let Some(h) = Harness::try_new("intent-cached") else {
        return;
    };
    let log = serve(&h.socket, |_| Response::Error("must not be called".into()));
    let checker = h.token_checker("cached", FIXED_TEST_TOKEN);
    h.write_service(
        "sudo",
        &[
            format!(
                "auth [success=ignore default=bad] {}",
                h.set_items.display()
            ),
            h.auth_line("sufficient", ""),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );

    let (ok, out) = h.run("sudo", &["authenticate"], "", Some(FIXED_TEST_TOKEN));
    assert!(ok, "cached password must reach the verifier: {out}");
    assert!(
        !out.contains(FACE_INTENT_INFO),
        "face offer was shown: {out}"
    );
    assert!(!out.contains(FIXED_TEST_TOKEN), "secret displayed: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "cached password must not contact the daemon"
    );
}

/// A wrong password is tested only by the downstream provider. A fresh PAM
/// transaction can then accept the right fixed test token with no camera work.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_wrong_password_is_camera_free_and_fresh_retry_accepts() {
    let Some(h) = Harness::try_new("intent-wrong") else {
        return;
    };
    let log = serve(&h.socket, |_| Response::Error("must not be called".into()));
    let checker = h.token_checker("wrong", FIXED_TEST_TOKEN);
    h.write_service(
        "sudo",
        &[
            h.auth_line("sufficient", ""),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );

    let (wrong_ok, wrong_out) = h.run(
        "sudo",
        &["authenticate"],
        &format!("{WRONG_TEST_TOKEN}\n"),
        None,
    );
    assert!(
        !wrong_ok,
        "wrong token unexpectedly authenticated: {wrong_out}"
    );
    assert!(
        !wrong_out.contains(WRONG_TEST_TOKEN),
        "secret displayed: {wrong_out}"
    );

    let (right_ok, right_out) = h.run(
        "sudo",
        &["authenticate"],
        &format!("{FIXED_TEST_TOKEN}\n"),
        None,
    );
    assert!(
        right_ok,
        "fresh retry must accept one right token: {right_out}"
    );
    assert!(
        !right_out.contains(FIXED_TEST_TOKEN),
        "secret displayed: {right_out}"
    );
    assert!(
        matches!(
            log.lock().unwrap().as_slice(),
            [Request::Health, Request::Health]
        ),
        "password attempts permit only camera-free tier queries"
    );
}

/// Login, lock, credential-release helpers, and remote services keep their
/// existing behavior. None may inherit the privileged confirmation merely
/// because all of them share the same PAM module.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_nonprivileged_modes_never_show_privileged_confirmation() {
    let Some(h) = Harness::try_new("intent-scope") else {
        return;
    };
    let log = serve(&h.socket, |request| match request {
        Request::Authenticate { .. } => grant(),
        Request::UnsealPassword { .. } | Request::UnsealKeyring { .. } => unsealed("hunter2"),
        _ => Response::Error("unexpected request".into()),
    });

    h.write_service("kde", &[h.auth_line("required", "")]);
    let (ok, out) = h.run("kde", &["authenticate"], "", None);
    assert!(ok, "lock verify must keep working: {out}");
    assert!(!out.contains(FACE_INTENT_INFO), "{out}");

    h.write_service("sddm", &[h.auth_line("required", "unseal")]);
    let (ok, out) = h.run("sddm", &["authenticate"], "\n", None);
    assert!(ok, "greeter unseal must keep working: {out}");
    assert!(!out.contains(FACE_INTENT_INFO), "{out}");

    for mode in ["keyring", "reseal"] {
        h.write_service(
            "sddm",
            &[
                h.auth_line("sufficient", mode),
                "auth required pam_permit.so".into(),
            ],
        );
        let (ok, out) = h.run("sddm", &["authenticate"], "", None);
        assert!(ok, "{mode} must keep fallback: {out}");
        assert!(!out.contains(FACE_INTENT_INFO), "{mode}: {out}");
    }

    h.write_service(
        "sshd",
        &[
            h.auth_line("sufficient", ""),
            "auth required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("sshd", &["authenticate"], "", None);
    assert!(ok, "remote face path must fall through: {out}");
    assert!(!out.contains(FACE_INTENT_INFO), "{out}");

    let reqs = log.lock().unwrap();
    assert!(matches!(
        &reqs[0],
        Request::Authenticate {
            service: Some(service),
            intent_confirmation: None,
            ..
        } if service == "kde"
    ));
    assert!(matches!(
        &reqs[1],
        Request::UnsealPassword { service: Some(service), .. } if service == "sddm"
    ));
    assert_eq!(
        reqs.len(),
        2,
        "keyring (session-phase release), reseal and sshd must send nothing: {reqs:?}"
    );
}

/// The login path (`unseal`): submitting an EMPTY password is the face
/// gesture. The module asks the daemon to release the TPM-sealed password,
/// sets it as PAM_AUTHTOK, and returns success.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_unseal_face_login_releases_sealed_password() {
    let Some(h) = Harness::try_new("unseal") else {
        return;
    };
    h.write_service("irlume-login", &[h.auth_line("required", "unseal")]);
    let log = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => unsealed("hunter2"),
        _ => Response::Error("unexpected request".into()),
    });

    // The module actively prompts ("Password: "); an empty line = face chosen.
    let (ok, out) = h.run("irlume-login", &["authenticate"], "\n", None);
    assert!(ok, "unseal grant must authenticate: {out}");

    let reqs = log.lock().unwrap();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    match &reqs[0] {
        Request::UnsealPassword {
            user,
            service,
            structured_errors,
        } => {
            assert_eq!(user, "tester");
            assert_eq!(service.as_deref(), Some("irlume-login"));
            assert!(*structured_errors);
        }
        other => panic!("expected UnsealPassword, daemon saw {other:?}"),
    }
}

/// A head-shake on a polkit dialog ABORTS the PAM stack, so the password module
/// after the abort=die control is never reached (and the agent closes its window).
/// The SAME shake on a NON-polkit service, and a plain no-match on polkit, must
/// instead IGNORE and fall through to the password module: the fallback survives
/// unless the user deliberately declined a POLKIT dialog. `pam_permit` stands in
/// for the distro password module and grants ONLY if the stack reaches it, so
/// `ok == false` means "aborted before the password".
///
/// This is the fail-safe boundary; three mutations die here. Case (1): folding
/// ABORT into IGNORE, or try_verify not returning ABORT, makes it fall through and
/// grant. Case (2): dropping the `is_polkit_consent` guard makes try_verify ABORT
/// for the non-polkit service too. Case (2) wires that service under the SAME
/// abort=die control ON PURPOSE, as a test instrument, so the module's ABORT is
/// observable: under plain `sufficient` an ABORT is `default=ignore`d and IGNORE
/// vs ABORT would be indistinguishable, leaving the guard unpinned. Case (3):
/// matching a non-shake decline makes a plain no-match abort.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_polkit_shake_aborts_only_the_polkit_stack() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let Some(h) = Harness::try_new("polkit-abort") else {
        return;
    };
    // The daemon reports a denial; `declined_by_gesture` is flipped per case to
    // model "deliberate shake" (true) vs "plain no-match" (false).
    let declined = Arc::new(AtomicBool::new(true));
    let d = declined.clone();
    let log = serve(&h.socket, move |_| Response::AuthResult {
        granted: false,
        score: 0.0,
        live: false,
        reason: "denied".into(),
        declined_by_gesture: d.load(Ordering::SeqCst),
        refused_by_policy: false,
        situation: String::new(),
        cause: None,
        tier: None,
    });
    h.write_settings(Some("service_gesture.polkit-1=1\nservice_gesture.sudo=1\n"));

    // pam_irlume under a control line, then pam_permit as the distro
    // password-module stand-in: reached only if pam_irlume did NOT abort. BOTH
    // services here carry the abort=die control (POLKIT_CONTROL), as a test
    // instrument, so the module's ABORT-vs-IGNORE is observable on each; under
    // plain `sufficient` an ABORT is `default=ignore`d and the scoping guard could
    // not be tested. In production only the polkit stanza carries abort=die and
    // sudo keeps plain `sufficient`, but pam_irlume never returns the decline
    // ABORT for sudo (the is_polkit_consent guard), so sudo's real control
    // cannot change this test's outcome.
    const POLKIT_CONTROL: &str = "[success=done new_authtok_reqd=done abort=die default=ignore]";
    let permit_after = |service: &str, control: &str| {
        h.write_service(
            service,
            &[
                h.auth_line(control, ""),
                "auth required pam_permit.so".into(),
            ],
        );
    };

    // (1) polkit + deliberate shake: ABORT under abort=die, so pam_permit is never reached.
    declined.store(true, Ordering::SeqCst);
    permit_after("polkit-1", POLKIT_CONTROL);
    let (ok, out) = h.run("polkit-1", &["authenticate"], "yes\n", None);
    assert!(
        !ok,
        "a polkit shake must abort before the password module: {out}"
    );

    // (2) sudo + shake: NOT a polkit dialog, so try_verify must IGNORE, never ABORT.
    // Under the abort=die instrument, IGNORE -> default=ignore -> pam_permit grants
    // (ok); a dropped is_polkit_consent guard would ABORT -> die -> no grant, failing
    // this assertion. That is the mutation this case exists to kill.
    declined.store(true, Ordering::SeqCst);
    permit_after("sudo", POLKIT_CONTROL);
    let (ok, out) = h.run("sudo", &["authenticate"], "yes\n", None);
    assert!(
        ok,
        "a non-polkit shake must IGNORE (keep the password), not ABORT: {out}"
    );

    // (3) polkit + plain no-match (not a shake): IGNORE, so it falls through to
    // permit even under abort=die (only a PAM_ABORT dies; IGNORE does not).
    declined.store(false, Ordering::SeqCst);
    permit_after("polkit-1", POLKIT_CONTROL);
    let (ok, out) = h.run("polkit-1", &["authenticate"], "yes\n", None);
    assert!(
        ok,
        "a non-shake polkit denial must keep the password fallback: {out}"
    );

    // The daemon really was asked each time (defect #26: absent vs broken), so the
    // aborts and fall-throughs are real verdicts, not "pam_irlume never ran".
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.iter()
            .filter(|r| matches!(r, Request::Authenticate { .. }))
            .count(),
        3,
        "each case must reach the daemon: {reqs:?}"
    );
    assert_eq!(reqs.len(), 6);
    assert!(reqs.chunks_exact(2).all(|pair| matches!(
        pair,
        [
            Request::Health,
            Request::Authenticate {
                intent_confirmation: Some(IntentAttestation::PamConversation),
                ..
            }
        ]
    )));
}

/// THE fail-safe that makes the challenge acceptable when it is on: when the
/// gesture is not performed, the daemon refuses to release the password, and the
/// PAM stack must carry on to the password module rather than fail the
/// transaction.
///
/// Both greeter layouts are exercised, because the failure would be layout-shaped:
/// the Fedora `[success=1 default=ignore]` jump form, where an IGNORE must fall
/// through to the next line and NOT take the jump, and the Debian/Arch
/// `sufficient` include form. `pam_permit` stands in for the distro's password
/// module: it grants only if the stack actually reaches it.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_refused_challenge_falls_through_to_the_password_module() {
    let Some(h) = Harness::try_new("crc-fallback") else {
        return;
    };
    h.write_settings(None);
    let log = serve(&h.socket, |_| {
        Response::Error("face not granted: nod your head to approve".into())
    });

    // Fedora-style jump layout. success=1 would skip the password module; a
    // refused release must instead land on it.
    h.write_service(
        "irlume-crc-jump",
        &[
            h.auth_line("[success=1 default=ignore]", "unseal"),
            "auth required pam_permit.so".into(),
            "auth optional pam_deny.so".into(), // the landing the jump would hit
        ],
    );
    let (ok, out) = h.run("irlume-crc-jump", &["authenticate"], "\n", None);
    assert!(
        ok,
        "a refused release must fall through to the password module: {out}"
    );

    // Debian/Arch-style include layout, same requirement.
    h.write_service(
        "irlume-crc-sufficient",
        &[
            h.auth_line("sufficient", "unseal ondemand kr"),
            "auth required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-crc-sufficient", &["authenticate"], "\n", None);
    assert!(ok, "sufficient layout must also fall through: {out}");

    // Both layouts attempted release exactly once and reached the password.
    let reqs = log.lock().unwrap();
    assert_eq!(reqs.len(), 2, "one request per layout: {reqs:?}");
    assert!(reqs
        .iter()
        .all(|r| matches!(r, Request::UnsealPassword { .. })));
}

/// The documented privacy property: typing a password NEVER starts a scan.
/// Both discovery paths are covered: the active greeter probe (`unseal`
/// prompts, the user types) and the passive peek (an earlier module already
/// set PAM_AUTHTOK, here pam_set_items standing in for the greeter). In both
/// cases the recording daemon must see ZERO requests, and since nothing else
/// in the stack grants, authentication fails.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_typed_password_never_fires_the_camera() {
    let Some(h) = Harness::try_new("typed") else {
        return;
    };
    let log = serve(&h.socket, |_| grant());

    // Active probe: `unseal` asks, the user answers with a real password.
    h.write_service("irlume-typed-login", &[h.auth_line("required", "unseal")]);
    let (ok, out) = h.run("irlume-typed-login", &["authenticate"], "hunter2\n", None);
    assert!(!ok, "module must IGNORE on a typed password: {out}");

    // Passive peek: PAM_AUTHTOK pre-set before our line (verify mode). The
    // control neutralizes pam_set_items' own SUCCESS verdict so the stack
    // outcome is decided solely by our module (IGNORE ⇒ nobody granted).
    h.write_service(
        "sudo",
        &[
            format!(
                "auth [success=ignore default=bad] {}",
                h.set_items.display()
            ),
            h.auth_line("required", ""),
        ],
    );
    let (ok, out) = h.run("sudo", &["authenticate"], "", Some("hunter2"));
    assert!(!ok, "module must IGNORE on a cached password: {out}");

    let reqs = log.lock().unwrap();
    assert!(
        reqs.is_empty(),
        "typing a password must never reach the daemon (no camera): {reqs:?}"
    );
}

/// A daemon that closes the connection after reading the request (as one
/// that restarts mid-request does) must hand the sign-in to the password
/// module at once: one connection, no retry, well under the face budget.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_daemon_closing_mid_request_leaves_the_password_at_once() {
    let Some(h) = Harness::try_new("closed") else {
        return;
    };
    let connections = serve_then_close(&h.socket);
    let checker = h.write_token_checker("closed", FIXED_TEST_TOKEN, true);
    let checked = checker.with_extension("passed");
    h.write_service(
        "irlume-closed",
        &[
            h.auth_line("sufficient", "unseal ondemand"),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );
    let started = Instant::now();
    // An empty Enter selects face; the password follows for the checker.
    let (ok, out) = h
        .run_bounded(
            "irlume-closed",
            &["authenticate"],
            &format!("\n{FIXED_TEST_TOKEN}\n"),
            Duration::from_secs(30),
        )
        .expect("pamtester outlived its deadline");
    let elapsed = started.elapsed();
    assert!(ok, "the password module must decide after a close: {out}");
    // A face line that granted would skip the checker and still succeed.
    assert!(
        checked.try_exists().unwrap(),
        "the password checker was bypassed: {out}"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "a transport error must not fall back to another request: {out}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "a closed connection must leave for the password at once, took {elapsed:?}: {out}"
    );
}

/// The same as a close, for a daemon that drops the connection with the
/// request unread, which the module sees as a reset.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_daemon_resetting_mid_request_leaves_the_password_at_once() {
    let Some(h) = Harness::try_new("reset") else {
        return;
    };
    let connections = serve_then_reset(&h.socket);
    let checker = h.write_token_checker("reset", FIXED_TEST_TOKEN, true);
    let checked = checker.with_extension("passed");
    h.write_service(
        "irlume-reset",
        &[
            h.auth_line("sufficient", "unseal ondemand"),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );
    let started = Instant::now();
    // An empty Enter selects face; the password follows for the checker.
    let (ok, out) = h
        .run_bounded(
            "irlume-reset",
            &["authenticate"],
            &format!("\n{FIXED_TEST_TOKEN}\n"),
            Duration::from_secs(30),
        )
        .expect("pamtester outlived its deadline");
    let elapsed = started.elapsed();
    assert!(ok, "the password module must decide after a reset: {out}");
    // A face line that granted would skip the checker and still succeed.
    assert!(
        checked.try_exists().unwrap(),
        "the password checker was bypassed: {out}"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "a transport error must not fall back to another request: {out}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "a reset connection must leave for the password at once, took {elapsed:?}: {out}"
    );
}

/// A password typed at a greeter whose stack carries the lines irlume
/// writes for it (here the auth lines of a managed `plasmalogin`) reaches no
/// daemon: not the `begin` marker, not the face line, not the `reseal`
/// carrier. The session half (`ResealPassword`, `UnsealKeyring`) is pinned by
/// `pamwrap_reseal_stashes_on_auth_and_reseals_on_session`.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_greeter_recipe_typed_password_reaches_no_daemon() {
    let Some(h) = Harness::try_new("greeter-typed") else {
        return;
    };
    let log = serve(&h.socket, |_| grant());
    let checker = h.write_token_checker("greeter-typed", "hunter2", true);
    let checked = checker.with_extension("passed");
    h.write_service(
        "plasmalogin",
        &[
            h.auth_line("optional", "begin reseal service=plasmalogin"),
            h.auth_line("sufficient", "unseal ondemand kr defer_wallet"),
            // Stands in for `include system-login`.
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
            h.auth_line("optional", "reseal"),
        ],
    );
    let (ok, out) = h
        .run_bounded(
            "plasmalogin",
            &["authenticate"],
            "hunter2\n",
            Duration::from_secs(30),
        )
        .expect("pamtester outlived its deadline");
    assert!(
        ok,
        "the password module must decide a typed password: {out}"
    );
    // A face line that granted would skip the checker and still succeed.
    assert!(
        checked.try_exists().unwrap(),
        "the password checker was bypassed: {out}"
    );
    let reqs = log.lock().unwrap();
    assert!(
        reqs.is_empty(),
        "a typed greeter password must never reach the daemon: {reqs:?}"
    );
}

/// The `facefirst` wiring irlume writes for older or undetected GDM skips
/// the password probe, so the face request reaches the daemon before the
/// password. A daemon that closes or resets that connection must still hand
/// the typed password to the password stack at once.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_daemon_failing_before_a_facefirst_password_leaves_it_at_once() {
    for (failure, serve_failing) in FAILING_DAEMONS {
        // A fresh harness per run gives each daemon its own socket.
        let Some(h) = Harness::try_new(&format!("facefirst-{failure}")) else {
            return;
        };
        let connections = serve_failing(&h.socket);
        let checker = h.write_token_checker(&format!("facefirst-{failure}"), "hunter2", true);
        let checked = checker.with_extension("passed");
        h.write_service(
            "irlume-facefirst",
            &[
                h.auth_line("sufficient", "unseal facefirst"),
                // Stands in for `pam_unix`.
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
        let started = Instant::now();
        let (ok, out) = h
            .run_bounded(
                "irlume-facefirst",
                &["authenticate"],
                "hunter2\n",
                Duration::from_secs(30),
            )
            .expect("pamtester outlived its deadline");
        let elapsed = started.elapsed();
        assert!(
            ok,
            "the password module must decide when the daemon {failure}: {out}"
        );
        // A face line that granted would skip the checker and still succeed.
        assert!(
            checked.try_exists().unwrap(),
            "the password checker was bypassed (daemon {failure}): {out}"
        );
        assert!(
            connections.load(Ordering::SeqCst) >= 1,
            "on `facefirst` the face request reaches the daemon before the password \
             (daemon {failure}): {out}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "a daemon that {failure} must leave the password at once, took {elapsed:?}: {out}"
        );
    }
}

/// P4's second half: a typed-password sign-in sends `ResealPassword` and
/// then `UnsealKeyring` when the session opens. A daemon that closes or
/// resets each of those connections must not hold the session: both session
/// lines return `PAM_IGNORE` at once, each request fails on its own
/// connection with no retry, and `pam_permit.so` opens the session.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_daemon_failing_in_the_session_phase_still_opens_the_session() {
    for (failure, serve_failing) in FAILING_DAEMONS {
        // A fresh harness per run gives each daemon its own socket.
        let Some(h) = Harness::try_new(&format!("session-{failure}")) else {
            return;
        };
        let connections = serve_failing(&h.socket);
        h.write_service(
            "irlume-session-closed",
            &[
                format!("auth required {}", h.set_items.display()),
                h.auth_line("required", "reseal"),
                "auth required pam_permit.so".into(),
                format!("session required {} reseal", h.module.display()),
                "session required pam_permit.so".into(),
            ],
        );
        let command = h.pamtester(
            "irlume-session-closed",
            &["authenticate", "open_session", "close_session"],
            Some("hunter2"),
            &[],
        );
        let started = Instant::now();
        let output = run_bounded(command, b"", Duration::from_secs(30))
            .expect("pamtester outlived its deadline");
        let elapsed = started.elapsed();
        let (ok, out) = combined_output(&output);
        assert!(ok, "the session must open when the daemon {failure}: {out}");
        assert_eq!(
            connections.load(Ordering::SeqCst),
            2,
            "the reseal, then the delivery query, each on its own connection with \
             no retry (daemon {failure}): {out}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "a daemon that {failure} must not hold the session, took {elapsed:?}: {out}"
        );
    }
}

/// EOF fails the active PAM conversation; it is not an explicit empty reply.
/// A failed/cancelled password probe must never start a face or release request.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_failed_password_probe_never_contacts_daemon() {
    for (index, flags) in ["unseal", "unseal ondemand", "unseal ondemand kr"]
        .iter()
        .enumerate()
    {
        let Some(h) = Harness::try_new(&format!("failed-probe-{index}")) else {
            return;
        };
        h.write_service(
            "kde",
            &[
                h.auth_line("sufficient", flags),
                "auth required pam_deny.so".into(),
            ],
        );
        let log = serve(&h.socket, |req| match req {
            Request::UnsealPassword { .. } => Response::UnsealUnavailable {
                reason: "synthetic warm screen unlock".into(),
            },
            Request::Authenticate { .. } => grant(),
            _ => Response::Error("unexpected request".into()),
        });
        // Closed stdin makes pamtester's conversation fail instead of returning
        // the explicit empty token supplied by "\n" in the positive tests.
        let (ok, out) = h.run("kde", &["authenticate"], "", None);
        let reqs = log.lock().unwrap();
        assert!(
            reqs.is_empty(),
            "failed password probe must not contact daemon ({flags}): {reqs:?}; {out}"
        );
        assert!(!ok, "cancelled probe must not grant ({flags}): {out}");
    }
}

/// A daemon that answers with a line that is not JSON: the reply fails to
/// parse, the module IGNOREs, and the stack fails closed.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_malformed_daemon_reply_is_ignore_fail_closed() {
    let Some(h) = Harness::try_new("garbage") else {
        return;
    };
    h.write_service("irlume-garbage", &[h.auth_line("required", "")]);
    let _server = serve_garbage(&h.socket);

    let (ok, out) = h.run("irlume-garbage", &["authenticate"], "", None);
    assert!(!ok, "a garbage reply must never authenticate: {out}");
}

/// `wait` mode (lock screen): a declined attempt is retried after the gap
/// instead of falling through to the password, and the retry's grant wins.
/// The whole exchange must stay far inside the 20s budget (deny + one 400ms
/// gap + grant), proving success exits the loop immediately.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_wait_mode_retries_until_a_match() {
    let Some(h) = Harness::try_new("wait") else {
        return;
    };
    h.write_service("irlume-lock", &[h.auth_line("required", "wait")]);
    // First capture: not the user. Second: match.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_in_daemon = calls.clone();
    let log = serve(&h.socket, move |req| match req {
        Request::Authenticate { .. } => {
            if calls_in_daemon.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Response::AuthResult {
                    granted: false,
                    score: 0.10,
                    live: true,
                    reason: "below threshold".into(),
                    declined_by_gesture: false,
                    refused_by_policy: false,
                    situation: String::new(),
                    cause: None,
                    tier: None,
                }
            } else {
                grant()
            }
        }
        _ => Response::Error("unexpected request".into()),
    });

    let started = std::time::Instant::now();
    let (ok, out) = h.run("irlume-lock", &["authenticate"], "", None);
    assert!(ok, "the retried match must authenticate: {out}");
    assert_eq!(log.lock().unwrap().len(), 2, "deny, one gap, grant");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "a grant must exit the wait loop immediately, not sit out the budget"
    );
}

/// A daemon reply whose unsealed secret contains a NUL byte cannot become a
/// PAM_AUTHTOK (C string); the module must treat it as a decline, and with
/// nothing else in the stack the authentication fails closed.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_nul_poisoned_secret_is_ignore_fail_closed() {
    let Some(h) = Harness::try_new("nul") else {
        return;
    };
    h.write_service("irlume-nul", &[h.auth_line("required", "unseal")]);
    let _server = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            kind: irlume_common::KeyringSecretKind::LoginPassword,
            secret: irlume_common::SecretBytes::new(b"hun\0ter".to_vec()),
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (ok, out) = h.run("irlume-nul", &["authenticate"], "\n", None);
    assert!(!ok, "a NUL-poisoned secret must never authenticate: {out}");
}

/// `ondemand` (GDM/cosmic single-service wiring): when the unseal is refused
/// (convenience tier / un-armed keyring) the module falls back to a plain
/// verify before giving up, so a warm screen unlock still works.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_ondemand_unseal_falls_back_to_verify() {
    for (index, flags) in ["unseal ondemand", "unseal facefirst"].iter().enumerate() {
        let Some(h) = Harness::try_new(&format!("preflight-{index}")) else {
            return;
        };
        h.write_service("irlume-cosmic", &[h.auth_line("required", flags)]);
        let log = serve(&h.socket, |req| match req {
            Request::UnsealPassword { .. } => Response::UnsealUnavailable {
                reason: "keyring not armed".into(),
            },
            Request::Authenticate { .. } => grant(),
            _ => Response::Error("unexpected request".into()),
        });

        let (ok, out) = h.run("irlume-cosmic", &["authenticate"], "\n", None);
        assert!(ok, "verify fallback must rescue the warm unlock: {out}");

        let reqs = log.lock().unwrap();
        assert_eq!(
            reqs.len(),
            2,
            "unseal attempt then verify fallback: {reqs:?}"
        );
        assert!(matches!(reqs[0], Request::UnsealPassword { .. }));
        assert!(matches!(reqs[1], Request::Authenticate { .. }));
    }
}

/// A completed release failure must not start another face request, even if
/// a second verification would grant. Password fallback remains reachable.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_failed_unseal_never_starts_another_face_attempt() {
    for (index, flags) in ["unseal ondemand", "unseal facefirst"].iter().enumerate() {
        for (failure_index, failure) in [
            Response::Error("face not granted: collecting RGB PAD evidence".into()),
            Response::Error("camera failed".into()),
            Response::Error("TPM unseal failed".into()),
            Response::Pong, // Unexpected protocol reply is not permission to retry.
            // Invalid secret delivery must not become identity-only admission.
            unsealed("invalid\0password"),
        ]
        .into_iter()
        .enumerate()
        {
            let Some(h) = Harness::try_new(&format!("no-repeat-{index}-{failure_index}")) else {
                return;
            };
            h.write_service(
                "plasmalogin",
                &[
                    h.auth_line("sufficient", flags),
                    "auth required pam_deny.so".into(),
                ],
            );
            let log = serve(&h.socket, move |req| match req {
                Request::UnsealPassword { .. } => failure.clone(),
                Request::Authenticate { .. } => grant(),
                _ => Response::Error("unexpected request".into()),
            });
            let (ok, out) = h.run("plasmalogin", &["authenticate"], "\n", None);
            assert!(
                !ok,
                "failed release must reach password fallback: {flags}: {out}"
            );
            let reqs = log.lock().unwrap();
            assert_eq!(reqs.len(), 1, "no second capture request: {reqs:?}");
            assert!(matches!(reqs[0], Request::UnsealPassword { .. }));
        }
    }
}

/// `keyring` mode on a cold account (fingerprint path, post-auth landing):
/// the auth line itself asks for nothing (a failed factor must not release),
/// and the session line asks the daemon once, REPORTING whether the
/// transaction holds verified password evidence rather than deciding on it.
/// That decision moved daemon-side with #250: a token-armed keyring does not
/// open with the typed password, so only the daemon, which can read the
/// envelope's kind, can tell whether the unseal is pointless. Either way the
/// module returns IGNORE (best-effort), so the trailing pam_permit decides
/// the stack.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_keyring_mode_reports_whether_a_password_is_present() {
    let Some(h) = Harness::try_new("keyring") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("hunter2"),
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: true,
            changed: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-fp",
        &[
            h.auth_line("optional", "keyring"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    h.write_service(
        "irlume-fp-pw",
        &[
            format!("auth required {}", h.set_items.display()),
            h.auth_line("optional", "keyring"),
            format!("auth optional {} reseal", h.module.display()),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    // No password in the transaction: the auth line releases nothing, and the
    // session line unseals the keyring secret, reporting no password.
    let (ok, out) = h.run("irlume-fp", &["authenticate", "open_session"], "", None);
    assert!(ok, "keyring mode must never block the login: {out}");
    {
        let reqs = log.lock().unwrap();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        match &reqs[0] {
            Request::UnsealKeyring {
                user,
                service,
                have_password,
                auth_phase,
            } => {
                assert_eq!(user, "tester");
                assert_eq!(service.as_deref(), Some("irlume-fp"));
                assert!(!have_password, "no password was set in this transaction");
                assert!(
                    !auth_phase,
                    "the release belongs to the session phase, after auth succeeded"
                );
            }
            other => panic!("expected UnsealKeyring, daemon saw {other:?}"),
        }
        // (drop the guard before the next run appends)
    }

    // Password accepted by the daemon's reseal: still asked, but flagged, so
    // the daemon can answer KeyringUnlockNotNeeded for a password envelope
    // without spending a TPM unseal, and can still release a token for a
    // token envelope.
    let (ok, out) = h.run(
        "irlume-fp-pw",
        &["authenticate", "open_session"],
        "",
        Some("hunter2"),
    );
    assert!(ok, "{out}");
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        3,
        "the daemon decides, so it must be asked: {reqs:?}"
    );
    assert!(
        matches!(&reqs[1], Request::ResealPassword { password, .. }
            if password.expose() == b"hunter2"),
        "the session reseal presents the stash first: {reqs:?}"
    );
    match &reqs[2] {
        Request::UnsealKeyring { have_password, .. } => assert!(
            *have_password,
            "a password the daemon accepted IS evidence; reporting false would make the \
             daemon spend a pointless TPM unseal"
        ),
        other => panic!("expected UnsealKeyring, daemon saw {other:?}"),
    }
}

/// The fingerprint lane must release nothing from the auth phase. A PAM stack
/// keeps executing `optional` lines after a failed `required` line or a failed
/// substack, and the module cannot tell whether the trusted factor above it
/// succeeded, so the `keyring` auth line makes no request at all: the release
/// happens in `open_session`, which PAM runs only after authentication and
/// account management succeeded (ADR-0003, 2026-10-06 amendment). Three stack
/// shapes from the audit, each with a stand-in factor that FAILS: a
/// gdm-fingerprint-style substack, an Ubuntu-style `required` anchor, and the
/// Fedora greeter landing after a password substack. On main each sends one
/// `UnsealKeyring` from the auth phase: the defect these tests pin.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_fp_keyring_failed_substack_sends_no_unseal() {
    let Some(h) = Harness::try_new("fp-fail-substack") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("defect-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-fp-sub",
        &[
            "auth substack fingerprint-auth".into(),
            h.auth_line("optional", "keyring"),
            "auth optional pam_permit.so".into(),
        ],
    );
    h.write_service(
        "fingerprint-auth",
        &[
            "auth [success=done default=bad] pam_deny.so".into(),
            "auth required pam_deny.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-fp-sub", &["authenticate"], "", None);
    assert!(!ok, "the failed factor must fail the login: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "a failed substack factor must send no UnsealKeyring"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_fp_keyring_failed_required_anchor_sends_no_unseal() {
    let Some(h) = Harness::try_new("fp-fail-required") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("defect-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    // Ubuntu's gdm-fingerprint shape: the anchor module is `required`, so a
    // failed finger keeps the stack running through the `optional` keyring
    // line below it on its way to a failed verdict.
    h.write_service(
        "irlume-fp-req",
        &[
            "auth required pam_deny.so".into(),
            h.auth_line("optional", "keyring"),
            "auth optional pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-fp-req", &["authenticate"], "", None);
    assert!(!ok, "the failed factor must fail the login: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "a failed required anchor must send no UnsealKeyring"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_fp_keyring_failed_fedora_greeter_landing_sends_no_unseal() {
    let Some(h) = Harness::try_new("fp-fail-landing") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("defect-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    // The Fedora greeter: the keyring line sits after the landing that ends
    // the face jump. A wrong password is cached in PAM_AUTHTOK (pam_set_items
    // stands in for pam_unix having prompted and been answered wrongly), the
    // password substack still fails, and the login fails with the token
    // cached: a cached wrong token is not password evidence anywhere.
    h.write_service(
        "password-auth",
        &[
            "auth sufficient pam_deny.so".into(),
            "auth required pam_deny.so".into(),
        ],
    );
    h.write_service(
        "irlume-greeter",
        &[
            format!("auth required {}", h.set_items.display()),
            "auth substack password-auth".into(),
            "auth optional pam_permit.so   # irlume-landing".into(),
            h.auth_line("optional", "keyring"),
        ],
    );
    let (ok, out) = h.run("irlume-greeter", &["authenticate"], "", Some("wrong-token"));
    assert!(!ok, "the failed password must fail the login: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "a failed greeter landing must send no UnsealKeyring, cached token or not"
    );
}

/// The success side of the same move: a stack whose factor succeeds releases
/// exactly once, and the request is the session line's (`auth_phase: false`),
/// not the auth line's. Authenticate runs alone first, so the request log
/// after it must be empty; `open_session` (a fresh pamtester transaction, as
/// its own handle has no PAM_AUTHTOK and no stash) then makes the one request.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_fp_keyring_success_releases_once_in_the_session_phase() {
    let Some(h) = Harness::try_new("fp-success-session") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("sealed-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-fp-ok",
        &[
            "auth required pam_permit.so".into(),
            h.auth_line("optional", "keyring"),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-fp-ok", &["authenticate"], "", None);
    assert!(ok, "the successful factor carries the login: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "authenticate alone must release nothing"
    );
    let (ok, out) = h.run("irlume-fp-ok", &["open_session"], "", None);
    assert!(ok, "the session must open: {out}");
    assert!(
        matches!(
            log.lock().unwrap().as_slice(),
            [Request::UnsealKeyring {
                have_password: false,
                auth_phase: false,
                ..
            }]
        ),
        "exactly one release, from the session phase, reporting no password"
    );
}

/// The `have_password` the session query reports is evidence, not presence: a
/// token merely cached in PAM_AUTHTOK (here a wrong one, the audit's typo
/// case) counts as no password, so a daemon that can check it answers the
/// release instead of KeyringUnlockNotNeeded and the keyring still unlocks
/// after a typo followed by a successful factor.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_fp_keyring_session_query_ignores_a_cached_wrong_token() {
    let Some(h) = Harness::try_new("fp-wrong-token") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("sealed-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-fp-typo",
        &[
            format!("auth required {}", h.set_items.display()),
            "auth required pam_permit.so".into(),
            "auth optional pam_permit.so   # irlume-landing".into(),
            h.auth_line("optional", "keyring"),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-fp-typo",
        &["authenticate", "open_session"],
        "",
        Some("wrong-token"),
    );
    assert!(ok, "the successful factor carries the login: {out}");
    assert!(
        matches!(
            log.lock().unwrap().as_slice(),
            [Request::UnsealKeyring {
                have_password: false,
                auth_phase: false,
                ..
            }]
        ),
        "one session release, and the cached wrong token is not password evidence"
    );
}

/// The auth-phase `keyring` line must never ask any daemon, new or old, for
/// a secret: the release lives in the session phase now (ADR-0003, 2026-10-06
/// amendment), and an old daemon that ignores `auth_phase` would answer an
/// auth-phase request during the upgrade window. Warm desktop, typed
/// password, failed factor: none of it produces a request, the typed
/// password survives untouched for the stack's password module, and the line
/// grants nothing on its own.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_keyring_upgrade_withholds_warm_release_and_preserves_password() {
    let Some(h) = Harness::try_new("keyring-upgrade") else {
        return;
    };
    let log = serve(&h.socket, |_| unsealed("old-daemon-secret"));
    std::fs::write(
        h.root.join("logind/sessions/9"),
        "UID=4242\nCLASS=user\nSTATE=online\nTYPE=wayland\nREMOTE=0\n",
    )
    .unwrap();
    let check = h.token_checker("upgrade", "typed-password");
    h.write_service(
        "gdm-fingerprint",
        &[
            format!("auth required {}", h.set_items.display()),
            h.auth_line("sufficient", "keyring"),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                check.display()
            ),
        ],
    );
    let (ok, out) = h.run(
        "gdm-fingerprint",
        &["authenticate"],
        "",
        Some("typed-password"),
    );
    assert!(ok, "typed password must survive: {out}");
    assert!(
        log.lock().unwrap().is_empty(),
        "the auth-phase keyring line must never be asked, warm or not"
    );
    h.write_service(
        "gdm-fingerprint",
        &[
            h.auth_line("sufficient", "keyring"),
            "auth required pam_deny.so".into(),
        ],
    );
    let (ok, out) = h.run("gdm-fingerprint", &["authenticate"], "", None);
    assert!(!ok, "the keyring line must not authenticate: {out}");
    assert!(log.lock().unwrap().is_empty());
}

/// The auth-phase `keyring` line runs no account probe and reads no session
/// state: with the release gone from the auth phase, the bounded getent child
/// and logind scan the old guard spent are gone with it, and nothing that
/// looks like account state may hang or widen the auth phase again. Hostile
/// fixtures stand in for every shape the deleted guard had to bound: a
/// stalled or malformed getent, a missing logind directory, oversized,
/// directory, symlinked and FIFO session records, and more session files
/// than the old scan cap. Each run must stay fast, keep the login working
/// and send nothing.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_keyring_auth_line_is_inert_under_hostile_account_state() {
    let Some(h) = Harness::try_new("keyring-inert") else {
        return;
    };
    let log = serve(&h.socket, |_| unsealed("old-daemon-secret"));
    h.write_service(
        "sddm",
        &[
            h.auth_line("optional", "keyring"),
            "auth required pam_permit.so".into(),
        ],
    );
    for getent in [
        "exit 2",
        "printf 'tester:x:bad:4242::/nonexistent:/bin/sh\n'",
        "exec head -c 70000 /dev/zero",
        "exec sleep 20",
    ] {
        std::fs::write(h.root.join("getent"), format!("#!/bin/sh\n{getent}\n")).unwrap();
        let start = std::time::Instant::now();
        let (ok, out) = h.run("sddm", &["authenticate"], "", None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "a hostile account helper hung the auth phase: {getent}"
        );
        assert!(ok, "login must survive: {out}");
        assert!(
            log.lock().unwrap().is_empty(),
            "no request may leave the auth phase: {getent}"
        );
    }
    std::fs::write(
        h.root.join("getent"),
        "#!/bin/sh\n[ \"$1\" = passwd ] && [ \"$2\" = tester ] && [ \"$#\" -eq 2 ] || exit 2\nprintf 'tester:x:4242:4242::/nonexistent:/bin/sh\\n'\n",
    )
    .unwrap();
    let path = h.root.join("logind/sessions/9");
    let missing = h.root.join("missing-logind");
    for case in [
        "missing-dir",
        "oversized",
        "directory",
        "symlink",
        "fifo",
        "flood",
    ] {
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&path);
        if case == "missing-dir" {
            let start = std::time::Instant::now();
            let (ok, out) = h.run_with_env(
                "sddm",
                &["authenticate"],
                "",
                None,
                &[("IRLUME_LOGIND_DIR", missing.to_str().unwrap())],
            );
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "missing-dir hung"
            );
            assert!(ok, "missing-dir: {out}");
            assert!(
                log.lock().unwrap().is_empty(),
                "missing-dir produced a request"
            );
            continue;
        }
        match case {
            "oversized" => {
                std::fs::write(&path, vec![b'x'; 17000]).unwrap();
            }
            "directory" => {
                std::fs::create_dir(&path).unwrap();
            }
            "symlink" => {
                std::os::unix::fs::symlink(h.root.join("missing"), &path).unwrap();
            }
            "fifo" => {
                let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                // SAFETY: a valid C string naming this test's private FIFO.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            "flood" => {
                for id in 0..1024 {
                    std::fs::write(h.root.join(format!("logind/sessions/c{id}")), "UID=1000\n")
                        .unwrap();
                }
            }
            _ => unreachable!(),
        }
        let start = std::time::Instant::now();
        let (ok, out) = h.run("sddm", &["authenticate"], "", None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{case} hung"
        );
        assert!(ok, "{case}: {out}");
        assert!(log.lock().unwrap().is_empty(), "{case} produced a request");
    }
}

/// A cold account's sealed login password is released only in the session
/// phase now, and the consumer is the keyring daemon's control socket: the
/// password IS the secret a password-keyed login keyring unlocks with, so it
/// goes to `irlume-gkr-unlock` on stdin exactly like a token, and the
/// auth-phase stack below the keyring line sees no `PAM_AUTHTOK` from it.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_keyring_upgrade_cold_password_reaches_auth_consumer() {
    let Some(mut h) = Harness::try_new("keyring-cold") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("legacy-login-password"),
        _ => Response::Error("unexpected request".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    h.write_service(
        "sddm",
        &[
            h.auth_line("optional", "keyring"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("sddm", &["authenticate", "open_session"], "", None);
    assert!(ok, "the login must proceed: {out}");
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(
        matches!(
            log.lock().unwrap().as_slice(),
            [Request::UnsealKeyring {
                auth_phase: false,
                have_password: false,
                ..
            }]
        ),
        "one release, from the session phase"
    );
    assert_eq!(
        gkr_record(&h, "gkr-argv"),
        ["--password tester"],
        "the password input contract is explicit"
    );
    const LEGACY_PASSWORD_SHA256: &str =
        "3b202204fe5ae24522b84a80aebfd967c8f0354fffa6bd14075a6bf2729e84ee";
    assert_eq!(
        gkr_record(&h, "gkr-stdin"),
        [LEGACY_PASSWORD_SHA256],
        "the released password, exactly, is on the helper's stdin"
    );
}

/// `kr` (Debian `@include` keyring-continue): a COLD face login that released
/// the password returns IGNORE instead of SUCCESS, so a `sufficient` control
/// CONTINUES down the stack (here into pam_deny, making the outcome
/// distinguishable) instead of short-circuiting. Without `kr` the identical
/// stack short-circuits at our line. "tester" has no live session, so the
/// login counts as cold.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kr_cold_login_continues_instead_of_short_circuiting() {
    let Some(h) = Harness::try_new("kr") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => unsealed("hunter2"),
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-kr",
        &[
            h.auth_line("sufficient", "unseal kr"),
            "auth required pam_deny.so".into(),
        ],
    );
    h.write_service(
        "irlume-nokr",
        &[
            h.auth_line("sufficient", "unseal"),
            "auth required pam_deny.so".into(),
        ],
    );

    // kr + cold + password released → IGNORE → sufficient continues → deny.
    let (ok, out) = h.run("irlume-kr", &["authenticate"], "\n", None);
    assert!(!ok, "kr cold login must continue past our line: {out}");
    assert_eq!(
        log.lock().unwrap().len(),
        1,
        "the unseal must still have happened (that is what kr hands on)"
    );

    // Same stack minus kr: SUCCESS short-circuits before pam_deny.
    let (ok, out) = h.run("irlume-nokr", &["authenticate"], "\n", None);
    assert!(ok, "without kr a sufficient grant short-circuits: {out}");
}

/// When the daemon supplies the resolved account `uid` on `PasswordUnsealed`,
/// `kr` checks logind session files directly by UID with zero NSS lookup in
/// the PAM thread. Synthetic PAM user `"tester"` does not exist in NSS, so a
/// live local graphical session for `UID=4242` short-circuits (`PAM_SUCCESS`),
/// while a remote (`REMOTE=1`) or absent session stays cold (`PAM_IGNORE`).
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kr_warm_session_uses_daemon_uid_without_nss_lookup() {
    let Some(h) = Harness::try_new("kr-warm-uid") else {
        return;
    };
    let _server = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            kind: irlume_common::KeyringSecretKind::LoginPassword,
            secret: irlume_common::SecretBytes::new(b"hunter2".to_vec()),
            uid: Some(4242),
        },
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-kr-uid",
        &[
            h.auth_line("sufficient", "unseal kr"),
            "auth required pam_deny.so".into(),
        ],
    );

    let sessions = h.root.join("logind/sessions");
    std::fs::create_dir_all(&sessions).unwrap();

    // Active local graphical session for UID 4242 -> warm -> PAM_SUCCESS
    // short-circuits before pam_deny even though "tester" is absent from NSS.
    std::fs::write(
        sessions.join("c1"),
        "UID=4242\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=0\n",
    )
    .unwrap();
    let (ok, out) = h.run("irlume-kr-uid", &["authenticate"], "\n", None);
    assert!(
        ok,
        "kr with daemon-supplied uid and active local graphical session must short-circuit: {out}"
    );

    // Remote graphical session (REMOTE=1) -> cold -> PAM_IGNORE -> pam_deny.
    std::fs::write(
        sessions.join("c1"),
        "UID=4242\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=1\n",
    )
    .unwrap();
    let (ok, out) = h.run("irlume-kr-uid", &["authenticate"], "\n", None);
    assert!(
        !ok,
        "kr with REMOTE=1 session must continue as cold login: {out}"
    );
}

/// The `reseal` self-heal, whole transaction: the AUTH line only STASHES the
/// (pam_set_items-provided, i.e. verified-by-the-stack) password and must not
/// contact the daemon; the SESSION line, which PAM only reaches after auth
/// succeeded, hands exactly that password to the daemon for re-sealing.
/// close_session is driven too (constant IGNORE; permit carries the stack).
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_reseal_stashes_on_auth_and_reseals_on_session() {
    let Some(h) = Harness::try_new("reseal") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: true,
            changed: true,
        },
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-reseal",
        &[
            format!("auth required {}", h.set_items.display()),
            h.auth_line("required", "reseal"),
            "auth required pam_permit.so".into(),
            format!("session required {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    let (ok, out) = h.run(
        "irlume-reseal",
        &["authenticate", "open_session", "close_session"],
        "",
        Some("hunter2"),
    );
    assert!(ok, "auth + session must both pass: {out}");

    let reqs = log.lock().unwrap();
    // The AUTH phase must still contact nobody: acting on a token there is the
    // bug that let a typo overwrite a good seal. The SESSION phase now makes
    // two requests, in this order.
    assert_eq!(
        reqs.len(),
        2,
        "reseal, then the token-delivery query, both in the session phase: {reqs:?}"
    );
    // A typed-password login releases no token in the auth phase, so there is
    // no stash for open_session to deliver; without asking the daemon here, a
    // token-armed account's keyring would never be unlocked by a password
    // login. `have_password: true` lets the daemon answer a password-armed
    // user without touching the TPM, so the cost lands only on token users.
    match &reqs[1] {
        Request::UnsealKeyring {
            user,
            have_password,
            ..
        } => {
            assert_eq!(user, "tester");
            assert!(have_password, "the session phase holds the typed password");
        }
        other => panic!("expected the delivery query second, got {other:?}"),
    }
    match &reqs[0] {
        Request::ResealPassword {
            user,
            password,
            wallet_salt,
            wallet_salt_checked,
        } => {
            assert_eq!(user, "tester");
            assert!(*wallet_salt_checked);
            assert!(wallet_salt.is_none());
            assert_eq!(
                password.expose(),
                b"hunter2",
                "the session phase must reseal the stack-verified password verbatim"
            );
        }
        other => panic!("expected ResealPassword, daemon saw {other:?}"),
    }
    drop(reqs);

    // A pure face login stashes nothing (blank submit ⇒ empty PAM_AUTHTOK), so
    // the session half must have nothing to RESEAL. It still asks the daemon
    // whether a token needs delivering, because a face login that released one
    // is exactly the case that needs it.
    h.write_service(
        "irlume-reseal-empty",
        &[
            h.auth_line("required", "reseal"),
            "auth required pam_permit.so".into(),
            format!("session required {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-reseal-empty",
        &["authenticate", "open_session"],
        "",
        None,
    );
    assert!(ok, "{out}");
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        3,
        "the two from the run above, plus this run's delivery query and no \
         reseal: {reqs:?}"
    );
    assert!(
        !reqs
            .iter()
            .any(|r| matches!(r, Request::ResealPassword { .. })
                && reqs
                    .iter()
                    .filter(|x| matches!(x, Request::ResealPassword { .. }))
                    .count()
                    > 1),
        "an empty stash must never produce a SECOND reseal request: {reqs:?}"
    );
    match &reqs[2] {
        // `false`, because the flag is verified evidence now: nothing was
        // typed, no stash reached the daemon's reseal, and no wallet runs.
        // A cached token alone would not count either (it may be a typo the
        // stack recovered from by granting on another factor), so the daemon
        // answers a release for a password envelope rather than
        // KeyringUnlockNotNeeded, and the keyring still unlocks.
        Request::UnsealKeyring { have_password, .. } => assert!(
            !*have_password,
            "only an accepted password or a running wallet is password evidence"
        ),
        other => panic!("expected only the delivery query, got {other:?}"),
    }
}

/// A REUSED stash key must replace cleanly through the zeroizing secret
/// storage: authenticating twice in one PAM transaction stores the dummy
/// secret, then replaces it, then the session phase must still read exactly
/// the replaced value — and neither the transaction output nor the daemon
/// trace may print it. This pins the `send_secret`/`get_secret` migration:
/// the old plain-byte API never ran a replacement through cleanup.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_secret_stash_replaces_and_completes_without_printing() {
    let Some(h) = Harness::try_new("secret-replace") else {
        return;
    };
    const STASHED: &str = "fixed-reseal-dummy";
    let log = serve(&h.socket, |req| match req {
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: false,
            changed: false,
        },
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-secret",
        &[
            format!("auth required {}", h.set_items.display()),
            h.auth_line("required", "reseal"),
            "auth required pam_permit.so".into(),
            format!("session required {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    // Two authenticate ops in ONE pam_start transaction: the second stash
    // replaces the first under the same module-data key (PAM_DATA_REPLACE),
    // exercising exactly-once cleanup of the superseded secret.
    let (ok, out) = h.run(
        "irlume-secret",
        &[
            "authenticate",
            "authenticate",
            "open_session",
            "close_session",
        ],
        "",
        Some(STASHED),
    );
    assert!(ok, "replace + session must both pass: {out}");
    assert!(
        !out.contains(STASHED),
        "the stashed secret must never appear in transaction output: {out}"
    );

    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "one reseal (open_session reads the replaced stash) then the delivery query: {reqs:?}"
    );
    match &reqs[0] {
        Request::ResealPassword { password, .. } => assert_eq!(
            password.expose(),
            STASHED.as_bytes(),
            "the replaced stash must read back the exact live secret"
        ),
        other => panic!("expected ResealPassword, daemon saw {other:?}"),
    }
}

/// A fake GNOME keyring token, and the SHA-256 of its bytes, which the fake
/// helper below records instead of the token itself.
const FAKE_GKR_TOKEN: &str = "fake-gkr-token-for-pamwrap-0000";
const FAKE_GKR_TOKEN_SHA256: &str =
    "79e8ab11df7e7931f1ba18b815ab0a7f6ba46c1c40d1e32045d865853b733111";

/// The fake daemon's answer for a token-armed user.
fn gnome_token() -> Response {
    Response::PasswordUnsealed {
        kind: irlume_common::KeyringSecretKind::GnomeKeyringToken,
        secret: irlume_common::SecretBytes::new(FAKE_GKR_TOKEN.as_bytes().to_vec()),
        uid: None,
    }
}

/// Writes a fake `IRLUME_GKR_UNLOCK` helper. Each run appends its arguments
/// to `gkr-argv` and the SHA-256 of its stdin to `gkr-stdin` in `root`, then,
/// per `mode`:
///   * `detach`: leaves a `setsid sleep 30` behind, as the real helper leaves
///     its waiter, writes that process's pid to `gkr-waiter.pid`, and exits 0;
///   * `hang`: writes its own pid to `gkr-helper.pid` and becomes
///     `sleep 60`;
///   * `exit3`: exits 3;
///   * `killed`: ends itself with SIGKILL.
///
/// It reads all of stdin before any of these, as the real helper does, so the
/// module's write never meets a closed pipe. Like [`write_kde_fake_helper`],
/// it drops pam_wrapper from its environment before it runs any command.
fn write_gkr_fake_helper(root: &Path, mode: &str) -> PathBuf {
    let path = root.join(format!("gkr-unlock-{mode}.sh"));
    let body = format!(
        "#!/bin/sh\n\
         unset LD_PRELOAD PAM_WRAPPER\n\
         echo \"$*\" >> '{root}/gkr-argv'\n\
         sha256sum | cut -d' ' -f1 >> '{root}/gkr-stdin'\n\
         case {mode} in\n\
         detach)\n\
         setsid sleep 30 </dev/null >/dev/null 2>&1 &\n\
         echo $! > '{root}/gkr-waiter.pid'\n\
         exit 0\n\
         ;;\n\
         hang)\n\
         echo $$ > '{root}/gkr-helper.pid'\n\
         exec sleep 60\n\
         ;;\n\
         exit3)\n\
         exit 3\n\
         ;;\n\
         killed)\n\
         kill -KILL $$\n\
         ;;\n\
         esac\n",
        root = root.display(),
    );
    std::fs::write(&path, body).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// The `irlume-gkr` service: the `reseal` session line and pam_permit, with
/// the `keyring` auth line first when `auth` is set.
fn gkr_service(h: &Harness, auth: bool) {
    let mut lines = Vec::new();
    if auth {
        lines.push(h.auth_line("optional", "keyring"));
        lines.push("auth required pam_permit.so".into());
    }
    lines.push(format!("session optional {} reseal", h.module.display()));
    lines.push("session required pam_permit.so".into());
    h.write_service("irlume-gkr", &lines);
}

/// The lines a fake GNOME helper recorded, or none when it never ran.
fn gkr_record(h: &Harness, file: &str) -> Vec<String> {
    std::fs::read_to_string(h.root.join(file))
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Stops a process a fake helper left behind, if it is still there.
fn kill_recorded(h: &Harness, file: &str) {
    if let Some(pid) = std::fs::read_to_string(h.root.join(file))
        .ok()
        .and_then(|pid| pid.trim().parse::<i32>().ok())
    {
        // SAFETY: signals a process a fake helper started for this test.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

/// A token-armed stash-less login (typed password, or a fingerprint login
/// after the session-phase move): the session line asks the daemon for the
/// token and hands it to the helper, which leaves a waiter running. The
/// session must not wait for that waiter: the real helper returns within
/// about a second and gnome-keyring is initialized only after the PAM stack
/// has returned. This stack has no reseal auth line and no wallet running,
/// so the query carries no password evidence.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_gnome_token_session_returns_while_the_waiter_runs() {
    let Some(mut h) = Harness::try_new("gkr-detach") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => gnome_token(),
        _ => Response::Error("unexpected request".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    gkr_service(&h, false);

    let started = std::time::Instant::now();
    let (ok, out) = h.run("irlume-gkr", &["open_session"], "", None);
    let took = started.elapsed();
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "the session must open: {out}");
    assert!(
        took < std::time::Duration::from_secs(2),
        "open_session took {took:?}: it waited for the waiter"
    );
    assert!(
        !out.contains(FAKE_GKR_TOKEN),
        "the token was printed: {out}"
    );
    assert_eq!(gkr_record(&h, "gkr-argv"), ["tester"], "the user is argv");
    assert_eq!(
        gkr_record(&h, "gkr-stdin"),
        [FAKE_GKR_TOKEN_SHA256],
        "the token, exactly, is on stdin"
    );
    let reqs = log.lock().unwrap();
    assert!(
        matches!(
            reqs.as_slice(),
            [Request::UnsealKeyring {
                user,
                have_password: false,
                auth_phase: false,
                ..
            }] if user == "tester"
        ),
        "{reqs:?}"
    );
}

/// A fingerprint login on a token-armed account: the auth-phase `keyring`
/// line releases nothing, and the session line asks exactly once and hands
/// the token to the helper. A second `open_session` on the same handle finds
/// the once-guard sentinel set and starts no second helper.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_gnome_token_from_the_auth_stash_is_delivered_once() {
    let Some(mut h) = Harness::try_new("gkr-stash") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => gnome_token(),
        _ => Response::Error("unexpected request".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    gkr_service(&h, true);

    let (ok, out) = h.run(
        "irlume-gkr",
        &[
            "authenticate",
            "open_session",
            "close_session",
            "open_session",
        ],
        "",
        None,
    );
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "{out}");
    assert_eq!(gkr_record(&h, "gkr-argv"), ["tester"], "one helper run");
    assert_eq!(gkr_record(&h, "gkr-stdin"), [FAKE_GKR_TOKEN_SHA256]);
    let reqs = log.lock().unwrap();
    assert!(
        matches!(
            reqs.as_slice(),
            [Request::UnsealKeyring {
                have_password: false,
                auth_phase: false,
                ..
            }]
        ),
        "one UnsealKeyring in the whole transaction, from the session line: {reqs:?}"
    );
}

/// A second login for an already-running account is warm, and its new session
/// still needs its GNOME token: the session request is served regardless of
/// the desktop logind already lists, which is why the warm rule stays an
/// auth-phase rule (ADR-0003, 2026-10-01 section 1).
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_keyring_upgrade_still_delivers_gnome_token_in_session() {
    let Some(mut h) = Harness::try_new("keyring-session") else {
        return;
    };
    let log = serve(&h.socket, |_| gnome_token());
    std::fs::write(
        h.root.join("logind/sessions/9"),
        "UID=4242\nCLASS=user\nSTATE=online\nTYPE=wayland\nREMOTE=0\n",
    )
    .unwrap();
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    gkr_service(&h, true);
    let (ok, out) = h.run(
        "irlume-gkr",
        &[
            "authenticate",
            "open_session",
            "close_session",
            "open_session",
        ],
        "",
        None,
    );
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "{out}");
    assert_eq!(gkr_record(&h, "gkr-argv"), ["tester"]);
    assert_eq!(gkr_record(&h, "gkr-stdin"), [FAKE_GKR_TOKEN_SHA256]);
    assert!(matches!(
        log.lock().unwrap().as_slice(),
        [Request::UnsealKeyring {
            auth_phase: false,
            have_password: false,
            ..
        }]
    ));
}

/// The typed-password path delivers once per authentication attempt too: the
/// second `open_session` neither asks the daemon again nor starts a second
/// helper.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_gnome_token_without_a_stash_is_asked_for_once() {
    let Some(mut h) = Harness::try_new("gkr-typed-once") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => gnome_token(),
        _ => Response::Error("unexpected request".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    gkr_service(&h, false);

    let (ok, out) = h.run(
        "irlume-gkr",
        &["open_session", "close_session", "open_session"],
        "",
        None,
    );
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "{out}");
    assert_eq!(gkr_record(&h, "gkr-argv"), ["tester"], "one helper run");
    assert_eq!(log.lock().unwrap().len(), 1, "one daemon query");
}

/// Session-phase delivery is routed by kind: a login password goes to the
/// GNOME helper (it IS the secret a password-keyed keyring unlocks with), a
/// KDE wallet key goes to `irlume-kwallet-init`, and "not needed" runs
/// nothing. A KDE key must never reach the GNOME helper's stdin, and a
/// password must never start a wallet daemon.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_other_keyring_replies_never_run_the_gnome_helper() {
    // A login password reaches the keyring control socket through the GNOME
    // helper, exactly like a token would.
    {
        let Some(mut h) = Harness::try_new("gkr-login-password") else {
            return;
        };
        let log = serve(&h.socket, |req| match req {
            Request::UnsealKeyring { .. } => unsealed("hunter2"),
            _ => Response::Error("unexpected request".into()),
        });
        h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
        gkr_service(&h, false);
        let (ok, out) = h.run("irlume-gkr", &["open_session"], "", None);
        kill_recorded(&h, "gkr-waiter.pid");
        assert!(ok, "{out}");
        assert_eq!(log.lock().unwrap().len(), 1, "the daemon was asked");
        const HUNTER2_SHA256: &str =
            "f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7";
        assert_eq!(
            gkr_record(&h, "gkr-stdin"),
            [HUNTER2_SHA256],
            "the released password, exactly, is on the helper's stdin"
        );
    }
    // A KDE wallet key starts the wallet daemon instead, and never reaches
    // the GNOME helper.
    {
        let Some(mut h) = Harness::try_new("gkr-kde-key") else {
            return;
        };
        let log = serve(&h.socket, |req| match req {
            Request::UnsealKeyring { .. } => Response::PasswordUnsealed {
                kind: irlume_common::KeyringSecretKind::KdeWalletKey,
                secret: irlume_common::SecretBytes::new(vec![
                    0x42;
                    irlume_common::kwallet_wire::KEY_LEN
                ]),
                uid: None,
            },
            _ => Response::Error("unexpected request".into()),
        });
        h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
        let deliveries = h.root.join("deliveries.log");
        let counter = h.root.join("deliveries.count");
        h.set_kwallet_init(write_kde_fake_helper(
            &h.root,
            &deliveries,
            &counter,
            "warm",
        ));
        gkr_service(&h, false);
        let (ok, out) = h.run("irlume-gkr", &["open_session"], "", None);
        kill_recorded(&h, "gkr-waiter.pid");
        assert!(ok, "{out}");
        assert_eq!(log.lock().unwrap().len(), 1, "the daemon was asked");
        assert!(
            gkr_record(&h, "gkr-argv").is_empty(),
            "the GNOME helper ran"
        );
        assert_eq!(
            std::fs::read_to_string(&deliveries).unwrap_or_default(),
            "deliver tester 56\n",
            "the wallet key reached irlume-kwallet-init, exactly once"
        );
    }
    // "Not needed" delivers nothing at all.
    {
        let Some(mut h) = Harness::try_new("gkr-not-needed") else {
            return;
        };
        let log = serve(&h.socket, |req| match req {
            Request::UnsealKeyring { .. } => Response::KeyringUnlockNotNeeded,
            _ => Response::Error("unexpected request".into()),
        });
        h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
        gkr_service(&h, false);
        let (ok, out) = h.run("irlume-gkr", &["open_session"], "", None);
        kill_recorded(&h, "gkr-waiter.pid");
        assert!(ok, "{out}");
        assert_eq!(log.lock().unwrap().len(), 1, "the daemon was asked");
        assert!(
            gkr_record(&h, "gkr-argv").is_empty(),
            "the GNOME helper ran"
        );
    }
}

/// Start of every line the module logs for a failed token hand-off.
const GKR_HAND_OFF_FAILED: &str = "GNOME keyring token hand-off failed: irlume-gkr-unlock ";

/// Writes the `irlume-gkr` service with no auth line ([`gkr_service`]) and a
/// fake daemon that answers `UnsealKeyring` with [`gnome_token`]. With no
/// auth phase there is no stash, so `open_session` asks the daemon and hands
/// the reply to the helper at `IRLUME_GKR_UNLOCK`.
///
/// It also writes the `other` service, which libpam reads as the default for
/// every service. Without it libpam logs an error of its own through
/// `pam_syslog` on every run, and the module's lines would not be the only
/// ones [`gnome_token_session`] collects.
fn gnome_token_service(h: &Harness) -> MockServer<Arc<Mutex<Vec<Request>>>> {
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => gnome_token(),
        _ => Response::Error("unexpected request".into()),
    });
    gkr_service(h, false);
    h.write_service(
        "other",
        &["auth", "account", "password", "session"]
            .map(|kind| format!("{kind} required pam_deny.so")),
    );
    log
}

/// Runs `open_session` on the `irlume-gkr` service with `helper` as
/// `IRLUME_GKR_UNLOCK` and pam_wrapper's full log on, and returns whether
/// the session opened, the whole output, and each `pam_syslog` call as
/// (priority, text).
///
/// pam_wrapper takes over `pam_syslog` (1.1.5 on Ubuntu 24.04 and 1.1.8 on
/// Fedora 44 alike), unless `PAM_WRAPPER_USE_SYSLOG` starts with `1`, so
/// nothing reaches the host's journal. With `PAM_WRAPPER_DEBUGLEVEL` at 3
/// each call prints the trace line `pwrap_pam_vsyslog called` and then its
/// text on stderr, whatever its priority, for example
/// `PWRAP_WARN[<prog> (<pid>)] - SYSLOG(4): <text>` for a warning. A
/// priority carrying facility bits would print as a larger number.
fn gnome_token_session(h: &Harness, helper: &Path) -> (bool, String, Vec<(u32, String)>) {
    let helper = helper.to_str().expect("test paths are UTF-8");
    let (ok, out) = h.run_with_env(
        "irlume-gkr",
        &["open_session"],
        "",
        None,
        &[
            ("IRLUME_GKR_UNLOCK", helper),
            ("PAM_WRAPPER_DEBUGLEVEL", "3"),
            ("PAM_WRAPPER_USE_SYSLOG", "0"),
        ],
    );
    let logged: Vec<(u32, String)> = out
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("] - SYSLOG(")?;
            let (priority, text) = rest.split_once("): ")?;
            Some((priority.parse().ok()?, text.to_string()))
        })
        .collect();
    assert_eq!(
        out.matches("pwrap_pam_vsyslog called").count(),
        logged.len(),
        "every pam_syslog call must be collected: {out}"
    );
    (ok, out, logged)
}

/// A failed token hand-off logs exactly one warning naming the failure, with
/// fixed text and at most the exit code or signal, never the token; a
/// successful one, which leaves the helper's waiter running, logs nothing.
/// The session opens either way.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_gnome_token_hand_off_failure_logs_one_warning() {
    let Some(h) = Harness::try_new("gkr-log") else {
        return;
    };
    let daemon = gnome_token_service(&h);
    let not_executable = h.root.join("gkr-unlock-not-executable.sh");
    std::fs::write(&not_executable, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&not_executable, std::fs::Permissions::from_mode(0o600)).unwrap();

    let cases = [
        (
            write_gkr_fake_helper(&h.root, "exit3"),
            Some("exited with code 3"),
            true,
        ),
        (
            write_gkr_fake_helper(&h.root, "killed"),
            Some("was ended by signal 9"),
            true,
        ),
        (write_gkr_fake_helper(&h.root, "detach"), None, true),
        (h.root.join("no-such-helper"), Some("not found"), false),
        (not_executable, Some("could not be started"), false),
    ];
    for (run, (helper, failure, starts)) in cases.iter().enumerate() {
        for record in ["gkr-argv", "gkr-stdin", "gkr-waiter.pid"] {
            let _ = std::fs::remove_file(h.root.join(record));
        }
        let (ok, out, logged) = gnome_token_session(&h, helper);
        kill_recorded(&h, "gkr-waiter.pid");
        assert!(ok, "the session must open whatever the helper does: {out}");
        let expected: Vec<(u32, String)> = failure
            .iter()
            .map(|rest| (4, format!("{GKR_HAND_OFF_FAILED}{rest}")))
            .collect();
        assert_eq!(
            logged,
            expected,
            "{}: exactly one warning for a failure, none for a success: {out}",
            helper.display()
        );
        assert!(
            !out.contains(FAKE_GKR_TOKEN),
            "the token must never be printed: {out}"
        );
        let (argv, stdin): (&[&str], &[&str]) = if *starts {
            (&["tester"], &[FAKE_GKR_TOKEN_SHA256])
        } else {
            (&[], &[])
        };
        assert_eq!(
            gkr_record(&h, "gkr-argv"),
            argv,
            "{}: the helper runs once, as the user's name",
            helper.display()
        );
        assert_eq!(
            gkr_record(&h, "gkr-stdin"),
            stdin,
            "{}: the token, exactly, is on stdin",
            helper.display()
        );
        let reqs = daemon.lock().unwrap();
        assert_eq!(
            reqs.len(),
            run + 1,
            "one delivery query per session: {reqs:?}"
        );
        assert!(
            matches!(reqs[run], Request::UnsealKeyring { .. }),
            "{reqs:?}"
        );
    }
}

/// A helper that never exits cannot hold the login: `open_session` returns
/// IGNORE at the helper budget (15 s), the helper is killed, and that failure
/// is logged as one warning; the session still opens.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_gnome_token_helper_past_the_budget_is_killed_and_logged() {
    let Some(h) = Harness::try_new("gkr-budget") else {
        return;
    };
    let _daemon = gnome_token_service(&h);
    let helper = write_gkr_fake_helper(&h.root, "hang");

    let started = std::time::Instant::now();
    let (ok, out, logged) = gnome_token_session(&h, &helper);
    let took = started.elapsed();
    assert!(
        ok,
        "the session must open after the helper is killed: {out}"
    );
    assert!(
        took >= std::time::Duration::from_secs(15) && took < std::time::Duration::from_secs(20),
        "the module waits out its 15 s budget and no longer: {took:?}"
    );
    assert_eq!(
        logged,
        vec![(
            4,
            format!("{GKR_HAND_OFF_FAILED}was still running after 15 s and was killed")
        )],
        "{out}"
    );
    assert!(!out.contains(FAKE_GKR_TOKEN), "{out}");
    assert_eq!(gkr_record(&h, "gkr-argv"), ["tester"]);
    assert_eq!(gkr_record(&h, "gkr-stdin"), [FAKE_GKR_TOKEN_SHA256]);
    let pid = std::fs::read_to_string(h.root.join("gkr-helper.pid")).unwrap();
    let proc_dir = PathBuf::from(format!("/proc/{}", pid.trim()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::fs::read(proc_dir.join("cmdline")).is_ok_and(|c| c.starts_with(b"sleep")) {
        assert!(
            std::time::Instant::now() < deadline,
            "the helper must be killed, not left running"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Socket path the fake `irlume-kwallet-init` below prints on a delivery,
/// which the module then exports as `PAM_KWALLET5_LOGIN`.
const FAKE_KWALLET_SOCK: &str = "/tmp/fake-kwallet.sock";

/// Writes a fake `IRLUME_KWALLET_INIT` helper for the KDE wallet tests below.
/// `--read-salt` always fails (exit 3, matching the default salt-only
/// fixture); a real key delivery reads the key off stdin, bumps `counter`,
/// appends `<verb> <user> <bytes>` to `log`, then exits per `mode`. `<bytes>`
/// is the key length, suffixed `-wrongkey` unless the key is the fake
/// daemon's `0x42` bytes exactly.
///   * `cold`: the first delivery logs `notready` and exits with
///     `irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT` (4); every later
///     delivery logs `deliver`, prints [`FAKE_KWALLET_SOCK`], and exits 0.
///   * `warm`: every delivery logs `deliver`, prints [`FAKE_KWALLET_SOCK`],
///     exits 0.
///   * `notready`: every delivery logs `notready` and exits 4.
///   * `fail`: every delivery logs `fail` and exits 1.
///
/// The script drops pam_wrapper from its environment before it runs any
/// command. The module passes pamtester's `LD_PRELOAD` on to the helper, so
/// `od`, `tr` and `cat` would each load pam_wrapper too. pam_wrapper 1.1.5,
/// the version Ubuntu 24.04 ships, gives each process a `/tmp/pam.<letter>`
/// directory by a check-then-create that two processes starting together can
/// both pass, and `od` and `tr` start together. When they get the same
/// directory, `od` can exit and delete it while `tr` is still setting up, and
/// `tr` then exits 1 before its `main` runs, so the key reads as 0 bytes. A
/// real login preloads nothing, so no test here depends on pam_wrapper
/// reaching the helper's commands.
fn write_kde_fake_helper(root: &Path, log: &Path, counter: &Path, mode: &str) -> PathBuf {
    let path = root.join(format!("kwallet-init-{mode}.sh"));
    let body = format!(
        "#!/bin/sh\n\
         unset LD_PRELOAD PAM_WRAPPER\n\
         if [ \"$1\" = --read-salt ]; then\n\
         exit 3\n\
         fi\n\
         user=\"$1\"\n\
         key=$(od -An -v -tx1 | tr -d ' \\n')\n\
         bytes=$((${{#key}} / 2))\n\
         [ \"$key\" = '{expected}' ] || bytes=\"$bytes-wrongkey\"\n\
         count=0\n\
         [ -f '{counter}' ] && count=$(cat '{counter}')\n\
         count=$((count + 1))\n\
         echo \"$count\" > '{counter}'\n\
         case {mode} in\n\
         cold)\n\
         if [ \"$count\" -eq 1 ]; then\n\
         echo \"notready $user $bytes\" >> '{log}'\n\
         exit 4\n\
         fi\n\
         echo \"deliver $user $bytes\" >> '{log}'\n\
         echo {sock}\n\
         exit 0\n\
         ;;\n\
         warm)\n\
         echo \"deliver $user $bytes\" >> '{log}'\n\
         echo {sock}\n\
         exit 0\n\
         ;;\n\
          session)\n\
          if [ ! -f '{ready}' ]; then\n\
          echo \"notready $user $bytes\" >> '{log}'\n\
          exit 4\n\
          fi\n\
          echo \"deliver $user $bytes\" >> '{log}'\n\
          echo {sock}\n\
          exit 0\n\
          ;;\n\
          notready)\n\
         echo \"notready $user $bytes\" >> '{log}'\n\
         exit 4\n\
         ;;\n\
         fail)\n\
         echo \"fail $user $bytes\" >> '{log}'\n\
         exit 1\n\
         ;;\n\
         esac\n",
        counter = counter.display(),
        mode = mode,
        log = log.display(),
        sock = FAKE_KWALLET_SOCK,
        expected = "42".repeat(irlume_common::kwallet_wire::KEY_LEN),
        ready = root.join("session-ready").display(),
    );
    std::fs::write(&path, body).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// Writes the `irlume-kwallet` service (AUTH `keyring` line plus a `session
/// ... reseal` line) and the fake daemon answering `UnsealKeyring` with a
/// 56-byte `KdeWalletKey`, shared by the `keyring` tests below. `earlier`
/// session lines go ahead of the `reseal` line. A last pam_exec line fails
/// the session unless `PAM_KWALLET5_LOGIN` in the PAM environment is
/// `login_env`, or unset for `None`.
fn kde_wallet_service(
    h: &Harness,
    earlier: &[String],
    login_env: Option<&str>,
) -> MockServer<Arc<Mutex<Vec<Request>>>> {
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![
                0x42;
                irlume_common::kwallet_wire::KEY_LEN
            ]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let check = h.root.join("check-kwallet-env.sh");
    let test = match login_env {
        Some(sock) => format!("[ \"$PAM_KWALLET5_LOGIN\" = '{sock}' ]"),
        None => "[ -z \"$PAM_KWALLET5_LOGIN\" ]".into(),
    };
    std::fs::write(&check, format!("#!/bin/sh\n{test}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&check, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut lines = vec![
        h.auth_line("optional", "keyring"),
        "auth required pam_permit.so".into(),
    ];
    lines.extend_from_slice(earlier);
    lines.extend([
        format!("session optional {} reseal", h.module.display()),
        "session required pam_permit.so".into(),
        format!("session required pam_exec.so quiet {}", check.display()),
    ]);
    h.write_service("irlume-kwallet", &lines);
    log
}

/// Writes a pam_env config that sets `PAM_KWALLET5_LOGIN` to `value` and
/// returns the session line reading it. An empty `value` unsets the variable
/// instead: pam_env removes a variable whose `DEFAULT=` is empty.
fn kwallet_env_line(h: &Harness, value: &str) -> String {
    let conf = h.root.join("kwallet-env.conf");
    std::fs::write(&conf, format!("PAM_KWALLET5_LOGIN DEFAULT={value}\n")).unwrap();
    format!(
        "session required pam_env.so readenv=0 conffile={}",
        conf.display()
    )
}

/// The fake helper keeps pam_wrapper to its own shell (see
/// [`write_kde_fake_helper`]). This runs it as the module does, under the
/// harness's pam_wrapper environment, with pam_wrapper's debug log on, in
/// which every process that loads pam_wrapper logs its setup with its pid.
/// The key-read race this guards against shows on pam_wrapper 1.1.5 and is
/// rare even there, so the delivery tests below catch it only now and then;
/// this check fails whenever a command the helper runs loads pam_wrapper, on
/// any version.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_fake_helper_commands_skip_pam_wrapper() {
    let Some(h) = Harness::try_new("kwallet-fixture") else {
        return;
    };
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    let helper = write_kde_fake_helper(&h.root, &log, &counter, "warm");
    // An existing counter makes the helper read it with `cat`, so every
    // command the helper can run runs here.
    std::fs::write(&counter, "0\n").unwrap();

    let mut child = Command::new(&helper)
        .arg("tester")
        .env("LD_PRELOAD", &h.wrapper)
        .env("PAM_WRAPPER", "1")
        .env("PAM_WRAPPER_SERVICE_DIR", &h.service_dir)
        .env("PAM_WRAPPER_DEBUGLEVEL", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the fake helper");
    let own = format!(" ({})]", child.id());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&[0x42; irlume_common::kwallet_wire::KEY_LEN])
        .ok();
    let out = child.wait_with_output().expect("wait for the fake helper");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let setups: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("Initialize pam_wrapper"))
        .collect();
    assert!(
        setups.iter().any(|line| line.contains(&own)),
        "the debug log must show the helper's own shell loading pam_wrapper, \
         or the check below proves nothing: {stderr}"
    );
    assert_eq!(
        setups.len(),
        1,
        "no command the helper runs may load pam_wrapper: {stderr}"
    );
    assert!(out.status.success(), "the helper must deliver: {stderr}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "deliver tester 56\n",
        "the helper must read the whole key"
    );
}

/// Cold boot: the wallet key is released and delivered from the SESSION
/// phase only (ADR-0003, 2026-10-06 amendment), because `pam_open_session`
/// is the first moment the stack has proved the login succeeded and the
/// first moment `/run/user/<uid>` can exist. Authenticate alone releases
/// nothing and runs no helper, whatever the helper would answer.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_cold_boot_defers_to_session() {
    let Some(mut h) = Harness::try_new("kwallet-cold") else {
        return;
    };
    let reqs = kde_wallet_service(&h, &[], Some(FAKE_KWALLET_SOCK));

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "warm"));

    let (ok, out) = h.run("irlume-kwallet", &["authenticate"], "", None);
    assert!(ok, "auth-only must pass: {out}");
    assert!(
        std::fs::read_to_string(&log).unwrap_or_default().is_empty(),
        "authenticate alone must not run the helper"
    );
    assert!(
        reqs.lock().unwrap().is_empty(),
        "authenticate alone must not release a key"
    );

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&counter);

    let (ok, out) = h.run(
        "irlume-kwallet",
        &["authenticate", "open_session"],
        "",
        None,
    );
    assert!(
        ok,
        "auth + session must pass and export PAM_KWALLET5_LOGIN: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "deliver tester 56\n",
        "the session line releases the key and starts the wallet exactly once"
    );
    assert!(
        matches!(
            reqs.lock().unwrap().as_slice(),
            [Request::UnsealKeyring {
                have_password: false,
                auth_phase: false,
                ..
            }]
        ),
        "one release, from the session phase"
    );
}

/// A warm login (the user manager already kept `/run/user/<uid>` alive)
/// starts the wallet from the SESSION phase: the interlock variable the
/// delivery exports is what a later `pam_kwallet5` session hook and a second
/// `open_session` on this handle both stand down on. With the variable unset
/// again ahead of the `reseal` line, no second delivery may appear: the
/// once-guard sentinel, not the environment, stops it.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_warm_login_starts_one_wallet_in_the_session() {
    let Some(mut h) = Harness::try_new("kwallet-warm") else {
        return;
    };
    let _server = kde_wallet_service(&h, &[], Some(FAKE_KWALLET_SOCK));

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "warm"));

    let (ok, out) = h.run(
        "irlume-kwallet",
        &["authenticate", "open_session"],
        "",
        None,
    );
    assert!(
        ok,
        "auth + session must pass and export PAM_KWALLET5_LOGIN: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "deliver tester 56\n",
        "the session line starts the wallet exactly once, with no auth-phase \
         attempt and nothing left to deliver twice"
    );
}

/// A wallet-init helper that fails outright (not the not-ready exit code)
/// is tried once, from the session phase, is not retried, must not fail the
/// login, and must leave `PAM_KWALLET5_LOGIN` unset.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_helper_failure_is_not_retried() {
    let Some(mut h) = Harness::try_new("kwallet-fail") else {
        return;
    };
    let _server = kde_wallet_service(&h, &[], None);

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "fail"));

    let (ok, out) = h.run(
        "irlume-kwallet",
        &["authenticate", "open_session"],
        "",
        None,
    );
    assert!(
        ok,
        "a wallet-init helper that fails outright must not fail the login: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "fail tester 56\n",
        "a hard failure must not be retried from the session"
    );
}

/// The session is the one delivery attempt: a helper that still reports the
/// session not ready at `open_session` leaves the wallet locked (the key is
/// not stashed anywhere a later phase could pick up; the auth phase released
/// nothing), the login survives, and a second `open_session` on the same
/// handle is stopped by the once-guard sentinel, not by a stash.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_stash_is_delivered_once() {
    let Some(mut h) = Harness::try_new("kwallet-once") else {
        return;
    };
    let reqs = kde_wallet_service(&h, &[], None);

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "notready"));

    let (ok, out) = h.run(
        "irlume-kwallet",
        &[
            "authenticate",
            "open_session",
            "close_session",
            "open_session",
        ],
        "",
        None,
    );
    assert!(
        ok,
        "a session that is never ready must not fail the login: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "notready tester 56\n",
        "one attempt, from the session phase; the second open_session is \
         stopped by the once-guard, with no second request behind it"
    );
    assert_eq!(
        reqs.lock()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, Request::UnsealKeyring { .. }))
            .count(),
        1,
        "one release request for both open_session calls"
    );
}

/// Arch include layout: irlume's `reseal` session line is appended after
/// pam_kwallet5's, and pam_kwallet5 may already have started its own daemon
/// from a password typed at its prompt, which sets `PAM_KWALLET5_LOGIN`. A
/// pam_env line stands in for it. irlume stands down on that variable, as
/// pam_kwallet5 does: the hand-off runs no second helper, the earlier socket
/// stays the one exported, and the release query reports the running wallet
/// as the password evidence it is.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_session_stands_down_for_a_running_wallet() {
    let Some(mut h) = Harness::try_new("kwallet-running") else {
        return;
    };
    const EARLIER_SOCK: &str = "/tmp/earlier-kwallet.sock";
    let reqs = kde_wallet_service(
        &h,
        &[kwallet_env_line(&h, EARLIER_SOCK)],
        Some(EARLIER_SOCK),
    );

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));

    let (ok, out) = h.run(
        "irlume-kwallet",
        &["authenticate", "open_session"],
        "",
        None,
    );
    assert!(
        ok,
        "auth + session must pass and keep the earlier PAM_KWALLET5_LOGIN: {out}"
    );
    assert!(
        std::fs::read_to_string(&log).unwrap_or_default().is_empty(),
        "no second daemon may be started over the one PAM_KWALLET5_LOGIN names"
    );
    assert!(
        matches!(
            reqs.lock().unwrap().as_slice(),
            [Request::UnsealKeyring {
                have_password: true,
                auth_phase: false,
                ..
            }]
        ),
        "a running wallet is password evidence, so a daemon that can skip \
         the release does"
    );
}

fn compile_pam_fixture(h: &Harness, name: &str) -> PathBuf {
    let output = h.root.join(format!("{name}.so"));
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/pamwrap")
        .join(format!("{name}.c"));
    let result = Command::new("cc")
        .args(["-Wall", "-Wextra", "-Werror", "-shared", "-fPIC"])
        .arg(source)
        .arg("-o")
        .arg(&output)
        .args(["-lpam", "-ldl"])
        .output()
        .expect("compile the PAM fixture");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    output
}

fn wallet_token_guard(h: &Harness) -> PathBuf {
    compile_pam_fixture(h, "wallet_guard")
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_no_face_attempt_begin_discards_previous_password() {
    let Some(h) = Harness::try_new("no-face-reauth") else {
        return;
    };
    let reqs = serve(&h.socket, |_| {
        Response::Error("no credential needed".into())
    });
    h.write_service(
        "irlume-no-face-reauth",
        &[
            h.auth_line("optional", "begin reseal service=irlume-no-face-reauth"),
            format!(
                "auth [success=done default=ignore] {}",
                compile_pam_fixture(&h, "attempt_token").display()
            ),
            h.auth_line("optional", "reseal"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-no-face-reauth",
        &["authenticate", "authenticate", "open_session"],
        "",
        None,
    );
    assert!(
        ok,
        "the second factor may short-circuit the post-auth marker: {out}"
    );
    assert!(
        matches!(
            reqs.lock().unwrap().as_slice(),
            [Request::UnsealKeyring { .. }]
        ),
        "a password from the earlier attempt must never be resealed"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_reseal_clears_before_locality_check_and_recovers() {
    const SERVICE: &str = "irlume-locality";
    const FIRST: &[u8] = b"synthetic-old-password";
    const THIRD: &[u8] = b"synthetic-new-password";
    let h = Harness::try_new("reseal-locality").expect("reseal locality test requires PAM tools");
    let log = serve(&h.socket, |req| match req {
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: true,
            changed: false,
        },
        Request::UnsealKeyring { .. } => Response::KeyringUnlockNotNeeded,
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        SERVICE,
        &[
            format!(
                "auth [success=ok default=die] {} locality",
                compile_pam_fixture(&h, "attempt_token").display()
            ),
            h.auth_line("optional", "reseal"),
            h.auth_line("optional", "keyring"),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    let run = |ops: &[&str]| {
        let (ok, _) = h.run(SERVICE, ops, "", None);
        assert!(ok, "synthetic locality transaction failed");
        std::mem::take(&mut *log.lock().unwrap())
    };
    let session_query = |req: &Request, evidence: bool| {
        matches!(
            req,
            Request::UnsealKeyring {
                user,
                service: Some(service),
                have_password,
                auth_phase: false,
            } if user == "tester" && service == SERVICE && *have_password == evidence
        )
    };
    let resealed = |requests: &[Request], expected: &[u8]| {
        matches!(
            requests,
            [Request::ResealPassword { user, password, .. }, query]
                if user == "tester" && password.expose() == expected && session_query(query, true)
        )
    };

    assert!(
        run(&["authenticate"; 3]).is_empty(),
        "authentication contacted the daemon"
    );
    assert!(
        resealed(&run(&["authenticate", "open_session"]), FIRST),
        "initial local session must reseal its input before the query"
    );
    let recovery = [
        "authenticate",
        "authenticate",
        "authenticate",
        "open_session",
    ];
    assert!(
        resealed(&run(&recovery), THIRD),
        "recovered local session must reseal only its own input before the query"
    );

    let declined = run(&["authenticate", "authenticate", "open_session"]);
    assert!(
        declined.is_empty(),
        "remote PAM_RHOST session must neither reseal nor unseal keyring secrets: {declined:?}"
    );
}

/// Remote sessions in `open_session` with no stashed secret (`PAM_XDISPLAY`,
/// `SSH_CONNECTION`) must never send `UnsealKeyring` or run any keyring helper,
/// while a local `PAM_XDISPLAY` still reaches the daemon.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_remote_xdisplay_open_session_never_unseals_keyring() {
    let Some(mut h) = Harness::try_new("remote-session-unseal") else {
        return;
    };
    let log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => gnome_token(),
        _ => Response::Error("unexpected request".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));
    h.write_service(
        "irlume-remote-session",
        &[
            format!("auth [default=ignore] {}", h.set_items.display()),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    for (label, env) in [
        (
            "PAM_XDISPLAY remote",
            &[("PAM_XDISPLAY", "remote.example:0")][..],
        ),
        (
            "SSH_CONNECTION remote",
            &[("SSH_CONNECTION", "192.0.2.1 55555 192.0.2.2 22")][..],
        ),
    ] {
        let before = log.lock().unwrap().len();
        let (ok, out) = h.run_with_env(
            "irlume-remote-session",
            &["authenticate", "open_session"],
            "",
            None,
            env,
        );
        assert!(ok, "{label}: open_session must still succeed: {out}");
        assert_eq!(
            log.lock().unwrap().len() - before,
            0,
            "{label}: remote open_session must not send UnsealKeyring: {out}"
        );
        assert!(
            gkr_record(&h, "gkr-argv").is_empty(),
            "{label}: remote open_session must not launch keyring helper"
        );
    }

    // Control: a local display still sends one UnsealKeyring query.
    let before = log.lock().unwrap().len();
    let (ok, out) = h.run_with_env(
        "irlume-remote-session",
        &["authenticate", "open_session"],
        "",
        None,
        &[("PAM_XDISPLAY", ":0")],
    );
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "local display open_session must succeed: {out}");
    assert_eq!(
        log.lock().unwrap().len() - before,
        1,
        "local display open_session must send one UnsealKeyring query"
    );
}

/// Failing `read_wallet_salt` must still send `ResealPassword` with
/// `wallet_salt: None, wallet_salt_checked: false` so GNOME and LoginPassword
/// envelopes keep self-healing in `open_session`.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_reseal_sends_unchecked_salt_when_salt_helper_fails() {
    let Some(mut h) = Harness::try_new("reseal-salt-fail") else {
        return;
    };
    let failing_helper = h.root.join("kwallet-salt-fail.sh");
    std::fs::write(&failing_helper, "#!/bin/sh\nexit 1\n").unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&failing_helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    h.set_kwallet_init(failing_helper);

    let log = serve(&h.socket, |req| match req {
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: true,
            changed: true,
        },
        Request::UnsealKeyring { .. } => Response::KeyringUnlockNotNeeded,
        _ => Response::Error("unexpected request".into()),
    });
    h.write_service(
        "irlume-reseal-salt-fail",
        &[
            format!("auth required {}", h.set_items.display()),
            h.auth_line("optional", "reseal"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );

    let (ok, out) = h.run(
        "irlume-reseal-salt-fail",
        &["authenticate", "open_session"],
        "",
        Some("hunter2"),
    );
    assert!(ok, "session must succeed when salt helper fails: {out}");
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "expected ResealPassword then UnsealKeyring: {reqs:?}"
    );
    match &reqs[0] {
        Request::ResealPassword {
            user,
            password,
            wallet_salt,
            wallet_salt_checked,
        } => {
            assert_eq!(user, "tester");
            assert_eq!(password.expose(), b"hunter2");
            assert!(wallet_salt.is_none());
            assert!(
                !*wallet_salt_checked,
                "failed salt lookup must report wallet_salt_checked=false"
            );
        }
        other => panic!("expected ResealPassword first, got {other:?}"),
    }
    assert!(
        matches!(
            &reqs[1],
            Request::UnsealKeyring {
                user,
                have_password: true,
                auth_phase: false,
                ..
            } if user == "tester"
        ),
        "accepted reseal must still provide password evidence to UnsealKeyring: {reqs:?}"
    );
}

/// Session-phase `LoginPassword` delivery on a dual KDE + GNOME setup derives
/// the PBKDF2-HMAC-SHA512 KDE wallet key when `read_wallet_salt` returns a
/// salt and launches `irlume-kwallet-init` alongside `irlume-gkr-unlock
/// --password`. When `PAM_KWALLET5_LOGIN` is already set, KWallet stands down
/// while GNOME unlock still runs.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_login_password_dual_kde_gnome_unlocks_both_wallets() {
    let Some(mut h) = Harness::try_new("dual-login-password") else {
        return;
    };
    let salt_file = h.root.join("kdewallet.salt");
    let salt_bytes: Vec<u8> = (0..irlume_common::kwallet_wire::SALT_LEN as u8).collect();
    std::fs::write(&salt_file, &salt_bytes).unwrap();
    let kwallet_key_out = h.root.join("kwallet-key.bin");
    let kwallet_argv_out = h.root.join("kwallet-argv");
    let kwallet_helper = h.root.join("kwallet-dual-helper.sh");
    std::fs::write(
        &kwallet_helper,
        format!(
            "#!/bin/sh\n\
             unset LD_PRELOAD PAM_WRAPPER\n\
             if [ \"$1\" = --read-salt ]; then\n\
               cat '{}'\n\
               exit 0\n\
             fi\n\
             echo \"$*\" >> '{}'\n\
             cat > '{}'\n\
             echo '{FAKE_KWALLET_SOCK}'\n\
             exit 0\n",
            salt_file.display(),
            kwallet_argv_out.display(),
            kwallet_key_out.display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&kwallet_helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    h.set_kwallet_init(kwallet_helper);
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "detach"));

    let _log = serve(&h.socket, |req| match req {
        Request::UnsealKeyring { .. } => unsealed("kw-orig-pass-5518"),
        _ => Response::Error("unexpected request".into()),
    });
    gkr_service(&h, false);

    let (ok, out) = h.run("irlume-gkr", &["open_session"], "", None);
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "dual session delivery must open session: {out}");

    let expected_key =
        irlume_common::client::derive_kwallet_key(b"kw-orig-pass-5518", &salt_bytes).unwrap();
    assert_eq!(
        std::fs::read(&kwallet_key_out).unwrap_or_default(),
        expected_key.as_slice(),
        "irlume-kwallet-init must receive the exact PBKDF2-HMAC-SHA512 derived key"
    );
    assert_eq!(
        std::fs::read_to_string(&kwallet_argv_out).unwrap_or_default(),
        "tester\n"
    );
    assert_eq!(gkr_record(&h, "gkr-argv"), ["--password tester"]);

    // With PAM_KWALLET5_LOGIN already set, KWallet stands down while GNOME still unlocks.
    let _ = std::fs::remove_file(&kwallet_key_out);
    let _ = std::fs::remove_file(&kwallet_argv_out);
    for record in ["gkr-argv", "gkr-stdin", "gkr-waiter.pid"] {
        let _ = std::fs::remove_file(h.root.join(record));
    }
    h.write_service(
        "irlume-gkr-interlock",
        &[
            kwallet_env_line(&h, "/tmp/existing-kwallet.sock"),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-gkr-interlock", &["open_session"], "", None);
    kill_recorded(&h, "gkr-waiter.pid");
    assert!(ok, "interlock run must open session: {out}");
    assert!(
        !kwallet_argv_out.exists(),
        "PAM_KWALLET5_LOGIN interlock must suppress irlume-kwallet-init"
    );
    assert_eq!(gkr_record(&h, "gkr-argv"), ["--password tester"]);

    // When irlume-gkr-unlock --password skips cleanly (exit 0 on oo7 or absent
    // legacy login.keyring), PAM emits zero pam_syslog warnings while still
    // unlocking KWallet.
    let _ = std::fs::remove_file(&kwallet_key_out);
    let _ = std::fs::remove_file(&kwallet_argv_out);
    let skip_helper = h.root.join("gkr-unlock-skip.sh");
    std::fs::write(
        &skip_helper,
        "#!/bin/sh\nunset LD_PRELOAD PAM_WRAPPER\ncat >/dev/null\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&skip_helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    h.write_service(
        "other",
        &["auth", "account", "password", "session"]
            .map(|kind| format!("{kind} required pam_deny.so")),
    );
    let (ok, out, logged) = gnome_token_session(&h, &skip_helper);
    assert!(ok, "clean oo7/absent skip must open session: {out}");
    assert!(
        logged.is_empty(),
        "clean skip exit 0 must emit zero pam_syslog warnings: {logged:?}\n{out}"
    );
    assert_eq!(
        std::fs::read(&kwallet_key_out).unwrap_or_default(),
        expected_key.as_slice(),
        "KWallet must still unlock when GNOME helper skips cleanly"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_nested_attempt_marker_preserves_outer_credentials() {
    let Some(h) = Harness::try_new("nested-begin") else {
        return;
    };
    let reqs = serve(&h.socket, |req| match req {
        Request::ResealPassword { .. } => Response::PasswordResealed {
            armed: true,
            changed: false,
        },
        _ => Response::Error("no keyring delivery needed".into()),
    });
    h.write_service(
        "inner-fingerprint",
        &[
            h.auth_line("optional", "begin reseal service=inner-fingerprint"),
            "auth required pam_permit.so".into(),
        ],
    );
    h.write_service(
        "outer-login",
        &[
            h.auth_line("optional", "begin reseal service=outer-login"),
            format!("auth required {}", h.set_items.display()),
            h.auth_line("optional", "reseal"),
            "auth include inner-fingerprint".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "outer-login",
        &["authenticate", "open_session"],
        "",
        Some("synthetic-nested-password"),
    );
    assert!(
        ok,
        "nested marker must not erase this attempt's state: {out}"
    );
    assert!(
        matches!(reqs.lock().unwrap().first(), Some(Request::ResealPassword { password, .. }) if password.expose()==b"synthetic-nested-password")
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_gnome_stash_is_bound_to_pam_identity() {
    for change in ["user=someone-else", "service=another-login"] {
        let Some(mut h) = Harness::try_new(change) else {
            return;
        };
        let reqs = serve(&h.socket, |req| match req {
            Request::UnsealPassword { .. } => gnome_token(),
            _ => Response::Error("unexpected request".into()),
        });
        h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "exit3"));
        h.write_service(
            "irlume-bound-gnome",
            &[
                h.auth_line("sufficient", "unseal"),
                "auth required pam_deny.so".into(),
                format!(
                    "session [success=ok default=die] {} {change}",
                    wallet_token_guard(&h).display()
                ),
                format!("session optional {} reseal", h.module.display()),
                "session required pam_permit.so".into(),
            ],
        );
        let (ok, out) = h.run(
            "irlume-bound-gnome",
            &["authenticate", "open_session"],
            "\n",
            None,
        );
        assert!(
            ok,
            "keyring delivery cannot fail the surrounding session: {out}"
        );
        assert!(
            gkr_record(&h, "gkr-argv").is_empty(),
            "a changed identity cannot receive the old token"
        );
        assert!(matches!(
            reqs.lock().unwrap().as_slice(),
            [Request::UnsealPassword { .. }]
        ));
    }
    let Some(mut h) = Harness::try_new("bound-gnome-guard-stop") else {
        return;
    };
    let reqs = serve(&h.socket, |_| gnome_token());
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "exit3"));
    h.write_service(
        "irlume-bound-gnome-stop",
        &[
            "auth required pam_permit.so".into(),
            format!("session required {}", h.set_items.display()),
            format!(
                "session [success=ok default=die] {} service=another-login",
                wallet_token_guard(&h).display()
            ),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-bound-gnome-stop",
        &["authenticate", "open_session"],
        "",
        Some("synthetic-guard-reject"),
    );
    assert!(
        out.contains("successfully authenticated"),
        "guard-stop control must reach open_session: {out}"
    );
    assert!(
        out.contains("Cannot make/remove an entry for the specified session"),
        "guard-stop control must fail with the guard's session error: {out}"
    );
    assert!(
        !ok,
        "a failing identity guard must terminate the private session stack: {out}"
    );
    assert!(
        reqs.lock().unwrap().is_empty(),
        "the session reseal hook must not run after a failing identity guard"
    );
    assert!(
        gkr_record(&h, "gkr-argv").is_empty(),
        "a failing identity guard must deliver no token"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_gnome_stash_is_cleared_before_reauthentication() {
    let Some(mut h) = Harness::try_new("gnome-reauth") else {
        return;
    };
    let first = std::cell::Cell::new(true);
    let reqs = serve(&h.socket, move |req| match req {
        Request::UnsealPassword { .. } if first.replace(false) => gnome_token(),
        _ => Response::Error("no token on this attempt".into()),
    });
    h.set_gkr_unlock(write_gkr_fake_helper(&h.root, "exit3"));
    h.write_service(
        "irlume-gnome-reauth",
        &[
            h.auth_line("sufficient", "unseal"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-gnome-reauth",
        &["authenticate", "authenticate", "open_session"],
        "\n\n",
        None,
    );
    assert!(ok, "the fallback carries the second login: {out}");
    assert!(
        gkr_record(&h, "gkr-argv").is_empty(),
        "the previous attempt's token must be discarded"
    );
    assert_eq!(reqs.lock().unwrap().len(), 3);
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_failed_session_state_registration_makes_no_release() {
    let Some(h) = Harness::try_new("session-data-failure") else {
        return;
    };
    let reqs = serve(&h.socket, |_| gnome_token());
    gkr_service(&h, false);
    let preload = format!(
        "{}:{}",
        compile_pam_fixture(&h, "data_failure").display(),
        h.wrapper.display()
    );
    let (ok, out) = h.run_with_env(
        "irlume-gkr",
        &["open_session", "open_session"],
        "",
        None,
        &[("LD_PRELOAD", &preload), ("IRLUME_TEST_FAIL_PAM_DATA", "1")],
    );
    assert!(ok, "optional delivery must not break the session: {out}");
    assert!(
        reqs.lock().unwrap().is_empty(),
        "failed one-shot registration must not release credentials"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_deferred_wallet_survives_session_data_failure_without_requery() {
    let Some(mut h) = Harness::try_new("wallet-session-data-failure") else {
        return;
    };
    let reqs = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected second request".into()),
    });
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
    h.write_service(
        "irlume-failing-session-data",
        &[
            h.auth_line("sufficient", "unseal defer_wallet"),
            "auth required pam_deny.so".into(),
            format!(
                "session required {} fail-data",
                wallet_token_guard(&h).display()
            ),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let preload = format!(
        "{}:{}",
        compile_pam_fixture(&h, "data_failure").display(),
        h.wrapper.display()
    );
    let (ok, out) = h.run_with_env(
        "irlume-failing-session-data",
        &["authenticate", "open_session", "open_session"],
        "\n",
        None,
        &[("LD_PRELOAD", &preload)],
    );
    assert!(
        ok,
        "existing transaction state needs no fallible replacement: {out}"
    );
    assert_eq!(
        reqs.lock().unwrap().len(),
        1,
        "consumption cannot be lost when PAM data replacement fails"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "notready tester 56\ndeliver tester 56\n"
    );
}

/// A genuine face match on a cold login must not need a password just because
/// logind has not created the user's runtime directory during authentication.
/// The same key is delivered once when the session becomes ready, without a
/// second credential request. Exercise both generated greeter controls and an
/// intervening auth `reseal` on the substack success path.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_face_cold_login_delivers_in_session() {
    for (name, control, landing, auth_reseal) in [
        ("include", "sufficient", false, false),
        ("substack", "[success=1 default=ignore]", true, false),
        ("substack-reseal", "[success=1 default=ignore]", true, true),
    ] {
        let Some(mut h) = Harness::try_new(&format!("face-cold-{name}")) else {
            return;
        };
        let reqs = serve(&h.socket, |req| match req {
            Request::UnsealPassword { .. } => Response::PasswordUnsealed {
                secret: irlume_common::SecretBytes::new(vec![
                    0x42;
                    irlume_common::kwallet_wire::KEY_LEN
                ]),
                kind: irlume_common::KeyringSecretKind::KdeWalletKey,
                uid: None,
            },
            _ => Response::Error("unexpected second request".into()),
        });
        let log = h.root.join("deliveries.log");
        let counter = h.root.join("deliveries.count");
        h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "session"));
        let ready = h.root.join("make-session-ready.sh");
        std::fs::write(
            &ready,
            format!(
                "#!/bin/sh\nunset LD_PRELOAD PAM_WRAPPER\n: > '{}'\n",
                h.root.join("session-ready").display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&ready, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut lines = vec![
            h.auth_line(control, "unseal ondemand kr defer_wallet"),
            "auth required pam_deny.so".into(),
        ];
        if auth_reseal {
            lines.push(h.auth_line("[ignore=1 default=ignore]", "reseal"));
            lines.push("auth requisite pam_deny.so".into());
            lines.push("auth required pam_permit.so".into());
        } else if landing {
            lines.push("auth optional pam_permit.so".into());
        }
        lines.extend([
            "account required pam_permit.so".into(),
            format!("session required {}", wallet_token_guard(&h).display()),
            format!("session required pam_exec.so quiet {}", ready.display()),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ]);
        h.write_service("irlume-face-cold", &lines);
        let (ok, out) = h.run("irlume-face-cold", &["authenticate"], "\n", None);
        assert_eq!(
            std::fs::read_to_string(&log).unwrap_or_default(),
            "notready tester 56\n",
            "authentication must not retry delivery before the session: {out}"
        );
        assert!(ok, "a deferred key must allow the face grant: {out}");
        assert!(!h.root.join("session-ready").exists());
        std::fs::remove_file(&log).unwrap();
        reqs.lock().unwrap().clear();
        let (ok, out) = h.run(
            "irlume-face-cold",
            &[
                "authenticate",
                "acct_mgmt",
                "open_session",
                "close_session",
                "open_session",
            ],
            "\n",
            None,
        );
        let deliveries = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            deliveries.starts_with("notready tester 56\n"),
            "the regression must reach the not-ready helper: {out}"
        );
        assert!(
            ok,
            "cold face login must bypass the password fallback: {out}"
        );
        assert_eq!(
            deliveries, "notready tester 56\ndeliver tester 56\n",
            "the session must deliver the same key exactly once"
        );
        assert!(
            matches!(
                reqs.lock().unwrap().as_slice(),
                [Request::UnsealPassword { .. }]
            ),
            "a deferred face key must not require a second unseal"
        );
        if auth_reseal {
            std::fs::remove_file(h.root.join("session-ready")).unwrap();
            std::fs::remove_file(&log).unwrap();
            reqs.lock().unwrap().clear();
            h.write_service(
                "irlume-face-cold-reseal-probe",
                &[
                    h.auth_line(control, "unseal ondemand kr defer_wallet"),
                    "auth sufficient pam_permit.so".into(),
                    h.auth_line("[ignore=die default=ignore]", "reseal"),
                    "auth required pam_permit.so".into(),
                ],
            );
            let (probe_ok, probe_out) = h.run(
                "irlume-face-cold-reseal-probe",
                &["authenticate"],
                "\n",
                None,
            );
            assert!(
                !probe_ok,
                "negative control must deny when auth reseal is reached and returns IGNORE: {probe_out}"
            );
            assert_eq!(
                std::fs::read_to_string(&log).unwrap_or_default(),
                "notready tester 56\n",
                "negative control must reach the deferred face unseal line: {probe_out}"
            );
            assert!(
                matches!(
                    reqs.lock().unwrap().as_slice(),
                    [Request::UnsealPassword { .. }]
                ),
                "negative control must make one unseal request"
            );
        }
    }
}

#[test]
#[ignore = "needs pam_wrapper + pamtester + cc (CI installs them)"]
fn pamwrap_kde_wallet_deferred_key_is_bound_to_pam_identity() {
    for change in ["user=someone-else", "service=another-login"] {
        let Some(mut h) = Harness::try_new(change) else {
            return;
        };
        let reqs = serve(&h.socket, |req| match req {
            Request::UnsealPassword { .. } => Response::PasswordUnsealed {
                secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
                kind: irlume_common::KeyringSecretKind::KdeWalletKey,
                uid: None,
            },
            _ => Response::Error("unexpected second request".into()),
        });
        let log = h.root.join("deliveries.log");
        let counter = h.root.join("deliveries.count");
        h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
        h.write_service(
            "irlume-bound-wallet",
            &[
                h.auth_line("sufficient", "unseal defer_wallet"),
                "auth required pam_deny.so".into(),
                format!(
                    "session [success=ok default=die] {} {change}",
                    wallet_token_guard(&h).display()
                ),
                format!("session optional {} reseal", h.module.display()),
                "session required pam_permit.so".into(),
            ],
        );
        let (ok, out) = h.run(
            "irlume-bound-wallet",
            &["authenticate", "open_session"],
            "\n",
            None,
        );
        assert!(
            ok,
            "a rejected wallet delivery must not fail the session: {out}"
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "notready tester 56\n"
        );
        assert!(matches!(
            reqs.lock().unwrap().as_slice(),
            [Request::UnsealPassword { .. }]
        ));
    }
    let Some(mut h) = Harness::try_new("bound-wallet-guard-stop") else {
        return;
    };
    let reqs = serve(&h.socket, |_| Response::PasswordUnsealed {
        secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
        kind: irlume_common::KeyringSecretKind::KdeWalletKey,
        uid: None,
    });
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
    h.write_service(
        "irlume-bound-wallet-stop",
        &[
            "auth required pam_permit.so".into(),
            format!("session required {}", h.set_items.display()),
            format!(
                "session [success=ok default=die] {} service=another-login",
                wallet_token_guard(&h).display()
            ),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-bound-wallet-stop",
        &["authenticate", "open_session"],
        "",
        Some("synthetic-guard-reject"),
    );
    assert!(
        out.contains("successfully authenticated"),
        "guard-stop control must reach open_session: {out}"
    );
    assert!(
        out.contains("Cannot make/remove an entry for the specified session"),
        "guard-stop control must fail with the guard's session error: {out}"
    );
    assert!(
        !ok,
        "a failing identity guard must terminate the private session stack: {out}"
    );
    assert!(
        reqs.lock().unwrap().is_empty(),
        "the session reseal hook must not run after a failing identity guard"
    );
    assert!(
        !log.exists(),
        "a failing identity guard must not invoke the wallet helper"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_kde_wallet_deferred_key_is_cleared_on_reauthentication() {
    let Some(mut h) = Harness::try_new("face-reauth") else {
        return;
    };
    let first = std::cell::Cell::new(true);
    let reqs = serve(&h.socket, move |req| match req {
        Request::UnsealPassword { .. } if first.replace(false) => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("no release on second attempt".into()),
    });
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
    h.write_service(
        "irlume-reauth",
        &[
            h.auth_line("sufficient", "unseal defer_wallet"),
            "auth required pam_permit.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-reauth",
        &["authenticate", "authenticate", "open_session"],
        "\n\n",
        None,
    );
    assert!(
        ok,
        "the password stand-in must still carry the second attempt: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "notready tester 56\n"
    );
    assert_eq!(
        reqs.lock().unwrap().len(),
        3,
        "two auth requests and the session query, not stale delivery"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_kde_wallet_deferred_key_stands_down_for_vendor_wallet() {
    let Some(mut h) = Harness::try_new("face-vendor-wallet") else {
        return;
    };
    let reqs = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected second request".into()),
    });
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
    h.write_service(
        "irlume-face-vendor",
        &[
            h.auth_line("sufficient", "unseal defer_wallet"),
            "auth required pam_deny.so".into(),
            kwallet_env_line(&h, FAKE_KWALLET_SOCK),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-face-vendor",
        &["authenticate", "open_session", "open_session"],
        "\n",
        None,
    );
    assert!(ok, "the vendor wallet must keep its session: {out}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "notready tester 56\n"
    );
    assert!(matches!(
        reqs.lock().unwrap().as_slice(),
        [Request::UnsealPassword { .. }]
    ));
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_kde_wallet_deferred_key_is_not_delivered_after_account_denial() {
    let Some(mut h) = Harness::try_new("face-account-deny") else {
        return;
    };
    let _server = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));
    h.write_service(
        "irlume-face-account-deny",
        &[
            h.auth_line("sufficient", "unseal defer_wallet"),
            "auth required pam_deny.so".into(),
            "account required pam_deny.so".into(),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-face-account-deny",
        &["authenticate", "acct_mgmt", "open_session"],
        "\n",
        None,
    );
    assert!(!ok, "a face grant must not override account denial: {out}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "notready tester 56\n"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_legacy_wallet_helper_cannot_authorize_strict_deferral() {
    let Some(mut h) = Harness::try_new("legacy-wallet-contract") else {
        return;
    };
    let _server = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![0x42; 56]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });
    let helper = h.root.join("legacy-helper");
    let args = h.root.join("helper-args");
    std::fs::write(&helper, format!("#!/bin/sh\nprintf '%s\\n' \"$#\" \"$2\" > '{}'\n[ \"$#\" -eq 1 ] || exit 2\ncat >/dev/null\nexit 4\n", args.display())).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    h.set_kwallet_init(helper);
    h.write_service(
        "irlume-legacy-helper",
        &[
            h.auth_line("sufficient", "unseal defer_wallet"),
            "auth required pam_deny.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-legacy-helper", &["authenticate"], "\n", None);
    assert!(
        !ok,
        "a helper without the strict contract must fall back: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(args).unwrap(),
        "2\n--strict-runtime\n"
    );
}

#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them)"]
fn pamwrap_kde_wallet_defer_option_does_not_accept_delivery_failure() {
    for length in [55, 56, 57] {
        let Some(mut h) = Harness::try_new(&format!("face-failure-{length}")) else {
            return;
        };
        let _server = serve(&h.socket, move |req| match req {
            Request::UnsealPassword { .. } => Response::PasswordUnsealed {
                secret: irlume_common::SecretBytes::new(vec![0x42; length]),
                kind: irlume_common::KeyringSecretKind::KdeWalletKey,
                uid: None,
            },
            _ => Response::Error("unexpected request".into()),
        });
        let log = h.root.join("deliveries.log");
        let counter = h.root.join("deliveries.count");
        h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "fail"));
        h.write_service(
            "irlume-defer-failure",
            &[
                h.auth_line("sufficient", "unseal defer_wallet"),
                "auth required pam_deny.so".into(),
            ],
        );
        let (ok, out) = h.run("irlume-defer-failure", &["authenticate"], "\n", None);
        assert!(
            !ok,
            "malformed keys and helper failures cannot grant: {out}"
        );
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(logged, if length == 56 { "fail tester 56\n" } else { "" });
    }
}

/// Without `defer_wallet`, the face `unseal` path never defers a `NotReady`
/// wallet key: its result decides the login, so a not-ready helper on this path
/// is a plain failure. The `reseal` session line below then asks the daemon
/// once for the fingerprint lane's release; this mock refuses that request (as
/// an unarmed account's daemon would), the refusal delivers nothing, and the
/// helper log keeps exactly the face line's single not-ready attempt.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_face_unseal_is_not_deferred() {
    let Some(mut h) = Harness::try_new("kwallet-unseal-notready") else {
        return;
    };
    let _server = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![
                0x42;
                irlume_common::kwallet_wire::KEY_LEN
            ]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "cold"));

    h.write_service(
        "irlume-unseal-deny",
        &[
            h.auth_line("sufficient", "unseal"),
            "auth required pam_deny.so".into(),
        ],
    );
    let (ok, out) = h.run("irlume-unseal-deny", &["authenticate"], "\n", None);
    assert!(
        !ok,
        "a not-ready wallet key on the unseal path must not grant the login: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap_or_default(),
        "notready tester 56\n",
        "the helper must have been reached, or the refusal above proves nothing: {out}"
    );

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_file(&counter);

    h.write_service(
        "irlume-unseal-permit",
        &[
            h.auth_line("sufficient", "unseal"),
            "auth required pam_permit.so".into(),
            format!("session required {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-unseal-permit",
        &["authenticate", "open_session"],
        "\n",
        None,
    );
    assert!(ok, "the surrounding stack still carries the login: {out}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap_or_default(),
        "notready tester 56\n",
        "the unseal path never defers, and the session query this mock refuses \
         delivers nothing on top of it"
    );
}

/// A warm face `unseal` starts the wallet during auth and sets
/// `PAM_KWALLET5_LOGIN`. The session's release query must then report the
/// running wallet as the password evidence it is (`have_password`), so a
/// daemon that can skip the release answers KeyringUnlockNotNeeded and the
/// wallet the face line started is left alone: no second helper run, which
/// would unlink the first daemon's socket and orphan it.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_kde_wallet_face_then_keyring_starts_one_daemon() {
    let Some(mut h) = Harness::try_new("kwallet-face-keyring") else {
        return;
    };
    let reqs = serve(&h.socket, |req| match req {
        Request::UnsealPassword { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![
                0x42;
                irlume_common::kwallet_wire::KEY_LEN
            ]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        // The session query arrives flagged with the running-wallet
        // evidence; a real daemon skips the release for it.
        Request::UnsealKeyring { have_password, .. } if *have_password => {
            Response::KeyringUnlockNotNeeded
        }
        Request::UnsealKeyring { .. } => Response::PasswordUnsealed {
            secret: irlume_common::SecretBytes::new(vec![
                0x42;
                irlume_common::kwallet_wire::KEY_LEN
            ]),
            kind: irlume_common::KeyringSecretKind::KdeWalletKey,
            uid: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let log = h.root.join("deliveries.log");
    let counter = h.root.join("deliveries.count");
    h.set_kwallet_init(write_kde_fake_helper(&h.root, &log, &counter, "warm"));

    h.write_service(
        "irlume-face-keyring",
        &[
            h.auth_line("[success=1 default=ignore]", "unseal"),
            "auth requisite pam_deny.so".into(),
            "auth required pam_permit.so".into(),
            h.auth_line("optional", "keyring"),
            format!("session optional {} reseal", h.module.display()),
            "session required pam_permit.so".into(),
        ],
    );
    let (ok, out) = h.run(
        "irlume-face-keyring",
        &["authenticate", "open_session"],
        "\n",
        None,
    );
    assert!(
        ok,
        "the face line must carry the login past pam_deny, and the session must open: {out}"
    );
    let keyring_reqs: Vec<bool> = reqs
        .lock()
        .unwrap()
        .iter()
        .filter_map(|r| match r {
            Request::UnsealKeyring { have_password, .. } => Some(*have_password),
            _ => None,
        })
        .collect();
    assert_eq!(
        keyring_reqs,
        [true],
        "exactly one keyring request, from the session, reporting the wallet \
         the face line started"
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap_or_default(),
        "deliver tester 56\n",
        "only the face line's delivery runs; the skipped session release \
         starts no second daemon"
    );
}

/// #616 step 3: a denied verify whose situation is usability-shaped puts
/// ONE action-oriented line at the prompt, and the stack still cascades to
/// the password (IGNORE, no abort).
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_usability_situation_prompts_one_action_line() {
    let Some(h) = Harness::try_new("situation-prompt") else {
        return;
    };
    h.write_service("irlume-lock", &[h.auth_line("required", "")]);
    let _server = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => Response::AuthResult {
            granted: false,
            score: 0.10,
            live: false,
            reason: "no match".into(),
            declined_by_gesture: false,
            refused_by_policy: false,
            situation: "too far".into(),
            cause: None,
            tier: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (ok, out) = h.run("irlume-lock", &["authenticate"], "\n", None);
    assert!(!ok, "a denial must not authenticate: {out}");
    assert!(
        out.contains("irlume: come closer"),
        "the action wording reached the prompt: {out}"
    );
}

/// #1672: a denied verify whose situation is `soft lighting` puts ONE
/// action-oriented line at the prompt and still cascades to the password.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_soft_lighting_situation_prompts_one_action_line() {
    let Some(h) = Harness::try_new("situation-soft-lighting") else {
        return;
    };
    h.write_service("irlume-lock", &[h.auth_line("required", "")]);
    let _server = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => Response::AuthResult {
            granted: false,
            score: 0.0,
            live: false,
            reason: "no match".into(),
            declined_by_gesture: false,
            refused_by_policy: false,
            situation: "soft lighting".into(),
            cause: None,
            tier: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (ok, out) = h.run("irlume-lock", &["authenticate"], "\n", None);
    assert!(!ok, "a denial must not authenticate: {out}");
    assert!(
        out.contains(
            "irlume: lighting is too dim or soft; add light on your face or use your password"
        ),
        "the soft-lighting wording reached the prompt: {out}"
    );
    assert_eq!(
        out.matches("irlume: ").count(),
        1,
        "soft-lighting denial must emit exactly one irlume prompt line: {out}"
    );
}

/// The attacker-oracle split of #616 step 3: an attack-shaped situation
/// names NOTHING at the prompt. No cue name, no action wording, nothing a
/// presentation attacker could tune against; the numbers live in the
/// journal and diagnostic trace, root-visible.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_attack_situation_stays_silent_at_the_prompt() {
    let Some(h) = Harness::try_new("situation-silent") else {
        return;
    };
    h.write_service("irlume-lock", &[h.auth_line("required", "")]);
    let _server = serve(&h.socket, |req| match req {
        Request::Authenticate { .. } => Response::AuthResult {
            granted: false,
            score: 0.10,
            live: false,
            reason: "no match".into(),
            declined_by_gesture: false,
            refused_by_policy: false,
            situation: "spoof".into(),
            cause: None,
            tier: None,
        },
        _ => Response::Error("unexpected request".into()),
    });

    let (ok, out) = h.run("irlume-lock", &["authenticate"], "\n", None);
    assert!(!ok, "a denial must not authenticate: {out}");
    for absent in [
        "spoof",
        "glint",
        "look at the camera",
        "look directly at the camera",
        "come closer",
        "center your face",
        "add light",
        "lighting is too dim or soft",
    ] {
        assert!(
            !out.contains(absent),
            "an attack-shaped situation must name nothing at the prompt \
         ({absent} leaked): {out}"
        );
    }
}

/// Old gesture settings cannot add a prompt or prevent keyboard-confirmed face auth.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_removed_gesture_settings_do_not_change_privileged_confirmation() {
    let Some(h) = Harness::try_new("retired-gesture") else {
        return;
    };
    let _server = serve(&h.socket, |_| Response::AuthResult {
        granted: true,
        score: 0.9,
        live: true,
        reason: "match".into(),
        declined_by_gesture: false,
        refused_by_policy: false,
        situation: String::new(),
        cause: None,
        tier: None,
    });
    for service in ["sudo", "polkit-1"] {
        h.write_service(service, &[h.auth_line("required", "")]);
        for value in ["nod", "closure", "invalid"] {
            h.write_settings(Some(&format!(
                "service_gesture.{service}=1\nconsent_gesture={value}\n"
            )));
            let (ok, out) = h.run(service, &["authenticate"], "yes\n", None);
            assert!(ok && out.contains(FACE_INTENT_INFO), "{out}");
            for removed in [
                "nodding",
                "shake your head",
                "consent_gesture",
                "eye closure",
            ] {
                assert!(!out.contains(removed), "{out}");
            }
        }
    }
}

/// A bounded face attempt must return to a fresh password prompt without
/// granting or starting a second scan, on both desktop and privileged paths.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_authentication_deadline_keeps_fresh_password_fallback() {
    for (service, flags, consent) in [("kde", "unseal ondemand", "\n"), ("sudo", "", "yes\n")] {
        let Some(h) = Harness::try_new(&format!("deadline-{service}")) else {
            return;
        };
        let checker = h.token_checker("deadline", FIXED_TEST_TOKEN);
        h.write_service(
            service,
            &[
                h.auth_line("sufficient", flags),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
        let log = serve(&h.socket, |_| {
            Response::Error(irlume_common::Error::DeadlineExpired.to_string())
        });
        let (ok, out) = h.run(
            service,
            &["authenticate"],
            &format!("{consent}{FIXED_TEST_TOKEN}\n"),
            None,
        );
        assert!(
            ok,
            "expiry must reach a fresh password prompt: {service}: {out}"
        );
        assert!(!out.contains(FIXED_TEST_TOKEN));
        let requests = log.lock().unwrap();
        if service == "sudo" {
            assert!(matches!(
                requests.as_slice(),
                [Request::Health, Request::Authenticate { .. }]
            ));
        } else {
            assert!(matches!(
                requests.as_slice(),
                [Request::UnsealPassword { .. }]
            ));
        }
    }
}

// -------------------------------------------------------- camera contention

/// The guidance for a node whose holder the camera's scan could see. The same
/// text `camera_busy_error` builds in `crates/irlume-camera/src/lib.rs` and
/// the daemon's `named_holder_busy_wire` test helper carries: this crate
/// does not link the camera crate, so it cannot ask it.
const NAMED_HOLDER_STEPS: &str = concat!(
    "For irlumed, let it finish, then retry; otherwise close that app and retry. ",
    "If irlumed keeps holding it, please report it (`irlume support-report` says where)"
);

/// The guidance for a node whose holder the scan could not see, as in the
/// packaged unit (#207).
const UNSEEN_HOLDER_STEPS: &str = concat!(
    "Close the other app or let irlumed finish, then retry; ",
    "if it stays held, please report it (`irlume support-report` says where)"
);

/// Legacy prose `Response::Error` fallback reply for a camera lease timeout
/// (from an older daemon or non-structured error path) when another Irlume
/// operation holds the camera at the request's lease-acquisition deadline. It
/// names the kind of operation that holds the camera, and no process, path or
/// account.
fn camera_lease_reply() -> Response {
    Response::Error(
        irlume_common::Error::CameraUnavailable(
            "camera lease deadline expired; current owner: Enrollment".into(),
        )
        .to_string(),
    )
}

/// What it answers when the driver reports EBUSY and the holder scan saw the
/// process holding the node.
fn visible_holder_reply() -> Response {
    Response::Error(
        irlume_common::Error::CameraBusy(format!(
            "{NAMED_HOLDER_STEPS}. camera busy, in use by kamoso (pid 2567). /dev/video0."
        ))
        .to_string(),
    )
}

/// What it answers when the driver reports EBUSY and no holder is visible:
/// the packaged daemon cannot read another user's descriptors (#207).
fn unseen_holder_reply() -> Response {
    Response::Error(
        irlume_common::Error::CameraBusy(format!(
            "camera busy; `sudo fuser -v /dev/video0`. {UNSEEN_HOLDER_STEPS}."
        ))
        .to_string(),
    )
}

/// The three ways the camera can be taken from an attempt: another Irlume
/// operation still holds the lease, another application holds the node and is
/// named, or holds it unseen. Each must cost the person this one face attempt
/// and nothing else: no grant, no second face request, and the typed
/// password still authenticates, on the desktop and the privileged path.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_camera_contention_never_grants_and_keeps_the_password_fallback() {
    for (index, (held_by, reply)) in [
        ("held by another irlume operation", camera_lease_reply()),
        ("held by a named application", visible_holder_reply()),
        ("held by an unseen application", unseen_holder_reply()),
    ]
    .into_iter()
    .enumerate()
    {
        for (service, flags, consent, desktop) in [
            ("kde", "unseal ondemand", "\n", true),
            ("sudo", "", "yes\n", false),
        ] {
            let Some(h) = Harness::try_new(&format!("camera-contention-{index}-{service}")) else {
                return;
            };
            let reply = reply.clone();
            let checker = h.token_checker("camera-contention", FIXED_TEST_TOKEN);
            h.write_service(
                service,
                &[
                    h.auth_line("sufficient", flags),
                    format!(
                        "auth required pam_exec.so expose_authtok {}",
                        checker.display()
                    ),
                ],
            );
            // The busy error also answers sudo's preliminary Health, so
            // this exercises unknown health before the Authenticate reply.
            let log = serve(&h.socket, move |_| reply.clone());
            let assert_one_face_request = || {
                let mut requests = log.lock().unwrap();
                // For each transaction, a refused release never buys an
                // identity-only verify. Health is not a face request.
                let expected = if desktop {
                    matches!(requests.as_slice(), [Request::UnsealPassword { .. }])
                } else {
                    matches!(
                        requests.as_slice(),
                        [Request::Health, Request::Authenticate { .. }]
                    )
                };
                assert!(expected, "{service}: expected exactly one face request");
                requests.clear();
            };

            let (ok, out) = h.run(
                service,
                &["authenticate"],
                &format!("{consent}{FIXED_TEST_TOKEN}\n"),
                None,
            );
            assert!(
                ok,
                "a camera {held_by} must reach a fresh password prompt: {service}: {out}"
            );
            assert!(!out.contains(FIXED_TEST_TOKEN), "{out}");
            assert_one_face_request();

            // The same run with a wrong password must fail: the success above
            // was the password's, not a grant riding on the reply.
            let (ok, out) = h.run(
                service,
                &["authenticate"],
                &format!("{consent}{WRONG_TEST_TOKEN}\n"),
                None,
            );
            assert!(
                !ok,
                "a camera {held_by} granted without the password: {service}: {out}"
            );
            assert_one_face_request();
        }
    }
}

/// The lock screen's `wait` mode asks again after anything but a grant, and
/// stops at its budget: a camera that stays taken for the whole wait ends in
/// the password, not in a hang or a grant. The three replies take turns, so
/// each is retried rather than ending the loop or the stack. The lower bound
/// on the elapsed time is exact (`WAIT_BUDGET - WAIT_RETRY_GAP`), since the
/// loop keeps retrying whenever more than one retry gap remains and hands off
/// immediately once no further retry can start before the deadline; the upper
/// bound only catches a budget that grew. The pamtester run
/// itself sits under an outer deadline, so a wait that never ends fails here
/// in bounded time instead of holding the lane.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_lock_screen_wait_ends_at_its_budget_while_the_camera_is_taken() {
    const WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);
    const WAIT_RETRY_GAP: std::time::Duration = std::time::Duration::from_millis(400);
    let Some(h) = Harness::try_new("camera-contention-wait") else {
        return;
    };
    let checker = h.write_token_checker("camera-contention-wait", FIXED_TEST_TOKEN, true);
    let checked = checker.with_extension("passed");
    assert!(!checked.try_exists().unwrap());
    h.write_service(
        "irlume-lock",
        &[
            h.auth_line("sufficient", "wait"),
            format!(
                "auth required pam_exec.so expose_authtok {}",
                checker.display()
            ),
        ],
    );
    let replies = [
        camera_lease_reply(),
        visible_holder_reply(),
        unseen_holder_reply(),
    ];
    let reply_count = replies.len();
    let turn = std::cell::Cell::new(0);
    let log = serve(&h.socket, move |_| {
        let index = turn.get();
        turn.set((index + 1) % reply_count);
        replies[index].clone()
    });

    // An outer bound on the whole run, above the 30 s allowed below: a wait
    // that grew but still ends fails there, on its measured time, and only a
    // wait that never ends ends here.
    let outer = WAIT_BUDGET + Duration::from_secs(20);
    let started = Instant::now();
    let (ok, out) = match h.run_bounded(
        "irlume-lock",
        &["authenticate"],
        &format!("{FIXED_TEST_TOKEN}\n"),
        outer,
    ) {
        Ok(run) => run,
        Err(TimedOut(after)) => panic!(
            "pamtester did not exit and close its output within {after:?}. \
             Its process group was signaled and its leader reaped"
        ),
    };
    let took = started.elapsed();
    assert!(ok, "the wait must end in the password prompt: {out}");
    // A sufficient face grant skips the password checker and still makes
    // PAM succeed. Require the marker that proves the checker accepted it.
    assert!(
        checked.try_exists().unwrap(),
        "the password checker was bypassed"
    );
    assert!(!out.contains(FIXED_TEST_TOKEN), "{out}");
    assert!(
        took >= WAIT_BUDGET - WAIT_RETRY_GAP,
        "the wait ended before its budget minus one retry gap: {took:?}"
    );
    assert!(
        took < WAIT_BUDGET + std::time::Duration::from_secs(10),
        "the wait outran its budget: {took:?}"
    );

    // Every request was the same face request, each retry a whole one, and
    // all three replies were retried.
    let requests = log.lock().unwrap();
    assert!(
        requests.len() > reply_count,
        "the wait must keep asking: {} requests",
        requests.len()
    );
    assert!(requests
        .iter()
        .all(|request| matches!(request, Request::Authenticate { .. })));
}

/// Regression for slow replies in `wait` mode on both primary routes
/// (verify-only and unseal): each in-flight request must share the single 20 s
/// `WAIT_BUDGET` instead of receiving a fresh 25 s reply budget on a late retry.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_wait_mode_bounds_slow_primary_verify_and_unseal_replies_to_shared_budget() {
    use std::sync::Condvar;

    const WAIT_BUDGET: Duration = Duration::from_secs(20);
    const REPLY_DELAY: Duration = Duration::from_secs(14);
    let Some(h) = Harness::try_new("wait-slow-primary-budget") else {
        return;
    };

    for (label, args, expect_unseal) in [("verify", "wait", false), ("unseal", "unseal wait", true)]
    {
        let checker = h.write_token_checker(label, FIXED_TEST_TOKEN, true);
        let checked = checker.with_extension("passed");
        assert!(!checked.try_exists().unwrap());
        let service = format!("irlume-wait-slow-{label}");
        h.write_service(
            &service,
            &[
                h.auth_line("sufficient", args),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );

        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_srv = Arc::clone(&stop);
        let log = serve(&h.socket, move |_| {
            let (lock, cvar) = &*stop_srv;
            let guard = lock.lock().unwrap();
            let _ = cvar.wait_timeout_while(guard, REPLY_DELAY, |stopped| !*stopped);
            if expect_unseal {
                Response::Error("no match".into())
            } else {
                camera_lease_reply()
            }
        });

        let outer = WAIT_BUDGET + Duration::from_secs(20);
        let started = Instant::now();
        let (ok, out) = match h.run_bounded(
            &service,
            &["authenticate"],
            &format!("{FIXED_TEST_TOKEN}\n"),
            outer,
        ) {
            Ok(run) => run,
            Err(TimedOut(after)) => {
                let (lock, cvar) = &*stop;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
                panic!("{label}: pamtester timed out after {after:?}");
            }
        };
        let took = started.elapsed();

        {
            let (lock, cvar) = &*stop;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let requests = log.lock().unwrap().clone();
        drop(log);

        assert!(
            ok,
            "{label}: slow wait must fall back to password prompt: {out}"
        );
        assert!(
            checked.try_exists().unwrap(),
            "{label}: password checker was bypassed"
        );
        assert!(!out.contains(FIXED_TEST_TOKEN), "{label}: {out}");
        assert!(
            took >= Duration::from_secs(19),
            "{label}: wait ended prematurely before budget: {took:?}"
        );
        assert!(
            took < WAIT_BUDGET + Duration::from_secs(4),
            "{label}: slow second reply overran the 20 s shared wait budget: {took:?}"
        );
        assert_eq!(
            requests.len(),
            2,
            "{label}: expected first reply + one bounded retry, got {} requests",
            requests.len()
        );
        if expect_unseal {
            assert!(requests
                .iter()
                .all(|req| matches!(req, Request::UnsealPassword { .. })));
        } else {
            assert!(requests
                .iter()
                .all(|req| matches!(req, Request::Authenticate { .. })));
        }
    }
}

/// Terminal operational outcomes (`LidClosed`, `PrivacyShutter`,
/// `StartupTimedOut`, `DeadlineExpired`, `EnrollmentWaitExhausted`) stop
/// `wait` mode after one attempt and fall back to the password without
/// waiting out `WAIT_BUDGET`, while `LidClosed` suppresses noisy `irlume:`
/// info prompts. Conversely, structured `CameraBusy` / `CameraInUse` and any
/// other setup failure (`OperationFailed` with `SetupUnavailable`) keep
/// retrying inside `wait` mode.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_wait_mode_stops_early_on_terminal_outcomes_and_retries_camera_in_use() {
    use irlume_common::{OperationErrorCode, OutcomeCause};

    let cases: &[(&str, Response, bool)] = &[
        (
            "lid-closed",
            Response::AuthResult {
                granted: false,
                score: 0.0,
                live: false,
                reason: "laptop lid is closed".into(),
                refused_by_policy: false,
                declined_by_gesture: false,
                tier: None,
                // Even if a situation label were present, LidClosed suppresses
                // pamh.info so password fallback stays quiet.
                situation: "unavailable".into(),
                cause: Some(OutcomeCause::LidClosed),
            },
            true,
        ),
        (
            "privacy-shutter",
            Response::OperationError {
                code: OperationErrorCode::OperationFailed,
                retryable: false,
                cause: Some(OutcomeCause::PrivacyShutter),
            },
            false,
        ),
        (
            "startup-timed-out",
            Response::OperationError {
                code: OperationErrorCode::StartupTimedOut,
                retryable: false,
                cause: Some(OutcomeCause::StartupTimedOut),
            },
            false,
        ),
        (
            "deadline-expired",
            Response::OperationError {
                code: OperationErrorCode::DeadlineExpired,
                retryable: false,
                cause: Some(OutcomeCause::TimedOut),
            },
            false,
        ),
        (
            "enrollment-wait-exhausted",
            Response::OperationError {
                code: OperationErrorCode::EnrollmentWaitExhausted,
                retryable: false,
                cause: Some(OutcomeCause::SetupUnavailable),
            },
            false,
        ),
    ];

    for (tag, reply, check_silent_info) in cases {
        let Some(h) = Harness::try_new(&format!("wait-terminal-{tag}")) else {
            return;
        };
        let checker =
            h.write_token_checker(&format!("wait-terminal-{tag}"), FIXED_TEST_TOKEN, true);
        let checked = checker.with_extension("passed");
        h.write_service(
            "irlume-lock",
            &[
                h.auth_line("sufficient", "wait"),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
        let reply = reply.clone();
        let log = serve(&h.socket, move |_| reply.clone());
        let started = Instant::now();
        let (ok, out) = h.run(
            "irlume-lock",
            &["authenticate"],
            &format!("{FIXED_TEST_TOKEN}\n"),
            None,
        );
        let took = started.elapsed();
        assert!(ok, "{tag}: must fall back to password: {out}");
        assert!(
            checked.try_exists().unwrap(),
            "{tag}: password checker must have run"
        );
        assert!(
            took < Duration::from_secs(5),
            "{tag}: terminal outcome must stop wait early, took {took:?}"
        );
        if *check_silent_info {
            assert!(
                !out.contains("irlume:"),
                "{tag}: LidClosed must suppress pamh.info prompt: {out}"
            );
        }
        let reqs = log.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "{tag}: terminal outcome must not retry in wait mode: {reqs:?}"
        );
        assert!(matches!(
            reqs[0],
            Request::Authenticate {
                structured_errors: true,
                ..
            }
        ));
    }

    // Structured CameraBusy / CameraInUse must NOT stop wait mode early:
    // a subsequent attempt inside the wait window succeeds.
    let Some(h) = Harness::try_new("wait-camera-in-use-retries") else {
        return;
    };
    h.write_service(
        "irlume-lock",
        &[
            h.auth_line("sufficient", "wait"),
            "auth required pam_deny.so".into(),
        ],
    );
    let count = AtomicUsize::new(0);
    let log = serve(&h.socket, move |_| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            Response::OperationError {
                code: OperationErrorCode::CameraBusy,
                retryable: true,
                cause: Some(OutcomeCause::CameraInUse),
            }
        } else {
            grant()
        }
    });
    let (ok, out) = h.run("irlume-lock", &["authenticate"], "", None);
    assert!(
        ok,
        "CameraInUse must retry inside wait mode and grant on retry: {out}"
    );
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "wait mode must retry after CameraInUse: {reqs:?}"
    );
    drop(reqs);

    // Any other setup failure, such as an unreadable enrollment, keeps
    // retrying: only the exhausted enrollment wait is terminal.
    let Some(h) = Harness::try_new("wait-setup-unavailable-retries") else {
        return;
    };
    h.write_service(
        "irlume-lock",
        &[
            h.auth_line("sufficient", "wait"),
            "auth required pam_deny.so".into(),
        ],
    );
    let count = AtomicUsize::new(0);
    let log = serve(&h.socket, move |_| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            Response::OperationError {
                code: OperationErrorCode::OperationFailed,
                retryable: false,
                cause: Some(OutcomeCause::SetupUnavailable),
            }
        } else {
            grant()
        }
    });
    let (ok, out) = h.run("irlume-lock", &["authenticate"], "", None);
    assert!(
        ok,
        "a generic setup failure must retry inside wait mode and grant on retry: {out}"
    );
    let reqs = log.lock().unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "wait mode must retry after a generic setup failure: {reqs:?}"
    );
}

/// Armed greeters (`unseal` / `unseal ondemand` / `unseal wait`):
/// (a) `Response::UnsealDenied` with a usability situation emits the exact
/// numbers-free `irlume:` prompt via `pamh.info`, while attack-shaped
/// situations and `LidClosed` stay silent, and no `UnsealDenied` triggers an
/// `Authenticate` fallback;
/// (b) `unseal wait` stops immediately on terminal causes (`LidClosed`,
/// `PrivacyShutter`, `StartupTimedOut`) and terminal `OperationError` codes,
/// while retrying on non-terminal causes (`NoFace`, `CameraBusy`) and legacy
/// `Response::Error`.
#[test]
#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]
fn pamwrap_unseal_denial_emits_situation_prompt_and_stops_wait_on_terminal_causes() {
    use irlume_common::{OperationErrorCode, OutcomeCause};

    // (a) Usability prompt emitted; attack-shaped and LidClosed stay silent;
    // never falls back to Authenticate on `unseal ondemand`.
    let prompt_cases: &[(&str, Response, Option<&str>)] = &[
        (
            "too-dark",
            Response::UnsealDenied {
                reason: "face not granted: too dark".into(),
                situation: "too dark".into(),
                cause: Some(OutcomeCause::NoFace),
            },
            Some("irlume: it is too dark to see your face; add light"),
        ),
        (
            "spoof-silent",
            Response::UnsealDenied {
                reason: "face not granted: liveness refused".into(),
                situation: "spoof".into(),
                cause: Some(OutcomeCause::LivenessRefused),
            },
            None,
        ),
        (
            "lid-closed-silent",
            Response::UnsealDenied {
                reason: "face not granted: laptop lid is closed".into(),
                situation: "unavailable".into(),
                cause: Some(OutcomeCause::LidClosed),
            },
            None,
        ),
        (
            "legacy-error",
            Response::Error("face not granted: legacy daemon".into()),
            None,
        ),
    ];
    for (tag, reply, expected_info) in prompt_cases {
        let Some(h) = Harness::try_new(&format!("unseal-prompt-{tag}")) else {
            return;
        };
        h.write_service(
            "plasmalogin",
            &[
                h.auth_line("sufficient", "unseal ondemand"),
                "auth required pam_deny.so".into(),
            ],
        );
        let reply = reply.clone();
        let log = serve(&h.socket, move |req| match req {
            Request::UnsealPassword { .. } => reply.clone(),
            Request::Authenticate { .. } => grant(),
            _ => Response::Error("unexpected request".into()),
        });
        let (ok, out) = h.run("plasmalogin", &["authenticate"], "\n", None);
        assert!(!ok, "{tag}: denied unseal must cascade to password: {out}");
        match expected_info {
            Some(line) => assert!(out.contains(line), "{tag}: expected {line:?} in {out}"),
            None => assert!(
                !out.contains("irlume:"),
                "{tag}: must not emit irlume info line: {out}"
            ),
        }
        let reqs = log.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "{tag}: unseal denial must not trigger Authenticate fallback: {reqs:?}"
        );
        assert!(matches!(
            reqs[0],
            Request::UnsealPassword {
                structured_errors: true,
                ..
            }
        ));
    }

    // (b) `unseal wait` stops immediately on terminal causes and terminal
    // OperationError codes without waiting out WAIT_BUDGET.
    let terminal_cases: &[(&str, Response, bool)] = &[
        (
            "lid-closed",
            Response::UnsealDenied {
                reason: "face not granted: laptop lid is closed".into(),
                situation: "unavailable".into(),
                cause: Some(OutcomeCause::LidClosed),
            },
            true,
        ),
        (
            "privacy-shutter",
            Response::UnsealDenied {
                reason: "face not granted: privacy shutter closed".into(),
                situation: "unavailable".into(),
                cause: Some(OutcomeCause::PrivacyShutter),
            },
            false,
        ),
        (
            "startup-timed-out-denied",
            Response::UnsealDenied {
                reason: "face not granted: camera startup timed out".into(),
                situation: "timed out".into(),
                cause: Some(OutcomeCause::StartupTimedOut),
            },
            false,
        ),
        (
            "startup-timed-out-error",
            Response::OperationError {
                code: OperationErrorCode::StartupTimedOut,
                retryable: false,
                cause: Some(OutcomeCause::StartupTimedOut),
            },
            false,
        ),
        (
            "unseal-unavailable",
            Response::UnsealUnavailable {
                reason: "no sealed password for 'alice': run `irlume keyring arm`".into(),
            },
            true,
        ),
    ];
    for (tag, reply, check_silent) in terminal_cases {
        let Some(h) = Harness::try_new(&format!("unseal-wait-term-{tag}")) else {
            return;
        };
        let checker = h.write_token_checker(&format!("uw-term-{tag}"), FIXED_TEST_TOKEN, true);
        let checked = checker.with_extension("passed");
        h.write_service(
            "irlume-unseal-wait",
            &[
                h.auth_line("sufficient", "unseal wait"),
                format!(
                    "auth required pam_exec.so expose_authtok {}",
                    checker.display()
                ),
            ],
        );
        let reply = reply.clone();
        let log = serve(&h.socket, move |_| reply.clone());
        let started = Instant::now();
        let (ok, out) = h.run(
            "irlume-unseal-wait",
            &["authenticate"],
            &format!("{FIXED_TEST_TOKEN}\n"),
            None,
        );
        let took = started.elapsed();
        assert!(ok, "{tag}: must fall back to password: {out}");
        assert!(checked.try_exists().unwrap(), "{tag}: password checker ran");
        assert!(
            took < Duration::from_secs(5),
            "{tag}: terminal cause must stop unseal wait early, took {took:?}"
        );
        if *check_silent {
            assert!(
                !out.contains("irlume:"),
                "{tag}: silent terminal cause must not emit prompt: {out}"
            );
        }
        let reqs = log.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "{tag}: terminal cause must not retry in unseal wait: {reqs:?}"
        );
    }

    // Non-terminal UnsealDenied (NoFace) and legacy Response::Error keep
    // retrying in `unseal wait` until a later scan succeeds.
    for (tag, first_reply) in [
        (
            "no-face",
            Response::UnsealDenied {
                reason: "face not granted: no face".into(),
                situation: "no face".into(),
                cause: Some(OutcomeCause::NoFace),
            },
        ),
        ("legacy-error", Response::Error("face not granted".into())),
    ] {
        let Some(h) = Harness::try_new(&format!("unseal-wait-retry-{tag}")) else {
            return;
        };
        h.write_service(
            "irlume-unseal-retry",
            &[
                h.auth_line("sufficient", "unseal wait"),
                "auth required pam_deny.so".into(),
            ],
        );
        let count = AtomicUsize::new(0);
        let log = serve(&h.socket, move |_| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                first_reply.clone()
            } else {
                unsealed("hunter2")
            }
        });
        let (ok, out) = h.run("irlume-unseal-retry", &["authenticate"], "", None);
        assert!(
            ok,
            "{tag}: non-terminal failure must retry and grant: {out}"
        );
        assert_eq!(
            log.lock().unwrap().len(),
            2,
            "{tag}: expected initial failure plus successful retry"
        );
    }
}

// ------------------------------------------------- the bounded run's own proof

/// The state letter of a process in `/proc/<pid>/stat`, or `None` when there
/// is no such process: one that was reaped, or never ran. `Z` is a process
/// that died and waits for its parent to reap it. A reap before the open
/// fails it with ENOENT; one between the open and the read fails the read
/// with ESRCH (#1476).
fn process_state(pid: u32) -> io::Result<Option<char>> {
    process_state_from(std::fs::read_to_string(format!("/proc/{pid}/stat")))
}

/// `process_state` on the result of reading a `/proc/<pid>/stat` file.
fn process_state_from(read: io::Result<String>) -> io::Result<Option<char>> {
    let stat = match read {
        Ok(stat) => stat,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        Err(err) => return Err(err),
    };
    stat.rsplit_once(')')
        .and_then(|(_, after)| after.trim_start().chars().next())
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing fixture process state"))
}

/// A process reaped after its stat file opened fails the read with ESRCH
/// (`proc_single_show` in `fs/proc/base.c`), not ENOENT; both mean gone.
/// Every other error still reaches the caller, and a stat line still parses.
#[test]
fn pamwrap_fixture_process_state_treats_a_reaped_process_as_gone() {
    let os = io::Error::from_raw_os_error;
    assert_eq!(process_state_from(Err(os(libc::ESRCH))).unwrap(), None);
    assert_eq!(process_state_from(Err(os(libc::ENOENT))).unwrap(), None);
    for errno in [libc::EACCES, libc::EIO] {
        let err = process_state_from(Err(os(errno))).expect_err("other errors stay fatal");
        assert_eq!(err.raw_os_error(), Some(errno));
    }
    assert_eq!(
        process_state_from(Ok("42 (sl) eep) S 1 42".to_owned())).unwrap(),
        Some('S')
    );
    let err = process_state_from(Ok("42 (sh".to_owned())).expect_err("no state letter");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

/// Both processes outlive the test deadline even if only one is killed.
/// Finite sleeps limit their lifetimes if the runner's cleanup regresses.
fn hanging_fixture(ids: &Path) -> Command {
    let mut command = Command::new("sh");
    command
        .args([
            "-c",
            "sleep 15 & echo \"$$ $!\" > \"$1\"; exec sleep 15",
            "sh",
        ])
        .arg(ids)
        .process_group(0);
    command
}

fn fixture_pid_file(name: &str) -> PathBuf {
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = std::env::temp_dir().join(format!("irlume-pamwrap-{name}-{}", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .expect("create a private fixture pid file");
    path
}

fn fixture_pids(path: &Path) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string(path).ok()?;
    let (leader, child) = text.trim().split_once(' ')?;
    Some((leader.parse().ok()?, child.parse().ok()?))
}

fn assert_fixture_stopped(leader: u32, child: u32) {
    assert_eq!(
        process_state(leader).expect("read fixture leader state"),
        None,
        "fixture leader was not reaped"
    );
    // SIGKILL delivery is asynchronous; only init can reap the orphan.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let state = process_state(child).expect("read fixture child state");
        if matches!(state, None | Some('Z')) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "fixture child is still running: {state:?}"
        );
        std::thread::sleep(FIXTURE_POLL);
    }
}

/// What the bounded run returns for a fixture that exits in time: its exit
/// status, both output streams and the input it read, as `Harness::run`
/// reports them. `sh` stands in for pamtester; no PAM stack takes part.
#[test]
fn pamwrap_bounded_run_keeps_the_output_of_a_fixture_that_exits() {
    let mut command = Command::new("sh");
    command.args([
        "-c",
        "IFS= read -r line; printf 'out:%s\\n' \"$line\"; printf 'err\\n' >&2; exit 3",
    ]);
    let output = run_bounded(command, b"fixed-input\n", Duration::from_secs(5))
        .expect("the fixture exits long before the bound");
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "out:fixed-input\n");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "err\n");
    assert_eq!(
        combined_output(&output),
        (false, "out:fixed-input\nerr\n".to_owned())
    );
}

#[test]
fn pamwrap_bounded_run_times_out_when_a_descendant_keeps_output_open() {
    let ids = fixture_pid_file("output-holder");
    let mut command = Command::new("sh");
    // The shell exits immediately, but sleep inherits both writers. Its
    // finite lifetime also bounds this test if the runner regresses.
    command
        .args(["-c", "sleep 8 & echo \"$$ $!\" > \"$1\"; exit 3", "sh"])
        .arg(&ids);
    let limit = Duration::from_secs(1);
    let started = Instant::now();
    let outcome = run_bounded(command, b"", limit);
    let took = started.elapsed();
    let pids = fixture_pids(&ids);
    std::fs::remove_file(&ids).expect("remove the private fixture pid file");

    assert!(
        matches!(outcome, Err(TimedOut(after)) if after == limit),
        "the open pipes must time out even though the leader exited: {outcome:?} after {took:?}"
    );
    assert!(took >= limit && took < Duration::from_secs(4), "{took:?}");
    let (leader, descendant) = pids.expect("the fixture reports its ids");
    assert_fixture_stopped(leader, descendant);
}

/// The outer bound is real, and its cleanup reaches the fixture's children.
/// `sh` and `sleep` stand in for pamtester and a `pam_exec` command or a
/// helper it left running; no PAM stack takes part. The control comes first:
/// the leader killed on its own, which is all `Child::kill` does, leaves that
/// child alive. Then the bounded run meets the same fixture.
#[test]
fn pamwrap_bounded_run_ends_a_fixture_that_never_exits_with_its_child() {
    let control_ids = fixture_pid_file("leader-only-kill");
    let mut leader = hanging_fixture(&control_ids)
        .spawn()
        .expect("spawn the control fixture");
    let deadline = Instant::now() + Duration::from_secs(5);
    let control = (|| {
        let (control, child) = loop {
            if let Some(pids) = fixture_pids(&control_ids) {
                break pids;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(FIXTURE_POLL);
        };
        leader.kill().ok()?;
        while !fixture_exited(&leader).ok()? {
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(FIXTURE_POLL);
        }
        Some((control, child, process_state(child)))
    })();
    // Check the leader-only result after cleanup, even on control failure.
    stop_fixture(&mut leader);
    std::fs::remove_file(&control_ids).unwrap();
    let (control, child, state) = control.expect("control reports both pids and leader exits");
    let state = state.expect("read control child state");
    assert!(
        matches!(state, Some('S') | Some('R')),
        "killing the leader alone must leave its child running, found {state:?}"
    );
    assert_fixture_stopped(control, child);

    let ids = fixture_pid_file("bounded-kill");
    let limit = Duration::from_millis(500);
    let started = Instant::now();
    let outcome = run_bounded(hanging_fixture(&ids), b"", limit);
    let took = started.elapsed();
    let pids = fixture_pids(&ids);
    std::fs::remove_file(&ids).unwrap();
    let (leader, child) = pids.expect("the fixture reports its ids");
    match outcome {
        Err(TimedOut(after)) => assert_eq!(after, limit),
        Ok(output) => panic!("a fixture that never exits was reported as exited: {output:?}"),
    }
    assert!(
        took >= limit,
        "the bound ended before its deadline: {took:?}"
    );
    assert!(
        took < limit + Duration::from_secs(5),
        "the bound took too long to end the fixture: {took:?}"
    );
    assert_fixture_stopped(leader, child);
}

/// Keep Unix socket test directories under `/tmp` when `TMPDIR` is deep:
/// `sun_path` caps a Unix socket path at 108 bytes and CI/scratch `TMPDIR`s
/// can exceed it.
fn short_temp_dir() -> PathBuf {
    let base = std::env::temp_dir();
    if base.as_os_str().len() > 60 {
        PathBuf::from("/tmp")
    } else {
        base
    }
}

#[test]
fn mock_server_records_request_before_responder_panic_and_propagates_it() {
    let dir = short_temp_dir().join(format!("irlume-pam-mock-panic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("daemon.sock");

    // Verify that dropping the guard propagates responder panics and that the
    // request log already recorded the incoming request before the panic.
    let server = serve(&sock, |_| panic!("deliberate responder failure"));
    let log = Arc::clone(&server);
    let mut client = UnixStream::connect(&sock).unwrap();
    client.write_all(b"\"Ping\"\n").unwrap();
    let _ = client.shutdown(std::net::Shutdown::Write);
    // Wait for the server thread to handle the request and unwind on EOF.
    let mut drain = [0u8; 16];
    let _ = client.read(&mut drain);
    drop(client);

    let recorded = log.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        1,
        "request must be logged before invoking the responder"
    );
    assert!(matches!(recorded[0], Request::Ping));

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        drop(server);
    }));
    assert!(
        panicked.is_err(),
        "dropping MockServer must propagate a responder panic to the parent test"
    );

    // Explicit `stop_catching_panic` returns Err for callers that inspect panics.
    let server = serve(&sock, |_| panic!("caught responder failure"));
    let mut client = UnixStream::connect(&sock).unwrap();
    client.write_all(b"\"Ping\"\n").unwrap();
    let mut drain = [0u8; 16];
    let _ = client.read(&mut drain);
    drop(client);
    assert!(
        server.stop_catching_panic().is_err(),
        "stop_catching_panic must surface the responder panic"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mock_servers_terminate_threads_and_release_fds_across_repeated_lifecycles() {
    let dir = short_temp_dir().join(format!("irlume-pam-mock-reap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("daemon.sock");

    for round in 0..16 {
        let s = serve(&sock, |_| Response::Pong);
        let s_exited = s.exit_flag();
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(b"\"Ping\"\n").unwrap();
        let mut line = String::new();
        BufReader::new(&c).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "\"Pong\"");
        assert_eq!(s.lock().unwrap().len(), 1);
        // Unlinking the socket before drop must not prevent teardown or hang.
        if round % 2 == 0 {
            let _ = std::fs::remove_file(&sock);
        }
        drop(s);
        assert!(
            s_exited.load(Ordering::Acquire),
            "serve thread must exit before MockServer::drop returns"
        );

        let g = serve_garbage(&sock);
        let g_exited = g.exit_flag();
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(b"\"Ping\"\n").unwrap();
        let mut line = String::new();
        BufReader::new(&c).read_line(&mut line).unwrap();
        assert!(line.contains("segfault"));
        drop(g);
        assert!(
            g_exited.load(Ordering::Acquire),
            "serve_garbage thread must exit before MockServer::drop returns"
        );

        let tc = serve_then_close(&sock);
        let tc_exited = tc.exit_flag();
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(b"\"Ping\"\n").unwrap();
        let mut buf = [0u8; 8];
        let _ = c.read(&mut buf);
        assert_eq!(tc.load(Ordering::SeqCst), 1);
        drop(tc);
        assert!(
            tc_exited.load(Ordering::Acquire),
            "serve_then_close thread must exit before MockServer::drop returns"
        );

        let tr = serve_then_reset(&sock);
        let tr_exited = tr.exit_flag();
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(b"\"Ping\"\n").unwrap();
        let mut buf = [0u8; 8];
        let _ = c.read(&mut buf);
        assert_eq!(tr.load(Ordering::SeqCst), 1);
        drop(tr);
        assert!(
            tr_exited.load(Ordering::Acquire),
            "serve_then_reset thread must exit before MockServer::drop returns"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
