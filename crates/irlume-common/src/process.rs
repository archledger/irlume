// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Bounded output collection for short observation helpers, and the one
//! process-wide setting a program must make before anything else starts.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_OUTPUT: usize = 64 * 1024;
const MAX_CHILDREN: usize = 32;
const MAX_INPUT: usize = 4096;
static BUDGET: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

/// Collect a short helper's output within one observation deadline.
///
/// Standard input is closed and combined output is limited to 64 KiB. On any
/// failure the direct child is killed and reaped by one shared polling reaper
/// if the kernel has not yet completed its exit. At most 32 children, including
/// pending reaps, are admitted per process. No unbounded wait occurs on the
/// caller. Callers retain control of executable, arguments and environment.
///
/// # Errors
/// Returns spawn/I/O errors, `TimedOut` on expiry, or `InvalidData` when output
/// exceeds the limit, or `WouldBlock` when the child budget is exhausted.
/// A nonzero helper exit is returned in `Output::status`.
pub fn output_until(command: &mut Command, deadline: Instant) -> io::Result<Output> {
    output_with_budget(
        command,
        deadline,
        Arc::clone(BUDGET.get_or_init(Default::default)),
        MAX_OUTPUT,
    )
}

/// Like [`output_until`], but raises or lowers the combined stdout + stderr
/// byte cap to `max_output` for structured JSON helpers whose valid output
/// exceeds 64 KiB (such as OCI-based `rpm-ostree status --json`).
///
/// # Errors
/// Returns the spawn, timeout, output-limit (`InvalidData`), and child-budget
/// (`WouldBlock`) errors described by [`output_until`].
pub fn output_until_with_limit(
    command: &mut Command,
    deadline: Instant,
    max_output: usize,
) -> io::Result<Output> {
    output_with_budget(
        command,
        deadline,
        Arc::clone(BUDGET.get_or_init(Default::default)),
        max_output,
    )
}

/// Collect helper output while supplying at most 4096 bytes through private stdin.
/// Input writes and output reads share one deadline; stdin closes after delivery.
///
/// # Errors
/// Returns the observation errors of [`output_until`], stdin write errors, or
/// `InvalidInput` if the request exceeds 4096 bytes.
pub fn output_with_input_until(
    command: &mut Command,
    input: &[u8],
    deadline: Instant,
) -> io::Result<Output> {
    output_with_budget_and_input(
        command,
        input,
        deadline,
        Arc::clone(BUDGET.get_or_init(Default::default)),
        None,
        None,
        MAX_OUTPUT,
    )
}

fn output_with_budget(
    command: &mut Command,
    deadline: Instant,
    budget: Arc<AtomicUsize>,
    max_output: usize,
) -> io::Result<Output> {
    output_with_budget_and_input(command, &[], deadline, budget, None, None, max_output)
}

/// Observe a short helper with an explicitly supplied stdin descriptor.
///
/// The caller owns the descriptor's input protocol and must arrange EOF or a
/// bounded exchange. Child observation/reaping and output limits are unchanged.
///
/// # Errors
/// Returns the spawn, output, resource-budget and deadline errors described by
/// [`output_until`]. No input data is placed in command-line arguments.
pub fn output_with_stdin_until(
    command: &mut Command,
    stdin: Stdio,
    deadline: Instant,
) -> io::Result<Output> {
    output_with_budget_and_input(
        command,
        &[],
        deadline,
        Arc::clone(BUDGET.get_or_init(Default::default)),
        Some(stdin),
        None,
        MAX_OUTPUT,
    )
}

/// Like [`output_with_stdin_until`], but polls `cancelled` and terminates the
/// helper early (returning `ErrorKind::Interrupted`) if cancellation fires.
///
/// # Errors
/// Returns the errors of [`output_with_stdin_until`], or `Interrupted` if
/// `cancelled` returns `true` before the helper completes.
pub fn output_with_stdin_until_or_cancel(
    command: &mut Command,
    stdin: Stdio,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<Output> {
    output_with_budget_and_input(
        command,
        &[],
        deadline,
        Arc::clone(BUDGET.get_or_init(Default::default)),
        Some(stdin),
        Some(cancelled),
        MAX_OUTPUT,
    )
}

fn output_with_budget_and_input(
    command: &mut Command,
    mut input: &[u8],
    deadline: Instant,
    budget: Arc<AtomicUsize>,
    supplied_stdin: Option<Stdio>,
    cancelled: Option<&dyn Fn() -> bool>,
    max_output: usize,
) -> io::Result<Output> {
    if input.len() > MAX_INPUT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper input exceeded limit",
        ));
    }
    if cancelled.is_some_and(|check| check()) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "helper observation cancelled",
        ));
    }
    remaining(deadline)?;
    let permit = ChildPermit::acquire(budget)?;
    let reaper = Reaper::global()?;
    if cancelled.is_some_and(|check| check()) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "helper observation cancelled",
        ));
    }
    remaining(deadline)?;
    let child = command
        .stdin(supplied_stdin.unwrap_or_else(|| {
            if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            }
        }))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut owner = ObservedChild {
        child: Some(child),
        permit: Some(permit),
        reaper,
    };
    let child = owner
        .child
        .as_mut()
        .ok_or_else(|| io::Error::other("missing helper child"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
    let mut stdin = child.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut status = None;
    loop {
        if cancelled.is_some_and(|check| check()) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "helper observation cancelled",
            ));
        }
        remaining(deadline)?;
        let mut progress = false;
        if let Some(pipe) = &mut stdin {
            match pipe.write(input) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "helper stdin closed",
                    ))
                }
                Ok(n) => {
                    input = &input[n..];
                    progress = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
            if input.is_empty() {
                stdin.take();
            }
        }
        if !out_eof {
            progress |= collect(&mut stdout, &mut out, err.len(), &mut out_eof, max_output)?;
        }
        if !err_eof {
            progress |= collect(&mut stderr, &mut err, out.len(), &mut err_eof, max_output)?;
        }
        if status.is_none() {
            status = child.try_wait()?;
        }
        remaining(deadline)?;
        if let Some(status) = status {
            if out_eof && err_eof {
                owner.child.take(); // try_wait has reaped this child.
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
        }
        if !progress {
            std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(5)));
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "helper observation deadline expired",
        ))
    } else {
        Ok(remaining)
    }
}

fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: fd belongs to the live pipe; these calls only read/update its flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same live descriptor, adding O_NONBLOCK preserves all other flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn collect(
    pipe: &mut impl Read,
    bytes: &mut Vec<u8>,
    other_len: usize,
    eof: &mut bool,
    max_output: usize,
) -> io::Result<bool> {
    let mut chunk = [0u8; 4096];
    match pipe.read(&mut chunk) {
        Ok(0) => {
            *eof = true;
            Ok(false)
        }
        Ok(n) => {
            if bytes.len().saturating_add(other_len).saturating_add(n) > max_output {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper output exceeded limit",
                ));
            }
            bytes.extend_from_slice(&chunk[..n]);
            Ok(true)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

struct ChildPermit(Arc<AtomicUsize>);

impl ChildPermit {
    fn acquire(budget: Arc<AtomicUsize>) -> io::Result<Self> {
        // MSRV hold: Rust 1.99 deprecates `fetch_update` for `try_update`,
        // which needs 1.95; rename it and drop this `allow` at MSRV 1.95.
        // `expect` would go unfulfilled on 1.88, which does not deprecate
        // `fetch_update`.
        #[allow(deprecated, reason = "MSRV 1.88 has no stable try_update")]
        budget
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CHILDREN).then_some(n + 1)
            })
            .map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "helper child budget exhausted")
            })?;
        Ok(Self(budget))
    }
}

impl Drop for ChildPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Hand an already-killed child process to the shared non-blocking background
/// reaper so the caller does not block waiting for exit.
///
/// Drops the child immediately when `try_wait()` already reports an exit
/// status or an unwaitable error (such as `ECHILD`). If starting the shared
/// reaper thread fails transiently, the child remains queued in the shared
/// reaper so a later sweep or worker retry reaps it rather than abandoning it.
pub fn enqueue_reap(child: Child) {
    enqueue_reap_with_guard(child, ());
}

/// Like [`enqueue_reap`], retaining `guard` until the child exits or becomes
/// unwaitable so caller admission limits keep counting pending background
/// reaps until the kernel actually reaps the process, even if starting the
/// shared reaper thread fails transiently.
pub fn enqueue_reap_with_guard<G: Send + 'static>(child: Child, guard: G) {
    Reaper::shared().enqueue_with_spawn(child, Some(Box::new(guard)), Reaper::spawn_worker);
}

/// Sweep any exited children currently queued in the shared reaper and retry
/// starting its background worker if an earlier spawn failed transiently.
pub fn try_reap_pending() {
    Reaper::shared().sweep_and_ensure_worker(Reaper::spawn_worker);
}

#[derive(Default)]
struct ReaperState {
    pending: Vec<(Child, Option<Box<dyn Send>>)>,
    worker_started: bool,
    #[cfg(test)]
    stopped: bool,
    #[cfg(test)]
    sweeps: usize,
}

#[derive(Default)]
struct Reaper {
    state: Mutex<ReaperState>,
    wake: Condvar,
}

impl Reaper {
    fn shared() -> &'static Arc<Self> {
        static REAPER: OnceLock<Arc<Reaper>> = OnceLock::new();
        REAPER.get_or_init(|| Arc::new(Self::default()))
    }

    fn spawn_worker(worker: Arc<Self>) -> io::Result<()> {
        std::thread::Builder::new()
            .name("irlume-helper-reaper".into())
            .spawn(move || worker.run())
            .map(|_| ())
    }

    fn global() -> io::Result<Arc<Self>> {
        let reaper = Self::shared();
        reaper.ensure_worker(Self::spawn_worker)?;
        Ok(Arc::clone(reaper))
    }

    fn ensure_worker(
        self: &Arc<Self>,
        spawn: impl FnOnce(Arc<Self>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.worker_started {
            return Ok(());
        }
        spawn(Arc::clone(self))?;
        state.worker_started = true;
        if !state.pending.is_empty() {
            self.wake.notify_one();
        }
        Ok(())
    }

    fn enqueue(&self, child: Child, guard: Option<Box<dyn Send>>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .push((child, guard));
        self.wake.notify_one();
    }

    fn enqueue_with_spawn(
        self: &Arc<Self>,
        mut child: Child,
        guard: Option<Box<dyn Send>>,
        spawn: impl FnOnce(Arc<Self>) -> io::Result<()>,
    ) {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Sweep already-exited entries first so previously retained guards drop
        // promptly even while thread creation is under pressure.
        state
            .pending
            .retain_mut(|(pending, _)| matches!(pending.try_wait(), Ok(None)));
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        state.pending.push((child, guard));
        if !state.worker_started && spawn(Arc::clone(self)).is_ok() {
            state.worker_started = true;
        }
        if state.worker_started {
            self.wake.notify_one();
        }
    }

    fn sweep_and_ensure_worker(self: &Arc<Self>, spawn: impl FnOnce(Arc<Self>) -> io::Result<()>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .pending
            .retain_mut(|(pending, _)| matches!(pending.try_wait(), Ok(None)));
        if state.pending.is_empty() {
            return;
        }
        if !state.worker_started && spawn(Arc::clone(self)).is_ok() {
            state.worker_started = true;
        }
        if state.worker_started {
            self.wake.notify_one();
        }
    }

    fn run(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            while state.pending.is_empty() {
                #[cfg(test)]
                if state.stopped {
                    return;
                }
                state = self.wake.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            #[cfg(test)]
            {
                state.sweeps += 1;
            }
            // WNOHANG only. Retain strictly still-running children (`Ok(None)`):
            // both reaped children (`Ok(Some(_))`) and unwaitable errors (such
            // as `ECHILD`) are dropped so permits return and the worker parks.
            state
                .pending
                .retain_mut(|(child, _)| matches!(child.try_wait(), Ok(None)));
            if state.pending.is_empty() {
                continue;
            }
            #[cfg(test)]
            if state.stopped {
                return;
            }
            state = self
                .wake
                .wait_timeout(state, Duration::from_millis(10))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

struct ObservedChild {
    child: Option<Child>,
    permit: Option<ChildPermit>,
    reaper: Arc<Reaper>,
}

impl Drop for ObservedChild {
    fn drop(&mut self) {
        if let (Some(mut child), Some(permit)) = (self.child.take(), self.permit.take()) {
            let _ = child.kill();
            if matches!(child.try_wait(), Ok(None)) {
                self.reaper.enqueue(child, Some(Box::new(permit)));
            }
        }
    }
}

/// Keep ONNX Runtime's telemetry provider from being created in this process.
///
/// The runtime reads `ORT_DISABLE_TELEMETRY` once, when it initializes, and
/// its events may begin before any API call could stop them, so a program
/// calls this as the first statement of its `main`, before any thread exists
/// (ADR-0044 §1). It overwrites whatever the variable held.
pub fn deny_third_party_telemetry() {
    std::env::set_var("ORT_DISABLE_TELEMETRY", "1");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::{Duration, Instant};

    #[test]
    fn third_party_telemetry_is_denied_whatever_the_variable_held() {
        let _guard = crate::testenv::lock();
        std::env::set_var("ORT_DISABLE_TELEMETRY", "0");
        super::deny_third_party_telemetry();
        assert_eq!(std::env::var("ORT_DISABLE_TELEMETRY").as_deref(), Ok("1"));
        std::env::remove_var("ORT_DISABLE_TELEMETRY");
    }

    #[test]
    fn supplied_stdin_socket_remains_bidirectional() {
        use std::net::Shutdown;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let (mut parent, child) = UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        parent.write_all(b"private query\n").unwrap();
        parent.shutdown(Shutdown::Write).unwrap();
        let child: OwnedFd = child.into();
        let output = output_with_stdin_until(
            Command::new("/bin/sh").args(["-c", "read -r request && printf '%s' \"$request\" >&0"]),
            Stdio::from(child),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        let mut reply = String::new();
        parent.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "private query");
        assert!(output.stdout.is_empty());
    }

    #[test]
    fn reaper_creation_retries_after_transient_thread_failure() {
        let reaper = Arc::new(Reaper::default());
        let calls = std::cell::Cell::new(0);
        let first = reaper.ensure_worker(|_| {
            calls.set(calls.get() + 1);
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "synthetic resource pressure",
            ))
        });
        assert!(first.is_err());
        let second = reaper.ensure_worker(|_| {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert!(
            second.is_ok(),
            "a transient failure must not disable future helpers"
        );
        assert_eq!(calls.get(), 2);
        assert!(reaper.ensure_worker(|_| panic!("already started")).is_ok());
    }

    #[test]
    fn private_stdin_rejects_oversize_input_before_spawn_and_bounds_stalled_helpers() {
        let error = output_with_input_until(
            &mut Command::new("/nonexistent/no-input-capacity"),
            &vec![b'x'; MAX_INPUT + 1],
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let started = Instant::now();
        let error = output_with_input_until(
            Command::new("/bin/sleep").arg("20"),
            &vec![b'x'; MAX_INPUT],
            started + Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn private_stdin_request_reaches_the_helper_without_argument_data() {
        let request = b"synthetic-private-account-query";
        let mut command = Command::new("/bin/cat");
        let output = output_with_input_until(
            &mut command,
            request,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, request);
        assert!(command.get_args().next().is_none());
    }

    #[test]
    fn exhausted_child_budget_refuses_before_spawning() {
        let budget = Arc::new(AtomicUsize::new(MAX_CHILDREN));
        let error = output_with_budget(
            &mut Command::new("/nonexistent/no-capacity"),
            Instant::now() + Duration::from_secs(1),
            Arc::clone(&budget),
            MAX_OUTPUT,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(budget.load(Ordering::Acquire), MAX_CHILDREN);
    }

    #[test]
    fn child_capacity_returns_after_success_spawn_failure_and_timeout_reap() {
        let budget = Arc::new(AtomicUsize::new(0));
        output_with_budget(
            &mut Command::new("/bin/true"),
            Instant::now() + Duration::from_secs(2),
            Arc::clone(&budget),
            MAX_OUTPUT,
        )
        .unwrap();
        assert_eq!(budget.load(Ordering::Acquire), 0);
        assert!(output_with_budget(
            &mut Command::new("/nonexistent/helper"),
            Instant::now() + Duration::from_secs(2),
            Arc::clone(&budget),
            MAX_OUTPUT,
        )
        .is_err());
        assert_eq!(budget.load(Ordering::Acquire), 0);
        for _ in 0..3 {
            let error = output_with_budget(
                Command::new("/bin/sleep").arg("20"),
                Instant::now() + Duration::from_millis(100),
                Arc::clone(&budget),
                MAX_OUTPUT,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        let until = Instant::now() + Duration::from_secs(2);
        while budget.load(Ordering::Acquire) != 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            budget.load(Ordering::Acquire),
            0,
            "the shared reaper returns every permit"
        );
    }

    #[test]
    fn collects_both_streams_and_exit_status() {
        let output = output_until(
            Command::new("/bin/sh").args(["-c", "printf yes; printf no >&2; exit 7"]),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(output.stdout, b"yes");
        assert_eq!(output.stderr, b"no");
        assert_eq!(output.status.code(), Some(7));
    }

    #[test]
    fn stalled_helper_is_bounded_and_eventually_reaped() {
        let pid_file =
            std::env::temp_dir().join(format!("irlume-observed-child-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let start = Instant::now();
        let error = output_until(
            Command::new("/bin/sh")
                .args(["-c", "echo $$ > \"$1\"; exec sleep 20", "sh"])
                .arg(&pid_file),
            start + Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        std::fs::remove_file(pid_file).unwrap();
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        let reap_deadline = Instant::now() + Duration::from_secs(2);
        while proc.exists() && Instant::now() < reap_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!proc.exists(), "timed-out child must exit and be reaped");
    }

    #[test]
    fn excess_output_is_rejected() {
        let error = output_until(
            Command::new("/bin/sh").args(["-c", "exec head -c 70000 /dev/zero"]),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn output_until_with_limit_collects_large_json_and_enforces_custom_cap() {
        // OCI-based `rpm-ostree status --json` routinely exceeds 100 KiB.
        let large = output_until_with_limit(
            Command::new("/bin/sh").args(["-c", "exec head -c 110000 /dev/zero"]),
            Instant::now() + Duration::from_secs(2),
            256 * 1024,
        )
        .expect("output within explicit limit must succeed");
        assert!(large.status.success());
        assert_eq!(large.stdout.len(), 110_000);

        let over = output_until_with_limit(
            Command::new("/bin/sh").args(["-c", "exec head -c 110000 /dev/zero"]),
            Instant::now() + Duration::from_secs(2),
            100_000,
        )
        .unwrap_err();
        assert_eq!(over.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn expired_deadline_does_not_spawn() {
        // A spawn would return NotFound; the deadline must win first.
        let error = output_until(
            &mut Command::new("/nonexistent/observation-helper"),
            Instant::now(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn cancelled_helper_stops_promptly_and_is_reaped() {
        use std::sync::atomic::AtomicBool;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            stop_bg.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let error = output_with_stdin_until_or_cancel(
            Command::new("/bin/sleep").arg("20"),
            Stdio::null(),
            started + Duration::from_secs(10),
            &|| stop.load(Ordering::Acquire),
        )
        .unwrap_err();
        trigger.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation must abort the helper promptly instead of waiting out the deadline"
        );
    }

    fn spawn_already_reaped_echild() -> Child {
        let mut child = Command::new("/bin/true").spawn().expect("spawn /bin/true");
        let pid = child.id() as libc::pid_t;
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: pid belongs to our direct child and status is valid writable storage.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                panic!("waitpid({pid}) failed: {err}");
            }
        }
        let err = child
            .try_wait()
            .expect_err("externally reaped child must return ECHILD");
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));
        child
    }

    #[test]
    fn reaper_drops_echild_releases_permit_and_parks_without_spinning() {
        let reaper = Arc::new(Reaper::default());
        let worker_reaper = Arc::clone(&reaper);
        let worker = std::thread::spawn(move || worker_reaper.run());

        // 1. ObservedChild::drop must drop the permit immediately on ECHILD without enqueuing.
        let budget = Arc::new(AtomicUsize::new(0));
        {
            let permit = ChildPermit::acquire(Arc::clone(&budget)).unwrap();
            let child = spawn_already_reaped_echild();
            let _observed = ObservedChild {
                child: Some(child),
                permit: Some(permit),
                reaper: Arc::clone(&reaper),
            };
        }
        assert_eq!(
            budget.load(Ordering::Acquire),
            0,
            "ObservedChild::drop must not leak permit on ECHILD"
        );
        assert!(reaper.state.lock().unwrap().pending.is_empty());

        // 2. Reaper::run must drop an enqueued ECHILD entry, release its permit, and park.
        let permit = ChildPermit::acquire(Arc::clone(&budget)).unwrap();
        let child = spawn_already_reaped_echild();
        reaper.enqueue(child, Some(Box::new(permit)));

        let deadline = Instant::now() + Duration::from_secs(2);
        while budget.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            budget.load(Ordering::Acquire),
            0,
            "Reaper must drop ECHILD entry and release its ChildPermit"
        );
        let sweeps_after_reap = {
            let state = reaper.state.lock().unwrap();
            assert!(state.pending.is_empty());
            state.sweeps
        };
        assert_eq!(sweeps_after_reap, 1);

        // Stay idle well past multiple 10 ms poll ticks to prove the thread is parked.
        std::thread::sleep(Duration::from_millis(80));
        {
            let mut state = reaper.state.lock().unwrap();
            assert_eq!(
                state.sweeps, sweeps_after_reap,
                "reaper must stay parked once pending is empty"
            );
            state.stopped = true;
            reaper.wake.notify_one();
        }
        worker.join().unwrap();
    }

    #[test]
    fn enqueue_reap_reaps_killed_child_via_shared_reaper() {
        let mut child = Command::new("/bin/sleep")
            .arg("20")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let _ = child.kill();
        enqueue_reap(child);
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        let deadline = Instant::now() + Duration::from_secs(2);
        while proc.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!proc.exists(), "enqueued child must exit and be reaped");
    }

    #[test]
    fn enqueue_reap_with_guard_retains_guard_until_child_is_reaped() {
        use std::sync::atomic::AtomicBool;

        struct ReleaseFlag(Arc<AtomicBool>);
        impl Drop for ReleaseFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let child = Command::new("/bin/sleep")
            .arg("20")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let released = Arc::new(AtomicBool::new(false));
        enqueue_reap_with_guard(child, ReleaseFlag(Arc::clone(&released)));
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !released.load(Ordering::Acquire),
            "guard must remain held while the child has not exited"
        );
        // SAFETY: `pid` is the live direct child spawned above.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !released.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            released.load(Ordering::Acquire),
            "guard must drop once the background reaper reaps the child"
        );
    }

    #[test]
    fn enqueue_with_spawn_retains_live_child_and_guard_across_transient_spawn_failure() {
        use std::sync::atomic::AtomicBool;

        struct ReleaseFlag(Arc<AtomicBool>);
        impl Drop for ReleaseFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let reaper = Arc::new(Reaper::default());
        let child = Command::new("/bin/sleep")
            .arg("20")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let released = Arc::new(AtomicBool::new(false));

        reaper.enqueue_with_spawn(
            child,
            Some(Box::new(ReleaseFlag(Arc::clone(&released)))),
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "synthetic resource pressure",
                ))
            },
        );
        assert!(
            !released.load(Ordering::Acquire),
            "guard must stay held when reaper thread spawn fails transiently"
        );
        {
            let state = reaper.state.lock().unwrap();
            assert_eq!(state.pending.len(), 1);
            assert!(!state.worker_started);
        }

        // Kill the child, then let a subsequent worker spawn succeed and drain it.
        // SAFETY: `pid` is the live direct child spawned above.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        let mut worker = None;
        reaper
            .ensure_worker(|r| {
                worker = Some(std::thread::spawn(move || r.run()));
                Ok(())
            })
            .unwrap();
        let worker = worker.expect("worker spawned on retry");

        let deadline = Instant::now() + Duration::from_secs(2);
        while !released.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            released.load(Ordering::Acquire),
            "guard must drop once the retried reaper worker reaps the child"
        );
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        assert!(!proc.exists(), "retried reaper must reap the child");
        {
            let mut state = reaper.state.lock().unwrap();
            assert!(state.pending.is_empty());
            state.stopped = true;
            reaper.wake.notify_one();
        }
        worker.join().unwrap();
    }
}
