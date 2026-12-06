// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The RGB helper launcher: the [`protocol`] of control messages the helper
//! reports its stages with, the [`memfd`] it writes its frames into,
//! and the checked [`spawn`] behind a pidfd and a deadline.
//!
//! The helper itself is a later rung's program. The tests launch this
//! crate's own test executable in its place: `helper::tests::fake_helper`.

pub mod memfd;
pub mod protocol;
pub mod spawn;

#[cfg(test)]
mod tests {
    use super::memfd::{
        seals_accepted, HelperContract, OutputMemfd, CONTRACT_ID, HEADER_LEN, MAGIC, RECORD_LEN,
        VERSION,
    };
    use super::protocol::{encode, Message, KIND_FRAMES, KIND_STAGE};
    use super::spawn::{parent_is, run_helper, HelperOutcome, HelperSpec};
    use crate::operation::RgbMode;
    use crate::sha256::digest;
    use crate::testing::{child_lock, CaseDir};
    use std::env;
    use std::ffi::OsString;
    use std::fs::{self, DirBuilder, File};
    use std::io;
    use std::mem::{ManuallyDrop, MaybeUninit};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// The test that stands in for the helper.
    const FAKE: &str = "helper::tests::fake_helper";
    /// The stderr bytes a test keeps.
    const STDERR_CAP: usize = 64 * 1024;
    /// The deadline of a scenario that is expected to finish.
    const GENEROUS: Duration = Duration::from_secs(30);

    /// `CLOCK_MONOTONIC` in nanoseconds.
    fn monotonic_ns() -> u64 {
        let mut now = MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: `now` is a writable timespec, as clock_gettime requires.
        let got = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, now.as_mut_ptr()) };
        assert_eq!(got, 0);
        // SAFETY: clock_gettime succeeded, so it filled `now`.
        let now = unsafe { now.assume_init() };
        u64::try_from(now.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(now.tv_nsec).unwrap()
    }

    /// Writes a well-formed output image of `written` frames into `file`:
    /// the header, then each frame's record with the digest of the frame
    /// bytes already in the file.
    pub(super) fn write_output(file: &File, contract: &HelperContract, written: u32) {
        let bytes_per_frame = u32::try_from(contract.bytes_per_frame()).unwrap();
        let mut header = [0u8; HEADER_LEN];
        header[..8].copy_from_slice(&MAGIC);
        header[8..12].copy_from_slice(&VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        header[16..24].copy_from_slice(&contract.id.to_le_bytes());
        header[24..28].copy_from_slice(&written.to_le_bytes());
        for (i, value) in contract.dimensions().into_iter().enumerate() {
            header[28 + 4 * i..32 + 4 * i].copy_from_slice(&value.to_le_bytes());
        }
        header[44..48].copy_from_slice(&bytes_per_frame.to_le_bytes());
        file.write_all_at(&header, 0).unwrap();
        let mut bytes = vec![0; contract.bytes_per_frame()];
        for index in 0..written {
            let at = contract.record_offset(index as usize);
            file.read_exact_at(&mut bytes, (at + RECORD_LEN) as u64)
                .unwrap();
            let mut record = [0u8; RECORD_LEN];
            record[..4].copy_from_slice(&index.to_le_bytes());
            record[8..16].copy_from_slice(&monotonic_ns().to_le_bytes());
            record[32..].copy_from_slice(&digest(&bytes));
            file.write_all_at(&record, at as u64).unwrap();
        }
    }

    /// The words after `--fake`.
    struct FakeArgs {
        scenario: String,
        expect_ppid: libc::pid_t,
        contract: HelperContract,
    }

    impl FakeArgs {
        /// The scenario, `--expect-ppid <pid>`, then the four contract
        /// arguments in the order of the Formats section's argv row.
        fn parse(words: &[String]) -> Self {
            let [scenario, k_ppid, ppid, k_id, id, k_mode, mode, k_frames, frames, k_ms, ms] =
                words
            else {
                panic!("fake helper arguments: {words:?}");
            };
            assert_eq!(
                [k_ppid, k_id, k_mode, k_frames, k_ms].map(String::as_str),
                [
                    "--expect-ppid",
                    "--contract",
                    "--mode",
                    "--frames",
                    "--deadline-ms"
                ]
            );
            let mode = match mode.as_str() {
                "sim-1280x960" => RgbMode::Sim1280x960,
                "unit-1280x960" => RgbMode::Unit1280x960,
                "unit-640x480" => RgbMode::Unit640x480,
                other => panic!("fake helper mode: {other}"),
            };
            let contract = HelperContract {
                id: id.parse().unwrap(),
                mode,
                frames: frames.parse().unwrap(),
                deadline: Duration::from_millis(ms.parse().unwrap()),
            };
            assert_eq!(contract.id, CONTRACT_ID);
            Self {
                scenario: scenario.clone(),
                expect_ppid: ppid.parse().unwrap(),
                contract,
            }
        }
    }

    fn ppid() -> libc::pid_t {
        // SAFETY: getppid takes no arguments and cannot fail.
        unsafe { libc::getppid() }
    }

    fn worker() -> libc::pid_t {
        libc::pid_t::try_from(process::id()).unwrap()
    }

    fn fstat(fd: i32) -> libc::stat {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `stat` is a writable stat buffer, as fstat requires.
        let got = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
        assert_eq!(got, 0, "fstat({fd})");
        // SAFETY: fstat succeeded, so it filled `stat`.
        unsafe { stat.assume_init() }
    }

    /// The environment is exactly the three entries; returns `HOME`.
    fn check_environment() -> PathBuf {
        let home = env::var_os("HOME").expect("HOME is set");
        let mut vars: Vec<(OsString, OsString)> = env::vars_os().collect();
        vars.sort();
        assert_eq!(
            vars,
            [
                ("HOME".into(), home.clone()),
                ("LIBCAMERA_PIPELINES_MATCH_LIST".into(), "ipu3".into()),
                ("XDG_CONFIG_HOME".into(), home.clone()),
            ]
        );
        let home = PathBuf::from(home);
        assert!(home.is_absolute() && home.is_dir(), "{}", home.display());
        home
    }

    /// The descriptors the fake helper checks are closed end below this:
    /// the soft `RLIMIT_NOFILE` limit, which no descriptor reaches, capped
    /// at 4096 for a huge limit. A child inherits the limit, so the test
    /// process and the fake helper agree on it.
    fn descriptor_bound() -> i32 {
        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` is a writable rlimit, as getrlimit requires.
        let got = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) };
        assert_eq!(got, 0, "{}", io::Error::last_os_error());
        // SAFETY: getrlimit succeeded, so it filled `limit`.
        let soft = unsafe { limit.assume_init() }.rlim_cur;
        i32::try_from(soft.min(4096)).unwrap()
    }

    /// 0 and 1 are `/dev/null`, 2 a pipe, 3 a `SOCK_SEQPACKET` socket, 4 a
    /// regular file sealed against resizing only, and nothing from 5 up to
    /// [`descriptor_bound`].
    fn check_descriptors() {
        let null = fs::metadata("/dev/null").unwrap().rdev();
        for fd in [0, 1] {
            let stat = fstat(fd);
            assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFCHR, "fd {fd}");
            assert_eq!(stat.st_rdev, null, "fd {fd}");
        }
        assert_eq!(fstat(2).st_mode & libc::S_IFMT, libc::S_IFIFO);
        let mut kind: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `kind` and `len` are writable and `len` holds the size of
        // `kind`, as getsockopt requires for SO_TYPE.
        let got = unsafe {
            libc::getsockopt(
                3,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&raw mut kind).cast(),
                &mut len,
            )
        };
        assert_eq!(got, 0, "fd 3 is a socket");
        assert_eq!(kind, libc::SOCK_SEQPACKET);
        assert_eq!(fstat(4).st_mode & libc::S_IFMT, libc::S_IFREG);
        // SAFETY: F_GET_SEALS takes no argument and only reads the seals.
        let seals = unsafe { libc::fcntl(4, libc::F_GET_SEALS) };
        // The seals the launcher accepts: with vm.memfd_noexec at 1 or more
        // the kernel adds F_SEAL_EXEC.
        assert!(seals_accepted(seals), "seals {seals:#x}");
        for fd in 5..descriptor_bound() {
            // SAFETY: F_GETFD takes no argument and changes nothing.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            let error = io::Error::last_os_error();
            assert_eq!(flags, -1, "fd {fd} is open");
            assert_eq!(error.raw_os_error(), Some(libc::EBADF), "fd {fd}");
        }
    }

    fn check_core_limit() {
        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` is a writable rlimit, as getrlimit requires.
        let got = unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) };
        assert_eq!(got, 0);
        // SAFETY: getrlimit succeeded, so it filled `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
    }

    /// Descriptor 4, borrowed: the descriptor stays open for the process.
    fn output_file() -> ManuallyDrop<File> {
        // SAFETY: descriptor 4 is the output memfd (checked by
        // check_descriptors); ManuallyDrop never closes it.
        ManuallyDrop::new(unsafe { File::from_raw_fd(4) })
    }

    fn send(message: &Message) {
        let bytes = encode(message);
        // SAFETY: `bytes` is 32 readable bytes and descriptor 3 is the
        // control socket.
        let sent = unsafe { libc::send(3, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        assert_eq!(sent, 32, "{}", io::Error::last_os_error());
    }

    /// Sends `bytes` as one control datagram, of any length.
    fn send_raw(bytes: &[u8]) {
        // SAFETY: `bytes` is that many readable bytes and descriptor 3 is
        // the control socket.
        let sent = unsafe { libc::send(3, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        assert_eq!(
            sent,
            isize::try_from(bytes.len()).unwrap(),
            "{}",
            io::Error::last_os_error()
        );
    }

    /// Runs `writer` on four threads, forever.
    fn flood(writer: fn()) -> i32 {
        for _ in 0..3 {
            thread::spawn(writer);
        }
        writer();
        unreachable!("the flood ended");
    }

    /// Runs `scenario` and returns the exit code it ends with.
    fn run_scenario(fake: &FakeArgs) -> i32 {
        match fake.scenario.as_str() {
            "complete" => {
                write_output(&output_file(), &fake.contract, fake.contract.frames);
                send(&Message {
                    kind: KIND_FRAMES,
                    code: 0,
                    arg: u64::from(fake.contract.frames),
                });
                0
            }
            "sealed" => {
                let size = fstat(4).st_size;
                for len in [size + 1, size - 1] {
                    // SAFETY: ftruncate takes a descriptor and a length.
                    let got = unsafe { libc::ftruncate(4, len) };
                    let error = io::Error::last_os_error();
                    assert_eq!(got, -1, "ftruncate to {len}");
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                }
                assert_eq!(fstat(4).st_size, size);
                0
            }
            "overflow-control" => {
                write_output(&output_file(), &fake.contract, fake.contract.frames);
                for _ in 0..1025 {
                    send(&Message {
                        kind: KIND_STAGE,
                        code: 0,
                        arg: 1,
                    });
                }
                0
            }
            "empty-control" => {
                write_output(&output_file(), &fake.contract, fake.contract.frames);
                send_raw(&[]);
                0
            }
            "shutdown-control" => {
                write_output(&output_file(), &fake.contract, fake.contract.frames);
                send(&Message {
                    kind: KIND_FRAMES,
                    code: 0,
                    arg: u64::from(fake.contract.frames),
                });
                // SAFETY: shutdown takes a descriptor and a flag; 3 is the
                // control socket.
                assert_eq!(unsafe { libc::shutdown(3, libc::SHUT_RDWR) }, 0);
                // The launcher sees the end of file while the helper lives.
                thread::sleep(Duration::from_millis(50));
                0
            }
            "short-control" => {
                write_output(&output_file(), &fake.contract, fake.contract.frames);
                send_raw(&[0; 31]);
                0
            }
            "exit-7" => 7,
            "segv" => {
                // The runtime's SIGSEGV handler returns from a raised signal,
                // so the default action is restored first.
                // SAFETY: signal and raise take plain integers; the default
                // action ends the process.
                unsafe {
                    libc::signal(libc::SIGSEGV, libc::SIG_DFL);
                    libc::raise(libc::SIGSEGV);
                }
                unreachable!("SIGSEGV did not end the fake helper");
            }
            "hang" => loop {
                thread::sleep(Duration::from_secs(60));
            },
            "flood-stderr" => {
                // A 1 MiB pipe and four writers, so the pipe never empties.
                // SAFETY: F_SETPIPE_SZ takes an int; a refusal leaves the
                // default size, and the flood still runs.
                unsafe { libc::fcntl(2, libc::F_SETPIPE_SZ, 1 << 20) };
                flood(|| {
                    let chunk = vec![b'x'; 64 * 1024];
                    loop {
                        // SAFETY: `chunk` is that many readable bytes and
                        // descriptor 2 is the stderr pipe. The result is
                        // ignored: the flood runs until the launcher kills it.
                        unsafe { libc::write(2, chunk.as_ptr().cast(), chunk.len()) };
                    }
                })
            }
            "flood-control" => {
                let size: libc::c_int = 1 << 22;
                // SAFETY: `size` is a readable int of the length given; a
                // refusal leaves the default buffer, and the flood still runs.
                unsafe {
                    libc::setsockopt(
                        3,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&raw const size).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                flood(|| {
                    let bytes = encode(&Message {
                        kind: KIND_STAGE,
                        code: 0,
                        arg: 1,
                    });
                    loop {
                        // SAFETY: `bytes` is 32 readable bytes and descriptor
                        // 3 is the control socket. The result is ignored: the
                        // flood runs until the launcher kills it.
                        unsafe {
                            libc::send(3, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL)
                        };
                    }
                })
            }
            other => panic!("fake helper scenario: {other}"),
        }
    }

    /// The stand-in helper. In a normal test run it has no `--fake` and
    /// checks [`parent_is`] against its real parent; launched with `--fake`
    /// it checks what the launcher promises, runs its scenario, touches
    /// `<HOME>/ran` and exits.
    #[test]
    fn fake_helper() {
        let args: Vec<String> = env::args().collect();
        let Some(at) = args.iter().position(|word| word == "--fake") else {
            assert!(parent_is(ppid()));
            return;
        };
        let fake = FakeArgs::parse(&args[at + 1..]);
        let home = check_environment();
        check_descriptors();
        check_core_limit();
        assert_eq!(ppid(), fake.expect_ppid);
        let code = run_scenario(&fake);
        fs::write(home.join("ran"), b"").unwrap();
        process::exit(code);
    }

    /// A spec that launches the fake helper with `scenario`, its home
    /// created empty and `0700` inside `case`.
    fn spec(case: &Path, scenario: &str, expected_parent: libc::pid_t) -> HelperSpec {
        let home = case.join("home");
        DirBuilder::new().mode(0o700).create(&home).unwrap();
        let pid = worker().to_string();
        let prefix = [
            "--exact",
            FAKE,
            "--nocapture",
            "--",
            "--fake",
            scenario,
            "--expect-ppid",
            &pid,
        ];
        HelperSpec {
            program: env::current_exe().unwrap(),
            prefix_args: prefix.iter().map(OsString::from).collect(),
            // SAFETY: getuid takes no arguments and cannot fail.
            uid: unsafe { libc::getuid() },
            helper_home: home,
            expected_parent,
        }
    }

    fn contract(frames: u32, deadline: Duration) -> HelperContract {
        HelperContract {
            id: CONTRACT_ID,
            mode: RgbMode::Unit640x480,
            frames,
            deadline,
        }
    }

    fn ran(spec: &HelperSpec) -> bool {
        spec.helper_home.join("ran").exists()
    }

    /// Every process, zombies included, whose parent is this process.
    fn children() -> Vec<libc::pid_t> {
        let me = worker();
        let mut found = Vec::new();
        for entry in fs::read_dir("/proc").unwrap() {
            let name = entry.unwrap().file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse::<libc::pid_t>().ok()) else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let after = &stat[stat.rfind(')').unwrap() + 1..];
            let parent: libc::pid_t = after.split_whitespace().nth(1).unwrap().parse().unwrap();
            if parent == me {
                found.push(pid);
            }
        }
        found
    }

    /// The outcome's variant and its stderr as text, for failure messages.
    fn show(outcome: &HelperOutcome) -> String {
        let (name, stderr) = match outcome {
            HelperOutcome::Exited { code, stderr, .. } => (format!("Exited({code})"), &stderr[..]),
            HelperOutcome::Signalled { stderr, .. } => ("Signalled".to_owned(), &stderr[..]),
            HelperOutcome::Killed { stderr, .. } => ("Killed".to_owned(), &stderr[..]),
            HelperOutcome::Unreaped { .. } => ("Unreaped".to_owned(), &[][..]),
            HelperOutcome::MalformedControl { reason, stderr, .. } => {
                (format!("MalformedControl({reason})"), &stderr[..])
            }
        };
        let shown = &stderr[..stderr.len().min(512)];
        format!("{name}: {}", String::from_utf8_lossy(shown))
    }

    #[test]
    fn happy_helper_yields_frames_and_its_claims() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "complete", worker());
        let contract = contract(8, GENEROUS);
        let outcome = run_helper(&spec, &contract, STDERR_CAP).unwrap();
        let shown = show(&outcome);
        let HelperOutcome::Exited {
            code: 0,
            output,
            stderr,
            messages,
        } = outcome
        else {
            panic!("{shown}");
        };
        assert_eq!(stderr, b"", "{shown}");
        assert_eq!(
            messages,
            [Message {
                kind: KIND_FRAMES,
                code: 0,
                arg: 8
            }]
        );
        let frames = output.parse(&contract).unwrap();
        let zeros = digest(&vec![0; contract.bytes_per_frame()]);
        assert_eq!(frames.len(), 8);
        for (index, frame) in (0..).zip(&frames) {
            assert_eq!(frame.sequence, index);
            assert_eq!(frame.digest, zeros);
            assert!(frame.timestamp > 0);
        }
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn deadline_kill_is_reported() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "hang", worker());
        let deadline = Duration::from_millis(200);
        let started = Instant::now();
        let outcome = run_helper(&spec, &contract(8, deadline), STDERR_CAP).unwrap();
        assert!(started.elapsed() >= deadline);
        assert!(
            matches!(outcome, HelperOutcome::Killed { .. }),
            "{}",
            show(&outcome)
        );
        assert!(!ran(&spec));
        assert_eq!(children(), []);
    }

    /// Runs `run_helper` on its own thread. When it has not returned within
    /// `bound`, kills this process's children so that the thread can end,
    /// and fails: the launcher was held past the deadline.
    fn run_bounded(
        spec: &HelperSpec,
        contract: HelperContract,
        bound: Duration,
    ) -> (io::Result<HelperOutcome>, Duration) {
        let (done, outcome) = mpsc::channel();
        let spec = spec.clone();
        let started = Instant::now();
        let runner = thread::spawn(move || {
            let outcome = run_helper(&spec, &contract, STDERR_CAP);
            done.send((outcome, started.elapsed())).unwrap();
        });
        let Ok((outcome, elapsed)) = outcome.recv_timeout(bound) else {
            for pid in children() {
                // SAFETY: kill takes a pid and a signal; each pid is a child
                // of this process that is not yet reaped.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            let (outcome, elapsed) = outcome.recv().unwrap();
            runner.join().unwrap();
            panic!(
                "run_helper held past the deadline: returned after {elapsed:?}, bound {bound:?}, {:?}",
                outcome.as_ref().map(show)
            );
        };
        runner.join().unwrap();
        (outcome, elapsed)
    }

    #[test]
    fn flooding_helper_is_killed_at_the_deadline() {
        let _children = child_lock();
        let deadline = Duration::from_millis(200);
        // A correct launcher returns by the deadline plus KILL_WAIT_MS at
        // the latest (then as Unreaped); 15 s leaves 10 s of slack for a
        // loaded machine.
        let bound = Duration::from_secs(15);
        let case = CaseDir::new();
        let stderr = spec(&case, "flood-stderr", worker());
        let (outcome, elapsed) = run_bounded(&stderr, contract(8, deadline), bound);
        let outcome = outcome.unwrap();
        assert!(
            matches!(outcome, HelperOutcome::Killed { .. }),
            "{}",
            show(&outcome)
        );
        assert!(elapsed >= deadline, "{elapsed:?}");
        assert!(!ran(&stderr));
        assert_eq!(children(), []);

        // A helper that floods its control socket: on a loaded host it may
        // not reach the message limit before the deadline, so only the
        // bound is checked, by run_bounded, and the deadline.
        let case = CaseDir::new();
        let control = spec(&case, "flood-control", worker());
        let (outcome, elapsed) = run_bounded(&control, contract(8, deadline), bound);
        let outcome = outcome.unwrap();
        assert!(elapsed >= deadline, "{elapsed:?}: {}", show(&outcome));
        assert!(!ran(&control));
        assert_eq!(children(), []);
    }

    #[test]
    fn more_than_1024_control_messages_are_malformed() {
        // A finite sender: 1025 messages, a complete output, exit 0.
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "overflow-control", worker());
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        let shown = show(&outcome);
        let HelperOutcome::MalformedControl {
            reason, messages, ..
        } = outcome
        else {
            panic!("{shown}");
        };
        assert_eq!(reason, "helper sent too many control messages");
        assert_eq!(messages.len(), 1024);
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn foreign_descriptor_does_not_reach_the_helper() {
        let _children = child_lock();
        let case = CaseDir::new();
        let file = File::create(case.join("foreign")).unwrap();
        // SAFETY: F_DUPFD takes an int and no pointers; its copy is not
        // close-on-exec.
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 5) };
        assert!(raw >= 5, "{}", io::Error::last_os_error());
        // SAFETY: F_DUPFD returned a new descriptor that nothing else owns.
        let foreign = unsafe { OwnedFd::from_raw_fd(raw) };
        // A second copy near the top of the range, where a loaded test
        // process puts its next descriptor.
        let near_top = descriptor_bound() - 16;
        // SAFETY: as above.
        let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, near_top) };
        assert!(high >= near_top, "{}", io::Error::last_os_error());
        // SAFETY: F_DUPFD returned a new descriptor that nothing else owns.
        let foreign_high = unsafe { OwnedFd::from_raw_fd(high) };
        for fd in [&foreign, &foreign_high] {
            let raw = fd.as_raw_fd();
            assert!(
                raw < descriptor_bound(),
                "fd {raw} is beyond the fake helper's check"
            );
            // SAFETY: F_GETFD takes no argument and changes nothing.
            let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, 0, "fd {raw} is close-on-exec");
        }

        let spec = spec(&case, "complete", worker());
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        assert!(
            matches!(outcome, HelperOutcome::Exited { code: 0, .. }),
            "fds {raw} and {high}: {}",
            show(&outcome)
        );
        assert!(ran(&spec));
        drop(foreign);
        drop(foreign_high);
        assert_eq!(children(), []);
    }

    #[test]
    fn abnormal_exit_is_not_success() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec7 = spec(&case, "exit-7", worker());
        let outcome = run_helper(&spec7, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        assert!(
            matches!(outcome, HelperOutcome::Exited { code: 7, .. }),
            "{}",
            show(&outcome)
        );
        assert!(ran(&spec7));

        let case = CaseDir::new();
        let segv = spec(&case, "segv", worker());
        let outcome = run_helper(&segv, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        assert!(
            matches!(outcome, HelperOutcome::Signalled { .. }),
            "{}",
            show(&outcome)
        );
        assert!(!ran(&segv));
        assert_eq!(children(), []);
    }

    #[test]
    fn malformed_control_packet_is_an_outcome_not_a_spawn_error() {
        // The helper ran, wrote a complete output, sent a 31-byte packet and
        // exited 0.
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "short-control", worker());
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP)
            .expect("a malformed control packet is an outcome, not a spawn error");
        let shown = show(&outcome);
        let HelperOutcome::MalformedControl {
            reason, messages, ..
        } = outcome
        else {
            panic!("{shown}");
        };
        assert_eq!(reason, "helper control message of 31 bytes");
        assert_eq!(messages, []);
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn empty_control_datagram_is_malformed() {
        // A zero-length SOCK_SEQPACKET datagram reads as 0 bytes, as the
        // peer's shutdown does; it is a malformed record, not an end of file.
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "empty-control", worker());
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        let shown = show(&outcome);
        let HelperOutcome::MalformedControl { reason, .. } = outcome else {
            panic!("{shown}");
        };
        assert_eq!(reason, "helper control message of 0 bytes");
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn control_socket_shutdown_is_an_end_of_file() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "shutdown-control", worker());
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        let shown = show(&outcome);
        let HelperOutcome::Exited {
            code: 0, messages, ..
        } = outcome
        else {
            panic!("{shown}");
        };
        assert_eq!(
            messages,
            [Message {
                kind: KIND_FRAMES,
                code: 0,
                arg: 8
            }]
        );
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn memfd_is_sealed_before_the_spawn() {
        let _children = child_lock();
        let contract = contract(2, GENEROUS);
        let memfd = OutputMemfd::create(&contract).unwrap();
        assert!(seals_accepted(memfd.seals()), "seals {:#x}", memfd.seals());
        assert_eq!(memfd.size(), contract.total_bytes());

        let case = CaseDir::new();
        let spec = spec(&case, "sealed", worker());
        let outcome = run_helper(&spec, &contract, STDERR_CAP).unwrap();
        assert!(
            matches!(outcome, HelperOutcome::Exited { code: 0, .. }),
            "{}",
            show(&outcome)
        );
        assert!(ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn wrong_expected_parent_exits_127_before_exec() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "complete", worker() + 1);
        let outcome = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP).unwrap();
        let shown = show(&outcome);
        let HelperOutcome::Exited {
            code: 127,
            stderr,
            messages,
            ..
        } = outcome
        else {
            panic!("{shown}");
        };
        assert_eq!(stderr, b"", "{shown}");
        assert_eq!(messages, []);
        assert!(!ran(&spec));
        assert_eq!(children(), []);
    }

    #[test]
    fn deadline_under_a_millisecond_is_refused_before_the_spawn() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "complete", worker());
        let error = run_helper(&spec, &contract(8, Duration::from_micros(999)), STDERR_CAP)
            .expect_err("a sub-millisecond deadline");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!ran(&spec));
        assert_eq!(children(), []);
    }

    /// Runs a `0755` file with `text` in place of the helper; the outcome.
    fn run_file(text: &[u8]) -> HelperOutcome {
        let case = CaseDir::new();
        let mut spec = spec(&case, "complete", worker());
        let program = case.join("not-an-executable");
        fs::write(&program, text).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        spec.program = program;
        spec.prefix_args.clear();
        run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP)
            .expect("an outcome, not a spawn error")
    }

    #[test]
    fn failed_execve_is_not_a_spawn_error() {
        // A 0755 file the kernel refuses to execute: its interpreter does
        // not exist, so execve fails with ENOENT. The child exits 127.
        let _children = child_lock();
        let outcome = run_file(b"#!/nonexistent/book2-lab-interpreter\n");
        assert!(
            matches!(outcome, HelperOutcome::Exited { code: 127, .. }),
            "{}",
            show(&outcome)
        );
        assert_eq!(children(), []);
    }

    #[test]
    fn text_file_without_a_shebang_is_not_run_by_a_shell() {
        // execve fails with ENOEXEC. glibc's execvp would then run the file
        // with /bin/sh, which would exit 42 here; the child exits 127.
        let _children = child_lock();
        let outcome = run_file(b"exit 42\n");
        assert!(
            matches!(outcome, HelperOutcome::Exited { code: 127, .. }),
            "{}",
            show(&outcome)
        );
        assert_eq!(children(), []);
    }

    #[test]
    fn parent_check_function_reports_a_gone_parent() {
        assert!(parent_is(ppid()));
        assert!(!parent_is(ppid() + 1));
    }

    /// Puts the saved `SIGCHLD` action back when dropped.
    struct RestoreSigchld(libc::sigaction);

    impl Drop for RestoreSigchld {
        fn drop(&mut self) {
            // SAFETY: the action is the one sigaction returned for SIGCHLD.
            let restored = unsafe { libc::sigaction(libc::SIGCHLD, &self.0, std::ptr::null_mut()) };
            assert_eq!(restored, 0, "{}", io::Error::last_os_error());
        }
    }

    #[test]
    fn ignored_sigchld_refuses_to_spawn() {
        let _children = child_lock();
        let case = CaseDir::new();
        let spec = spec(&case, "complete", worker());
        let restore = {
            let mut ignore = MaybeUninit::<libc::sigaction>::zeroed();
            let mut old = MaybeUninit::<libc::sigaction>::uninit();
            // SAFETY: a zeroed sigaction is valid; only its handler is set.
            unsafe { (*ignore.as_mut_ptr()).sa_sigaction = libc::SIG_IGN };
            // SAFETY: both pointers are valid sigaction buffers.
            let set = unsafe { libc::sigaction(libc::SIGCHLD, ignore.as_ptr(), old.as_mut_ptr()) };
            assert_eq!(set, 0, "{}", io::Error::last_os_error());
            // SAFETY: sigaction succeeded, so it filled `old`.
            RestoreSigchld(unsafe { old.assume_init() })
        };
        let refused = run_helper(&spec, &contract(8, GENEROUS), STDERR_CAP);
        drop(restore);
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(!ran(&spec));
        assert_eq!(children(), []);
    }
}
