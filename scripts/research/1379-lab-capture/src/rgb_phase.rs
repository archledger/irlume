// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The RGB phase launcher of the lab guest: one parameter line in, the
//! helper run once under [`run_helper`], one result line out.
//!
//! The launcher opens no device and writes no journal record. The
//! supervisor binds the helper's home and verdict file before it starts the
//! launcher and judges the run from the driver's records; everything the
//! launcher prints is a claim.

use std::ffi::{CString, OsString};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::helper::memfd::{Frame, HelperContract, CONTRACT_ID, MAX_FRAMES};
use crate::helper::protocol::{Message, KIND_STAGE, KIND_STOP_REPORT};
use crate::helper::spawn::{check_helper, run_helper, HelperOutcome, HelperSpec};
use crate::operation::RgbMode;
use crate::sha256;

/// The supervisor's journal directory, which holds each launch's home and
/// verdict file.
pub const JOURNAL: &str = "/run/book2-lab/journal";
/// The helper the lab image stages: root-owned, mode `0755`, in a
/// root-owned directory of mode `0755`.
pub const HELPER_PROGRAM: &str = "/lab/rgb-helper";
/// The longest parameter line, its newline not counted.
pub const MAX_PARAM_LINE: usize = 512;
/// The helper's stderr bytes the launcher keeps and passes on.
pub const STDERR_CAP: usize = 64 * 1024;
/// The longest deadline a parameter line may ask for.
pub const MAX_DEADLINE_MS: u64 = 60_000;
/// Launch 1, and launch 2 in a case that launches twice.
pub const MAX_LAUNCH: u32 = 2;

/// The exit status after a complete parse of the helper's output.
pub const EXIT_PARSED: u8 = 0;
/// The exit status after a refusal before the spawn.
pub const EXIT_REFUSED: u8 = 2;
/// The exit status of any other end.
pub const EXIT_OTHER: u8 = 3;

/// A file's identity: the device number of its filesystem and its inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
}

/// A parsed parameter line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub case: String,
    pub launch: u32,
    pub home: PathBuf,
    pub home_id: FileId,
    pub verdict: PathBuf,
    pub verdict_id: FileId,
    pub frames: u32,
    pub deadline: Duration,
}

/// Why the launcher refused before the spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The parameter line could not be read or parsed; the detail names the
    /// part.
    Params(&'static str),
    /// `no_new_privs` is not set.
    Privileges,
    /// The home is not the recorded directory.
    Home,
    /// The verdict file is not the recorded file.
    Verdict,
    /// The helper or a directory above it failed [`check_helper`].
    Helper(String),
}

impl Refusal {
    /// The word the result line names the refusal with.
    pub fn word(&self) -> &'static str {
        match self {
            Refusal::Params(_) => "params",
            Refusal::Privileges => "privileges",
            Refusal::Home => "home",
            Refusal::Verdict => "verdict",
            Refusal::Helper(_) => "helper",
        }
    }
}

/// The program the launcher runs and the uid that must own it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub program: PathBuf,
    /// Arguments before the contract's; empty for the lab's helper.
    pub prefix_args: Vec<OsString>,
    pub uid: u32,
}

/// The lab image's helper: [`HELPER_PROGRAM`], no prefix, owned by root.
pub fn lab_launch() -> Launch {
    Launch {
        program: PathBuf::from(HELPER_PROGRAM),
        prefix_args: Vec::new(),
        uid: 0,
    }
}

/// What one launch prints and how it exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseResult {
    /// The result line, without its newline.
    pub line: String,
    pub status: u8,
    /// The helper's stderr, or the launcher's own reason, for descriptor 2.
    pub stderr: Vec<u8>,
}

/// Reads the parameter line: printable ASCII up to a newline, at most
/// [`MAX_PARAM_LINE`] bytes before it.
///
/// # Errors
///
/// [`Refusal::Params`] when the source ends before a newline, the line is
/// too long or holds another byte, or a read fails.
pub fn read_param_line(source: &mut impl Read) -> Result<String, Refusal> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match source.read(&mut byte) {
            Ok(0) => return Err(Refusal::Params("line")),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Refusal::Params("read")),
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == MAX_PARAM_LINE || !(0x20..0x7f).contains(&byte[0]) {
            return Err(Refusal::Params("line"));
        }
        line.push(byte[0]);
    }
    String::from_utf8(line).map_err(|_| Refusal::Params("line"))
}

/// Plain decimal: ASCII digits only, without sign or leading zero.
fn decimal(word: &str) -> Option<u64> {
    let digits = !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    if !digits || word.len() > 20 || (word.len() > 1 && word.starts_with('0')) {
        return None;
    }
    word.parse().ok()
}

/// `<major>:<minor>:<inode>`, each [`decimal`], the inode not 0.
fn file_id(word: &str) -> Option<FileId> {
    let mut parts = word.split(':');
    let (Some(major), Some(minor), Some(inode), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    Some(FileId {
        major: u32::try_from(decimal(major)?).ok()?,
        minor: u32::try_from(decimal(minor)?).ok()?,
        inode: decimal(inode).filter(|inode| *inode != 0)?,
    })
}

/// The value of `word` when it is `<key>=<value>`.
fn field<'a>(word: &'a str, key: &'static str) -> Result<&'a str, Refusal> {
    word.strip_prefix(key)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(Refusal::Params(key))
}

/// 1 to 48 of `a-z`, `0-9` and `-`, not first `-`.
fn case_name(word: &str) -> bool {
    (1..=48).contains(&word.len())
        && !word.starts_with('-')
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parses `rgb-phase v1 case=<c> launch=<n> home=<path>
/// home-id=<maj>:<min>:<ino> verdict=<path> verdict-id=<maj>:<min>:<ino>
/// frames=<n> deadline-ms=<ms>`: those fields in that order, one space
/// apart. The case is 1 to 48 of `a-z`, `0-9` and `-`, not first `-`; the
/// launch is 1 to [`MAX_LAUNCH`]; the paths are the launch's own in
/// [`JOURNAL`]; an inode is not 0; frames are 1 to [`MAX_FRAMES`]; the
/// deadline is 1 to [`MAX_DEADLINE_MS`] ms. Numbers are plain decimal.
///
/// # Errors
///
/// [`Refusal::Params`] naming the first part that does not match.
pub fn parse_params(line: &str) -> Result<Params, Refusal> {
    let words: Vec<&str> = line.split(' ').collect();
    let [prefix, version, case, launch, home, home_id, verdict, verdict_id, frames, deadline] =
        words[..]
    else {
        return Err(Refusal::Params("fields"));
    };
    if prefix != "rgb-phase" || version != "v1" {
        return Err(Refusal::Params("version"));
    }
    let case = field(case, "case")?;
    if !case_name(case) {
        return Err(Refusal::Params("case"));
    }
    let launch = decimal(field(launch, "launch")?)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_LAUNCH).contains(n))
        .ok_or(Refusal::Params("launch"))?;
    let home = field(home, "home")?;
    if home != format!("{JOURNAL}/helper-home.{launch}") {
        return Err(Refusal::Params("home"));
    }
    let home_id = file_id(field(home_id, "home-id")?).ok_or(Refusal::Params("home-id"))?;
    let verdict = field(verdict, "verdict")?;
    if verdict != format!("{JOURNAL}/guard-verdict.{launch}") {
        return Err(Refusal::Params("verdict"));
    }
    let verdict_id =
        file_id(field(verdict_id, "verdict-id")?).ok_or(Refusal::Params("verdict-id"))?;
    let frames = decimal(field(frames, "frames")?)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_FRAMES).contains(n))
        .ok_or(Refusal::Params("frames"))?;
    let deadline = decimal(field(deadline, "deadline-ms")?)
        .filter(|ms| (1..=MAX_DEADLINE_MS).contains(ms))
        .ok_or(Refusal::Params("deadline-ms"))?;
    Ok(Params {
        case: case.to_owned(),
        launch,
        home: PathBuf::from(home),
        home_id,
        verdict: PathBuf::from(verdict),
        verdict_id,
        frames,
        deadline: Duration::from_millis(deadline),
    })
}

/// Whether `no_new_privs` is set on the calling thread.
pub fn no_new_privs() -> bool {
    // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointer; the unused arguments are 0.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 }
}

/// `fstatat(AT_SYMLINK_NOFOLLOW)` of `path`.
fn lstat(path: &Path) -> io::Result<libc::stat> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated and `stat` a writable stat buffer, as
    // fstatat requires.
    let got = unsafe {
        libc::fstatat(
            libc::AT_FDCWD,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if got != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded, so it filled `stat`.
    Ok(unsafe { stat.assume_init() })
}

/// The path, not followed if it is a symbolic link, is a directory
/// (`directory`) or a regular file with identity `id`. Nothing is opened.
///
/// # Errors
///
/// [`Refusal::Home`] for a directory, [`Refusal::Verdict`] for a file, when
/// the path is missing, of another type or another identity.
pub fn check_bound(path: &Path, id: FileId, directory: bool) -> Result<(), Refusal> {
    let refusal = if directory {
        Refusal::Home
    } else {
        Refusal::Verdict
    };
    let kind = if directory {
        libc::S_IFDIR
    } else {
        libc::S_IFREG
    };
    let stat = lstat(path).map_err(|_| refusal.clone())?;
    let same = stat.st_mode & libc::S_IFMT == kind
        && stat.st_dev == libc::makedev(id.major, id.minor)
        && stat.st_ino == id.inode;
    if same {
        Ok(())
    } else {
        Err(refusal)
    }
}

/// `items` joined by commas, or `-` when there are none.
fn list<T: ToString>(items: &[T]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// The SHA-256 the line names: each frame's sequence, little-endian, and
/// its SHA-256, in file order.
fn frames_digest(frames: &[Frame]) -> String {
    let mut bytes = Vec::with_capacity(frames.len() * 36);
    for frame in frames {
        bytes.extend_from_slice(&frame.sequence.to_le_bytes());
        bytes.extend_from_slice(&frame.digest);
    }
    sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `HELPER launch=<n> <outcome> stages=<codes> stop=<code|none>
/// frames=<n> seq=<list> digest=<sha256>`.
fn line(launch: u32, outcome: &str, stages: &[u64], stop: Option<u8>, frames: &[Frame]) -> String {
    let stop = stop.map_or_else(|| "none".to_owned(), |code| code.to_string());
    let sequences: Vec<u32> = frames.iter().map(|frame| frame.sequence).collect();
    let digest = if frames.is_empty() {
        "-".to_owned()
    } else {
        frames_digest(frames)
    };
    format!(
        "HELPER launch={launch} {outcome} stages={} stop={stop} frames={} seq={} digest={digest}",
        list(stages),
        frames.len(),
        list(&sequences),
    )
}

/// The result of a refusal before the spawn, for launch `launch` (0 when
/// the parameter line was not read): the outcome word `refused:<word>` and
/// exit status [`EXIT_REFUSED`].
pub fn refused(launch: u32, refusal: &Refusal) -> PhaseResult {
    let word = refusal.word();
    let reason = match refusal {
        Refusal::Params(part) => format!("rgb-phase: refused: {word} ({part})\n"),
        Refusal::Helper(detail) => format!("rgb-phase: refused: {word}: {detail}\n"),
        _ => format!("rgb-phase: refused: {word}\n"),
    };
    PhaseResult {
        line: line(launch, &format!("refused:{word}"), &[], None, &[]),
        status: EXIT_REFUSED,
        stderr: reason.into_bytes(),
    }
}

/// The stages a run reported, in order, and its final stop report.
fn claims(messages: &[Message]) -> (Vec<u64>, Option<u8>) {
    let stages = messages
        .iter()
        .filter(|message| message.kind == KIND_STAGE)
        .map(|message| message.arg)
        .collect();
    let stop = messages
        .iter()
        .rev()
        .find(|message| message.kind == KIND_STOP_REPORT)
        .map(|message| message.code);
    (stages, stop)
}

/// The result of a helper run. Exit status [`EXIT_PARSED`] only for exit
/// 0, a final stop report of 0 or none, and an output that parses against
/// `contract`; exit 0 with another final stop report, or with an output
/// that does not parse, is `malformed` (D3). Every other end is
/// [`EXIT_OTHER`] and names no frames.
pub fn outcome_result(
    launch: u32,
    outcome: HelperOutcome,
    contract: &HelperContract,
) -> PhaseResult {
    let other = |outcome: &str, messages: &[Message], stderr: Vec<u8>| {
        let (stages, stop) = claims(messages);
        PhaseResult {
            line: line(launch, outcome, &stages, stop, &[]),
            status: EXIT_OTHER,
            stderr,
        }
    };
    match outcome {
        HelperOutcome::Exited {
            code: 0,
            output,
            stderr,
            messages,
        } => {
            let (stages, stop) = claims(&messages);
            let frames = match stop {
                Some(code) if code != 0 => None,
                _ => output.parse(contract).ok(),
            };
            match frames {
                Some(frames) => PhaseResult {
                    line: line(launch, "exited 0", &stages, stop, &frames),
                    status: EXIT_PARSED,
                    stderr,
                },
                None => other("malformed", &messages, stderr),
            }
        }
        HelperOutcome::Exited {
            code,
            stderr,
            messages,
            ..
        } => other(&format!("exited {code}"), &messages, stderr),
        HelperOutcome::Signalled { stderr, messages } => other("signalled", &messages, stderr),
        HelperOutcome::Killed {
            stderr, messages, ..
        } => other("killed", &messages, stderr),
        HelperOutcome::Unreaped { .. } => other("unreaped", &[], Vec::new()),
        HelperOutcome::MalformedControl {
            stderr, messages, ..
        } => other("malformed", &messages, stderr),
    }
}

/// Runs launch `params.launch`: checks `no_new_privs`, the bound home and
/// verdict file and the helper, then runs the helper once in the lab's
/// mode and reports it. A failure of the run itself, with no outcome, is
/// the outcome word `failed`.
pub fn run_rgb_phase(params: &Params, launch: &Launch) -> PhaseResult {
    if !no_new_privs() {
        return refused(params.launch, &Refusal::Privileges);
    }
    let bound = check_bound(&params.home, params.home_id, true)
        .and_then(|()| check_bound(&params.verdict, params.verdict_id, false));
    if let Err(refusal) = bound {
        return refused(params.launch, &refusal);
    }
    let spec = HelperSpec {
        program: launch.program.clone(),
        prefix_args: launch.prefix_args.clone(),
        uid: launch.uid,
        helper_home: params.home.clone(),
        // SAFETY: getpid takes no arguments and cannot fail.
        expected_parent: unsafe { libc::getpid() },
    };
    if let Err(error) = check_helper(&spec) {
        return refused(params.launch, &Refusal::Helper(error.to_string()));
    }
    let contract = HelperContract {
        id: CONTRACT_ID,
        mode: RgbMode::Sim1280x960,
        frames: params.frames,
        deadline: params.deadline,
    };
    match run_helper(&spec, &contract, STDERR_CAP) {
        Ok(outcome) => outcome_result(params.launch, outcome, &contract),
        Err(error) => PhaseResult {
            line: line(params.launch, "failed", &[], None, &[]),
            status: EXIT_OTHER,
            stderr: format!("rgb-phase: helper run failed: {error}\n").into_bytes(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_bound, lab_launch, no_new_privs, outcome_result, parse_params, read_param_line,
        refused, run_rgb_phase, FileId, Launch, Params, PhaseResult, Refusal, EXIT_OTHER,
        EXIT_PARSED, EXIT_REFUSED, HELPER_PROGRAM,
    };
    use crate::helper::memfd::{
        HelperContract, OutputMemfd, CONTRACT_ID, HEADER_LEN, MAGIC, RECORD_LEN, VERSION,
    };
    use crate::helper::protocol::{
        Message, KIND_FRAMES, KIND_REFUSED, KIND_STAGE, KIND_STOP_REPORT,
    };
    use crate::helper::spawn::HelperOutcome;
    use crate::operation::RgbMode;
    use crate::sha256::digest;
    use crate::testing::{child_lock, CaseDir};
    use std::env;
    use std::ffi::OsString;
    use std::fs::{self, DirBuilder, File};
    use std::io::{self, Read};
    use std::os::fd::AsFd;
    use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const GOLDEN: &str = include_str!("../fixtures/rgb-memfd-golden.sha256");
    const LINE: &str = "rgb-phase v1 case=rgb-burst launch=1 \
        home=/run/book2-lab/journal/helper-home.1 home-id=0:42:100 \
        verdict=/run/book2-lab/journal/guard-verdict.1 verdict-id=0:42:101 \
        frames=16 deadline-ms=10000";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn id_of(path: &Path) -> FileId {
        let meta = fs::symlink_metadata(path).unwrap();
        FileId {
            major: libc::major(meta.dev()),
            minor: libc::minor(meta.dev()),
            inode: meta.ino(),
        }
    }

    /// Sets `no_new_privs` on the calling thread, where the launcher's
    /// checks and its spawn run; harmless to the rest of the test process.
    fn set_no_new_privs() {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
        let got = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        assert_eq!(got, 0, "{}", io::Error::last_os_error());
    }

    #[test]
    fn the_parameter_line_parses() {
        let params = parse_params(LINE).unwrap();
        assert_eq!(
            params,
            Params {
                case: "rgb-burst".into(),
                launch: 1,
                home: "/run/book2-lab/journal/helper-home.1".into(),
                home_id: FileId {
                    major: 0,
                    minor: 42,
                    inode: 100
                },
                verdict: "/run/book2-lab/journal/guard-verdict.1".into(),
                verdict_id: FileId {
                    major: 0,
                    minor: 42,
                    inode: 101
                },
                frames: 16,
                deadline: Duration::from_millis(10_000),
            }
        );
        let second = LINE
            .replace("launch=1", "launch=2")
            .replace("home.1", "home.2")
            .replace("verdict.1", "verdict.2");
        assert_eq!(parse_params(&second).unwrap().launch, 2);
        for bound in ["frames=1 ", "frames=64 "] {
            assert!(
                parse_params(&LINE.replace("frames=16 ", bound)).is_ok(),
                "{bound}"
            );
        }
        for bound in ["deadline-ms=1", "deadline-ms=60000"] {
            assert!(
                parse_params(&LINE.replace("deadline-ms=10000", bound)).is_ok(),
                "{bound}"
            );
        }
    }

    #[test]
    fn parameter_refusals() {
        let refused_lines: Vec<String> = vec![
            String::new(),
            LINE.replace("rgb-phase v1", "rgb-phase v2"),
            LINE.replace("rgb-phase v1", "rgb-phase"),
            format!("{LINE} extra=1"),
            format!("{LINE} "),
            format!(" {LINE}"),
            LINE.replace(" launch=1", "  launch=1"),
            LINE.replace("case=rgb-burst launch=1", "launch=1 case=rgb-burst"),
            LINE.replace("case=rgb-burst", "case="),
            LINE.replace("case=rgb-burst", "case=RGB-burst"),
            LINE.replace("case=rgb-burst", "case=-rgb"),
            LINE.replace("case=rgb-burst", "case=rgb_burst"),
            LINE.replace("case=rgb-burst", &format!("case={}", "a".repeat(49))),
            LINE.replace("launch=1", "launch=0"),
            LINE.replace("launch=1", "launch=3"),
            LINE.replace("launch=1", "launch=01"),
            LINE.replace("launch=1", "launch=+1"),
            // Another launch's paths.
            LINE.replace("home.1", "home.2"),
            LINE.replace("verdict.1 ", "verdict.2 "),
            LINE.replace("/run/book2-lab/journal/helper-home.1", "/tmp/helper-home.1"),
            LINE.replace(
                "/run/book2-lab/journal/guard-verdict.1",
                "/run/book2-lab/guard-verdict.1",
            ),
            LINE.replace("home-id=0:42:100", "home-id=0:42"),
            LINE.replace("home-id=0:42:100", "home-id=0:42:0"),
            LINE.replace("home-id=0:42:100", "home-id=0:042:100"),
            LINE.replace("home-id=0:42:100", "home-id=0:42 100"),
            LINE.replace("verdict-id=0:42:101", "verdict-id=0:42:101:5"),
            LINE.replace("verdict-id=0:42:101", "verdict-id=x:42:101"),
            LINE.replace("verdict-id=0:42:101", "verdict-id=4294967296:42:101"),
            LINE.replace("frames=16", "frames=0"),
            LINE.replace("frames=16", "frames=65"),
            LINE.replace("frames=16", "frames=016"),
            LINE.replace("deadline-ms=10000", "deadline-ms=0"),
            LINE.replace("deadline-ms=10000", "deadline-ms=60001"),
            LINE.replace("deadline-ms=10000", "deadline-ms=10000ms"),
            LINE.replace("deadline-ms=10000", "deadline=10000"),
        ];
        for line in &refused_lines {
            match parse_params(line) {
                Err(Refusal::Params(_)) => {}
                other => panic!("{line:?} gave {other:?}"),
            }
        }
    }

    #[test]
    fn the_line_is_read_up_to_its_newline() {
        let mut source = format!("{LINE}\nleft for nobody").into_bytes();
        let mut reader = &source[..];
        assert_eq!(read_param_line(&mut reader).unwrap(), LINE);
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "left for nobody");
        for bad in [
            LINE.as_bytes().to_vec(),
            format!("{}\n", "a".repeat(513)).into_bytes(),
            b"rgb-phase\tv1\n".to_vec(),
            b"rgb-phase v1\x7f\n".to_vec(),
            vec![b'a', 0xc3, 0xa9, b'\n'],
            Vec::new(),
        ] {
            let mut reader = &bad[..];
            assert!(
                matches!(read_param_line(&mut reader), Err(Refusal::Params(_))),
                "{bad:?}"
            );
        }
        source.truncate(0);
        source.extend_from_slice(format!("{}\n", "a".repeat(512)).as_bytes());
        assert!(read_param_line(&mut &source[..]).is_ok());
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        }
        assert!(matches!(
            read_param_line(&mut Failing),
            Err(Refusal::Params(_))
        ));
    }

    #[test]
    fn identity_must_match() {
        let case = CaseDir::new();
        let home = case.join("helper-home.1");
        DirBuilder::new().mode(0o700).create(&home).unwrap();
        let verdict = case.join("guard-verdict.1");
        File::create(&verdict).unwrap();
        let (home_id, verdict_id) = (id_of(&home), id_of(&verdict));
        assert_eq!(check_bound(&home, home_id, true), Ok(()));
        assert_eq!(check_bound(&verdict, verdict_id, false), Ok(()));
        // Another inode or device, or the other kind of file.
        let other_inode = FileId {
            inode: home_id.inode + 1,
            ..home_id
        };
        let other_device = FileId {
            minor: home_id.minor + 1,
            ..home_id
        };
        assert_eq!(check_bound(&home, other_inode, true), Err(Refusal::Home));
        assert_eq!(check_bound(&home, other_device, true), Err(Refusal::Home));
        assert_eq!(check_bound(&verdict, verdict_id, true), Err(Refusal::Home));
        assert_eq!(check_bound(&home, home_id, false), Err(Refusal::Verdict));
        let wrong = FileId {
            inode: verdict_id.inode + 1,
            ..verdict_id
        };
        assert_eq!(check_bound(&verdict, wrong, false), Err(Refusal::Verdict));
        // A link to the recorded file is not the recorded file, nor is nothing.
        let link = case.join("link");
        std::os::unix::fs::symlink(&verdict, &link).unwrap();
        assert_eq!(check_bound(&link, verdict_id, false), Err(Refusal::Verdict));
        assert_eq!(
            check_bound(&case.join("absent"), verdict_id, false),
            Err(Refusal::Verdict)
        );
    }

    #[test]
    fn the_lab_launch_is_the_staged_helper() {
        assert_eq!(
            lab_launch(),
            Launch {
                program: PathBuf::from(HELPER_PROGRAM),
                prefix_args: Vec::new(),
                uid: 0,
            }
        );
        assert_eq!(HELPER_PROGRAM, "/lab/rgb-helper");
    }

    /// A contract of `frames` frames in the lab's mode.
    fn contract(frames: u32) -> HelperContract {
        HelperContract {
            id: CONTRACT_ID,
            mode: RgbMode::Sim1280x960,
            frames,
            deadline: Duration::from_secs(10),
        }
    }

    /// The golden image of `test_rgb_helper.cpp`: two frames, sequences 10
    /// and 13, frame k with Y(x, y) = (x + y + k) and UV(x, y) = (x ^ y ^ k).
    fn golden_output() -> (OutputMemfd, Vec<u8>) {
        let contract = contract(2);
        let output = OutputMemfd::create(&contract).unwrap();
        let file = File::from(output.as_fd().try_clone_to_owned().unwrap());
        let [width, height, _, _] = contract.dimensions().map(|v| v as usize);
        let mut image = Vec::new();
        let mut header = [0u8; HEADER_LEN];
        header[..8].copy_from_slice(&MAGIC);
        header[8..12].copy_from_slice(&VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&64u32.to_le_bytes());
        header[16..24].copy_from_slice(&CONTRACT_ID.to_le_bytes());
        header[24..28].copy_from_slice(&2u32.to_le_bytes());
        for (i, value) in contract.dimensions().into_iter().enumerate() {
            header[28 + 4 * i..32 + 4 * i].copy_from_slice(&value.to_le_bytes());
        }
        let per_frame = u32::try_from(contract.bytes_per_frame()).unwrap();
        header[44..48].copy_from_slice(&per_frame.to_le_bytes());
        image.extend_from_slice(&header);
        for k in 0..2usize {
            let mut frame = Vec::with_capacity(contract.bytes_per_frame());
            for y in 0..height {
                frame.extend((0..width).map(|x| ((x + y + k) & 0xff) as u8));
            }
            for y in 0..height / 2 {
                frame.extend((0..width).map(|x| ((x ^ y ^ k) & 0xff) as u8));
            }
            let mut record = [0u8; RECORD_LEN];
            record[..4].copy_from_slice(&(10 + 3 * k as u32).to_le_bytes());
            record[8..16].copy_from_slice(&(1_000_000_000 + k as u64 * 33_333_333).to_le_bytes());
            record[32..].copy_from_slice(&digest(&frame));
            image.extend_from_slice(&record);
            image.extend_from_slice(&frame);
        }
        file.write_all_at(&image, 0).unwrap();
        (output, image)
    }

    #[test]
    fn golden_image_parses() {
        let (output, image) = golden_output();
        // The bytes the C++ writer makes, by the committed digest.
        let want = GOLDEN.split_whitespace().next().unwrap();
        assert_eq!(hex(&digest(&image)), want);
        let frames = output.parse(&contract(2)).unwrap();
        assert_eq!(
            frames.iter().map(|f| f.sequence).collect::<Vec<_>>(),
            [10, 13]
        );
        assert_eq!(
            frames.iter().map(|f| f.timestamp).collect::<Vec<_>>(),
            [1_000_000_000, 1_033_333_333]
        );
    }

    fn stage(arg: u64) -> Message {
        Message {
            kind: KIND_STAGE,
            code: 0,
            arg,
        }
    }

    fn stop(code: u8) -> Message {
        Message {
            kind: KIND_STOP_REPORT,
            code,
            arg: 0,
        }
    }

    /// The digest the line names: each frame's sequence, little-endian, and
    /// its SHA-256, in file order.
    fn frames_digest(frames: &[(u32, [u8; 32])]) -> String {
        let mut bytes = Vec::new();
        for (sequence, frame) in frames {
            bytes.extend_from_slice(&sequence.to_le_bytes());
            bytes.extend_from_slice(frame);
        }
        hex(&digest(&bytes))
    }

    #[test]
    fn the_line_names_every_outcome() {
        let all_stages: Vec<Message> = (1..=10).map(stage).chain([stop(0)]).collect();
        // Exit 0 with a clean stop and the golden output: the only status 0.
        let (output, image) = golden_output();
        let frame = |k: usize| -> [u8; 32] {
            let at = 64 + k * (64 + 1_843_200) + 64;
            digest(&image[at..at + 1_843_200])
        };
        let done = outcome_result(
            1,
            HelperOutcome::Exited {
                code: 0,
                output,
                stderr: b"camera id x\n".to_vec(),
                messages: all_stages.clone(),
            },
            &contract(2),
        );
        assert_eq!(
            done,
            PhaseResult {
                line: format!(
                    "HELPER launch=1 exited 0 stages=1,2,3,4,5,6,7,8,9,10 stop=0 frames=2 seq=10,13 digest={}",
                    frames_digest(&[(10, frame(0)), (13, frame(1))])
                ),
                status: EXIT_PARSED,
                stderr: b"camera id x\n".to_vec(),
            }
        );
        // A refusal message is no stage; frames messages are not counted either.
        let messages = vec![
            stage(1),
            stage(2),
            Message {
                kind: KIND_REFUSED,
                code: 3,
                arg: 16,
            },
            Message {
                kind: KIND_FRAMES,
                code: 0,
                arg: 5,
            },
        ];
        let failed = outcome_result(
            2,
            HelperOutcome::Exited {
                code: 3,
                output: OutputMemfd::create(&contract(2)).unwrap(),
                stderr: Vec::new(),
                messages: messages.clone(),
            },
            &contract(2),
        );
        assert_eq!(
            failed.line,
            "HELPER launch=2 exited 3 stages=1,2 stop=none frames=0 seq=- digest=-"
        );
        assert_eq!(failed.status, EXIT_OTHER);
        let signalled = outcome_result(
            1,
            HelperOutcome::Signalled {
                stderr: b"x".to_vec(),
                messages: vec![stage(1), stop(1)],
            },
            &contract(2),
        );
        assert_eq!(
            (
                signalled.line.as_str(),
                signalled.status,
                signalled.stderr.as_slice()
            ),
            (
                "HELPER launch=1 signalled stages=1 stop=1 frames=0 seq=- digest=-",
                EXIT_OTHER,
                &b"x"[..]
            )
        );
        let killed = outcome_result(
            1,
            HelperOutcome::Killed {
                output: OutputMemfd::create(&contract(2)).unwrap(),
                stderr: Vec::new(),
                messages: (1..=8).map(stage).collect(),
            },
            &contract(2),
        );
        assert_eq!(
            (killed.line.as_str(), killed.status),
            (
                "HELPER launch=1 killed stages=1,2,3,4,5,6,7,8 stop=none frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
        let unreaped = outcome_result(1, HelperOutcome::Unreaped { pidfd: None }, &contract(2));
        assert_eq!(
            (unreaped.line.as_str(), unreaped.status),
            (
                "HELPER launch=1 unreaped stages=- stop=none frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
        let malformed = outcome_result(
            1,
            HelperOutcome::MalformedControl {
                reason: "helper-message-magic".into(),
                stderr: Vec::new(),
                messages: vec![stage(1)],
            },
            &contract(2),
        );
        assert_eq!(
            (malformed.line.as_str(), malformed.status),
            (
                "HELPER launch=1 malformed stages=1 stop=none frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
    }

    #[test]
    fn exit_zero_is_a_claim_held_to_its_reports_and_output() {
        // D3: exit 0 after a final stop report other than 0 is malformed.
        let (output, _) = golden_output();
        let partial = outcome_result(
            1,
            HelperOutcome::Exited {
                code: 0,
                output,
                stderr: Vec::new(),
                messages: vec![stage(7), stop(0), stop(1)],
            },
            &contract(2),
        );
        assert_eq!(
            (partial.line.as_str(), partial.status),
            (
                "HELPER launch=1 malformed stages=7 stop=1 frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
        // The final report decides: a partial one then a clean one is clean.
        let (output, _) = golden_output();
        let recovered = outcome_result(
            1,
            HelperOutcome::Exited {
                code: 0,
                output,
                stderr: Vec::new(),
                messages: vec![stop(1), stop(0)],
            },
            &contract(2),
        );
        assert_eq!(recovered.status, EXIT_PARSED);
        assert!(recovered
            .line
            .starts_with("HELPER launch=1 exited 0 stages=- stop=0 frames=2 seq=10,13 digest="));
        // Exit 0 without any stop report is held only to its output.
        let (output, _) = golden_output();
        let silent = outcome_result(
            1,
            HelperOutcome::Exited {
                code: 0,
                output,
                stderr: Vec::new(),
                messages: Vec::new(),
            },
            &contract(2),
        );
        assert_eq!(silent.status, EXIT_PARSED);
        // Exit 0 with an output that does not parse: here, nothing written at all.
        let empty = outcome_result(
            1,
            HelperOutcome::Exited {
                code: 0,
                output: OutputMemfd::create(&contract(2)).unwrap(),
                stderr: Vec::new(),
                messages: vec![stop(0)],
            },
            &contract(2),
        );
        assert_eq!(
            (empty.line.as_str(), empty.status),
            (
                "HELPER launch=1 malformed stages=- stop=0 frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
    }

    #[test]
    fn refusals_before_the_spawn_name_themselves() {
        let unread = refused(0, &Refusal::Params("line"));
        assert_eq!(
            (unread.line.as_str(), unread.status),
            (
                "HELPER launch=0 refused:params stages=- stop=none frames=0 seq=- digest=-",
                EXIT_REFUSED
            )
        );
        assert_eq!(unread.stderr, b"rgb-phase: refused: params (line)\n");
        for (refusal, word) in [
            (Refusal::Privileges, "privileges"),
            (Refusal::Home, "home"),
            (Refusal::Verdict, "verdict"),
            (
                Refusal::Helper("/lab/rgb-helper has mode 777".into()),
                "helper",
            ),
        ] {
            let result = refused(2, &refusal);
            assert_eq!(
                result.line,
                format!(
                    "HELPER launch=2 refused:{word} stages=- stop=none frames=0 seq=- digest=-"
                )
            );
            assert_eq!(result.status, EXIT_REFUSED);
            assert!(String::from_utf8(result.stderr)
                .unwrap()
                .starts_with(&format!("rgb-phase: refused: {word}")));
        }
    }

    /// A launch dir for the fake helper: a 0755 directory owned by this uid
    /// holding a 0755 copy of this test executable.
    fn fake_launch(case: &Path, scenario: &str) -> Launch {
        let dir = case.join("bin");
        DirBuilder::new().mode(0o755).create(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let program = dir.join("helper");
        fs::copy(env::current_exe().unwrap(), &program).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let pid = std::process::id().to_string();
        // The stand-in of helper::tests, launched through the test harness.
        let prefix = [
            "--exact",
            "helper::tests::fake_helper",
            "--nocapture",
            "--",
            "--fake",
            scenario,
            "--expect-ppid",
            &pid,
        ];
        Launch {
            program,
            prefix_args: prefix.iter().map(OsString::from).collect(),
            // SAFETY: getuid takes no arguments and cannot fail.
            uid: unsafe { libc::getuid() },
        }
    }

    /// A launch's home and verdict file in `case`, and its parameters.
    fn bound_params(case: &Path, frames: u32) -> Params {
        let home = case.join("helper-home.1");
        DirBuilder::new().mode(0o700).create(&home).unwrap();
        let verdict = case.join("guard-verdict.1");
        File::create(&verdict).unwrap();
        Params {
            case: "rgb-burst".into(),
            launch: 1,
            home_id: id_of(&home),
            home,
            verdict_id: id_of(&verdict),
            verdict,
            frames,
            deadline: Duration::from_secs(30),
        }
    }

    #[test]
    fn a_launch_runs_the_helper_once_and_reports_it() {
        let _children = child_lock();
        let was_set = no_new_privs();
        let case = CaseDir::new();
        let params = bound_params(&case, 3);
        let launch = fake_launch(&case, "complete");
        if !was_set {
            // Without no_new_privs nothing is spawned.
            let result = run_rgb_phase(&params, &launch);
            assert_eq!(result.status, EXIT_REFUSED, "{}", result.line);
            assert!(result
                .line
                .starts_with("HELPER launch=1 refused:privileges "));
            assert!(!params.home.join("ran").exists());
        }
        set_no_new_privs();
        assert!(no_new_privs());
        // A bound file that is not the recorded one: nothing is spawned.
        let moved = Params {
            verdict_id: FileId {
                inode: 1,
                ..params.verdict_id
            },
            ..params.clone()
        };
        let result = run_rgb_phase(&moved, &launch);
        assert!(
            result.line.starts_with("HELPER launch=1 refused:verdict "),
            "{}",
            result.line
        );
        assert!(!params.home.join("ran").exists());
        let moved = Params {
            home_id: FileId {
                inode: 1,
                ..params.home_id
            },
            ..params.clone()
        };
        assert!(run_rgb_phase(&moved, &launch)
            .line
            .starts_with("HELPER launch=1 refused:home "));
        // A helper that anyone could have replaced: nothing is spawned.
        fs::set_permissions(&launch.program, fs::Permissions::from_mode(0o775)).unwrap();
        let result = run_rgb_phase(&params, &launch);
        assert!(
            result.line.starts_with("HELPER launch=1 refused:helper "),
            "{}",
            result.line
        );
        assert!(!params.home.join("ran").exists());
        fs::set_permissions(&launch.program, fs::Permissions::from_mode(0o755)).unwrap();
        // The fake helper's complete scenario: three zero frames, sequences 0 to 2.
        let result = run_rgb_phase(&params, &launch);
        let zeros = digest(&vec![0; contract(3).bytes_per_frame()]);
        assert_eq!(
            result.line,
            format!(
                "HELPER launch=1 exited 0 stages=- stop=none frames=3 seq=0,1,2 digest={}",
                frames_digest(&[(0, zeros), (1, zeros), (2, zeros)])
            ),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.status, EXIT_PARSED);
        assert!(params.home.join("ran").exists());
        // A helper that exits 7.
        let case = CaseDir::new();
        let params = bound_params(&case, 3);
        let result = run_rgb_phase(&params, &fake_launch(&case, "exit-7"));
        assert_eq!(
            (result.line.as_str(), result.status),
            (
                "HELPER launch=1 exited 7 stages=- stop=none frames=0 seq=- digest=-",
                EXIT_OTHER
            )
        );
    }
}
