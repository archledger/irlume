// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! A passive observation on a dedicated, non-activated Unix listener.

use crate::{backend::Selection, Response};
use serde::{Deserialize, Serialize};
use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::{
    ffi::OsStrExt as _,
    fs::{FileTypeExt as _, MetadataExt as _},
    net::UnixStream,
};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// This endpoint is bound by a daemon, never supplied by the service manager.
pub const STATUS_PATH: &str = "/run/irlume-backend-status-v1.sock";
const REQUEST: &[u8] = b"\"BackendStatus\"\n";
const MAX_REPLY: usize = 512;

/// Engine readiness does not imply that face authentication is qualified.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendReadiness {
    /// No worker currently admits face work (startup or rebuild).
    Starting,
    /// A worker published the applied selection.
    Ready,
    /// A state this build does not know (a newer daemon). It never confirms
    /// an engine.
    #[serde(other)]
    Unknown,
}

/// No account or hardware state belongs on this endpoint.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackendStatus {
    /// The applied selection, absent before the worker is ready.
    pub active: Option<Selection>,
    /// Current engine state.
    pub readiness: BackendReadiness,
}

impl BackendStatus {
    /// No engine is confirmed yet.
    #[must_use]
    pub const fn starting() -> Self {
        Self {
            active: None,
            readiness: BackendReadiness::Starting,
        }
    }

    /// Report the worker's actual selection.
    #[must_use]
    pub const fn ready(selection: Selection) -> Self {
        Self {
            active: Some(selection),
            readiness: BackendReadiness::Ready,
        }
    }

    /// Require both a ready reply and an exact backend/generation match.
    #[must_use]
    pub fn confirmed(self, configured: Selection) -> bool {
        self.readiness == BackendReadiness::Ready && self.active == Some(configured)
    }
}

/// Query the passive endpoint and return the verified root peer's PID.
/// This never connects to the authentication socket or reads environment overrides.
///
/// # Errors
/// Fails on missing or busy endpoint, a non-root peer, an invalid frame, or
/// reaching the deadline. The caller must not infer active from such a failure.
pub fn query(deadline: Instant) -> io::Result<(u32, BackendStatus)> {
    query_at(Path::new("/run"), Path::new(STATUS_PATH), 0, deadline)
}

/// [`query`] against `endpoint` below a directory that must belong to
/// `owner`: the production pair with root, or a private pair in a test.
/// Only the parent's kind, owner and mode, the endpoint's kind and owner,
/// and the peer's credentials decide. Nothing here can start a process.
fn query_at(
    dir: &Path,
    endpoint: &Path,
    owner: u32,
    deadline: Instant,
) -> io::Result<(u32, BackendStatus)> {
    let _ = remaining(deadline)?;
    let dir = std::fs::symlink_metadata(dir)?;
    let found = std::fs::symlink_metadata(endpoint)?;
    if !dir.is_dir()
        || dir.uid() != owner
        || dir.mode() & 0o022 != 0
        || !found.file_type().is_socket()
        || found.uid() != owner
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stream = connect_now(endpoint)?;
    let pid = root_peer_pid(&stream)?;
    exchange(&stream, deadline).map(|status| (pid, status))
}

/// Answer exactly one bounded status request. No other request is dispatched.
///
/// # Errors
/// Fails on an invalid frame, I/O error, or expiry.
pub fn answer(
    stream: &UnixStream,
    deadline: Instant,
    observe: impl FnOnce() -> BackendStatus,
) -> io::Result<()> {
    if read_closed(stream, REQUEST.len(), deadline)?.as_slice() != REQUEST {
        return Err(invalid());
    }
    let mut reply =
        serde_json::to_vec(&Response::BackendStatus(observe())).map_err(|_| invalid())?;
    reply.push(b'\n');
    write_closed(stream, &reply, deadline)
}

fn exchange(stream: &UnixStream, deadline: Instant) -> io::Result<BackendStatus> {
    #[derive(Deserialize)]
    enum PassiveReply {
        BackendStatus(BackendStatus),
    }

    write_closed(stream, REQUEST, deadline)?;
    let reply = read_closed(stream, MAX_REPLY, deadline)?;
    let bytes = reply.strip_suffix(b"\n").ok_or_else(invalid)?;
    match serde_json::from_slice(bytes).map_err(|_| invalid())? {
        PassiveReply::BackendStatus(status) => Ok(status),
    }
}

fn read_closed(
    mut stream: &UnixStream,
    limit: usize,
    deadline: Instant,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut contents = Zeroizing::new(Vec::with_capacity(limit));
    let mut chunk = Zeroizing::new([0_u8; MAX_REPLY + 1]);
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let n = match stream.read(&mut chunk[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let _ = remaining(deadline)?;
        if n == 0 {
            return Ok(contents);
        }
        if contents.len() + n > limit {
            return Err(invalid());
        }
        contents.extend_from_slice(&chunk[..n]);
    }
}

fn write_closed(mut stream: &UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let _ = remaining(deadline)?;
    stream.shutdown(Shutdown::Write)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid backend status frame")
}

fn root_peer_pid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected;
    // SAFETY: the live stream owns its fd and the two outputs have the requested size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != expected || credentials.uid != 0 || credentials.pid <= 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(credentials.pid as u32)
}

fn connect_now(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: all-zero missing/unused address bytes are valid for sockaddr_un.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: socket takes constants and returns a new owned descriptor on success.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the sole owner of the descriptor returned by socket().
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: address contains len initialized bytes and fd stays live.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            std::ptr::from_ref(&address).cast(),
            len as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CString, OsStr};
    use std::os::unix::{
        fs::{chown, PermissionsExt as _},
        net::UnixListener,
    };
    use std::path::PathBuf;

    #[test]
    fn backend_status_replies_only_to_one_passive_frame() {
        let (client, server) = UnixStream::pair().unwrap();
        let expected = BackendStatus::ready(Selection::default());
        let deadline = Instant::now() + Duration::from_secs(3);
        std::thread::scope(|scope| {
            let server = scope.spawn(|| answer(&server, deadline, || expected));
            assert_eq!(exchange(&client, deadline).unwrap(), expected);
            server.join().unwrap().unwrap();
        });
        for invalid in [
            b"\"Ping\"\n".as_slice(),
            b"\"BackendStatus\"",
            b"\"BackendStatus\"\n\"BackendStatus\"\n",
        ] {
            let (client, server) = UnixStream::pair().unwrap();
            write_closed(&client, invalid, deadline).unwrap();
            assert_eq!(
                answer(&server, deadline, || panic!("invalid frame reached status"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
            );
        }
    }

    #[test]
    fn backend_status_checks_peer_identity_and_a_single_deadline() {
        let (_client, server) = UnixStream::pair().unwrap();
        // SAFETY: geteuid has no pointer arguments and does not alter credentials.
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(root_peer_pid(&server).unwrap(), std::process::id());
        } else {
            assert_eq!(
                root_peer_pid(&server).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(
            answer(&server, Instant::now(), || panic!("expired status"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn backend_status_reads_a_newer_daemons_state_as_unknown_never_ready() {
        let selection = Selection {
            backend: crate::backend::Backend::LiteRt,
            generation: [7; 16],
        };
        let active = r#"{"backend":"litert","generation":[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]}"#;
        let newer: BackendStatus =
            serde_json::from_str(&format!(r#"{{"active":{active},"readiness":"quiescent"}}"#))
                .unwrap();
        assert_eq!(newer.readiness, BackendReadiness::Unknown);
        assert!(!newer.confirmed(selection));
        let starting: BackendStatus =
            serde_json::from_str(r#"{"active":null,"readiness":"starting"}"#).unwrap();
        assert_eq!(starting.readiness, BackendReadiness::Starting);
        let ready: BackendStatus =
            serde_json::from_str(&format!(r#"{{"active":{active},"readiness":"ready"}}"#)).unwrap();
        assert_eq!(ready.readiness, BackendReadiness::Ready);
        assert!(ready.confirmed(selection));
    }

    #[test]
    fn backend_status_query_refuses_before_it_connects() {
        let template = std::env::temp_dir().join("irlume-status-query-XXXXXX");
        let mut template = CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: mkdtemp receives a writable, NUL-terminated template.
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null());
        let dir = PathBuf::from(OsStr::from_bytes(template.strip_suffix(&[0]).unwrap()));
        struct Private(PathBuf);
        impl Drop for Private {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let held = Private(dir.clone());
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let endpoint = dir.join("status.sock");
        // The listener stands where the endpoint must be. Whether it saw a
        // connection tells a refusal before connecting from one made after.
        let listener = UnixListener::bind(dir.join("stage.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let connected = |listener: &UnixListener| listener.accept().is_ok();
        // A refusal is decided from the paths before anything waits, so each
        // call gets a deadline of its own. `TimedOut` is admitted beside the
        // expected reason: it is that deadline expiring on a stalled machine,
        // never a connection, which the check that follows rules out.
        let refusal = |dir: &Path, owner: u32| {
            query_at(
                dir,
                &endpoint,
                owner,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err()
            .kind()
        };
        // One clause refuses alone: everything else about the paths is as the
        // production pair has it, for the owner the call expects.
        let alone = |dir: &Path, owner: u32, why: &str| {
            let kind = refusal(dir, owner);
            assert!(
                matches!(
                    kind,
                    io::ErrorKind::PermissionDenied | io::ErrorKind::TimedOut
                ),
                "{why}: refused with {kind:?}"
            );
            assert!(!connected(&listener), "{why} must refuse before connecting");
        };

        // No endpoint: nothing to connect to.
        assert!(
            matches!(
                refusal(&dir, owner),
                io::ErrorKind::NotFound | io::ErrorKind::TimedOut
            ),
            "a missing endpoint must refuse with NotFound"
        );

        // An entry that is not a socket.
        std::fs::write(&endpoint, b"not a socket").unwrap();
        alone(&dir, owner, "an entry that is not a socket");
        std::fs::remove_file(&endpoint).unwrap();
        std::fs::rename(dir.join("stage.sock"), &endpoint).unwrap();
        // A socket is created 0777 minus the umask, 0775 under 002. With 0755
        // only `is_dir` fails when the socket itself stands in as the parent.
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o755)).unwrap();

        // A parent that is not a directory.
        alone(&endpoint, owner, "a parent that is not a directory");

        // A directory that group or others can write.
        for mode in [0o775, 0o757] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            alone(&dir, owner, &format!("a directory with mode {mode:o}"));
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Both entries here belong to the caller, so the two owner clauses
        // are told apart only through a directory that belongs to another
        // account and that group and others cannot write. Where the host has
        // one, each clause refuses alone; where it has none, only their sum
        // is judged here, and no case in `backend_startup` refuses on an
        // owner to tell them apart.
        let another = ["/", "/usr", "/etc"].into_iter().find_map(|candidate| {
            let meta = std::fs::symlink_metadata(candidate).ok()?;
            (meta.is_dir() && meta.uid() != owner && meta.mode() & 0o022 == 0)
                .then_some((Path::new(candidate), meta.uid()))
        });
        match another {
            Some((other, its_owner)) => {
                alone(other, owner, "a directory of another owner");
                alone(other, its_owner, "a socket of another owner");
            }
            None if owner != 0 => {
                alone(&dir, owner ^ 1, "a directory or socket of another owner");
            }
            None => {
                // Root can still hand the entries to another account. A user
                // namespace with one mapped uid refuses that, and the two
                // clauses are then not judged at all in this run.
                let handed = chown(&endpoint, Some(1), None);
                if handed.is_ok() {
                    alone(&dir, owner, "a socket of another owner");
                    chown(&endpoint, Some(owner), None).unwrap();
                    chown(&dir, Some(1), None).unwrap();
                    alone(&dir, owner, "a directory of another owner");
                    chown(&dir, Some(owner), None).unwrap();
                }
            }
        }

        // Every path clause satisfied: the connection is made, and only the
        // peer's credentials, or a reply that never comes, can still refuse.
        let short = Instant::now() + Duration::from_millis(300);
        let result = query_at(&dir, &endpoint, owner, short);
        assert!(result.is_err(), "{result:?}");
        assert!(
            connected(&listener),
            "satisfied path clauses must lead to a connection"
        );
        drop(held);
    }
}
