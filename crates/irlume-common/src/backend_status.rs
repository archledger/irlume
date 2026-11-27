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
    query_at(Path::new("/run"), Path::new(STATUS_PATH), deadline)
}

/// [`query`] against `endpoint` below `dir`: the production pair, or a
/// private pair in a test. Only the parent's kind, owner and mode, the
/// endpoint's kind and owner, and the peer's credentials decide. Nothing
/// here can start a process.
fn query_at(dir: &Path, endpoint: &Path, deadline: Instant) -> io::Result<(u32, BackendStatus)> {
    let _ = remaining(deadline)?;
    let dir = std::fs::symlink_metadata(dir)?;
    let found = std::fs::symlink_metadata(endpoint)?;
    if !dir.is_dir()
        || dir.uid() != 0
        || dir.mode() & 0o022 != 0
        || !found.file_type().is_socket()
        || found.uid() != 0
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
    use std::os::unix::{fs::PermissionsExt as _, net::UnixListener};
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
        let endpoint = dir.join("status.sock");
        let deadline = Instant::now() + Duration::from_secs(3);

        // Each refusal comes from what the paths are, never from the
        // caller's uid, and comes before any connection.
        assert_eq!(
            query_at(&dir, &endpoint, deadline).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        std::fs::write(&endpoint, b"not a socket").unwrap();
        assert_eq!(
            query_at(&dir, &endpoint, deadline).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _listener = UnixListener::bind(dir.join("stage.sock")).unwrap();
        std::fs::rename(dir.join("stage.sock"), &endpoint).unwrap();
        for mode in [0o775, 0o757] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                query_at(&dir, &endpoint, deadline).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{mode:o}"
            );
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(held);
    }
}
