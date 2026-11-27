// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Process-lifetime selector binding and independent passive status listener.

use irlume_common::{
    backend::{
        read_selection, try_backend_lease, BackendLease, BackendLeaseKind, Selection,
        SELECTION_PATH,
    },
    backend_receipt::{Receipt, STOCK_EXEC_ENV},
    backend_status::{self, BackendStatus, STATUS_PATH},
};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::{
    fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    net::UnixListener,
};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub(super) struct AppliedSelection {
    pub(super) selection: Selection,
    lease: Option<BackendLease>,
}

pub(super) struct WorkerReadiness(pub(super) Arc<AtomicBool>);

impl Drop for WorkerReadiness {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl AppliedSelection {
    /// Enter before reading any supported selector or opening any work socket.
    pub(super) fn load(socket: &str, inherited: Option<&UnixListener>) -> io::Result<Self> {
        // SAFETY: geteuid takes no arguments and does not change credentials.
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root
            || !(socket == irlume_common::SOCKET_PATH || inherited.is_some_and(stock_address))
        {
            return Ok(Self::legacy());
        }
        let Some(receipt) = Receipt::installed()? else {
            return match std::fs::symlink_metadata(SELECTION_PATH) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::legacy()),
                Err(error) => Err(error),
                Ok(_) => Err(io::Error::other(
                    "backend selection requires the supported base package",
                )),
            };
        };
        let packaged = receipt.verify_installed_files()?.metadata()?;
        let running = std::fs::metadata("/proc/self/exe")?;
        if (packaged.dev(), packaged.ino()) != (running.dev(), running.ino()) {
            return Err(io::Error::other(
                "running daemon does not match the base package receipt",
            ));
        }
        let lease = try_backend_lease(BackendLeaseKind::EngineShared).map_err(io::Error::other)?;
        let selection = read_selection(Path::new(SELECTION_PATH)).map_err(io::Error::other)?;
        if selection != Selection::default() && !inherited.is_some_and(stock_listener) {
            return Err(io::Error::other(
                "explicit backend selection requires the packaged activation socket",
            ));
        }
        if selection != Selection::default() && !stock_backend_env(std::env::vars_os()) {
            return Err(io::Error::other(
                "explicit backend selection requires the stock daemon environment",
            ));
        }
        Ok(Self {
            selection,
            lease: Some(lease),
        })
    }

    fn legacy() -> Self {
        Self {
            selection: Selection::default(),
            lease: None,
        }
    }

    pub(super) fn start_status(&self, ready: Arc<AtomicBool>) -> io::Result<()> {
        if self.lease.is_none() {
            return Ok(());
        }
        let listener = bind_status(Path::new(STATUS_PATH))?;
        let selected = self.selection;
        std::thread::Builder::new()
            .name("irlume-backend-status".into())
            .spawn(move || {
                for connection in listener.incoming() {
                    let Ok(connection) = connection else { break };
                    // One connection at a time, with one deadline for the
                    // entire exchange. No worker, camera or account access.
                    let _ = backend_status::answer(
                        &connection,
                        Instant::now() + Duration::from_millis(200),
                        || {
                            observe_ready(
                                selected,
                                ready.load(Ordering::Acquire),
                                crate::ACTIVE_FACE_SELECTION.get().copied(),
                            )
                        },
                    );
                }
            })?;
        Ok(())
    }
}

fn observe_ready(selected: Selection, ready: bool, built: Option<Selection>) -> BackendStatus {
    if let Some(built) = built.filter(|applied| ready && *applied == selected) {
        BackendStatus::ready(built)
    } else {
        BackendStatus::starting()
    }
}

fn stock_address(listener: &UnixListener) -> bool {
    listener
        .local_addr()
        .ok()
        .as_ref()
        .and_then(std::os::unix::net::SocketAddr::as_pathname)
        == Some(Path::new(irlume_common::SOCKET_PATH))
}

fn stock_listener(listener: &UnixListener) -> bool {
    if !stock_address(listener) {
        return false;
    }
    let mut accepts: libc::c_int = 0;
    let size = std::mem::size_of_val(&accepts) as libc::socklen_t;
    let mut len = size;
    // SAFETY: listener owns the live socket, with sufficient output storage.
    let result = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            std::ptr::from_mut(&mut accepts).cast(),
            &mut len,
        )
    };
    result == 0 && len == size && accepts == 1
}

fn stock_backend_env(
    env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let mut found = [false; STOCK_EXEC_ENV.len()];
    for (key, value) in env {
        if let Some((index, (_, expected))) = STOCK_EXEC_ENV
            .iter()
            .enumerate()
            .find(|(_, (name, _))| key == *name)
        {
            if found[index] || value != *expected {
                return false;
            }
            found[index] = true;
        } else if !ordinary_stock_env(key.as_bytes(), value.as_bytes()) {
            return false;
        }
    }
    found.into_iter().all(|yes| yes)
}

fn ordinary_stock_env(key: &[u8], value: &[u8]) -> bool {
    let word = || {
        !value.is_empty()
            && value.len() <= 128
            && value
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-:@".contains(byte))
    };
    let number = |bytes: &[u8]| {
        !bytes.is_empty() && bytes.len() <= 20 && bytes.iter().all(u8::is_ascii_digit)
    };
    match key {
        b"LANG" | b"LANGUAGE" | b"TERM" | b"LC_ALL" | b"LC_ADDRESS" | b"LC_COLLATE"
        | b"LC_CTYPE" | b"LC_IDENTIFICATION" | b"LC_MEASUREMENT" | b"LC_MESSAGES"
        | b"LC_MONETARY" | b"LC_NAME" | b"LC_NUMERIC" | b"LC_PAPER" | b"LC_TELEPHONE"
        | b"LC_TIME" => word(),
        b"USER" | b"LOGNAME" => value == b"root",
        b"HOME" => value == b"/root",
        b"PWD" => value == b"/",
        b"SHELL" => matches!(value, b"/bin/bash" | b"/bin/sh"),
        b"PATH" => matches!(
            value,
            b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
                | b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        b"NOTIFY_SOCKET" => value == b"/run/systemd/notify",
        b"WATCHDOG_USEC" => value == b"90000000",
        b"WATCHDOG_PID" | b"SYSTEMD_EXEC_PID" => number(value),
        b"CONFIGURATION_DIRECTORY" => value == b"/etc/irlume",
        b"INVOCATION_ID" => value.len() == 32 && value.iter().all(u8::is_ascii_hexdigit),
        b"JOURNAL_STREAM" => {
            let mut pieces = value.split(|byte| *byte == b':');
            matches!((pieces.next(), pieces.next(), pieces.next()), (Some(dev), Some(ino), None) if number(dev) && number(ino))
        }
        _ => false,
    }
}

fn bind_status(path: &Path) -> io::Result<UnixListener> {
    let dir = std::fs::symlink_metadata(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) => return Err(error),
    }
    let staging = path.with_extension(format!("sock.{}", std::process::id()));
    let listener = UnixListener::bind(&staging)?;
    let publish = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o666))
        .and_then(|()| std::fs::rename(&staging, path));
    if publish.is_err() {
        let _ = std::fs::remove_file(&staging);
    }
    publish.map(|()| listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn backend_status_cannot_claim_a_ready_unpublished_or_wrong_engine() {
        let selected = Selection::default();
        let stale = Selection {
            generation: [5; 16],
            ..selected
        };
        for (ready, built) in [(true, None), (false, Some(selected)), (true, Some(stale))] {
            assert!(!observe_ready(selected, ready, built).confirmed(selected));
        }
        assert!(observe_ready(selected, true, Some(selected)).confirmed(selected));
    }

    #[test]
    fn backend_explicit_selection_requires_the_stock_model_environment() {
        let stock = STOCK_EXEC_ENV.map(|(key, value)| (OsString::from(key), OsString::from(value)));
        assert!(stock_backend_env(stock.clone()));
        assert!(!stock_backend_env(stock.clone().into_iter().skip(1)));
        for (key, value) in [
            ("IRLUME_PAD_IR", "0"),
            ("IRLUME_CONFIG_DIR", "/fixture"),
            ("IRLUME_STATE_DIR", "/fixture"),
            ("IRLUME_IR_ADAPTER", "/fixture"),
            ("LD_LIBRARY_PATH", "/fixture"),
        ] {
            assert!(!stock_backend_env(
                stock
                    .clone()
                    .into_iter()
                    .chain([(key.into(), value.into())])
            ));
        }
        let mut edited = stock;
        edited[0].1 = "/nonstock-model".into();
        assert!(!stock_backend_env(edited));
    }
}
