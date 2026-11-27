// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Capability receipt supplied by the supported Debian base package.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path};

/// Installed by the supported base package, not the optional LiteRT payload.
pub const RECEIPT_PATH: &str = "/usr/share/irlume/backend-activation-v1.json";
/// Installed daemon path used by the admitted vendor service.
pub const DAEMON_PATH: &str = "/usr/bin/irlumed";
/// Admitted service fragment. Bookworm's `/lib` alias resolves here.
pub const SERVICE_PATH: &str = "/usr/lib/systemd/system/irlumed.service";
/// Admitted socket fragment.
pub const SOCKET_UNIT_PATH: &str = "/usr/lib/systemd/system/irlumed.socket";
/// Only admitted vendor drop-in.
pub const DROP_IN_PATH: &str = "/usr/lib/systemd/system/irlumed.service.d/10-ort.conf";

const MAX_RECEIPT: u64 = 1024;
const MAX_DAEMON: u64 = 256 * 1024 * 1024;
const SERVICE: &[u8] = include_bytes!("../../../packaging/systemd/irlumed.service");
const SOCKET: &[u8] = include_bytes!("../../../packaging/systemd/irlumed.socket");
const DROP_IN: &[u8] =
    b"[Service]\nEnvironment=\"ORT_DYLIB_PATH=/opt/irlume/onnxruntime/lib/libonnxruntime.so\"\n";

/// Exact model paths, socket and runtime override in the admitted vendor units.
pub const STOCK_EXEC_ENV: [(&str, &str); 8] = [
    (
        "IRLUME_DET_MODEL",
        "/usr/share/irlume/models/face_detection_yunet_2023mar.onnx",
    ),
    ("IRLUME_MODEL", "/usr/share/irlume/models/glintr100.onnx"),
    (
        "IRLUME_MESH_MODEL",
        "/usr/share/irlume/models/face_landmarks_detector.tflite",
    ),
    (
        "IRLUME_BLAZE_MODEL",
        "/usr/share/irlume/models/blaze_face_short_range.onnx",
    ),
    (
        "IRLUME_VIT_PAD_MODEL",
        "/usr/share/irlume/models/liveness_vit.onnx",
    ),
    ("IRLUME_PAD_IR_MODEL", "/usr/share/irlume/models/flir.onnx"),
    ("IRLUME_SOCKET", "/run/irlume.sock"),
    (
        "ORT_DYLIB_PATH",
        "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
    ),
];

/// Expected SHA-256 digests of the stripped binary and stock fragments.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    version: u8,
    daemon_sha256: String,
    service_sha256: String,
    socket_sha256: String,
    ort_drop_in_sha256: String,
}

impl Receipt {
    /// Decode the exact v1 schema; this alone conveys no authority.
    ///
    /// # Errors
    /// Refuses foreign schemas, oversized records, and noncanonical digests.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_RECEIPT {
            return Err(invalid());
        }
        let parsed: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if parsed.version != 1
            || [
                &parsed.daemon_sha256,
                &parsed.service_sha256,
                &parsed.socket_sha256,
                &parsed.ort_drop_in_sha256,
            ]
            .into_iter()
            .any(|value| {
                value.len() != 64
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(invalid());
        }
        Ok(parsed)
    }

    /// Digest of the exact daemon image as installed by the base package.
    #[must_use]
    pub fn daemon_sha256(&self) -> &str {
        &self.daemon_sha256
    }

    /// Read the trusted installed receipt without executing anything.
    ///
    /// # Errors
    /// An unsafe or invalid receipt is an error, not absence.
    pub fn installed() -> io::Result<Option<Self>> {
        let path = Path::new(RECEIPT_PATH);
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        let file = trusted_open(path)?;
        let mut bytes = Vec::new();
        file.take(MAX_RECEIPT + 1).read_to_end(&mut bytes)?;
        Self::decode(&bytes).map(Some)
    }

    /// Validate the named binary and exact stock fragments against the receipt.
    ///
    /// The returned descriptor identifies the hashed inode. This proves file
    /// contents, not the system manager's loaded effective configuration.
    ///
    /// # Errors
    /// Refuses unexpected vendor bytes, executable mode, provenance or I/O.
    pub fn verify_installed_files(&self) -> io::Result<File> {
        let mut os_release = String::new();
        trusted_open(Path::new("/usr/lib/os-release"))?
            .take(8193)
            .read_to_string(&mut os_release)?;
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !bookworm(&os_release) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "backend package requires Debian 12 amd64",
            ));
        }
        self.verify_files(
            trusted_open(Path::new(DAEMON_PATH))?,
            trusted_open(Path::new(SERVICE_PATH))?,
            trusted_open(Path::new(SOCKET_UNIT_PATH))?,
            trusted_open(Path::new(DROP_IN_PATH))?,
        )
    }

    fn verify_files(
        &self,
        mut daemon: File,
        service: File,
        socket: File,
        drop_in: File,
    ) -> io::Result<File> {
        for (file, expected, recorded) in [
            (service, SERVICE, &self.service_sha256),
            (socket, SOCKET, &self.socket_sha256),
            (drop_in, DROP_IN, &self.ort_drop_in_sha256),
        ] {
            let mut contents = Vec::new();
            file.take(expected.len() as u64 + 1)
                .read_to_end(&mut contents)?;
            if contents != expected || crate::sha256_hex(expected) != *recorded {
                return Err(invalid());
            }
        }
        let meta = daemon.metadata()?;
        if meta.mode() & 0o7777 != 0o755
            || meta.nlink() != 1
            || meta.len() == 0
            || meta.len() > MAX_DAEMON
        {
            return Err(invalid());
        }
        let mut input = (&mut daemon).take(MAX_DAEMON + 1);
        let mut hash = Sha256::new();
        let mut buf = [0; 16_384];
        let mut bytes = 0_u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            hash.update(&buf[..n]);
        }
        let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if bytes != meta.len() || digest != self.daemon_sha256 {
            return Err(invalid());
        }
        Ok(daemon)
    }
}

fn bookworm(release: &str) -> bool {
    if release.len() > 8192 {
        return false;
    }
    let field = |key: &str, expected: &str| {
        let mut values = release.lines().filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name == key).then_some(value)
        });
        values.next().is_some_and(|value| {
            value == expected
                || value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    == Some(expected)
        }) && values.next().is_none()
    };
    field("ID", "debian") && field("VERSION_ID", "12")
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "untrusted backend package receipt or member",
    )
}

fn trusted_open(path: &Path) -> io::Result<File> {
    let mut parts = path.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/")?;
    for part in parts {
        rooted(&dir.metadata()?)?;
        let Component::Normal(name) = part else {
            return Err(invalid());
        };
        let entry = Path::new("/proc/self/fd")
            .join(dir.as_raw_fd().to_string())
            .join(name);
        dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(entry)?;
    }
    let meta = dir.metadata()?;
    rooted(&meta)?;
    if !meta.is_file() {
        return Err(invalid());
    }
    File::open(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn rooted(meta: &std::fs::Metadata) -> io::Result<()> {
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn backend_receipt_platform_does_not_infer_debian_from_like_or_repeated_keys() {
        assert!(bookworm("ID=debian\nVERSION_ID=\"12\"\n"));
        for release in [
            "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"12\"\n",
            "ID=debian\nVERSION_ID=\"13\"\n",
            "ID=debian\nID=debian\nVERSION_ID=\"12\"\n",
            "ID=debian\nVERSION_ID=\"12\" \"13\"\n",
        ] {
            assert!(!bookworm(release));
        }
    }

    #[test]
    fn backend_receipt_refuses_an_old_image_and_non_stock_units() {
        let base = std::env::temp_dir().join(format!("irlume-receipt-{}", std::process::id()));
        std::fs::DirBuilder::new().create(&base).unwrap();
        struct PrivateDir(std::path::PathBuf);
        impl Drop for PrivateDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let base = PrivateDir(base);
        let write = |name, bytes: &[u8]| {
            let path = base.0.join(name);
            let mut file = File::create(&path).unwrap();
            file.write_all(bytes).unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(0o755))
                .unwrap();
            path
        };
        let daemon = write("daemon", b"approved daemon");
        let old = write("legacy", b"legacy daemon");
        let service = write("service", SERVICE);
        let overridden = write("override", b"[Service]\nExecStart=/bin/false\n");
        let socket = write("socket", SOCKET);
        let drop_in = write("drop-in", DROP_IN);
        let verify = |receipt: &Receipt, selected, unit| {
            receipt.verify_files(
                File::open(selected).unwrap(),
                File::open(unit).unwrap(),
                File::open(&socket).unwrap(),
                File::open(&drop_in).unwrap(),
            )
        };
        let mut receipt = Receipt {
            version: 1,
            daemon_sha256: crate::sha256_hex(b"approved daemon"),
            service_sha256: crate::sha256_hex(SERVICE),
            socket_sha256: crate::sha256_hex(SOCKET),
            ort_drop_in_sha256: crate::sha256_hex(DROP_IN),
        };
        assert!(verify(&receipt, &daemon, &service).is_ok());
        assert!(verify(&receipt, &old, &service).is_err());
        receipt.service_sha256 = crate::sha256_hex(b"[Service]\nExecStart=/bin/false\n");
        assert!(verify(&receipt, &daemon, &overridden).is_err());
    }
}
