// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Capability receipt supplied by the supported Debian base package.

use crate::backend::{open_at, open_root};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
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
/// Where the platform check reads the release. It is opened as a regular
/// file; a symlink there is refused like any other.
pub const OS_RELEASE_PATH: &str = "/usr/lib/os-release";

const MAX_RECEIPT: u64 = 1024;
const MAX_DAEMON: u64 = 256 * 1024 * 1024;
const MAX_OS_RELEASE: u64 = 8192;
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
    /// Refuses foreign schemas, oversized records and noncanonical digests.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        // Serde's struct decoder also accepts positional arrays. V1 is an object.
        if bytes.len() as u64 > MAX_RECEIPT || bytes.trim_ascii_start().first() != Some(&b'{') {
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

    /// Whether any receipt is installed at [`RECEIPT_PATH`]. Presence only:
    /// a start-up that needs to know whether a lease applies must not come
    /// to depend on what the receipt says.
    ///
    /// # Errors
    /// Fails only when the path cannot be looked at.
    pub fn present() -> io::Result<bool> {
        match std::fs::symlink_metadata(RECEIPT_PATH) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Read the trusted installed receipt without executing anything.
    ///
    /// Only an installed base package is authority. A receipt that vanishes
    /// between the first look and the open is absence when a second look
    /// finds it gone (a package removed it), and an error when it is already
    /// back (a package is replacing it): neither state may be read as the
    /// other.
    ///
    /// # Errors
    /// An unsafe or invalid receipt is an error, not absence.
    pub fn installed() -> io::Result<Option<Self>> {
        let Some(file) = open_while_present(
            Self::present()?,
            || trusted_open(Path::new(RECEIPT_PATH)),
            Self::present,
        )?
        else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_RECEIPT + 1).read_to_end(&mut bytes)?;
        Self::decode(&bytes).map(Some)
    }

    /// Validate the named binary and exact stock fragments against the receipt.
    ///
    /// The returned descriptors identify the files whose bytes were checked:
    /// the hashed daemon image, the service unit, the socket unit and the
    /// drop-in. This proves file contents, not the system manager's loaded
    /// effective configuration.
    ///
    /// # Errors
    /// Refuses another platform, unexpected vendor bytes, executable mode,
    /// provenance or I/O.
    pub fn verify_installed(&self) -> io::Result<VerifiedInstall> {
        verify_platform()?;
        self.verify_files(
            trusted_open(Path::new(DAEMON_PATH))?,
            trusted_open(Path::new(SERVICE_PATH))?,
            trusted_open(Path::new(SOCKET_UNIT_PATH))?,
            trusted_open(Path::new(DROP_IN_PATH))?,
        )
    }

    /// [`Self::verify_installed`] for a caller that needs only the daemon
    /// image it checked.
    ///
    /// # Errors
    /// The refusals of [`Self::verify_installed`].
    pub fn verify_installed_files(&self) -> io::Result<File> {
        self.verify_installed().map(|verified| verified.daemon)
    }

    fn verify_files(
        &self,
        mut daemon: File,
        mut service: File,
        mut socket: File,
        mut drop_in: File,
    ) -> io::Result<VerifiedInstall> {
        for (file, expected, recorded) in [
            (&mut service, SERVICE, &self.service_sha256),
            (&mut socket, SOCKET, &self.socket_sha256),
            (&mut drop_in, DROP_IN, &self.ort_drop_in_sha256),
        ] {
            let mut contents = Vec::new();
            file.take(expected.len() as u64 + 1)
                .read_to_end(&mut contents)?;
            if contents != expected || crate::sha256_hex(expected) != *recorded {
                return Err(invalid());
            }
        }
        let meta = daemon.metadata()?;
        if !packaged_image_shape(&meta) {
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
        Ok(VerifiedInstall {
            daemon,
            service,
            socket,
            drop_in,
        })
    }
}

/// Verify the stock Debian 12 amd64 host, independently of receipt presence.
///
/// # Errors
/// Returns `Unsupported` for another platform or an error reading a trusted
/// stock OS release file.
pub fn verify_platform() -> io::Result<()> {
    let mut os_release = String::new();
    trusted_open(Path::new(OS_RELEASE_PATH))?
        .take(MAX_OS_RELEASE + 1)
        .read_to_string(&mut os_release)?;
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !bookworm(&os_release) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "backend package requires Debian 12 amd64",
        ));
    }
    Ok(())
}

/// The installed files a receipt verified, each the descriptor whose bytes
/// were checked. A transaction binds the manager's loaded units to the three
/// unit files by inode, and runs `daemon` as its payload checker.
#[derive(Debug)]
pub struct VerifiedInstall {
    /// The packaged daemon image, hashed through this descriptor.
    pub daemon: File,
    /// The service unit fragment at [`SERVICE_PATH`].
    pub service: File,
    /// The socket unit fragment at [`SOCKET_UNIT_PATH`].
    pub socket: File,
    /// The vendor ORT drop-in at [`DROP_IN_PATH`].
    pub drop_in: File,
}

/// Open what a first look found present.
///
/// A `NotFound` from `open` is absence only when `look_again` finds the path
/// gone as well; a path that is already back is an error, because what the
/// caller would read next is not what it looked at.
fn open_while_present(
    present: bool,
    open: impl FnOnce() -> io::Result<File>,
    look_again: impl FnOnce() -> io::Result<bool>,
) -> io::Result<Option<File>> {
    if !present {
        return Ok(None);
    }
    match open() {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match look_again()? {
            false => Ok(None),
            true => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "backend package receipt changed while it was opened",
            )),
        },
        Err(error) => Err(error),
    }
}

/// Whether an installed image has the packaged shape: mode `0755`, one
/// link, neither empty nor over the size bound.
fn packaged_image_shape(meta: &Metadata) -> bool {
    meta.mode() & 0o7777 == 0o755 && meta.nlink() == 1 && meta.len() > 0 && meta.len() <= MAX_DAEMON
}

fn bookworm(release: &str) -> bool {
    if release.len() as u64 > MAX_OS_RELEASE {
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

/// Open the regular file at absolute `path` through directories that are
/// root-owned and not writable by group or others, following no symlink.
/// The descriptor is the file whose metadata was checked. A path the walk
/// cannot take is refused, and an absent leaf answers `NotFound`.
///
/// # Errors
/// `InvalidData` for a symlink anywhere in the path, a directory or file
/// that is not root's alone, or a leaf that is no regular file; `NotFound`
/// for an absent file; and the I/O errors of the walk.
pub fn trusted_open(path: &Path) -> io::Result<File> {
    let relative = path.strip_prefix("/").map_err(|_| invalid())?;
    open_member(&open_root(0).map_err(|_| invalid())?, relative, 0)
}

/// The walk of [`trusted_open`] below an opened root. A private tree uses it
/// with its own owner, which stands in for root.
pub(crate) fn open_member(base: &File, relative: &Path, owner: u32) -> io::Result<File> {
    open_member_as(base, relative, owner, libc::O_RDONLY)
}

/// [`open_member`] with the access the leaf is opened for. `access` is
/// `O_RDONLY`, or `O_RDWR` for a file the caller locks, which dpkg's write
/// lock needs; nothing is ever created.
pub(crate) fn open_member_as(
    base: &File,
    relative: &Path,
    owner: u32,
    access: libc::c_int,
) -> io::Result<File> {
    let names = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err(invalid()),
        })
        .collect::<io::Result<Vec<_>>>()?;
    let Some((leaf, parents)) = names.split_last() else {
        return Err(invalid());
    };
    let name = |part: &OsStr| CString::new(part.as_bytes()).map_err(|_| invalid());
    let mut dir = base.try_clone()?;
    for part in parents {
        let child = open_at(&dir, &name(part)?, libc::O_PATH | libc::O_NOFOLLOW, 0)
            .map_err(member_error)?;
        let meta = child.metadata()?;
        // A symlink opened with O_PATH reports its own type, never its target's.
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(invalid());
        }
        rooted(&meta, owner)?;
        dir = child;
    }
    // O_PATH inspects the entry without operating a device or opening a FIFO.
    let inspected = match open_at(&dir, &name(leaf)?, libc::O_PATH | libc::O_NOFOLLOW, 0) {
        Ok(file) => file,
        // Absence is the caller's to tell from a refusal.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error),
        Err(error) => return Err(member_error(error)),
    };
    let meta = inspected.metadata()?;
    if !meta.is_file() {
        return Err(invalid());
    }
    rooted(&meta, owner)?;
    let file = open_at(
        &dir,
        &name(leaf)?,
        access | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW,
        0,
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            error
        } else {
            member_error(error)
        }
    })?;
    let opened = file.metadata()?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(invalid());
    }
    rooted(&opened, owner)?;
    Ok(file)
}

fn member_error(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(libc::ELOOP | libc::ENOTDIR) => invalid(),
        _ => error,
    }
}

fn rooted(meta: &Metadata, owner: u32) -> io::Result<()> {
    if meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::path::PathBuf;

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

    /// A private tree created with `mkdtemp`. Its files belong to the running
    /// user, which stands in for root through the `owner` argument; nothing
    /// depends on the umask or on a fixed name.
    struct Fixture {
        path: PathBuf,
        base: File,
        uid: u32,
    }

    impl Fixture {
        fn new() -> Self {
            let template = std::env::temp_dir().join("irlume-receipt-XXXXXX");
            let mut template = CString::new(template.as_os_str().as_bytes())
                .unwrap()
                .into_bytes_with_nul();
            // SAFETY: mkdtemp receives a writable, NUL-terminated template.
            let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
            assert!(!made.is_null(), "{}", io::Error::last_os_error());
            let path = PathBuf::from(OsStr::from_bytes(template.strip_suffix(&[0]).unwrap()));
            let base = File::open(&path).unwrap();
            let uid = base.metadata().unwrap().uid();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            Self { path, base, uid }
        }

        fn dir(&self, relative: &str) -> PathBuf {
            let path = self.path.join(relative);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(&path)
                .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn file(&self, relative: &str, bytes: &[u8], mode: u32) -> PathBuf {
            self.dir(Path::new(relative).parent().unwrap().to_str().unwrap());
            let path = self.path.join(relative);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        fn member(&self, relative: &str) -> io::Result<File> {
            open_member(&self.base, Path::new(relative), self.uid)
        }

        fn receipt(daemon_sha256: &str) -> Receipt {
            Receipt {
                version: 1,
                daemon_sha256: daemon_sha256.into(),
                service_sha256: crate::sha256_hex(SERVICE),
                socket_sha256: crate::sha256_hex(SOCKET),
                ort_drop_in_sha256: crate::sha256_hex(DROP_IN),
            }
        }

        /// `verify_files` with the three unit files the fixture names.
        fn verify(&self, receipt: &Receipt, daemon: &Path, service: &Path) -> io::Result<File> {
            receipt
                .verify_files(
                    File::open(daemon).unwrap(),
                    File::open(service).unwrap(),
                    File::open(self.path.join("socket")).unwrap(),
                    File::open(self.path.join("drop-in")).unwrap(),
                )
                .map(|verified| verified.daemon)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn backend_receipt_refuses_an_old_image_and_non_stock_units() {
        let fixture = Fixture::new();
        let daemon = fixture.file("daemon", b"approved daemon", 0o755);
        let old = fixture.file("legacy", b"legacy daemon", 0o755);
        let service = fixture.file("service", SERVICE, 0o644);
        fixture.file("socket", SOCKET, 0o644);
        fixture.file("drop-in", DROP_IN, 0o644);
        let receipt = Fixture::receipt(&crate::sha256_hex(b"approved daemon"));
        let verified = fixture.verify(&receipt, &daemon, &service).unwrap();
        assert_eq!(
            (
                verified.metadata().unwrap().dev(),
                verified.metadata().unwrap().ino()
            ),
            (
                daemon.metadata().unwrap().dev(),
                daemon.metadata().unwrap().ino()
            ),
            "the descriptor names the image that was hashed"
        );
        assert!(fixture.verify(&receipt, &old, &service).is_err());

        // A unit file that differs from the stock bytes.
        let overridden = fixture.file("override", b"[Service]\nExecStart=/bin/false\n", 0o644);
        assert!(fixture.verify(&receipt, &daemon, &overridden).is_err());

        // Each recorded digest must be the stock bytes' own.
        for (field, stock) in [
            ("service_sha256", SERVICE),
            ("socket_sha256", SOCKET),
            ("ort_drop_in_sha256", DROP_IN),
        ] {
            let mut wrong = Fixture::receipt(&crate::sha256_hex(b"approved daemon"));
            let recorded = match field {
                "service_sha256" => &mut wrong.service_sha256,
                "socket_sha256" => &mut wrong.socket_sha256,
                _ => &mut wrong.ort_drop_in_sha256,
            };
            *recorded = crate::sha256_hex(b"[Service]\nExecStart=/bin/false\n");
            assert_ne!(&*recorded, &crate::sha256_hex(stock));
            assert!(
                fixture.verify(&wrong, &daemon, &service).is_err(),
                "{field} must be compared with the stock bytes"
            );
        }

        // Each stock file must match its bytes.
        for (name, stock) in [("socket", SOCKET), ("drop-in", DROP_IN)] {
            let path = fixture.path.join(name);
            fs::write(&path, stock.split_at(stock.len() - 1).0).unwrap();
            assert!(
                fixture.verify(&receipt, &daemon, &service).is_err(),
                "{name} must equal the stock bytes"
            );
            fs::write(&path, stock).unwrap();
        }
        assert!(fixture.verify(&receipt, &daemon, &service).is_ok());
    }

    #[test]
    fn backend_receipt_requires_the_packaged_daemon_shape() {
        let fixture = Fixture::new();
        let service = fixture.file("service", SERVICE, 0o644);
        fixture.file("socket", SOCKET, 0o644);
        fixture.file("drop-in", DROP_IN, 0o644);
        let image = fixture.file("image", b"approved daemon", 0o644);
        let receipt = Fixture::receipt(&crate::sha256_hex(b"approved daemon"));
        for mode in [0o700, 0o750, 0o4755, 0o777] {
            fs::set_permissions(&image, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                fixture.verify(&receipt, &image, &service).is_err(),
                "mode {mode:o} is not the packaged 0755"
            );
        }
        fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fixture.verify(&receipt, &image, &service).is_ok());

        // Another link to the same bytes.
        let link = fixture.path.join("image-link");
        fs::hard_link(&image, &link).unwrap();
        assert!(fixture.verify(&receipt, &image, &service).is_err());
        fs::remove_file(&link).unwrap();

        // Empty, and over the size bound. The bound is checked before a
        // byte is read, so the oversized file is sparse.
        let empty = fixture.file("empty", b"", 0o755);
        assert!(fixture.verify(&receipt, &empty, &service).is_err());
        let huge = fixture.file("huge", b"", 0o755);
        File::options()
            .write(true)
            .open(&huge)
            .unwrap()
            .set_len(MAX_DAEMON + 1)
            .unwrap();
        assert!(fixture.verify(&receipt, &huge, &service).is_err());

        // A receipt for other bytes names no installed image.
        let other = Fixture::receipt(&crate::sha256_hex(b"another daemon"));
        assert!(fixture.verify(&other, &image, &service).is_err());
    }

    /// A transaction binds the manager's loaded units to the packaged files
    /// by inode, so it must receive the descriptors whose bytes were checked.
    #[test]
    fn backend_receipt_hands_back_each_file_it_verified() {
        let fixture = Fixture::new();
        let daemon = fixture.file("daemon", b"approved daemon", 0o755);
        let service = fixture.file("service", SERVICE, 0o644);
        let socket = fixture.file("socket", SOCKET, 0o644);
        let drop_in = fixture.file("drop-in", DROP_IN, 0o644);
        let receipt = Fixture::receipt(&crate::sha256_hex(b"approved daemon"));
        let verified = receipt
            .verify_files(
                File::open(&daemon).unwrap(),
                File::open(&service).unwrap(),
                File::open(&socket).unwrap(),
                File::open(&drop_in).unwrap(),
            )
            .unwrap();
        let on_disk = |path: &Path| {
            let meta = fs::metadata(path).unwrap();
            (meta.dev(), meta.ino())
        };
        for (opened, path) in [
            (&verified.daemon, &daemon),
            (&verified.service, &service),
            (&verified.socket, &socket),
            (&verified.drop_in, &drop_in),
        ] {
            let meta = opened.metadata().unwrap();
            assert_eq!(
                (meta.dev(), meta.ino()),
                on_disk(path),
                "the descriptor names the file whose bytes were checked: {}",
                path.display()
            );
        }
        // A refused verification hands back nothing that could be mistaken
        // for a checked file.
        let old = Fixture::receipt(&crate::sha256_hex(b"another daemon"));
        assert!(old
            .verify_files(
                File::open(&daemon).unwrap(),
                File::open(&service).unwrap(),
                File::open(&socket).unwrap(),
                File::open(&drop_in).unwrap(),
            )
            .is_err());
    }

    #[test]
    fn backend_receipt_judges_the_image_shape_on_its_own() {
        let fixture = Fixture::new();
        // Each clause of the shape refuses by itself: no digest takes part,
        // so removing one clause fails here and nowhere else.
        let shape = |path: &Path| packaged_image_shape(&fs::metadata(path).unwrap());
        let image = fixture.file("image", b"approved daemon", 0o755);
        assert!(shape(&image), "the packaged shape is admitted");

        for mode in [0o700, 0o750, 0o4755, 0o777] {
            fs::set_permissions(&image, fs::Permissions::from_mode(mode)).unwrap();
            assert!(!shape(&image), "mode {mode:o}");
        }
        fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(shape(&image));

        let link = fixture.path.join("image-link");
        fs::hard_link(&image, &link).unwrap();
        assert!(!shape(&image), "a second link");
        fs::remove_file(&link).unwrap();
        assert!(shape(&image));

        let empty = fixture.file("empty", b"", 0o755);
        assert!(!shape(&empty), "an empty image");

        let huge = fixture.file("huge", b"", 0o755);
        File::options()
            .write(true)
            .open(&huge)
            .unwrap()
            .set_len(MAX_DAEMON + 1)
            .unwrap();
        assert!(!shape(&huge), "over the size bound");
        File::options()
            .write(true)
            .open(&huge)
            .unwrap()
            .set_len(MAX_DAEMON)
            .unwrap();
        assert!(shape(&huge), "at the size bound");
    }

    #[test]
    fn backend_receipt_walk_opens_only_a_trusted_member() {
        let fixture = Fixture::new();
        let release = fixture.file("usr/lib/os-release", b"ID=debian\n", 0o644);
        let mut text = String::new();
        fixture
            .member("usr/lib/os-release")
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "ID=debian\n");

        // Only relative paths of ordinary components.
        for rejected in [
            "",
            "/usr/lib/os-release",
            "usr/../usr/lib/os-release",
            "./x",
        ] {
            assert_eq!(
                fixture.member(rejected).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{rejected:?}"
            );
        }

        // Absence is the caller's to tell from a refusal.
        for absent in ["usr/lib/missing", "usr/missing/os-release"] {
            assert_eq!(
                fixture.member(absent).unwrap_err().kind(),
                io::ErrorKind::NotFound,
                "{absent}"
            );
        }

        // A symlink at the leaf, or as a directory, is never followed.
        let elsewhere = fixture.file("elsewhere", b"ID=ubuntu\n", 0o644);
        fs::remove_file(&release).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &release).unwrap();
        assert_eq!(
            fixture.member("usr/lib/os-release").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let elsewhere_dir = fixture.dir("elsewhere-dir");
        fs::write(elsewhere_dir.join("os-release"), b"ID=debian\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere_dir, fixture.path.join("usr/link")).unwrap();
        assert!(fixture.member("usr/link/os-release").is_err());

        // Directories that group or others can write.
        fs::remove_file(&release).unwrap();
        fixture.file("usr/lib/os-release", b"ID=debian\n", 0o644);
        for mode in [0o775, 0o757] {
            fs::set_permissions(
                fixture.path.join("usr/lib"),
                fs::Permissions::from_mode(mode),
            )
            .unwrap();
            assert!(fixture.member("usr/lib/os-release").is_err(), "{mode:o}");
        }
        fs::set_permissions(
            fixture.path.join("usr/lib"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Another owner, wherever it sits.
        assert!(open_member(
            &fixture.base,
            Path::new("usr/lib/os-release"),
            fixture.uid ^ 1
        )
        .is_err());

        // The leaf must be a regular file. A FIFO is inspected, never opened.
        fs::remove_file(&release).unwrap();
        fs::DirBuilder::new().create(&release).unwrap();
        assert!(fixture.member("usr/lib/os-release").is_err());
        fs::remove_dir(&release).unwrap();
        let fifo = CString::new(release.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is a private fixture entry.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert!(fixture.member("usr/lib/os-release").is_err());
    }

    #[test]
    fn backend_receipt_absence_is_confirmed_by_a_second_look() {
        let never = || panic!("nothing is opened for what was not there");
        assert!(open_while_present(false, never, || unreachable!())
            .unwrap()
            .is_none());

        let gone = || Err::<File, _>(io::Error::from(io::ErrorKind::NotFound));
        assert!(open_while_present(true, gone, || Ok(false))
            .unwrap()
            .is_none());
        let back = open_while_present(true, gone, || Ok(true)).unwrap_err();
        assert_eq!(back.kind(), io::ErrorKind::NotFound);
        assert!(back.to_string().contains("changed while it was opened"));

        let refused = open_while_present(
            true,
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe")),
            || unreachable!(),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refused.to_string(), "unsafe", "the error passes through");
        let present = open_while_present(
            true,
            || File::open(std::env::current_exe().unwrap()),
            || unreachable!(),
        )
        .unwrap()
        .expect("what opened is present");
        assert!(present.metadata().unwrap().is_file());
    }

    #[test]
    fn backend_receipt_decode_binds_the_record_to_an_object() {
        let good = format!(
            r#"{{"version":1,"daemon_sha256":"{}","service_sha256":"{}","socket_sha256":"{}","ort_drop_in_sha256":"{}"}}"#,
            "12".repeat(32),
            "ab".repeat(32),
            "34".repeat(32),
            "56".repeat(32)
        );
        assert!(Receipt::decode(format!(" \n{good}").as_bytes()).is_ok());
        let array = format!(
            r#"[1,"{}","{}","{}","{}"]"#,
            "12".repeat(32),
            "ab".repeat(32),
            "34".repeat(32),
            "56".repeat(32)
        );
        assert_eq!(
            Receipt::decode(array.as_bytes()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let oversized = format!("{good}{}", " ".repeat(1024));
        assert!(Receipt::decode(oversized.as_bytes()).is_err());
        assert!(Receipt::decode(good.as_bytes()).is_ok());
    }
}
