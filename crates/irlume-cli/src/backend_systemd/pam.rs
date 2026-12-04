// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The PAM evidence LiteRT admission reads, in terms the adapter and the
//! login wiring share. The wiring (`pamwire`) decides whether a shared stack
//! is the recipe irlume writes and walks LightDM's private view; the adapter
//! only names these types, because the test crate includes the adapter by
//! path and cannot reach the wiring.

use irlume_common::backend::Shipped;
use irlume_common::backend_platform::PackageManager;
use irlume_common::backend_receipt::trusted_open;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// Largest PAM stack file read.
const MAX_STACK: u64 = 64 * 1024;
/// Largest other file the checks read: the retained session module and its
/// packaged source among them.
const MAX_FILE: u64 = 16 * 1024 * 1024;

/// The drop-in irlume's packages install for LightDM's unit
/// (`packaging/lightdm/50-irlume-pam.conf`).
pub(crate) const LIGHTDM_DROP_IN: &str =
    "/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf";

/// Where the family's package installs `pam_irlume_view.so`, the module
/// LightDM's private view retains a copy of: Debian's `nfpm.yaml` and PPA
/// rules, and Arch's PKGBUILD.
pub(crate) fn view_module(manager: PackageManager) -> &'static str {
    match manager {
        PackageManager::Dpkg => "/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so",
        PackageManager::Pacman => "/usr/lib/security/pam_irlume_view.so",
    }
}

/// One PAM stack file as it was read: its text, and the canonical path,
/// owning uid and mode of the descriptor the text came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StackFile {
    pub text: String,
    pub path: PathBuf,
    pub uid: u32,
    pub mode: u32,
}

/// How a check reads one stack file.
pub(crate) type StackRead<'a> = &'a dyn Fn(&Path) -> io::Result<StackFile>;

/// What the family's package manager recorded for a file: `None` when no
/// package owns it.
pub(crate) type ShippedRecord<'a> = &'a dyn Fn(&Path) -> io::Result<Option<Shipped>>;

/// How the private-view walk reads one file's bytes.
pub(crate) type FileRead<'a> = &'a dyn Fn(&Path) -> io::Result<Vec<u8>>;

/// A check that could not be made: the kind of the read that failed, the
/// file, and what happened. The kind is kept so that status can tell a file
/// the caller may not read from one that is wrong.
#[derive(Debug)]
pub(crate) struct CheckError {
    pub kind: io::ErrorKind,
    pub file: PathBuf,
    pub detail: String,
}

impl CheckError {
    /// The error of the read of `file` that failed.
    pub(crate) fn read(file: &Path, error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            file: file.to_owned(),
            detail: error.to_string(),
        }
    }

    /// A file whose contents are not of the shape the check reads.
    pub(crate) fn invalid(file: &Path, detail: impl Into<String>) -> Self {
        Self {
            kind: io::ErrorKind::InvalidData,
            file: file.to_owned(),
            detail: detail.into(),
        }
    }
}

/// Whether a shared stack is the recipe irlume writes, and when it is not,
/// the first file that failed and the check it failed: `"irlume's lines"`,
/// `"package record"` or `"no package record"`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RecipeCheck {
    Recipe,
    NotRecipe { file: PathBuf, check: &'static str },
}

/// One trusted read of every file a shared stack traverses, in the order
/// libpam reaches them, and what the recipe check made of that read.
#[derive(Debug)]
pub(crate) struct StackEvidence {
    pub files: Vec<StackFile>,
    pub check: RecipeCheck,
}

/// The identity of a stack that is the recipe: the lowercase hex SHA-256 of
/// each file's canonical path, owning uid, mode (both as decimal text) and
/// raw text, in the evidence's order, each field length-prefixed with eight
/// big-endian bytes. `None` for a stack that is not the recipe. Nothing is
/// read: the digest is of the evidence the check made.
pub(crate) fn stack_digest(evidence: &StackEvidence) -> Option<String> {
    use sha2::Digest as _;
    if evidence.check != RecipeCheck::Recipe {
        return None;
    }
    let mut hash = sha2::Sha256::new();
    for file in &evidence.files {
        let path = file.path.as_os_str().as_encoded_bytes();
        let uid = file.uid.to_string();
        let mode = file.mode.to_string();
        for field in [path, uid.as_bytes(), mode.as_bytes(), file.text.as_bytes()] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
    }
    Some(
        hash.finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// A shared stack as admission sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Wiring {
    /// The stack irlume writes, with the digest of that read.
    Recipe { digest: String },
    /// Another stack: the first file that failed and the check it failed.
    Other { file: PathBuf, check: &'static str },
    /// No `/etc/pam.d/<service>` at all.
    Absent,
}

/// The recipe check over one trusted read, as `pamwire` implements it.
pub(crate) type RecipeEvidence =
    fn(&str, StackRead<'_>, ShippedRecord<'_>) -> Result<StackEvidence, CheckError>;

/// The walk of LightDM's generated private view under a root, as `pamwire`
/// implements it: the services whose roots it verified and whether the
/// view blocks remote seats, or the file that failed and why.
pub(crate) type ViewWalk = fn(
    &Path,
    FileRead<'_>,
    ShippedRecord<'_>,
    &Path,
) -> Result<super::loaded_services::CoveredView, (PathBuf, io::Error)>;

/// Read one stack file through [`trusted_open`]: root-owned, not writable by
/// group or others, no symlink on the way. The path is canonical because
/// no component may be a symlink.
pub(crate) fn trusted_stack_read(path: &Path) -> io::Result<StackFile> {
    let file = trusted_open(path)?;
    let meta = file.metadata()?;
    let mut text = String::new();
    (&file).take(MAX_STACK + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_STACK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is larger than irlume reads", path.display()),
        ));
    }
    Ok(StackFile {
        text,
        path: path.to_owned(),
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
    })
}

/// Read one file's bytes through [`trusted_open`].
pub(crate) fn trusted_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let file = trusted_open(path)?;
    let mut bytes = Vec::new();
    (&file).take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is larger than irlume reads", path.display()),
        ));
    }
    Ok(bytes)
}

/// What a file's package record says of its bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ShippedFile {
    /// The bytes its package shipped.
    #[default]
    Matches,
    /// A package owns it, and the bytes differ from its record.
    Differs,
    /// No package owns it.
    Unowned,
}

/// What the file at `path`, read through `read`, is to its package record.
///
/// # Errors
/// The read or the record lookup failed.
pub(crate) fn shipped_bytes(
    path: &Path,
    read: FileRead<'_>,
    record: ShippedRecord<'_>,
) -> io::Result<ShippedFile> {
    let bytes = read(path)?;
    Ok(match record(path)? {
        None => ShippedFile::Unowned,
        Some(shipped) if shipped.matches(&bytes) => ShippedFile::Matches,
        Some(_) => ShippedFile::Differs,
    })
}

/// A package-record lookup that failed, carried in an [`io::Error`] of the
/// lookup's kind, so that a record that cannot be read is told apart from a
/// file that is not there.
#[derive(Debug)]
struct RecordError(String);

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RecordError {}

/// The record lookup's `error`, of the same kind, marked as the record's.
pub(crate) fn record_error(error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        RecordError(format!("package record: {error}")),
    )
}

/// Whether `error` is a package-record lookup's, as [`record_error`] marks
/// it.
pub(crate) fn is_record_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<RecordError>())
}
