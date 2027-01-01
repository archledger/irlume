// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! An explicit enrollment namespace; never a process environment override.

use crate::{storage, template_key};
use irlume_common::{backend::Backend, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// The selected face storage namespace. Account locks and non-face state
/// remain shared across inference backends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrollmentStore(Backend);

impl Default for EnrollmentStore {
    fn default() -> Self {
        Self::HYBRID
    }
}

impl EnrollmentStore {
    /// The historical layout, including its existing path overrides.
    pub const HYBRID: Self = Self(Backend::Hybrid);

    /// Select a namespace without changing any host settings.
    #[must_use]
    pub const fn for_backend(backend: Backend) -> Self {
        Self(backend)
    }

    /// The backend whose enrollment data is addressed by this store.
    #[must_use]
    pub const fn backend(self) -> Backend {
        self.0
    }

    fn litert_root() -> PathBuf {
        irlume_common::state_dir().join("litert-v1")
    }

    pub(crate) fn primary_dir(self) -> PathBuf {
        match self.0 {
            Backend::Hybrid => storage::state_dir(),
            Backend::LiteRt => Self::litert_root(),
        }
    }

    /// The primary face enrollment, including camera binding and calibration.
    #[must_use]
    pub fn primary_path(self, user: &str) -> PathBuf {
        self.primary_dir().join(format!("{user}.json"))
    }

    /// The added-camera store and its companion journal's directory.
    #[must_use]
    pub fn secondary_path(self, user: &str) -> PathBuf {
        match self.0 {
            Backend::Hybrid => irlume_common::state_dir(),
            Backend::LiteRt => Self::litert_root(),
        }
        .join("cameras")
        .join(format!("{user}.json"))
    }

    /// Where this backend seals per-account template keys.
    #[must_use]
    pub fn key_dir(self) -> PathBuf {
        match self.0 {
            Backend::Hybrid => template_key::key_dir(),
            Backend::LiteRt => Self::litert_root().join("template-keys"),
        }
    }

    /// The sealed template key for this backend and account.
    #[must_use]
    pub fn key_path(self, user: &str) -> PathBuf {
        self.key_dir().join(format!("{user}.json"))
    }

    /// The recovery envelope for this backend and account.
    #[must_use]
    pub fn recovery_path(self, user: &str) -> PathBuf {
        match self.0 {
            Backend::Hybrid => template_key::recovery_dir(),
            Backend::LiteRt => Self::litert_root().join("recovery"),
        }
        .join(format!("{user}.json"))
    }

    /// Immediate-root discovery for this backend only.
    #[must_use]
    pub fn list_users(self) -> Vec<String> {
        storage::list_users_at(&self.primary_dir())
    }

    /// Fallible immediate-root discovery for this backend only.
    ///
    /// # Errors
    /// Returns any I/O error other than `NotFound` when opening this
    /// backend's primary enrollment directory or reading its entries.
    pub fn try_list_users(self) -> std::io::Result<Vec<String>> {
        storage::try_list_users_at(&self.primary_dir())
    }

    fn require_layout(self, user: &str) -> Result<()> {
        check_account_name(user)?;
        if self.0 == Backend::LiteRt {
            // Do not allow a misconfigured namespace to resolve to the
            // legacy store. The daemon state root is already private.
            let root = Self::litert_root();
            for dir in [
                root.clone(),
                root.join("cameras"),
                self.key_dir(),
                root.join("recovery"),
            ] {
                match fs::symlink_metadata(&dir) {
                    Ok(metadata) if metadata.is_dir() => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    _ => {
                        return Err(Error::Policy(
                            "LiteRT enrollment directory is not usable".into(),
                        ))
                    }
                }
            }
        }
        Ok(())
    }

    /// Check the namespace and account-wide removal fence without opening face data.
    ///
    /// # Errors
    /// Returns an invalid name, layout or pending-removal error.
    pub fn require_available(self, user: &str) -> Result<()> {
        self.require_layout(user)?;
        if self.0 == Backend::LiteRt {
            for path in self.removal_paths(user) {
                present_file(&path).map_err(|_| {
                    Error::Policy("LiteRT enrollment artifact is not usable".into())
                })?;
            }
        }
        require_not_removing(user)
    }
}

fn check_account_name(user: &str) -> Result<()> {
    if user.contains('\0') || std::path::Path::new(user).file_name() != Some(user.as_ref()) {
        return Err(Error::Policy("invalid face enrollment account name".into()));
    }
    Ok(())
}

fn marker_path(user: &str) -> PathBuf {
    irlume_common::state_dir().join(format!(
        ".face-removal-{}",
        irlume_common::sha256_hex(user.as_bytes())
    ))
}

/// Refuse even a corrupt or unreadable removal marker; only a definite
/// absence allows face data to be used.
fn require_not_removing(user: &str) -> Result<()> {
    match fs::symlink_metadata(marker_path(user)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Policy(
            "account-wide face data removal is pending; retry the authorized removal".into(),
        )),
    }
}

/// Keeps account-wide deletion out until an admitted face response is
/// delivered or abandoned.
pub struct FacePublication {
    _lock: template_key::UserStateLock,
}

/// Acquire the account's removal fence before handing a grant to a writer.
///
/// # Errors
/// Returns a lock or pending-removal error.
pub fn lock_face_publication(user: &str) -> Result<FacePublication> {
    check_account_name(user)?;
    let lock = template_key::UserStateLock::acquire_raw(user)?;
    require_not_removing(user)?;
    Ok(FacePublication { _lock: lock })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    version: u8,
    uid: u32,
    files: Vec<(PathBuf, String)>,
}

const MAX_REMOVAL_RECORD: usize = 128 * 1024;

#[derive(Clone, Copy)]
enum RemovalCause {
    Unreadable,
    Orphaned,
    Ownership,
    Binding,
    Replacement,
    Changed,
    Durability,
    Storage,
}

#[derive(Clone, Copy)]
enum Artifact {
    SecondaryJournal,
    Secondary,
    ReplacementJournal,
    Primary,
    Recovery,
    TemplateKey,
    PendingScopedDeletion,
    Stage,
    RemovalRecord,
    Account,
    AccountLock,
    Layout,
}

const REMOVAL_ARTIFACTS: [Artifact; 7] = [
    Artifact::SecondaryJournal,
    Artifact::Secondary,
    Artifact::ReplacementJournal,
    Artifact::Primary,
    Artifact::Recovery,
    Artifact::TemplateKey,
    Artifact::PendingScopedDeletion,
];

fn refusal(cause: RemovalCause, artifact: Artifact) -> Error {
    let detail = match cause {
        RemovalCause::Unreadable => "unreadable or invalid",
        RemovalCause::Orphaned => "orphaned",
        RemovalCause::Ownership => "account ownership could not be verified",
        RemovalCause::Binding => "binding could not be verified",
        RemovalCause::Replacement => "interrupted replacement",
        RemovalCause::Changed => "changed since removal was authorized",
        RemovalCause::Durability => "durability could not be confirmed",
        RemovalCause::Storage => "storage operation failed",
    };
    let class = match artifact {
        Artifact::SecondaryJournal => "secondary store journal",
        Artifact::Secondary => "secondary store",
        Artifact::ReplacementJournal => "replacement journal",
        Artifact::Primary => "primary enrollment",
        Artifact::Recovery => "recovery envelope",
        Artifact::TemplateKey => "template key",
        Artifact::PendingScopedDeletion => "pending scoped deletion",
        Artifact::Stage => "staging file",
        Artifact::RemovalRecord => "removal record",
        Artifact::Account => "account identity",
        Artifact::AccountLock => "account lock",
        Artifact::Layout => "enrollment storage layout",
    };
    let action = match (artifact, cause) {
        (Artifact::RemovalRecord, _) => "Preserve the removal record and matching artifacts; do not remove the record to clear this refusal.",
        (Artifact::Account, _) => "Verify the account and UID in the account database.",
        (_, RemovalCause::Storage | RemovalCause::Durability) => "Check filesystem access, free space and storage health.",
        (_, RemovalCause::Changed) => "Preserve current artifacts and reconcile the change with the authorized account.",
        (_, RemovalCause::Replacement) => "Resolve the interrupted enrollment replacement before retrying.",
        (_, RemovalCause::Unreadable) => "Check that the artifact and any matching template key are readable and intact.",
        _ => "Verify the artifact belongs to this account and matches its enrollment. Do not copy or relabel face data to force a match.",
    };
    Error::Policy(format!("Face data removal did not complete ({class}: {detail}). Administrator recovery: {action} See Security at Rest, then retry the same authorized removal when repaired."))
}

fn artifact_present(path: &Path, artifact: Artifact) -> Result<bool> {
    present_file(path).map_err(|_| refusal(RemovalCause::Unreadable, artifact))
}

fn file_digest(path: &Path, artifact: Artifact) -> Result<Option<String>> {
    if !artifact_present(path, artifact)? {
        return Ok(None);
    }
    crate::replacement::digest(path).map_err(|_| refusal(RemovalCause::Unreadable, artifact))
}

fn present_file(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.nlink() == 1 => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a single-link regular file",
        )),
        Err(error) => Err(error),
    }
}

fn durable_sync(path: &Path) -> Result<()> {
    let Some(dir) = path.parent() else {
        return Err(refusal(RemovalCause::Storage, Artifact::Layout));
    };
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|error| Error::Io(error.to_string()))
}

impl EnrollmentStore {
    /// Remove both backends' face data after establishing exact account ownership.
    /// An interrupted, authorized deletion must be completed before using or
    /// overwriting either store.
    ///
    /// # Errors
    /// Returns an ownership, lock, marker or deletion/durability error.
    pub fn delete_account_enrollments(&self, user: &str) -> Result<()> {
        self.delete_all_with(user, durable_sync)
    }

    fn delete_all_with(self, user: &str, mut sync: impl FnMut(&Path) -> Result<()>) -> Result<()> {
        check_account_name(user)
            .map_err(|_| refusal(RemovalCause::Ownership, Artifact::Account))?;
        let _lock = template_key::UserStateLock::acquire_raw(user)
            .map_err(|_| refusal(RemovalCause::Storage, Artifact::AccountLock))?;
        let crate::account::Resolution::Uid(uid) = crate::account::resolve(user) else {
            return Err(refusal(RemovalCause::Ownership, Artifact::Account));
        };
        let namespaces = [Self::HYBRID, Self::for_backend(Backend::LiteRt)];
        let marker = marker_path(user);
        let marker_refusal = |cause| refusal(cause, Artifact::RemovalRecord);
        let record = if artifact_present(&marker, Artifact::RemovalRecord)? {
            let bytes = crate::envelope::read_bounded(&marker, MAX_REMOVAL_RECORD as u64)
                .map_err(|_| marker_refusal(RemovalCause::Unreadable))?;
            let record: Removal = serde_json::from_slice(&bytes)
                .map_err(|_| marker_refusal(RemovalCause::Unreadable))?;
            if record.version != 1 {
                return Err(marker_refusal(RemovalCause::Unreadable));
            }
            if record.uid != uid {
                return Err(marker_refusal(RemovalCause::Ownership));
            }
            record
        } else {
            let mut files = Vec::new();
            for store in namespaces {
                store
                    .require_layout(user)
                    .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Layout))?;
                files.extend(store.confirm_removal(user, uid)?);
            }
            if files.is_empty() {
                // Nothing of the account's is left, and no marker is. The
                // marker may be gone already from an attempt whose final
                // directory sync failed: settle that directory now, so a
                // crash cannot bring the marker back over a removal that was
                // reported complete.
                if marker.parent().is_some_and(|dir| dir.exists()) {
                    sync(&marker).map_err(|_| marker_refusal(RemovalCause::Durability))?;
                }
                return Ok(());
            }
            let record = Removal {
                version: 1,
                uid,
                files,
            };
            let bytes = serde_json::to_vec(&record)
                .map_err(|_| marker_refusal(RemovalCause::Unreadable))?;
            if bytes.len() > MAX_REMOVAL_RECORD {
                return Err(marker_refusal(RemovalCause::Unreadable));
            }
            irlume_common::create_dir_all_durable(&irlume_common::state_dir())
                .map_err(|_| refusal(RemovalCause::Storage, Artifact::Layout))?;
            match irlume_common::write_atomic_reporting(&marker, &bytes, 0o600)
                .map_err(|_| marker_refusal(RemovalCause::Storage))?
            {
                irlume_common::AtomicWrite::Durable => {}
                irlume_common::AtomicWrite::VisibleNotDurable(_) => {
                    return Err(marker_refusal(RemovalCause::Durability))
                }
            }
            record
        };
        // The account lock may have created the state root on a source install.
        // Sync both directory entries before relying on the suppression.
        durable_sync(&marker).map_err(|_| marker_refusal(RemovalCause::Durability))?;
        durable_sync(&irlume_common::state_dir())
            .map_err(|_| marker_refusal(RemovalCause::Durability))?;
        // Check all remaining artifacts before unlinking anything. The persisted
        // manifest is bound to the held UID, exact layout and verified bytes.
        for store in namespaces {
            store
                .require_layout(user)
                .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Layout))?;
            let paths = store.removal_paths(user);
            let stages = removal_stages(&paths)?;
            for (path, artifact) in paths
                .into_iter()
                .zip(REMOVAL_ARTIFACTS)
                .chain(stages.into_iter().map(|path| (path, Artifact::Stage)))
            {
                if artifact_present(&path, artifact)?
                    && !record.files.iter().any(|(recorded, _)| *recorded == path)
                {
                    return Err(refusal(RemovalCause::Changed, artifact));
                }
            }
        }
        let classify = |path: &Path| {
            namespaces
                .iter()
                .find_map(|store| {
                    let targets = store.removal_paths(user);
                    if let Some(index) = targets.iter().position(|target| target == path) {
                        Some(REMOVAL_ARTIFACTS[index])
                    } else if targets
                        .iter()
                        .any(|target| is_atomic_stage_of(target, path))
                        || (path.parent() == targets[1].parent()
                            && path.file_name().is_some_and(|name| {
                                crate::multi_camera::is_staging_file_of(&targets[1], name)
                            }))
                    {
                        Some(Artifact::Stage)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| marker_refusal(RemovalCause::Unreadable))
        };
        for (path, expected) in &record.files {
            let artifact = classify(path)?;
            if file_digest(path, artifact)?.is_some_and(|actual| actual != *expected) {
                return Err(refusal(RemovalCause::Changed, artifact));
            }
        }
        for (path, _) in record.files {
            let artifact = classify(&path)?;
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(refusal(RemovalCause::Storage, artifact)),
            }
            sync(&path).map_err(|_| refusal(RemovalCause::Durability, artifact))?;
        }
        fs::remove_file(&marker).map_err(|_| marker_refusal(RemovalCause::Storage))?;
        durable_sync(&marker).map_err(|_| marker_refusal(RemovalCause::Durability))
    }

    fn removal_paths(self, user: &str) -> [PathBuf; 7] {
        let secondary = self.secondary_path(user);
        [
            crate::multi_camera::commit::intent_path_for(&secondary),
            secondary,
            crate::replacement::record_path_in(self, user),
            self.primary_path(user),
            self.recovery_path(user),
            self.key_path(user),
            storage::scoped_deletion_record_path(self, user),
        ]
    }

    fn confirm_removal(self, user: &str, uid: u32) -> Result<Vec<(PathBuf, String)>> {
        self.confirm_removal_with(user, uid, storage::snapshot_for_removal)
    }

    fn confirm_removal_with(
        self,
        user: &str,
        uid: u32,
        snapshot_for_removal: impl FnOnce(Self, &str) -> Result<Option<storage::PrimarySnapshot>>,
    ) -> Result<Vec<(PathBuf, String)>> {
        let paths = self.removal_paths(user);
        let mut files = paths
            .iter()
            .zip(REMOVAL_ARTIFACTS)
            .filter_map(|(path, artifact)| {
                file_digest(path, artifact)
                    .transpose()
                    .map(|digest| digest.map(|hash| (path.clone(), hash)))
            })
            .collect::<Result<Vec<_>>>()?;
        if artifact_present(&paths[2], Artifact::ReplacementJournal)? {
            // The journal may retain a different UID's previous sealed key.
            return Err(refusal(
                RemovalCause::Replacement,
                Artifact::ReplacementJournal,
            ));
        }
        let pending_scoped = if artifact_present(&paths[6], Artifact::PendingScopedDeletion)? {
            let pending = storage::read_pending_scoped_deletion(&paths[6])
                .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::PendingScopedDeletion))?
                .ok_or_else(|| {
                    refusal(RemovalCause::Unreadable, Artifact::PendingScopedDeletion)
                })?;
            if pending.uid != Some(uid) {
                return Err(refusal(
                    RemovalCause::Ownership,
                    Artifact::PendingScopedDeletion,
                ));
            }
            Some(pending)
        } else {
            None
        };
        let stages = removal_stages(&paths)?;
        if files.is_empty() && stages.is_empty() {
            return Ok(files);
        }
        let Some(snapshot) = snapshot_for_removal(self, user)
            .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Primary))?
        else {
            if artifact_present(&paths[3], Artifact::Primary)? {
                return Err(refusal(RemovalCause::Ownership, Artifact::Primary));
            }
            if pending_scoped.is_some() {
                // An interrupted scoped deletion already proved ownership of the
                // primary enrollment and recorded `uid` before unlinking it.
                // Secondary stores were unlinked before the primary, so any
                // surviving secondary store/journal without primary stays orphaned;
                // remaining key/recovery files must still prove matching UID.
                if artifact_present(&paths[0], Artifact::SecondaryJournal)? {
                    return Err(refusal(RemovalCause::Orphaned, Artifact::SecondaryJournal));
                }
                if artifact_present(&paths[1], Artifact::Secondary)? {
                    return Err(refusal(RemovalCause::Orphaned, Artifact::Secondary));
                }
                if artifact_present(&paths[5], Artifact::TemplateKey)? {
                    let sealed = crate::envelope::SealedEnvelope::load(&paths[5])
                        .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::TemplateKey))?;
                    if sealed.uid != Some(uid) {
                        return Err(refusal(RemovalCause::Ownership, Artifact::TemplateKey));
                    }
                }
                if template_key::stored_recovery(self, user)
                    .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Recovery))?
                    .is_some_and(|envelope| envelope.uid != Some(uid))
                {
                    return Err(refusal(RemovalCause::Ownership, Artifact::Recovery));
                }
                for stage in stages {
                    let Some(digest) = file_digest(&stage, Artifact::Stage)? else {
                        return Err(refusal(RemovalCause::Unreadable, Artifact::Stage));
                    };
                    let verified_deleting_stage = is_atomic_stage_of(&paths[6], &stage)
                        && is_verified_pending_deletion_stage(&stage, user, uid)?;
                    if !verified_deleting_stage
                        && !files.iter().any(|(path, hash)| {
                            path.parent() == stage.parent()
                                && *hash == digest
                                && is_atomic_stage_of(path, &stage)
                        })
                    {
                        return Err(refusal(RemovalCause::Ownership, Artifact::Stage));
                    }
                    files.push((stage, digest));
                }
                return Ok(files);
            }
            if files.is_empty() && !stages.is_empty() {
                let mut verified = Vec::with_capacity(stages.len());
                let mut all_verified_deleting = true;
                for stage in &stages {
                    if !is_atomic_stage_of(&paths[6], stage) {
                        all_verified_deleting = false;
                        break;
                    }
                    if !is_verified_pending_deletion_stage(stage, user, uid)? {
                        return Err(refusal(RemovalCause::Ownership, Artifact::Stage));
                    }
                    let Some(digest) = file_digest(stage, Artifact::Stage)? else {
                        return Err(refusal(RemovalCause::Unreadable, Artifact::Stage));
                    };
                    verified.push((stage.clone(), digest));
                }
                if all_verified_deleting {
                    return Ok(verified);
                }
            }
            let artifact = REMOVAL_ARTIFACTS
                .into_iter()
                .zip(&paths)
                .find_map(|(artifact, path)| {
                    files
                        .iter()
                        .any(|(found, _)| found == path)
                        .then_some(artifact)
                })
                .unwrap_or(Artifact::Stage);
            return Err(refusal(RemovalCause::Orphaned, artifact));
        };
        let sealed = if artifact_present(&paths[5], Artifact::TemplateKey)? {
            Some(
                crate::envelope::SealedEnvelope::load(&paths[5])
                    .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::TemplateKey))?,
            )
        } else {
            None
        };
        let key_uid = sealed.as_ref().and_then(|key| key.uid);
        if snapshot.enrollment.user != user
            || (snapshot.enrollment.uid != Some(uid)
                && !(snapshot.key.is_some() && key_uid == Some(uid)))
        {
            return Err(refusal(RemovalCause::Ownership, Artifact::Primary));
        }
        if key_uid.is_some_and(|key_uid| key_uid != uid)
            || (sealed.is_some() && key_uid.is_none() && snapshot.key.is_none())
        {
            return Err(refusal(RemovalCause::Ownership, Artifact::TemplateKey));
        }
        if template_key::stored_recovery(self, user)
            .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Recovery))?
            .is_some_and(|envelope| envelope.uid != Some(uid))
        {
            return Err(refusal(RemovalCause::Ownership, Artifact::Recovery));
        }
        if artifact_present(&paths[0], Artifact::SecondaryJournal)? {
            // Do not recover-forward or infer journal ownership during preflight.
            crate::multi_camera::commit::confirm_for_removal(
                &paths[0],
                user,
                &snapshot.bytes,
                snapshot.key.as_deref().map(Vec::as_slice),
            )
            .map_err(|_| refusal(RemovalCause::Binding, Artifact::SecondaryJournal))?;
        }
        if artifact_present(&paths[1], Artifact::Secondary)? {
            let (secondary, decrypted) = crate::multi_camera::load_secondary_proving_key(
                &paths[1],
                snapshot.key.as_deref().map(Vec::as_slice),
            )
            .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Secondary))?
            .ok_or_else(|| refusal(RemovalCause::Unreadable, Artifact::Secondary))?;
            // ADR-0024 §4.2 amendment 2026-11-30: the retained key proves
            // ownership for deletion; the digest stays the activation binding.
            if secondary.owner != user
                || (!decrypted
                    && secondary.primary_snapshot_sha256
                        != irlume_common::sha256_hex(&snapshot.bytes))
            {
                return Err(refusal(RemovalCause::Binding, Artifact::Secondary));
            }
        }
        // A staged byte-for-byte copy of a proved artifact is attributable.
        // A verified same-UID pending-deletion staging file is also attributable.
        // A different staged file can be from another UID's interrupted write.
        for stage in stages {
            let Some(digest) = file_digest(&stage, Artifact::Stage)? else {
                return Err(refusal(RemovalCause::Unreadable, Artifact::Stage));
            };
            let verified_deleting_stage = is_atomic_stage_of(&paths[6], &stage)
                && is_verified_pending_deletion_stage(&stage, user, uid)?;
            if !verified_deleting_stage
                && !files.iter().any(|(path, hash)| {
                    path.parent() == stage.parent()
                        && *hash == digest
                        && (is_atomic_stage_of(path, &stage)
                            || stage.file_name().is_some_and(|name| {
                                crate::multi_camera::is_staging_file_of(&paths[1], name)
                                    && (path == &paths[0] || path == &paths[1])
                            }))
                })
            {
                return Err(refusal(RemovalCause::Ownership, Artifact::Stage));
            }
            files.push((stage, digest));
        }
        Ok(files)
    }
}

/// Confirm that a leftover `.<user>.deleting.tmp.<pid>.<seq>` staging file
/// parses cleanly as a `PendingScopedDeletion` belonging to `(user, uid)`.
fn is_verified_pending_deletion_stage(stage: &Path, user: &str, uid: u32) -> Result<bool> {
    let staged = storage::read_pending_scoped_deletion(stage)
        .map_err(|_| refusal(RemovalCause::Unreadable, Artifact::Stage))?
        .ok_or_else(|| refusal(RemovalCause::Unreadable, Artifact::Stage))?;
    Ok(staged.uid == Some(uid) && staged.user.as_deref().is_none_or(|u| u == user))
}

fn removal_stages(paths: &[PathBuf; 7]) -> Result<Vec<PathBuf>> {
    let refuse = || refusal(RemovalCause::Unreadable, Artifact::Stage);
    let cam_dir = paths[1].parent().ok_or_else(refuse)?;
    let mut stages = storage::camera_staging_files(&paths[1], cam_dir).map_err(|_| refuse())?;
    for target in paths {
        let dir = target.parent().ok_or_else(refuse)?;
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let stage = entry.map_err(|_| refuse())?.path();
                    if is_atomic_stage_of(target, &stage) {
                        stages.push(stage);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(refuse()),
        }
    }
    Ok(stages)
}

pub(crate) fn is_atomic_stage_of(target: &Path, stage: &Path) -> bool {
    if target.parent() != stage.parent() {
        return false;
    }
    let Some(file) = target.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    stage
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| {
            name.strip_prefix('.')?
                .strip_prefix(file)?
                .strip_prefix(".tmp.")
        })
        .and_then(|suffix| suffix.split_once('.'))
        .is_some_and(|(pid, seq)| {
            [pid, seq]
                .into_iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

#[cfg(test)]
mod tests {
    use super::{durable_sync, EnrollmentStore};
    use crate::{
        account, multi_camera,
        storage::{self, Enrollment, FaceProfile, FaceScan},
        template_key,
    };
    use irlume_common::backend::Backend;
    use std::{ffi::OsString, fs, path::PathBuf};

    const USER: &str = "backend-fixture";
    const UID: u32 = 4042;

    struct Fixture {
        root: PathBuf,
        /// Every directory override the stores read, each with its previous
        /// value: the per-directory ones outrank the state root, so an
        /// inherited one would take a write outside this fixture.
        previous: [(&'static str, Option<OsString>); 3],
        _no_tpm: template_key::test_support::TpmPresence,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = PathBuf::from(crate::test_tmp_dir(tag));
            fs::create_dir(&root).unwrap();
            fs::create_dir_all(root.join("template-keys")).unwrap();
            fs::create_dir_all(root.join("recovery")).unwrap();
            let previous = [
                ("IRLUME_STATE_DIR", std::env::var_os("IRLUME_STATE_DIR")),
                (
                    "IRLUME_TEMPLATE_KEY_DIR",
                    std::env::var_os("IRLUME_TEMPLATE_KEY_DIR"),
                ),
                (
                    "IRLUME_RECOVERY_DIR",
                    std::env::var_os("IRLUME_RECOVERY_DIR"),
                ),
            ];
            std::env::set_var("IRLUME_STATE_DIR", &root);
            std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", root.join("template-keys"));
            std::env::set_var("IRLUME_RECOVERY_DIR", root.join("recovery"));
            Self {
                root,
                previous,
                _no_tpm: template_key::test_support::TpmPresence::force(false),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for (name, previous) in &self.previous {
                match previous {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    fn enrollment(model: &str) -> Enrollment {
        let mut enrollment = Enrollment::new(USER);
        enrollment.profiles.push(FaceProfile {
            name: "same profile".into(),
            scans: vec![FaceScan {
                name: "same scan".into(),
                rgb: vec![],
                ir: None,
                embed_space: Some(model.into()),
                ir_space: None,
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.0,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
                generation: None,
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
            ir_calibs_v2: Default::default(),
        });
        enrollment
    }

    fn plant(path: PathBuf, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn backend_profile_round_trip() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-profile-round-trip");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::for_backend(Backend::Hybrid);
        let litert = EnrollmentStore::for_backend(Backend::LiteRt);
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let hybrid_bytes = hybrid.load_snapshot(USER).unwrap().unwrap().bytes;
        assert!(litert.load_snapshot(USER).unwrap().is_none());
        litert.save(&enrollment("embed:litert-fixture")).unwrap();
        let litert_bytes = litert.load_snapshot(USER).unwrap().unwrap().bytes;
        for (store, bytes, sentinel) in [
            (hybrid, &hybrid_bytes, b"hybrid synthetic key".as_slice()),
            (litert, &litert_bytes, b"litert synthetic key".as_slice()),
        ] {
            plant(store.key_path(USER), sentinel);
            let cameras = multi_camera::SecondaryStore {
                format_version: multi_camera::SECONDARY_STORE_VERSION,
                owner: USER.into(),
                generation: 1,
                primary_snapshot_sha256: irlume_common::sha256_hex(bytes),
                groups: Vec::new(),
                last_consumed_authorization_id: None,
            };
            plant(
                store.secondary_path(USER),
                &serde_json::to_vec(&cameras).unwrap(),
            );
        }

        for (store, bytes, model, key) in [
            (
                &hybrid,
                &hybrid_bytes,
                "embed:hybrid-fixture",
                b"hybrid synthetic key",
            ),
            (
                &litert,
                &litert_bytes,
                "embed:litert-fixture",
                b"litert synthetic key",
            ),
            (
                &hybrid,
                &hybrid_bytes,
                "embed:hybrid-fixture",
                b"hybrid synthetic key",
            ),
            (
                &litert,
                &litert_bytes,
                "embed:litert-fixture",
                b"litert synthetic key",
            ),
        ] {
            let snapshot = store.load_snapshot(USER).unwrap().unwrap();
            assert_eq!(&snapshot.bytes, bytes);
            let scan = &snapshot.enrollment.profiles[0].scans[0];
            assert_eq!(scan.embed_space.as_deref(), Some(model));
            let cameras = store.load_secondary(USER).unwrap().unwrap();
            assert_eq!(
                cameras.primary_snapshot_sha256,
                irlume_common::sha256_hex(bytes)
            );
            assert_eq!(fs::read(store.key_path(USER)).unwrap(), key);
        }
        let _replacement_account = account::remember(USER, UID + 1);
        assert!(hybrid.load_snapshot(USER).unwrap().is_none());
        assert!(litert.load_snapshot(USER).unwrap().is_none());
    }

    #[test]
    fn backend_inactive_store_never_enters_legacy_listing() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fixture = Fixture::new("backend-legacy-listing");
        let _account = account::remember(USER, UID);
        let litert = EnrollmentStore::for_backend(Backend::LiteRt);
        litert.save(&enrollment("embed:litert-fixture")).unwrap();
        plant(litert.key_path(USER), b"synthetic-sealed-key");
        plant(litert.secondary_path(USER), b"synthetic-secondary");
        assert!(fixture.root.join("litert-v1").is_dir());
        assert!(storage::list_users().is_empty());
        for path in [
            storage::profile_path(USER),
            template_key::key_path(USER),
            multi_camera::secondary_store_path(USER),
        ] {
            assert!(!path.exists(), "legacy path exists: {}", path.display());
        }
    }

    #[test]
    fn backend_empty_removal_retry_settles_the_marker_directory() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-remove-all-retry");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::for_backend(Backend::Hybrid);
        hybrid.save(&enrollment("embed:retry-fixture")).unwrap();
        hybrid.delete_account_enrollments(USER).unwrap();
        let marker = super::marker_path(USER);
        assert!(!marker.exists(), "the removal took its marker");

        // A retry finds nothing to remove and must still settle the marker's
        // directory: an injected failure there is reported, not swallowed.
        let error = hybrid
            .delete_all_with(USER, |_| {
                Err(irlume_common::Error::Io(
                    "injected retry sync failure".into(),
                ))
            })
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("durability could not be confirmed"),
            "{error}"
        );
        hybrid.delete_all_with(USER, |_| Ok(())).unwrap();
    }

    #[test]
    fn backend_remove_all_interrupted() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fixture = Fixture::new("backend-remove-all");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::for_backend(Backend::Hybrid);
        let litert = EnrollmentStore::for_backend(Backend::LiteRt);
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let mut saved = enrollment("embed:litert-fixture");
        saved.uid = Some(UID);
        plant(
            fixture.root.join(format!("litert-v1/{USER}.json")),
            &storage::serialize_enrollment(&saved, None).unwrap(),
        );

        assert!(hybrid
            .delete_all_with(USER, |_| Err(irlume_common::Error::Io(
                "injected cleanup sync failure".into()
            )))
            .is_err());
        assert!(super::lock_face_publication(USER).is_err());
        for store in [&hybrid, &litert] {
            assert!(!matches!(store.load_snapshot(USER), Ok(Some(_))));
            assert!(store.save(&saved).is_err());
        }

        {
            let _reassigned = account::remember(USER, UID + 1);
            assert!(litert.delete_account_enrollments(USER).is_err());
            assert!(fixture
                .root
                .join(format!("litert-v1/{USER}.json"))
                .is_file());
        }
        let unexpected = hybrid.recovery_path(USER);
        plant(
            unexpected.clone(),
            b"unattributable replacement during recovery",
        );
        assert!(litert.delete_account_enrollments(USER).is_err());
        assert!(super::lock_face_publication(USER).is_err());
        assert!(fixture
            .root
            .join(format!("litert-v1/{USER}.json"))
            .is_file());
        fs::remove_file(unexpected).unwrap();
        assert!(durable_sync(&fixture.root.join(format!("litert-v1/{USER}.json"))).is_ok());
        litert.delete_account_enrollments(USER).unwrap();
        assert!(hybrid.load_snapshot(USER).unwrap().is_none());
        assert!(litert.load_snapshot(USER).unwrap().is_none());
        assert!(!fixture.root.join(format!("litert-v1/{USER}.json")).exists());
    }

    #[test]
    fn task2_review_removal_diagnostics_distinguish_safe_causes() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fixture = Fixture::new("backend-removal-diagnostics");
        let _account = account::remember(USER, UID);
        let stable = EnrollmentStore::HYBRID;
        let lite = EnrollmentStore::for_backend(Backend::LiteRt);
        let camera = lite.secondary_path(USER);
        plant(camera.clone(), b"private-artifact-sentinel");
        let orphan = stable
            .delete_account_enrollments(USER)
            .unwrap_err()
            .to_string();
        fs::remove_file(camera).unwrap();
        let pending = super::marker_path(USER);
        plant(pending.clone(), b"private-artifact-sentinel");
        let damaged = stable
            .delete_account_enrollments(USER)
            .unwrap_err()
            .to_string();
        for error in [&orphan, &damaged] {
            assert!(!error.contains(fixture.root.to_str().unwrap()));
            assert!(!error.contains("private-artifact-sentinel"));
            assert!(!error.contains("ask an administrator"));
        }
        assert!(
            orphan.contains("orphaned") && orphan.contains("secondary store"),
            "{orphan}"
        );
        assert!(
            damaged.contains("unreadable") && damaged.contains("removal record"),
            "{damaged}"
        );
        assert!(damaged.contains("do not remove the record"), "{damaged}");
        assert!(pending.exists());
    }

    #[test]
    fn backend_account_removal_refuses_an_orphan_or_other_uid_before_writing() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-unattributed");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        let lite = EnrollmentStore::for_backend(Backend::LiteRt);
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let snapshot = fs::read(hybrid.primary_path(USER)).unwrap();
        let orphan = lite.secondary_path(USER);
        plant(orphan.clone(), b"unattributable");
        assert!(hybrid.delete_account_enrollments(USER).is_err());
        assert!(!super::marker_path(USER).exists());
        assert_eq!(fs::read(&orphan).unwrap(), b"unattributable");
        assert_eq!(fs::read(hybrid.primary_path(USER)).unwrap(), snapshot);
        fs::remove_file(orphan).unwrap();
        let mut other = enrollment("embed:litert-fixture");
        other.uid = Some(UID + 1);
        let bytes = storage::serialize_enrollment(&other, None).unwrap();
        plant(lite.primary_path(USER), &bytes);
        assert!(hybrid.delete_account_enrollments(USER).is_err());
        assert!(!super::marker_path(USER).exists());
        assert_eq!(fs::read(lite.primary_path(USER)).unwrap(), bytes);
        assert_eq!(fs::read(hybrid.primary_path(USER)).unwrap(), snapshot);
    }

    const RETAINED_KEY: &[u8; 32] = b"synthetic retained template key.";

    /// A secondary store recorded against a primary that has since changed.
    fn stale_secondary(owner: &str) -> multi_camera::SecondaryStore {
        multi_camera::SecondaryStore {
            format_version: multi_camera::SECONDARY_STORE_VERSION,
            owner: owner.into(),
            generation: 3,
            primary_snapshot_sha256: irlume_common::sha256_hex(b"previous primary bytes"),
            groups: Vec::new(),
            last_consumed_authorization_id: None,
        }
    }

    /// Confirms removal as if the primary had unsealed `key` as the
    /// account's retained template key.
    fn confirm_with_key(
        store: EnrollmentStore,
        key: Option<&[u8]>,
    ) -> irlume_common::Result<Vec<(PathBuf, String)>> {
        store.confirm_removal_with(USER, UID, |store, user| {
            storage::snapshot_for_removal(store, user).map(|snapshot| {
                snapshot.map(|mut snapshot| {
                    snapshot.key = key.map(|key| zeroize::Zeroizing::new(key.to_vec()));
                    snapshot
                })
            })
        })
    }

    #[test]
    fn backend_removal_accepts_a_stale_secondary_that_decrypts_with_the_retained_key() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-removal-stale-keyed");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let secondary = hybrid.secondary_path(USER);
        multi_camera::save_secondary_with_key(
            &secondary,
            &stale_secondary(USER),
            Some(RETAINED_KEY),
        )
        .unwrap();
        let files = confirm_with_key(hybrid, Some(RETAINED_KEY)).unwrap();
        let listed: Vec<&PathBuf> = files.iter().map(|(path, _)| path).collect();
        assert_eq!(listed, [&secondary, &hybrid.primary_path(USER)]);
    }

    #[test]
    fn backend_removal_refuses_a_stale_secondary_without_key_proof() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-removal-stale-plain");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let secondary = hybrid.secondary_path(USER);
        multi_camera::save_secondary_with_key(&secondary, &stale_secondary(USER), None).unwrap();
        // No retained key, and a retained key that never decrypted the
        // plaintext store: the user name is the only evidence either way.
        for key in [None, Some(RETAINED_KEY.as_slice())] {
            let error = confirm_with_key(hybrid, key).unwrap_err().to_string();
            assert!(
                error.contains("secondary store: binding could not be verified"),
                "{error}"
            );
        }
    }

    #[test]
    fn backend_removal_refuses_a_stale_keyed_secondary_of_another_owner() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-removal-stale-owner");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        multi_camera::save_secondary_with_key(
            &hybrid.secondary_path(USER),
            &stale_secondary("another-account"),
            Some(RETAINED_KEY),
        )
        .unwrap();
        let error = confirm_with_key(hybrid, Some(RETAINED_KEY))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("secondary store: binding could not be verified"),
            "{error}"
        );
    }

    #[test]
    fn backend_removal_accepts_a_stale_journal_only_when_its_payload_decrypts() {
        use base64::Engine as _;
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _fixture = Fixture::new("backend-removal-stale-journal");
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let secondary = hybrid.secondary_path(USER);
        let journal = multi_camera::commit::intent_path_for(&secondary);
        let store = stale_secondary(USER);
        let plaintext = serde_json::to_vec(&store).unwrap();
        let encrypted = |store: &multi_camera::SecondaryStore| {
            let plaintext = serde_json::to_vec(store).unwrap();
            serde_json::to_vec(&serde_json::json!({
                "format_version": multi_camera::SECONDARY_ENC_ENVELOPE_VERSION,
                "key_id": irlume_common::sha256_hex(RETAINED_KEY),
                "enc": base64::engine::general_purpose::STANDARD
                    .encode(crate::crypto::encrypt(RETAINED_KEY, &plaintext).unwrap()),
            }))
            .unwrap()
        };
        let envelope = encrypted(&store);
        let intent = |payload: &[u8]| {
            serde_json::to_vec(&multi_camera::commit::CommitIntent {
                format_version: multi_camera::commit::INTENT_FORMAT_VERSION,
                generation: store.generation,
                primary_snapshot_sha256: store.primary_snapshot_sha256.clone(),
                new_secondary_b64: base64::engine::general_purpose::STANDARD.encode(payload),
                authorization_id: None,
            })
            .unwrap()
        };
        plant(journal.clone(), &intent(&envelope));
        let files = confirm_with_key(hybrid, Some(RETAINED_KEY)).unwrap();
        assert!(files.iter().any(|(path, _)| path == &journal));
        for key in [None, Some(RETAINED_KEY.as_slice())] {
            plant(journal.clone(), &intent(&plaintext));
            let error = confirm_with_key(hybrid, key).unwrap_err().to_string();
            assert!(
                error.contains("secondary store journal: binding could not be verified"),
                "{error}"
            );
        }
        // A decrypting payload must still agree with its journal (digest and
        // generation) and name this account.
        let mut disagreeing = stale_secondary(USER);
        disagreeing.primary_snapshot_sha256 = irlume_common::sha256_hex(b"another primary");
        let mut regenerated = stale_secondary(USER);
        regenerated.generation = 4;
        for payload in [disagreeing, stale_secondary("another-account"), regenerated] {
            plant(journal.clone(), &intent(&encrypted(&payload)));
            let error = confirm_with_key(hybrid, Some(RETAINED_KEY))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("secondary store journal: binding could not be verified"),
                "{} generation {}: {error}",
                payload.owner,
                payload.generation
            );
        }
    }

    #[test]
    #[ignore = "requires explicitly isolated swtpm; never opens a hardware TPM"]
    fn backend_both_sealed_stores_and_recovery_survive_round_trip() {
        assert!(
            std::env::var("IRLUME_TCTI")
                .is_ok_and(|value| value.starts_with("swtpm:host=127.0.0.1,port=")),
            "run with scripts/with-swtpm.sh in the private runner"
        );
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _fixture = Fixture::new("backend-sealed-round-trip");
        let _tpm = template_key::test_support::TpmPresence::force(true);
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;
        let lite = EnrollmentStore::for_backend(Backend::LiteRt);
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        assert!(lite.load_snapshot(USER).unwrap().is_none());
        lite.save(&enrollment("embed:litert-fixture")).unwrap();
        let hybrid_envelope = fs::read(hybrid.key_path(USER)).unwrap();
        let lite_key = lite.load_snapshot(USER).unwrap().unwrap().key.unwrap();
        assert_ne!(
            &*hybrid.load_snapshot(USER).unwrap().unwrap().key.unwrap(),
            &*lite_key
        );
        let passphrase = b"synthetic recovery passphrase for the private fixture";
        lite.setup_recovery(USER, passphrase).unwrap();
        assert!(!hybrid.recovery_path(USER).exists());
        fs::remove_file(lite.key_path(USER)).unwrap();
        lite.restore_from_recovery(USER, passphrase).unwrap();
        for (store, model) in [
            (hybrid, "embed:hybrid-fixture"),
            (lite, "embed:litert-fixture"),
            (hybrid, "embed:hybrid-fixture"),
            (lite, "embed:litert-fixture"),
        ] {
            let snapshot = store.load_snapshot(USER).unwrap().unwrap();
            assert_eq!(
                snapshot.enrollment.profiles[0].scans[0]
                    .embed_space
                    .as_deref(),
                Some(model)
            );
            if store == lite {
                assert_eq!(&*snapshot.key.unwrap(), &*lite_key);
            }
        }
        assert_eq!(fs::read(hybrid.key_path(USER)).unwrap(), hybrid_envelope);
        lite.delete_account_enrollments(USER).unwrap();
        for store in [hybrid, lite] {
            assert!(store.load_snapshot(USER).unwrap().is_none());
            assert!(!store.key_path(USER).exists());
            assert!(!store.recovery_path(USER).exists());
        }
    }

    #[test]
    fn delete_account_enrollments_cleans_up_pending_scoped_deletion_for_same_uid_only() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _fixture = Fixture::new("backend-pending-scoped-delete");
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;

        // Save an enrollment and simulate an interrupted scoped deletion that
        // already unlinked the primary file while leaving `{user}.deleting` and
        // a UID-bound recovery envelope behind.
        hybrid.save(&enrollment("embed:hybrid-fixture")).unwrap();
        let recovery = hybrid.recovery_path(USER);
        fs::create_dir_all(&recovery).unwrap();
        hybrid
            .delete_profile_with_guard(USER, "default", || Ok(()))
            .expect_err("recovery directory blocks unlink, leaving pending scoped marker");
        let marker = storage::scoped_deletion_record_path(hybrid, USER);
        assert!(marker.is_file(), "pending scoped deletion marker present");
        assert!(
            !hybrid.primary_path(USER).exists(),
            "primary already unlinked"
        );
        // Replace recovery blocker with a UID-owned recovery envelope.
        fs::remove_dir(&recovery).unwrap();
        let mut envelope =
            crate::recovery::wrap(b"valid passphrase for recovery test", &[0x42; 32]).unwrap();
        envelope.uid = Some(UID);
        fs::write(&recovery, serde_json::to_vec(&envelope).unwrap()).unwrap();

        // A different UID must be refused with Ownership before touching anything.
        {
            let _other = account::remember(USER, UID + 1);
            let err = hybrid
                .delete_account_enrollments(USER)
                .expect_err("other UID must not delete another account's pending deletion");
            assert!(err.to_string().contains("pending scoped deletion"), "{err}");
            assert!(marker.is_file());
            assert!(recovery.is_file());
        }

        // The owning UID completes account-wide deletion cleanly without Orphaned.
        hybrid
            .delete_account_enrollments(USER)
            .expect("owning UID cleans up interrupted scoped deletion");
        assert!(!marker.exists(), "pending scoped marker must be removed");
        assert!(!recovery.exists(), "remaining recovery must be removed");
    }

    #[test]
    fn crashed_deleting_stage_does_not_block_delete_all_face_data_for_same_uid() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _fixture = Fixture::new("backend-deleting-stage-cleanup");
        let _tpm = template_key::test_support::TpmPresence::force(false);
        let _account = account::remember(USER, UID);
        let hybrid = EnrollmentStore::HYBRID;

        // Simulate a crashed write_pending_scoped_deletion leaving a temp file
        // behind after all authoritative files and `<user>.deleting` are gone.
        let marker = storage::scoped_deletion_record_path(hybrid, USER);
        let stage = marker
            .parent()
            .unwrap()
            .join(format!(".{USER}.deleting.tmp.99999.0"));
        let staged = storage::PendingScopedDeletion {
            enrollment: true,
            camera_store: false,
            profile: Some("default".into()),
            uid: Some(UID),
            user: Some(USER.into()),
        };
        fs::write(&stage, serde_json::to_vec(&staged).unwrap()).unwrap();

        // A different UID must still be refused before touching the staging file.
        {
            let _other = account::remember(USER, UID + 1);
            hybrid
                .delete_account_enrollments(USER)
                .expect_err("foreign UID must not delete another UID's deleting stage");
            assert!(stage.is_file());
        }

        // The owning UID cleans up the leftover staging file instead of failing Orphaned.
        hybrid
            .delete_account_enrollments(USER)
            .expect("owning UID must clean up leftover deleting stage");
        assert!(!stage.exists(), "leftover deleting stage must be removed");

        // An unbound (missing uid) deleting stage must also be refused when
        // the account has a known current UID.
        let unbound_stage = marker
            .parent()
            .unwrap()
            .join(format!(".{USER}.deleting.tmp.99999.2"));
        let unbound = storage::PendingScopedDeletion {
            enrollment: true,
            camera_store: false,
            profile: Some("default".into()),
            uid: None,
            user: Some(USER.into()),
        };
        fs::write(&unbound_stage, serde_json::to_vec(&unbound).unwrap()).unwrap();
        hybrid
            .delete_account_enrollments(USER)
            .expect_err("unbound deleting stage must be refused when account uid is known");
        assert!(unbound_stage.is_file());
        fs::remove_file(&unbound_stage).unwrap();

        // An unverifiable (corrupt) deleting stage must still be refused.
        let corrupt_stage = marker
            .parent()
            .unwrap()
            .join(format!(".{USER}.deleting.tmp.99999.1"));
        fs::write(&corrupt_stage, b"{not valid json").unwrap();
        hybrid
            .delete_account_enrollments(USER)
            .expect_err("corrupt deleting stage must remain refused");
        assert!(corrupt_stage.is_file());
        fs::remove_file(&corrupt_stage).unwrap();
    }
}
