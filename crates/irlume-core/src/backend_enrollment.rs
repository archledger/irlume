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
                present_file(&path)?;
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

fn repair() -> Error {
    Error::Policy("cannot verify ownership or safely complete removal of both face stores; ask an administrator to inspect the account's enrollment state".into())
}

fn file_digest(path: &Path) -> Result<Option<String>> {
    if !present_file(path)? {
        return Ok(None);
    }
    crate::replacement::digest(path)
}

fn present_file(path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.nlink() == 1 => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(repair()),
    }
}

fn durable_sync(path: &Path) -> Result<()> {
    let Some(dir) = path.parent() else {
        return Err(repair());
    };
    fs::File::open(dir).and_then(|f| f.sync_all()).map_err(io)
}

fn io(error: std::io::Error) -> Error {
    Error::Io(error.to_string())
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
        check_account_name(user)?;
        let _lock = template_key::UserStateLock::acquire_raw(user)?;
        let crate::account::Resolution::Uid(uid) = crate::account::resolve(user) else {
            return Err(repair());
        };
        let namespaces = [Self::HYBRID, Self::for_backend(Backend::LiteRt)];
        let marker = marker_path(user);
        let record = if present_file(&marker)? {
            let bytes =
                crate::envelope::read_bounded(&marker, MAX_REMOVAL_RECORD as u64).map_err(io)?;
            let record: Removal = serde_json::from_slice(&bytes).map_err(|_| repair())?;
            if record.version != 1 || record.uid != uid {
                return Err(repair());
            }
            record
        } else {
            let mut files = Vec::new();
            for store in namespaces {
                store.require_layout(user)?;
                files.extend(store.confirm_removal(user, uid)?);
            }
            if files.is_empty() {
                return Ok(());
            }
            let record = Removal {
                version: 1,
                uid,
                files,
            };
            let bytes = serde_json::to_vec(&record).map_err(|_| repair())?;
            if bytes.len() > MAX_REMOVAL_RECORD {
                return Err(repair());
            }
            fs::create_dir_all(irlume_common::state_dir()).map_err(io)?;
            match irlume_common::write_atomic_reporting(&marker, &bytes, 0o600).map_err(io)? {
                irlume_common::AtomicWrite::Durable => {}
                irlume_common::AtomicWrite::VisibleNotDurable(error) => return Err(io(error)),
            }
            record
        };
        // The account lock may have created the state root on a source install.
        // Sync both directory entries before relying on the suppression.
        durable_sync(&marker)?;
        durable_sync(&irlume_common::state_dir())?;
        // Check all remaining artifacts before unlinking anything. The persisted
        // manifest is bound to the held UID, exact layout and verified bytes.
        for store in namespaces {
            store.require_layout(user)?;
            let paths = store.removal_paths(user);
            let stages = removal_stages(&paths)?;
            for path in paths.into_iter().chain(stages) {
                if present_file(&path)?
                    && !record.files.iter().any(|(recorded, _)| *recorded == path)
                {
                    return Err(repair());
                }
            }
        }
        for (path, expected) in &record.files {
            if !namespaces.iter().any(|store| {
                let targets = store.removal_paths(user);
                targets.contains(path)
                    || targets
                        .iter()
                        .any(|target| is_atomic_stage_of(target, path))
                    || (path.parent() == targets[1].parent()
                        && path.file_name().is_some_and(|name| {
                            crate::multi_camera::is_staging_file_of(&targets[1], name)
                        }))
            }) || file_digest(path)?.is_some_and(|actual| actual != *expected)
            {
                return Err(repair());
            }
        }
        for (path, _) in record.files {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(io(error)),
            }
            sync(&path)?;
        }
        fs::remove_file(&marker).map_err(io)?;
        durable_sync(&marker)
    }

    fn removal_paths(self, user: &str) -> [PathBuf; 6] {
        let secondary = self.secondary_path(user);
        [
            crate::multi_camera::commit::intent_path_for(&secondary),
            secondary,
            crate::replacement::record_path_in(self, user),
            self.primary_path(user),
            self.recovery_path(user),
            self.key_path(user),
        ]
    }

    fn confirm_removal(self, user: &str, uid: u32) -> Result<Vec<(PathBuf, String)>> {
        let paths = self.removal_paths(user);
        let mut files = paths
            .iter()
            .filter_map(|path| {
                file_digest(path)
                    .transpose()
                    .map(|digest| digest.map(|hash| (path.clone(), hash)))
            })
            .collect::<Result<Vec<_>>>()?;
        if present_file(&paths[2])? {
            // The journal may retain a different UID's previous sealed key.
            return Err(repair());
        }
        let stages = removal_stages(&paths)?;
        if files.is_empty() && stages.is_empty() {
            return Ok(files);
        }
        let Some(snapshot) = storage::snapshot_for_removal(self, user).map_err(|_| repair())?
        else {
            return Err(repair());
        };
        let sealed = if present_file(&paths[5])? {
            Some(crate::envelope::SealedEnvelope::load(&paths[5]).map_err(|_| repair())?)
        } else {
            None
        };
        let key_uid = sealed.as_ref().and_then(|key| key.uid);
        if snapshot.enrollment.user != user
            || (snapshot.enrollment.uid != Some(uid)
                && !(snapshot.key.is_some() && key_uid == Some(uid)))
            || key_uid.is_some_and(|key_uid| key_uid != uid)
            || (sealed.is_some() && key_uid.is_none() && snapshot.key.is_none())
        {
            return Err(repair());
        }
        if template_key::stored_recovery(self, user)
            .map_err(|_| repair())?
            .is_some_and(|envelope| envelope.uid != Some(uid))
        {
            return Err(repair());
        }
        if present_file(&paths[0])? {
            // Do not recover-forward or infer journal ownership during preflight.
            crate::multi_camera::commit::confirm_for_removal(
                &paths[0],
                user,
                &snapshot.bytes,
                snapshot.key.as_deref().map(Vec::as_slice),
            )
            .map_err(|_| repair())?;
        }
        if present_file(&paths[1])? {
            let secondary = crate::multi_camera::load_secondary_with_key(
                &paths[1],
                snapshot.key.as_deref().map(Vec::as_slice),
            )
            .map_err(|_| repair())?
            .ok_or_else(repair)?;
            if secondary.owner != user
                || secondary.primary_snapshot_sha256 != irlume_common::sha256_hex(&snapshot.bytes)
            {
                return Err(repair());
            }
        }
        // A staged byte-for-byte copy of a proved artifact is attributable.
        // A different staged file can be from another UID's interrupted write.
        for stage in stages {
            let Some(digest) = file_digest(&stage)? else {
                return Err(repair());
            };
            if !files.iter().any(|(path, hash)| {
                path.parent() == stage.parent()
                    && *hash == digest
                    && (is_atomic_stage_of(path, &stage)
                        || stage.file_name().is_some_and(|name| {
                            crate::multi_camera::is_staging_file_of(&paths[1], name)
                                && (path == &paths[0] || path == &paths[1])
                        }))
            }) {
                return Err(repair());
            }
            files.push((stage, digest));
        }
        Ok(files)
    }
}

fn removal_stages(paths: &[PathBuf; 6]) -> Result<Vec<PathBuf>> {
    let cam_dir = paths[1].parent().ok_or_else(repair)?;
    let mut stages = storage::camera_staging_files(&paths[1], cam_dir)?;
    for target in paths {
        let dir = target.parent().ok_or_else(repair)?;
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let stage = entry.map_err(io)?.path();
                    if is_atomic_stage_of(target, &stage) {
                        stages.push(stage);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io(error)),
        }
    }
    Ok(stages)
}

fn is_atomic_stage_of(target: &Path, stage: &Path) -> bool {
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
        previous: Option<OsString>,
        _no_tpm: template_key::test_support::TpmPresence,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = PathBuf::from(crate::test_tmp_dir(tag));
            fs::create_dir(&root).unwrap();
            let previous = std::env::var_os("IRLUME_STATE_DIR");
            std::env::set_var("IRLUME_STATE_DIR", &root);
            Self {
                root,
                previous,
                _no_tpm: template_key::test_support::TpmPresence::force(false),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(previous) = &self.previous {
                std::env::set_var("IRLUME_STATE_DIR", previous);
            } else {
                std::env::remove_var("IRLUME_STATE_DIR");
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
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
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
}
