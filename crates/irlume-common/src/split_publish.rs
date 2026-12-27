// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The single-commit split publication protocol (ADR-0032 §4.1.3-§4.1.5).
//!
//! `cameras.conf` is the single atomic commit point that names an
//! already-durable, immutable generation under `split-pairs/`. Writers hold
//! `lock_exclusive` on `cameras.conf`; readers take no lock and read each file
//! once, so a reader always sees one whole publication. Generation cleanup
//! runs only in the writer, at publication time, where the predecessor is
//! known from the `cameras.conf` read in step 1; the sweep at daemon start
//! removes writer temporaries and unreferenced generations numbered above the
//! referenced one, which cannot be the predecessor.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::{self, SplitConfObservation};
use crate::split_key::SplitPairKey;
use crate::split_schema::{self, AuthorizationRecord, GenerationObservation, SchemaError};

/// Directory (under the config root) holding immutable generations and
/// writer temporaries.
pub const GENERATION_DIR: &str = "split-pairs";

/// Hidden high-water marker persisted under [`GENERATION_DIR`] before the
/// daemon-start sweep or an empty publication deletes orphan or retired
/// generations, so a deleted generation number is never reused on a later
/// publication (ADR-0032 §4.1.3, §4.1.5).
const HIGH_WATER_FILE: &str = ".high-water";
const MAX_HIGH_WATER_BYTES: usize = 64;

/// One successful publication (ADR-0032 §4.1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The generation number committed to `cameras.conf`.
    pub generation: u64,
    /// `sha256:` plus 64 lowercase hex digits over the generation's bytes.
    pub digest: String,
}

/// Outcome of [`publish_split_reporting`]: either confirmed durable on disk,
/// or atomically visible in `cameras.conf` via `rename(2)` with an unconfirmed
/// parent-directory sync (in which case retention and high-water cleanup are
/// deferred until durability is confirmed).
#[derive(Debug)]
pub enum SplitPublishOutcome {
    /// Both the generation file and `cameras.conf` are durably published.
    Durable(Published),
    /// `cameras.conf` is atomically visible to readers, but syncing its parent
    /// directory failed; post-commit retention was deferred.
    VisibleNotDurable {
        /// The generation and digest now visible in `cameras.conf`.
        published: Published,
        /// The parent-directory sync error.
        sync_error: std::io::Error,
    },
}

/// Why a publication was refused.
#[derive(Debug)]
pub enum PublishError {
    /// An I/O step failed.
    Io(std::io::Error),
    /// `cameras.conf` could not be read.
    Unreadable,
    /// `cameras.conf` is malformed (including malformed split keys).
    MalformedConfig,
    /// The records violate the generation schema.
    Schema(SchemaError),
    /// Every `u64` generation number is spent; none may be reused.
    GenerationExhausted,
}

/// What one lock-free read established (ADR-0032 §4.1.2 states).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitReadState {
    /// No generation is referenced.
    Absent,
    /// A needed file could not be read.
    Unreadable,
    /// A referenced state is malformed or a selection does not resolve.
    Malformed,
    /// A valid reference names invalid or missing generation contents.
    MalformedGeneration {
        /// Referenced generation retained for root diagnostics.
        generation: u64,
    },
    /// The generation is valid, but its configured selection does not resolve.
    UnresolvedSelection {
        /// Referenced generation retained for root diagnostics.
        generation: u64,
        /// Number of verified records in that generation.
        record_count: usize,
    },
    /// The referenced generation's bytes do not match `split_digest`.
    DigestMismatch {
        /// Parsed reference whose bytes failed verification.
        generation: u64,
    },
    /// The publication is coherent; `selected` is the resolved selection.
    Valid {
        /// The referenced generation number.
        generation: u64,
        /// The ordered authorization records.
        records: Vec<AuthorizationRecord>,
        /// The resolved selected pair, if any.
        selected: Option<SplitPairKey>,
    },
}

/// Strict camera selection and split verification from one publication.
///
/// A missing generation permits one new configuration observation. In that
/// case both accessors describe the final observation, never an old ordinary
/// pin combined with a new split generation. This is not live camera proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraSelectionSnapshot {
    observation: config::CameraConfObservation,
    split: SplitReadState,
}

impl CameraSelectionSnapshot {
    /// The final strict mode, ordinary pin and split reference observation.
    #[must_use]
    pub fn observation(&self) -> &config::CameraConfObservation {
        &self.observation
    }

    /// Verification of the split reference in [`Self::observation`].
    #[must_use]
    pub fn split(&self) -> &SplitReadState {
        &self.split
    }
}

fn generation_dir() -> PathBuf {
    config::config_path(GENERATION_DIR)
}

/// Create the generation directory root-only (ADR-0032 §4.1.2: mode 0700).
/// The mode is set at creation; `create_dir_all` on an existing directory
/// leaves its mode alone, which is the deployed truth.
fn create_generation_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

fn generation_name(n: u64) -> String {
    format!("{n}.conf")
}

/// A canonical generation name is `<N>.conf` with `N` a decimal `u64` >= 1
/// without leading zeros. Anything else in the directory is not a generation.
fn parse_generation_name(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".conf")?;
    if stem.is_empty()
        || !stem.bytes().all(|b| b.is_ascii_digit())
        || (stem.len() > 1 && stem.starts_with('0'))
    {
        return None;
    }
    let n: u64 = stem.parse().ok()?;
    (n >= 1).then_some(n)
}

/// Writer temporaries from `write_0600_atomic`: `.{name}.tmp.{pid}.{seq}`
/// where `{name}` is a canonical generation name or [`HIGH_WATER_FILE`]. Only
/// that exact shape is swept, so a foreign file is never deleted (ADR-0032
/// §4.1.3).
fn is_writer_temp(name: &str) -> bool {
    let Some(stripped) = name.strip_prefix('.') else {
        return false;
    };
    let Some((target, tail)) = stripped.split_once(".tmp.") else {
        return false;
    };
    if parse_generation_name(target).is_none() && target != HIGH_WATER_FILE {
        return false;
    }
    tail.split_once('.').is_some_and(|(pid, seq)| {
        !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
            && !seq.is_empty()
            && seq.bytes().all(|b| b.is_ascii_digit())
    })
}

fn parse_high_water(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
        || (trimmed.len() > 1 && trimmed.starts_with('0'))
    {
        return None;
    }
    let n: u64 = trimmed.parse().ok()?;
    (n >= 1).then_some(n)
}

fn read_high_water_io(dir: &Path) -> std::io::Result<Option<u64>> {
    use std::io::Read as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = dir.join(HIGH_WATER_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.is_dir() {
        return Err(std::io::Error::new(
            ErrorKind::IsADirectory,
            "high-water marker is a directory",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "high-water marker is not a regular file",
        ));
    }
    let max_u64 = u64::try_from(MAX_HIGH_WATER_BYTES).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "split generation high-water mark exceeds 64 bytes",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_HIGH_WATER_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "split generation high-water mark exceeds 64 bytes",
        ));
    }
    let text =
        String::from_utf8(bytes).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
    parse_high_water(&text).map(Some).ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            "malformed split generation high-water mark",
        )
    })
}

fn read_high_water(dir: &Path) -> Result<Option<u64>, PublishError> {
    read_high_water_io(dir).map_err(|e| {
        if e.kind() == ErrorKind::InvalidData {
            PublishError::MalformedConfig
        } else {
            PublishError::Io(e)
        }
    })
}

fn digest_value(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `sha256:` plus the lowercase hex digest of `bytes`.
fn digest_key(bytes: &[u8]) -> String {
    format!("sha256:{}", digest_value(bytes))
}

fn split_keys_in(obs: &config::CameraConfObservation) -> Option<(u64, String, Option<String>)> {
    match &obs.split {
        SplitConfObservation::Reference {
            generation,
            digest,
            pair,
        } => Some((*generation, digest.clone(), pair.clone())),
        _ => None,
    }
}

fn list_generations(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if let Some(n) = parse_generation_name(name) {
                out.push((n, entry.path()));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Delete writer temporaries only. Generations are the retention's job.
fn sweep_temps(dir: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_writer_temp) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Delete writer temporaries and unreferenced generations numbered above the
/// referenced one. Before deleting any orphan generation, persist the highest
/// swept generation number to [`HIGH_WATER_FILE`] so a later publication never
/// reuses a swept generation number (ADR-0032 §4.1.3, §4.1.5). The referenced
/// generation and everything below it is left for publication-time retention
/// (the predecessor is only known there).
fn sweep_dir(dir: &Path, referenced: Option<u64>) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut temps = Vec::new();
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_writer_temp(&name) {
            temps.push(entry.path());
        } else if let Some(n) = parse_generation_name(&name) {
            if referenced.is_some_and(|r| n > r) {
                orphans.push((n, entry.path()));
            }
        }
    }
    for path in temps {
        let _ = std::fs::remove_file(path);
    }
    if let Some(max_orphan) = orphans.iter().map(|(n, _)| *n).max() {
        let existing = read_high_water_io(dir)?;
        let next_high_water = existing.map_or(max_orphan, |hw| hw.max(max_orphan));
        // Always rewrite and fsync .high-water before deleting orphans: if a
        // prior rename succeeded without a durable directory fsync, the value
        // on disk can already equal `next_high_water` while still lacking
        // durability.
        crate::write_0600_atomic(
            &dir.join(HIGH_WATER_FILE),
            format!("{next_high_water}\n").as_bytes(),
        )?;
        for (_, path) in orphans {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(())
}

/// Delete every generation file except `keep` (ADR-0032 §4.1.5). Failures are
/// harmless and retried at the next publication, and an incomplete directory
/// listing skips retention instead of deleting against partial state.
fn retain_only(dir: &Path, keep: &[u64]) {
    let Ok(generations) = list_generations(dir) else {
        return;
    };
    for (n, path) in generations {
        if !keep.contains(&n) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The daemon-start sweep: writer temporaries and unreferenced generations
/// above the reference, under a non-blocking writer lock.
///
/// Returns `Ok(())` without creating the config directory or lock sidecar when
/// the generation directory does not exist yet. Uses a non-blocking lock so
/// daemon startup never stalls model readiness if another privileged writer
/// holds `cameras.conf.lock`; when contended, returns `WouldBlock` and cleanup
/// retries at the next split publication (ADR-0032 §4.1.5).
///
/// # Errors
/// `ErrorKind::WouldBlock` when another writer currently holds the config lock,
/// or any error when the lock file cannot be opened, the high-water marker is
/// unreadable or cannot be persisted before deleting orphan generations, or the
/// generation directory path is not a real directory or its metadata cannot be
/// checked.
pub fn sweep_split_artifacts() -> std::io::Result<()> {
    let dir = generation_dir();
    match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "split generation directory is not a real directory",
            ));
        }
    }
    let Some(_guard) = config::try_lock_exclusive(config::CAMERAS_CONF)? else {
        return Err(std::io::Error::new(
            ErrorKind::WouldBlock,
            "cameras.conf lock is currently held by another writer",
        ));
    };
    let referenced = split_keys_in(&config::observe_camera_conf()).map(|(g, _, _)| g);
    sweep_dir(&dir, referenced)
}

/// Publish one coherent generation + selection state (ADR-0032 §4.1.3).
///
/// # Errors
/// [`PublishError`] when `cameras.conf` is unreadable or malformed, the
/// records violate the schema, or an I/O step fails (including an unconfirmed
/// parent-directory sync). Callers that need to distinguish a visible rename
/// with an unconfirmed directory sync from a pre-rename refusal should call
/// [`publish_split_reporting`].
pub fn publish_split(
    records: &[AuthorizationRecord],
    selected: Option<&SplitPairKey>,
) -> Result<Published, PublishError> {
    match publish_split_reporting(records, selected)? {
        SplitPublishOutcome::Durable(published) => Ok(published),
        SplitPublishOutcome::VisibleNotDurable { sync_error, .. } => {
            Err(PublishError::Io(sync_error))
        }
    }
}

/// Publish one coherent generation + selection state (ADR-0032 §4.1.3),
/// preserving the distinction between a confirmed durable publish and a
/// post-rename directory-sync failure.
///
/// When `cameras.conf` becomes atomically visible via `rename(2)` but syncing
/// its parent directory fails, post-commit retention and `.high-water` removal
/// are deferred until a subsequent durable publish confirms durability.
///
/// # Errors
/// [`PublishError`] when `cameras.conf` is unreadable or malformed, the
/// records violate the schema, or any step before `cameras.conf` becomes
/// visible fails.
pub fn publish_split_reporting(
    records: &[AuthorizationRecord],
    selected: Option<&SplitPairKey>,
) -> Result<SplitPublishOutcome, PublishError> {
    publish_split_with(records, selected, config::publish_kv_changes_reporting)
}

fn publish_split_with(
    records: &[AuthorizationRecord],
    selected: Option<&SplitPairKey>,
    publish_kv: impl FnOnce(&str, &[(&str, &str)], &[&str]) -> std::io::Result<crate::AtomicWrite>,
) -> Result<SplitPublishOutcome, PublishError> {
    let _guard = config::lock_exclusive(config::CAMERAS_CONF).map_err(PublishError::Io)?;
    let obs = config::observe_camera_conf();
    if matches!(
        obs.selection,
        config::CameraSelectionObservation::Unreadable { .. }
    ) {
        return Err(PublishError::Unreadable);
    }
    if matches!(
        obs.selection,
        config::CameraSelectionObservation::Malformed { .. }
    ) || obs.split == SplitConfObservation::Malformed
    {
        return Err(PublishError::MalformedConfig);
    }
    // The predecessor is what the cameras.conf read in this step referenced:
    // only here is it known (ADR-0032 §4.1.5).
    let predecessor = split_keys_in(&obs).map(|(generation, _, _)| generation);
    let dir = generation_dir();
    create_generation_dir(&dir).map_err(PublishError::Io)?;
    // A crashed writer's temporaries go now, under the lock (§4.1.5).
    // Generation files are NOT swept here: `N` must see every number on disk
    // so a crashed generation's number is never reused, and publication-time
    // retention below collects it.
    sweep_temps(&dir).map_err(PublishError::Io)?;

    // The selection must resolve inside the records being published
    // (ADR-0032 §4: selection never references a pair the generation does
    // not hold). Refuse before any file is touched.
    if let Some(key) = selected {
        if !records.iter().any(|r| record_matches(r, key)) {
            return Err(PublishError::Schema(SchemaError::InvalidField));
        }
    }
    let generations = list_generations(&dir).map_err(PublishError::Io)?;
    if records.is_empty() {
        // Removal of the last record drops the split keys entirely; the just
        // de-referenced generation counts as the predecessor and is kept.
        // Fail closed on a malformed or unreadable high-water marker, and
        // persist any dropped generation number before removing files so no
        // generation number can ever be reused (ADR-0032 §4.1.3, §4.1.5).
        let high_water = read_high_water(&dir)?;
        let keep: Vec<u64> = predecessor.into_iter().collect();
        let dropped_max = generations
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !keep.contains(n))
            .max();
        if let Some(dropped) = dropped_max {
            let next_hw = high_water.map_or(dropped, |hw| hw.max(dropped));
            // Always rewrite and fsync .high-water before unlinking dropped
            // generations so a previously visible-but-undurable marker cannot
            // bypass durability.
            crate::write_0600_atomic(
                &dir.join(HIGH_WATER_FILE),
                format!("{next_hw}\n").as_bytes(),
            )
            .map_err(PublishError::Io)?;
        }
        let outcome = publish_kv(
            config::CAMERAS_CONF,
            &[],
            &["split_generation", "split_digest", "split_pair"],
        )
        .map_err(PublishError::Io)?;
        let published = Published {
            generation: predecessor.unwrap_or_default(),
            digest: String::new(),
        };
        return match outcome {
            crate::AtomicWrite::Durable => {
                retain_only(&dir, &keep);
                Ok(SplitPublishOutcome::Durable(published))
            }
            crate::AtomicWrite::VisibleNotDurable(sync_error) => {
                Ok(SplitPublishOutcome::VisibleNotDurable {
                    published,
                    sync_error,
                })
            }
        };
    }

    let high_water = read_high_water(&dir)?;
    let highest = generations.iter().map(|(n, _)| *n).max();
    let n = highest
        .into_iter()
        .chain(predecessor)
        .chain(high_water)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(PublishError::GenerationExhausted)?;
    let text = split_schema::serialize_generation(records).map_err(PublishError::Schema)?;
    let bytes = text.as_bytes();
    crate::write_0600_atomic(&dir.join(generation_name(n)), bytes).map_err(PublishError::Io)?;
    let digest = digest_key(bytes);
    let n_text = n.to_string();
    let pair_text = match selected {
        Some(key) => Some(
            key.format_canonical()
                .map_err(|_| PublishError::Schema(SchemaError::InvalidField))?,
        ),
        None => None,
    };
    let mut set: Vec<(&str, &str)> = vec![("split_generation", &n_text), ("split_digest", &digest)];
    if let Some(text) = &pair_text {
        set.push(("split_pair", text));
    }
    let remove: &[&str] = if pair_text.is_none() {
        &["split_pair"]
    } else {
        &[]
    };
    let outcome = publish_kv(config::CAMERAS_CONF, &set, remove).map_err(PublishError::Io)?;
    let published = Published {
        generation: n,
        digest,
    };
    match outcome {
        crate::AtomicWrite::Durable => {
            let mut keep = vec![n];
            if let Some(p) = predecessor {
                if p != n {
                    keep.push(p);
                }
            }
            retain_only(&dir, &keep);
            if high_water.is_some_and(|hw| n > hw) {
                // Now that `n` (> high_water) is durably referenced in `cameras.conf`
                // and present on disk, the temporary high-water floor is superseded.
                let _ = std::fs::remove_file(dir.join(HIGH_WATER_FILE));
            }
            Ok(SplitPublishOutcome::Durable(published))
        }
        crate::AtomicWrite::VisibleNotDurable(sync_error) => {
            Ok(SplitPublishOutcome::VisibleNotDurable {
                published,
                sync_error,
            })
        }
    }
}

fn record_matches(record: &AuthorizationRecord, key: &SplitPairKey) -> bool {
    let side = |f: &split_schema::SideFields, k: &crate::split_key::SplitUnitKey| {
        f.identity == k.identity
            && f.controller == k.controller
            && f.domain == k.domain
            && f.ports == k.ports
    };
    side(&record.rgb, &key.rgb) && side(&record.ir, &key.ir)
}

/// Read the current publication without locks (ADR-0032 §4.1.3 reader).
#[must_use]
pub fn read_split() -> SplitReadState {
    read_camera_selection().split
}

/// Read ordinary selection and split authorization as one coherent snapshot.
///
/// Only a missing referenced generation permits one configuration re-read.
/// An unchanged missing reference refuses; a moved reference is read once
/// more. Invalid final selection cannot be repaired by a valid generation.
#[must_use]
pub fn read_camera_selection() -> CameraSelectionSnapshot {
    read_camera_selection_with(config::observe_camera_conf, |generation| {
        config::read_regular_file_bytes(
            &generation_dir().join(generation_name(generation)),
            split_schema::MAX_FILE_BYTES,
        )
    })
}

fn read_camera_selection_with(
    mut observe: impl FnMut() -> config::CameraConfObservation,
    mut read: impl FnMut(u64) -> std::io::Result<Vec<u8>>,
) -> CameraSelectionSnapshot {
    let mut observation = observe();
    let split = match read_observation(&observation, &mut read) {
        Ok(state) => state,
        Err(generation) => {
            let final_observation = observe();
            // A mode/pin-only change does not make the missing immutable file
            // appear. Retain the final config, but do not read that file twice.
            let unchanged =
                generation_reference(&observation) == generation_reference(&final_observation);
            observation = final_observation;
            if unchanged {
                if matches!(
                    observation.selection,
                    config::CameraSelectionObservation::Malformed { .. }
                ) && !matches!(
                    observation.split,
                    SplitConfObservation::MalformedSelection { .. }
                ) {
                    SplitReadState::Malformed
                } else {
                    SplitReadState::MalformedGeneration { generation }
                }
            } else {
                read_observation(&observation, &mut read)
                    .unwrap_or_else(|generation| SplitReadState::MalformedGeneration { generation })
            }
        }
    };
    CameraSelectionSnapshot { observation, split }
}

// Reader retry identity includes an invalid pair's independently validated
// reference. The writer helper above deliberately accepts only valid config.
fn generation_reference(obs: &config::CameraConfObservation) -> Option<(u64, &str)> {
    match &obs.split {
        SplitConfObservation::Reference {
            generation, digest, ..
        }
        | SplitConfObservation::MalformedSelection { generation, digest } => {
            Some((*generation, digest))
        }
        SplitConfObservation::None | SplitConfObservation::Malformed => None,
    }
}

fn read_observation(
    obs: &config::CameraConfObservation,
    read: &mut impl FnMut(u64) -> std::io::Result<Vec<u8>>,
) -> Result<SplitReadState, u64> {
    if matches!(
        obs.selection,
        config::CameraSelectionObservation::Unreadable { .. }
    ) {
        return Ok(SplitReadState::Unreadable);
    }
    // Malformed pair text retains generation diagnostics, but a malformed
    // ordinary selection must not become Valid merely because its split
    // reference and generation are well formed.
    if matches!(
        obs.selection,
        config::CameraSelectionObservation::Malformed { .. }
    ) && !matches!(obs.split, SplitConfObservation::MalformedSelection { .. })
    {
        return Ok(SplitReadState::Malformed);
    }
    match &obs.split {
        SplitConfObservation::None => Ok(SplitReadState::Absent),
        SplitConfObservation::Malformed => Ok(SplitReadState::Malformed),
        SplitConfObservation::MalformedSelection { generation, digest } => {
            Ok(match read_generation(*generation, digest, None, read) {
                Ok(SplitReadState::Valid { records, .. }) => SplitReadState::UnresolvedSelection {
                    generation: *generation,
                    record_count: records.len(),
                },
                Ok(other) => other,
                Err(generation) => SplitReadState::MalformedGeneration { generation },
            })
        }
        SplitConfObservation::Reference {
            generation,
            digest,
            pair,
        } => read_generation(*generation, digest, pair.as_deref(), read),
    }
}

fn read_generation(
    generation: u64,
    digest: &str,
    pair: Option<&str>,
    read: &mut impl FnMut(u64) -> std::io::Result<Vec<u8>>,
) -> Result<SplitReadState, u64> {
    Ok(match read(generation) {
        Ok(bytes) => {
            if digest.strip_prefix("sha256:") != Some(digest_value(&bytes).as_str()) {
                return Ok(SplitReadState::DigestMismatch { generation });
            }
            // The generation is text under the same rules as cameras.conf:
            // invalid UTF-8 is Malformed, never normalized into records.
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return Ok(SplitReadState::MalformedGeneration { generation });
            };
            match split_schema::parse_generation(text) {
                GenerationObservation::Malformed { .. } => {
                    SplitReadState::MalformedGeneration { generation }
                }
                GenerationObservation::Valid { records } => match pair {
                    None => SplitReadState::Valid {
                        generation,
                        records,
                        selected: None,
                    },
                    Some(text) => match SplitPairKey::parse_canonical(text) {
                        Ok(key) if records.iter().any(|r| record_matches(r, &key)) => {
                            SplitReadState::Valid {
                                generation,
                                records,
                                selected: Some(key),
                            }
                        }
                        _ => SplitReadState::UnresolvedSelection {
                            generation,
                            record_count: records.len(),
                        },
                    },
                },
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(generation),
        Err(_) => SplitReadState::Unreadable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split_schema::SideFields;
    use crate::testenv;

    fn side(identity: &str, path: &str, ports: &[u8]) -> SideFields {
        SideFields {
            identity: identity.into(),
            path: path.into(),
            controller: "0000:00:14.0".into(),
            domain: crate::split_key::SplitDomain::Usb2,
            ports: ports.to_vec(),
        }
    }

    fn record(rgb_id: &str, ir_id: &str) -> AuthorizationRecord {
        AuthorizationRecord {
            rgb: side(rgb_id, "/dev/video0", &[8]),
            ir: side(ir_id, "/dev/video1", &[5]),
        }
    }

    fn pair_key(rgb_id: &str, ir_id: &str) -> SplitPairKey {
        SplitPairKey {
            rgb: crate::split_key::SplitUnitKey {
                identity: rgb_id.into(),
                controller: "0000:00:14.0".into(),
                domain: crate::split_key::SplitDomain::Usb2,
                ports: vec![8],
            },
            ir: crate::split_key::SplitUnitKey {
                identity: ir_id.into(),
                controller: "0000:00:14.0".into(),
                domain: crate::split_key::SplitDomain::Usb2,
                ports: vec![5],
            },
        }
    }

    /// One isolated config dir per call, serialized by the crate env lock.
    struct Env {
        _g: std::sync::MutexGuard<'static, ()>,
        dir: PathBuf,
    }

    fn env() -> Env {
        let g = testenv::lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-split-publish-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        Env { _g: g, dir }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            std::env::remove_var("IRLUME_CONFIG_DIR");
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn generation_file(dir: &Path, n: u64, records: &[AuthorizationRecord]) -> String {
        let text = split_schema::serialize_generation(records).unwrap();
        std::fs::create_dir_all(dir.join(GENERATION_DIR)).unwrap();
        std::fs::write(dir.join(GENERATION_DIR).join(generation_name(n)), &text).unwrap();
        text
    }

    #[test]
    fn a_publication_lands_whole() {
        let env = env();
        let published = publish_split(&[record("a:1", "b:2")], Some(&pair_key("a:1", "b:2")))
            .expect("publication");
        assert_eq!(published.generation, 1);
        assert!(published.digest.starts_with("sha256:"));
        match read_split() {
            SplitReadState::Valid {
                generation,
                records,
                selected,
            } => {
                assert_eq!(generation, 1);
                assert_eq!(records.len(), 1);
                assert_eq!(selected, Some(pair_key("a:1", "b:2")));
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        assert_eq!(
            config::read_camera_pin().rgb.as_deref(),
            None,
            "the ordinary pin must be untouched"
        );
        drop(env);
    }

    #[test]
    fn n_is_never_reused_after_a_crash_between_write_and_publish() {
        let env = env();
        // Crashed writer: referenced 3, unreferenced orphan 4 on disk.
        let referenced = generation_file(&env.dir, 3, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 4, &[record("c:3", "d:4")]);
        let digest = digest_key(referenced.as_bytes());
        config::write_kvs(
            config::CAMERAS_CONF,
            &[("split_generation", "3"), ("split_digest", &digest)],
        )
        .unwrap();
        let published = publish_split(&[record("e:5", "f:6")], None).expect("publication");
        assert_eq!(published.generation, 5, "4 must not be reused");
        let names: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            names,
            vec![3, 5],
            "orphan 4 is collected, 3 is the predecessor"
        );
        drop(env);
    }

    #[test]
    fn a_crash_before_rename_leaves_a_temp_that_the_sweep_and_next_write_remove() {
        let env = env();
        std::fs::create_dir_all(env.dir.join(GENERATION_DIR)).unwrap();
        let temp = env.dir.join(GENERATION_DIR).join(".9.conf.tmp.1234.0");
        std::fs::write(&temp, b"partial").unwrap();
        sweep_split_artifacts().expect("sweep");
        assert!(!temp.exists(), "the sweep removes writer temporaries");
        std::fs::write(&temp, b"partial").unwrap();
        publish_split(&[record("a:1", "b:2")], None).expect("publication");
        assert!(!temp.exists(), "the next write removes writer temporaries");
        drop(env);
    }

    #[test]
    fn retention_keeps_the_referenced_and_the_predecessor_only() {
        let env = env();
        for _ in 0..3 {
            publish_split(&[record("a:1", "b:2")], None).expect("publication");
        }
        let names: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, vec![2, 3]);
        drop(env);
    }

    #[test]
    fn the_first_publication_has_no_predecessor() {
        let env = env();
        publish_split(&[record("a:1", "b:2")], None).expect("publication");
        assert_eq!(
            list_generations(&env.dir.join(GENERATION_DIR))
                .unwrap()
                .len(),
            1
        );
        drop(env);
    }

    #[test]
    fn removing_the_selected_pair_keeps_the_collection() {
        let env = env();
        publish_split(
            &[record("a:1", "b:2"), record("c:3", "d:4")],
            Some(&pair_key("a:1", "b:2")),
        )
        .expect("publication");
        let published = publish_split(&[record("c:3", "d:4")], None).expect("publication");
        match read_split() {
            SplitReadState::Valid {
                generation,
                records,
                selected,
            } => {
                assert_eq!(generation, published.generation);
                assert_eq!(records.len(), 1);
                assert_eq!(selected, None, "only the selection is dropped");
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        drop(env);
    }

    #[test]
    fn removing_the_last_record_drops_all_split_keys() {
        let env = env();
        publish_split(&[record("a:1", "b:2")], Some(&pair_key("a:1", "b:2"))).expect("publication");
        publish_split(&[], None).expect("removal");
        assert_eq!(read_split(), SplitReadState::Absent);
        drop(env);
    }

    #[test]
    fn a_reader_sees_whole_old_or_whole_new() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let env = env();
        publish_split(&[record("a:1", "b:2")], None).expect("first");
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match read_split() {
                        SplitReadState::Valid {
                            generation,
                            records,
                            ..
                        } => {
                            assert_eq!(records.len(), 1);
                            assert!(generation >= 1);
                        }
                        other => panic!("reader saw a mix: {other:?}"),
                    }
                }
            })
        };
        for i in 0..20 {
            publish_split(&[record("a:1", &format!("b:{i}"))], None).expect("publish");
        }
        stop.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        drop(env);
    }

    #[test]
    fn digest_mismatch_refuses() {
        let env = env();
        let published = publish_split(&[record("a:1", "b:2")], None).expect("publication");
        let path = env
            .dir
            .join(GENERATION_DIR)
            .join(generation_name(published.generation));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(b'\n');
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            read_split(),
            SplitReadState::DigestMismatch {
                generation: published.generation
            }
        );
        drop(env);
    }

    #[test]
    fn a_missing_generation_refuses_after_one_retry() {
        let env = env();
        let published = publish_split(&[record("a:1", "b:2")], None).expect("publication");
        std::fs::remove_file(
            env.dir
                .join(GENERATION_DIR)
                .join(generation_name(published.generation)),
        )
        .unwrap();
        assert_eq!(
            read_split(),
            SplitReadState::MalformedGeneration {
                generation: published.generation
            }
        );
        drop(env);
    }

    #[test]
    fn a_retry_refuses_a_moved_generation_with_malformed_ordinary_selection() {
        let env = env();
        let records = [record("c:3", "d:4")];
        let text = generation_file(&env.dir, 2, &records);
        std::fs::write(
            config::config_path(config::CAMERAS_CONF),
            format!(
                "mode=pinned\nsplit_generation=2\nsplit_digest={}\n",
                digest_key(text.as_bytes())
            ),
        )
        .unwrap();
        // The original reader observed generation 1 before publication moved.
        // Its missing file forces the actual retry against the new config.
        let initial = config::parse_camera_conf(&format!(
            "split_generation=1\nsplit_digest={}\n",
            digest_key(b"old generation")
        ));
        let mut first = Some(initial);
        let snapshot = read_camera_selection_with(
            || first.take().unwrap_or_else(config::observe_camera_conf),
            |generation| std::fs::read(generation_dir().join(generation_name(generation))),
        );
        assert_eq!(
            snapshot.split(),
            &SplitReadState::Malformed,
            "a valid generation cannot repair a malformed final selection"
        );
        assert!(matches!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Malformed {
                problem: config::CameraConfProblem::PinnedWithoutPair,
                ..
            }
        ));
    }

    fn reference_observation(generation: u64, ordinary: &str) -> config::CameraConfObservation {
        config::parse_camera_conf(&format!(
            "{ordinary}\nsplit_generation={generation}\nsplit_digest={}\n",
            digest_key(b"removed generation")
        ))
    }

    #[test]
    fn snapshot_retry_retains_final_ordinary_pin_and_selected_split() {
        let env = env();
        let text = generation_file(&env.dir, 2, &[record("c:3", "d:4")]);
        config::write_camera_pin("/dev/new-rgb", "/dev/new-ir", "new-rgb", "new-ir").unwrap();
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("mode", "pinned"),
                ("split_generation", "2"),
                ("split_digest", &digest_key(text.as_bytes())),
                (
                    "split_pair",
                    &pair_key("c:3", "d:4").format_canonical().unwrap(),
                ),
            ],
        )
        .unwrap();
        let mut first = Some(reference_observation(
            1,
            "rgb=/dev/old-rgb\nir=/dev/old-ir\nmode=pinned",
        ));
        let mut observations = 0;
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || {
                observations += 1;
                first.take().unwrap_or_else(config::observe_camera_conf)
            },
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(observations, 2);
        assert_eq!(reads, vec![1, 2]);
        assert_eq!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Pinned {
                pair: config::PinnedPair {
                    rgb: "/dev/new-rgb".into(),
                    ir: "/dev/new-ir".into(),
                    rgb_id: Some("new-rgb".into()),
                    ir_id: Some("new-ir".into()),
                },
                explicit: true,
            }
        );
        match snapshot.split() {
            SplitReadState::Valid {
                generation,
                records,
                selected,
            } => {
                assert_eq!(*generation, 2);
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].rgb.identity, "c:3");
                assert_eq!(records[0].ir.identity, "d:4");
                assert_eq!(selected.as_ref(), Some(&pair_key("c:3", "d:4")));
            }
            other => panic!("expected coherent generation 2, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_retry_retains_automatic_mode_instead_of_old_pin() {
        let env = env();
        let text = generation_file(&env.dir, 2, &[record("c:3", "d:4")]);
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("mode", "automatic"),
                ("rgb", "/dev/retained-rgb"),
                ("ir", "/dev/retained-ir"),
                ("split_generation", "2"),
                ("split_digest", &digest_key(text.as_bytes())),
            ],
        )
        .unwrap();
        let mut first = Some(reference_observation(
            1,
            "rgb=/dev/old-rgb\nir=/dev/old-ir\nmode=pinned",
        ));
        let snapshot = read_camera_selection_with(
            || first.take().unwrap_or_else(config::observe_camera_conf),
            |generation| std::fs::read(generation_dir().join(generation_name(generation))),
        );
        assert_eq!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Automatic {
                retained: Some(config::PinnedPair {
                    rgb: "/dev/retained-rgb".into(),
                    ir: "/dev/retained-ir".into(),
                    rgb_id: None,
                    ir_id: None,
                }),
            }
        );
        assert!(matches!(
            snapshot.split(),
            SplitReadState::Valid {
                generation: 2,
                selected: None,
                ..
            }
        ));
    }

    #[test]
    fn snapshot_retry_is_bounded_when_second_generation_is_also_missing() {
        let _env = env();
        let mut observations = 0;
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || {
                observations += 1;
                reference_observation(observations, "mode=automatic")
            },
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(observations, 2, "there is no third publication observation");
        assert_eq!(reads, vec![1, 2]);
        assert_eq!(
            snapshot.split(),
            &SplitReadState::MalformedGeneration { generation: 2 }
        );
        assert!(matches!(
            snapshot.observation().split,
            SplitConfObservation::Reference { generation: 2, .. }
        ));
    }

    #[test]
    fn snapshot_missing_unchanged_generation_does_not_read_twice() {
        let _env = env();
        let mut observations = 0;
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || {
                observations += 1;
                reference_observation(
                    1,
                    if observations == 1 {
                        "mode=automatic"
                    } else {
                        "rgb=/dev/new-rgb\nir=/dev/new-ir\nmode=pinned"
                    },
                )
            },
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(observations, 2);
        assert_eq!(reads, vec![1]);
        assert_eq!(
            snapshot.split(),
            &SplitReadState::MalformedGeneration { generation: 1 }
        );
        assert!(matches!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Pinned { explicit: true, .. }
        ));
    }

    #[test]
    fn snapshot_unchanged_missing_reference_with_malformed_pair_is_not_read_twice() {
        let _env = env();
        let digest = digest_key(b"removed generation");
        std::fs::write(
            config::config_path(config::CAMERAS_CONF),
            format!("split_generation=1\nsplit_digest={digest}\nsplit_pair=invalid\n"),
        )
        .unwrap();
        let mut first = Some(reference_observation(1, "mode=automatic"));
        let mut observations = 0;
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || {
                observations += 1;
                first.take().unwrap_or_else(config::observe_camera_conf)
            },
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(observations, 2);
        assert_eq!(
            reads,
            vec![1],
            "an unchanged missing reference is read once"
        );
        assert_eq!(
            snapshot.split(),
            &SplitReadState::MalformedGeneration { generation: 1 }
        );
        assert_eq!(
            snapshot.observation().split,
            SplitConfObservation::MalformedSelection {
                generation: 1,
                digest
            }
        );
        assert!(matches!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Malformed { .. }
        ));
    }

    #[test]
    fn snapshot_retry_retains_unreadable_final_config() {
        let _env = env();
        std::fs::create_dir(config::config_path(config::CAMERAS_CONF)).unwrap();
        let mut first = Some(reference_observation(1, "mode=automatic"));
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || first.take().unwrap_or_else(config::observe_camera_conf),
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(reads, vec![1]);
        assert_eq!(snapshot.split(), &SplitReadState::Unreadable);
        assert!(matches!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Unreadable { .. }
        ));
    }

    #[test]
    fn snapshot_retry_to_fresh_clears_both_choices() {
        let _env = env();
        let mut first = Some(reference_observation(1, "rgb=/dev/old-rgb\nir=/dev/old-ir"));
        let mut reads = Vec::new();
        let snapshot = read_camera_selection_with(
            || first.take().unwrap_or_else(config::observe_camera_conf),
            |generation| {
                reads.push(generation);
                std::fs::read(generation_dir().join(generation_name(generation)))
            },
        );
        assert_eq!(reads, vec![1]);
        assert_eq!(snapshot.split(), &SplitReadState::Absent);
        assert_eq!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Fresh
        );
        assert_eq!(snapshot.observation().split, SplitConfObservation::None);
    }

    #[test]
    fn snapshot_preserves_ordinary_absent_and_unselected_authorization_controls() {
        let _env = env();
        config::write_camera_pin("/dev/ordinary-rgb", "/dev/ordinary-ir", "rid", "iid").unwrap();
        let ordinary = read_camera_selection();
        assert_eq!(ordinary.split(), &SplitReadState::Absent);
        publish_split(&[record("c:3", "d:4")], None).unwrap();
        let authorized = read_camera_selection();
        assert_eq!(
            authorized.observation().selection,
            ordinary.observation().selection
        );
        assert!(matches!(
            authorized.split(),
            SplitReadState::Valid { selected: None, .. }
        ));
    }

    #[test]
    fn malformed_ordinary_selection_without_split_keys_refuses() {
        let _env = env();
        std::fs::write(config::config_path(config::CAMERAS_CONF), "mode=pinned\n").unwrap();
        let snapshot = read_camera_selection();
        assert_eq!(snapshot.split(), &SplitReadState::Malformed);
        assert!(matches!(
            snapshot.observation().selection,
            config::CameraSelectionObservation::Malformed { .. }
        ));
    }

    #[test]
    fn a_reader_retries_when_the_reference_moved() {
        let env = env();
        let published = publish_split(&[record("a:1", "b:2")], None).expect("publication");
        // Another writer publishes generation 2 and our 1 is gone before we
        // read it: the reader must pick up the new reference exactly once.
        generation_file(&env.dir, 2, &[record("c:3", "d:4")]);
        let text = split_schema::serialize_generation(&[record("c:3", "d:4")]).unwrap();
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "2"),
                ("split_digest", &digest_key(text.as_bytes())),
            ],
        )
        .unwrap();
        std::fs::remove_file(
            env.dir
                .join(GENERATION_DIR)
                .join(generation_name(published.generation)),
        )
        .unwrap();
        match read_split() {
            SplitReadState::Valid {
                generation,
                records,
                ..
            } => {
                assert_eq!(generation, 2);
                assert_eq!(records[0].rgb.identity, "c:3");
            }
            other => panic!("expected Valid after retry, got {other:?}"),
        }
        drop(env);
    }

    #[test]
    fn a_malformed_generation_refuses() {
        let env = env();
        std::fs::create_dir_all(env.dir.join(GENERATION_DIR)).unwrap();
        let body = "version=2\n";
        std::fs::write(env.dir.join(GENERATION_DIR).join(generation_name(1)), body).unwrap();
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "1"),
                ("split_digest", &digest_key(body.as_bytes())),
            ],
        )
        .unwrap();
        assert_eq!(
            read_split(),
            SplitReadState::MalformedGeneration { generation: 1 }
        );
        drop(env);
    }

    #[test]
    fn the_writer_refuses_an_unresolved_selection() {
        let env = env();
        assert!(matches!(
            publish_split(&[record("a:1", "b:2")], Some(&pair_key("x:9", "y:8"))),
            Err(PublishError::Schema(_))
        ));
        assert_eq!(
            read_split(),
            SplitReadState::Absent,
            "nothing was published"
        );
        drop(env);
    }

    #[test]
    fn an_unresolved_pair_refuses_with_no_fallback() {
        let env = env();
        // A hand-built state that names a pair the generation does not hold:
        // the reader must refuse, never fall back to the ordinary pin.
        let text = generation_file(&env.dir, 1, &[record("a:1", "b:2")]);
        config::publish_kv_changes(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "1"),
                ("split_digest", &digest_key(text.as_bytes())),
                (
                    "split_pair",
                    &pair_key("x:9", "y:8").format_canonical().unwrap(),
                ),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(
            read_split(),
            SplitReadState::UnresolvedSelection {
                generation: 1,
                record_count: 1
            }
        );
        drop(env);
    }

    #[test]
    fn a_referenced_generation_without_a_pair_is_valid_and_selects_nothing() {
        let env = env();
        publish_split(&[record("a:1", "b:2")], None).expect("publication");
        match read_split() {
            SplitReadState::Valid { selected, .. } => assert_eq!(selected, None),
            other => panic!("expected Valid, got {other:?}"),
        }
        drop(env);
    }

    #[test]
    fn absent_leaves_ordinary_pin_behavior() {
        let env = env();
        config::write_camera_pin("/dev/video0", "/dev/video2", "rid", "iid").unwrap();
        assert_eq!(read_split(), SplitReadState::Absent);
        assert_eq!(
            config::read_camera_pin().rgb.as_deref(),
            Some("/dev/video0"),
            "the ordinary pin keeps its meaning"
        );
        drop(env);
    }

    #[test]
    fn a_published_store_does_not_change_ordinary_selection() {
        let env = env();
        config::write_camera_pin("/dev/video0", "/dev/video2", "rid", "iid").unwrap();
        publish_split(&[record("a:1", "b:2")], Some(&pair_key("a:1", "b:2"))).expect("publication");
        let obs = config::observe_camera_conf();
        assert!(
            matches!(
                obs.selection,
                config::CameraSelectionObservation::Pinned { .. }
            ),
            "ordinary selection must be untouched by a split publication"
        );
        assert_eq!(
            config::read_camera_pin().rgb.as_deref(),
            Some("/dev/video0")
        );
        match read_split() {
            SplitReadState::Valid {
                selected: Some(_), ..
            } => {}
            other => panic!("expected Valid with a selection, got {other:?}"),
        }
        // No caller in this slice hands split candidates to enrollment or
        // authentication: the store is inert for the engine (ADR-0032 §7).
        drop(env);
    }

    #[test]
    fn a_foreign_file_is_never_swept() {
        let env = env();
        std::fs::create_dir_all(env.dir.join(GENERATION_DIR)).unwrap();
        let foreign = env.dir.join(GENERATION_DIR).join(".notes.tmp.1.0");
        let real_temp = env.dir.join(GENERATION_DIR).join(".9.conf.tmp.1.0");
        std::fs::write(&foreign, b"foreign").unwrap();
        std::fs::write(&real_temp, b"temp").unwrap();
        sweep_split_artifacts().expect("sweep");
        assert!(foreign.exists(), "a foreign file must never be deleted");
        assert!(!real_temp.exists(), "a real writer temporary is swept");
        drop(env);
    }

    #[test]
    fn invalid_utf8_in_a_generation_is_malformed() {
        let env = env();
        std::fs::create_dir_all(env.dir.join(GENERATION_DIR)).unwrap();
        let body: &[u8] = b"\xff\xfeversion=1\n";
        std::fs::write(env.dir.join(GENERATION_DIR).join(generation_name(1)), body).unwrap();
        config::publish_kv_changes(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "1"),
                ("split_digest", &digest_key(body)),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(
            read_split(),
            SplitReadState::MalformedGeneration { generation: 1 }
        );
        drop(env);
    }

    #[test]
    fn removal_drops_the_key_lines_entirely() {
        let env = env();
        publish_split(&[record("a:1", "b:2")], Some(&pair_key("a:1", "b:2"))).expect("publication");
        publish_split(&[], None).expect("removal");
        let text = std::fs::read_to_string(config::config_path(config::CAMERAS_CONF)).unwrap();
        assert!(
            !text.contains("split_"),
            "removal must drop the key lines, got {text:?}"
        );
        drop(env);
    }

    #[test]
    fn the_writer_refuses_a_malformed_config() {
        let env = env();
        std::fs::write(
            config::config_path(config::CAMERAS_CONF),
            "rgb=/dev/a\nrgb=/dev/b\n",
        )
        .unwrap();
        let published = publish_split(&[record("a:1", "b:2")], None);
        assert!(matches!(published, Err(PublishError::MalformedConfig)));
        drop(env);
    }

    #[test]
    fn a_schema_error_propagates_without_publishing() {
        let env = env();
        let mut bad = record("a:1", "b:2");
        bad.rgb.ports = (1..=7).collect();
        assert!(matches!(
            publish_split(&[bad], None),
            Err(PublishError::Schema(_))
        ));
        assert_eq!(read_split(), SplitReadState::Absent);
        drop(env);
    }

    #[test]
    fn the_generation_directory_is_created_root_only() {
        let env = env();
        publish_split(&[record("a:1", "b:2")], None).expect("publication");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(env.dir.join(GENERATION_DIR))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "generation dir must be 0700, got {mode:o}");
        }
        drop(env);
    }

    #[test]
    fn crash_after_publish_leaves_extra_generations_that_the_next_write_collects() {
        let env = env();
        // A writer that crashed after step 4 but before retention: the
        // reference landed and older generations linger (ADR-0032 §4.1.3
        // crash table).
        generation_file(&env.dir, 1, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 2, &[record("c:3", "d:4")]);
        let text = generation_file(&env.dir, 3, &[record("e:5", "f:6")]);
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "3"),
                ("split_digest", &digest_key(text.as_bytes())),
            ],
        )
        .unwrap();
        let published = publish_split(&[record("g:7", "h:8")], None).expect("publication");
        assert_eq!(published.generation, 4);
        let names: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, vec![3, 4], "1 and 2 are collected later, i.e. now");
        drop(env);
    }

    #[test]
    fn the_start_sweep_deletes_only_temps_and_orphans_above_the_reference() {
        let env = env();
        let referenced = generation_file(&env.dir, 3, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 1, &[record("old:1", "old:2")]);
        generation_file(&env.dir, 5, &[record("x:1", "y:2")]);
        std::fs::write(env.dir.join(GENERATION_DIR).join(".8.conf.tmp.1.0"), b"t").unwrap();
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "3"),
                ("split_digest", &digest_key(referenced.as_bytes())),
            ],
        )
        .unwrap();
        sweep_split_artifacts().expect("sweep");
        let names: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            names,
            vec![1, 3],
            "5 is an orphan above the reference, 1 may be the predecessor"
        );
        drop(env);
    }

    #[test]
    fn oversized_or_non_regular_generation_file_is_unreadable_without_blocking() {
        let env = env();
        let published = publish_split(&[record("a:1", "b:2")], None).expect("publication");
        let gen_path = env
            .dir
            .join(GENERATION_DIR)
            .join(generation_name(published.generation));

        // Oversized generation file (> MAX_FILE_BYTES) is rejected as Unreadable
        // before hashing or allocating unbounded memory.
        let oversized = vec![b'#'; split_schema::MAX_FILE_BYTES + 1];
        std::fs::write(&gen_path, &oversized).unwrap();
        assert_eq!(read_split(), SplitReadState::Unreadable);

        // A FIFO at the generation path must fail immediately as Unreadable
        // without blocking on a missing writer.
        std::fs::remove_file(&gen_path).unwrap();
        let c_fifo = std::ffi::CString::new(gen_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in the private test dir.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_split());
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("read_split must not block on a FIFO generation file");
        assert_eq!(got, SplitReadState::Unreadable);

        drop(env);
    }

    #[test]
    fn crash_then_start_sweep_then_publish_never_reuses_swept_generation() {
        let env = env();
        // Simulated crash after writing generations 4 and 5 while cameras.conf
        // still references generation 3.
        let referenced = generation_file(&env.dir, 3, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 1, &[record("old:1", "old:2")]);
        generation_file(&env.dir, 4, &[record("c:3", "d:4")]);
        generation_file(&env.dir, 5, &[record("e:5", "f:6")]);
        std::fs::write(env.dir.join(GENERATION_DIR).join(".6.conf.tmp.1.0"), b"t").unwrap();
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "3"),
                ("split_digest", &digest_key(referenced.as_bytes())),
            ],
        )
        .unwrap();

        sweep_split_artifacts().expect("start sweep");
        let after_sweep: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            after_sweep,
            vec![1, 3],
            "sweep must remove orphan generations above the reference"
        );
        assert!(
            env.dir.join(GENERATION_DIR).join(HIGH_WATER_FILE).exists(),
            "sweep must persist high-water floor before deleting orphans"
        );

        let published = publish_split(&[record("g:7", "h:8")], None).expect("republish");
        assert_eq!(
            published.generation, 6,
            "swept generations 4 and 5 must never be reused"
        );
        let after_publish: Vec<u64> = list_generations(&env.dir.join(GENERATION_DIR))
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(after_publish, vec![3, 6]);
        assert!(
            !env.dir.join(GENERATION_DIR).join(HIGH_WATER_FILE).exists(),
            "superseded high-water file is cleaned once generation 6 is committed"
        );
        drop(env);
    }

    #[test]
    fn crash_sweep_removal_then_publish_still_never_reuses_swept_generation() {
        let env = env();
        let referenced = generation_file(&env.dir, 3, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 5, &[record("e:5", "f:6")]);
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "3"),
                ("split_digest", &digest_key(referenced.as_bytes())),
            ],
        )
        .unwrap();

        sweep_split_artifacts().expect("start sweep");
        // Removing all split records drops the reference and retains only
        // predecessor 3, so the high-water floor of 5 must remain intact.
        publish_split(&[], None).expect("remove last record");
        assert!(
            env.dir.join(GENERATION_DIR).join(HIGH_WATER_FILE).exists(),
            "high-water marker must survive removal of all split records"
        );
        let published = publish_split(&[record("g:7", "h:8")], None).expect("republish");
        assert_eq!(
            published.generation, 6,
            "swept generation 5 must still never be reused after removal"
        );
        drop(env);
    }

    #[test]
    fn sweep_split_artifacts_is_noop_when_generation_dir_is_absent() {
        let env = env();
        let lock = config::config_path("cameras.conf.lock");
        sweep_split_artifacts().expect("sweep with no split-pairs dir");
        assert!(
            !lock.exists(),
            "sweep must not create cameras.conf.lock when split-pairs does not exist"
        );
        drop(env);
    }

    #[test]
    fn empty_publish_after_crash_preserves_orphan_high_water_without_prior_sweep() {
        let env = env();
        let referenced = generation_file(&env.dir, 3, &[record("a:1", "b:2")]);
        generation_file(&env.dir, 4, &[record("c:3", "d:4")]);
        config::write_kvs(
            config::CAMERAS_CONF,
            &[
                ("split_generation", "3"),
                ("split_digest", &digest_key(referenced.as_bytes())),
            ],
        )
        .unwrap();

        // Removing all split records without a prior daemon-start sweep drops
        // orphan 4.conf, so its number must be persisted in .high-water first.
        publish_split(&[], None).expect("empty publish");
        let dir = env.dir.join(GENERATION_DIR);
        let remaining: Vec<u64> = list_generations(&dir)
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(remaining, vec![3], "predecessor 3 stays, orphan 4 dropped");
        assert_eq!(
            std::fs::read_to_string(dir.join(HIGH_WATER_FILE)).unwrap(),
            "4\n"
        );

        let published = publish_split(&[record("e:5", "f:6")], None).expect("republish");
        assert_eq!(
            published.generation, 5,
            "dropped orphan generation 4 must never be reused"
        );
        drop(env);
    }

    #[test]
    fn consecutive_empty_publishes_never_reuse_removed_predecessor() {
        let env = env();
        let first = publish_split(&[record("a:1", "b:2")], None).expect("first publish");
        assert_eq!(first.generation, 1);

        // First empty publish clears cameras.conf and retains predecessor 1.conf.
        publish_split(&[], None).expect("first empty publish");
        let dir = env.dir.join(GENERATION_DIR);
        assert!(dir.join("1.conf").exists());

        // Second empty publish has no predecessor in cameras.conf, so it drops
        // 1.conf after recording 1 in .high-water.
        publish_split(&[], None).expect("second empty publish");
        assert!(list_generations(&dir).unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(dir.join(HIGH_WATER_FILE)).unwrap(),
            "1\n"
        );

        let next = publish_split(&[record("c:3", "d:4")], None).expect("republish");
        assert!(
            next.generation > first.generation,
            "generation {} must stay strictly above removed predecessor {}",
            next.generation,
            first.generation
        );
        assert_eq!(next.generation, 2);
        drop(env);
    }

    #[test]
    fn empty_publish_fails_closed_on_malformed_high_water() {
        let env = env();
        let first = publish_split(&[record("a:1", "b:2")], None).expect("first publish");
        assert_eq!(first.generation, 1);

        let hw = env.dir.join(GENERATION_DIR).join(HIGH_WATER_FILE);
        std::fs::write(&hw, b"not-a-number\n").unwrap();

        let err = publish_split(&[], None).expect_err("malformed .high-water must fail closed");
        assert!(
            matches!(err, PublishError::MalformedConfig),
            "expected MalformedConfig, got {err:?}"
        );
        // cameras.conf must remain untouched on refusal.
        assert!(matches!(
            read_split(),
            SplitReadState::Valid { generation: 1, .. }
        ));
        drop(env);
    }

    #[cfg(unix)]
    #[test]
    fn high_water_symlinks_and_oversized_files_fail_closed() {
        use std::os::unix::fs::symlink;

        let env = env();
        let dir = env.dir.join(GENERATION_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let hw = dir.join(HIGH_WATER_FILE);

        // Live symlink to a regular file containing a valid number must fail closed.
        let target = env.dir.join("decoy-hw");
        std::fs::write(&target, b"9\n").unwrap();
        symlink(&target, &hw).unwrap();
        let live_err = read_high_water_io(&dir).expect_err("live symlink at .high-water must fail");
        assert_ne!(live_err.kind(), ErrorKind::NotFound);
        assert!(matches!(publish_split(&[], None), Err(PublishError::Io(_))));
        std::fs::remove_file(&hw).unwrap();

        // Dangling symlink at .high-water must also fail closed (O_NOFOLLOW -> ELOOP).
        symlink(env.dir.join("does-not-exist"), &hw).unwrap();
        let dangling_err =
            read_high_water_io(&dir).expect_err("dangling symlink at .high-water must fail");
        assert_ne!(dangling_err.kind(), ErrorKind::NotFound);
        assert!(matches!(
            publish_split(&[record("a:1", "b:2")], None),
            Err(PublishError::Io(_))
        ));
        std::fs::remove_file(&hw).unwrap();

        // Oversized (> 64 bytes) and invalid UTF-8 files fail with InvalidData.
        std::fs::write(&hw, "1".repeat(65)).unwrap();
        let oversize_err = read_high_water_io(&dir).expect_err("oversized .high-water must fail");
        assert_eq!(oversize_err.kind(), ErrorKind::InvalidData);
        std::fs::write(&hw, b"\xff\xfe\n").unwrap();
        let utf8_err = read_high_water_io(&dir).expect_err("non-UTF-8 .high-water must fail");
        assert_eq!(utf8_err.kind(), ErrorKind::InvalidData);

        drop(env);
    }

    #[cfg(unix)]
    #[test]
    fn sweep_split_artifacts_refuses_symlink_generation_directory() {
        use std::os::unix::fs::symlink;

        let env = env();
        let real_target = env.dir.join("elsewhere");
        std::fs::create_dir_all(&real_target).unwrap();
        let decoy_temp = real_target.join(".9.conf.tmp.1.0");
        std::fs::write(&decoy_temp, b"do-not-delete").unwrap();

        let split_link = env.dir.join(GENERATION_DIR);
        symlink(&real_target, &split_link).unwrap();

        let err = sweep_split_artifacts().expect_err("symlink at split-pairs must be refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            decoy_temp.exists(),
            "sweep must never follow a symlinked split-pairs directory"
        );
        drop(env);
    }

    #[test]
    fn sweep_split_artifacts_returns_would_block_when_lock_is_held() {
        let env = env();
        let dir = env.dir.join(GENERATION_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let temp = dir.join(".9.conf.tmp.1.0");
        std::fs::write(&temp, b"in-flight").unwrap();

        let _lock = config::lock_exclusive(config::CAMERAS_CONF).expect("hold config lock");
        let err = sweep_split_artifacts().expect_err("contended sweep must return WouldBlock");
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        assert!(
            temp.exists(),
            "contended startup sweep must leave files untouched for the active writer"
        );
        drop(_lock);

        sweep_split_artifacts().expect("uncontended sweep succeeds");
        assert!(!temp.exists(), "temp file swept once lock is released");
        drop(env);
    }

    #[test]
    fn list_generations_propagates_read_dir_errors_instead_of_returning_empty() {
        let env = env();
        let file_not_dir = env.dir.join("not-a-dir");
        std::fs::write(&file_not_dir, b"blocking").unwrap();
        let err = list_generations(&file_not_dir)
            .expect_err("non-directory must fail instead of returning empty");
        assert_ne!(err.kind(), ErrorKind::NotFound);
        drop(env);
    }

    #[test]
    fn visible_not_durable_split_publish_reports_visibility_and_defers_retention() {
        let env = env();
        let dir = env.dir.join(GENERATION_DIR);
        let first = publish_split(&[record("a:1", "b:2")], None).expect("gen 1");
        let second = publish_split(&[record("a:1", "b:3")], None).expect("gen 2");
        assert_eq!(first.generation, 1);
        assert_eq!(second.generation, 2);
        // Plant an explicit .high-water floor to confirm VisibleNotDurable
        // keeps it until a durable commit succeeds.
        std::fs::write(dir.join(HIGH_WATER_FILE), b"2\n").unwrap();

        let outcome = publish_split_with(&[record("a:1", "b:4")], None, |file, set, remove| {
            // Perform the actual atomic rename, then report sync failure.
            config::publish_kv_changes(file, set, remove)?;
            Ok(crate::AtomicWrite::VisibleNotDurable(
                std::io::Error::other("simulated parent fsync error"),
            ))
        })
        .expect("VisibleNotDurable must not be reported as a refusal");

        match outcome {
            SplitPublishOutcome::VisibleNotDurable {
                published,
                sync_error,
            } => {
                assert_eq!(published.generation, 3);
                assert!(sync_error
                    .to_string()
                    .contains("simulated parent fsync error"));
            }
            SplitPublishOutcome::Durable(_) => panic!("expected VisibleNotDurable"),
        }
        // Readers observe generation 3 already, while gen 1 and .high-water
        // stay on disk because retention was deferred.
        assert!(matches!(
            read_split(),
            SplitReadState::Valid { generation: 3, .. }
        ));
        assert!(dir.join(generation_name(1)).exists());
        assert!(dir.join(HIGH_WATER_FILE).exists());
        drop(env);
    }
}
