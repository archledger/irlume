// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Login transactions: a record of what a `login apply` changed, so it can be
//! verified afterwards and put back.
//!
//! # Why a record rather than the backups
//!
//! `pamwire` already keeps a `.pre-irlume` backup per file, and its disable path
//! restores it only when the live file still equals that backup plus irlume's
//! lines, stripping in place otherwise so an admin's later edit is not reverted.
//! That mechanism stays exactly as it is. This module does not replace it and
//! must not become a second opinion about what a PAM file should contain.
//!
//! What it adds is the ability to answer two questions the backups cannot:
//! *did the change I asked for actually land*, and *put back what was there
//! before THIS operation*, for a consumer that ran one specific apply and holds
//! its id.
//!
//! # The safety rule
//!
//! A record stores each file's digest as apply left it. Rollback recomputes
//! that digest and restores only if it still matches. If anything edited the
//! file in between, rollback refuses rather than reverting a change nobody
//! asked it to revert. That is the same principle the disable path already
//! follows, applied to a narrower question.
//!
//! # What is stored
//!
//! The pre-change content of each file irlume wrote. PAM stacks under
//! `/etc/pam.d` are world-readable, so this is not secret material, but the
//! store is kept root-only anyway: it describes exactly how a machine
//! authenticates, and there is no reason for an ordinary process to read it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where transaction records live, unless `IRLUME_STATE_DIR` overrides the
/// state root (tests and containers do).
fn store_dir() -> PathBuf {
    let root = std::env::var_os("IRLUME_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/irlume"));
    root.join("login-transactions")
}

/// One file as it stood before and after a transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SurfaceRecord {
    /// PAM service name. The stable public identifier.
    pub(crate) id: String,
    /// The `/etc` path. Needed to restore, and deliberately never published in
    /// machine output, which names surfaces by service.
    pub(crate) path: String,
    /// The planned change this surface was recorded for.
    pub(crate) change: String,
    /// The file's content before the change. `None` when it did not exist, so
    /// rollback removes it rather than writing an empty file.
    pub(crate) before: Option<String>,
    /// Digest of the file as apply left it. Rollback requires this to still
    /// match, which is what stops it reverting somebody else's later edit.
    pub(crate) after_sha256: String,
    /// Permission bits before the change.
    ///
    /// Content alone does not restore a file. `write_atomic` copies permissions
    /// from the CURRENT file, which does not exist when apply removed it, so a
    /// recreated PAM stack would otherwise take the root process's umask
    /// default. Absent on records written before this field existed, in which
    /// case the old behaviour is kept rather than guessed at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
    /// Owner before the change. Restored alongside `mode` for the same reason:
    /// a stack owned root:some-group and readable by it is not the same file
    /// once it comes back owned root:root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) gid: Option<u32>,
    /// The `.pre-irlume` backup, when apply created or consumed one.
    ///
    /// Wiring creates a backup and unwiring renames it back over the live file,
    /// so both change a second path the record would otherwise never mention.
    /// An undo that does not know about a file cannot undo it, and the leftover
    /// is not inert: a later disable compares it with the stack to choose
    /// between restoring it and stripping irlume's lines in place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sidecar: Option<SidecarRecord>,
}

/// A file changed alongside a surface, restored with it and never published.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SidecarRecord {
    pub(crate) path: String,
    /// The backup's digest as apply left it.
    ///
    /// Rollback used to restore the backup with no check at all, so a backup an
    /// administrator or a package replaced afterwards was silently overwritten:
    /// the same defect the surface's own digest exists to prevent.
    ///
    /// Absent on records written before this field existed, in which case the
    /// backup is restored unchecked as it was then; the schema gate is what
    /// stops an older engine reading a newer record and skipping the check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) after_sha256: Option<String>,
    /// `None` when it did not exist, so a rollback removes it rather than
    /// leaving one behind for a later enable to trust.
    pub(crate) before: Option<String>,
    /// Expected SHA-256 of the backup this transaction would publish when
    /// `before` is `None` (recorded in `Prepared` transactions so recovering an
    /// interrupted apply removes a backup created by this transaction without
    /// deleting an unrelated later backup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) created_by_tx_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) gid: Option<u32>,
}

/// A file's ownership and permission bits, or `None` when it does not exist.
pub(crate) fn file_metadata(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    // symlink_metadata, not metadata: a PAM path that is a symlink should be
    // described as itself rather than as whatever it points at.
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.mode() & 0o7777, meta.uid(), meta.gid()))
}

fn default_true() -> bool {
    true
}

/// What `login.wired` held before a transaction ran.
///
/// Recorded so rollback restores the self-heal marker under the PAM lock
/// instead of leaving reconcile armed after rolling back an enable (or
/// disarmed after rolling back a disable). `Option::None` on [`Transaction`]
/// means the record predates this field and rollback leaves the marker alone.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub(crate) enum WiredMarkerBefore {
    Absent,
    Present {
        /// Whether login greeters are maintained by `reconcile`. Defaults to
        /// `true` for markers and records written before greeter maintenance
        /// was tracked independently from opt-in `sudo`/`polkit` scopes.
        #[serde(default = "default_true")]
        login: bool,
        sudo: bool,
        polkit: bool,
        lock: bool,
        #[serde(default)]
        face_lock_intent: bool,
    },
}

/// What `/etc/irlume/login-recipes.json` held before or after a transaction ran.
///
/// Recorded so rollback restores only transaction-owned recipe changes when
/// later independent entries exist, and never mistakes an unreadable or invalid
/// file for an absent one. `Option::None` on [`Transaction`] means the record
/// predates this field.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub(crate) enum LoginRecipesBefore {
    Absent,
    Present {
        entries: Vec<crate::pamwire::RecordedRecipe>,
    },
    /// The file existed and was readable, but its JSON could not be parsed.
    Invalid,
    /// The file could not be read due to an I/O or permission error.
    Unreadable,
}

/// What one `login apply` did.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Transaction {
    pub(crate) id: String,
    /// How far this transaction got.
    ///
    /// A record is written `Prepared` BEFORE the first PAM write and rewritten
    /// `Applied` afterwards. A record left `Prepared` therefore means the writes
    /// may have run partially and nothing confirmed them: its before-states are
    /// still the authority for a rollback, but its after-digests are not, so
    /// rollback must not gate on them. Defaulted for records written by an
    /// engine that predates the field.
    #[serde(default)]
    pub(crate) status: TransactionStatus,
    /// Which record format this is. A GATE, unlike `engine_version`.
    ///
    /// Bumped only when the MEANING of a record changes: a new field a rollback
    /// must act on, or a different interpretation of an existing one. Adding a
    /// purely descriptive field does not need it. A build refuses anything above
    /// what it implements rather than reading the parts it recognises.
    ///
    /// Defaulted for records written before the field existed. Those predate any
    /// meaning change, so treating them as version 1 is accurate rather than
    /// generous.
    #[serde(default = "schema_version_1")]
    pub(crate) schema_version: u32,
    /// `enable` or `disable`.
    pub(crate) action: String,
    /// The plan this was applied from, so a consumer can tie the two together.
    pub(crate) plan_id: String,
    /// Which engine wrote the record. A record written by a different version
    /// is still readable, but the difference is worth surfacing.
    pub(crate) engine_version: String,
    pub(crate) surfaces: Vec<SurfaceRecord>,
    /// Original `login.wired` self-heal marker state before this transaction.
    /// Absent on records written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wired_marker_before: Option<WiredMarkerBefore>,
    /// `login.wired` self-heal marker state immediately after this transaction
    /// finished updating it. Rollback compares the current marker against this
    /// so later opt-in changes (e.g. `login enable --with-sudo --apply`) are
    /// not clobbered or deleted. Absent on `Prepared` or older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wired_marker_after: Option<WiredMarkerBefore>,
    /// Original `login-recipes.json` state before this transaction.
    /// Absent on records written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) login_recipes_before: Option<LoginRecipesBefore>,
    /// `login-recipes.json` state immediately after this transaction finished
    /// updating it. Rollback compares current recipes against this so newer
    /// independent recipe entries are preserved. Absent on `Prepared` or older
    /// records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) login_recipes_after: Option<LoginRecipesBefore>,
}

/// How far a transaction got before the process stopped writing.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TransactionStatus {
    /// Before-states captured and persisted; the writes have not been confirmed.
    /// A record found in this state after the process exited means a crash, a
    /// full disk, or a kill landed mid-apply.
    #[default]
    Prepared,
    /// Every surface was written and its after-state recorded.
    Applied,
    /// A status this build does not know, written by a newer engine.
    ///
    /// Present for the same reason `OperationErrorCode::Unknown` is: without it
    /// serde fails the whole document, and an older engine meeting a newer
    /// record could not read it AT ALL. That matters more here than elsewhere,
    /// because the record is the recovery path: refusing to parse it would take
    /// away the one thing that says how to undo a change.
    ///
    /// Treated as conservatively as `Prepared`: this build cannot know what
    /// guarantees the newer status carries, so a rollback needs the same
    /// explicit acknowledgement.
    #[serde(other)]
    Unknown,
}

/// The record format this build writes and is willing to act on.
/// - 2: sidecar carries an after-digest a rollback must honour.
/// - 3: carries self-heal marker (`wired_marker_before`, `wired_marker_after`),
///   login recipe snapshots (`login_recipes_before`, `login_recipes_after`),
///   and prepared pre-transaction sidecar absence tracking
///   (`created_by_tx_sha256`).
pub(crate) const SCHEMA_VERSION: u32 = 3;

fn schema_version_1() -> u32 {
    1
}

pub(crate) use irlume_common::sha256_hex;

/// The digest of a file's current content, or `None` when it does not exist.
///
/// An unreadable file that DOES exist is an error rather than `None`: treating
/// "cannot read" as "absent" would let rollback decide a file was never there
/// and delete it.
pub(crate) fn file_sha256(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(sha256_hex(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("read {}: {error}", path.display())),
    }
}

/// Digest of an absent file, as recorded. A distinct constant rather than an
/// empty string, so "the file was absent" cannot be confused with "nobody
/// recorded a digest".
pub(crate) const ABSENT: &str = "absent";

impl Transaction {
    /// Persist the record, root-readable only, replacing any earlier version of
    /// it atomically and durably.
    ///
    /// Written before the caller reports success. A transaction that changed
    /// files but could not be recorded is worse than one that did not run: the
    /// change is on disk with nothing describing how to undo it, so the write
    /// failing is an error the caller must surface.
    ///
    /// # Why this cannot open the record and truncate it
    ///
    /// A transaction is saved twice: `Prepared` before the first PAM write, then
    /// `Applied` after. The point of that ordering is that the before-states
    /// reach disk while the files are still untouched, so a crash mid-apply
    /// leaves something that says how to get back.
    ///
    /// This used to open the same path with `truncate(true)`. The second save
    /// therefore destroyed the prepared record as its FIRST act, and wrote the
    /// confirmed one into the emptied file. Between those two moments the files
    /// had already changed and the only description of their previous contents
    /// was gone; an ENOSPC, an EIO or a kill in that window left a machine whose
    /// PAM stack had been rewritten with nothing at all to roll back from. The
    /// write-ahead ordering was defeated by the write that was supposed to
    /// confirm it.
    ///
    /// Writing a temp file in the same directory and renaming means the record
    /// is only ever the prepared one or the confirmed one, never neither.
    /// `write_0600_atomic` also `fsync`s the file and its directory before
    /// returning, which the ordering needs and the old code never did: bytes
    /// still in the page cache when the machine loses power are not a record,
    /// and "written before the first PAM write" only means something if it is
    /// durable before the first PAM write. The store directory's own entry is
    /// synced too, on the run that creates it, for the same reason.
    pub(crate) fn save(&self) -> Result<PathBuf, String> {
        let dir = store_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        restrict(&dir, 0o700)?;
        // Creating the store is itself a directory entry that has to survive a
        // power loss, and `create_dir_all` does not make one durable.
        // `write_0600_atomic` fsyncs the record and the directory holding it,
        // but on a fresh install the entry FOR that directory is still only in
        // its parent's page cache: the record would be fsynced into a directory
        // that does not come back. PAM is rewritten immediately afterwards, so
        // the machine would again be left changed with nothing describing how
        // to undo it — the same defect as the truncate above, one level up.
        //
        // The WHOLE chain, unconditionally, and not just the immediate parent:
        // `create_dir_all` can create several levels, and syncing only the
        // store's parent leaves the parent's own entry in ITS parent unsynced.
        //
        // Unconditional because every way of narrowing it is the same
        // check-then-act split. Skipping the sync when the directory already
        // exists means a second process finds it there, writes its record and
        // rewrites PAM having inherited a guarantee nobody has made yet: the
        // process that created it may not have synced anything yet, or may have
        // died. Probing which ancestors are missing has the identical hole one
        // level up. So it is not narrowed. Syncing a directory with nothing
        // dirty is cheap, this runs twice per `login apply`, and `login apply`
        // is an administrator rewriting a login stack, not a hot path.
        fsync_ancestors(&dir)?;
        let path = dir.join(format!("{}.json", self.id));
        let body = serde_json::to_string(self).map_err(|e| format!("serialize record: {e}"))?;
        // The temp is created 0600 and renamed over the path, so the record is
        // never briefly readable by anyone the umask allows, and it does not
        // inherit the mode of a record an earlier run left behind: the inode is
        // a fresh one every time. Same helper as `envelope.rs` and
        // `template_key.rs`, which store material of the same sensitivity.
        irlume_common::write_0600_atomic(&path, body.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(path)
    }

    /// Read a record back by id.
    ///
    /// The id is used as a filename, so it is checked to be plain hex first: a
    /// consumer-supplied id containing a separator would otherwise reach
    /// outside the store.
    pub(crate) fn load(id: &str) -> Result<Self, LoadFailure> {
        if !is_valid_id(id) {
            return Err(LoadFailure::NotFound);
        }
        let path = store_dir().join(format!("{id}.json"));
        let body = match std::fs::read_to_string(&path) {
            Ok(body) => body,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(LoadFailure::NotFound)
            }
            // The store is root-only, so an ordinary caller lands here. Saying
            // "not found" would tell them their transaction id was wrong when
            // the truth is that they may not read it.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(LoadFailure::NotAuthorized)
            }
            Err(error) => return Err(LoadFailure::Unreadable(format!("{error}"))),
        };
        let record: Self =
            serde_json::from_str(&body).map_err(|e| LoadFailure::Unreadable(format!("{e}")))?;
        // Before anything reads a field. Deserializing succeeded, which is
        // exactly the trap: serde ignores unknown fields, so a newer record
        // parses cleanly into this older shape and every field this build knows
        // about looks reasonable. What it cannot know is whether they still mean
        // the same thing.
        if record.schema_version > SCHEMA_VERSION {
            return Err(LoadFailure::TooNew {
                found: record.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(record)
    }
}

/// Why a record could not be loaded.
///
/// Separated because they mean different things to a caller: a missing record
/// is a wrong or expired id, while a record that cannot be read is a permission
/// or storage problem the id has nothing to do with.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoadFailure {
    NotFound,
    NotAuthorized,
    Unreadable(String),
    /// Written to a schema this build does not implement.
    ///
    /// `engine_version` was recorded but never checked, and serde ignores
    /// unknown fields, so an older engine happily read a newer record whenever
    /// the fields it knew about happened to deserialize — then rolled it back
    /// using its own, older meaning of them. A record is the recovery path for a
    /// machine's login stack; acting on one whose semantics this build cannot
    /// know is worse than refusing and naming the version that can.
    TooNew {
        found: u32,
        supported: u32,
    },
}

/// How far a rollback got, so a stopped one can be finished rather than
/// restarted.
///
/// A rollback restores surfaces one at a time. A write failure, an ENOSPC or a
/// signal after the second of four leaves a stack that is neither the
/// transaction's nor the administrator's, and re-running made it worse rather
/// than better: the surfaces already restored no longer match the recorded
/// after-digest, so the drift check refused the whole record and the operator
/// was left reconstructing the rest out of the JSON by hand.
///
/// Recording what is done, durably, after each surface, turns that into a
/// resume. A surface named here is skipped and not re-checked, because its
/// digest is deliberately no longer the one apply left.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RollbackProgress {
    /// Restores that were BEGUN. Each may or may not have landed.
    ///
    /// This is the half that was missing, and hardware found it: noting a
    /// restore only AFTER it succeeded leaves the window between the write and
    /// the note, and a kill there leaves a surface holding its before-image with
    /// nothing recording it. The re-run then checks it against the after-digest
    /// and refuses. Thirty killed rollbacks in a row were unfinishable for
    /// exactly this reason — write-then-record, the same ordering mistake the
    /// transaction record itself exists to avoid.
    ///
    /// An entry here means "do not trust this file's digest, and just do it
    /// again": restoring writes the recorded before-content, so doing it twice
    /// is the same as doing it once.
    pub(crate) started: Vec<String>,
    /// Restores known to have completed. Skipped entirely on a re-run.
    pub(crate) done: Vec<String>,
    /// Snapshot directory allocated for an in-flight unconfirmed rollback so a
    /// resumed rollback reuses that capture while a new independent rollback
    /// allocates a fresh generation directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) snapshot_dir: Option<String>,
}

impl RollbackProgress {
    /// Whether this item's on-disk digest can still be believed.
    ///
    /// Anything begun is untrustworthy whether or not it finished, so both lists
    /// exempt an item from the drift check.
    pub(crate) fn touched(&self, key: &str) -> bool {
        self.started.iter().any(|k| k == key) || self.done.iter().any(|k| k == key)
    }

    pub(crate) fn finished(&self, key: &str) -> bool {
        self.done.iter().any(|k| k == key)
    }

    /// Whether both halves (live file and backup sidecar) of `surface_id` have
    /// completed rollback.
    pub(crate) fn surface_finished(&self, surface_id: &str) -> bool {
        let sidecar = sidecar_progress_id(surface_id);
        self.finished(surface_id) && self.finished(&sidecar)
    }

    /// Public surface IDs completely restored so far: includes a surface only
    /// when both its live file (`<id>`) and its sidecar backup (`<id>\0sidecar`)
    /// are recorded in `done`, keeping partially restored surfaces out of
    /// `restored` while they remain visible in `started`.
    pub(crate) fn public_done(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.done {
            let surface = raw.split('\u{0}').next().unwrap_or(raw.as_str());
            if surface.is_empty() || surface.bytes().any(|b| b < 0x20) {
                continue;
            }
            if self.surface_finished(surface) && !out.iter().any(|seen: &String| seen == surface) {
                out.push(surface.to_string());
            }
        }
        out
    }

    /// Public view of rollback progress suitable for Machine API JSON output,
    /// containing only clean deduplicated surface IDs with zero control bytes:
    /// `started` lists surfaces with either half begun, while `done` lists only
    /// surfaces whose live file and backup sidecar both completed.
    pub(crate) fn public_view(&self) -> Self {
        Self {
            started: project_public_progress_keys(&self.started),
            done: self.public_done(),
            snapshot_dir: None,
        }
    }
}

/// Project internal `.progress` keys (which may carry `\u{0}sidecar` suffixes)
/// to deduplicated public surface identifiers free of ASCII control characters.
fn project_public_progress_keys(keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in keys {
        let surface = raw.split('\u{0}').next().unwrap_or(raw.as_str());
        if surface.is_empty() || surface.bytes().any(|b| b < 0x20) {
            continue;
        }
        if !out.iter().any(|seen: &String| seen == surface) {
            out.push(surface.to_string());
        }
    }
    out
}

pub(crate) fn rollback_progress(id: &str) -> RollbackProgress {
    let Some(path) = progress_path(id) else {
        return RollbackProgress::default();
    };
    // A progress note that cannot be parsed is treated as no progress: redoing a
    // restore is safe, since it writes the same recorded content, while skipping
    // one that never happened is not.
    std::fs::read_to_string(path)
        .ok()
        .and_then(|body| serde_json::from_str::<RollbackProgress>(&body).ok())
        .unwrap_or_default()
}

/// Note that a surface is restored, before moving to the next one.
///
/// Atomic and fsynced, for the same reason the record itself is: a note that
/// does not survive the crash it exists to describe is not a note.
pub(crate) fn note_rollback_progress(id: &str, progress: &RollbackProgress) -> Result<(), String> {
    let Some(path) = progress_path(id) else {
        return Err("invalid transaction id".into());
    };
    let body = serde_json::to_string(progress).map_err(|e| format!("serialize progress: {e}"))?;
    irlume_common::write_0600_atomic(&path, body.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Drop the note once every surface is back.
///
/// Durably, and reported. Discarding the outcome meant a note could survive the
/// success that should have removed it: a power loss after the report resurrects
/// it, and the NEXT rollback trusts it and skips those files without checking
/// them. If an administrator changed a restored stack in between, that rollback
/// would report success having left the change untouched.
pub(crate) fn clear_rollback_progress(id: &str) -> Result<(), String> {
    let Some(path) = progress_path(id) else {
        return Ok(());
    };
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("remove {}: {e}", path.display())),
    }
    fsync_dir(&store_dir())
}

/// How a surface's backup is named in the progress note.
///
/// A surface is two writes: the live file and its `.pre-irlume` backup. Noting
/// the surface only once BOTH were done reproduced the very failure the note
/// exists to fix, one level down: a crash between them left the live file
/// holding its before-image and nothing recording that, so the re-run checked it
/// against the after-digest and refused it as drift.
pub(crate) fn sidecar_progress_id(surface_id: &str) -> String {
    format!("{surface_id}\u{0}sidecar")
}

fn progress_path(id: &str) -> Option<PathBuf> {
    is_valid_id(id).then(|| store_dir().join(format!("{id}.progress")))
}

/// Copy what is on disk NOW, before an unconfirmed rollback overwrites it.
///
/// A `prepared` record has no trustworthy after-digest, so `--accept-unconfirmed`
/// restores its before-images without checking the current state. That is the
/// only way to recover a machine whose apply was interrupted, and it is equally
/// a way to revert a package security update or an administrator's change made
/// after the crash. Nothing captured what it overwrote.
///
/// So it is captured first. This is not a second transaction record and feeds no
/// automatic path: it is files in a directory whose location the command
/// reports, for the person who finds their change gone.
///
/// Legacy single-generation rollback snapshot directory used by prior releases
/// before `RollbackProgress::snapshot_dir` was persisted.
pub(crate) fn legacy_rollback_snapshot_dir(id: &str) -> PathBuf {
    store_dir().join(format!("{id}.before-rollback"))
}

/// Copy what is on disk NOW, before an unconfirmed rollback overwrites it.
///
/// Confirmed rollbacks do not need it. Their drift check has already established
/// that every file is byte-for-byte what apply left, so there is nothing
/// unrelated to lose.
///
/// When `resume_dir` is `Some`, reuses that in-flight rollback's snapshot
/// directory (validated under [`store_dir`]) and preserves its first-captured
/// files via `hard_link`. When `resume_dir` is `None` (a fresh independent
/// rollback), allocates a brand-new generation directory (`<id>.before-rollback`,
/// `<id>.before-rollback.2`, ...) via atomic `create_dir` so repeating an
/// unconfirmed rollback after an earlier completed rollback never drops newer
/// administrator edits.
pub(crate) fn snapshot_before_rollback_for(
    record: &Transaction,
    resume_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if !is_valid_id(&record.id) {
        return Err("invalid transaction id".into());
    }
    let store = store_dir();
    std::fs::create_dir_all(&store).map_err(|e| format!("create {}: {e}", store.display()))?;
    restrict(&store, 0o700)?;
    let prefix = format!("{}.before-rollback", record.id);
    let dir = match resume_dir {
        Some(existing) => {
            let valid_resume = existing.parent() == Some(store.as_path())
                && existing
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| {
                        name == prefix
                            || name
                                .strip_prefix(&format!("{prefix}."))
                                .is_some_and(|suffix| {
                                    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
                                })
                    });
            if !valid_resume {
                return Err(format!(
                    "refusing invalid rollback snapshot path: {}",
                    existing.display()
                ));
            }
            std::fs::create_dir_all(existing)
                .map_err(|e| format!("create {}: {e}", existing.display()))?;
            existing.to_path_buf()
        }
        None => {
            let mut allocated = None;
            for generation in 1u32..=10_000 {
                let candidate = if generation == 1 {
                    store.join(&prefix)
                } else {
                    store.join(format!("{prefix}.{generation}"))
                };
                match std::fs::create_dir(&candidate) {
                    Ok(()) => {
                        allocated = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(format!("create {}: {e}", candidate.display())),
                }
            }
            allocated.ok_or_else(|| {
                format!(
                    "could not allocate a fresh rollback snapshot directory for {}",
                    record.id
                )
            })?
        }
    };
    restrict(&dir, 0o700)?;
    fsync_ancestors(&dir)?;
    for surface in &record.surfaces {
        let paths = [
            Some(surface.path.clone()),
            surface.sidecar.as_ref().map(|s| s.path.clone()),
        ];
        for path in paths.into_iter().flatten() {
            let source = Path::new(&path);
            // Copied under the file's own name, flattened. `sudo` and
            // `sudo.pre-irlume` therefore do not collide, and a name is checked
            // rather than trusted so nothing can point outside this directory.
            let Some(name) = source.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                || name.starts_with('.')
            {
                return Err(format!("{path} has a name irlume will not copy"));
            }
            match std::fs::read(source) {
                Ok(bytes) => {
                    let dest = dir.join(name);
                    // The FIRST capture in this rollback generation is the one
                    // worth keeping. A resumed rollback passes `Some(&dir)` so
                    // surfaces it already restored keep their pre-rollback
                    // capture via `hard_link` (`AlreadyExists`), while a fresh
                    // independent rollback gets its own new generation dir.
                    let tmp = dir.join(format!(".{name}.tmp"));
                    irlume_common::write_0600_atomic(&tmp, &bytes)
                        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
                    let linked = std::fs::hard_link(&tmp, &dest);
                    let _ = std::fs::remove_file(&tmp);
                    match linked {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("write {}: {e}", dest.display())),
                    }
                    // The link and the temp's removal are directory changes, and
                    // the rollback that follows destroys what was just copied. A
                    // snapshot that does not survive the power loss it exists for
                    // is not a snapshot.
                    fsync_dir(&dir)?;
                }
                // Absent is a state worth knowing about, but there is nothing to
                // copy and a rollback that recreates the file destroys nothing.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("read {path}: {e}")),
            }
        }
    }
    Ok(dir)
}

#[cfg(test)]
pub(crate) fn snapshot_before_rollback(record: &Transaction) -> Result<PathBuf, String> {
    snapshot_before_rollback_for(record, None)
}

/// Whether a transaction id is safe to use as a filename.
///
/// Hex only, and a fixed length. This is the whole defence against a supplied
/// id escaping the store directory, so it rejects rather than sanitises: a
/// `..` or a `/` makes the id invalid, it does not get stripped out.
pub(crate) fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit())
}

// The durability helpers this module was written around now live in
// `irlume_common`, because `irlume-camera` needs the same guarantees for the IR
// emitter's undo journal and two copies of an fsync chain drift apart in
// exactly the way that makes one of them wrong. Behaviour is unchanged; the
// tests that pin the sync chain moved with them.
use irlume_common::{fsync_ancestors, fsync_dir, restrict};

/// Why a surface could not be rolled back.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RollbackRefusal {
    /// The file no longer matches what apply left, so restoring the recorded
    /// content would revert an edit this transaction did not make.
    ChangedSinceApply,
    /// The file could not be read to check.
    Unreadable(String),
}

/// Whether this surface is still exactly as apply left it.
///
/// The check rollback is gated on. Kept separate from the restore itself so it
/// can be run on its own by `verify`, and so both answer from one rule.
pub(crate) fn unchanged_since_apply(record: &SurfaceRecord) -> Result<(), RollbackRefusal> {
    unchanged_since_apply_excluding(record, &RollbackProgress::default())
}

/// The same question, minus the halves a stopped rollback already put back.
///
/// A surface is two writes, so it is two entries in the progress note. Either
/// one already restored holds its BEFORE content and therefore no longer matches
/// the after-digest; checking it would refuse the record and leave the other half
/// unfinishable.
pub(crate) fn unchanged_since_apply_excluding(
    record: &SurfaceRecord,
    done: &RollbackProgress,
) -> Result<(), RollbackRefusal> {
    if !done.touched(&record.id) {
        let current = match file_sha256(Path::new(&record.path)) {
            Ok(value) => value,
            Err(error) => return Err(RollbackRefusal::Unreadable(error)),
        };
        let current = current.unwrap_or_else(|| ABSENT.to_string());
        if current != record.after_sha256 {
            return Err(RollbackRefusal::ChangedSinceApply);
        }
    }
    if done.touched(&sidecar_progress_id(&record.id)) {
        return Ok(());
    }
    // The backup counts as part of the surface. Rollback restores it too, so
    // leaving it out of the check meant a backup an administrator or a package
    // replaced afterwards was silently overwritten, and a later disable would
    // then compare the stack with a file nobody chose.
    //
    // Asked here rather than in the restore loop so it refuses BEFORE anything
    // is written: a rollback that stops halfway through is the thing the blanket
    // precheck exists to prevent.
    if let Some(sidecar) = &record.sidecar {
        if let Some(expected) = &sidecar.after_sha256 {
            let now = match file_sha256(Path::new(&sidecar.path)) {
                Ok(value) => value.unwrap_or_else(|| ABSENT.to_string()),
                Err(error) => return Err(RollbackRefusal::Unreadable(error)),
            };
            if &now != expected {
                return Err(RollbackRefusal::ChangedSinceApply);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises tests that set IRLUME_STATE_DIR. Cargo runs tests on threads
    /// and the variable is process-global, so two of these racing made one read
    /// the other's store.
    ///
    /// This is `crate::testenv::ENV_LOCK`, the one every other env-mutating test
    /// in this crate holds, and it has to be: a second mutex guarding the same
    /// variable serialises a test against its own module and against nothing
    /// else. These tests used a private one, so `logintx` and `pamwire` could
    /// both be inside their own lock, holding different values of
    /// IRLUME_STATE_DIR, at the same moment. It passed here and failed in CI,
    /// which is what a lock that guards the wrong scope looks like.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Holds the env lock AND puts `IRLUME_STATE_DIR` back to whatever it was.
    ///
    /// These tests used to end with `remove_var`, which is not a restore: a
    /// suite started with `IRLUME_STATE_DIR` pointing at a sandbox came out of
    /// them with it unset, and a later test would then resolve the store to the
    /// real `/var/lib/irlume`. The lock stops tests overlapping; it does not
    /// stop one handing the next a different world than it found. Restoring in
    /// `Drop` also covers the panicking test, which is when it matters most.
    struct StateDirGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        previous: Option<std::ffi::OsString>,
        root: PathBuf,
    }

    impl StateDirGuard {
        fn new(tag: &str) -> Self {
            let lock = env_lock();
            let previous = std::env::var_os("IRLUME_STATE_DIR");
            let root = temp_state(tag);
            // SAFETY: the env lock is held for this guard's whole lifetime, so
            // no other test in this process reads or writes the variable here.
            unsafe { std::env::set_var("IRLUME_STATE_DIR", &root) };
            Self {
                _lock: lock,
                previous,
                root,
            }
        }
    }

    impl Drop for StateDirGuard {
        fn drop(&mut self) {
            // SAFETY: as above; the lock is released after this runs.
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
                    None => std::env::remove_var("IRLUME_STATE_DIR"),
                }
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn temp_state(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("irlume-logintx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp state dir");
        root
    }

    fn record(path: &Path, before: Option<&str>, after_sha: &str) -> SurfaceRecord {
        SurfaceRecord {
            id: "plasmalogin".into(),
            path: path.display().to_string(),
            change: "wire".into(),
            before: before.map(str::to_string),
            after_sha256: after_sha.into(),
            mode: None,
            uid: None,
            gid: None,
            sidecar: None,
        }
    }

    #[test]
    fn an_id_that_is_not_plain_hex_is_refused_rather_than_cleaned() {
        // The id becomes a filename, so this is the whole defence against one
        // reaching outside the store. Rejecting beats sanitising: a stripped
        // separator leaves a plausible-looking id that addresses a different file.
        assert!(is_valid_id("0123456789abcdef0123456789abcdef"));
        for bad in [
            "../../etc/passwd",
            "0123456789abcdef0123456789abcde/",
            "0123456789abcdef0123456789abcdeZ",
            "short",
            "",
            "0123456789abcdef0123456789abcdef0",
        ] {
            assert!(!is_valid_id(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn a_record_survives_a_round_trip() {
        let _env = StateDirGuard::new("roundtrip");
        let tx = Transaction {
            id: "0123456789abcdef0123456789abcdef".into(),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Applied,
            action: "enable".into(),
            plan_id: "aaaabbbbccccddddaaaabbbbccccdddd".into(),
            engine_version: "0.0.0".into(),
            surfaces: vec![record(
                Path::new("/etc/pam.d/plasmalogin"),
                Some("old\n"),
                "deadbeef",
            )],
            wired_marker_before: Some(WiredMarkerBefore::Absent),
            wired_marker_after: Some(WiredMarkerBefore::Present {
                login: true,
                sudo: false,
                polkit: false,
                lock: false,
                face_lock_intent: false,
            }),
            login_recipes_before: Some(LoginRecipesBefore::Absent),
            login_recipes_after: Some(LoginRecipesBefore::Absent),
        };
        let path = tx.save().expect("save");
        assert!(path.exists());
        assert_eq!(Transaction::load(&tx.id).expect("load"), tx);

        // Existing v2 transaction JSON files (without login_recipes_after or
        // login flag in wired_marker_after) still load cleanly with backward-
        // compatible defaults.
        let v2_id = "fedcba9876543210fedcba9876543210";
        let v2_json = format!(
            r#"{{"id":"{v2_id}","schema_version":2,"status":"applied","action":"enable","plan_id":"{}","engine_version":"0.20.0","surfaces":[],"wired_marker_after":{{"state":"present","sudo":true,"polkit":false,"lock":false,"face_lock_intent":false}}}}"#,
            "a".repeat(32)
        );
        std::fs::write(store_dir().join(format!("{v2_id}.json")), v2_json).unwrap();
        let loaded = Transaction::load(v2_id).expect("v2 load");
        assert_eq!(loaded.schema_version, 2);
        assert_eq!(loaded.wired_marker_before, None);
        assert_eq!(
            loaded.wired_marker_after,
            Some(WiredMarkerBefore::Present {
                login: true,
                sudo: true,
                polkit: false,
                lock: false,
                face_lock_intent: false,
            })
        );
        assert_eq!(loaded.login_recipes_before, None);
        assert_eq!(loaded.login_recipes_after, None);
    }

    /// Confirming a transaction must never be able to destroy the record that
    /// says how to undo it.
    ///
    /// A transaction is saved twice: `Prepared` before the first PAM write, then
    /// `Applied` after. `save` used to open the same path with `truncate(true)`,
    /// so the second save emptied the prepared record as its first act and then
    /// wrote the confirmed one into it. In that window the PAM files had already
    /// changed and nothing on disk described their previous contents, so an
    /// ENOSPC, an EIO or a kill left a rewritten machine with nothing to roll
    /// back from. The write that was meant to confirm the write-ahead ordering
    /// was the write that defeated it.
    ///
    /// Asserted on the INODE, because that is what distinguishes the two
    /// mechanisms rather than describing them. Truncating in place keeps the
    /// inode and passes through a moment where the file is empty; replacing by
    /// rename gives a new inode and never does. A test that only checked the
    /// final contents would pass either way.
    /// A stopped rollback can be finished, and an unconfirmed one keeps a copy
    /// of what it is about to overwrite.
    #[test]
    fn a_rollback_records_its_progress_and_snapshots_what_it_overwrites() {
        let _env = StateDirGuard::new("resume");
        let live = store_dir().parent().unwrap().join("etc");
        std::fs::create_dir_all(&live).unwrap();
        let greeter = live.join("kde");
        let sidecar = live.join("kde.pre-irlume");
        std::fs::write(&greeter, "what an administrator put here later\n").unwrap();
        std::fs::write(&sidecar, "the backup as it stands\n").unwrap();

        let id = "ab".repeat(16);
        let mut tx = Transaction {
            id: id.clone(),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Prepared,
            action: "enable".into(),
            plan_id: "1".repeat(32),
            engine_version: "0.0.0".into(),
            surfaces: vec![record(&greeter, Some("the original\n"), "deadbeef")],
            wired_marker_before: None,
            wired_marker_after: None,
            login_recipes_before: None,
            login_recipes_after: None,
        };
        tx.surfaces[0].sidecar = Some(SidecarRecord {
            path: sidecar.display().to_string(),
            after_sha256: None,
            created_by_tx_sha256: None,
            before: None,
            mode: None,
            uid: None,
            gid: None,
        });

        // The snapshot holds what is on disk NOW, which is precisely what an
        // unconfirmed rollback would overwrite without checking.
        let dir = snapshot_before_rollback(&tx).expect("snapshot");
        assert_eq!(
            std::fs::read_to_string(dir.join("kde")).unwrap(),
            "what an administrator put here later\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("kde.pre-irlume")).unwrap(),
            "the backup as it stands\n",
            "the sidecar is overwritten too, so it is copied too"
        );

        // A surface that does not exist is not an error: recreating it destroys
        // nothing.
        std::fs::remove_file(&greeter).unwrap();
        assert!(snapshot_before_rollback(&tx).is_ok());

        // Progress: nothing, then BEGUN, then done, then cleared.
        assert_eq!(rollback_progress(&id), RollbackProgress::default());
        let begun = RollbackProgress {
            started: vec!["kde".to_string()],
            done: Vec::new(),
            snapshot_dir: None,
        };
        note_rollback_progress(&id, &begun).expect("note");
        // Begun is already enough to stop trusting the file: the write may have
        // landed before the process died. That is the whole point — a restore
        // writes the recorded content, so repeating it is safe, while checking
        // its digest is not.
        assert!(rollback_progress(&id).touched("kde"));
        assert!(!rollback_progress(&id).finished("kde"));
        let done = RollbackProgress {
            started: vec!["kde".to_string()],
            done: vec!["kde".to_string()],
            snapshot_dir: None,
        };
        note_rollback_progress(&id, &done).expect("note");
        assert!(rollback_progress(&id).finished("kde"));
        clear_rollback_progress(&id).expect("clear");
        assert_eq!(rollback_progress(&id), RollbackProgress::default());

        // An unreadable note means "no progress", never "all done": redoing a
        // restore writes the same recorded content, while skipping one that
        // never happened leaves a half-rolled-back stack.
        note_rollback_progress(&id, &done).expect("note");
        std::fs::write(store_dir().join(format!("{id}.progress")), "{ not a list").unwrap();
        assert_eq!(rollback_progress(&id), RollbackProgress::default());

        // An id that is not plain hex never becomes a path.
        assert!(note_rollback_progress("../../etc/passwd", &RollbackProgress::default()).is_err());
        assert_eq!(
            rollback_progress("../../etc/passwd"),
            RollbackProgress::default()
        );
        clear_rollback_progress(&id).expect("clear");

        // A surface is TWO writes, so it is two entries. Noting it only once
        // both landed left a crash between them unresumable at a finer
        // granularity: the live file held its before-image and nothing said so,
        // and the re-run refused it as drift.
        let surface = &tx.surfaces[0];
        let started = |ids: &[&str]| RollbackProgress {
            started: ids.iter().map(|s| (*s).to_string()).collect(),
            done: Vec::new(),
            snapshot_dir: None,
        };
        assert!(
            unchanged_since_apply_excluding(surface, &RollbackProgress::default()).is_err(),
            "the live file is not what apply left, so unaided this refuses"
        );
        assert_eq!(
            unchanged_since_apply_excluding(surface, &started(&[&surface.id])),
            Ok(()),
            "a restore merely BEGUN already exempts the file from the digest check"
        );

        // The halves are independent, and each excuses only itself. With a
        // DRIFTED backup recorded, noting the live half must not also excuse the
        // backup: one progress entry standing for both is how a stopped rollback
        // skipped a write it never made.
        let mut with_backup = surface.clone();
        with_backup.sidecar = Some(SidecarRecord {
            path: sidecar.display().to_string(),
            after_sha256: Some("a digest the backup does not have".into()),
            created_by_tx_sha256: None,
            before: None,
            mode: None,
            uid: None,
            gid: None,
        });
        assert_eq!(
            unchanged_since_apply_excluding(&with_backup, &started(&[&with_backup.id])),
            Err(RollbackRefusal::ChangedSinceApply),
            "noting the live half excused the backup as well"
        );
        assert_eq!(
            unchanged_since_apply_excluding(
                &with_backup,
                &started(&[&with_backup.id, &sidecar_progress_id(&with_backup.id)])
            ),
            Ok(()),
            "with both halves noted there is nothing left to check"
        );
        // And noting the backup does not excuse the live file.
        assert!(unchanged_since_apply_excluding(
            &with_backup,
            &started(&[&sidecar_progress_id(&with_backup.id)])
        )
        .is_err());
    }

    /// A resumed unconfirmed rollback must not overwrite its own rescue copies.
    ///
    /// Every unconfirmed run snapshots before it looks at the progress note, so
    /// a second run re-captures surfaces the first already restored — which by
    /// then hold irlume's own before-image. That would replace the only saved
    /// copy of the administrator's change with the thing that overwrote it.
    #[test]
    fn a_resumed_snapshot_keeps_the_first_capture() {
        let _env = StateDirGuard::new("resnap");
        let live = store_dir().parent().unwrap().join("etc");
        std::fs::create_dir_all(&live).unwrap();
        let greeter = live.join("kde");
        std::fs::write(&greeter, "the administrator's change\n").unwrap();

        let tx = Transaction {
            id: "cd".repeat(16),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Prepared,
            action: "enable".into(),
            plan_id: "1".repeat(32),
            engine_version: "0.0.0".into(),
            surfaces: vec![record(&greeter, Some("the original\n"), "deadbeef")],
            wired_marker_before: None,
            wired_marker_after: None,
            login_recipes_before: None,
            login_recipes_after: None,
        };

        let dir = snapshot_before_rollback_for(&tx, None).expect("first snapshot");
        // The rollback restored it; a resumed run passes `Some(&dir)` and must
        // keep the first capture rather than overwriting it with the original.
        std::fs::write(&greeter, "the original\n").unwrap();
        let resumed = snapshot_before_rollback_for(&tx, Some(&dir)).expect("resumed snapshot");
        assert_eq!(resumed, dir);

        assert_eq!(
            std::fs::read_to_string(dir.join("kde")).unwrap(),
            "the administrator's change\n",
            "the resume overwrote the only copy of what the rollback replaced"
        );
        // After completion, an independent second unconfirmed rollback passes
        // `None` and MUST allocate a fresh generation directory capturing newer
        // administrator edits without overwriting the first snapshot.
        std::fs::write(&greeter, "newer administrator edit\n").unwrap();
        let dir2 = snapshot_before_rollback_for(&tx, None).expect("second independent snapshot");
        assert_ne!(
            dir2, dir,
            "independent rollback must allocate a fresh generation"
        );
        assert_eq!(
            std::fs::read_to_string(dir2.join("kde")).unwrap(),
            "newer administrator edit\n",
            "independent rollback must capture newer administrator edits"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("kde")).unwrap(),
            "the administrator's change\n",
            "earlier snapshot generation must remain untouched"
        );
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(strays.is_empty(), "left scratch: {strays:?}");
    }

    /// A record from a schema this build does not implement is refused, not
    /// half-read.
    ///
    /// `engine_version` was recorded and never checked, and serde ignores
    /// unknown fields, so a newer record parsed cleanly into the older shape and
    /// every field this build knew about looked reasonable. What it could not
    /// know is whether they still MEAN the same thing, and a record is the
    /// recovery path for a machine's login stack.
    #[test]
    fn a_record_from_a_newer_schema_is_refused_rather_than_partly_understood() {
        let _env = StateDirGuard::new("schema");
        let dir = store_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let id = "0".repeat(32);
        let write = |body: &str| std::fs::write(dir.join(format!("{id}.json")), body).unwrap();

        // A newer engine's record: fields this build knows, plus one it does
        // not, plus a schema it does not implement.
        write(&format!(
            r#"{{"id":"{id}","schema_version":{},"status":"applied","action":"enable",
                "plan_id":"{}","engine_version":"9.9.9","surfaces":[],
                "something_this_build_ignores":{{"restore_me_too":"/etc/pam.d/x"}}}}"#,
            SCHEMA_VERSION + 1,
            "1".repeat(32)
        ));
        assert_eq!(
            Transaction::load(&id),
            Err(LoadFailure::TooNew {
                found: SCHEMA_VERSION + 1,
                supported: SCHEMA_VERSION
            }),
            "a newer record must not be acted on by an older engine"
        );

        // The same record at a schema this build implements is fine, unknown
        // field and all: ignoring a descriptive addition is the point of not
        // bumping the version for one.
        write(&format!(
            r#"{{"id":"{id}","schema_version":{SCHEMA_VERSION},"status":"applied","action":"enable",
                "plan_id":"{}","engine_version":"9.9.9","surfaces":[],
                "something_this_build_ignores":true}}"#,
            "1".repeat(32)
        ));
        assert_eq!(
            Transaction::load(&id).map(|r| r.schema_version),
            Ok(SCHEMA_VERSION)
        );

        // A record written before the field existed predates any meaning
        // change, so it reads as version 1 rather than being refused.
        write(&format!(
            r#"{{"id":"{id}","status":"applied","action":"enable",
                "plan_id":"{}","engine_version":"0.7.0","surfaces":[]}}"#,
            "1".repeat(32)
        ));
        assert_eq!(Transaction::load(&id).map(|r| r.schema_version), Ok(1));
    }

    #[test]
    fn confirming_a_transaction_replaces_its_record_instead_of_emptying_it() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let _env = StateDirGuard::new("atomic");

        let mut tx = Transaction {
            id: "abcdef0123456789abcdef0123456789".into(),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Prepared,
            action: "enable".into(),
            plan_id: "1".repeat(32),
            engine_version: "0.0.0".into(),
            surfaces: vec![record(
                Path::new("/etc/pam.d/plasmalogin"),
                Some("the only copy of what was there before\n"),
                "deadbeef",
            )],
            wired_marker_before: None,
            wired_marker_after: None,
            login_recipes_before: None,
            login_recipes_after: None,
        };
        let path = tx.save().expect("save prepared");
        let prepared_inode = std::fs::metadata(&path).expect("stat").ino();

        // The second save, the one that happens after PAM has been rewritten.
        tx.status = TransactionStatus::Applied;
        tx.save().expect("save applied");
        let applied_inode = std::fs::metadata(&path).expect("stat").ino();

        assert_ne!(
            prepared_inode, applied_inode,
            "the record was rewritten in place, so confirming it passes through a \
             moment where the before-states are gone"
        );
        assert_eq!(
            Transaction::load(&tx.id).expect("load").status,
            TransactionStatus::Applied
        );
        // The replacement is a fresh inode, so it must carry the mode itself
        // rather than inheriting the previous record's.
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the replacement must not widen the record");

        // A temp left behind in the store would be a second, stale description
        // of how the machine authenticates.
        let strays: Vec<_> = std::fs::read_dir(store_dir())
            .expect("read store")
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .filter(|n| n != "abcdef0123456789abcdef0123456789.json")
            .collect();
        assert!(strays.is_empty(), "stray files in the store: {strays:?}");
    }

    #[test]
    fn the_store_is_not_readable_by_other_accounts() {
        use std::os::unix::fs::PermissionsExt;
        let _env = StateDirGuard::new("perms");
        let tx = Transaction {
            id: "ffffffffffffffffffffffffffffffff".into(),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Applied,
            action: "disable".into(),
            plan_id: "0".repeat(32),
            engine_version: "0.0.0".into(),
            surfaces: vec![],
            wired_marker_before: None,
            wired_marker_after: None,
            login_recipes_before: None,
            login_recipes_after: None,
        };
        let path = tx.save().expect("save");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "a record describes how a machine authenticates"
        );
        let dir_mode = std::fs::metadata(path.parent().expect("parent"))
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    #[test]
    fn rollback_is_refused_once_the_file_has_moved_on() {
        let root = temp_state("changed");
        let target = root.join("plasmalogin");
        std::fs::write(&target, "as apply left it\n").expect("write");
        let after = sha256_hex(b"as apply left it\n");
        let rec = record(&target, Some("original\n"), &after);

        // Untouched since apply: restoring is safe.
        assert_eq!(unchanged_since_apply(&rec), Ok(()));

        // Somebody else edited it. Restoring the recorded content now would
        // revert a change this transaction never made.
        std::fs::write(&target, "an admin added a line\n").expect("write");
        assert_eq!(
            unchanged_since_apply(&rec),
            Err(RollbackRefusal::ChangedSinceApply)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_apply_created_is_recognised_when_it_is_still_absent() {
        // `disable` can remove a file. Its recorded after-state is ABSENT, and
        // an absent file must compare equal to that rather than read as drift.
        let root = temp_state("absent");
        let target = root.join("never-existed");
        let rec = record(&target, Some("was here\n"), ABSENT);
        assert_eq!(unchanged_since_apply(&rec), Ok(()));

        std::fs::write(&target, "something put it back\n").expect("write");
        assert_eq!(
            unchanged_since_apply(&rec),
            Err(RollbackRefusal::ChangedSinceApply)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_unreadable_file_is_an_error_not_an_absent_one() {
        // Treating "cannot read" as "absent" would let rollback conclude a file
        // was never there and delete it.
        let root = temp_state("unreadable");
        let dir = root.join("a-directory-where-a-file-is-expected");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rec = record(&dir, None, "deadbeef");
        assert!(matches!(
            unchanged_since_apply(&rec),
            Err(RollbackRefusal::Unreadable(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_progress_projects_public_keys_without_nul_sidecars() {
        let progress = RollbackProgress {
            started: vec![
                "sddm".into(),
                "sddm\u{0}sidecar".into(),
                "kde\u{0}sidecar".into(),
                "sudo".into(),
                "sudo\u{0}sidecar".into(),
            ],
            done: vec![
                "sddm\u{0}sidecar".into(),
                "sddm".into(),
                "kde\u{0}sidecar".into(),
                "sudo".into(),
            ],
            snapshot_dir: Some("/var/lib/irlume/login-tx/abc.before-rollback".into()),
        };
        // Only `sddm` has both live and sidecar complete; partial surfaces
        // (`kde`, `sudo`) must stay out of `public_done()` while remaining in
        // `view.started`.
        assert_eq!(progress.public_done(), vec!["sddm"]);
        let view = progress.public_view();
        assert_eq!(view.started, vec!["sddm", "kde", "sudo"]);
        assert_eq!(view.done, vec!["sddm"]);
        assert!(view.snapshot_dir.is_none());
        let serialized = serde_json::to_value(&view).unwrap();
        assert!(serialized.get("snapshot_dir").is_none());
        for key in view.started.iter().chain(view.done.iter()) {
            assert!(!key.chars().any(char::is_control), "{key:?}");
        }
    }

    #[test]
    fn schema_version_3_loads_v1_v2_and_refuses_v4() {
        let _env = StateDirGuard::new("schema-v3");
        assert_eq!(SCHEMA_VERSION, 3);
        let dir = store_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let plan_id = "b".repeat(32);
        for (ver, id) in [
            (1u32, "11111111111111111111111111111111"),
            (2u32, "22222222222222222222222222222222"),
        ] {
            let json = format!(
                r#"{{"id":"{id}","schema_version":{ver},"status":"applied","action":"enable","plan_id":"{plan_id}","engine_version":"0.19.0","surfaces":[]}}"#
            );
            std::fs::write(dir.join(format!("{id}.json")), json).unwrap();
            let loaded = Transaction::load(id).expect("v1/v2 must still load");
            assert_eq!(loaded.schema_version, ver);
        }
        let v4_id = "44444444444444444444444444444444";
        let v4_json = format!(
            r#"{{"id":"{v4_id}","schema_version":4,"status":"applied","action":"enable","plan_id":"{plan_id}","engine_version":"0.21.0","surfaces":[]}}"#
        );
        std::fs::write(dir.join(format!("{v4_id}.json")), v4_json).unwrap();
        assert_eq!(
            Transaction::load(v4_id),
            Err(LoadFailure::TooNew {
                found: 4,
                supported: SCHEMA_VERSION,
            })
        );
    }

    #[test]
    fn repeated_unconfirmed_rollbacks_allocate_fresh_snapshots_and_resume_reuses() {
        let _env = StateDirGuard::new("snapshot-gen");
        let dir = store_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("gdm-password");
        std::fs::write(&target, "admin edit v1\n").unwrap();

        let rec = Transaction {
            id: "1234567890abcdef1234567890abcdef".into(),
            schema_version: SCHEMA_VERSION,
            status: TransactionStatus::Applied,
            action: "enable".into(),
            plan_id: "c".repeat(32),
            engine_version: "0.20.0".into(),
            surfaces: vec![SurfaceRecord {
                id: "gdm-password".into(),
                path: target.display().to_string(),
                change: "wire".into(),
                before: None,
                after_sha256: sha256_hex(b"wired\n"),
                mode: None,
                uid: None,
                gid: None,
                sidecar: None,
            }],
            wired_marker_before: Some(WiredMarkerBefore::Absent),
            wired_marker_after: None,
            login_recipes_before: Some(LoginRecipesBefore::Absent),
            login_recipes_after: None,
        };

        // First independent rollback allocates `<id>.before-rollback`.
        let snap1 = snapshot_before_rollback_for(&rec, None).unwrap();
        assert!(snap1.ends_with("1234567890abcdef1234567890abcdef.before-rollback"));
        assert_eq!(
            std::fs::read_to_string(snap1.join("gdm-password")).unwrap(),
            "admin edit v1\n"
        );

        // Second independent rollback after newer admin edit must allocate a
        // fresh generation (`.2`) instead of overwriting or reusing snap1!
        std::fs::write(&target, "admin edit v2\n").unwrap();
        let snap2 = snapshot_before_rollback_for(&rec, None).unwrap();
        assert!(snap2.ends_with("1234567890abcdef1234567890abcdef.before-rollback.2"));
        assert_eq!(
            std::fs::read_to_string(snap1.join("gdm-password")).unwrap(),
            "admin edit v1\n",
            "first rollback snapshot must remain untouched"
        );
        assert_eq!(
            std::fs::read_to_string(snap2.join("gdm-password")).unwrap(),
            "admin edit v2\n",
            "second rollback snapshot must capture newer admin edit"
        );

        // Resuming an interrupted rollback with explicit resume_dir reuses snap2
        // without overwriting it with a partially restored target.
        std::fs::write(&target, "partially restored\n").unwrap();
        let resumed = snapshot_before_rollback_for(&rec, Some(&snap2)).unwrap();
        assert_eq!(resumed, snap2);
        assert_eq!(
            std::fs::read_to_string(snap2.join("gdm-password")).unwrap(),
            "admin edit v2\n"
        );
    }

    #[test]
    fn rollback_public_done_requires_both_live_and_sidecar_completion() {
        let mut progress = RollbackProgress::default();
        progress.started.push("gdm-password".into());
        progress.done.push("gdm-password".into());
        // Live file restored, sidecar backup NOT yet restored: must stay in
        // `started` and NOT appear in `public_done()` / `public_view().done`.
        assert!(!progress.surface_finished("gdm-password"));
        assert!(progress.public_done().is_empty());
        let view = progress.public_view();
        assert_eq!(view.started, vec!["gdm-password".to_string()]);
        assert!(view.done.is_empty());

        // Once sidecar backup is also marked done, the surface becomes complete.
        progress.done.push(sidecar_progress_id("gdm-password"));
        assert!(progress.surface_finished("gdm-password"));
        assert_eq!(progress.public_done(), vec!["gdm-password".to_string()]);
        assert_eq!(
            progress.public_view().done,
            vec!["gdm-password".to_string()]
        );
    }
}
