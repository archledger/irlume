// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-user template key: the AES-256-GCM key that [`crate::storage`] uses to
//! encrypt enrolled face templates at rest.
//!
//! The key is 32 random bytes, **TPM-sealed** (so `irlumed` can decrypt the
//! templates headlessly at the login greeter, no user interaction) and stored
//! root-only under `/var/lib/irlume/template-keys/<user>.json`. The same key may
//! also be **recovery-wrapped** under an Argon2id passphrase
//! ([`crate::recovery`]) and stored under `/var/lib/irlume/recovery/<user>.json`,
//! the manual backstop for when the TPM seal can no longer be satisfied
//! (Secure Boot off, TPM cleared, dbx/firmware PCR move, disk moved machines).
//!
//! Reliability note: like the keyring seal, the TPM-sealed key inherits PCR
//! fragility: after a dbx/firmware update the seal may stop unsealing, and face
//! auth then falls back to the password until `irlume recovery restore` (or a
//! re-enroll) re-binds the key to the current PCRs. Encrypting templates is the
//! security/reliability trade the operator opted into.

use crate::account::{Account, Record};
use crate::backend_enrollment::EnrollmentStore;
use crate::recovery::RecoveryEnvelope;
use crate::tpm;
use crate::{crypto, envelope::SealedEnvelope};
use irlume_common::{backend::Backend, Error, Result};
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const HYBRID: EnrollmentStore = EnrollmentStore::HYBRID;

/// Return the sealed-template-key directory used by this process so
/// diagnostics report the same location as key operations.
// The fallback goes through `state_dir()`, NOT the bare `STATE_DIR`
// constant, so one `IRLUME_STATE_DIR` moves the whole sandbox together.
// When these two resolved to the literal while the profile store honored
// the override, a sandboxed ROOT run reached back into live state: on
// 2026-08-05 a sandboxed `profiles forget-model` emptied the real
// /var/lib/irlume/template-keys and /var/lib/irlume/recovery, leaving an
// encrypted enrollment whose key no longer existed anywhere.
pub fn key_dir() -> PathBuf {
    std::env::var("IRLUME_TEMPLATE_KEY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| irlume_common::state_dir().join("template-keys"))
}

pub(crate) fn recovery_dir() -> PathBuf {
    std::env::var("IRLUME_RECOVERY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| irlume_common::state_dir().join("recovery"))
}

/// Outcome of a per-account operation bounded by a lock-acquisition deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedOutcome<T> {
    /// The per-account state lock was acquired within the deadline and the
    /// operation completed.
    Completed(T),
    /// Another thread or process held the per-account state lock for the full
    /// deadline.
    Contended,
}

/// Serializes one account's enrollment, template key, and recovery transitions
/// across processes. The lock file is created once per account and never
/// unlinked, so every process flocks the same inode; each call opens its own
/// file description (Linux flock binds to the open file description), which also
/// excludes sibling threads in this process.
pub(crate) struct UserStateLock(std::fs::File);

impl UserStateLock {
    /// Existing-state diagnostic acquisition: never creates, repairs or waits.
    #[cfg(any(test, feature = "ir-only-evaluation"))]
    pub(crate) fn try_acquire_read_only(user: &str) -> Result<Self> {
        Self::acquire_with_options(user, false, true)
    }

    /// Nonblocking acquisition of an existing per-account state lock without
    /// creating directories, creating the lock file, or settling replacements.
    /// Returns `Ok(None)` when the lock is currently held by another caller.
    pub(crate) fn try_read_only(user: &str) -> Result<Option<Self>> {
        Self::try_acquire_with_options(user, false, true)
    }

    #[cfg(test)]
    pub(crate) fn acquire_read_only(user: &str) -> Result<Self> {
        Self::read_only_in(HYBRID, user)
    }

    pub(crate) fn read_only_in(store: EnrollmentStore, user: &str) -> Result<Self> {
        let lock = Self::acquire_with_creation(user, false)?;
        store.require_available(user)?;
        Ok(lock)
    }

    /// The lock a write takes. Taking it first settles a replacement of
    /// the account's enrollment that a write left unfinished
    /// ([`crate::replacement::settle_interrupted`]), so the operation that
    /// takes it starts from a finished or undone replacement.
    pub(crate) fn acquire(user: &str) -> Result<Self> {
        Self::acquire_in(HYBRID, user, false)
    }

    /// [`Self::acquire`] for a load of the enrollment or the key: a
    /// replacement whose enrollment is published but whose removals fail
    /// is logged and left for the next acquisition, and the load goes on.
    pub(crate) fn acquire_for_load(user: &str) -> Result<Self> {
        Self::acquire_in(HYBRID, user, true)
    }

    pub(crate) fn acquire_in(store: EnrollmentStore, user: &str, loading: bool) -> Result<Self> {
        let lock = Self::acquire_raw(user)?;
        store.require_available(user)?;
        crate::replacement::settle_interrupted(store, user, loading)?;
        Ok(lock)
    }

    /// Try to acquire the per-account lock within `timeout` using nonblocking
    /// `flock(LOCK_EX | LOCK_NB)`. Returns `Ok(None)` if the lock remains
    /// contended until the deadline expires.
    pub(crate) fn try_acquire_in_bounded(
        store: EnrollmentStore,
        user: &str,
        loading: bool,
        timeout: std::time::Duration,
    ) -> Result<Option<Self>> {
        let deadline = std::time::Instant::now().checked_add(timeout);
        let mut retried = false;
        let lock = loop {
            if retried && deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                return Ok(None);
            }
            if let Some(lock) = Self::try_acquire_with_options(user, true, true)? {
                break lock;
            }
            let sleep = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    remaining.min(std::time::Duration::from_millis(20))
                }
                None => std::time::Duration::from_millis(20),
            };
            std::thread::sleep(sleep);
            retried = true;
        };
        if retried && deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Ok(None);
        }
        store.require_available(user)?;
        crate::replacement::settle_interrupted(store, user, loading)?;
        Ok(Some(lock))
    }

    pub(crate) fn acquire_raw(user: &str) -> Result<Self> {
        Self::acquire_with_creation(user, true)
    }

    fn acquire_with_creation(user: &str, create: bool) -> Result<Self> {
        Self::acquire_with_options(user, create, false)
    }

    fn acquire_with_options(user: &str, create: bool, nonblocking: bool) -> Result<Self> {
        Self::try_acquire_with_options(user, create, nonblocking)?.ok_or_else(|| {
            Error::Io(format!(
                "lock state transaction for '{user}': resource temporarily unavailable"
            ))
        })
    }

    fn try_acquire_with_options(
        user: &str,
        create: bool,
        nonblocking: bool,
    ) -> Result<Option<Self>> {
        let dir = key_dir().join(".locks");
        if create {
            let dir_existed = dir.try_exists().unwrap_or(false);
            if dir_existed {
                // `.locks` only holds advisory flock files; verify the existing
                // directory without following symlinks and without re-fsyncing
                // ancestors (so callers with a mode-0300 state_dir can still
                // acquire the lock before durable state writes run).
                #[cfg(unix)]
                {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(
                            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                        .open(&dir)
                        .map_err(|error| Error::Io(error.to_string()))?;
                }
            } else {
                irlume_common::create_dir_all_durable_mode(&dir, 0o700)
                    .map_err(|error| Error::Io(error.to_string()))?;
            }
        }
        let path = dir.join(format!(
            "{}.lock",
            irlume_common::sha256_hex(user.as_bytes())
        ));
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .write(create)
            .create(create)
            .truncate(false);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(
            libc::O_CLOEXEC | libc::O_NOFOLLOW | if nonblocking { libc::O_NONBLOCK } else { 0 },
        );
        let file = options
            .open(&path)
            .map_err(|error| Error::Io(format!("open state lock {}: {error}", path.display())))?;
        if !file
            .metadata()
            .map_err(|error| Error::Io(error.to_string()))?
            .file_type()
            .is_file()
        {
            return Err(Error::Io(format!(
                "state lock is not a regular file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        let operation = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
        #[cfg(unix)]
        // SAFETY: `file` owns this live descriptor and the returned guard keeps
        // it open for the whole state transaction.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
            let err = std::io::Error::last_os_error();
            if nonblocking && err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(Error::Io(format!(
                "lock state transaction {}: {err}",
                path.display(),
            )));
        }
        Ok(Some(Self(file)))
    }
}

impl Drop for UserStateLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: the guard still owns a valid descriptor throughout Drop.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn key_path(user: &str) -> PathBuf {
    key_dir().join(format!("{user}.json"))
}

pub fn recovery_path(user: &str) -> PathBuf {
    recovery_dir().join(format!("{user}.json"))
}

/// Whether a TPM device node (`/dev/tpmrm0` or `/dev/tpm0`) exists. This is a
/// fact about the device only; whether irlume seals with a TPM is
/// [`tpm_reachable`], which also counts an explicit transport.
pub fn tpm_available() -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(pin) = *TPM_PRESENT.lock().unwrap_or_else(|e| e.into_inner()) {
        return pin.present();
    }
    Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists()
}

/// Whether irlume has a TPM to seal and unseal with: `IRLUME_TCTI` names an
/// explicit transport in this process's environment (swtpm, or a device at
/// another path), or [`tpm_available`] finds a device node (#1458). It is
/// the one rule for template keys, wallet storage keys and the daemon's
/// start-up steps. When false, [`crate::storage`] keeps templates as
/// root-only plaintext (dev boxes, no-TPM hosts). When true and the TPM
/// cannot be reached, sealing fails with the TPM error instead.
///
/// The variable counts exactly when the TPM layer obeys it: a value that is
/// not UTF-8 is ignored there, and the default device transports are used,
/// so it is ignored here too.
pub fn tpm_reachable() -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(TpmPin::Host(present)) = *TPM_PRESENT.lock().unwrap_or_else(|e| e.into_inner()) {
        return present;
    }
    std::env::var("IRLUME_TCTI").is_ok() || tpm_available()
}

/// What a test pinned about the host's TPM.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy)]
pub(crate) enum TpmPin {
    /// A host with or without a TPM: both [`tpm_available`] and
    /// [`tpm_reachable`] answer this, whatever `IRLUME_TCTI` says. Tests that
    /// point `IRLUME_TCTI` at a transport that leads nowhere, only so that
    /// nothing reaches the host TPM by accident, pin `Host(false)` to take
    /// the no-TPM branch.
    Host(bool),
    /// Only whether a device node exists: [`tpm_reachable`] still counts
    /// `IRLUME_TCTI`, as in a release build.
    DeviceNode(bool),
}

#[cfg(any(test, feature = "test-support"))]
impl TpmPin {
    fn present(self) -> bool {
        match self {
            Self::Host(present) | Self::DeviceNode(present) => present,
        }
    }
}

/// What a test has pinned about the host's TPM ([`TpmPin`]), so that a test
/// stands for a host with or without one whatever this host has. Taken under
/// `testenv::ENV_LOCK` and cleared by the test that set it. Compiled for this
/// crate's own tests and, behind `test-support`, for a dependent crate's
/// tests; a release build has no override to reach.
#[cfg(any(test, feature = "test-support"))]
pub(crate) static TPM_PRESENT: std::sync::Mutex<Option<TpmPin>> = std::sync::Mutex::new(None);

/// The cross-crate view of the `TPM_PRESENT` override for dependent crates'
/// tests. Their test binaries link this crate without `cfg(test)`, so the
/// plain static is not compiled for them; the `test-support` feature is what
/// makes this module exist. No production behavior changes: with the feature
/// off the probe and the rule above run exactly as before, and nothing here
/// runs in a release build.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use super::TpmPin;

    /// Pins what [`super::tpm_available`] and [`super::tpm_reachable`] answer
    /// until dropped, then restores whatever override (if any) was in force.
    /// Restoring on drop, rather than a bare clear, keeps a panicking test
    /// from leaking its pin into the next test that shares the process.
    pub struct TpmPresence(Option<TpmPin>);

    impl TpmPresence {
        /// A host with (`true`) or without a TPM for the guard's life: both
        /// the device probe and the rule answer `present`, whatever
        /// `IRLUME_TCTI` says. Hold the crate env lock (`testenv::ENV_LOCK`,
        /// or the dependent crate's equivalent) across the guard, as the
        /// `TPM_PRESENT` override's own users do: the probe is process-global.
        pub fn force(present: bool) -> Self {
            Self::pin(TpmPin::Host(present))
        }

        /// Only whether a TPM device node exists, for the guard's life:
        /// [`super::tpm_reachable`] still counts an explicit `IRLUME_TCTI`
        /// transport, as in a release build (#1458). Hold the env lock as for
        /// [`Self::force`].
        pub fn device_node(present: bool) -> Self {
            Self::pin(TpmPin::DeviceNode(present))
        }

        fn pin(pin: TpmPin) -> Self {
            let previous = super::TPM_PRESENT
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace(pin);
            Self(previous)
        }
    }

    impl Drop for TpmPresence {
        fn drop(&mut self) {
            *super::TPM_PRESENT.lock().unwrap_or_else(|e| e.into_inner()) = self.0.take();
        }
    }
}

/// Whether a sealed template key exists for `user` (fails closed on dangling
/// symlinks or unreadable metadata rather than reporting absence).
pub fn has_key(user: &str) -> bool {
    crate::path_present(&key_path(user)).unwrap_or(true)
}

/// Why the next enrollment write for an account could not seal the new
/// template key it needs ([`new_key_seal_blocked`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealBlocked {
    /// The TPM's SHA-256 bank has no value for these literal policy PCRs
    /// (#1071).
    MissingBank(Vec<u32>),
    /// `IRLUME_PCRS` names these PCRs, which no literal seal can bind
    /// ([`tpm::unsupported_policy_pcrs`]): a configuration error (#1077).
    UnsupportedPcrs(Vec<u32>),
}

/// Why the next enrollment write for `user` would refuse at its seal, when it
/// would have to seal a new template key. `None`:
/// - on a host without a TPM;
/// - when the write would keep the account's sealed key (`reusable_key`; it
///   unseals under its own envelope's PCRs);
/// - when the provisioned pcrlock policy seals on this boot
///   ([`tpm::pcrlock_seals_here`]; [`tpm::seal`] tries it first, and a check
///   that cannot run counts as sealing, so the seal reports what it finds);
/// - when every literal policy PCR is one a seal can bind and has a SHA-256
///   value.
///
/// The bank is read only in the last case.
///
/// # Errors
/// Returns an error when the SHA-256 bank cannot be read.
pub fn new_key_seal_blocked(user: &str) -> Result<Option<SealBlocked>> {
    HYBRID.new_key_seal_blocked(user)
}

impl EnrollmentStore {
    /// Check the seal needed to start a new enrollment.
    ///
    /// # Errors
    /// Returns pending-removal or TPM readiness errors.
    pub fn new_key_seal_blocked(self, user: &str) -> Result<Option<SealBlocked>> {
        self.require_available(user)?;
        if !tpm_reachable() {
            return Ok(None);
        }
        let key_present =
            crate::path_present(&self.key_path(user)).map_err(|e| Error::Io(e.to_string()))?;
        new_key_seal_blocked_with(
            key_present && !key_is_for_another_account(self, user, &mut Account::new(user)),
            || tpm::pcrlock_seals_here().unwrap_or(true),
            tpm::unsupported_policy_pcrs,
            tpm::pcr_bank_readiness,
        )
    }
}

#[cfg(test)]
fn reusable_key(user: &str) -> bool {
    has_key(user) && !key_is_for_another_account(HYBRID, user, &mut Account::new(user))
}

fn new_key_seal_blocked_with(
    reuses_key: bool,
    pcrlock_seals: impl FnOnce() -> bool,
    unsupported: impl FnOnce() -> Vec<u32>,
    readiness: impl FnOnce() -> Result<tpm::PcrBankReadiness>,
) -> Result<Option<SealBlocked>> {
    if reuses_key || pcrlock_seals() {
        return Ok(None);
    }
    let unsupported = unsupported();
    if !unsupported.is_empty() {
        return Ok(Some(SealBlocked::UnsupportedPcrs(unsupported)));
    }
    Ok(match readiness()? {
        tpm::PcrBankReadiness::Missing(pcrs) => Some(SealBlocked::MissingBank(pcrs)),
        tpm::PcrBankReadiness::Ready(_) | tpm::PcrBankReadiness::Unextended(_) => None,
    })
}

/// Whether `user`'s sealed template key was recorded for another uid
/// ([`crate::account`]), as `account` resolves it; `false` when there is no
/// key or it cannot be read.
pub(crate) fn key_is_for_another_account(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
) -> bool {
    SealedEnvelope::load(&store.key_path(user))
        .is_ok_and(|env| matches!(account.owner(env.uid), crate::account::Owner::Other { .. }))
}

/// Whether `user`'s sealed template key records no uid while its recovery
/// envelope records one that `account` resolves as another account's. A
/// recovery setup wraps the key as it is and records the uid it was set up
/// for, so for a key an earlier release sealed without a uid the envelope
/// names the account the key belongs to. Only the envelope's `uid` field is
/// read; nothing is unwrapped. `Ok(false)` when the key records a uid or
/// cannot be read, and when no recovery envelope is stored.
///
/// # Errors
///
/// [`Error::Policy`] when the key records no uid and a recovery envelope is
/// stored but cannot be read or parsed: it may name another account, so
/// the write that asks is refused rather than reusing the key, or replacing
/// it, which would remove the envelope and the added-camera store. The
/// message names `irlume recovery forget` only when that command removes
/// what is at the recovery path ([`recovery_forget_removes`]), and
/// otherwise says to move the path away.
pub(crate) fn unbound_key_has_another_accounts_recovery(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
) -> Result<bool> {
    if !SealedEnvelope::load(&store.key_path(user)).is_ok_and(|env| env.uid.is_none()) {
        return Ok(false);
    }
    let envelope = stored_recovery(store, user).map_err(|e| {
        let path = store.recovery_path(user);
        let next_step = if recovery_forget_removes(&path) {
            format!(
                "remove it with `irlume recovery forget`, or move {} away",
                path.display()
            )
        } else {
            format!(
                "{} is not a file that `irlume recovery forget` removes, so move it away",
                path.display()
            )
        };
        Error::Policy(format!(
            "the recovery envelope stored for '{user}' cannot be read ({e}), so it cannot show \
             whether the template key it wraps is this account's, and nothing was written; \
             {next_step}"
        ))
    })?;
    Ok(envelope
        .is_some_and(|env| matches!(account.owner(env.uid), crate::account::Owner::Other { .. })))
}

/// Whether the refusal over an unreadable recovery envelope at `path` names
/// `irlume recovery forget` as the next step: for a regular file, or a
/// symbolic link, FIFO, socket, or device, which [`forget_recovery_in`]
/// removes. It leaves a directory in place, so that refusal says to move
/// the path away instead.
fn recovery_forget_removes(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| !metadata.is_dir())
}

/// Whether a recovery envelope exists for `user`.
pub fn has_recovery(user: &str) -> bool {
    recovery_path(user).exists()
}

/// The template key for `user`, generating and TPM-sealing a fresh one if none
/// exists. Used on the write path ([`crate::storage::save`]).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn ensure_key(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    let _state = UserStateLock::acquire(user)?;
    ensure_key_unlocked(user)
}

/// A sealed key recorded for another uid is an error here: only an
/// enrollment write replaces it ([`ensure_enrollment_key_unlocked`]).
pub(crate) fn ensure_key_unlocked(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure_key_with(
        user,
        &mut Account::new(user),
        None,
        load_key_unmoved_as,
        move_kept_key,
        reseal_key_unlocked,
    )
    .map(|key| key.key)
}

/// Whether an unsealed template key is another account's by the records
/// coupled to it, given the user, the key and the enrollment write's view of
/// the account ([`crate::storage`] reads the enrollment under the key). An
/// error, a coupled record that cannot be read, refuses the write.
pub(crate) type KeyIsAnotherAccounts<'f> =
    &'f dyn Fn(&str, &[u8], &mut Account<'_>) -> Result<bool>;

/// The key an enrollment write encrypts under: [`ensure_key_unlocked`],
/// except that a sealed key recorded for another uid is replaced, and so is
/// one that `is_other` finds is another account's: it opens an enrollment
/// recorded for another uid (a key an earlier release sealed without a uid,
/// under which that account's enrollment recorded its own), or neither it
/// nor that enrollment records a uid and its recovery envelope records
/// another ([`unbound_key_has_another_accounts_recovery`]). The enrollment
/// written with it replaces that account's enrollment, so the account gets a
/// key of its own. Nothing else replaces it, and an error from `is_other`
/// refuses the write with nothing replaced. The replacement is final only
/// once that enrollment is published: the write settles it with
/// [`WriteKey::settle`], which removes the replaced key's recovery envelope
/// and the replaced enrollment's added-camera store. `account` is the enrollment write's view of the account, so the key is
/// chosen against the uid the enrollment is written for. The key is checked
/// on a load that writes nothing, and only a key the write keeps moves to a
/// stronger TPM policy or onto irlume's DA-exempt storage key
/// ([`move_kept_key`]).
pub(crate) fn ensure_enrollment_key_unlocked(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    is_other: KeyIsAnotherAccounts<'_>,
) -> Result<WriteKey> {
    ensure_key_in(
        store,
        user,
        account,
        Some(is_other),
        |user, account| load_in(store, user, account, KeyLoadPolicy::Keep),
        |user, key| move_kept_in(store, user, key),
        |user, key, uid| reseal_in(store, user, key, uid),
    )
}

/// The key an added-camera store write encrypts under
/// ([`crate::multi_camera::production_key_for`]): [`ensure_key`], except that
/// an existing key that `is_other` finds is another account's, the check an
/// enrollment write makes ([`ensure_enrollment_key_unlocked`]), is refused.
/// The store is encrypted under the key of the enrollment beside it and only
/// an enrollment write replaces a key, so the store write is refused with
/// nothing written; `irlume enroll` then gives the account a key of its own
/// and removes the replaced enrollment's store. A key sealed for another uid
/// is refused by the unseal, as in [`ensure_key`]. The key is checked on a
/// load that writes nothing, and moves to a stronger TPM policy or onto
/// irlume's DA-exempt storage key ([`move_kept_key`]) only once the check
/// found it is the account's, so a refused write leaves the key file as it
/// was.
///
/// # Errors
///
/// Returns the lock, unseal or seal error, the refusal of a key sealed for
/// another uid, an error from `is_other`, or [`Error::Policy`] when
/// `is_other` finds the key is another account's.
pub(crate) fn ensure_camera_store_key(
    user: &str,
    is_other: KeyIsAnotherAccounts<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    with_camera_store_key(HYBRID, user, is_other, |key, _| Ok(key))
}

/// Finish key-dependent preparation before releasing the account lock. The
/// callback may retain envelope context but must not reacquire the state lock.
pub(crate) fn with_camera_store_key<R>(
    store: EnrollmentStore,
    user: &str,
    is_other: KeyIsAnotherAccounts<'_>,
    finish: impl FnOnce(Zeroizing<Vec<u8>>, &UserStateLock) -> Result<R>,
) -> Result<R> {
    let _state = UserStateLock::acquire_in(store, user, false)?;
    let key = camera_store_key_in(
        store,
        user,
        &mut Account::new(user),
        is_other,
        |user, account| load_in(store, user, account, KeyLoadPolicy::Keep),
        |user, key| move_kept_in(store, user, key),
        |user, key, uid| reseal_in(store, user, key, uid),
    )?;
    finish(key, &_state)
}

/// [`ensure_camera_store_key`] once the user state lock is held, with the
/// unseal (`load`, which must write nothing), the move of a kept key to a
/// stronger policy (`move_kept`) and the seal (`reseal`) passed in. A key
/// sealed here, because none was stored, is the account's own and is not
/// checked.
#[cfg(test)]
pub(crate) fn camera_store_key_with(
    user: &str,
    account: &mut Account<'_>,
    is_other: KeyIsAnotherAccounts<'_>,
    load: impl FnMut(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    camera_store_key_in(HYBRID, user, account, is_other, load, move_kept, reseal)
}

fn camera_store_key_in(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    is_other: KeyIsAnotherAccounts<'_>,
    mut load: impl FnMut(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    if !crate::path_present(&store.key_path(user)).map_err(|e| Error::Io(e.to_string()))? {
        return ensure_key_in(store, user, account, None, load, |_, _| {}, reseal)
            .map(|key| key.key);
    }
    let key = load(user, account)?;
    if is_other(user, &key, account)? {
        return Err(Error::Policy(format!(
            "the template key of '{user}' belongs to another uid (the enrollment it opens, or \
             its recovery envelope, records one), so no added-camera store is written under it; \
             run `irlume enroll` to enroll again"
        )));
    }
    move_kept(user, &key);
    Ok(key)
}

/// The template key an enrollment write encrypts under.
pub(crate) struct WriteKey {
    key: Zeroizing<Vec<u8>>,
    /// The sealed key of another uid that this one replaced, set aside
    /// until the enrollment write under the new key is settled.
    replaced: Option<ReplacedKey>,
}

/// The envelope file of a template key sealed for another uid, as it was
/// before a new key replaced it. Setting it aside records the replacement
/// durably first ([`crate::replacement`]), so a write that stops part way
/// is settled the next time the account's state lock is taken.
struct ReplacedKey {
    store: EnrollmentStore,
    user: String,
    envelope: Vec<u8>,
}

impl ReplacedKey {
    fn set_aside(store: EnrollmentStore, user: &str) -> Result<Self> {
        let envelope = std::fs::read(store.key_path(user)).map_err(|e| Error::Io(e.to_string()))?;
        crate::replacement::begin(store, user, Some(&envelope))?;
        Ok(Self {
            store,
            user: user.to_owned(),
            envelope,
        })
    }

    /// Put the replaced key's envelope back in place of the new key; the
    /// record of the replacement then goes.
    fn put_back(self, why: &str) -> Result<()> {
        irlume_common::write_0600_atomic(&self.store.key_path(&self.user), &self.envelope)
            .map_err(|e| {
                Error::Io(format!(
                    "{why}, and the template key it replaced could not be put back ({e}); its \
                 recovery envelope is kept"
                ))
            })?;
        crate::replacement::undo(self.store, &self.user)
    }
}

impl WriteKey {
    /// A key the write uses as it is: nothing to settle.
    pub(crate) fn kept(key: Zeroizing<Vec<u8>>) -> Self {
        Self {
            key,
            replaced: None,
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.key
    }

    /// Whether this key replaces another uid's: the enrollment written under
    /// it replaces that account's enrollment.
    pub(crate) fn replaces_another(&self) -> bool {
        self.replaced.is_some()
    }

    /// Finish or undo a replacement by how the enrollment write under this
    /// key went (`published`: what the write made visible, `None` when it
    /// published nothing). Published and durable: the replaced key's
    /// recovery envelope, which can only restore that key, and the replaced
    /// enrollment's added-camera store are removed
    /// ([`crate::replacement::finish`]). Not published: the replaced key goes
    /// back, so the failed write leaves the other account's key, enrollment
    /// and recovery envelope as they were. Visible but not durable: the new
    /// key stays and so do the recovery envelope and the store, since a
    /// power loss may bring the replaced enrollment back; the record of the
    /// replacement stays too, and the next acquisition of the state lock
    /// settles it ([`crate::replacement::settle_interrupted`]).
    pub(crate) fn settle(self, published: Option<&irlume_common::AtomicWrite>) -> Result<()> {
        let Some(replaced) = self.replaced else {
            return Ok(());
        };
        match published {
            Some(irlume_common::AtomicWrite::Durable) => {
                crate::replacement::finish(replaced.store, &replaced.user)
            }
            Some(irlume_common::AtomicWrite::VisibleNotDurable(_)) => Ok(()),
            None => replaced.put_back("the enrollment was not written"),
        }
    }
}

/// [`ensure_key_unlocked`] with the unseal (`load`), the move of a kept key
/// to a stronger policy (`move_kept`) and the seal (`reseal`) passed in.
/// Only with `replace_other` (an enrollment write's [`KeyIsAnotherAccounts`])
/// is a key replaced: one sealed for another uid, or one that
/// `replace_other` finds is another account's. It is set aside first, as
/// `load` found it (`load` writes nothing): a failed seal or round trip puts
/// it back, and the enrollment write settles the rest ([`WriteKey::settle`]).
/// An existing key moves only once it is kept, after that check, so neither
/// a refused write nor a replacement moves another account's key.
pub(crate) fn ensure_key_with(
    user: &str,
    account: &mut Account<'_>,
    replace_other: Option<KeyIsAnotherAccounts<'_>>,
    load: impl FnMut(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<WriteKey> {
    ensure_key_in(
        HYBRID,
        user,
        account,
        replace_other,
        load,
        move_kept,
        reseal,
    )
}

fn ensure_key_in(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    replace_other: Option<KeyIsAnotherAccounts<'_>>,
    mut load: impl FnMut(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<WriteKey> {
    let mut replaced = None;
    if crate::path_present(&store.key_path(user)).map_err(|e| Error::Io(e.to_string()))? {
        match (load(user, account), replace_other) {
            (Ok(key), Some(is_other)) => {
                if !is_other(user, &key, account)? {
                    move_kept(user, &key);
                    return Ok(WriteKey::kept(key));
                }
                replaced = Some(ReplacedKey::set_aside(store, user)?);
            }
            (Ok(key), None) => {
                move_kept(user, &key);
                return Ok(WriteKey::kept(key));
            }
            (Err(_), Some(_)) if account.found_other() => {
                replaced = Some(ReplacedKey::set_aside(store, user)?);
            }
            (Err(error), _) => return Err(error),
        }
    }
    let uid = match account.uid_to_record(Record::TemplateKey, None) {
        Ok(uid) => uid,
        Err(error) => {
            if let Some(replaced) = replaced {
                replaced.put_back(&error.to_string())?;
            }
            return Err(error);
        }
    };
    let key = crypto::generate_key();
    let sealed = reseal(user, &key, uid)
        .and_then(|()| load(user, account))
        .and_then(|persisted| {
            if persisted.as_slice() == key.as_slice() {
                Ok(persisted)
            } else {
                Err(Error::Policy(
                    "new template key failed persisted TPM round-trip; enrollment was not written"
                        .into(),
                ))
            }
        });
    match (sealed, replaced) {
        (Ok(key), replaced) => Ok(WriteKey { key, replaced }),
        (Err(error), Some(replaced)) => {
            replaced.put_back(&error.to_string())?;
            Err(error)
        }
        (Err(error), None) => Err(error),
    }
}

/// The unsealed template key as the TPM seam returns it: zeroized on drop.
pub type UnsealedKey = Zeroizing<Vec<u8>>;

/// The key resolver for reads: `user`'s existing template key, unsealed
/// read-only, or `None` on a host without a TPM. It never mints a key, never
/// rewrites the key envelope and never persists a storage root key, so a
/// read cannot create key state for an account whose key is gone (ADR-0024
/// §4.3). With no key sealed it fails before opening the TPM. Minting stays
/// on the write paths, under the user state lock ([`ensure_key`]).
///
/// # Errors
/// Returns an error when no key is sealed for `user`, or when the unseal
/// fails.
pub(crate) fn existing_key_read_only(user: &str) -> Result<Option<UnsealedKey>> {
    if !tpm_reachable() {
        return Ok(None);
    }
    load_key_read_only_unlocked(user).map(Some)
}

/// Lends the account template key to the readers of one authentication
/// request (ADR-0025). Implementations unseal at most once per request and
/// lend a borrow, never a copy.
pub trait TemplateKeySource {
    /// The key for `user`'s encrypted stores: `None` on a host without a
    /// TPM (encrypted stores then fail closed in the readers).
    ///
    /// # Errors
    /// Returns the unseal error when the key cannot be obtained.
    fn template_key(&mut self, user: &str) -> Result<Option<&[u8]>>;
}

/// One request's template key: adopted from the enrollment load when that
/// load unsealed, or unsealed lazily on the request's first encrypted read
/// (a legacy plaintext primary beside an encrypted secondary). Holds the one
/// memlocked `Zeroizing` allocation the unseal produced and drops it, and
/// so zeroizes it, with the request.
pub struct RequestTemplateKey {
    /// `Some` once the request resolved its key, even to "none available",
    /// bound to the account it was resolved for.
    resolved: Option<(String, Option<UnsealedKey>)>,
    unseals: usize,
    unseal: Box<Unsealer>,
}

/// Resolves the key for a user when the request first needs it.
type Unsealer = dyn FnMut(&str) -> Result<Option<UnsealedKey>> + Send;

impl Default for RequestTemplateKey {
    fn default() -> Self {
        Self::production()
    }
}

impl std::fmt::Debug for RequestTemplateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestTemplateKey")
            .field(
                "held",
                &self.resolved.as_ref().is_some_and(|(_, key)| key.is_some()),
            )
            .field("unseals", &self.unseals)
            .finish()
    }
}

impl RequestTemplateKey {
    /// A source that unseals read-only through the TPM when a key is first
    /// needed, and lends nothing on a host without a TPM.
    #[must_use]
    pub fn production() -> Self {
        Self::for_store(HYBRID)
    }

    /// A request key source that never loads from the other backend.
    #[must_use]
    pub fn for_store(store: EnrollmentStore) -> Self {
        Self::with_unsealer(move |user| {
            store.require_available(user)?;
            if !tpm_reachable() {
                return Ok(None);
            }
            load_in(
                store,
                user,
                &mut Account::new(user),
                KeyLoadPolicy::ReadOnly,
            )
            .map(Some)
        })
    }

    /// A source with an injected unsealer (tests count and script it).
    pub fn with_unsealer(
        unseal: impl FnMut(&str) -> Result<Option<UnsealedKey>> + Send + 'static,
    ) -> Self {
        Self {
            resolved: None,
            unseals: 0,
            unseal: Box::new(unseal),
        }
    }

    /// Adopt the key another loader in this request already unsealed for
    /// `user`, so no later reader unseals again. `None` leaves the lazy
    /// path in place.
    pub fn adopt(&mut self, user: &str, key: Option<UnsealedKey>) {
        if key.is_some() {
            self.resolved = Some((user.to_owned(), key));
        }
    }

    /// Forget the key (zeroized on drop). Called when the request ends.
    pub fn clear(&mut self) {
        self.resolved = None;
        self.unseals = 0;
    }

    /// How many times this source unsealed through its unsealer.
    #[must_use]
    pub fn unseals(&self) -> usize {
        self.unseals
    }

    /// Whether a key is currently held.
    #[must_use]
    pub fn holds_key(&self) -> bool {
        self.resolved.as_ref().is_some_and(|(_, key)| key.is_some())
    }
}

impl TemplateKeySource for RequestTemplateKey {
    fn template_key(&mut self, user: &str) -> Result<Option<&[u8]>> {
        match &self.resolved {
            // One resolution per request, whatever it found: a host without
            // a TPM is not asked again either.
            Some((owner, _)) if owner == user => {}
            // A request serves one account. A store that names another
            // owner does not borrow this account's key; it fails closed as
            // the per-read resolution did.
            Some((owner, _)) => {
                return Err(Error::Policy(format!(
                    "the request holds '{owner}'s template key; '{user}'s store cannot borrow it"
                )));
            }
            None => {
                self.unseals += 1;
                let key = (self.unseal)(user)?;
                self.resolved = Some((user.to_owned(), key));
            }
        }
        Ok(self
            .resolved
            .as_ref()
            .and_then(|(_, key)| key.as_deref().map(Vec::as_slice)))
    }
}

/// Unseal the existing template key for `user`. Errors if none is sealed (the
/// caller must NOT generate one here; that would orphan already-encrypted data).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn load_key(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    let _state = UserStateLock::acquire_for_load(user)?;
    load_key_unlocked(user)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyLoadPolicy {
    Upgrade,
    /// The normal unseal, never followed by a move to a stronger policy: an
    /// authentication request unseals the key at most once (ADR-0025), and
    /// the move round-trip unseals the new envelope. A write that checks
    /// whose key it is loads it so too, and moves only a key it keeps
    /// ([`move_kept_key`]).
    Keep,
    ReadOnly,
}

pub(crate) fn load_key_unlocked(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    load_key_as(user, &mut Account::new(user))
}

/// [`load_key_unlocked`], resolving the account through `account`.
pub(crate) fn load_key_as(user: &str, account: &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>> {
    load_key_with(
        user,
        account,
        KeyLoadPolicy::Upgrade,
        tpm::unseal,
        tpm::move_available,
        tpm::seal,
    )
}

/// The key for an authentication request: caller holds the user state lock.
/// Never moves the envelope to a stronger policy, which would unseal the key
/// a second time inside the request (ADR-0025); irlumed does that at startup
/// ([`move_to_stronger_policy`]). Resolves the account through `account`.
#[cfg(test)]
pub(crate) fn load_key_for_authentication_as(
    user: &str,
    account: &mut Account<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    load_key_unmoved_as(user, account)
}

/// [`load_key_as`] without the move to a stronger policy: the key file is
/// only read. A write that checks whether the key is the account's loads it
/// this way and moves only a key it keeps ([`move_kept_key`]), so a write
/// refused over the key leaves the key file as it was.
pub(crate) fn load_key_unmoved_as(
    user: &str,
    account: &mut Account<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    load_key_with(
        user,
        account,
        KeyLoadPolicy::Keep,
        tpm::unseal,
        tpm::move_available,
        tpm::seal,
    )
}

/// Move `user`'s template key, unsealed as `key` by [`load_key_unmoved_as`]
/// and kept by the write that loaded it, as a load through [`load_key_as`]
/// does: to a strictly stronger TPM policy, or onto irlume's DA-exempt
/// storage key, when one is available ([`move_to_stronger_policy`]). Best
/// effort, keeping the uid the key records, and never failing the write.
/// The caller holds the user state lock it loaded the key under, so the
/// envelope read here is the one `key` was unsealed from.
pub(crate) fn move_kept_key(user: &str, key: &[u8]) {
    move_kept_in(HYBRID, user, key);
}

pub(crate) fn move_kept_in(store: EnrollmentStore, user: &str, key: &[u8]) {
    move_kept_at(
        store.backend(),
        user,
        store.key_path(user),
        key,
        tpm::move_available,
        tpm::unseal,
        tpm::seal,
    );
}

/// [`move_kept_key`] with the TPM calls passed in.
#[cfg(test)]
pub(crate) fn move_kept_key_with(
    user: &str,
    key: &[u8],
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    unseal: impl FnOnce(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) {
    move_kept_at(
        Backend::Hybrid,
        user,
        key_path(user),
        key,
        move_available,
        unseal,
        seal,
    );
}

fn move_kept_at(
    backend: Backend,
    user: &str,
    path: PathBuf,
    key: &[u8],
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    unseal: impl FnOnce(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) {
    if let Ok(env) = SealedEnvelope::load(&path) {
        let publication = TemplatePublication {
            backend,
            user,
            path: &path,
        };
        move_best_effort(publication, &env, key, move_available, unseal, seal);
    }
}

/// Move `user`'s template key to a better envelope when one is available
/// (ADR-0034 §3.3): a strictly stronger TPM policy (a signed Tier 1
/// envelope an earlier release wrote, or a literal one after a pcrlock
/// policy covering a firmware-measured PCR was provisioned), or irlume's
/// DA-exempt storage key in place of the original one once irlumed has
/// persisted it, so that a TPM lockout no longer stops the key. irlumed
/// calls this at startup, after the step that persists that key, off every
/// authentication request. With no move available it reads only the
/// envelope, the policy files and the storage-key record; otherwise it
/// unseals the key once, seals it through the ladder, keeps the new
/// envelope only if it gains a stronger policy or the DA-exempt key and
/// loses neither, and unseals it to the same key before it replaces the old
/// one. `Some` with what the move gained.
///
/// A key under the original storage key whose handle is free or another
/// stack's (a retired key, and an older envelope that came back) is unsealed
/// through a transient derivation of the original key, which only this
/// start-up move does while the DA-exempt key is persisted
/// (`tpm::unseal_for_move`); nothing is persisted for it.
///
/// # Errors
/// Returns the lock, envelope, unseal, seal, round-trip or save error; the
/// envelope is then left as it was.
pub fn move_to_stronger_policy(user: &str) -> Result<Option<tpm::MoveGain>> {
    HYBRID.move_template_key(user)
}

impl EnrollmentStore {
    /// Move the key for this store to a stronger policy when one is available.
    ///
    /// # Errors
    /// As [`move_to_stronger_policy`].
    pub fn move_template_key(self, user: &str) -> Result<Option<tpm::MoveGain>> {
        self.require_available(user)?;
        match std::fs::symlink_metadata(self.key_path(user)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e.to_string())),
        }
        let _state = UserStateLock::acquire_in(self, user, false)?;
        crate::storage::reject_if_pending_scoped_deletion(self, user)?;
        move_at(
            self.backend(),
            user,
            self.key_path(user),
            tpm::unseal_for_move,
            tpm::move_available,
            tpm::seal,
        )
    }

    /// Like [`Self::move_template_key`], but bounds waiting on the per-account
    /// state lock by `timeout` so daemon startup maintenance cannot hang behind
    /// a held lock.
    ///
    /// # Errors
    /// As [`move_to_stronger_policy`].
    pub fn try_move_template_key_bounded(
        self,
        user: &str,
        timeout: std::time::Duration,
    ) -> Result<BoundedOutcome<Option<tpm::MoveGain>>> {
        self.require_available(user)?;
        match std::fs::symlink_metadata(self.key_path(user)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BoundedOutcome::Completed(None));
            }
            Err(e) => return Err(Error::Io(e.to_string())),
        }
        let Some(_state) = UserStateLock::try_acquire_in_bounded(self, user, false, timeout)?
        else {
            return Ok(BoundedOutcome::Contended);
        };
        crate::storage::reject_if_pending_scoped_deletion(self, user)?;
        move_at(
            self.backend(),
            user,
            self.key_path(user),
            tpm::unseal_for_move,
            tpm::move_available,
            tpm::seal,
        )
        .map(BoundedOutcome::Completed)
    }
}

/// [`move_to_stronger_policy`] with the TPM calls passed in. Unlike the
/// best-effort move in [`load_key_with`], a failed seal, round trip or save
/// is an error, so irlumed can say the key stayed where it was.
#[cfg(test)]
fn move_with(
    user: &str,
    unseal: impl FnMut(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) -> Result<Option<tpm::MoveGain>> {
    move_at(
        Backend::Hybrid,
        user,
        key_path(user),
        unseal,
        move_available,
        seal,
    )
}

fn move_at(
    backend: Backend,
    user: &str,
    path: PathBuf,
    mut unseal: impl FnMut(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) -> Result<Option<tpm::MoveGain>> {
    let env = SealedEnvelope::load(&path)?;
    if !move_available(&env) {
        return Ok(None);
    }
    // A key sealed for another uid is not unsealed, and not moved. A move
    // changes the policy and the storage key only: a key an earlier release
    // sealed without a uid keeps none, since the name may no longer resolve
    // to the account whose enrollment the key opens; that enrollment's next
    // write records it.
    Account::new(user).require(Record::TemplateKey, env.uid)?;
    let key = unseal(&env)?;
    let mut candidate = seal(&key)?;
    candidate.uid = env.uid;
    let Some(gain) = tpm::move_gain(&candidate, &env) else {
        return Ok(None);
    };
    check_round_trip(&candidate, &key, unseal)?;
    publish_move(
        TemplatePublication {
            backend,
            user,
            path: &path,
        },
        &candidate,
        gain,
    )?;
    Ok(Some(gain))
}

/// Unseal `candidate`, the envelope a move sealed `key` into, and compare.
/// `tpm::seal` unseals only a pcrlock candidate before it returns it, never
/// the literal PCR seal, and a candidate that does not give `key` back must
/// not replace an envelope that does (ADR-0034 §3.3).
fn check_round_trip(
    candidate: &SealedEnvelope,
    key: &[u8],
    unseal: impl FnOnce(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<()> {
    if unseal(candidate)?.as_slice() != key {
        return Err(Error::Tpm(
            "the new envelope does not unseal to the same template key".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct TemplatePublication<'a> {
    backend: Backend,
    user: &'a str,
    path: &'a Path,
}

/// Write `candidate`, the moved template key envelope, in its namespace. Once
/// the new envelope is visible the move happened, even when syncing the
/// directory failed: an error here must mean the old one is still in place.
/// A power loss may bring the old envelope back, which unseals too.
fn publish_move(
    publication: TemplatePublication<'_>,
    candidate: &SealedEnvelope,
    gain: tpm::MoveGain,
) -> Result<()> {
    let TemplatePublication {
        backend,
        user,
        path,
    } = publication;
    if let irlume_common::AtomicWrite::VisibleNotDurable(e) = crate::storage_key::publish_envelope(
        path,
        crate::storage_key::EnvelopeScope::Template(backend),
        user,
        candidate,
    )? {
        eprintln!(
            "irlume: moved the template key of '{user}' to {}, but syncing its directory \
             failed ({e}); after a power loss the previous envelope, which still unseals, may \
             come back",
            gain.describe()
        );
    }
    set_0600(path);
    Ok(())
}

/// Caller holds the existing user state lock. Never upgrades the envelope or
/// initializes a persistent TPM storage root key.
pub(crate) fn load_key_read_only_unlocked(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    load_key_read_only_as(user, &mut Account::new(user))
}

/// [`load_key_read_only_unlocked`], resolving the account through `account`.
pub(crate) fn load_key_read_only_as(
    user: &str,
    account: &mut Account<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    load_key_with(
        user,
        account,
        KeyLoadPolicy::ReadOnly,
        tpm::unseal_read_only,
        tpm::move_available,
        tpm::seal,
    )
}

pub(crate) fn load_key_with(
    user: &str,
    account: &mut Account<'_>,
    policy: KeyLoadPolicy,
    unseal: impl FnMut(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) -> Result<Zeroizing<Vec<u8>>> {
    load_at(HYBRID, user, account, policy, unseal, move_available, seal)
}

pub(crate) fn load_in(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    policy: KeyLoadPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    let unseal = if policy == KeyLoadPolicy::ReadOnly {
        tpm::unseal_read_only
    } else {
        tpm::unseal
    };
    load_at(
        store,
        user,
        account,
        policy,
        unseal,
        tpm::move_available,
        tpm::seal,
    )
}

fn load_at(
    store: EnrollmentStore,
    user: &str,
    account: &mut Account<'_>,
    policy: KeyLoadPolicy,
    mut unseal: impl FnMut(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) -> Result<Zeroizing<Vec<u8>>> {
    let path = store.key_path(user);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Policy(format!(
                "no template key sealed for '{user}'"
            )));
        }
        Err(e) => return Err(Error::Io(e.to_string())),
    }
    let env = SealedEnvelope::load(&path)?;
    if store != HYBRID && env.uid.is_none() {
        return Err(Error::Policy(
            "LiteRT template key has no account UID".into(),
        ));
    }
    // A key sealed for another uid is never unsealed (the account's
    // enrollment then reads as absent; see `storage`).
    account.require(Record::TemplateKey, env.uid)?;
    let key = unseal(&env)?;
    // Best-effort move (mirrors keyring::reseal_password): if a strictly
    // stronger policy is available than the one this key was sealed under
    // (pcrlock provisioned since, or a signed Tier 1 envelope from an earlier
    // release), or the key is under the original storage key while irlume's
    // DA-exempt key is persisted (ADR-0034 §3.3), re-seal the key with no
    // re-enroll. Not on a `Keep` load: an authentication request's, since the
    // move's round trip unseals again, or a write's, which moves the key only
    // once it has found the key is the account's (`move_kept_key`). The check
    // short-circuits to a no-op once the envelope has nothing to gain. Never
    // fail the load on it: the key unsealed fine and the old envelope stays
    // usable. The move keeps the uid the key records, or none (see
    // `move_with`).
    if policy == KeyLoadPolicy::Upgrade {
        let publication = TemplatePublication {
            backend: store.backend(),
            user,
            path: &path,
        };
        move_best_effort(publication, &env, &key, move_available, unseal, seal);
    }
    Ok(key)
}

/// Move `key`, the template key unsealed from `env`, to a
/// better envelope when one is available, keeping the uid `env` records:
/// the steps of [`move_at`]. Best effort: a failed seal, round trip or
/// save, or a candidate that gains nothing, leaves `env` in place.
fn move_best_effort(
    publication: TemplatePublication<'_>,
    env: &SealedEnvelope,
    key: &[u8],
    move_available: impl FnOnce(&SealedEnvelope) -> bool,
    unseal: impl FnOnce(&SealedEnvelope) -> Result<Zeroizing<Vec<u8>>>,
    seal: impl FnOnce(&[u8]) -> Result<SealedEnvelope>,
) {
    if !move_available(env) {
        return;
    }
    let Ok(mut candidate) = seal(key) else {
        return;
    };
    candidate.uid = env.uid;
    if let Some(gain) = tpm::move_gain(&candidate, env) {
        if check_round_trip(&candidate, key, unseal).is_ok() {
            // A failed write leaves `env` in place, which still unseals.
            let _ = publish_move(publication, &candidate, gain);
        }
    }
}

/// (Re-)seal `key` for `user` against the current TPM PCR policy and persist it.
/// Used at first enrollment and by recovery-restore to re-bind after a PCR move.
/// A re-seal keeps the uid the sealed key it overwrites records, and is
/// refused, with the key left as it is, when the account now resolves to
/// another uid or to no account ([`crate::account`]).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn reseal_key(user: &str, key: &[u8]) -> Result<()> {
    let _state = UserStateLock::acquire(user)?;
    // A key that cannot be read has no uid to keep, and is overwritten.
    let existing = SealedEnvelope::load(&key_path(user))
        .ok()
        .and_then(|env| env.uid);
    let uid = Account::new(user).uid_to_record(Record::TemplateKey, existing)?;
    reseal_key_unlocked(user, key, uid)
}

/// Seal `key` for `user`, recording `uid` as the account it belongs to.
fn reseal_key_unlocked(user: &str, key: &[u8], uid: Option<u32>) -> Result<()> {
    reseal_in(HYBRID, user, key, uid)
}

fn reseal_in(store: EnrollmentStore, user: &str, key: &[u8], uid: Option<u32>) -> Result<()> {
    if key.len() != crypto::KEY_LEN {
        return Err(Error::Policy(format!(
            "template key must be {} bytes",
            crypto::KEY_LEN
        )));
    }
    let dir = store.key_dir();
    irlume_common::create_dir_all_durable_mode(&dir, 0o700)
        .map_err(|e| Error::Io(e.to_string()))?;
    let mut env = tpm::seal(key)?;
    env.uid = uid;
    // Through the storage key record, which records a move off the original
    // storage key (ADR-0034, Phase 3 amendment); a write that is visible but
    // not durable is an error, as for `SealedEnvelope::save`.
    let path = store.key_path(user);
    let written = crate::storage_key::publish_envelope(
        &path,
        crate::storage_key::EnvelopeScope::Template(store.backend()),
        user,
        &env,
    )?;
    set_0600(&path);
    match written {
        irlume_common::AtomicWrite::Durable => Ok(()),
        irlume_common::AtomicWrite::VisibleNotDurable(e) => Err(Error::Io(e.to_string())),
    }
}

/// Erase `user`'s sealed template key (e.g. when their enrollment is deleted).
/// Idempotent. Does NOT touch the recovery envelope.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn forget_key(user: &str) -> Result<()> {
    let _state = UserStateLock::acquire(user)?;
    forget_key_unlocked(user)
}

pub(crate) fn forget_key_unlocked(user: &str) -> Result<()> {
    forget_key_in(HYBRID, user)
}

pub(crate) fn forget_key_in(store: EnrollmentStore, user: &str) -> Result<()> {
    forget_key_in_with(store, user, &mut crate::storage::sync_directory)
}

pub(crate) fn forget_key_in_with(
    store: EnrollmentStore,
    user: &str,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<()> {
    let path = store.key_path(user);
    let _ = crate::storage::remove_file_and_sync_dir(&path, sync_dir)?;
    Ok(())
}

// --- recovery passphrase backstop ------------------------------------------

/// Create (or replace) `user`'s recovery envelope: wrap the live template key
/// under `passphrase`. Requires a sealed template key to already exist.
/// A passphrase below the recovery floor
/// ([`crate::recovery::check_new_passphrase`]) is refused before any file is
/// read or written, so an existing envelope stays as it was.
///
/// The key is not wrapped for this account, and an existing envelope and
/// the key file stay as they were, when the enrollment it opens records
/// another uid, or when the key records no uid, its enrollment records none,
/// and the envelope it would replace records another uid
/// ([`crate::account`]).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn setup_recovery(user: &str, passphrase: &[u8]) -> Result<()> {
    HYBRID.setup_recovery(user, passphrase)
}

/// [`setup_recovery`] once the passphrase passed and the user state lock is
/// held, with the unseal (`load`, which must write nothing) and the move of
/// a key the setup keeps to a stronger policy (`move_kept`) passed in. The
/// key moves only once it is found to be the account's, so a refused setup
/// leaves the key file as it was.
#[cfg(test)]
pub(crate) fn setup_recovery_with(
    user: &str,
    passphrase: &[u8],
    load: impl FnOnce(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
) -> Result<()> {
    setup_recovery_in(HYBRID, user, passphrase, load, move_kept)
}

fn setup_recovery_in(
    store: EnrollmentStore,
    user: &str,
    passphrase: &[u8],
    load: impl FnOnce(&str, &mut Account<'_>) -> Result<Zeroizing<Vec<u8>>>,
    move_kept: impl FnOnce(&str, &[u8]),
) -> Result<()> {
    let mut account = Account::new(user);
    // `load` refuses a key sealed for another uid; one without a uid is
    // checked against the records coupled to it.
    let key_uid = SealedEnvelope::load(&store.key_path(user))
        .ok()
        .and_then(|env| env.uid);
    let key = load(user, &mut account)?;
    require_key_is_the_accounts(store, user, &key, key_uid, &mut account).map_err(|e| match e {
        Error::Policy(message) => Error::Policy(format!(
            "no recovery passphrase was set for '{user}': {message}"
        )),
        other => other,
    })?;
    let uid = account.uid_to_record(Record::Recovery, None)?;
    move_kept(user, &key);
    let mut env = crate::recovery::wrap(passphrase, &key)?;
    env.uid = uid;
    save_recovery_in(store, user, &env)
}

/// `Ok` when `key`, `user`'s template key recording `key_uid`, may be wrapped
/// in a recovery envelope for `account`; otherwise the refusal of the record
/// that shows it is another account's.
///
/// - The enrollment the key opens protects that enrollment's templates, so
///   one recorded for another uid refuses it, whatever the key records.
/// - A key an earlier release sealed records no uid. When its enrollment
///   records none either, the recovery envelope the write would replace
///   decides: it was set up for the key it wraps, so a uid it records names
///   that key's account. An envelope that records another uid is refused,
///   and so kept; once the account has enrolled again its enrollment
///   records the account's uid, and the envelope is replaced.
fn require_key_is_the_accounts(
    store: EnrollmentStore,
    user: &str,
    key: &[u8],
    key_uid: Option<u32>,
    account: &mut Account<'_>,
) -> Result<()> {
    let enrollment_uid = crate::storage::stored_enrollment_uid_in(store, user, Some(key));
    account.require(Record::Enrollment, enrollment_uid)?;
    if key_uid.is_none() && enrollment_uid.is_none() {
        if let Ok(Some(existing)) = stored_recovery(store, user) {
            account.require(Record::Recovery, existing.uid)?;
        }
    }
    Ok(())
}

/// Restore `user`'s template key from the recovery envelope using `passphrase`,
/// and re-seal it against the *current* TPM PCRs (healing a PCR move / TPM
/// clear / disk move). Errors on a wrong passphrase or a missing envelope,
/// and, with nothing sealed, when the recovery file, the key it overwrites
/// or the enrollment the restored key opens records another uid, or when
/// the restored key does not read a stored enrollment or added-camera store.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn restore_from_recovery(user: &str, passphrase: &[u8]) -> Result<()> {
    HYBRID.restore_from_recovery(user, passphrase)
}

#[cfg(test)]
pub(crate) fn restore_from_recovery_unlocked(user: &str, passphrase: &[u8]) -> Result<()> {
    restore_with(user, passphrase, reseal_key_unlocked)
}

/// [`restore_from_recovery_unlocked`] with the seal passed in.
#[cfg(test)]
pub(crate) fn restore_with(
    user: &str,
    passphrase: &[u8],
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<()> {
    restore_in(HYBRID, user, passphrase, reseal)
}

fn restore_in(
    store: EnrollmentStore,
    user: &str,
    passphrase: &[u8],
    reseal: impl FnOnce(&str, &[u8], Option<u32>) -> Result<()>,
) -> Result<()> {
    let path = store.recovery_path(user);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Policy(format!(
                "no recovery passphrase set for '{user}'; run `irlume recovery setup`"
            )));
        }
        Err(e) => return Err(Error::Io(e.to_string())),
    }
    let env = stored_recovery(store, user)?
        .ok_or_else(|| Error::Policy("no recovery passphrase set".into()))?;
    // A recovery file, or the key it restores, written for another uid
    // restores nothing: it would re-seal that account's key for this one. A
    // recovery file from an earlier release records no uid, so the key's
    // own uid decides; a key that cannot be read has none to keep.
    let existing = SealedEnvelope::load(&store.key_path(user))
        .ok()
        .and_then(|key| key.uid);
    let mut account = Account::new(user);
    if store != HYBRID && env.uid.is_none() {
        return Err(Error::Policy(
            "LiteRT recovery envelope has no account UID".into(),
        ));
    }
    account.require(Record::Recovery, env.uid)?;
    account.require(Record::TemplateKey, existing)?;
    let uid = account.uid_to_record(Record::TemplateKey, env.uid.or(existing))?;
    let key = crate::recovery::unwrap(passphrase, &env)?;
    if key.len() != crypto::KEY_LEN {
        return Err(Error::Policy(
            "recovered template key has invalid length".into(),
        ));
    }
    // Every stored enrollment, the added-camera store included, must read
    // and authenticate under the recovered key before anything is sealed.
    // The enrollment's uid counts too: when neither the recovery file nor
    // the key records a uid, the enrollment may, and one recorded for
    // another uid means the key protects that account's templates, so it is
    // not sealed for this one.
    let enrollment = crate::storage::inspect_recovery_enrollment_in(store, user, &key)?;
    let enrollment_uid = match enrollment {
        crate::storage::RecoveryEnrollment::Absent
        | crate::storage::RecoveryEnrollment::Unbound => None,
        crate::storage::RecoveryEnrollment::Bound(uid) => Some(uid),
    };
    account
        .require(Record::Enrollment, enrollment_uid)
        .map_err(|e| match e {
            Error::Policy(message) => Error::Policy(format!(
                "the template key of '{user}' was not restored: {message}"
            )),
            other => other,
        })?;
    reseal(user, &key, uid)
}

/// Erase `user`'s recovery envelope. Idempotent. An envelope recorded for
/// another uid is kept and the request refused: it was set up for the key it
/// wraps, and while it is there a recovery setup cannot wrap that key for
/// this account (see `setup_recovery`). Enrolling again, then a setup,
/// replaces it. Removals a write makes (a replaced key, a deleted enrollment)
/// go through `forget_recovery_unlocked`.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn forget_recovery(user: &str) -> Result<()> {
    HYBRID.forget_recovery(user)
}

#[cfg(test)]
pub(crate) fn forget_recovery_unlocked(user: &str) -> Result<()> {
    forget_recovery_in(HYBRID, user)
}

pub(crate) fn forget_recovery_in(store: EnrollmentStore, user: &str) -> Result<()> {
    forget_recovery_in_with(store, user, &mut crate::storage::sync_directory)
}

pub(crate) fn forget_recovery_in_with(
    store: EnrollmentStore,
    user: &str,
    sync_dir: &mut impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<()> {
    let path = store.recovery_path(user);
    let _ = crate::storage::remove_file_and_sync_dir(&path, sync_dir)?;
    Ok(())
}

#[cfg(test)]
fn save_recovery(user: &str, env: &RecoveryEnvelope) -> Result<()> {
    save_recovery_in(HYBRID, user, env)
}

fn save_recovery_in(store: EnrollmentStore, user: &str, env: &RecoveryEnvelope) -> Result<()> {
    let path = store.recovery_path(user);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    irlume_common::create_dir_all_durable_mode(dir, 0o700).map_err(|e| Error::Io(e.to_string()))?;
    let json = serde_json::to_vec_pretty(env).map_err(|e| Error::Protocol(e.to_string()))?;
    // Atomic: replacing a recovery envelope must not corrupt the existing one on
    // a failed write; it is the last-resort backstop after a TPM seal breaks.
    irlume_common::write_0600_atomic(&path, &json).map_err(|e| Error::Io(e.to_string()))
}

#[cfg(test)]
fn load_recovery(user: &str) -> Result<RecoveryEnvelope> {
    let data = read_recovery_file(&recovery_path(user)).map_err(|e| Error::Io(e.to_string()))?;
    serde_json::from_slice(&data).map_err(|e| Error::Protocol(e.to_string()))
}

/// Read only regular files, retaining the ownership check through links to
/// valid envelopes. A special node must not block the worker or account lock.
fn read_recovery_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::{Error as IoError, ErrorKind, Read as _};
    use std::os::unix::fs::OpenOptionsExt as _;

    let not_regular = || IoError::new(ErrorKind::InvalidInput, "not a regular file");
    // Avoid opening devices at all. Recheck the opened descriptor as well:
    // a replacement FIFO between metadata and open must not block or be read.
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    let limit = crate::recovery::MAX_RECOVERY_FILE_BYTES;
    let too_large = || IoError::new(ErrorKind::FileTooLarge, "recovery file is too large");
    if metadata.len() > limit {
        return Err(too_large());
    }
    let mut data = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(too_large());
    }
    Ok(data)
}

/// Read the recovery envelope, returning `Ok(None)` when none is stored.
/// A stored one that cannot be read or parsed is an error.
pub(crate) fn stored_recovery(
    store: EnrollmentStore,
    user: &str,
) -> Result<Option<RecoveryEnvelope>> {
    let path = store.recovery_path(user);
    let data = match read_recovery_file(&path) {
        Ok(data) => data,
        // A link whose target is missing also reads as not found, but an
        // entry is there, and it shows no uid: it is not an absent envelope.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Ok(_) => Err(Error::Io(format!(
                    "{} is a link that does not resolve",
                    path.display()
                ))),
                Err(e) => Err(Error::Io(e.to_string())),
            };
        }
        Err(e) => return Err(Error::Io(e.to_string())),
    };
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(|e| Error::Protocol(e.to_string()))
}

impl EnrollmentStore {
    /// Wrap this store's template key for account recovery.
    ///
    /// # Errors
    /// Returns the passphrase, account, key or persistence error.
    pub fn setup_recovery(self, user: &str, passphrase: &[u8]) -> Result<()> {
        self.setup_recovery_guarded(user, passphrase, || Ok(()))
    }

    /// As [`Self::setup_recovery`], with admission under the account lock.
    ///
    /// # Errors
    /// As [`Self::setup_recovery`], or the supplied admission refusal.
    pub fn setup_recovery_guarded(
        self,
        user: &str,
        passphrase: &[u8],
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        crate::recovery::check_new_passphrase(passphrase)?;
        let _state = UserStateLock::acquire_in(self, user, false)?;
        crate::storage::reject_if_pending_scoped_deletion(self, user)?;
        check()?;
        setup_recovery_in(
            self,
            user,
            passphrase,
            |user, account| load_in(self, user, account, KeyLoadPolicy::Keep),
            |user, key| move_kept_in(self, user, key),
        )
    }

    /// Restore this store's template key, verifying the enrollment and its binding.
    ///
    /// # Errors
    /// Returns the recovery, account, key or persistence error.
    pub fn restore_from_recovery(self, user: &str, passphrase: &[u8]) -> Result<()> {
        self.restore_from_recovery_guarded(user, passphrase, || Ok(()))
    }

    /// As [`Self::restore_from_recovery`], checking admission before sealing.
    ///
    /// # Errors
    /// As [`Self::restore_from_recovery`], or the supplied admission refusal.
    pub fn restore_from_recovery_guarded(
        self,
        user: &str,
        passphrase: &[u8],
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _state = UserStateLock::acquire_in(self, user, false)?;
        crate::storage::reject_if_pending_scoped_deletion(self, user)?;
        restore_in(self, user, passphrase, |user, key, uid| {
            check()?;
            reseal_in(self, user, key, uid)
        })
    }

    /// Forget only this store's template recovery envelope.
    ///
    /// # Errors
    /// Returns the account, pending removal or persistence error.
    pub fn forget_recovery(self, user: &str) -> Result<()> {
        self.forget_recovery_guarded(user, || Ok(()))
    }

    /// As [`Self::forget_recovery`], with admission before unlinking the record.
    ///
    /// # Errors
    /// As [`Self::forget_recovery`], or the supplied admission refusal.
    pub fn forget_recovery_guarded(
        self,
        user: &str,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _state = UserStateLock::acquire_in(self, user, false)?;
        crate::storage::reject_if_pending_scoped_deletion(self, user)?;
        if let Ok(Some(env)) = stored_recovery(self, user) {
            Account::new(user).require(Record::Recovery, env.uid)?;
        }
        check()?;
        forget_recovery_in(self, user)
    }
}

#[cfg(unix)]
fn set_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn set_0600(_path: &Path) {}

#[cfg(test)]
#[path = "template_key_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
mod tests {
    /// The preflight counts a stored key as kept only when the save would keep
    /// it. One recorded for another uid (the name now belongs to another
    /// account) is replaced by a fresh seal, so a missing SHA-256 value still
    /// refuses; one recorded for this uid, or for none, is kept.
    #[test]
    fn a_key_recorded_for_another_uid_does_not_exempt_a_new_seal() {
        use tpm::PcrBankReadiness::Missing;
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("preflight-reuse"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let user = "preflight-reuse-owner";
        let _now = crate::account::remember(user, 4142);
        let write = |uid: Option<u32>| {
            let mut env: SealedEnvelope =
                serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                    .unwrap();
            env.uid = uid;
            env.save(&key_path(user)).unwrap();
        };
        let blocked = || {
            new_key_seal_blocked_with(
                reusable_key(user),
                || false,
                Vec::new,
                || Ok(Missing(vec![7])),
            )
        };
        assert!(!reusable_key(user), "no key is stored");
        assert_eq!(blocked().unwrap(), Some(SealBlocked::MissingBank(vec![7])));
        write(Some(4141));
        assert!(
            !reusable_key(user),
            "a key sealed for the name's former uid is replaced"
        );
        assert_eq!(blocked().unwrap(), Some(SealBlocked::MissingBank(vec![7])));
        for uid in [Some(4142), None] {
            write(uid);
            assert!(reusable_key(user), "{uid:?}");
            assert_eq!(blocked().unwrap(), None, "{uid:?}");
        }
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The enrollment preflight refuses only a new key that must take the
    /// literal seal while the SHA-256 bank lacks a policy PCR.
    #[test]
    fn a_new_key_seal_is_blocked_only_on_the_literal_path_with_a_missing_bank() {
        use tpm::PcrBankReadiness::{Missing, Ready, Unextended};
        let never = || -> Result<tpm::PcrBankReadiness> { panic!("the bank is not read") };
        let unchecked = || -> bool { panic!("the pcrlock route is not checked") };
        let listed = || -> Vec<u32> { panic!("the policy PCRs are not listed") };
        type Readiness = Box<dyn FnOnce() -> Result<tpm::PcrBankReadiness>>;
        let blocked = |pcrlock: bool, unsupported: Vec<u32>, readiness: Readiness| {
            new_key_seal_blocked_with(false, || pcrlock, || unsupported, readiness)
        };
        // A kept key needs no seal: nothing else is asked.
        assert_eq!(
            new_key_seal_blocked_with(true, unchecked, listed, never).unwrap(),
            None
        );
        // A pcrlock policy that seals on this boot takes the seal (#1077).
        assert_eq!(
            new_key_seal_blocked_with(false, || true, listed, never).unwrap(),
            None
        );
        assert_eq!(
            blocked(false, Vec::new(), Box::new(|| Ok(Missing(vec![7])))).unwrap(),
            Some(SealBlocked::MissingBank(vec![7])),
            "one that does not leaves the literal seal"
        );
        // An unsupported policy PCR refuses before the bank is read (#1077).
        assert_eq!(
            blocked(false, vec![17], Box::new(never)).unwrap(),
            Some(SealBlocked::UnsupportedPcrs(vec![17]))
        );
        assert_eq!(
            blocked(false, Vec::new(), Box::new(|| Ok(Ready(vec![7])))).unwrap(),
            None
        );
        assert_eq!(
            blocked(false, Vec::new(), Box::new(|| Ok(Unextended(vec![7])))).unwrap(),
            None
        );
        assert!(blocked(
            false,
            Vec::new(),
            Box::new(|| Err(Error::Tpm("busy".into())))
        )
        .is_err());
    }

    use super::*;

    /// A resolution that found no key is remembered: a host without a TPM
    /// is asked once per request, not once per encrypted read.
    #[test]
    fn a_request_asks_its_unsealer_at_most_once_even_when_no_key_exists() {
        let mut none = RequestTemplateKey::with_unsealer(|_| Ok(None));
        assert!(none.template_key("alice").unwrap().is_none());
        assert!(none.template_key("alice").unwrap().is_none());
        assert_eq!(none.unseals(), 1);
        assert!(!none.holds_key());

        let mut some = RequestTemplateKey::with_unsealer(|_| Ok(Some(Zeroizing::new(vec![9; 32]))));
        assert_eq!(some.template_key("alice").unwrap(), Some(&[9u8; 32][..]));
        assert_eq!(some.template_key("alice").unwrap(), Some(&[9u8; 32][..]));
        assert_eq!(some.unseals(), 1);
        some.clear();
        assert!(!some.holds_key());
        assert_eq!(some.unseals(), 0);
    }

    /// The held key belongs to one account: a store naming another owner
    /// cannot borrow it and fails closed, as per-read resolution did.
    #[test]
    fn a_held_key_is_never_lent_to_another_account() {
        let mut keys = RequestTemplateKey::with_unsealer(|_| Ok(Some(Zeroizing::new(vec![1; 32]))));
        keys.adopt("alice", Some(Zeroizing::new(vec![2; 32])));
        assert_eq!(keys.template_key("alice").unwrap(), Some(&[2u8; 32][..]));
        let error = keys.template_key("mallory").unwrap_err().to_string();
        assert!(
            error.contains("mallory") && error.contains("alice"),
            "{error}"
        );
        assert_eq!(
            keys.unseals(),
            0,
            "no unseal is attempted for the other account"
        );
        // The bound key stays available to its own account afterwards.
        assert_eq!(keys.template_key("alice").unwrap(), Some(&[2u8; 32][..]));
    }

    /// A sealed template key records the uid it was sealed for. A key
    /// recorded for another uid is refused before any unseal, and the
    /// startup move leaves it where it is; a key without a uid (an earlier
    /// release) and one recorded for the current uid unseal.
    #[test]
    fn a_template_key_sealed_for_another_uid_is_never_unsealed() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("key-uid"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let user = "key-uid-owner";
        let write = |uid: Option<u32>| {
            let mut env: SealedEnvelope =
                serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                    .unwrap();
            env.uid = uid;
            env.save(&key_path(user)).unwrap();
            std::fs::read(key_path(user)).unwrap()
        };
        let _now = crate::account::remember(user, 4102);

        let before = write(Some(4101));
        let mut account = Account::new(user);
        let error = load_key_with(
            user,
            &mut account,
            KeyLoadPolicy::Upgrade,
            |_| panic!("a key sealed for another uid must not be unsealed"),
            |_| panic!("nor probed for an upgrade"),
            |_| panic!("nor sealed again"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("uid 4101") && error.contains("uid 4102"),
            "{error}"
        );
        assert!(error.contains("irlume enroll"), "{error}");
        assert!(account.found_other());
        assert!(key_is_for_another_account(
            HYBRID,
            user,
            &mut Account::new(user)
        ));
        assert!(move_with(
            user,
            |_| panic!("the startup move must not unseal it"),
            |_| true,
            |_| panic!("nor seal it again"),
        )
        .is_err());
        assert_eq!(std::fs::read(key_path(user)).unwrap(), before);

        for uid in [Some(4102), None] {
            write(uid);
            assert!(!key_is_for_another_account(
                HYBRID,
                user,
                &mut Account::new(user)
            ));
            let key = load_key_with(
                user,
                &mut Account::new(user),
                KeyLoadPolicy::Keep,
                |_| Ok(Zeroizing::new(vec![3; 32])),
                |_| panic!("an authentication load does not probe upgrades"),
                |_| panic!("an authentication load does not seal"),
            )
            .unwrap();
            assert_eq!(key.as_slice(), &[3; 32], "{uid:?}");
        }
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A re-seal keeps the uid the sealed key records. When the name now
    /// resolves to another uid, or to no account, it is refused before any
    /// seal and the key file stays as it was: the key is not handed to the
    /// account that took the name.
    #[test]
    fn a_reseal_never_records_another_uid_on_a_key() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Never the host TPM, even if the check were missing.
        let _tpm = crate::testenv::NoTpm::set();
        let _state = crate::testenv::StateRoot::set("key-uid-reseal");
        let dir = PathBuf::from(crate::test_tmp_dir("key-uid-reseal"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let user = "key-uid-reseal-owner";
        let mut env: SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        env.uid = Some(4131);
        env.save(&key_path(user)).unwrap();
        let before = std::fs::read(key_path(user)).unwrap();
        {
            let _now = crate::account::remember(user, 4132);
            let error = reseal_key(user, &[1; crypto::KEY_LEN])
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("template key")
                    && error.contains("belongs to uid 4131")
                    && error.contains("now uid 4132"),
                "{error}"
            );
        }
        {
            let _gone =
                crate::account::remember_resolution(user, crate::account::Resolution::NoAccount);
            let error = reseal_key(user, &[1; crypto::KEY_LEN])
                .unwrap_err()
                .to_string();
            assert!(error.contains("no account named"), "{error}");
        }
        assert_eq!(std::fs::read(key_path(user)).unwrap(), before);
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A move to a stronger policy keeps a key an earlier release sealed
    /// without a uid unbound: the name may resolve to another account than
    /// the one whose enrollment the key opens. A key with a uid keeps it.
    #[test]
    fn the_startup_move_keeps_the_uid_a_key_records_or_none() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prediction = tpm::tests::PredictionFixture::new();
        prediction.write(&[7]);
        let dir = PathBuf::from(crate::test_tmp_dir("key-uid-move"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let user = "key-uid-move-owner";
        let legacy = r#"{"version":1,"pcrs":[7],"public":"","private":""}"#;
        serde_json::from_str::<SealedEnvelope>(legacy)
            .unwrap()
            .save(&key_path(user))
            .unwrap();
        let _now = crate::account::remember(user, 4111);
        let stronger = || {
            let mut stronger: SealedEnvelope = serde_json::from_str(legacy).unwrap();
            stronger.policy = crate::envelope::PolicyKind::PcrlockNv {
                nv_index: tpm::tests::PredictionFixture::NV,
            };
            Ok(stronger)
        };
        assert!(move_with(
            user,
            |_| Ok(Zeroizing::new(vec![5; 32])),
            |_| true,
            |_| stronger()
        )
        .unwrap()
        .is_some());
        assert_eq!(SealedEnvelope::load(&key_path(user)).unwrap().uid, None);
        let mut bound: SealedEnvelope = serde_json::from_str(legacy).unwrap();
        bound.uid = Some(4111);
        bound.save(&key_path(user)).unwrap();
        assert!(move_with(
            user,
            |_| Ok(Zeroizing::new(vec![5; 32])),
            |_| true,
            |_| stronger()
        )
        .unwrap()
        .is_some());
        assert_eq!(
            SealedEnvelope::load(&key_path(user)).unwrap().uid,
            Some(4111)
        );
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reprovisioned_pcrlock_moves_a_kept_key_using_current_rank() {
        reprovisioned_pcrlock_move(false);
    }

    #[test]
    fn reprovisioned_pcrlock_replacement_ignores_the_old_recorded_rank() {
        // Isolate the second decision from the availability gate: fixing just
        // that gate must still fail this regression.
        reprovisioned_pcrlock_move(true);
    }

    #[test]
    fn reprovisioned_pcrlock_startup_rechecks_policy_but_authentication_never_moves() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let prediction = tpm::tests::PredictionFixture::new();
        let dir = PathBuf::from(crate::test_tmp_dir("key-reprovision-startup"));
        let previous = std::env::var_os("IRLUME_TEMPLATE_KEY_DIR");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let user = "reprovision-startup";
        let _owner = crate::account::remember(user, 4138);
        let mut old = tpm::tests::PredictionFixture::envelope(&[7]);
        old.uid = Some(4138);
        old.save(&key_path(user)).unwrap();
        let before = std::fs::read(key_path(user)).unwrap();
        let literal = |_: &[u8]| {
            let mut env = tpm::tests::PredictionFixture::envelope(&[7]);
            env.policy = crate::envelope::PolicyKind::PcrLiteral;
            Ok(env)
        };
        prediction.write(&[7]);
        assert!(move_with(
            user,
            |_| panic!("healthy current policy must not unseal"),
            tpm::stronger_tier_available_than,
            |_| panic!("healthy current policy must not seal"),
        )
        .unwrap()
        .is_none());

        prediction.write(&[11, 15]);
        let mut unseals = 0;
        let key = load_key_with(
            user,
            &mut Account::new(user),
            KeyLoadPolicy::Keep,
            |_| {
                unseals += 1;
                Ok(Zeroizing::new(vec![42; 32]))
            },
            |_| panic!("authentication must not probe upgrades"),
            |_| panic!("authentication must not seal"),
        )
        .unwrap();
        assert_eq!(key.as_slice(), &[42; 32]);
        assert_eq!(unseals, 1);
        assert_eq!(std::fs::read(key_path(user)).unwrap(), before);

        // The availability gate saw an OS-only policy, but publication must
        // recheck after sealing: restored firmware coverage or missing state
        // cannot be treated as permission to downgrade this working envelope.
        for missing in [false, true] {
            prediction.write(&[11, 15]);
            assert!(move_with(
                user,
                |_| Ok(Zeroizing::new(vec![42; 32])),
                tpm::stronger_tier_available_than,
                |key| {
                    if missing {
                        std::fs::remove_file(&prediction.path).unwrap();
                    } else {
                        prediction.write(&[7]);
                    }
                    literal(key)
                },
            )
            .unwrap()
            .is_none());
            assert_eq!(std::fs::read(key_path(user)).unwrap(), before);
        }
        prediction.write(&[11, 15]);
        assert!(move_with(
            user,
            |_| Ok(Zeroizing::new(vec![42; 32])),
            tpm::stronger_tier_available_than,
            literal,
        )
        .unwrap()
        .is_some());
        let moved = SealedEnvelope::load(&key_path(user)).unwrap();
        assert_eq!(moved.policy, crate::envelope::PolicyKind::PcrLiteral);
        assert_eq!(moved.uid, Some(4138));
        match previous {
            Some(value) => std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", value),
            None => std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn reprovisioned_pcrlock_move(force_gate: bool) {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let prediction = tpm::tests::PredictionFixture::new();
        prediction.write(&[11, 15]);
        let dir = PathBuf::from(crate::test_tmp_dir("key-reprovision-859"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alice.json");
        let old = tpm::tests::PredictionFixture::envelope(&[0, 7]);
        old.save(&path).unwrap();
        let literal = || {
            let mut env = tpm::tests::PredictionFixture::envelope(&[7]);
            env.policy = crate::envelope::PolicyKind::PcrLiteral;
            Ok(env)
        };
        move_best_effort(
            TemplatePublication {
                backend: Backend::Hybrid,
                user: "alice",
                path: &path,
            },
            &old,
            &[42; 32],
            |env| force_gate || tpm::stronger_tier_available_than(env),
            |_| Ok(Zeroizing::new(vec![42; 32])),
            |key| {
                assert_eq!(key, &[42; 32]);
                literal()
            },
        );
        let got = SealedEnvelope::load(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.policy, crate::envelope::PolicyKind::PcrLiteral);
    }

    /// A recovery file records the uid it was set up for; one recorded for
    /// another uid restores nothing and stays in place, even with the right
    /// passphrase. So does one whose account cannot be resolved.
    #[test]
    fn a_recovery_file_recorded_for_another_uid_restores_nothing() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Never the host TPM, even if the check were missing.
        let _tpm = crate::testenv::NoTpm::set();
        let _state = crate::testenv::StateRoot::set("rec-uid");
        let rec = crate::test_tmp_dir("rec-uid");
        let tk = crate::test_tmp_dir("tk-uid");
        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&tk);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &tk);
        let user = "rec-uid-owner";
        let key = crypto::generate_key();
        let mut env = crate::recovery::wrap(b"recovery passphrase", &key).unwrap();
        env.uid = Some(4201);
        save_recovery(user, &env).unwrap();
        let before = std::fs::read(recovery_path(user)).unwrap();

        {
            let _now = crate::account::remember(user, 4202);
            let error = restore_from_recovery(user, b"recovery passphrase")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("recovery envelope") && error.contains("uid 4201"),
                "{error}"
            );
            assert!(error.contains("irlume recovery setup"), "{error}");
        }
        {
            let _unknown =
                crate::account::remember_resolution(user, crate::account::Resolution::Unknown);
            let error = restore_from_recovery(user, b"recovery passphrase")
                .unwrap_err()
                .to_string();
            assert!(error.contains("could not be resolved"), "{error}");
        }
        assert!(!has_key(user), "nothing was sealed");
        assert_eq!(std::fs::read(recovery_path(user)).unwrap(), before);

        // A link to a valid regular envelope must still enforce its owner;
        // rejecting every link as unreadable would let forget bypass this.
        let target = PathBuf::from(&rec).join("linked-envelope");
        std::fs::rename(recovery_path(user), &target).unwrap();
        std::os::unix::fs::symlink(&target, recovery_path(user)).unwrap();
        {
            let _now = crate::account::remember(user, 4202);
            let error = forget_recovery(user).unwrap_err().to_string();
            assert!(error.contains("uid 4201"), "{error}");
            assert!(std::fs::symlink_metadata(recovery_path(user))
                .unwrap()
                .is_symlink());
        }
        {
            let _unknown =
                crate::account::remember_resolution(user, crate::account::Resolution::Unknown);
            assert!(forget_recovery(user).is_err());
            assert!(std::fs::symlink_metadata(recovery_path(user))
                .unwrap()
                .is_symlink());
        }
        {
            let _owner = crate::account::remember(user, 4201);
            forget_recovery(user).unwrap();
            assert!(std::fs::symlink_metadata(recovery_path(user)).is_err());
            assert_eq!(std::fs::read(&target).unwrap(), before);
        }

        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&tk);
    }

    /// A sandboxed run must not reach live cryptographic state. `IRLUME_STATE_DIR`
    /// moved the profile store but not these two directories, so a sandboxed ROOT
    /// `profiles forget-model` deleted the real template keys and recovery
    /// envelopes on 2026-08-05, leaving an encrypted enrollment nothing could
    /// open. Both fallbacks must land under the override.
    #[test]
    fn sandbox_override_contains_key_and_recovery_dirs() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let sandbox = crate::test_tmp_dir("sandbox-containment");
        // The per-directory overrides outrank IRLUME_STATE_DIR, so clear them or
        // this test passes for the wrong reason.
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::set_var("IRLUME_STATE_DIR", &sandbox);

        let key = key_path("someuser");
        let rec = recovery_path("someuser");

        std::env::remove_var("IRLUME_STATE_DIR");

        assert!(
            key.starts_with(&sandbox),
            "template key escaped the sandbox: {}",
            key.display()
        );
        assert!(
            rec.starts_with(&sandbox),
            "recovery envelope escaped the sandbox: {}",
            rec.display()
        );
        assert!(!key.starts_with(irlume_common::STATE_DIR));
        assert!(!rec.starts_with(irlume_common::STATE_DIR));
    }

    #[test]
    fn read_only_key_load_preserves_envelope_while_normal_load_upgrades() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prediction = tpm::tests::PredictionFixture::new();
        prediction.write(&[7]);
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-key"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let weak: SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        weak.save(&key_path("alice")).unwrap();
        let before = std::fs::read(key_path("alice")).unwrap();
        let unseal = |_: &SealedEnvelope| Ok(Zeroizing::new(vec![42; 32]));
        let key = load_key_with(
            "alice",
            &mut Account::new("alice"),
            KeyLoadPolicy::ReadOnly,
            unseal,
            |_| panic!("read-only load must not probe upgrades"),
            |_| panic!("read-only load must not seal"),
        )
        .unwrap();
        assert_eq!(key.as_slice(), &[42; 32]);
        assert_eq!(std::fs::read(key_path("alice")).unwrap(), before);
        // An authentication request's load unseals once and never moves the
        // envelope, whose round trip would unseal it again (ADR-0025).
        let mut unseals = 0;
        let key = load_key_with(
            "alice",
            &mut Account::new("alice"),
            KeyLoadPolicy::Keep,
            |_: &SealedEnvelope| {
                unseals += 1;
                Ok(Zeroizing::new(vec![42; 32]))
            },
            |_| panic!("an authentication load must not probe upgrades"),
            |_| panic!("an authentication load must not seal"),
        )
        .unwrap();
        assert_eq!(key.as_slice(), &[42; 32]);
        assert_eq!(unseals, 1);
        assert_eq!(std::fs::read(key_path("alice")).unwrap(), before);
        let key = load_key_with(
            "alice",
            &mut Account::new("alice"),
            KeyLoadPolicy::Upgrade,
            unseal,
            |_| true,
            |key| {
                assert_eq!(key, &[42; 32]);
                let mut stronger: SealedEnvelope = serde_json::from_slice(&before).unwrap();
                stronger.policy = crate::envelope::PolicyKind::PcrlockNv {
                    nv_index: tpm::tests::PredictionFixture::NV,
                };
                Ok(stronger)
            },
        )
        .unwrap();
        assert_eq!(key.as_slice(), &[42; 32]);
        assert!(matches!(
            SealedEnvelope::load(&key_path("alice")).unwrap().policy,
            crate::envelope::PolicyKind::PcrlockNv { .. }
        ));
        assert_ne!(std::fs::read(key_path("alice")).unwrap(), before);
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_only_lock_requires_existing_lock_without_creating_state() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _state = crate::testenv::StateRoot::set("readonly-lock");
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-lock"));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        assert!(UserStateLock::acquire_read_only("alice").is_err());
        assert!(!dir.exists());
        drop(UserStateLock::acquire("alice").unwrap());
        drop(UserStateLock::acquire_read_only("alice").unwrap());
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_only_try_lock_refuses_contention_without_waiting_or_creating_state() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _state = crate::testenv::StateRoot::set("readonly-try-lock");
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-try-lock"));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        assert!(UserStateLock::try_acquire_read_only("alice").is_err());
        assert!(!dir.exists());
        let held = UserStateLock::acquire("alice").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            tx.send(UserStateLock::try_acquire_read_only("alice").is_err())
                .unwrap();
        });
        let refused = rx.recv_timeout(std::time::Duration::from_secs(2));
        // Release before asserting so even a blocking regression drains its thread.
        drop(held);
        waiter.join().unwrap();
        assert!(refused.unwrap());
        drop(UserStateLock::try_acquire_read_only("alice").unwrap());
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_only_try_lock_refuses_fifo_without_waiting_for_a_writer() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("readonly-lock-fifo"));
        std::fs::create_dir_all(dir.join(".locks")).unwrap();
        let previous = std::env::var_os("IRLUME_TEMPLATE_KEY_DIR");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let fifo = dir
            .join(".locks")
            .join(format!("{}.lock", irlume_common::sha256_hex(b"u")));
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: cpath is a live NUL-terminated private test path.
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            tx.send(UserStateLock::try_acquire_read_only("u").is_err())
                .unwrap()
        });
        let refused = rx.recv_timeout(std::time::Duration::from_secs(2));
        // Drain a blocking regression before asserting, without leaving a worker behind.
        let _drain = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        waiter.join().unwrap();
        match previous {
            Some(value) => std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", value),
            None => std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR"),
        };
        std::fs::remove_dir_all(dir).unwrap();
        assert!(refused.is_ok_and(|value| value));
    }

    #[test]
    fn independent_user_state_locks_serialize_threads() {
        use std::sync::mpsc;
        use std::time::Duration;

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _state = crate::testenv::StateRoot::set("template-state-lock");
        let dir = PathBuf::from(crate::test_tmp_dir("template-state-lock"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);

        let first = UserStateLock::acquire("alice").unwrap();
        let (acquired_tx, acquired_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _second = UserStateLock::acquire("alice").unwrap();
            acquired_tx.send(()).unwrap();
        });

        assert!(
            acquired_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "a second independent open must block on the same stable lock inode"
        );
        drop(first);
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("waiter must acquire after the first guard drops");
        waiter.join().unwrap();

        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The lock directory must exist with owner-only permissions when we
    /// create it; if it already existed we leave its mode alone.
    #[test]
    fn state_lock_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _state = crate::testenv::StateRoot::set("template-state-lock-mode");
        let dir = PathBuf::from(crate::test_tmp_dir("template-state-lock-mode"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);

        let _guard = UserStateLock::acquire("alice").unwrap();
        let lock_dir = dir.join(".locks");
        let mode = std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "lock directory must be owner-only");

        drop(_guard);
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The override env vars are process-global; the crate-wide lock stops
    // cross-module races too (keyring tests mutate their own override).
    use crate::testenv::ENV_LOCK;

    #[test]
    fn paths_under_override_dirs() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", crate::test_tmp_dir("tk"));
        std::env::set_var("IRLUME_RECOVERY_DIR", crate::test_tmp_dir("rec"));
        assert_eq!(
            key_path("bob"),
            PathBuf::from(format!("{}/bob.json", crate::test_tmp_dir("tk")))
        );
        assert_eq!(
            recovery_path("bob"),
            PathBuf::from(format!("{}/bob.json", crate::test_tmp_dir("rec")))
        );
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
    }

    /// Recovery round-trip WITHOUT a TPM: seed a key file via wrap math directly
    /// to exercise setup/restore plumbing minus the TPM seal. The TPM-backed
    /// `load_key`/`reseal_key` path is covered by an ignored test.
    #[test]
    fn recovery_envelope_save_load_round_trip() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("rec-rt");
        std::env::set_var("IRLUME_RECOVERY_DIR", &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let key = crypto::generate_key();
        let env = crate::recovery::wrap(b"pass-phrase-here", &key).unwrap();
        save_recovery("rt", &env).unwrap();
        assert!(has_recovery("rt"));
        let loaded = load_recovery("rt").unwrap();
        let got = crate::recovery::unwrap(b"pass-phrase-here", &loaded).unwrap();
        assert_eq!(&*got, &*key);
        forget_recovery_unlocked("rt").unwrap();
        assert!(!has_recovery("rt"));
        std::env::remove_var("IRLUME_RECOVERY_DIR");
    }

    /// Full TPM-backed lifecycle: seal a key, recovery-wrap it, simulate a PCR
    /// move by forgetting the seal, then restore from the passphrase.
    /// The startup move reads only the envelope when nothing stronger is
    /// available, moves a key onto a stronger policy, keeps it where it is
    /// when the ladder did not reach one, and reports a failed seal instead
    /// of passing it off as nothing to do.
    #[test]
    fn the_startup_move_moves_skips_or_reports() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prediction = tpm::tests::PredictionFixture::new();
        prediction.write(&[7]);
        let dir = PathBuf::from(crate::test_tmp_dir("move-with"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let weak: SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        weak.save(&key_path("alice")).unwrap();
        let before = std::fs::read(key_path("alice")).unwrap();
        let unseal = |_: &SealedEnvelope| Ok(Zeroizing::new(vec![42; 32]));
        let stronger = |_: &[u8]| {
            let mut env: SealedEnvelope = serde_json::from_slice(&before).unwrap();
            env.policy = crate::envelope::PolicyKind::PcrlockNv {
                nv_index: tpm::tests::PredictionFixture::NV,
            };
            Ok(env)
        };

        assert!(move_with(
            "alice",
            |_| panic!("nothing stronger: no unseal"),
            |_| false,
            |_| panic!("nothing stronger: no seal"),
        )
        .unwrap()
        .is_none());
        let same = |_: &[u8]| Ok(serde_json::from_slice::<SealedEnvelope>(&before).unwrap());
        assert!(move_with("alice", unseal, |_| true, same)
            .unwrap()
            .is_none());
        assert_eq!(std::fs::read(key_path("alice")).unwrap(), before);
        assert!(move_with(
            "alice",
            unseal,
            |_| true,
            |_| Err(irlume_common::Error::Tpm("seal failed".into())),
        )
        .is_err());
        assert_eq!(std::fs::read(key_path("alice")).unwrap(), before);
        assert!(move_with("alice", unseal, |_| true, stronger)
            .unwrap()
            .is_some());
        assert!(matches!(
            SealedEnvelope::load(&key_path("alice")).unwrap().policy,
            crate::envelope::PolicyKind::PcrlockNv { .. }
        ));
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// ADR-0034 §3.3 with the TPM calls faked: a template key under the
    /// original storage key moves onto irlume's DA-exempt key, keeping its
    /// uid, only once the new envelope unseals to the same key. A candidate
    /// that unseals to another key or not at all is an error at startup and
    /// changes nothing on a best-effort load; one the seal put on the original
    /// key again is no move; and a key already moved never goes back.
    #[test]
    fn a_key_moves_onto_the_da_exempt_key_only_after_its_round_trip() {
        use crate::envelope::ParentKey;
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        // IRLUME_PCRS=7 and no prediction: the policy stays the literal
        // PCR 7 seal, so only the storage key can change.
        let _prediction = tpm::tests::PredictionFixture::new();
        let dir = PathBuf::from(crate::test_tmp_dir("move-da-exempt"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        // The record names the key the fake seals under, which a move must
        // land on.
        let previous_state = std::env::var_os("IRLUME_STATE_DIR");
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::fs::write(
            dir.join("tpm-storage-key"),
            r#"{"version":1,"persisted":{"handle":2164326403,"name":"000b00"}}"#,
        )
        .unwrap();
        let user = "move-da-exempt";
        let _owner = crate::account::remember(user, 4140);
        const KEY: [u8; 32] = [9; 32];
        // A fake envelope's private blob is the key it unseals to.
        let envelope = |on_key: bool, blob: &[u8]| {
            let mut env: SealedEnvelope =
                serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#)
                    .unwrap();
            env.private = blob.to_vec();
            env.parent = on_key.then(|| ParentKey {
                handle: 0x8101_0003,
                name: "000b00".into(),
            });
            env
        };
        let unseals = std::cell::Cell::new(0);
        let unseal = |env: &SealedEnvelope| {
            unseals.set(unseals.get() + 1);
            Ok(Zeroizing::new(env.private.clone()))
        };
        let mut original = envelope(false, &KEY);
        original.uid = Some(4140);
        original.save(&key_path(user)).unwrap();
        let before = std::fs::read(key_path(user)).unwrap();
        let unchanged = || std::fs::read(key_path(user)).unwrap() == before;

        let back_on_original = move_with(user, unseal, |_| true, |_| Ok(envelope(false, &KEY)));
        let original_unseals = unseals.replace(0);
        let wrong_key = move_with(user, unseal, |_| true, |_| Ok(envelope(true, &[8; 32])));
        let wrong_key_unchanged = unchanged();
        let unopened = move_with(
            user,
            |env: &SealedEnvelope| match env.parent {
                Some(_) => Err(Error::Tpm("the new envelope does not unseal".into())),
                None => Ok(Zeroizing::new(env.private.clone())),
            },
            |_| true,
            |_| Ok(envelope(true, &KEY)),
        );
        let unopened_unchanged = unchanged();
        move_kept_key_with(
            user,
            &KEY,
            |_| true,
            unseal,
            |_| Ok(envelope(true, &[8; 32])),
        );
        let best_effort_unchanged = unchanged();
        unseals.set(0);
        let moved = move_with(user, unseal, |_| true, |_| Ok(envelope(true, &KEY)));
        let moved_unseals = unseals.get();
        let after = SealedEnvelope::load(&key_path(user)).unwrap();
        let moved_bytes = std::fs::read(key_path(user)).unwrap();
        let off_key = move_with(user, unseal, |_| true, |_| Ok(envelope(false, &KEY)));
        let stays = std::fs::read(key_path(user)).unwrap() == moved_bytes;
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        match previous_state {
            Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
            None => std::env::remove_var("IRLUME_STATE_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert!(back_on_original.unwrap().is_none());
        assert_eq!(
            original_unseals, 1,
            "no round trip for a candidate kept out"
        );
        assert!(wrong_key.is_err() && wrong_key_unchanged);
        assert!(unopened.is_err() && unopened_unchanged);
        assert!(
            best_effort_unchanged,
            "a best-effort move checks the round trip too"
        );
        assert_eq!(moved.unwrap(), Some(tpm::MoveGain::DaExemptKey));
        assert_eq!(moved_unseals, 2, "the key, then the new envelope");
        assert!(after.parent.is_some());
        assert_eq!(after.uid, Some(4140), "the move keeps the uid");
        assert!(
            off_key.unwrap().is_none() && stays,
            "never back to the original key"
        );
    }

    /// Pin the production wrappers exercised by the kept-key move seam: a
    /// moving loader here would rewrite a key before ownership is checked.
    #[test]
    fn writes_that_check_a_key_first_use_the_unmoved_loader() {
        let source = include_str!("template_key.rs");
        for (wrapper, admission, end) in [
            ("ensure_key_unlocked", "load_key_unmoved_as", "\n}\n"),
            (
                "ensure_enrollment_key_unlocked",
                "KeyLoadPolicy::Keep",
                "\n}\n",
            ),
            (
                "ensure_camera_store_key",
                "with_camera_store_key(HYBRID",
                "\n}\n",
            ),
            ("with_camera_store_key<R>", "KeyLoadPolicy::Keep", "\n}\n"),
            ("setup_recovery", "HYBRID.setup_recovery", "\n}\n"),
            ("setup_recovery_guarded", "KeyLoadPolicy::Keep", "\n    }\n"),
        ] {
            let signature = format!("fn {wrapper}(");
            let body = source
                .split_once(&signature)
                .unwrap_or_else(|| panic!("missing production wrapper {wrapper}"))
                .1
                .split_once(end)
                .unwrap_or_else(|| panic!("missing end of production wrapper {wrapper}"))
                .0;
            assert!(
                body.contains(admission),
                "{wrapper} must check the key before it can move"
            );
            assert!(
                !body.contains("load_key_as,") && !body.contains("KeyLoadPolicy::Upgrade"),
                "{wrapper} must not pass the moving loader"
            );
        }
    }

    /// The refusal over an unreadable recovery envelope names
    /// `irlume recovery forget` only for what that command removes: a file,
    /// socket, or symbolic link (the link goes, the target stays). A directory
    /// must be moved away instead.
    #[test]
    fn an_unreadable_recovery_envelope_names_forget_only_where_forget_removes_it() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("recovery-next-step"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let user = "recovery-next-step";
        let weak: SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        weak.save(&key_path(user)).unwrap();
        let path = recovery_path(user);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join("not-an-envelope");
        std::fs::write(&target, b"synthetic, not an envelope").unwrap();
        let clear = || {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&path);
        };
        let not_json = || std::fs::write(&path, b"synthetic, not an envelope").unwrap();
        let link_to_a_file = || std::os::unix::fs::symlink(&target, &path).unwrap();
        let link_to_a_directory = || std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let a_directory = || std::fs::create_dir(&path).unwrap();
        let a_link_loop = || std::os::unix::fs::symlink(&path, &path).unwrap();
        let a_dangling_link =
            || std::os::unix::fs::symlink(elsewhere.join("missing"), &path).unwrap();
        let a_socket = || {
            let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        };
        let kinds: [(&str, &dyn Fn(), bool); 7] = [
            ("a file", &not_json, true),
            ("a socket", &a_socket, true),
            ("a link to a file", &link_to_a_file, true),
            ("a link to a directory", &link_to_a_directory, true),
            ("a directory", &a_directory, false),
            ("a link that does not resolve", &a_link_loop, true),
            ("a link to a missing file", &a_dangling_link, true),
        ];
        let forget_step = format!(
            "remove it with `irlume recovery forget`, or move {} away",
            path.display()
        );
        let move_step = format!(
            "{} is not a file that `irlume recovery forget` removes, so move it away",
            path.display()
        );
        for (kind, plant, forget_removes) in kinds {
            clear();
            plant();
            let error =
                unbound_key_has_another_accounts_recovery(HYBRID, user, &mut Account::new(user))
                    .unwrap_err()
                    .to_string();
            assert!(error.contains("cannot be read"), "{kind}: {error}");
            assert!(
                !error.contains('\u{2014}') && !error.contains('\u{2013}'),
                "{kind}: {error}"
            );
            let forgotten = forget_recovery(user);
            if forget_removes {
                assert!(error.ends_with(&forget_step), "{kind}: {error}");
                forgotten.unwrap();
                assert!(
                    std::fs::symlink_metadata(&path).is_err(),
                    "{kind}: forget removed it"
                );
                assert!(
                    !unbound_key_has_another_accounts_recovery(
                        HYBRID,
                        user,
                        &mut Account::new(user)
                    )
                    .unwrap(),
                    "{kind}: and the next write goes ahead"
                );
            } else {
                assert!(error.ends_with(&move_step), "{kind}: {error}");
                assert!(!error.contains("remove it with"), "{kind}: {error}");
                assert!(
                    std::fs::symlink_metadata(&path).is_ok(),
                    "{kind}: forget leaves it ({forgotten:?})"
                );
            }
            assert!(
                target.exists() && elsewhere.is_dir(),
                "{kind}: a link target stays"
            );
        }
        clear();
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_fifo_reads_refuse_and_forget_unlinks_without_a_writer() {
        use std::os::unix::{ffi::OsStrExt as _, fs::OpenOptionsExt as _};

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = PathBuf::from(crate::test_tmp_dir("recovery-fifo"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        let user = "recovery-fifo";
        let path = recovery_path(user);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let target = dir.join("fifo");
        let c_path = std::ffi::CString::new(target.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is NUL-terminated and lives through the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let weak: SealedEnvelope =
            serde_json::from_str(r#"{"version":1,"pcrs":[7],"public":"","private":""}"#).unwrap();
        weak.save(&key_path(user)).unwrap();
        let mut blocked = Vec::new();
        for linked in [false, true] {
            for operation in ["load", "ownership", "forget"] {
                if linked {
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                } else {
                    std::fs::hard_link(&target, &path).unwrap();
                }
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let result = match operation {
                        "load" => load_recovery(user).map(|_| ()),
                        "ownership" => unbound_key_has_another_accounts_recovery(
                            HYBRID,
                            user,
                            &mut Account::new(user),
                        )
                        .map(|_| ()),
                        "forget" => forget_recovery(user),
                        _ => unreachable!(),
                    };
                    tx.send(result).unwrap();
                });
                let result = match rx.recv_timeout(std::time::Duration::from_secs(2)) {
                    Ok(result) => result,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        blocked.push((linked, operation));
                        // Release a regressed blocking open/read, then join it
                        // before changing the environment or removing fixtures.
                        let writer = std::fs::OpenOptions::new()
                            .write(true)
                            .custom_flags(libc::O_NONBLOCK)
                            .open(&target)
                            .unwrap();
                        drop(writer);
                        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap()
                    }
                    Err(error) => panic!("FIFO worker disconnected: {error}"),
                };
                worker.join().unwrap();
                if operation == "forget" {
                    result.unwrap();
                    assert!(std::fs::symlink_metadata(&path).is_err());
                } else {
                    let error = result.unwrap_err().to_string();
                    if !blocked.contains(&(linked, operation)) {
                        assert!(error.contains("not a regular file"), "{error}");
                        if operation == "ownership" {
                            assert!(error.contains("remove it with `irlume recovery forget`"));
                        }
                    }
                    std::fs::remove_file(&path).unwrap();
                }
                assert!(target.exists(), "forget must leave the link target alone");
            }
        }
        std::env::remove_var("IRLUME_STATE_DIR");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            blocked.is_empty(),
            "recovery operations blocked on a FIFO: {blocked:?}"
        );
    }

    /// #1458: one rule for "is there a TPM to seal with". An explicit
    /// transport counts without a device node; without either there is none;
    /// a device node counts without a transport.
    #[test]
    fn a_tpm_is_reachable_through_an_explicit_transport_or_a_device_node() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let previous = std::env::var_os("IRLUME_TCTI");
        let answers = {
            let absent = test_support::TpmPresence::device_node(false);
            std::env::set_var("IRLUME_TCTI", "swtpm:host=127.0.0.1,port=1");
            let transport_only = tpm_reachable();
            std::env::remove_var("IRLUME_TCTI");
            let neither = tpm_reachable();
            drop(absent);
            let _probe = test_support::TpmPresence::device_node(true);
            let device_only = tpm_reachable();
            (transport_only, neither, device_only)
        };
        match previous {
            Some(value) => std::env::set_var("IRLUME_TCTI", value),
            None => std::env::remove_var("IRLUME_TCTI"),
        }
        assert_eq!(answers, (true, false, true));
    }

    /// A template key on a weaker policy stays there through an
    /// authentication request's load, which unseals it once, and moves when
    /// irlumed starts: once, and not again when nothing stronger is left.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn the_template_key_moves_at_startup_not_during_authentication() {
        use crate::envelope::PolicyKind;
        let _g = ENV_LOCK.lock().unwrap();
        let _state = crate::testenv::StateRoot::set("tk-move");
        let dir = crate::test_tmp_dir("tk-move");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _pcrlock = crate::tpm::tests::PcrlockFixture::provision(0x0181_C113);

        let key = crypto::generate_key();
        crate::tpm::seal_with_pcrs(&key, &[7])
            .unwrap()
            .save(&key_path("mv"))
            .unwrap();
        let policy = || SealedEnvelope::load(&key_path("mv")).unwrap().policy;

        {
            let _state = UserStateLock::acquire("mv").unwrap();
            assert_eq!(
                &*load_key_for_authentication_as("mv", &mut Account::new("mv")).unwrap(),
                &*key
            );
        }
        assert_eq!(policy(), PolicyKind::PcrLiteral, "authentication moved it");

        assert!(
            move_to_stronger_policy("mv").unwrap().is_some(),
            "the startup move"
        );
        assert!(
            matches!(policy(), PolicyKind::PcrlockNv { .. }),
            "got {:?}",
            policy()
        );
        assert!(
            move_to_stronger_policy("mv").unwrap().is_none(),
            "nothing stronger left"
        );
        assert!(
            move_to_stronger_policy("nobody").unwrap().is_none(),
            "no key, no move"
        );
        assert_eq!(&*load_key("mv").unwrap(), &*key, "still unseals");
        forget_key("mv").unwrap();
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
    }

    /// The sealed key and the recovery file record the account's uid. Once
    /// the account resolves to another uid neither is used, and a new
    /// enrollment's key replaces the key once that enrollment is published
    /// (and removes the recovery file, which can only restore the replaced
    /// key). A key an earlier release sealed without a uid unseals, and its
    /// next re-seal records the uid. An added-camera store write does not
    /// use such a key while its recovery envelope records another uid or
    /// cannot be read, and uses it once no envelope is stored.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn tpm_a_template_key_records_its_uid_and_a_new_enrollment_replaces_it() {
        let _g = ENV_LOCK.lock().unwrap();
        let tk = crate::test_tmp_dir("tk-uid-tpm");
        let rec = crate::test_tmp_dir("rec-uid-tpm");
        // The enrollment's directory too: a replacement records itself
        // beside the enrollment (`crate::replacement`).
        let state = crate::test_tmp_dir("state-uid-tpm");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &tk);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);
        std::env::set_var("IRLUME_STATE_DIR", &state);
        let _ = std::fs::remove_dir_all(&tk);
        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();
        let user = "uid-tpm";
        let recorded = || SealedEnvelope::load(&key_path(user)).unwrap().uid;

        let first = {
            let _a = crate::account::remember(user, 5101);
            let key = ensure_key(user).unwrap();
            assert_eq!(recorded(), Some(5101));
            setup_recovery(user, b"recovery passphrase").unwrap();
            assert_eq!(load_recovery(user).unwrap().uid, Some(5101));
            assert_eq!(&*load_key(user).unwrap(), &*key);
            key
        };
        let _b = crate::account::remember(user, 5102);
        let error = load_key(user).unwrap_err().to_string();
        assert!(error.contains("uid 5101"), "{error}");
        assert!(restore_from_recovery(user, b"recovery passphrase").is_err());
        // A recovery file from an earlier release, with no uid, does not move
        // the key either: the key's own uid decides.
        let written = load_recovery(user).unwrap();
        let mut legacy_recovery = load_recovery(user).unwrap();
        legacy_recovery.uid = None;
        save_recovery(user, &legacy_recovery).unwrap();
        let error = restore_from_recovery(user, b"recovery passphrase")
            .unwrap_err()
            .to_string();
        assert!(error.contains("uid 5101"), "{error}");
        assert_eq!(recorded(), Some(5101), "left as it was");
        save_recovery(user, &written).unwrap();
        assert!(setup_recovery(user, b"another passphrase").is_err());
        let error = reseal_key(user, &first).unwrap_err().to_string();
        assert!(error.contains("belongs to uid 5101"), "{error}");
        assert_eq!(recorded(), Some(5101), "left as it was");

        // Only an enrollment write replaces it, and only once the enrollment
        // under the new key is published: until then the recovery file
        // stays, and a write that published nothing puts the replaced key
        // back.
        assert!(ensure_key(user).is_err());
        assert_eq!(recorded(), Some(5101));
        assert!(has_recovery(user));
        let replace = || {
            let _state = UserStateLock::acquire(user).unwrap();
            // No enrollment here: only the key's own uid decides.
            ensure_enrollment_key_unlocked(HYBRID, user, &mut Account::new(user), &|_, _, _| {
                Ok(false)
            })
            .unwrap()
        };
        let unpublished = replace();
        assert_eq!(recorded(), Some(5102));
        assert!(has_recovery(user), "kept until the enrollment is published");
        unpublished.settle(None).unwrap();
        assert_eq!(recorded(), Some(5101), "the replaced key goes back");
        assert!(has_recovery(user));
        let replacement = replace();
        let second = Zeroizing::new(replacement.as_slice().to_vec());
        assert_ne!(&*second, &*first, "the account gets a key of its own");
        replacement
            .settle(Some(&irlume_common::AtomicWrite::Durable))
            .unwrap();
        assert_eq!(recorded(), Some(5102));
        assert!(!has_recovery(user), "the replaced key's recovery file goes");
        assert!(!crate::replacement::record_path(user).exists(), "settled");

        let mut legacy = SealedEnvelope::load(&key_path(user)).unwrap();
        legacy.uid = None;
        legacy.save(&key_path(user)).unwrap();
        assert_eq!(&*load_key(user).unwrap(), &*second);
        reseal_key(user, &second).unwrap();
        assert_eq!(recorded(), Some(5102));

        // The added-camera store's write key does not reuse such a key when
        // its recovery envelope records another uid, or cannot be read.
        legacy.save(&key_path(user)).unwrap();
        let mut other = crate::recovery::wrap(b"recovery passphrase", &second).unwrap();
        other.uid = Some(5101);
        save_recovery(user, &other).unwrap();
        let another_accounts = crate::multi_camera::production_key_for(user);
        std::fs::write(recovery_path(user), b"synthetic, not an envelope").unwrap();
        let unreadable = crate::multi_camera::production_key_for(user);
        forget_recovery_unlocked(user).unwrap();
        let reused = crate::multi_camera::production_key_for(user);
        // Still under this test's directories: forgetting the key takes the
        // account's state lock, which reads the pending-removal marker.
        forget_key(user).unwrap();
        std::env::remove_var("IRLUME_STATE_DIR");
        let _ = std::fs::remove_dir_all(&state);
        let error = another_accounts.unwrap_err().to_string();
        assert!(error.contains("belongs to another uid"), "{error}");
        let error = unreadable.unwrap_err().to_string();
        assert!(error.contains("cannot be read"), "{error}");
        assert_eq!(
            reused.unwrap().as_deref().map(|k| k.as_slice()),
            Some(&second[..])
        );

        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
    }

    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn tpm_key_and_recovery_lifecycle() {
        let _g = ENV_LOCK.lock().unwrap();
        // The enrollment's directory too: a restore reads the stored
        // enrollment before it reseals.
        let state = crate::test_tmp_dir("state-rt");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", crate::test_tmp_dir("tk-rt"));
        std::env::set_var("IRLUME_RECOVERY_DIR", crate::test_tmp_dir("rec-tpm"));
        std::env::set_var("IRLUME_STATE_DIR", &state);
        let _ = std::fs::remove_dir_all(crate::test_tmp_dir("tk-rt"));
        let _ = std::fs::remove_dir_all(crate::test_tmp_dir("rec-tpm"));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();

        let k1 = ensure_key("rt").unwrap();
        assert!(has_key("rt"));
        // Stable across calls.
        assert_eq!(&*load_key("rt").unwrap(), &*k1);

        setup_recovery("rt", b"my recovery passphrase").unwrap();
        assert!(has_recovery("rt"));

        // Simulate seal loss (dbx move / TPM clear) and restore.
        forget_key("rt").unwrap();
        assert!(!has_key("rt"));
        restore_from_recovery("rt", b"my recovery passphrase").unwrap();
        assert!(has_key("rt"));
        assert_eq!(
            &*load_key("rt").unwrap(),
            &*k1,
            "restored key must match original"
        );

        // Only setting a passphrase has the floor: an envelope written under
        // a short one before it existed still restores.
        save_recovery("rt", &crate::recovery::wrap(b"1234", &k1).unwrap()).unwrap();
        assert!(setup_recovery("rt", b"1234").is_err());
        forget_key("rt").unwrap();
        restore_from_recovery("rt", b"1234").unwrap();
        assert_eq!(
            &*load_key("rt").unwrap(),
            &*k1,
            "an envelope under a short passphrase must still restore"
        );

        forget_key("rt").unwrap();
        forget_recovery("rt").unwrap();
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_STATE_DIR");
    }

    /// A wrong recovery passphrase must fail the restore WITHOUT materialising a
    /// key file: a bogus key would let the daemon "unseal" garbage and silently
    /// destroy the encrypted templates. No TPM needed (unwrap fails before the
    /// re-seal), so this seeds the envelope directly via save_recovery.
    #[test]
    fn recovery_restore_rejects_wrong_passphrase() {
        let _g = ENV_LOCK.lock().unwrap();
        let _state = crate::testenv::StateRoot::set("rec-wrongpass");
        let rec = crate::test_tmp_dir("rec-wrongpass");
        let tk = crate::test_tmp_dir("tk-wrongpass");
        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&tk);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &tk);

        let key = crypto::generate_key();
        let env = crate::recovery::wrap(b"correct horse battery", &key).unwrap();
        save_recovery("rt", &env).unwrap();

        let err = restore_from_recovery("rt", b"wrong passphrase").unwrap_err();
        // GCM auth failure surfaces as a decrypt error (Error::Policy), not a panic.
        let msg = format!("{err}");
        assert!(msg.contains("wrong recovery passphrase"), "got: {msg}");
        assert!(
            !has_key("rt"),
            "a failed restore must not create a key file"
        );

        forget_recovery("rt").unwrap();
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
    }

    /// Setting a recovery passphrase below the floor is refused before the
    /// state lock or any file is touched, so an envelope set earlier stays as
    /// it was; 12 characters pass the floor and reach the key lookup (no
    /// sealed key here, so no TPM is needed).
    #[test]
    fn setup_recovery_refuses_a_short_passphrase_and_keeps_the_envelope() {
        let _g = ENV_LOCK.lock().unwrap();
        let _state = crate::testenv::StateRoot::set("rec-floor");
        let rec = crate::test_tmp_dir("rec-floor");
        let tk = crate::test_tmp_dir("tk-floor");
        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&tk);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &tk);

        let env = crate::recovery::wrap(b"1234", &crypto::generate_key()).unwrap();
        save_recovery("rt", &env).unwrap();
        let before = std::fs::read(recovery_path("rt")).unwrap();

        for short in [&b""[..], b"elevenchars", "ééééééééééé".as_bytes()] {
            let err = setup_recovery("rt", short).unwrap_err();
            assert!(
                matches!(&err, Error::Policy(message) if message.contains("recovery passphrase")),
                "{short:?}: {err:?}"
            );
            assert_eq!(std::fs::read(recovery_path("rt")).unwrap(), before);
        }
        assert!(
            !std::path::Path::new(&tk).exists(),
            "a refused passphrase must not reach the state lock"
        );

        let err = setup_recovery("rt", b"twelve chars").unwrap_err();
        assert!(
            err.to_string().contains("no template key sealed for 'rt'"),
            "got: {err}"
        );
        assert_eq!(std::fs::read(recovery_path("rt")).unwrap(), before);

        let _ = std::fs::remove_dir_all(&rec);
        let _ = std::fs::remove_dir_all(&tk);
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
    }

    /// Restore with no envelope on disk errors with the guidance message rather
    /// than a bare not-found, so the greeter/CLI can tell the user what to do.
    #[test]
    fn recovery_restore_errors_without_envelope() {
        let _g = ENV_LOCK.lock().unwrap();
        let rec = crate::test_tmp_dir("rec-none");
        let _ = std::fs::remove_dir_all(&rec);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);

        let err = restore_from_recovery_unlocked("nobody", b"whatever").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("no recovery passphrase set"), "got: {msg}");

        std::env::remove_var("IRLUME_RECOVERY_DIR");
    }

    /// A truncated / hand-edited recovery file must error out of the JSON parse,
    /// never panic: a corrupt backstop should degrade to "use your password",
    /// not crash the daemon mid-login.
    #[test]
    fn recovery_restore_rejects_corrupt_envelope() {
        let _g = ENV_LOCK.lock().unwrap();
        let rec = crate::test_tmp_dir("rec-corrupt");
        let _ = std::fs::remove_dir_all(&rec);
        std::fs::create_dir_all(&rec).unwrap();
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);

        std::fs::write(recovery_path("rt"), b"{ not valid json ").unwrap();
        let err = restore_from_recovery_unlocked("rt", b"x").unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "got {err:?}");

        std::env::remove_var("IRLUME_RECOVERY_DIR");
    }

    /// The core recovery promise on real hardware: if the sealed key on disk can
    /// no longer be unsealed (here a bit-flip in the TPM-sealed private blob,
    /// standing in for a PCR move / dbx update), load_key FAILS (auth falls back
    /// to the password) and `recovery restore` heals it back to the ORIGINAL key
    /// so already-encrypted templates decrypt again.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn tpm_tampered_seal_falls_back_then_recovery_heals() {
        let _g = ENV_LOCK.lock().unwrap();
        let tk = crate::test_tmp_dir("tk-tamper");
        let rec = crate::test_tmp_dir("rec-tamper");
        // The enrollment's directory too: a restore reads the stored
        // enrollment before it reseals.
        let state = crate::test_tmp_dir("state-tamper");
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &tk);
        std::env::set_var("IRLUME_RECOVERY_DIR", &rec);
        std::env::set_var("IRLUME_STATE_DIR", &state);
        let _ = std::fs::remove_dir_all(tk);
        let _ = std::fs::remove_dir_all(rec);
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();

        let original = ensure_key("rt").unwrap();
        setup_recovery("rt", b"my recovery passphrase").unwrap();

        // Corrupt the sealed private blob so the TPM can no longer unseal it.
        let mut env = SealedEnvelope::load(&key_path("rt")).unwrap();
        assert!(!env.private.is_empty());
        env.private[0] ^= 0xff;
        env.save(&key_path("rt")).unwrap();
        assert!(load_key("rt").is_err(), "a tampered seal must not unseal");

        // Recovery heals it: unwrap under the passphrase, re-seal to current PCRs.
        restore_from_recovery("rt", b"my recovery passphrase").unwrap();
        assert_eq!(
            &*load_key("rt").unwrap(),
            &*original,
            "recovered key must match the original that encrypted the templates"
        );

        forget_key("rt").unwrap();
        forget_recovery("rt").unwrap();
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        std::env::remove_var("IRLUME_RECOVERY_DIR");
        std::env::remove_var("IRLUME_STATE_DIR");
    }

    /// On signed-UKI hardware, a template key an earlier release sealed under
    /// the signed Tier 1 policy moves to a bound policy (literal PCR 7, or
    /// pcrlock) the next time it is loaded outside an authentication request
    /// (irlumed's start, through [`move_to_stronger_policy`]), with no
    /// re-enroll. Companion to the keyring reseal upgrade.
    #[test]
    #[ignore = "requires a real TPM + fresh systemd signed-PCR artifacts (UKI/systemd-boot)"]
    fn load_key_moves_a_signed_seal_to_a_bound_policy() {
        use crate::crypto;
        use crate::envelope::PolicyKind;
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", crate::test_tmp_dir("tk-upg"));
        let _ = std::fs::remove_dir_all(crate::test_tmp_dir("tk-upg"));
        std::fs::create_dir_all(crate::test_tmp_dir("tk-upg")).unwrap();

        let key = crypto::generate_key();
        // Simulate an "old" seal under the signed policy earlier releases chose.
        crate::tpm::seal_authorized(&key)
            .unwrap()
            .save(&key_path("rt"))
            .unwrap();
        assert!(
            matches!(
                SealedEnvelope::load(&key_path("rt")).unwrap().policy,
                PolicyKind::Authorized { .. }
            ),
            "precondition: sealed at Tier 1"
        );
        // A load (what every match does) returns the key AND moves the seal.
        assert_eq!(&*load_key("rt").unwrap(), &*key);
        let env = SealedEnvelope::load(&key_path("rt")).unwrap();
        assert!(
            matches!(
                env.policy,
                PolicyKind::PcrLiteral | PolicyKind::PcrlockNv { .. }
            ),
            "should move to a bound policy, got {:?}",
            env.policy
        );
        assert_eq!(
            &*load_key("rt").unwrap(),
            &*key,
            "still loads after upgrade"
        );
        forget_key("rt").unwrap();
        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
    }

    #[test]
    fn dangling_template_key_symlink_is_not_treated_as_absent() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::path::PathBuf::from(crate::test_tmp_dir("tk-dangling-link"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_TEMPLATE_KEY_DIR", &dir);

        let link = key_path("alice");
        std::os::unix::fs::symlink(dir.join("missing-key"), &link).unwrap();

        assert!(
            has_key("alice"),
            "has_key must fail closed on a dangling template-key symlink"
        );
        let mut account = Account::new("alice");
        let load_err = ensure_key_in(
            HYBRID,
            "alice",
            &mut account,
            None,
            |u, _| load_key(u),
            |_, _| {},
            |_, _, _| panic!("must not mint a replacement key over a dangling symlink"),
        );
        assert!(
            load_err.is_err(),
            "ensure_key_in must fail instead of minting over a dangling symlink"
        );
        let cam_err = camera_store_key_in(
            HYBRID,
            "alice",
            &mut account,
            &|_, _, _| Ok(false),
            |u, _| load_key(u),
            |_, _| {},
            |_, _, _| panic!("must not mint a camera key over a dangling symlink"),
        );
        assert!(
            cam_err.is_err(),
            "camera_store_key_in must fail instead of minting over a dangling symlink"
        );

        std::env::remove_var("IRLUME_TEMPLATE_KEY_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
