// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Independently verified retry recovery; face policy is unchanged.
use super::*;

#[cfg(test)]
mod tests;

const LIMIT: u32 = 50;
const DELAY_AFTER: u32 = 5;
const DELAY: u64 = 30 * NANOS;
const REFUSED: &str = "password verification failed or was cancelled; retry state unchanged";
const UNCONFIRMED: &str = "retry reset was not confirmed; inspect retry status before trying again";
const BLOCKED: &str =
    "retry reset is rate limited; use your password for normal login or ask an administrator";
const RECOVERY_BUSY: &str = "retry state is busy; wait a moment and try again";
const SECRET_BLOCKED: &str =
    "too many recent password or passphrase verification attempts; wait and try again or ask an administrator";
const SECRET_BUSY: &str = "secret verification throttle state is busy; wait a moment and try again";
const SECRET_UNAVAILABLE: &str =
    "secret verification throttle state unavailable; ask an administrator to check /var/lib/irlume/retry";

fn map_open_error(
    error: &io::Error,
    busy: &'static str,
    unavailable: &'static str,
) -> &'static str {
    if error.kind() == io::ErrorKind::WouldBlock {
        busy
    } else {
        unavailable
    }
}

/// Shared clock, path, read, and durable-commit helpers over an [`Attempts`]
/// record owned by [`Recovery`] or [`SecretVerification`].
struct AttemptsFile<'a> {
    store: &'a Store,
    account: &'a Account,
    clock: Clock,
    writer: Writer,
    suffix: &'static str,
}

impl AttemptsFile<'_> {
    fn now(&self) -> io::Result<Tick> {
        let t = (self.clock)()?;
        if !valid_boot(&t.boot) {
            return Err(invalid());
        }
        Ok(t)
    }

    fn path_with_suffix(&self, dir: &File, suffix: &str) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{}.{suffix}.json",
            dir.as_raw_fd(),
            self.account.uid,
        ))
    }

    fn path(&self, dir: &File) -> PathBuf {
        self.path_with_suffix(dir, self.suffix)
    }

    fn read(&self, dir: &File) -> io::Result<Attempts> {
        let a = match self.store.read_bytes(dir, &self.path(dir))? {
            Some(b) => serde_json::from_slice(&b).map_err(|_| invalid())?,
            None => Attempts::empty(self.account),
        };
        a.validate(self.account)?;
        Ok(a)
    }

    fn commit_at(&self, path: &Path, a: &Attempts) -> io::Result<()> {
        a.validate(self.account)?;
        let bytes = serde_json::to_vec(a).map_err(|_| invalid())?;
        if bytes.len() > MAX_RECORD as usize {
            return Err(invalid());
        }
        match (self.writer)(path, &bytes, 0o600)? {
            AtomicWrite::Durable => Ok(()),
            AtomicWrite::VisibleNotDurable(e) => Err(e),
        }
    }

    fn commit(&self, dir: &File, a: &Attempts) -> io::Result<()> {
        self.commit_at(&self.path(dir), a)
    }

    fn commit_settlement(&self, dir: &File, a: &Attempts) -> Result<(), SettlementStage> {
        a.validate(self.account)
            .map_err(|_| SettlementStage::Commit)?;
        let bytes = serde_json::to_vec(a).map_err(|_| SettlementStage::Commit)?;
        if bytes.len() > MAX_RECORD as usize {
            return Err(SettlementStage::Commit);
        }
        match (self.writer)(&self.path(dir), &bytes, 0o600) {
            Ok(AtomicWrite::Durable) => Ok(()),
            Ok(AtomicWrite::VisibleNotDurable(_)) => Err(SettlementStage::SyncUncertain),
            Err(_) => Err(SettlementStage::Commit),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempts {
    version: u32,
    uid: u32,
    account: String,
    failures: u32,
    pending: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    cooldown: Option<Cooldown>,
}
impl Attempts {
    fn empty(a: &Account) -> Self {
        Self {
            version: 1,
            uid: a.uid,
            account: a.name.clone(),
            failures: 0,
            pending: false,
            cooldown: None,
        }
    }
    fn validate(&self, a: &Account) -> io::Result<()> {
        if self.version != 1
            || self.uid != a.uid
            || self.account != a.name
            || self.failures > LIMIT
            || (self.pending && self.failures == 0)
            || self.cooldown.as_ref().is_some_and(|c| {
                !valid_boot(&c.boot_id)
                    || c.duration_nanos != DELAY
                    || c.deadline_nanos < DELAY
                    || self.failures < DELAY_AFTER
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn settle(&mut self, now: &Tick) -> io::Result<bool> {
        let rearm = self.pending
            || self
                .cooldown
                .as_ref()
                .is_some_and(|c| c.boot_id != now.boot);
        if rearm {
            self.pending = false;
            if self.failures >= DELAY_AFTER {
                self.cooldown = Some(Cooldown {
                    boot_id: now.boot.clone(),
                    deadline_nanos: now.nanos.checked_add(DELAY).ok_or_else(invalid)?,
                    duration_nanos: DELAY,
                });
            }
            return Ok(true);
        }
        if let Some(c) = &self.cooldown {
            if c.deadline_nanos.saturating_sub(now.nanos) > DELAY {
                return Err(invalid());
            }
            if now.nanos >= c.deadline_nanos {
                self.cooldown = None;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub(crate) struct Status {
    pub face_budget: irlume_common::FaceRetryBudget,
    pub failures: u32,
    pub cooldown_seconds: u64,
    pub recovery_failures: u32,
    pub recovery_cooldown_seconds: u64,
    pub recovery_required: bool,
}

pub(crate) struct Recovery {
    store: Store,
    account: Account,
    clock: Clock,
    writer: Writer,
    _operation: RetryLock,
}
impl Recovery {
    /// Open the retry-recovery gate for the pinned account `uid`, resolved
    /// once at request admission without a second username lookup.
    pub(crate) fn for_account(uid: Option<u32>) -> Result<Self, &'static str> {
        let a = uid
            .ok_or_else(invalid)
            .and_then(account_of)
            .map_err(|_| UNAVAILABLE)?;
        Self::begin(
            production_store().map_err(|_| UNAVAILABLE)?,
            a,
            linux_clock,
            write_atomic_reporting,
        )
        .map_err(|e| map_open_error(&e, RECOVERY_BUSY, UNAVAILABLE))
    }
    fn begin(store: Store, account: Account, clock: Clock, writer: Writer) -> io::Result<Self> {
        let operation = store.operation(&account)?;
        Ok(Self {
            store,
            account,
            clock,
            writer,
            _operation: operation,
        })
    }
    fn attempts(&self) -> AttemptsFile<'_> {
        AttemptsFile {
            store: &self.store,
            account: &self.account,
            clock: self.clock,
            writer: self.writer,
            suffix: "reset",
        }
    }
    fn now(&self) -> io::Result<Tick> {
        self.attempts().now()
    }
    #[cfg(test)]
    fn path(&self, dir: &File) -> PathBuf {
        self.attempts().path(dir)
    }
    fn secret_path(&self, dir: &File, scope: SecretScope) -> PathBuf {
        self.attempts().path_with_suffix(dir, scope.suffix())
    }
    fn read(&self, dir: &File) -> io::Result<Attempts> {
        self.attempts().read(dir)
    }
    fn commit_at(&self, path: &Path, a: &Attempts) -> io::Result<()> {
        self.attempts().commit_at(path, a)
    }
    fn commit(&self, dir: &File, a: &Attempts) -> io::Result<()> {
        self.attempts().commit(dir, a)
    }
    pub(crate) fn status(&self) -> Result<Status, &'static str> {
        self.status_inner().map_err(|_| UNAVAILABLE)
    }
    fn status_inner(&self) -> io::Result<Status> {
        let dir = self.store.lock()?;
        let mut face = self.store.read(&dir, &self.account)?;
        let mut recovery = self.read(&dir)?;
        let now = self.now()?;
        let before = face.clone();
        face.settle_abandoned(Policy::configured(), &now)?;
        if face != before {
            self.store.commit(&dir, &face, self.writer)?;
        }
        if recovery.settle(&now)? {
            self.commit(&dir, &recovery)?;
        }
        let remaining = |c: &Option<Cooldown>| {
            c.as_ref().map_or(0, |c| {
                let n = if c.boot_id == now.boot {
                    c.deadline_nanos.saturating_sub(now.nanos)
                } else {
                    c.duration_nanos
                };
                n.div_ceil(NANOS)
            })
        };
        Ok(Status {
            face_budget: irlume_common::FaceRetryBudget {
                unsuccessful_requests: face.budget.as_ref().map(|b| b.unsuccessful_requests),
                limit: FACE_LIMIT,
                reset_required: face
                    .budget
                    .as_ref()
                    .is_some_and(|b| b.unsuccessful_requests >= FACE_LIMIT),
            },
            failures: face.strikes,
            cooldown_seconds: remaining(&face.cooldown),
            recovery_failures: recovery.failures,
            recovery_cooldown_seconds: remaining(&recovery.cooldown),
            recovery_required: recovery.failures >= LIMIT,
        })
    }
    pub(crate) fn reset(
        &self,
        admin: bool,
        active: impl Fn() -> bool,
        verify: impl FnOnce() -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        if !active() {
            return Err(REFUSED);
        }
        {
            let dir = self.store.lock().map_err(|_| UNAVAILABLE)?;
            self.store
                .read(&dir, &self.account)
                .map_err(|_| UNAVAILABLE)?;
            let mut a = self.read(&dir).map_err(|_| UNAVAILABLE)?;
            if !admin {
                let now = self.now().map_err(|_| UNAVAILABLE)?;
                if a.settle(&now).map_err(|_| UNAVAILABLE)? {
                    self.commit(&dir, &a).map_err(|_| UNAVAILABLE)?;
                }
                if a.failures >= LIMIT || a.cooldown.is_some() {
                    return Err(BLOCKED);
                }
                a.failures += 1;
                a.pending = true;
                self.commit(&dir, &a).map_err(|_| UNAVAILABLE)?;
            }
        }
        if !admin && (!active() || verify().is_err()) {
            // A completed refusal or abandoned reservation retains its charge.
            // Settlement arms the delay from completion, not verifier start.
            self.status()?;
            return Err(REFUSED);
        }
        let dir = self.store.lock().map_err(|_| UNAVAILABLE)?;
        self.store
            .read(&dir, &self.account)
            .map_err(|_| UNAVAILABLE)?;
        self.read(&dir).map_err(|_| UNAVAILABLE)?;
        if !active() {
            return Err(REFUSED);
        }
        self.store
            .commit(&dir, &Record::reset(&self.account), self.writer)
            .map_err(|_| UNCONFIRMED)?;
        // Face first: a torn two-file reset leaves a conservative recovery
        // charge. It cannot replenish password guesses without verified proof.
        if !active() {
            return Err(UNCONFIRMED);
        }
        self.commit(&dir, &Attempts::empty(&self.account))
            .map_err(|_| UNCONFIRMED)?;
        if admin {
            let empty = Attempts::empty(&self.account);
            for scope in SecretScope::ALL {
                if !active() {
                    return Err(UNCONFIRMED);
                }
                let path = self.secret_path(&dir, scope);
                match std::fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Ok(meta) if meta.is_file() => {
                        self.commit_at(&path, &empty).map_err(|_| UNCONFIRMED)?;
                    }
                    Ok(_) | Err(_) => return Err(UNCONFIRMED),
                }
            }
        }
        if !active() {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }
}

/// Independent secret-verification scopes so verifying one secret (e.g. a
/// login password) can never reset the failure budget of another secret (e.g.
/// a recovery passphrase or a GNOME keyring token wrap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretScope {
    /// Login password verification during `SealPassword` (and token rearm).
    Seal,
    /// Token recovery-wrap verification during `ReleaseTokenForDisarm`.
    Disarm,
    /// Recovery passphrase verification during `RecoveryRestore`.
    Recovery,
}

impl SecretScope {
    const ALL: [Self; 3] = [Self::Seal, Self::Disarm, Self::Recovery];

    const fn suffix(self) -> &'static str {
        match self {
            Self::Seal => "secret-seal",
            Self::Disarm => "secret-disarm",
            Self::Recovery => "secret-recovery",
        }
    }
}

/// Durable per-account secret-verification rate limit and cooldown, reusing
/// [`Attempts`]'s crash-safe pessimistic-reservation state machine and the
/// per-account retry operation lock.
pub(crate) struct SecretVerification {
    store: Store,
    account: Account,
    scope: SecretScope,
    clock: Clock,
    writer: Writer,
    _operation: RetryLock,
}

/// Bounded failure stage for secret-verification counter settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SettlementStage {
    Open,
    Lock,
    Metadata,
    Read,
    Clock,
    Settle,
    Commit,
    SyncUncertain,
}

impl SettlementStage {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Lock => "lock",
            Self::Metadata => "metadata",
            Self::Read => "read",
            Self::Clock => "clock",
            Self::Settle => "settle",
            Self::Commit => "commit",
            Self::SyncUncertain => "sync-uncertain",
        }
    }
}

/// Format one bounded warning line when settling a secret-verification counter fails.
pub(crate) fn format_settlement_failure(
    operation: &'static str,
    action: &'static str,
    scope: SecretScope,
    stage: SettlementStage,
) -> String {
    format!(
        "irlumed: {operation}: {action} of {} verification counter failed at stage={}; check retry state",
        scope.suffix(),
        stage.label(),
    )
}

/// Emit one bounded warning when settling a secret-verification counter fails.
pub(crate) fn warn_settlement_failure(
    operation: &'static str,
    action: &'static str,
    scope: SecretScope,
    stage: SettlementStage,
) {
    irlume_common::jout_warn!(
        "{}",
        format_settlement_failure(operation, action, scope, stage)
    );
}

impl SecretVerification {
    /// Open the secret-verification throttle gate for the pinned account `uid`
    /// without re-resolving the username through NSS.
    pub(crate) fn for_account(uid: Option<u32>, scope: SecretScope) -> Result<Self, &'static str> {
        let a = uid
            .ok_or_else(invalid)
            .and_then(account_of)
            .map_err(|_| SECRET_UNAVAILABLE)?;
        Self::begin(
            production_store().map_err(|_| SECRET_UNAVAILABLE)?,
            a,
            scope,
            linux_clock,
            write_atomic_reporting,
        )
        .map_err(|e| map_open_error(&e, SECRET_BUSY, SECRET_UNAVAILABLE))
    }

    fn begin(
        store: Store,
        account: Account,
        scope: SecretScope,
        clock: Clock,
        writer: Writer,
    ) -> io::Result<Self> {
        let operation = store.operation(&account)?;
        Ok(Self {
            store,
            account,
            scope,
            clock,
            writer,
            _operation: operation,
        })
    }

    fn attempts(&self) -> AttemptsFile<'_> {
        AttemptsFile {
            store: &self.store,
            account: &self.account,
            clock: self.clock,
            writer: self.writer,
            suffix: self.scope.suffix(),
        }
    }

    fn now(&self) -> io::Result<Tick> {
        self.attempts().now()
    }

    fn path(&self, dir: &File) -> PathBuf {
        self.attempts().path(dir)
    }

    fn read(&self, dir: &File) -> io::Result<Attempts> {
        self.attempts().read(dir)
    }

    fn commit(&self, dir: &File, a: &Attempts) -> io::Result<()> {
        self.attempts().commit(dir, a)
    }

    fn commit_settlement(&self, dir: &File, a: &Attempts) -> Result<(), SettlementStage> {
        self.attempts().commit_settlement(dir, a)
    }

    /// Check cooldown/limit and durably charge one pending verification attempt
    /// before executing password/passphrase cryptographic verification.
    pub(crate) fn reserve_attempt(&self) -> Result<(), &'static str> {
        let dir = self.store.lock().map_err(|_| SECRET_UNAVAILABLE)?;
        let mut a = self.read(&dir).map_err(|_| SECRET_UNAVAILABLE)?;
        let now = self.now().map_err(|_| SECRET_UNAVAILABLE)?;
        if a.settle(&now).map_err(|_| SECRET_UNAVAILABLE)? {
            self.commit(&dir, &a).map_err(|_| SECRET_UNAVAILABLE)?;
        }
        if a.failures >= LIMIT || a.cooldown.is_some() {
            return Err(SECRET_BLOCKED);
        }
        a.failures += 1;
        a.pending = true;
        self.commit(&dir, &a).map_err(|_| SECRET_UNAVAILABLE)
    }

    /// Settle a failed verification attempt, arming the 30-second cooldown once
    /// `DELAY_AFTER` failures have accumulated.
    pub(crate) fn record_failure(&self) -> Result<(), SettlementStage> {
        let dir = self.store.lock().map_err(|_| SettlementStage::Lock)?;
        let mut a = self.read(&dir).map_err(|_| SettlementStage::Read)?;
        let now = self.now().map_err(|_| SettlementStage::Clock)?;
        if a.settle(&now).map_err(|_| SettlementStage::Settle)? {
            self.commit_settlement(&dir, &a)?;
        }
        Ok(())
    }

    /// Release only the pending reservation from this attempt without clearing
    /// prior settled failures, when an operation aborts due to contention or a
    /// transient backend error rather than a wrong secret.
    pub(crate) fn release_reservation(&self) -> Result<(), SettlementStage> {
        let dir = self.store.lock().map_err(|_| SettlementStage::Lock)?;
        let mut a = self.read(&dir).map_err(|_| SettlementStage::Read)?;
        if a.pending {
            a.pending = false;
            a.failures = a.failures.saturating_sub(1);
            self.commit_settlement(&dir, &a)?;
        }
        Ok(())
    }

    /// Clear failures for this scope after cryptographic verification succeeds.
    pub(crate) fn record_success(&self) -> Result<(), SettlementStage> {
        let dir = self.store.lock().map_err(|_| SettlementStage::Lock)?;
        self.commit_settlement(&dir, &Attempts::empty(&self.account))
    }

    fn clear_existing(&self) -> Result<(), SettlementStage> {
        let dir = self.store.lock().map_err(|_| SettlementStage::Lock)?;
        let path = self.path(&dir);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(meta) if meta.is_file() => {
                self.commit_settlement(&dir, &Attempts::empty(&self.account))
            }
            Ok(_) | Err(_) => Err(SettlementStage::Metadata),
        }
    }

    /// Best-effort durable clear of `scope` for the pinned account `uid` after
    /// a privileged root completion of the corresponding operation.
    pub(crate) fn clear_for_account(
        uid: Option<u32>,
        scope: SecretScope,
    ) -> Result<(), SettlementStage> {
        let gate = Self::for_account(uid, scope).map_err(|_| SettlementStage::Open)?;
        gate.clear_existing()
    }
}

#[cfg(test)]
mod contention_tests {
    use super::*;
    use crate::tests::env_lock;

    struct RestoreStateDir {
        old: Option<std::ffi::OsString>,
        dir: PathBuf,
    }

    impl RestoreStateDir {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = std::env::temp_dir()
                .join(format!("irlume-recovery-busy-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let old = std::env::var_os("IRLUME_STATE_DIR");
            std::env::set_var("IRLUME_STATE_DIR", &dir);
            Self { old, dir }
        }
    }

    impl Drop for RestoreStateDir {
        fn drop(&mut self) {
            match &self.old {
                Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
                None => std::env::remove_var("IRLUME_STATE_DIR"),
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn for_account_reports_busy_not_unavailable_on_operation_lock_contention() {
        let _env = env_lock();
        let _dir = RestoreStateDir::new("contention");
        // SAFETY: geteuid has no preconditions or side effects.
        let uid = unsafe { libc::geteuid() };

        assert_eq!(
            map_open_error(
                &io::Error::from(io::ErrorKind::WouldBlock),
                RECOVERY_BUSY,
                UNAVAILABLE,
            ),
            RECOVERY_BUSY
        );
        assert_eq!(
            map_open_error(
                &io::Error::from(io::ErrorKind::InvalidData),
                RECOVERY_BUSY,
                UNAVAILABLE,
            ),
            UNAVAILABLE
        );
        assert_eq!(
            map_open_error(
                &io::Error::from(io::ErrorKind::WouldBlock),
                SECRET_BUSY,
                SECRET_UNAVAILABLE,
            ),
            SECRET_BUSY
        );

        let held = Recovery::for_account(Some(uid)).expect("initial recovery gate");

        let rec_err = Recovery::for_account(Some(uid))
            .err()
            .expect("contended Recovery::for_account must fail");
        assert_eq!(rec_err, RECOVERY_BUSY);
        assert!(
            !rec_err.contains("administrator"),
            "lock contention must not blame administrator setup: {rec_err}"
        );

        let sec_err = SecretVerification::for_account(Some(uid), SecretScope::Seal)
            .err()
            .expect("contended SecretVerification::for_account must fail");
        assert_eq!(sec_err, SECRET_BUSY);
        assert!(
            !sec_err.contains("administrator"),
            "secret lock contention must not blame administrator setup: {sec_err}"
        );

        drop(held);
        assert!(
            Recovery::for_account(Some(uid)).is_ok(),
            "Recovery::for_account must succeed after contention clears"
        );
        assert!(
            SecretVerification::for_account(Some(uid), SecretScope::Seal).is_ok(),
            "SecretVerification::for_account must succeed after contention clears"
        );
    }
}
