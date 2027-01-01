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
const SECRET_BLOCKED: &str =
    "too many recent password or passphrase verification attempts; wait and try again or ask an administrator";
const SECRET_UNAVAILABLE: &str =
    "secret verification throttle state unavailable; ask an administrator to check /var/lib/irlume/retry";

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
        .map_err(|_| UNAVAILABLE)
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
    fn now(&self) -> io::Result<Tick> {
        let t = (self.clock)()?;
        if !valid_boot(&t.boot) {
            return Err(invalid());
        }
        Ok(t)
    }
    fn path(&self, dir: &File) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{}.reset.json",
            dir.as_raw_fd(),
            self.account.uid
        ))
    }
    fn secret_path(&self, dir: &File, scope: SecretScope) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{}.{}.json",
            dir.as_raw_fd(),
            self.account.uid,
            scope.suffix()
        ))
    }
    fn read(&self, dir: &File) -> io::Result<Attempts> {
        let a = match self.store.read_bytes(dir, &self.path(dir))? {
            Some(b) => serde_json::from_slice(&b).map_err(|_| invalid())?,
            None => Attempts::empty(&self.account),
        };
        a.validate(&self.account)?;
        Ok(a)
    }
    fn commit_at(&self, path: &Path, a: &Attempts) -> io::Result<()> {
        a.validate(&self.account)?;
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
        .map_err(|_| SECRET_UNAVAILABLE)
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

    fn now(&self) -> io::Result<Tick> {
        let t = (self.clock)()?;
        if !valid_boot(&t.boot) {
            return Err(invalid());
        }
        Ok(t)
    }

    fn path(&self, dir: &File) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{}.{}.json",
            dir.as_raw_fd(),
            self.account.uid,
            self.scope.suffix()
        ))
    }

    fn read(&self, dir: &File) -> io::Result<Attempts> {
        let a = match self.store.read_bytes(dir, &self.path(dir))? {
            Some(b) => serde_json::from_slice(&b).map_err(|_| invalid())?,
            None => Attempts::empty(&self.account),
        };
        a.validate(&self.account)?;
        Ok(a)
    }

    fn commit(&self, dir: &File, a: &Attempts) -> io::Result<()> {
        a.validate(&self.account)?;
        let bytes = serde_json::to_vec(a).map_err(|_| invalid())?;
        if bytes.len() > MAX_RECORD as usize {
            return Err(invalid());
        }
        match (self.writer)(&self.path(dir), &bytes, 0o600)? {
            AtomicWrite::Durable => Ok(()),
            AtomicWrite::VisibleNotDurable(e) => Err(e),
        }
    }

    fn commit_settlement(&self, dir: &File, a: &Attempts) -> Result<(), SettlementStage> {
        a.validate(&self.account)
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
