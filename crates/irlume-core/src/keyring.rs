// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! TPM-sealed login password for keyring/wallet unlock.
//!
//! After a face login there is no typed password for `pam_gnome_keyring` /
//! `pam_kwallet` to unlock the wallet with. We bridge that gap: at setup the
//! user's login password is sealed in the TPM ([`tpm`]), and on a successful
//! live face match `irlumed` unseals it and hands it to the PAM module, which
//! sets it as `PAM_AUTHTOK` so the downstream keyring module unlocks the wallet.
//!
//! The sealed envelope is stored ROOT-ONLY under `/var/lib/irlume/keyring`
//! (override `IRLUME_KEYRING_DIR`), deliberately NOT in the user's home (where
//! the templates live), so the wrapped login secret is never under user control.
//! It is TPM-wrapped regardless, but defence in depth.

use crate::account::{Account, Record};
use crate::envelope::{SealedEnvelope, SecretKind};
use crate::tpm;
use irlume_common::{Error, Result};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

/// Return the sealed-password directory used by this process so diagnostics
/// and envelope operations resolve the same overrides and state directory.
// See the template-key note: the fallback must honor `IRLUME_STATE_DIR`, or a
// sandboxed root `keyring forget` deletes the live armed seal.
pub fn keyring_dir() -> PathBuf {
    std::env::var("IRLUME_KEYRING_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| irlume_common::state_dir().join("keyring"))
}

pub fn envelope_path(user: &str) -> PathBuf {
    keyring_dir().join(format!("{user}.json"))
}

/// Seal `password` for `user` so a later face login can release it. Overwrites
/// any existing sealed password (re-arming, e.g. after a password change).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn seal_password(user: &str, password: &[u8]) -> Result<()> {
    seal_secret(user, password, SecretKind::LoginPassword)
}

/// Seal `secret` for `user`, recording what it is.
///
/// The kind is stamped here rather than in [`tpm::seal`], which wraps bytes and
/// has no business knowing what they mean.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn seal_secret(user: &str, secret: &[u8], kind: SecretKind) -> Result<()> {
    seal_secret_for(user, secret, kind, &mut Account::new(user), None)
}

/// The record kind a keyring envelope of `kind` is refused as.
fn record_for(kind: SecretKind) -> Record {
    match kind {
        SecretKind::GnomeKeyringToken => Record::KeyringToken,
        SecretKind::LoginPassword | SecretKind::KdeWalletKey => Record::SealedSecret,
    }
}

/// [`seal_secret`], recording the account's uid through `account`
/// (`existing`: the uid the envelope it replaces carries).
fn seal_secret_for(
    user: &str,
    secret: &[u8],
    kind: SecretKind,
    account: &mut Account<'_>,
    existing: Option<u32>,
) -> Result<()> {
    if kind == SecretKind::GnomeKeyringToken {
        // Tokens are armed through [`arm_gnome_token`], which mints the bytes
        // and writes the password wrap in the same envelope. Accepting one here
        // would write a token envelope with no wrap, and the first PCR drift
        // would strand the keyring it was re-keyed to.
        return Err(Error::Protocol(
            "a GNOME keyring token is armed via arm_gnome_token, not sealed directly".into(),
        ));
    }
    if secret.is_empty() {
        // Keep the wording the login path has always used; the wallet key gets
        // its own so the message names what was actually empty.
        return Err(Error::Protocol(
            match kind {
                SecretKind::LoginPassword => "refusing to seal an empty password",
                SecretKind::KdeWalletKey => "refusing to seal an empty KDE wallet key",
                SecretKind::GnomeKeyringToken => unreachable!("refused above"),
            }
            .to_string(),
        ));
    }
    if kind == SecretKind::KdeWalletKey && secret.len() != crate::kwallet::KEY_LEN {
        // ksecretd reads exactly KEY_LEN bytes off the pipe. Sealing any other
        // length produces an envelope that can never open the wallet, and the
        // failure would not show up until a login.
        return Err(Error::Protocol(format!(
            "a KDE wallet key must be exactly {} bytes, got {}",
            crate::kwallet::KEY_LEN,
            secret.len()
        )));
    }
    let uid = account.uid_to_record(record_for(kind), existing)?;
    let mut env = tpm::seal(secret)?;
    env.secret = kind;
    env.uid = uid;
    save_envelope(user, &env)
}

/// Write `env` as `user`'s keyring envelope through
/// `storage_key::publish_envelope`, which records a move off the original
/// storage key (ADR-0034, Phase 3 amendment). A write that is visible but not
/// durable is an error, as for [`SealedEnvelope::save`].
fn save_envelope(user: &str, env: &SealedEnvelope) -> Result<()> {
    match publish_envelope(user, env)? {
        irlume_common::AtomicWrite::Durable => Ok(()),
        irlume_common::AtomicWrite::VisibleNotDurable(e) => Err(Error::Io(e.to_string())),
    }
}

/// [`save_envelope`], telling a visible write from one that published
/// nothing, as [`SealedEnvelope::save_reporting`] does.
fn publish_envelope(user: &str, env: &SealedEnvelope) -> Result<irlume_common::AtomicWrite> {
    crate::storage_key::publish_envelope(
        &envelope_path(user),
        crate::storage_key::EnvelopeScope::Keyring,
        user,
        env,
    )
}

/// Length in bytes of entropy behind a GNOME keyring token; the token itself is
/// its lowercase-hex form (64 ASCII characters), because the keyring credential
/// is a string and hex survives every string channel it must cross (the control
/// socket, PAM data, the daemon wire) without escaping.
pub const GNOME_TOKEN_BYTES: usize = 32;

/// Mint a fresh keyring token: 256 bits from the OS RNG, hex-encoded.
fn mint_gnome_token() -> Zeroizing<String> {
    use rand::Rng;
    let mut raw = Zeroizing::new([0u8; GNOME_TOKEN_BYTES]);
    rand::rng().fill_bytes(&mut *raw);
    let mut out = Zeroizing::new(String::with_capacity(GNOME_TOKEN_BYTES * 2));
    for b in raw.iter() {
        use std::fmt::Write;
        // Infallible for String; expect() documents that rather than unwrap.
        write!(out, "{b:02x}").expect("writing hex to a String cannot fail");
    }
    out
}

/// Arm GNOME-keyring unlock for `user`: mint a token, seal it in the TPM, wrap
/// it under the login `password` (the recovery path for PCR drift), save the
/// envelope, and return the token so the caller can re-key the login keyring
/// to it. irlumed checks `password` against the login hash first where it can
/// read one; where it cannot, a first arm goes ahead unchecked.
///
/// Ordering is load-bearing: the envelope is durable BEFORE the caller re-keys
/// the keyring. A crash after this returns but before the re-key leaves the
/// keyring still keyed to the password (the envelope's token merely goes
/// unused until a re-arm); the other order would re-key the keyring to a token
/// that no longer exists anywhere, which is unrecoverable.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn arm_gnome_token(user: &str, password: &[u8]) -> Result<Zeroizing<String>> {
    if password.is_empty() {
        return Err(Error::Protocol(
            "refusing to arm a keyring token for an empty password".into(),
        ));
    }
    let uid = Account::new(user).uid_to_record(Record::KeyringToken, None)?;
    let token = mint_gnome_token();
    let mut env = tpm::seal(token.as_bytes())?;
    env.secret = SecretKind::GnomeKeyringToken;
    env.password_wrap = Some(crate::recovery::wrap(password, token.as_bytes())?);
    env.uid = uid;
    save_envelope(user, &env)?;
    Ok(token)
}

/// Re-arm an EXISTING token envelope, reusing its token.
///
/// Minting a fresh token here would be the trap: the login keyring's current
/// credential is the old token, so the caller's `CHANGE(password -> new)`
/// would be denied while the only copy of the old token had already been
/// overwritten, stranding the keyring permanently. Instead the existing token
/// is recovered (TPM seal first, password wrap second, so this also works
/// after PCR drift), the envelope is rebuilt against today's policy and
/// re-wrapped under the possibly-new password, and the SAME token is returned.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn rearm_gnome_token(user: &str, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if password.is_empty() {
        return Err(Error::Protocol(
            "refusing to re-arm a keyring token for an empty password".into(),
        ));
    }
    let path = envelope_path(user);
    let env = SealedEnvelope::load(&path)?;
    // A token sealed for another uid is never returned for a re-arm.
    let mut account = Account::new(user);
    account.require(record_for(env.secret), env.uid)?;
    if env.secret != SecretKind::GnomeKeyringToken {
        return Err(Error::Policy(format!(
            "'{user}' has a {} armed, not a keyring token",
            env.secret.describe()
        )));
    }
    let token = match tpm::unseal(&env) {
        Ok(t) => t,
        Err(unseal_err) => {
            let Some(wrap) = env.password_wrap.as_ref() else {
                return Err(Error::Policy(format!(
                    "keyring token for '{user}': TPM unseal failed ({unseal_err}) and the \
                     envelope has no password wrap; keep it for recovery. GNOME token disarm \
                     is currently unavailable"
                )));
            };
            crate::recovery::unwrap(password, wrap).map_err(|_| {
                Error::Policy(format!(
                    "keyring token for '{user}': TPM unseal failed ({unseal_err}) and this \
                     password does not open the recovery wrap; envelope left untouched"
                ))
            })?
        }
    };
    let uid = account.uid_to_record(Record::KeyringToken, env.uid)?;
    let mut fresh = tpm::seal(&token)?;
    fresh.secret = SecretKind::GnomeKeyringToken;
    fresh.password_wrap = Some(crate::recovery::wrap(password, &token)?);
    fresh.uid = uid;
    save_envelope(user, &fresh)?;
    Ok(token)
}

/// Derive the secret of `kind` that `user` should have sealed, from their
/// login password (checked by irlumed where it can read the login hash).
///
/// For [`SecretKind::KdeWalletKey`] this is PBKDF2 over the caller-supplied
/// wallet salt, matching what `pam_kwallet5` computes. Note what that implies after
/// a password change: the wallet is still keyed to the OLD derived key until
/// the user re-keys it in KWallet, so deriving from the new password yields a
/// key that does not open it. That is not a regression we introduce; it is
/// exactly what `pam_kwallet5` does with the new password, and the user fixes
/// it the same way, by changing the wallet password.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn derive_secret(
    kind: SecretKind,
    password: &[u8],
    wallet_salt: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    match kind {
        // A login password needs no home, and demanding one would strand any
        // account NSS cannot resolve a home directory for.
        SecretKind::LoginPassword => Ok(Zeroizing::new(password.to_vec())),
        SecretKind::KdeWalletKey => match wallet_salt {
            Some(salt) => crate::kwallet::derive_key(password, salt),
            None => Err(Error::Policy(
                "a KDE wallet key needs the account-scoped wallet salt".into(),
            )),
        },
        // Random by construction. Every caller that wants "the secret this
        // password implies" must not exist for tokens; the reseal path handles
        // them through the envelope's password_wrap instead.
        SecretKind::GnomeKeyringToken => Err(Error::Policy(
            "a GNOME keyring token is random and cannot be derived from the password".into(),
        )),
    }
}

/// What kind of secret `user` currently has armed, if any.
pub fn sealed_kind(user: &str) -> Option<SecretKind> {
    SealedEnvelope::load(&envelope_path(user))
        .ok()
        .map(|e| e.secret)
}

/// What kind of secret `user` has armed, telling "nothing is armed" apart
/// from "could not tell".
///
/// [`sealed_kind`] reads both as `None`. A caller about to seal over the
/// envelope cannot: an envelope that exists but cannot be read may hold the
/// only copy of a GNOME keyring token.
///
/// # Errors
/// [`Error::Policy`] when the envelope exists but cannot be loaded, or when
/// whether it exists cannot be told (an unreadable keyring directory).
pub fn read_sealed_kind(user: &str) -> Result<Option<SecretKind>> {
    let path = envelope_path(user);
    let unreadable = |e: String| {
        Error::Policy(format!(
            "the sealed secret for '{user}' cannot be read ({e})"
        ))
    };
    if !crate::path_present(&path).map_err(|e| unreadable(e.to_string()))? {
        return Ok(None);
    }
    SealedEnvelope::load(&path)
        .map(|env| Some(env.secret))
        .map_err(|e| unreadable(e.to_string()))
}

/// Every sealed envelope on this machine, as `(user, kind)`.
///
/// Enumerates the ENVELOPE directory, not enrolled users: `keyring arm` does
/// not require an enrollment, so a user can hold a sealed token and never
/// appear in `storage::list_users()`.
///
/// Any unreadable or malformed envelope is an ERROR, never a skipped entry. A
/// destructive caller cannot assume the kind of an envelope it could not read,
/// and the difference between "no token here" and "could not tell" is the
/// difference between a safe teardown and erasing the only copy of the secret
/// a login keyring is encrypted under.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn list_sealed_kinds() -> Result<Vec<(String, SecretKind)>> {
    sealed_kinds_at(&keyring_dir())
}

/// [`list_sealed_kinds`] against an explicit state root, for callers that
/// sweep state the process environment does not carry (the uninstaller's
/// source-install roots under `~/.local/share/irlume`). Resolution mirrors
/// the default minus the environment override: the root's `keyring` dir.
///
/// # Errors
/// Same conditions as [`list_sealed_kinds`]: an unreadable directory, an
/// unreadable envelope name, or an envelope that fails to load.
pub fn list_sealed_kinds_in(state_root: &Path) -> Result<Vec<(String, SecretKind)>> {
    sealed_kinds_at(&state_root.join("keyring"))
}

/// [`list_sealed_kinds`] over an explicit keyring directory, such as one
/// irlumed's unit points `IRLUME_KEYRING_DIR` at, which a separately started
/// CLI does not inherit.
///
/// # Errors
/// Same conditions as [`list_sealed_kinds`].
pub fn list_sealed_kinds_at(dir: &Path) -> Result<Vec<(String, SecretKind)>> {
    sealed_kinds_at(dir)
}

fn sealed_kinds_at(dir: &Path) -> Result<Vec<(String, SecretKind)>> {
    inspect_sealed_at(dir)?
        .into_iter()
        .map(|entry| entry.kind.map(|kind| (entry.user, kind)))
        .collect()
}

/// One `*.json` entry of a keyring directory, as [`inspect_sealed_at`] found
/// it.
#[derive(Debug)]
pub struct SealedEntry {
    /// The account the file name names; lossy for a name that is not UTF-8,
    /// which irlume never writes.
    pub user: String,
    /// The entry's file name.
    pub file_name: std::ffi::OsString,
    /// The uid owning the entry itself (a link, never its target), `None`
    /// when that could not be read.
    pub owner: Option<u32>,
    /// What the envelope seals, or why it could not be read.
    pub kind: Result<SecretKind>,
}

/// Every `*.json` entry of the keyring directory `dir`, sorted by account,
/// each with its own outcome. For a caller that weighs an entry it cannot
/// read by who owns it, such as the uninstaller's sweep of per-account state;
/// [`list_sealed_kinds_at`] is the fail-closed reading, where the first entry
/// that cannot be read is the error.
///
/// # Errors
/// The directory cannot be listed. A missing directory is an empty list.
pub fn inspect_sealed_at(dir: &Path) -> Result<Vec<SealedEntry>> {
    use std::os::unix::fs::MetadataExt as _;
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        // A machine that never armed anything has no directory, which is a
        // real answer: nothing is sealed.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Io(format!("read {}: {e}", dir.display()))),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Error::Io(format!("read {}: {e}", dir.display())))?;
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        // Read relative to the listed directory, without following a link.
        let owner = entry.metadata().ok().map(|meta| meta.uid());
        let (user, kind) = match path.file_stem().and_then(|x| x.to_str()) {
            Some(user) => (
                user.to_string(),
                SealedEnvelope::load(&path).map(|env| env.secret),
            ),
            None => (
                path.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                Err(Error::Protocol(format!(
                    "unreadable envelope name: {}",
                    path.display()
                ))),
            ),
        };
        out.push(SealedEntry {
            user,
            file_name: entry.file_name(),
            owner,
            kind,
        });
    }
    out.sort_by(|a, b| a.user.cmp(&b.user));
    Ok(out)
}

/// A released secret together with what it is.
pub struct Unsealed {
    pub secret: Zeroizing<Vec<u8>>,
    pub kind: SecretKind,
}

/// Release `user`'s sealed secret from the TPM, and say what it is.
///
/// One envelope load produces both. Reading the bytes and then re-reading the
/// file for its kind is two observations of something a concurrent `keyring
/// arm` can replace between them, which would tag one envelope's bytes with
/// another's kind: a 56-byte wallet key routed into `PAM_AUTHTOK`, or a
/// password sent to the wallet daemon. It also removes the second read's
/// failure path, which collapsed "could not read the kind" into "login
/// password" and let an unreadable file authorise the wrong delivery.
///
/// Fails if none is armed or if the bound PCR policy is no longer satisfied
/// (e.g. Secure Boot config changed); the caller then falls back to the typed
/// password and the wallet stays locked until the user re-arms.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn unseal_secret(user: &str) -> Result<Unsealed> {
    #[cfg(any(test, feature = "test-support"))]
    test_support::record_call();

    let result = unseal_secret_as(user, &mut Account::new(user));

    #[cfg(any(test, feature = "test-support"))]
    if result.is_ok() {
        test_support::record_success();
    }
    result
}

/// [`unseal_secret`], resolving the account through `account`. An envelope
/// recorded for another uid, or carrying a uid when the account's cannot be
/// resolved, is not released.
fn unseal_secret_as(user: &str, account: &mut Account<'_>) -> Result<Unsealed> {
    let path = envelope_path(user);
    if !crate::path_present(&path).map_err(|e| Error::Io(e.to_string()))? {
        return Err(Error::Policy(format!(
            "no sealed password for '{user}': run `irlume keyring arm`"
        )));
    }
    let env = SealedEnvelope::load(&path)?;
    account.require(record_for(env.secret), env.uid)?;
    let kind = env.secret;
    Ok(Unsealed {
        secret: tpm::unseal(&env)?,
        kind,
    })
}

/// Release `user`'s sealed secret, discarding what kind it is.
///
/// Test-only helper for assertions that check the unsealed bytes without
/// routing on the kind. Production callers use [`unseal_secret`].
#[cfg(test)]
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn unseal_password(user: &str) -> Result<Zeroizing<Vec<u8>>> {
    unseal_secret(user).map(|u| u.secret)
}

/// Outcome of [`reseal_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reseal {
    /// No sealed password is armed for this user; nothing was done. We never
    /// auto-arm from the login hook; arming stays an explicit `keyring arm`.
    NotArmed,
    /// The existing envelope already unseals to this exact password under the
    /// current PCR policy; left untouched (the steady-state on every login),
    /// except that an envelope an earlier release wrote without a uid records
    /// the account's uid, with its sealed blob and policy kept.
    Unchanged,
    /// The envelope was re-sealed against the current PCR policy. Either it no
    /// longer unsealed (PCRs moved: dbx/Secure Boot update) or the password
    /// differed (the user changed it). This is the self-heal.
    Resealed,
    /// The password and PCR policy were unchanged, but a stronger policy is
    /// available (pcrlock was provisioned, or the envelope is a signed Tier 1
    /// one from an earlier release), so the envelope was re-sealed to it,
    /// under irlume's DA-exempt storage key when irlumed has persisted it.
    /// Lets an existing arm move on the next login with no `keyring arm` from
    /// the user.
    Upgraded,
    /// The password and PCR policy were unchanged and no stronger policy is
    /// available, but the envelope was under the original storage key while
    /// irlume's DA-exempt key is persisted, so it was re-sealed under that
    /// key with a policy no weaker (ADR-0034 §3.3): a TPM lockout no longer
    /// stops the keyring release.
    MovedToDaExemptKey,
}

impl Reseal {
    /// The outcome for a move that gained `gain`.
    fn moved(gain: tpm::MoveGain) -> Self {
        match gain {
            tpm::MoveGain::DaExemptKey => Self::MovedToDaExemptKey,
            tpm::MoveGain::StrongerPolicy | tpm::MoveGain::Both => Self::Upgraded,
        }
    }
}

/// Self-heal: re-seal `user`'s login password against the *current* PCR policy,
/// but only when it's both armed and actually stale.
///
/// SAFETY CONTRACT: the caller MUST pass only a password that has been
/// VERIFIED correct (i.e. `pam_unix` accepted it). This function cannot tell a
/// genuine new password from a typo on its own; that guarantee comes from
/// WHERE it is called: the PAM **session** phase, which only runs after
/// authentication has already succeeded. (An earlier version called it from an
/// `optional` auth line that also ran after a FAILED password attempt, which let
/// a typo overwrite the good seal; that path has been deleted. Never call this
/// anywhere auth success is not already established.) A session can also
/// follow a grant from another factor after a typed password, so irlumed
/// first refuses a password that fails its login-hash check where it can
/// read the account's hash.
///
/// Given a verified password it writes nothing in the common case:
///   * not armed            -> `NotArmed` (never auto-arm)
///   * unseals to same `pw` -> `Unchanged` (PCRs still match, password same)
///   * unseal fails OR diff  -> reseal, `Resealed`
///
/// The "unseal fails" branch is what fixes a dbx/Secure-Boot update: the old
/// envelope's PCR7 policy no longer satisfies, so we rebind to today's PCRs
/// using the password the user just proved (via a successful login) they know.
///
/// An envelope an earlier release wrote without a uid records the account's
/// uid on the first such login that finds it holds this password's secret,
/// also when the answer is `Unchanged`: only the uid field is written.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn reseal_password(user: &str, password: &[u8], wallet_salt: Option<&[u8]>) -> Result<Reseal> {
    if password.is_empty() {
        return Err(Error::Protocol(
            "refusing to reseal an empty password".into(),
        ));
    }
    let path = envelope_path(user);
    if !sealed_password_present(user)? {
        return Ok(Reseal::NotArmed);
    }
    // Reseal whatever kind is already armed. Deriving the wrong kind here would
    // quietly replace a working envelope with one that opens nothing, and the
    // damage would not show up until the next login. A LOAD error must
    // propagate rather than default the kind: defaulting an unreadable token
    // envelope to `LoginPassword` would overwrite it with a password seal
    // below, and the keyring it was re-keyed to would be stranded.
    let env = SealedEnvelope::load(&path)?;
    // An envelope recorded for another uid is left as it is: re-sealing it
    // would record this account's uid on it.
    let mut account = Account::new(user);
    account.require(record_for(env.secret), env.uid)?;
    let kind = env.secret;
    let recorded = env.uid;
    if kind == SecretKind::GnomeKeyringToken {
        return reseal_token(user, password, env, &mut account);
    }
    let secret = match derive_secret(kind, password, wallet_salt) {
        Ok(s) => s,
        // A KDE wallet key cannot be derived without the salt. Leaving the
        // existing envelope alone is the safe outcome: it may still be valid,
        // and overwriting it on a machine where the salt has gone missing would
        // destroy a working arm.
        Err(e) => {
            return Err(Error::Policy(format!(
                "cannot reseal the {} for '{user}': {e}",
                kind.describe()
            )))
        }
    };
    let password = secret.as_slice();
    // If the current envelope still unseals to the same secret, there is nothing
    // to reseal for correctness; don't churn the TPM on every single login.
    if let Ok(current) = tpm::unseal(&env) {
        if current.as_slice() == password {
            // One exception: if a strictly stronger policy is available than
            // the one this envelope was written under (pcrlock provisioned
            // since, or a signed Tier 1 envelope from an earlier release), or
            // the envelope is under the original storage key while irlume's
            // DA-exempt key is persisted (ADR-0034 §3.3), move without the
            // user re-arming. Only fires when a move is actually possible,
            // and only adopts the new envelope if it gains a stronger policy
            // or the DA-exempt key and unseals to the same secret, so a
            // machine with nothing to gain writes nothing.
            // Without a uid to record, the move waits for a later login.
            let upgrade = tpm::move_available(&env)
                .then(|| account.uid_to_record(record_for(kind), env.uid).ok())
                .flatten();
            if let Some(uid) = upgrade {
                let mut candidate = tpm::seal(password)?;
                // Carry the kind across the upgrade. tpm::seal defaults it,
                // so without this a tier climb would rewrite a wallet-key
                // envelope as a login-password one and the next login would
                // hand 56 bytes of key to pam_gnome_keyring as an AUTHTOK.
                candidate.secret = kind;
                candidate.uid = uid;
                if let Some(gain) = tpm::move_gain(&candidate, &env) {
                    check_round_trip(&candidate, password)?;
                    publish_move(user, &candidate, gain)?;
                    return Ok(Reseal::moved(gain));
                }
            }
            record_uid_on_unbound(user, env, &mut account)?;
            return Ok(Reseal::Unchanged);
        }
    }
    seal_secret_for(user, password, kind, &mut account, recorded)?;
    Ok(Reseal::Resealed)
}

/// Record the account's uid on `env`, `user`'s envelope as a verified login
/// found it: it holds the secret that login's password gives, under the
/// policy it already has. Only for an envelope an earlier release wrote
/// without a uid; the sealed blob and its policy are kept as they are, so no
/// TPM operation is needed. Without this, an envelope that neither changes
/// nor moves to a stronger policy would stay without a uid, and be released
/// to any later account of the name. Nothing is written when the envelope
/// records a uid already, the name resolves to no account, or the uid cannot
/// be resolved (a later login records it).
///
/// # Errors
/// Returns the save error; the envelope is then left as it was.
fn record_uid_on_unbound(
    user: &str,
    mut env: SealedEnvelope,
    account: &mut Account<'_>,
) -> Result<()> {
    if env.uid.is_some() {
        return Ok(());
    }
    let Ok(Some(uid)) = account.uid_to_record(record_for(env.secret), None) else {
        return Ok(());
    };
    env.uid = Some(uid);
    env.save(&envelope_path(user))
}

/// Unseal `candidate`, the envelope a move sealed `secret` into, and compare.
/// `tpm::seal` unseals only a pcrlock candidate before it returns it, never
/// the literal PCR seal, and a candidate that does not give `secret` back
/// must not replace an envelope that does (ADR-0034 §3.3).
fn check_round_trip(candidate: &SealedEnvelope, secret: &[u8]) -> Result<()> {
    if tpm::unseal(candidate)?.as_slice() != secret {
        return Err(Error::Tpm(
            "the new envelope does not unseal to the same keyring secret".into(),
        ));
    }
    Ok(())
}

/// Write `candidate`, `user`'s moved keyring envelope. Once the new envelope
/// is visible the move happened, even when syncing the directory failed: an
/// error here must mean the old one is still in place. A power loss may
/// bring the old envelope back, which unseals too.
fn publish_move(user: &str, candidate: &SealedEnvelope, gain: tpm::MoveGain) -> Result<()> {
    if let irlume_common::AtomicWrite::VisibleNotDurable(e) = publish_envelope(user, candidate)? {
        eprintln!(
            "irlume: moved the keyring secret of '{user}' to {}, but syncing its directory \
             failed ({e}); after a power loss the previous envelope, which still unseals, may \
             come back",
            gain.describe()
        );
    }
    Ok(())
}

/// `env`'s token sealed under a strictly stronger policy or under irlume's
/// DA-exempt storage key ([`tpm::move_available`]), with its kind and
/// recovery wrap carried over and its round trip checked, and what the move
/// gains; `None` when no move is available, the seal gained nothing, or
/// there is no uid to record (the move then waits for a later login).
fn climbed_token(
    env: &SealedEnvelope,
    token: &[u8],
    account: &mut Account<'_>,
) -> Result<Option<(SealedEnvelope, tpm::MoveGain)>> {
    if !tpm::move_available(env) {
        return Ok(None);
    }
    let Ok(uid) = account.uid_to_record(Record::KeyringToken, env.uid) else {
        return Ok(None);
    };
    let mut candidate = tpm::seal(token)?;
    candidate.uid = uid;
    // tpm::seal knows nothing of kinds or wraps; dropping either here would
    // downgrade the envelope to a password seal (next login routes the token
    // into PAM_AUTHTOK) or amputate the recovery path until the next password
    // change.
    candidate.secret = SecretKind::GnomeKeyringToken;
    candidate.password_wrap = env.password_wrap.clone();
    let Some(gain) = tpm::move_gain(&candidate, env) else {
        return Ok(None);
    };
    check_round_trip(&candidate, token)?;
    Ok(Some((candidate, gain)))
}

/// The token half of [`reseal_password`]. A token cannot be re-derived, so the
/// self-heal runs through the envelope itself: the TPM seal and the password
/// wrap each recover the other.
///
///   * seal unseals, wrap opens under `password`  -> `Unchanged` (or the same
///     tier climb the password kinds get); an envelope without a uid
///     records the account's uid
///   * seal unseals, wrap does not open           -> the user changed their
///     password; re-wrap under the new one (and take a stronger policy in
///     the same write when one is available), `Resealed`
///   * seal fails, wrap opens                     -> PCR drift; re-seal the
///     recovered token, `Resealed`
///   * both fail                                  -> error, envelope untouched:
///     it may still be the only copy of the token, and the caller's password,
///     though PAM-verified, may simply be newer than the wrap
fn reseal_token(
    user: &str,
    password: &[u8],
    env: SealedEnvelope,
    account: &mut Account<'_>,
) -> Result<Reseal> {
    match tpm::unseal(&env) {
        Ok(token) => {
            let wrap_current = env.password_wrap.as_ref().is_some_and(|w| {
                crate::recovery::unwrap(password, w).is_ok_and(|t| t.as_slice() == token.as_slice())
            });
            if !wrap_current {
                // The wrap is stale (password change, or an envelope missing
                // its wrap): refresh it. A stronger policy is taken in the
                // same write, since this login may be the only one before the
                // next password change; failing to reach it keeps the seal
                // as it is, so the refreshed wrap still lands.
                let mut env = env;
                env.password_wrap = Some(crate::recovery::wrap(password, &token)?);
                env.uid = account.uid_to_record(Record::KeyringToken, env.uid)?;
                match climbed_token(&env, &token, account) {
                    Ok(Some((stronger, gain))) => publish_move(user, &stronger, gain)?,
                    _ => save_envelope(user, &env)?,
                }
                return Ok(Reseal::Resealed);
            }
            match climbed_token(&env, &token, account)? {
                Some((stronger, gain)) => {
                    publish_move(user, &stronger, gain)?;
                    Ok(Reseal::moved(gain))
                }
                None => {
                    record_uid_on_unbound(user, env, account)?;
                    Ok(Reseal::Unchanged)
                }
            }
        }
        Err(unseal_err) => {
            let Some(wrap) = env.password_wrap.as_ref() else {
                return Err(Error::Policy(format!(
                    "keyring token for '{user}': TPM unseal failed ({unseal_err}) and the \
                     envelope has no password wrap to recover from; run `irlume keyring arm`"
                )));
            };
            let token = crate::recovery::unwrap(password, wrap).map_err(|_| {
                Error::Policy(format!(
                    "keyring token for '{user}': TPM unseal failed ({unseal_err}) and this \
                     password does not open the recovery wrap (wrapped under an older \
                     password?); envelope left untouched"
                ))
            })?;
            let uid = account.uid_to_record(Record::KeyringToken, env.uid)?;
            let mut fresh = tpm::seal(&token)?;
            fresh.secret = SecretKind::GnomeKeyringToken;
            fresh.password_wrap = Some(crate::recovery::wrap(password, &token)?);
            fresh.uid = uid;
            save_envelope(user, &fresh)?;
            Ok(Reseal::Resealed)
        }
    }
}

/// Release `user`'s sealed GNOME keyring token to a caller who proves they
/// know the login password. Serves `ReleaseTokenForDisarm`, which an `irlume`
/// CLI from before `DisarmKeyring` sends; the envelope stays armed afterwards.
///
/// The proof is the envelope's own password wrap: only the right password
/// opens it (AES-GCM authenticates), so no shadow lookup is needed, and it
/// works with the TPM seal broken. Fails closed: a wrong password, a stale
/// wrap (password changed with no login since), and a non-token envelope
/// are all refusals, each named.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn release_token_with_password(user: &str, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let path = envelope_path(user);
    if !crate::path_present(&path).map_err(|e| Error::Io(e.to_string()))? {
        return Err(Error::Policy(format!("no sealed secret for '{user}'")));
    }
    let env = SealedEnvelope::load(&path)?;
    release_token_from_envelope(user, password, &env)
}

fn release_token_from_envelope(
    user: &str,
    password: &[u8],
    env: &SealedEnvelope,
) -> Result<Zeroizing<Vec<u8>>> {
    // A token sealed for another uid is not released, whatever password
    // opens its wrap.
    Account::new(user).require(record_for(env.secret), env.uid)?;
    if env.secret != SecretKind::GnomeKeyringToken {
        return Err(Error::Policy(format!(
            "'{user}' has a {} armed, not a keyring token; nothing to release for a disarm",
            env.secret.describe()
        )));
    }
    let Some(wrap) = env.password_wrap.as_ref() else {
        return Err(Error::Policy(format!(
            "keyring token for '{user}' has no password wrap; cannot verify the password"
        )));
    };
    crate::recovery::unwrap(password, wrap).map_err(|_| {
        Error::Policy(
            "that password does not open the token's recovery wrap; if you changed your \
             password recently and have not logged in since, use the previous one"
                .into(),
        )
    })
}

/// The refusal for a GNOME keyring token envelope: irlume keeps it (ADR-0003,
/// amendment 2026-11-10).
fn token_disarm_unavailable() -> Error {
    Error::Policy(
        "GNOME token disarm is unavailable: outstanding token holders cannot be excluded; \
         the token envelope was retained and keyring unlock is still armed"
            .into(),
    )
}

/// Erase `user`'s sealed login password or KDE wallet key. The kind is the
/// one read here, from the envelope as it is when this runs; a GNOME keyring
/// token envelope is kept. The caller must serialize the read and the removal
/// against arm and reseal, as the daemon mutation worker does. A missing
/// envelope is already disarmed.
///
/// # Errors
/// Refuses a token or an unreadable envelope, or reports a failed removal.
pub fn forget_non_token(user: &str) -> Result<()> {
    if !sealed_password_present(user)? {
        // Sync the keyring directory on retries where an earlier attempt
        // already unlinked the envelope and failed before syncing.
        return forget_password(user);
    }
    let path = envelope_path(user);
    let env = SealedEnvelope::load(&path)?;
    if env.secret == SecretKind::GnomeKeyringToken {
        return Err(token_disarm_unavailable());
    }
    forget_password(user)
}

/// Fallible presence check for `user`'s sealed password envelope.
///
/// Metadata errors propagate rather than reading as unarmed.
///
/// # Errors
/// Returns [`Error::Io`] when metadata inspection fails for a reason other
/// than absence.
pub fn sealed_password_present(user: &str) -> Result<bool> {
    match std::fs::symlink_metadata(envelope_path(user)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::Io(e.to_string())),
    }
}

/// Whether `user` has a sealed password armed (test-support helper).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn has_sealed_password(user: &str) -> bool {
    matches!(sealed_password_present(user), Ok(true))
}

/// Erase `user`'s sealed password (disarms keyring unlock). Idempotent.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn forget_password(user: &str) -> Result<()> {
    let path = envelope_path(user);
    let _ = crate::storage::remove_file_and_sync_dir(&path, &mut crate::storage::sync_directory)?;
    Ok(())
}

#[cfg(test)]
mod test_support_tests;

#[cfg(test)]
mod tests {

    /// The armed seal is live cryptographic state; a sandboxed root `keyring
    /// forget` must delete the sandbox copy, never `/var/lib/irlume/keyring`.
    #[test]
    fn sandbox_override_contains_keyring_dir() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let sandbox = crate::test_tmp_dir("sandbox-containment-kr");
        std::env::remove_var("IRLUME_KEYRING_DIR");
        std::env::set_var("IRLUME_STATE_DIR", &sandbox);
        let env = envelope_path("someuser");
        std::env::remove_var("IRLUME_STATE_DIR");
        assert!(
            env.starts_with(&sandbox),
            "keyring envelope escaped the sandbox: {}",
            env.display()
        );
        assert!(!env.starts_with(irlume_common::STATE_DIR));
    }

    use super::*;

    #[test]
    fn envelope_path_under_keyring_dir() {
        let _g = crate::testenv::ENV_LOCK.lock().expect("env lock");
        std::env::set_var("IRLUME_KEYRING_DIR", crate::test_tmp_dir("kr-test"));
        assert_eq!(
            envelope_path("alice"),
            PathBuf::from(format!("{}/alice.json", crate::test_tmp_dir("kr-test")))
        );
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    #[test]
    fn in_variants_read_and_forget_the_named_state_root() {
        let _g = crate::testenv::ENV_LOCK.lock().expect("env lock");
        let root = PathBuf::from(crate::test_tmp_dir("kr-in-variant"));
        let _ = std::fs::remove_dir_all(&root);
        // No keyring dir at the named root: a real "nothing sealed" answer.
        assert!(list_sealed_kinds_in(&root).unwrap().is_empty());
        // An envelope the loader cannot parse at the named root must SURFACE
        // as an error from that root: the uninstaller treats a read failure
        // as refusal grounds, never as "no envelope" (its own contract).
        let keyring = root.join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        std::fs::write(keyring.join("alice.json"), b"not an envelope").unwrap();
        assert!(list_sealed_kinds_in(&root).is_err());
        std::fs::remove_file(keyring.join("alice.json")).unwrap();
        assert!(list_sealed_kinds_in(&root).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Each entry keeps its own outcome and owner, a FIFO among them answers
    /// at once, and the fail-closed listing still fails on the first bad one.
    #[test]
    fn inspecting_a_keyring_directory_reports_each_entry_on_its_own() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;
        let dir = PathBuf::from(crate::test_tmp_dir("kr-inspect"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(inspect_sealed_at(&dir).unwrap().is_empty(), "no directory");
        std::fs::create_dir_all(&dir).unwrap();
        let me = std::fs::metadata(&dir).unwrap().uid();
        std::fs::write(
            dir.join("carol.json"),
            r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#,
        )
        .unwrap();
        std::fs::write(dir.join("dave.json"), "{}").unwrap();
        std::fs::write(dir.join("notes.txt"), "not an envelope name").unwrap();
        let fifo = std::ffi::CString::new(dir.join("erin.json").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let listed = dir.clone();
        std::thread::spawn(move || {
            let _ = tx.send(inspect_sealed_at(&listed).map_err(|e| e.to_string()));
        });
        let entries = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO among the envelopes must not block")
            .unwrap();
        let users: Vec<&str> = entries.iter().map(|e| e.user.as_str()).collect();
        assert_eq!(users, ["carol", "dave", "erin"]);
        assert!(entries.iter().all(|e| e.owner == Some(me)));
        assert!(matches!(entries[0].kind, Ok(SecretKind::GnomeKeyringToken)));
        assert!(entries[1].kind.is_err(), "malformed");
        assert!(entries[2].kind.is_err(), "a FIFO");
        assert_eq!(entries[2].file_name, "erin.json");
        assert!(list_sealed_kinds_at(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An envelope for `user` with empty TPM blobs, recording `uid`.
    fn plant_envelope(user: &str, secret: SecretKind, uid: Option<u32>) -> Vec<u8> {
        let password_wrap = (secret == SecretKind::GnomeKeyringToken)
            .then(|| crate::recovery::wrap(b"old password", b"old token").unwrap());
        SealedEnvelope {
            version: crate::envelope::CURRENT_VERSION,
            policy: Default::default(),
            secret,
            pcrs: vec![7],
            public: Vec::new(),
            private: Vec::new(),
            pcr_values: Vec::new(),
            password_wrap,
            uid,
            parent: None,
        }
        .save(&envelope_path(user))
        .unwrap();
        std::fs::read(envelope_path(user)).unwrap()
    }

    fn unseal_error(user: &str) -> String {
        match unseal_secret(user) {
            Ok(_) => panic!("the sealed secret of '{user}' must not be released"),
            Err(error) => error.to_string(),
        }
    }

    /// A token envelope stays armed through a release and a forget: the
    /// forget is refused, the file is byte for byte the same, and the same
    /// password releases the same token afterwards.
    #[test]
    fn a_token_envelope_stays_armed_after_a_release_and_a_refused_forget() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-disarm-kept");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "disarm-owner";
        let _account = crate::account::remember(user, 4302);
        let before = plant_envelope(user, SecretKind::GnomeKeyringToken, Some(4302));
        let token = release_token_with_password(user, b"old password").unwrap();
        assert_eq!(&*token, b"old token");
        let refusal = forget_non_token(user).unwrap_err().to_string();
        assert!(
            refusal.contains("token disarm is unavailable") && refusal.contains("still armed"),
            "{refusal}"
        );
        assert_eq!(std::fs::read(envelope_path(user)).unwrap(), before);
        assert_eq!(
            &*release_token_with_password(user, b"old password").unwrap(),
            &*token
        );
        std::env::remove_var("IRLUME_KEYRING_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn non_token_forget_refuses_tokens_and_unknown_formats() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-forget-kinds");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "forget-owner";
        for kind in [SecretKind::LoginPassword, SecretKind::KdeWalletKey] {
            plant_envelope(user, kind, None);
            forget_non_token(user).unwrap();
            assert!(!envelope_path(user).exists());
        }
        let token = plant_envelope(user, SecretKind::GnomeKeyringToken, None);
        let refusal = forget_non_token(user).unwrap_err().to_string();
        assert!(refusal.contains("token disarm is unavailable"), "{refusal}");
        assert_eq!(std::fs::read(envelope_path(user)).unwrap(), token);
        std::fs::write(envelope_path(user), b"unknown format").unwrap();
        assert!(forget_non_token(user).is_err());
        assert!(envelope_path(user).exists());
        std::env::remove_var("IRLUME_KEYRING_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A keyring envelope records the uid it was armed for. One recorded for
    /// another uid is not released (face or fingerprint path), not returned
    /// for a re-arm or a disarm, even with the password that opens its wrap,
    /// and not re-sealed; the file stays as it is.
    #[test]
    fn a_sealed_secret_recorded_for_another_uid_is_not_released() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Never the host TPM, even if the check were missing.
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-uid-other");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "kr-uid-owner";
        let _now = crate::account::remember(user, 4302);

        let before = plant_envelope(user, SecretKind::LoginPassword, Some(4301));
        let error = unseal_error(user);
        assert!(
            error.contains("uid 4301") && error.contains("uid 4302"),
            "{error}"
        );
        assert!(error.contains("irlume keyring arm"), "{error}");
        let error = reseal_password(user, b"new password", None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("uid 4301"), "{error}");
        assert_eq!(std::fs::read(envelope_path(user)).unwrap(), before);

        let before = plant_envelope(user, SecretKind::GnomeKeyringToken, Some(4301));
        let error = unseal_error(user);
        assert!(
            error.contains("token disarm is currently unavailable")
                && error.contains("`irlume keyring forget --force` does not erase it")
                && error.contains("the envelope is kept as it is"),
            "{error}"
        );
        let error = release_token_with_password(user, b"old password")
            .unwrap_err()
            .to_string();
        assert!(error.contains("uid 4301"), "{error}");
        let error = rearm_gnome_token(user, b"old password")
            .unwrap_err()
            .to_string();
        assert!(error.contains("uid 4301"), "{error}");
        assert!(reseal_password(user, b"old password", None).is_err());
        assert_eq!(std::fs::read(envelope_path(user)).unwrap(), before);
        // Status reads still see what is on disk.
        assert_eq!(
            read_sealed_kind(user).unwrap(),
            Some(SecretKind::GnomeKeyringToken)
        );
        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When the account's uid cannot be resolved, or no account has the name,
    /// an envelope that records a uid is not released. When it cannot be
    /// resolved, no new envelope is armed either.
    #[test]
    fn a_sealed_secret_is_not_released_when_the_account_cannot_be_resolved() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-uid-unknown");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "kr-uid-unresolved";
        let before = plant_envelope(user, SecretKind::LoginPassword, Some(4401));
        {
            let _unknown =
                crate::account::remember_resolution(user, crate::account::Resolution::Unknown);
            let error = unseal_error(user);
            assert!(error.contains("could not be resolved"), "{error}");
            let error = release_token_with_password(user, b"old password")
                .unwrap_err()
                .to_string();
            assert!(error.contains("could not be resolved"), "{error}");
            // Nor is a new envelope armed with no uid to record on it; the
            // refusal comes before the TPM.
            let error = seal_password(user, b"new password")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("could not be resolved") && error.contains("sealed secret"),
                "{error}"
            );
            let error = arm_gnome_token(user, b"new password")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("could not be resolved") && error.contains("keyring token"),
                "{error}"
            );
            assert_eq!(std::fs::read(envelope_path(user)).unwrap(), before);
        }
        {
            let _gone =
                crate::account::remember_resolution(user, crate::account::Resolution::NoAccount);
            let error = unseal_error(user);
            assert!(error.contains("no account named"), "{error}");
        }
        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An envelope without a uid (an earlier release) and one recorded for
    /// the current uid pass the check and go on to the TPM, here a device
    /// that does not exist.
    #[test]
    fn a_sealed_secret_without_a_uid_or_for_the_current_uid_goes_on_to_the_tpm() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-uid-current");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "kr-uid-current";
        let _now = crate::account::remember(user, 4501);
        for uid in [None, Some(4501)] {
            plant_envelope(user, SecretKind::LoginPassword, uid);
            let error = unseal_error(user);
            assert!(!error.contains("recorded for uid"), "{uid:?}: {error}");
            plant_envelope(user, SecretKind::GnomeKeyringToken, uid);
            assert_eq!(
                &*release_token_with_password(user, b"old password").unwrap(),
                b"old token",
                "{uid:?}"
            );
        }
        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The uid a verified login records on an envelope without one: the
    /// account's, with the rest of the envelope kept. Nothing is written for
    /// an envelope that records a uid, for a name no account has, or when
    /// the uid cannot be resolved. No TPM operation is involved.
    #[test]
    fn a_verified_login_records_the_uid_only_on_an_envelope_without_one() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = crate::test_tmp_dir("kr-uid-record");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let user = "kr-uid-record";
        let record = |user: &str| {
            let env = SealedEnvelope::load(&envelope_path(user)).unwrap();
            record_uid_on_unbound(user, env, &mut Account::new(user)).unwrap();
            SealedEnvelope::load(&envelope_path(user)).unwrap()
        };
        for secret in [SecretKind::LoginPassword, SecretKind::GnomeKeyringToken] {
            let before = plant_envelope(user, secret, None);
            for unresolved in [
                crate::account::Resolution::NoAccount,
                crate::account::Resolution::Unknown,
            ] {
                let _unresolved = crate::account::remember_resolution(user, unresolved);
                record(user);
                assert_eq!(
                    std::fs::read(envelope_path(user)).unwrap(),
                    before,
                    "{unresolved:?}"
                );
            }
            let _now = crate::account::remember(user, 4552);
            let recorded = record(user);
            assert_eq!(recorded.uid, Some(4552), "{secret:?}");
            assert_eq!(recorded.secret, secret);
            assert_eq!(
                recorded.password_wrap.is_some(),
                secret == SecretKind::GnomeKeyringToken
            );

            let before = plant_envelope(user, secret, Some(4551));
            record(user);
            assert_eq!(std::fs::read(envelope_path(user)).unwrap(), before);
        }
        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No TPM: only the envelope file is read.
    #[test]
    fn read_sealed_kind_tells_nothing_armed_from_unreadable() {
        let _g = crate::testenv::ENV_LOCK.lock().expect("env lock");
        let dir = crate::test_tmp_dir("kr-read-kind");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let plant = |user: &str, secret: SecretKind| {
            SealedEnvelope {
                version: crate::envelope::CURRENT_VERSION,
                policy: Default::default(),
                secret,
                pcrs: Vec::new(),
                public: Vec::new(),
                private: Vec::new(),
                pcr_values: Vec::new(),
                password_wrap: None,
                uid: None,
                parent: None,
            }
            .save(&envelope_path(user))
            .unwrap();
        };

        // Nothing armed, not even a keyring directory.
        assert_eq!(read_sealed_kind("fresh").unwrap(), None);
        plant("tok", SecretKind::GnomeKeyringToken);
        plant("pw", SecretKind::LoginPassword);
        assert_eq!(
            read_sealed_kind("tok").unwrap(),
            Some(SecretKind::GnomeKeyringToken)
        );
        assert_eq!(
            read_sealed_kind("pw").unwrap(),
            Some(SecretKind::LoginPassword)
        );
        // An envelope that cannot be read is not "nothing armed".
        std::fs::write(envelope_path("garbage"), b"not an envelope").unwrap();
        assert_eq!(sealed_kind("garbage"), None, "the lossy reading");
        let err = read_sealed_kind("garbage").expect_err("unreadable");
        assert!(err.to_string().contains("cannot be read"), "{err}");
        // Nor is a directory that cannot tell whether anything is armed.
        std::env::set_var("IRLUME_KEYRING_DIR", envelope_path("garbage"));
        let err = read_sealed_kind("tok").expect_err("no answer");
        assert!(err.to_string().contains("cannot be read"), "{err}");
        let reseal_err = reseal_password("tok", b"hunter2", None)
            .expect_err("metadata error must not report NotArmed");
        assert!(
            matches!(reseal_err, Error::Io(_)),
            "expected Io error, got {reseal_err:?}"
        );

        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Full arm → unseal round-trip through the keyring layer on the real TPM.
    /// Ignored: needs /dev/tpmrm0.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn arm_and_unseal_roundtrip() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-rt");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);
        let pw = b"correct horse battery staple";
        seal_password("tester", pw).expect("seal");
        assert!(has_sealed_password("tester"));
        let got = unseal_password("tester").expect("unseal");
        assert_eq!(&*got, pw);
        forget_password("tester").expect("forget");
        assert!(!has_sealed_password("tester"));
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// Every arm and re-seal records the account's uid; the envelope is not
    /// released once the account resolves to another uid; an envelope
    /// without one (an earlier release) is released and gets the uid on its
    /// next re-seal, and on the first verified login that finds it holds the
    /// login's secret even when nothing else changes (the same sealed blob
    /// and policy, `Unchanged`), for a password and a keyring token alike.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn tpm_a_sealed_secret_records_its_uid_and_is_not_released_to_another_account() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-uid-tpm");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let user = "kr-uid-tpm";
        let recorded = || SealedEnvelope::load(&envelope_path(user)).unwrap().uid;
        {
            let _a = crate::account::remember(user, 5001);
            seal_password(user, b"first password").expect("seal");
            assert_eq!(recorded(), Some(5001));
            assert_eq!(&*unseal_password(user).unwrap(), b"first password");
            let token = arm_gnome_token(user, b"first password").expect("arm");
            assert_eq!(recorded(), Some(5001));
            assert_eq!(
                &*rearm_gnome_token(user, b"first password").unwrap(),
                token.as_bytes()
            );
            assert_eq!(recorded(), Some(5001));
        }
        {
            let _b = crate::account::remember(user, 5002);
            let error = unseal_password(user).map(|_| ()).unwrap_err().to_string();
            assert!(error.contains("uid 5001"), "{error}");
            assert!(rearm_gnome_token(user, b"first password").is_err());
            assert!(reseal_password(user, b"first password", None).is_err());
            assert_eq!(recorded(), Some(5001), "left as it was");

            // An envelope an earlier release wrote carries no uid: released,
            // and a re-seal after a password change records the uid.
            let unbind = || {
                let mut legacy = SealedEnvelope::load(&envelope_path(user)).unwrap();
                legacy.uid = None;
                legacy.save(&envelope_path(user)).unwrap();
                legacy
            };
            forget_password(user).unwrap();
            seal_password(user, b"first password").unwrap();
            unbind();
            assert_eq!(&*unseal_password(user).unwrap(), b"first password");
            assert_eq!(
                reseal_password(user, b"second password", None).unwrap(),
                Reseal::Resealed
            );
            assert_eq!(recorded(), Some(5002));
            assert_eq!(&*unseal_password(user).unwrap(), b"second password");

            // A verified login with the password it already holds records
            // the uid too, keeping the sealed blob and its policy; the
            // envelope is then not released once the name resolves to
            // another uid.
            let legacy = unbind();
            assert_eq!(
                reseal_password(user, b"second password", None).unwrap(),
                Reseal::Unchanged
            );
            let stamped = SealedEnvelope::load(&envelope_path(user)).unwrap();
            assert_eq!(stamped.uid, Some(5002));
            assert_eq!(
                (&stamped.public, &stamped.private, &stamped.policy),
                (&legacy.public, &legacy.private, &legacy.policy)
            );
            assert_eq!(&*unseal_password(user).unwrap(), b"second password");
            {
                let _c = crate::account::remember(user, 5003);
                let error = unseal_password(user).map(|_| ()).unwrap_err().to_string();
                assert!(error.contains("uid 5002"), "{error}");
            }

            // So does a keyring token whose password wrap opens under the
            // login's password.
            forget_password(user).unwrap();
            let token = arm_gnome_token(user, b"second password").expect("arm");
            let legacy = unbind();
            assert_eq!(
                reseal_password(user, b"second password", None).unwrap(),
                Reseal::Unchanged
            );
            let stamped = SealedEnvelope::load(&envelope_path(user)).unwrap();
            assert_eq!(stamped.uid, Some(5002));
            assert_eq!(stamped.private, legacy.private);
            assert_eq!(stamped.secret, SecretKind::GnomeKeyringToken);
            assert!(stamped.password_wrap.is_some());
            assert_eq!(&*unseal_secret(user).unwrap().secret, token.as_bytes());
            {
                let _c = crate::account::remember(user, 5003);
                assert!(unseal_secret(user).is_err());
            }
        }
        forget_password(user).unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// On signed-UKI hardware, a signed Tier 1 envelope an earlier release
    /// armed moves to a bound policy (literal PCR 7, or pcrlock) on the next
    /// login-time reseal, with no `keyring arm` from the user.
    #[test]
    #[ignore = "requires a real TPM + fresh systemd signed-PCR artifacts (UKI/systemd-boot)"]
    fn reseal_moves_a_signed_envelope_to_a_bound_policy() {
        use crate::envelope::{PolicyKind, SealedEnvelope};
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-upgrade");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);
        let pw = b"correct horse battery staple";
        // Simulate an "old" arm under the signed policy earlier releases chose.
        tpm::seal_authorized(pw)
            .unwrap()
            .save(&envelope_path("tester"))
            .unwrap();
        assert!(
            matches!(
                SealedEnvelope::load(&envelope_path("tester"))
                    .unwrap()
                    .policy,
                PolicyKind::Authorized { .. }
            ),
            "precondition: sealed at Tier 1 (signed)"
        );
        // A login-time reseal with the same verified password moves it.
        assert_eq!(
            // A login-password envelope never reads `home`: derive_secret
            // returns the password unchanged.
            reseal_password("tester", pw, None).unwrap(),
            Reseal::Upgraded
        );
        let env = SealedEnvelope::load(&envelope_path("tester")).unwrap();
        assert!(
            matches!(
                env.policy,
                PolicyKind::PcrLiteral | PolicyKind::PcrlockNv { .. }
            ),
            "should move to a bound policy, got {:?}",
            env.policy
        );
        assert_eq!(
            reseal_password("tester", pw, None).unwrap(),
            Reseal::Unchanged,
            "and stay there"
        );
        assert_eq!(&*unseal_password("tester").unwrap(), pw, "still unseals");
        forget_password("tester").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    #[test]
    fn a_wallet_key_must_be_exactly_the_length_ksecretd_reads() {
        // Caught before the TPM is involved, because a wrong-length seal is only
        // discoverable at a login otherwise: ksecretd blocks on a short key and
        // truncates a long one, and neither says anything.
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        std::env::set_var("IRLUME_KEYRING_DIR", crate::test_tmp_dir("kr-len"));
        for bad in [crate::kwallet::KEY_LEN - 1, crate::kwallet::KEY_LEN + 1] {
            assert!(
                seal_secret("lentest", &vec![7u8; bad], SecretKind::KdeWalletKey).is_err(),
                "{bad} bytes was accepted as a wallet key"
            );
        }
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// A wallet-key envelope must stay a wallet-key envelope across every path
    /// that rewrites it. Both rewrite sites in `reseal_password` build a fresh
    /// envelope via `tpm::seal`, which defaults the kind, so a missed stamp
    /// downgrades the envelope to `LoginPassword` and the next login hands 56
    /// bytes of raw key to `pam_gnome_keyring` as an `AUTHTOK`.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn resealing_preserves_the_secret_kind() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        // Same missing precondition as the climb test below (#361): without a
        // stronger tier available, the rewrite this test inspects never runs and
        // `reseal_password` answers Unchanged. A distinct NV index from the
        // other fixtures, so a leftover from one cannot mask another.
        let _pcrlock = tpm::tests::PcrlockFixture::provision(0x0181_C222);
        let dir = crate::test_tmp_dir("kr-kind");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        // A fixed synthetic salt, supplied through the same pure derivation
        // boundary as the daemon request.
        let salt = [0x33u8; crate::kwallet::SALT_LEN];

        let pw = b"a-login-password";
        let key = crate::kwallet::derive_key(pw, &salt).expect("derive");

        // Seed at the WEAKEST tier on purpose. Sealing normally lands on this
        // machine's best tier, so the reseal returns Unchanged and the tier-climb
        // rewrite never runs: the assertion below then passes without observing
        // the path it names. Verified by breaking the stamp, which went unnoticed
        // until this seeding was added.
        let mut weak = tpm::seal_with_pcrs(&key, &[7]).expect("seal at Tier 3");
        weak.secret = SecretKind::KdeWalletKey;
        weak.save(&envelope_path("kindtest")).expect("arm");
        assert_eq!(sealed_kind("kindtest"), Some(SecretKind::KdeWalletKey));

        // Same password, weaker tier on disk -> the tier-climb rewrite.
        let first = reseal_password("kindtest", pw, Some(&salt)).expect("reseal");
        assert_eq!(
            first,
            Reseal::Upgraded,
            "expected the tier-climb rewrite; without it this test cannot see \
             whether that path preserves the kind"
        );
        assert_eq!(
            sealed_kind("kindtest"),
            Some(SecretKind::KdeWalletKey),
            "the {first:?} path dropped the secret kind"
        );

        // A changed password takes the Resealed path, which rebuilds the
        // envelope from scratch.
        assert_eq!(
            reseal_password("kindtest", b"a-different-password", Some(&salt)).unwrap(),
            Reseal::Resealed
        );
        assert_eq!(
            sealed_kind("kindtest"),
            Some(SecretKind::KdeWalletKey),
            "the Resealed path dropped the secret kind"
        );
        // And it holds the key derived from the NEW password, not the password.
        let expect = crate::kwallet::derive_key(b"a-different-password", &salt).unwrap();
        assert_eq!(&*unseal_password("kindtest").unwrap(), &*expect);

        forget_password("kindtest").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    #[test]
    fn a_minted_token_is_64_hex_characters_and_never_repeats() {
        let a = mint_gnome_token();
        let b = mint_gnome_token();
        assert_eq!(a.len(), GNOME_TOKEN_BYTES * 2, "hex of 32 bytes");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "the token crosses string channels (control socket, PAM data); it must be \
             lowercase hex with nothing to escape: {a:?}"
        );
        assert_ne!(*a, *b, "two mints must not collide");
    }

    /// `seal_secret` is the generic path every other kind uses; a token must
    /// not be reachable through it, because that path writes no password wrap
    /// and the first PCR drift would then strand the re-keyed keyring with no
    /// way back.
    #[test]
    fn seal_secret_refuses_a_token_so_it_cannot_be_armed_without_a_wrap() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        std::env::set_var("IRLUME_KEYRING_DIR", crate::test_tmp_dir("kr-notoken"));
        let err = seal_secret("t", b"0123456789abcdef", SecretKind::GnomeKeyringToken)
            .expect_err("a token must not be sealable through the generic path");
        assert!(
            err.to_string().contains("arm_gnome_token"),
            "the error must name the right path: {err}"
        );
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// A token is random, so "the secret this password implies" has no answer.
    /// Returning the password itself here (the shape `LoginPassword` uses)
    /// would make `reseal` overwrite a live token envelope with the password,
    /// and the keyring keyed to that token would be unreachable.
    #[test]
    fn a_token_cannot_be_derived_from_a_password() {
        let err = derive_secret(SecretKind::GnomeKeyringToken, b"hunter2", None)
            .expect_err("a random token is not derivable");
        assert!(
            err.to_string().contains("random"),
            "the error must say why: {err}"
        );
    }

    /// The token self-heal matrix, which is the whole recovery story for a
    /// secret that cannot be re-derived. Each arm is checked by BREAKING one
    /// half of the envelope and asserting the other half recovers the SAME
    /// token: a reseal that produced a different token would be silent data
    /// loss (the keyring stays keyed to the old one).
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn a_token_envelope_heals_from_whichever_half_survives() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-token-heal");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        let pw = b"first-password";
        let token = arm_gnome_token("tok", pw).expect("arm");
        assert_eq!(
            sealed_kind("tok"),
            Some(SecretKind::GnomeKeyringToken),
            "arm must stamp the kind"
        );
        assert_eq!(
            &*unseal_password("tok").unwrap(),
            token.as_bytes(),
            "the sealed bytes are the token that was returned"
        );

        // 1. Both halves current -> nothing rewritten.
        assert_eq!(
            reseal_password("tok", pw, None).unwrap(),
            Reseal::Unchanged,
            "a healthy token envelope must not churn the TPM on every login"
        );

        // 2. Password changed: the seal still opens, the wrap does not. The
        //    token must survive and the wrap must be re-made under the new
        //    password (proved by unwrapping with it below).
        let newpw = b"second-password";
        assert_eq!(
            reseal_password("tok", newpw, None).unwrap(),
            Reseal::Resealed
        );
        assert_eq!(
            &*unseal_password("tok").unwrap(),
            token.as_bytes(),
            "a password change must NOT change the token: the keyring is keyed to it"
        );
        let env = SealedEnvelope::load(&envelope_path("tok")).unwrap();
        let wrap = env.password_wrap.as_ref().expect("wrap kept");
        assert_eq!(
            &*crate::recovery::unwrap(newpw, wrap).expect("wrap now opens with the new password"),
            token.as_bytes()
        );
        assert!(
            crate::recovery::unwrap(pw, wrap).is_err(),
            "the old password must no longer open the wrap"
        );

        // 3. PCR drift: replace the seal with one that cannot unseal, leaving
        //    the wrap intact. Recovery must come from the wrap and produce the
        //    same token, re-sealed against today's policy.
        let mut broken = SealedEnvelope::load(&envelope_path("tok")).unwrap();
        broken.private = vec![0u8; broken.private.len()];
        broken.save(&envelope_path("tok")).unwrap();
        assert!(
            unseal_password("tok").is_err(),
            "precondition: the seal must really be broken, or this arm proves nothing"
        );
        assert_eq!(
            reseal_password("tok", newpw, None).unwrap(),
            Reseal::Resealed,
            "a broken seal with a good wrap must heal"
        );
        assert_eq!(
            &*unseal_password("tok").unwrap(),
            token.as_bytes(),
            "healing must restore the SAME token, not mint a new one"
        );

        // 4. Both halves broken: refuse and leave the envelope alone. It may
        //    be the only copy of the token, and a wrong-password caller must
        //    not be able to destroy it.
        let mut broken = SealedEnvelope::load(&envelope_path("tok")).unwrap();
        broken.private = vec![0u8; broken.private.len()];
        broken.save(&envelope_path("tok")).unwrap();
        let before = std::fs::read(envelope_path("tok")).unwrap();
        assert!(
            reseal_password("tok", b"a-third-password", None).is_err(),
            "no path may claim success when neither half opens"
        );
        assert_eq!(
            std::fs::read(envelope_path("tok")).unwrap(),
            before,
            "a failed heal must not rewrite the envelope"
        );

        forget_password("tok").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// The tier-climb rewrite must carry BOTH the kind and the password wrap.
    ///
    /// Seeded at the weakest tier on purpose: sealing normally lands on this
    /// machine's best tier, so a reseal returns `Unchanged` and the climb
    /// never runs, which made a mutant that drops the wrap survive the heal
    /// test above. Losing the wrap here is silent until the PCRs move, and
    /// then the token is unrecoverable; losing the kind routes 64 bytes of
    /// token into `PAM_AUTHTOK` on the next login. This is #253's
    /// `resealing_preserves_the_secret_kind` trap, one field wider.
    /// A password change and a stronger policy arriving together: the login
    /// that re-wraps the token under the new password also moves its seal,
    /// in one write, so an envelope whose owner changes their password at
    /// the first login after an upgrade does not stay on the weaker policy.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn a_password_change_also_moves_the_token_to_a_stronger_policy() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-token-rewrap-climb");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);
        let _pcrlock = tpm::tests::PcrlockFixture::provision(0x0181_C112);

        let (old_pw, new_pw) = (b"old-password".as_slice(), b"new-password".as_slice());
        let token = mint_gnome_token();
        let mut weak = tpm::seal_with_pcrs(token.as_bytes(), &[7]).expect("seal at Tier 3");
        weak.secret = SecretKind::GnomeKeyringToken;
        weak.password_wrap = Some(crate::recovery::wrap(old_pw, token.as_bytes()).unwrap());
        weak.save(&envelope_path("rewrap")).expect("arm");

        assert_eq!(
            reseal_password("rewrap", new_pw, None).unwrap(),
            Reseal::Resealed
        );
        let env = SealedEnvelope::load(&envelope_path("rewrap")).unwrap();
        assert!(
            matches!(env.policy, crate::envelope::PolicyKind::PcrlockNv { .. }),
            "the re-wrap must take the stronger policy too, got {:?}",
            env.policy
        );
        assert_eq!(env.secret, SecretKind::GnomeKeyringToken);
        let wrap = env.password_wrap.as_ref().expect("the wrap");
        assert_eq!(
            &*crate::recovery::unwrap(new_pw, wrap).expect("the new password opens it"),
            token.as_bytes()
        );
        assert_eq!(&*unseal_password("rewrap").unwrap(), token.as_bytes());

        forget_password("rewrap").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn a_tier_climb_keeps_both_the_kind_and_the_recovery_wrap() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-token-climb");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        // The precondition this test never established (#361): a climb needs a
        // stronger tier to exist, and `stronger_tier_available_than(PcrLiteral)`
        // needs `pcrlock_provisioned()`. On a bare swtpm that does not
        // hold, so `reseal_password` correctly answered
        // Unchanged and the assertion below could never pass. Provisioning a
        // synthetic Tier 2 makes the climb real: a genuine PolicyAuthorizeNV
        // session and TPM round trip, which is the boundary the credential-leak
        // regression lives behind.
        let pcrlock = tpm::tests::PcrlockFixture::provision(0x0181_C111);

        let pw = b"climb-password";
        let token = mint_gnome_token();
        let mut weak = tpm::seal_with_pcrs(token.as_bytes(), &[7]).expect("seal at Tier 3");
        weak.secret = SecretKind::GnomeKeyringToken;
        weak.password_wrap = Some(crate::recovery::wrap(pw, token.as_bytes()).unwrap());
        weak.save(&envelope_path("climb")).expect("arm");
        assert_eq!(
            SealedEnvelope::load(&envelope_path("climb"))
                .unwrap()
                .policy,
            crate::envelope::PolicyKind::PcrLiteral,
            "precondition: sealed at Tier 3, or the climb below never runs"
        );

        assert_eq!(
            reseal_password("climb", pw, None).unwrap(),
            Reseal::Upgraded,
            "expected the tier-climb rewrite; without it this test cannot see whether \
             that path preserves anything"
        );

        let env = SealedEnvelope::load(&envelope_path("climb")).unwrap();
        assert_eq!(
            env.secret,
            SecretKind::GnomeKeyringToken,
            "the climb dropped the secret kind"
        );
        let wrap = env
            .password_wrap
            .as_ref()
            .expect("the climb dropped the password wrap: PCR drift would now be fatal");
        assert_eq!(
            &*crate::recovery::unwrap(pw, wrap).expect("the carried wrap must still open"),
            token.as_bytes(),
            "the carried wrap must hold the same token"
        );
        assert_eq!(
            &*unseal_password("climb").unwrap(),
            token.as_bytes(),
            "and the new seal must still hold it too"
        );

        // The existing pcrlock envelope's recorded PCR 7 must not hide an
        // OS-only reprovision. Exercise both token and login-password writers.
        let _owner = crate::account::remember("pw-climb", 4137);
        let mut password_env = tpm::seal(pw).unwrap();
        password_env.uid = Some(4137);
        password_env.save(&envelope_path("pw-climb")).unwrap();
        pcrlock.reprovision(&[11, 15]);
        assert_eq!(&*unseal_password("climb").unwrap(), token.as_bytes());
        assert_eq!(
            reseal_password("climb", pw, None).unwrap(),
            Reseal::Upgraded
        );
        let moved = SealedEnvelope::load(&envelope_path("climb")).unwrap();
        assert_eq!(moved.policy, crate::envelope::PolicyKind::PcrLiteral);
        assert_eq!(moved.secret, SecretKind::GnomeKeyringToken);
        assert_eq!(moved.uid, env.uid);
        assert_eq!(
            serde_json::to_value(&moved.password_wrap).unwrap(),
            serde_json::to_value(&env.password_wrap).unwrap()
        );
        assert_eq!(&*unseal_password("climb").unwrap(), token.as_bytes());
        assert_eq!(
            reseal_password("pw-climb", pw, None).unwrap(),
            Reseal::Upgraded
        );
        let moved = SealedEnvelope::load(&envelope_path("pw-climb")).unwrap();
        assert_eq!(moved.policy, crate::envelope::PolicyKind::PcrLiteral);
        assert_eq!(moved.secret, SecretKind::LoginPassword);
        assert_eq!(moved.uid, Some(4137));
        assert_eq!(&*unseal_password("pw-climb").unwrap(), pw);
        forget_password("pw-climb").unwrap();

        forget_password("climb").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// A re-arm must hand back the EXISTING token. Minting a fresh one would
    /// overwrite the only copy of the secret the login keyring is currently
    /// keyed to, and the caller's re-key from the password would then be
    /// denied, leaving the keyring permanently unreachable.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn rearming_reuses_the_existing_token_rather_than_minting() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-rearm");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        let pw = b"a-password";
        let first = arm_gnome_token("re", pw).expect("arm");
        let again = rearm_gnome_token("re", pw).expect("re-arm");
        assert_eq!(
            &*again,
            first.as_bytes(),
            "a re-arm handed back a DIFFERENT token; the keyring keyed to the first \
             one would be stranded"
        );

        // Even with the seal broken, the re-arm recovers via the wrap and
        // still yields the same token.
        let mut broken = SealedEnvelope::load(&envelope_path("re")).unwrap();
        broken.private = vec![0u8; broken.private.len()];
        broken.save(&envelope_path("re")).unwrap();
        assert_eq!(
            &*rearm_gnome_token("re", pw).expect("re-arm after drift"),
            first.as_bytes()
        );
        assert!(
            unseal_password("re").is_ok(),
            "the re-arm must leave a working seal behind"
        );

        // A wrong password cannot re-arm once the seal is broken: that is the
        // only proof of identity left.
        let mut broken = SealedEnvelope::load(&envelope_path("re")).unwrap();
        broken.private = vec![0u8; broken.private.len()];
        broken.save(&envelope_path("re")).unwrap();
        assert!(rearm_gnome_token("re", b"wrong-password").is_err());

        forget_password("re").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// The disarm release is the one place a token leaves the daemon on a
    /// password alone, so its gate has to hold in all three failure shapes.
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn releasing_a_token_for_disarm_needs_the_right_password() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-disarm");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        assert!(
            release_token_with_password("nobody", b"pw").is_err(),
            "nothing armed"
        );

        seal_password("pwuser", b"pw").expect("arm a password envelope");
        let err = release_token_with_password("pwuser", b"pw")
            .expect_err("a password envelope has no token to release");
        assert!(err.to_string().contains("login password"), "{err}");

        let token = arm_gnome_token("tokuser", b"right-pw").expect("arm");
        assert!(release_token_with_password("tokuser", b"wrong-pw").is_err());
        assert_eq!(
            &*release_token_with_password("tokuser", b"right-pw").expect("correct password"),
            token.as_bytes()
        );

        // It must work with the TPM seal broken: that is exactly when a user
        // needs to disarm and get their keyring back.
        let mut broken = SealedEnvelope::load(&envelope_path("tokuser")).unwrap();
        broken.private = vec![0u8; broken.private.len()];
        broken.save(&envelope_path("tokuser")).unwrap();
        assert!(unseal_password("tokuser").is_err(), "precondition");
        assert_eq!(
            &*release_token_with_password("tokuser", b"right-pw")
                .expect("the wrap must work without the TPM"),
            token.as_bytes()
        );

        forget_password("pwuser").unwrap();
        forget_password("tokuser").unwrap();
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    /// reseal: NotArmed when nothing sealed, Unchanged when same pw still
    /// unseals, Resealed when the password differs. The PCR-moved -> Resealed
    /// branch can't be exercised without changing PCRs, but the differ branch
    /// hits the same reseal path. (Callers gate this on a verified password via
    /// the PAM session phase; see the SAFETY CONTRACT on `reseal_password`.)
    #[test]
    #[ignore = "requires a TPM: real /dev/tpmrm0, or swtpm via IRLUME_TCTI (CI does this)"]
    fn reseal_only_when_stale() {
        let _g = crate::testenv::ENV_LOCK.lock().unwrap();
        let dir = crate::test_tmp_dir("kr-reseal");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);
        let _ = std::fs::remove_dir_all(dir);

        // Not armed -> nothing happens.
        assert_eq!(
            reseal_password("rt", b"whatever", None).unwrap(),
            Reseal::NotArmed
        );

        seal_password("rt", b"first-password").expect("arm");
        // Same password still unseals under current PCRs -> no rewrite.
        assert_eq!(
            reseal_password("rt", b"first-password", None).unwrap(),
            Reseal::Unchanged
        );
        // Different password (simulates a password change) -> reseal.
        assert_eq!(
            reseal_password("rt", b"second-password", None).unwrap(),
            Reseal::Resealed
        );
        // And it now unseals to the new one.
        assert_eq!(&*unseal_password("rt").unwrap(), b"second-password");

        forget_password("rt").expect("forget");
        std::env::remove_var("IRLUME_KEYRING_DIR");
    }

    #[test]
    fn dangling_keyring_envelope_symlink_is_not_treated_as_absent() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::path::PathBuf::from(crate::test_tmp_dir("kr-dangling-link"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);

        let link = envelope_path("alice");
        std::os::unix::fs::symlink(dir.join("missing-target"), &link).unwrap();

        assert!(
            matches!(read_sealed_kind("alice"), Err(Error::Policy(_))),
            "dangling envelope symlink must fail read_sealed_kind instead of returning None"
        );
        let unseal_err = unseal_password("alice").expect_err("dangling symlink must fail unseal");
        assert!(
            !unseal_err.to_string().contains("no sealed password"),
            "dangling symlink must not be misreported as absent: {unseal_err}"
        );
        let token_err = release_token_with_password("alice", b"pw")
            .expect_err("dangling symlink must fail release_token_with_password");
        assert!(
            !token_err.to_string().contains("no sealed secret"),
            "dangling symlink must not be misreported as absent: {token_err}"
        );

        std::env::remove_var("IRLUME_KEYRING_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rearm_gnome_token_rejects_empty_password_before_loading_or_touching_tpm() {
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _tpm = crate::testenv::NoTpm::set();
        let dir = std::path::PathBuf::from(crate::test_tmp_dir("kr-rearm-empty-pw"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev_dir = std::env::var_os("IRLUME_KEYRING_DIR");
        std::env::set_var("IRLUME_KEYRING_DIR", &dir);

        let user = "irlume-test-rearm-empty";
        let _uid = crate::account::remember(user, 4601);

        let outcome = std::panic::catch_unwind(|| {
            // Even with no envelope present, empty password fails upfront as Protocol.
            let err = rearm_gnome_token(user, b"").expect_err("empty password must fail");
            assert!(
                matches!(err, Error::Protocol(ref msg) if msg.contains("empty password")),
                "expected early Protocol error for empty password, got {err:?}"
            );

            // With an existing token envelope on disk and no TPM available, empty password
            // must still fail upfront with Error::Protocol (never reaching TPM unseal/seal)
            // and leave the on-disk envelope byte-for-byte intact.
            let env = crate::envelope::SealedEnvelope {
                version: crate::envelope::CURRENT_VERSION,
                policy: crate::envelope::PolicyKind::PcrLiteral,
                secret: crate::envelope::SecretKind::GnomeKeyringToken,
                pcrs: vec![7],
                public: vec![1, 2, 3],
                private: vec![4, 5, 6],
                pcr_values: Vec::new(),
                password_wrap: None,
                uid: Some(4601),
                parent: None,
            };
            let path = envelope_path(user);
            env.save(&path).expect("save token envelope");
            let before = std::fs::read(&path).expect("read envelope bytes");

            let err = rearm_gnome_token(user, b"").expect_err("empty password must fail");
            assert!(
                matches!(err, Error::Protocol(ref msg) if msg.contains("empty password")),
                "expected early Protocol error before TPM unseal/seal, got {err:?}"
            );
            assert_eq!(
                std::fs::read(&path).expect("re-read envelope bytes"),
                before,
                "existing token envelope must be untouched"
            );
        });

        match prev_dir {
            Some(v) => std::env::set_var("IRLUME_KEYRING_DIR", v),
            None => std::env::remove_var("IRLUME_KEYRING_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(payload) = outcome {
            std::panic::resume_unwind(payload);
        }
    }
}
