// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Keyring/wallet arming, re-keying, disarming, and TPM storage advice commands.

use crate::*;

/// Why a CHANGE on the gnome-keyring control socket did not succeed, split by
/// what that proves about the login keyring.
#[derive(Debug)]
pub(crate) enum RekeyError {
    /// gnome-keyring answered DENIED and did not change the keyring: the
    /// current secret was wrong, or the daemon is one `pam_gnome_keyring`
    /// started with `--login` that nothing has initialized yet, which refuses
    /// every request.
    Denied(String),
    /// The keyring did not change: the request was never sent (no session
    /// runtime directory, nothing listening on the control socket, or a
    /// gnome-keyring running as another uid, which ignores the request) or
    /// gnome-keyring answered FAILED.
    Unchanged(String),
    /// The request may have reached gnome-keyring and no usable answer came
    /// back: a failed write or read, a malformed answer or an unknown code.
    /// gnome-keyring applies a CHANGE before it writes the answer
    /// (`control_process` in gkd-control-server.c), so the keyring may have
    /// changed.
    Unconfirmed(String),
}

impl std::fmt::Display for RekeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RekeyError::Denied(e) | RekeyError::Unchanged(e) | RekeyError::Unconfirmed(e) => {
                f.write_str(e)
            }
        }
    }
}

/// This process's effective uid, the one gnome-keyring compares against its
/// own before it reads a control request. A test poses as another uid
/// through `tests::POSE_AS_UID` on its own thread.
pub(crate) fn control_client_uid() -> libc::uid_t {
    #[cfg(test)]
    if let Some(uid) = tests::POSE_AS_UID.with(std::cell::Cell::get) {
        return uid;
    }
    // SAFETY: takes no arguments, reads only this process's own credentials,
    // and is specified as always succeeding.
    unsafe { libc::geteuid() }
}

/// One CHANGE against the caller's own gnome-keyring control socket.
/// gnome-keyring serves only its own uid, so this works only for the invoking
/// user's own keyring, in their own session. Against a gnome-keyring of
/// another uid it sends nothing and fails as unchanged, so an arm of another
/// user's token ends unverified and keeps its envelope.
pub(crate) fn rekey_login_keyring(current: &[u8], new: &[u8]) -> Result<(), RekeyError> {
    use irlume_common::gkr_wire::{self, ControlResult, Op};
    let rt = std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| {
        RekeyError::Unchanged("no XDG_RUNTIME_DIR; run this inside the user's own session".into())
    })?;
    let sock = gkr_wire::control_socket_path(std::path::Path::new(&rt));
    let mut stream = std::os::unix::net::UnixStream::connect(&sock).map_err(|e| {
        RekeyError::Unchanged(format!(
            "connect {}: {e} (is gnome-keyring-daemon running in this session?)",
            sock.display()
        ))
    })?;
    // gnome-keyring closes a connection from another uid after the
    // credentials byte, applying nothing and answering nothing
    // (`control_input` in gkd-control-server.c). Check before sending, so
    // that case is a known no-op and the secrets stay in this process.
    let me = control_client_uid();
    match gkr_session::peer_credentials(&stream).map(|peer| peer.uid) {
        Ok(owner) if owner == me => {}
        Ok(owner) => {
            return Err(RekeyError::Unchanged(format!(
                "gnome-keyring on {} runs as uid {owner} and ignores requests from uid {me}",
                sock.display()
            )))
        }
        Err(e) => {
            return Err(RekeyError::Unchanged(format!(
                "read the peer credentials of {}: {e}",
                sock.display()
            )))
        }
    }
    match gkr_wire::call(&mut stream, Op::Change, &[current, new]) {
        Ok(ControlResult::Ok) => Ok(()),
        // DENIED: gnome-keyring did not change the keyring (a wrong current
        // secret, the change failed, or nothing has initialized a `--login`
        // daemon yet). FAILED: it could not read the request
        // (`control_change_login` in gkd-control-server.c).
        Ok(ControlResult::Denied) => Err(RekeyError::Denied(format!(
            "keyring re-key: {}",
            ControlResult::Denied.describe()
        ))),
        Ok(ControlResult::Failed) => Err(RekeyError::Unchanged(format!(
            "keyring re-key: {}",
            ControlResult::Failed.describe()
        ))),
        // A code gnome-keyring never sends for a CHANGE.
        Ok(other) => Err(RekeyError::Unconfirmed(format!(
            "keyring re-key: {}",
            other.describe()
        ))),
        // A failed write or read, or a malformed answer.
        Err(e) => Err(RekeyError::Unconfirmed(e)),
    }
}

/// Prove `secret` is the login keyring's current credential: a CHANGE from it
/// to itself succeeds only then, changes nothing, and needs no prompt. The one
/// exception is a gnome-keyring with no login keyring, where it creates one
/// keyed to `secret` (`change_or_create_login` in gkd-login.c); irlumed
/// refuses a token arm for an account without one. This is the post-re-key
/// verification, so "armed" is never claimed on the strength of a re-key reply
/// alone.
pub(crate) fn verify_keyring_credential(secret: &[u8]) -> Result<(), RekeyError> {
    rekey_login_keyring(secret, secret)
}

/// Second half of a GNOME token arm, shared by `keyring arm`, the setup wizard
/// and the TUI: re-key the login keyring from `password` to `token` and verify
/// the token is now the live credential. On a RE-arm the keyring is usually
/// keyed to the token already, so a denied re-key followed by a passing
/// verification is success, not failure.
///
/// A failed arm keeps the envelope, whether the daemon minted the token for
/// this request (`minted`) or reused an earlier one: a token the daemon has
/// returned to a caller may already be a keyring's credential. Returns a
/// human-readable error.
///
/// A session whose gnome-keyring the login screen started and nothing
/// initialized gets no re-key at all (see [`gkr_session`]): that daemon
/// refuses every CHANGE, and a token armed there is never delivered at login.
/// An arm made inside a session is refused there before sealing; this check
/// also covers an arm made with no session to inspect and a session that
/// changed since.
pub(crate) fn finish_token_arm(
    user: &str,
    password: &[u8],
    token: &[u8],
    minted: bool,
) -> Result<(), String> {
    finish_token_arm_in(user, password, token, minted, gkr_session::session_refusal)
}

/// [`finish_token_arm`] with the session check passed in, so tests can
/// answer it without a real session.
pub(crate) fn finish_token_arm_in(
    user: &str,
    password: &[u8],
    token: &[u8],
    _minted: bool,
    session_refusal: impl FnOnce() -> Option<String>,
) -> Result<(), String> {
    if let Some(why) = session_refusal() {
        return Err(format!(
            "not armed: {why}. The sealed token was kept; the envelope was left in place \
             because another client may use it. Nothing was sent to gnome-keyring by this \
             attempt. Retry as '{user}' inside their own graphical session; where irlumed \
             cannot check the login password it refuses that retry. GNOME token disarm is \
             currently unavailable; keep the envelope for recovery."
        ));
    }
    let rekey = rekey_login_keyring(password, token);
    // The keyring may already be keyed to this exact token (idempotent
    // re-arm, or a re-key whose answer was lost); verification decides.
    let checked = verify_keyring_credential(token);
    let e = match (rekey, checked) {
        (_, Ok(())) => return Ok(()),
        // Report the re-key's own error; after a confirmed re-key, the
        // verification's.
        (Err(e), Err(_)) | (Ok(()), Err(e)) => e,
    };
    Err(format!(
        "keyring re-key not verified: {e}. The sealed token was kept; the envelope was \
         left in place because this or another client's keyring may use it. If the login \
         keyring's password differs from the login password, set it to the login password \
         first (Seahorse, the \"Login\" keyring, \"Change Password\"). Then run \
         `irlume keyring arm` again as '{user}' inside their own graphical session to \
         finish the re-key with this token; where irlumed cannot check the login \
         password it refuses that arm, and the re-key cannot be finished there. \
         GNOME token disarm is currently unavailable; keep the envelope for recovery."
    ))
}

/// Read a typed secret without echo, mirroring the arm prompt's terminal/pipe
/// split. Every no-echo prompt in this binary reads through here: the login
/// password (`keyring arm`, `reseal`, `setup`) and the recovery passphrase.
///
/// The secret is wrapped in `Zeroizing` at the point it is first held, the same
/// as the TUI's `Pending::KeyringPw`, so the buffer is overwritten on drop
/// instead of being freed with the password still in it. That bounds how long
/// the plaintext lives; it cannot undo a page that was already swapped out, and
/// nothing here excludes it from a core dump.
///
/// Callers must keep it inside the wrapper. `.clone()` is safe (a cloned
/// `Zeroizing` wipes itself too), but anything that leaves the wrapper does
/// not: `to_string()`, `as_str().to_owned()`, or `format!` all produce a plain
/// `String` that nothing wipes.
pub(crate) fn read_password(prompt: &str) -> Result<zeroize::Zeroizing<String>, String> {
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        rpassword::prompt_password(prompt)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| format!("could not read password: {e}"))
    } else {
        use std::io::BufRead;
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("could not read password: {e}"))?;
        // Truncate in place: building the trimmed value with `to_string()` would
        // leave the untrimmed original in a buffer nothing wipes.
        let keep = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(keep);
        Ok(line)
    }
}

/// Validate argv for commands that accept only `--user <name>` (or
/// `--user=<name>`) and optionally a single subcommand and `--force`.
/// Rejects mistyped flags (such as `--usr bob`), empty `--user=` / `--user ""`,
/// dangling `--user`, and stray positionals before any destructive action can
/// fall back to the invoking account.
pub(crate) fn validate_user_only_args(
    args: &[String],
    cmd: &str,
    sub: Option<&str>,
    allow_force: bool,
) -> Result<(), String> {
    let mut i = usize::from(args.first().map(String::as_str) == Some(cmd));
    let mut saw_sub = false;
    let mut saw_user = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--user" {
            if saw_user {
                return Err(format!("{cmd}: duplicate --user option"));
            }
            match args.get(i + 1).map(String::as_str) {
                None => return Err(format!("{cmd}: --user requires a username")),
                Some("") => return Err(format!("{cmd}: --user requires a non-empty username")),
                Some(val) if val.starts_with('-') => {
                    return Err(format!(
                        "{cmd}: --user requires a username (got option '{val}')"
                    ));
                }
                Some(_) => {
                    saw_user = true;
                    i += 2;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--user=") {
            if saw_user {
                return Err(format!("{cmd}: duplicate --user option"));
            }
            if val.is_empty() {
                return Err(format!("{cmd}: --user requires a non-empty username"));
            }
            if val.starts_with('-') {
                return Err(format!(
                    "{cmd}: --user requires a username (got option '{val}')"
                ));
            }
            saw_user = true;
            i += 1;
        } else if allow_force && arg == "--force" {
            i += 1;
        } else if !saw_sub && sub.is_some_and(|s| arg == s) {
            saw_sub = true;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("{cmd}: unknown option '{arg}'"));
        } else {
            return Err(format!("{cmd}: unexpected argument '{arg}'"));
        }
    }
    Ok(())
}

/// Query envelope-only `Request::KeyringMetadata` (no TPM PCR replay), falling
/// back to legacy `Request::KeyringInfo` only on an exact legacy `"bad request"`
/// or `"no such request"` reply. Returns `(reply, from_metadata)`.
pub(crate) fn keyring_metadata_with(
    user: &str,
    mut ask: impl FnMut(&irlume_common::Request) -> Result<irlume_common::Response, String>,
) -> (Result<irlume_common::Response, String>, bool) {
    let reply = ask(&irlume_common::Request::KeyringMetadata {
        user: user.to_string(),
    });
    match &reply {
        Ok(irlume_common::Response::Error(msg)) if is_legacy_unknown_request(msg) => (
            ask(&irlume_common::Request::KeyringInfo {
                user: user.to_string(),
            }),
            false,
        ),
        _ => (reply, true),
    }
}

/// [`keyring_metadata_with`] over the live daemon socket.
pub(crate) fn query_keyring_metadata(user: &str) -> Result<irlume_common::Response, String> {
    keyring_metadata_with(user, daemon_request).0
}

/// Ask irlumed to disarm `user`'s keyring unlock. `DisarmKeyring` is the only
/// request sent: an irlumed that does not know it answers `bad request`, which
/// is reported without sending `ForgetPassword` in its place.
pub(crate) fn request_keyring_disarm(user: &str) -> Result<irlume_common::Response, String> {
    let response = daemon_request(&irlume_common::Request::DisarmKeyring {
        user: user.to_string(),
    })?;
    match response {
        irlume_common::Response::Error(error) if error.contains("bad request") => Err(
            "keyring disarm needs a newer irlumed; restart it after the upgrade \
             (nothing was erased)"
                .into(),
        ),
        irlume_common::Response::Error(error) => Err(error),
        response => Ok(response),
    }
}

/// Under a GNOME keyring token, on a release whose next upgrade does not
/// carry the token over, the step to take before upgrading. Shared by every
/// token-arm path: `keyring arm`, the setup wizard and the TUI's message.
pub(crate) fn print_token_upgrade_notice(user: &str) {
    if let Some(notice) = upgrade_notice::host_token_upgrade_notice() {
        println!("[keyring] \u{26a0} {}", notice.advice(user));
    }
}

/// After an arm: what protects the sealed secrets at rest, as a warning where
/// no dm-crypt layer is found under irlumed's keyring or template-key
/// directory or under `/`, `/usr` or `/etc`, or the storage cannot be
/// established, and as information where it is encrypted but a sealed
/// secret's policy may be one another operating system reproduces
/// (`seal_storage`). Reads the envelope's policy with `KeyringMetadata`
/// (`KeyringInfo` from an older daemon), the template key with
/// `RecoveryStatus` and, when something is sealed, the storage with
/// `SealedStorage` (the CLI's own probe for a daemon that answers "bad
/// request" or cannot be reached). Every flow that seals a keyring secret
/// shows it: `keyring arm`, `irlume setup`, `keyring reseal` and the TUI's
/// Password Wallet.
pub(crate) fn print_seal_storage_note(user: &str) {
    if let Some(advice) = seal_storage_advice(user) {
        println!("{}", seal_storage::arm_note(&advice));
    }
}

/// The guidance [`print_seal_storage_note`] prints, for a flow that shows it
/// its own way.
pub(crate) fn seal_storage_advice(user: &str) -> Option<seal_storage::SealAdvice> {
    // The arm just sealed a keyring secret: a daemon that does not describe
    // it still has one, under a policy it did not name.
    let keyring = match seal_storage::keyring_seal_for(user, daemon_request) {
        seal_storage::KeyringSeal::Unknown => seal_storage::KeyringSeal::Armed {
            policy: None,
            pcrs: Vec::new(),
        },
        keyring => keyring,
    };
    let sealed = seal_storage::Sealed {
        keyring,
        template_key: seal_storage::template_key_sealed(&daemon_request(
            &irlume_common::Request::RecoveryStatus {
                user: user.to_string(),
            },
        )),
        pcrlock_seals: irlume_core::tpm::pcrlock_for_sealing().is_some(),
    };
    seal_storage::state_dir_guidance(&sealed)
}

/// Whether a daemon error message is an exact legacy unknown-request refusal
/// from an older `irlumed` that predates a newer request variant.
pub(crate) fn is_legacy_unknown_request(message: &str) -> bool {
    matches!(message, "bad request" | "no such request")
}

/// Human-readable label for a sealed keyring secret kind.
pub(crate) fn keyring_kind_label(kind: Option<irlume_common::KeyringSecretKind>) -> &'static str {
    use irlume_common::KeyringSecretKind as K;
    match kind {
        Some(K::LoginPassword) => "login password",
        Some(K::KdeWalletKey) => "KDE wallet key",
        Some(K::GnomeKeyringToken) => "GNOME keyring token",
        None => "kind unknown (older irlumed or unreadable envelope)",
    }
}

/// Kind-aware PCR-drift guidance shared by `irlume keyring status` and human
/// `irlume status`.
pub(crate) fn keyring_drift_remedy_short(
    kind: Option<irlume_common::KeyringSecretKind>,
) -> &'static str {
    use irlume_common::KeyringSecretKind as K;
    match kind {
        Some(K::LoginPassword | K::KdeWalletKey) => {
            "run `irlume reseal` or `irlume keyring arm` after checking docs/user/KEYRING.md"
        }
        Some(K::GnomeKeyringToken) => {
            "sign in once with your typed password at the wired login screen to re-bind; keep the existing token envelope"
        }
        None => {
            "inspect with `irlume diag` and docs/user/KEYRING.md before repairing; do not erase an unidentified envelope"
        }
    }
}

/// Format the human `irlume status` line for `Response::KeyringInfo`.
/// Never prints an unqualified green checkmark on drift, unverified PCRs, or an
/// unreadable/unidentified envelope.
pub(crate) fn format_status_keyring_line(
    armed: bool,
    policy: Option<&str>,
    drifted: Option<bool>,
    kind: Option<irlume_common::KeyringSecretKind>,
) -> String {
    if !armed {
        return "not armed (run `irlume keyring arm`)".into();
    }
    let kind_label = keyring_kind_label(kind);
    let tier = policy.map(|p| format!(", {p}")).unwrap_or_default();
    match drifted {
        Some(true) => format!(
            "armed ({kind_label}{tier}) - PCR DRIFT \u{26a0} ({})",
            keyring_drift_remedy_short(kind)
        ),
        Some(false) => match kind {
            Some(_) => format!("armed \u{2705} ({kind_label}{tier}; PCRs match seal)"),
            None => format!("armed ({kind_label}{tier}; PCRs match seal)"),
        },
        None => format!("armed ({kind_label}{tier}; PCR drift unverified)"),
    }
}

/// Format the human `irlume status` line for a legacy `Response::HasPassword`
/// fallback where neither secret kind nor PCR state was checked.
pub(crate) fn format_status_keyring_legacy_line(armed: bool) -> &'static str {
    if armed {
        "armed; PCRs unchecked"
    } else {
        "not armed (run `irlume keyring arm`)"
    }
}

/// Format `irlume keyring status` output for an armed envelope, surfacing PCR
/// drift state and secret-kind provenance without falsely promising delivery or
/// attributing an unknown kind solely to daemon age.
fn format_armed_keyring_status(
    user: &str,
    policy: Option<&str>,
    drifted: Option<bool>,
    kind: Option<irlume_common::KeyringSecretKind>,
) -> Vec<String> {
    use irlume_common::KeyringSecretKind as K;
    let kind_label = keyring_kind_label(kind);
    let tier = policy.map(|p| format!(", {p}")).unwrap_or_default();
    let mut lines = Vec::new();
    match drifted {
        Some(true) => {
            lines.push(format!(
                "[keyring] '{user}': ARMED ({kind_label}{tier}) - PCR DRIFT \u{26a0}"
            ));
            let drift_remedy = match kind {
                Some(K::LoginPassword | K::KdeWalletKey) => {
                    "[keyring] PCR DRIFT detected: TPM PCRs changed since sealing, so automatic \
                     wallet unlock may fail until re-bound. Run `irlume reseal` (or re-arm \
                     with `irlume keyring arm`); see docs/user/KEYRING.md."
                }
                Some(K::GnomeKeyringToken) => {
                    "[keyring] PCR DRIFT detected: TPM PCRs changed since sealing, so automatic \
                     keyring unlock may fail until re-bound. Sign in once with your typed password \
                     at the wired login screen so the token re-binds from its password wrap \
                     (`irlume reseal` does not re-bind token arms; keep the token envelope; \
                     see docs/user/KEYRING.md)."
                }
                None => {
                    "[keyring] PCR DRIFT detected: TPM PCRs changed since sealing, so automatic \
                     wallet unlock may fail until re-bound. Run `irlume diag` and check \
                     docs/user/KEYRING.md before repairing (do not erase an unidentified envelope)."
                }
            };
            lines.push(drift_remedy.into());
        }
        Some(false) => {
            if kind.is_some() {
                lines.push(format!(
                    "[keyring] '{user}': ARMED \u{2705} ({kind_label}{tier}; PCRs match seal)"
                ));
            } else {
                lines.push(format!(
                    "[keyring] '{user}': ARMED ({kind_label}{tier}; PCRs match seal)"
                ));
            }
        }
        None => {
            lines.push(format!(
                "[keyring] '{user}': ARMED ({kind_label}{tier}; PCR drift unverified)"
            ));
        }
    }

    match kind {
        Some(K::LoginPassword) => {
            if drifted != Some(true) {
                lines.push(
                    "[keyring] Sealed secret is your login password; a wired face or fingerprint \
                     login releases it for wallet unlock when the seal opens (see docs/user/KEYRING.md)."
                        .into(),
                );
            }
        }
        Some(K::KdeWalletKey) => {
            lines.push(
                "[keyring] Sealed secret is the key ksecretd opens the wallet with, not your \
                 password; a typed password still opens it too (see docs/user/KEYRING.md)."
                    .into(),
            );
        }
        Some(K::GnomeKeyringToken) => {
            lines.push(
                "[keyring] irlume holds a random token for your login keyring. After a completed \
                 arm, your password alone does not open that keyring; after an arm that ended with \
                 its re-key not verified, the keyring may still be on your password. Token disarm \
                 is currently unavailable, so keep its envelope (see docs/user/KEYRING.md)."
                    .into(),
            );
        }
        None => {
            lines.push(
                "[keyring] Could not identify the sealed secret kind: the daemon may predate kind \
                 reporting, or the envelope could not be parsed."
                    .into(),
            );
        }
    }
    lines
}

/// `irlume keyring <arm|status|forget>`: manage the TPM-sealed login password
/// that lets a face login unlock the GNOME-keyring / KWallet. Talks to `irlumed`
/// over the socket (the daemon owns the TPM + the root-only sealed store).
pub(crate) fn keyring(sub: Option<&str>, args: &[String]) -> std::process::ExitCode {
    let Some(sub @ ("arm" | "status" | "forget")) = sub else {
        eprintln!(
            "usage: irlume keyring <arm|status|forget> [--user U]\n\n\
             \x20 arm      seal a secret so a login opens your wallet; what is\n\
             \x20          sealed depends on the wallet you run\n\
             \x20 status   whether a secret is armed, and which kind\n\
             \x20 forget   erase a sealed login password or KDE wallet key; a GNOME\n\
             \x20          keyring token stays armed (token disarm is currently\n\
             \x20          unavailable), with or without --force"
        );
        return std::process::ExitCode::from(2);
    };
    if let Err(err) = validate_user_only_args(args, "keyring", Some(sub), sub == "forget") {
        eprintln!("[keyring] {err}");
        return std::process::ExitCode::from(2);
    }
    let user = user_arg(args);
    match sub {
        "arm" => {
            // Run every local preflight refusal before prompting for the login
            // password twice: NixOS kind constraints, KDE wallet salt lookup,
            // oo7 Secret Service hint, and GNOME token delivery / session check.
            let seal = match crate::nixos::seal_kind(&user) {
                Ok(seal) => seal,
                Err(refusal) => {
                    eprintln!("[keyring] {refusal}");
                    return std::process::ExitCode::FAILURE;
                }
            };
            let (kind, wallet_salt) = match seal.request_fields(&user) {
                Ok(fields) => fields,
                Err(e) => {
                    eprintln!("[keyring] arm failed: {e}");
                    return std::process::ExitCode::FAILURE;
                }
            };
            // On NixOS the module's rules decide (a login password).
            // Elsewhere the daemon judges from what the user has, unless oo7
            // runs this session's Secret Service (it takes the login
            // password); an armed GNOME keyring token stops the arm there
            // before anything is prompted or sent.
            let kind = match kind {
                Some(kind) => Some(kind),
                None => match crate::secrets::arm_kind_hint(&user, wallet_salt.as_ref()) {
                    Ok(kind) => kind,
                    Err(e) => {
                        eprintln!("[keyring] arm failed: {e}");
                        return std::process::ExitCode::FAILURE;
                    }
                },
            };
            // Where the daemon judges, it may mint a GNOME keyring token, so
            // a session that could never deliver one stops the arm before
            // prompting or sealing, and nothing armed is replaced. A requested
            // login password mints no token and skips this check.
            if kind.is_none() {
                if let Some(why) = gkr_session::token_arm_refusal(&user, wallet_salt.as_ref()) {
                    eprintln!("[keyring] not armed: {why}. Nothing was changed.");
                    return std::process::ExitCode::FAILURE;
                }
            }
            let what = match seal {
                crate::nixos::SealKind::DaemonDecides => {
                    "Depending on the wallet you run, what gets sealed is the password \
                     itself, the key your KDE wallet is already opened with, or a fresh \
                     random token this re-keys your GNOME keyring to. Nothing is stored in \
                     plaintext either way. A GNOME keyring token arm cannot be undone in \
                     this release: token disarm is unavailable."
                }
                crate::nixos::SealKind::LoginPassword => {
                    "On NixOS what gets sealed is the password itself; it is not stored in \
                     plaintext."
                }
            };
            println!(
                "[keyring] Arming face-driven keyring unlock for '{user}'.\n\
                 Enter this user's LOGIN password. {what}"
            );
            let pw = match crate::commands::prompt_login_password_checked() {
                Ok(pw) => pw,
                Err(crate::commands::PasswordPromptError::Read(e)) => {
                    eprintln!("[keyring] {e}");
                    return std::process::ExitCode::FAILURE;
                }
                Err(crate::commands::PasswordPromptError::Mismatch) => {
                    eprintln!("[keyring] passwords do not match; aborted (nothing sealed).");
                    return std::process::ExitCode::from(2);
                }
                Err(crate::commands::PasswordPromptError::Empty) => {
                    eprintln!("[keyring] empty password; aborted");
                    return std::process::ExitCode::from(2);
                }
            };
            let reply = daemon_request(&irlume_common::Request::SealPassword {
                kind,
                user: user.clone(),
                password: irlume_common::SecretBytes::new(pw.as_bytes().to_vec()),
                wallet_salt,
                wallet_salt_checked: true,
            });
            match reply {
                Ok(irlume_common::Response::PasswordSealed) => {
                    println!("[keyring] \u{2705} armed. After a face login, your wallet will unlock automatically.");
                    println!("[keyring] NOTE: if you change your login password, re-run `irlume keyring arm`.");
                    print_seal_storage_note(&user);
                    std::process::ExitCode::SUCCESS
                }
                // GNOME token arm (#250): the daemon minted and sealed a token;
                // the login keyring must now be re-keyed to it, which only this
                // process can do (the control socket is in this session).
                // A failure keeps the envelope, minted or reused
                // (`finish_token_arm`).
                Ok(irlume_common::Response::TokenSealed { token, minted }) => {
                    match finish_token_arm(&user, pw.as_bytes(), token.expose(), minted) {
                        Ok(()) => {
                            println!(
                                "[keyring] \u{2705} armed with a keyring token. Your login keyring \
                                 is now keyed to a random secret that irlume releases on every \
                                 login (face, fingerprint, or typed password)."
                            );
                            println!(
                                "[keyring] Your password alone no longer opens the keyring \
                                 directly. Keep the token envelope: GNOME token disarm is \
                                 currently unavailable."
                            );
                            print_token_upgrade_notice(&user);
                            print_seal_storage_note(&user);
                            std::process::ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("[keyring] {e}");
                            std::process::ExitCode::FAILURE
                        }
                    }
                }
                Ok(irlume_common::Response::Error(e)) => {
                    eprintln!("[keyring] arm failed: {e}");
                    std::process::ExitCode::FAILURE
                }
                Ok(other) => {
                    eprintln!("[keyring] unexpected response: {other:?}");
                    std::process::ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("[keyring] arm failed: {e}");
                    std::process::ExitCode::FAILURE
                }
            }
        }
        "status" => match query_keyring_status_with(&user, daemon_request) {
            Ok((lines, is_token)) => {
                for line in lines {
                    println!("{line}");
                }
                if is_token {
                    print_token_upgrade_notice(&user);
                }
                std::process::ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        },
        "forget" => {
            // irlumed decides a disarm on the envelope it holds at that
            // moment (`DisarmKeyring`) and keeps a GNOME keyring token. A
            // token is refused here on the envelope-only `KeyringMetadata`
            // reply (falling back to legacy `KeyringInfo` only on exact legacy
            // unknown-request errors), with no prompt and no disarm request;
            // `--force` changes nothing.
            //
            // Three outcomes, not two. "Armed with something we could not
            // identify" must not collapse into "not a token": a daemon from
            // before #250 answers `kind: None`, an unreadable envelope answers
            // an error, and deleting a token envelope on either reading leaves
            // the login keyring encrypted under a secret nothing can
            // reproduce. Unknown therefore always refuses.
            let (token_armed, unknown) = match query_keyring_metadata(&user) {
                Ok(irlume_common::Response::KeyringInfo { armed: false, .. }) => (false, false),
                Ok(irlume_common::Response::KeyringInfo { kind: Some(k), .. }) => (
                    k == irlume_common::KeyringSecretKind::GnomeKeyringToken,
                    false,
                ),
                // Armed, and the daemon could not say what with: an older
                // daemon, or an envelope it failed to parse. This is the
                // dangerous reading, so refuse.
                Ok(irlume_common::Response::KeyringInfo { kind: None, .. }) => (false, true),
                // A failed inspection is not permission to erase: a transient
                // failure can be followed by a successful destructive request.
                Ok(irlume_common::Response::Error(error)) | Err(error) => {
                    eprintln!("[keyring] forget failed: {error} (sealed secret inspection)");
                    (false, true)
                }
                _ => {
                    eprintln!("[keyring] unexpected response while inspecting the sealed secret");
                    (false, true)
                }
            };
            if unknown {
                eprintln!(
                    "[keyring] cannot tell what '{user}' has armed, so refusing to erase it: \
                     if it is a GNOME keyring token, deleting it leaves the login keyring \
                     encrypted under a secret nothing can reproduce."
                );
                eprintln!(
                    "[keyring] Update irlumed (an older one does not report the kind), or \
                     retry after repairing the envelope; --force does not bypass this refusal."
                );
                return std::process::ExitCode::FAILURE;
            }
            if token_armed {
                eprintln!(
                    "[keyring] '{user}' has a GNOME keyring token armed. GNOME token disarm \
                     is currently unavailable, with or without --force: the token envelope \
                     is kept and keyring unlock stays armed. Nothing was changed."
                );
                return std::process::ExitCode::FAILURE;
            }
            match request_keyring_disarm(&user) {
                Ok(irlume_common::Response::PasswordForgotten) => {
                    println!("[keyring] '{user}': sealed secret erased; keyring unlock disarmed.");
                    std::process::ExitCode::SUCCESS
                }
                Ok(other) => {
                    eprintln!("[keyring] unexpected response: {other:?}");
                    std::process::ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("[keyring] forget failed: {e}");
                    std::process::ExitCode::FAILURE
                }
            }
        }
        _ => unreachable!(),
    }
}

/// Query `irlume keyring status`, falling back once to `HasSealedPassword` ONLY
/// on an exact legacy `"bad request"` / `"no such request"` reply while keeping
/// secret kind and PCR drift explicitly unverified. Never masks refusals,
/// timeouts, or store errors from current daemons.
fn query_keyring_status_with(
    user: &str,
    mut send: impl FnMut(&irlume_common::Request) -> Result<irlume_common::Response, String>,
) -> Result<(Vec<String>, bool), String> {
    use irlume_common::{KeyringSecretKind, Request, Response};
    let reply = match send(&Request::KeyringInfo {
        user: user.to_string(),
    }) {
        Ok(Response::Error(ref message)) if is_legacy_unknown_request(message) => {
            send(&Request::HasSealedPassword {
                user: user.to_string(),
            })
        }
        other => other,
    };
    match reply {
        Ok(Response::KeyringInfo {
            armed: true,
            policy,
            drifted,
            kind,
            ..
        }) => Ok((
            format_armed_keyring_status(user, policy.as_deref(), drifted, kind),
            kind == Some(KeyringSecretKind::GnomeKeyringToken),
        )),
        Ok(Response::KeyringInfo { armed: false, .. }) => Ok((
            vec![format!("[keyring] '{user}': keyring unlock is not armed")],
            false,
        )),
        Ok(Response::HasPassword(armed)) => Ok((
            vec![format!(
                "[keyring] '{user}': keyring unlock is {}",
                if armed {
                    "ARMED (kind and PCR drift unverified)"
                } else {
                    "not armed"
                }
            )],
            false,
        )),
        Ok(Response::Error(e)) => Err(format!("[keyring] status failed: {e}")),
        Ok(other) => Err(format!("[keyring] unexpected response: {other:?}")),
        Err(e) => Err(format!("[keyring] status failed: {e}")),
    }
}

#[cfg(test)]
mod keyring_status_tests {
    use super::{
        format_armed_keyring_status, format_status_keyring_legacy_line, format_status_keyring_line,
        query_keyring_status_with,
    };
    use irlume_common::{KeyringSecretKind as K, Request, Response};

    #[test]
    fn keyring_status_surfaces_pcr_drift_and_distinguishes_kind_and_verification() {
        let kinds = [
            Some(K::LoginPassword),
            Some(K::KdeWalletKey),
            Some(K::GnomeKeyringToken),
            None,
        ];
        for kind in kinds {
            // 1. Drift detected: must show PCR DRIFT warning, never an
            // unqualified green checkmark, and give kind-appropriate guidance.
            let drifted =
                format_armed_keyring_status("alice", Some("Tier 2"), Some(true), kind).join("\n");
            assert!(
                drifted.contains("ARMED") && drifted.contains("PCR DRIFT"),
                "kind={kind:?}: {drifted}"
            );
            assert!(
                !drifted.contains('\u{2705}'),
                "drifted status must not print a green check mark (kind={kind:?}): {drifted}"
            );
            match kind {
                Some(K::LoginPassword | K::KdeWalletKey) => {
                    assert!(
                        drifted.contains("`irlume reseal`")
                            && !drifted.contains("sudo irlume reseal")
                            && drifted.contains("docs/user/KEYRING.md"),
                        "kind={kind:?}: {drifted}"
                    );
                }
                Some(K::GnomeKeyringToken) => {
                    assert!(
                        drifted.contains("typed password")
                            && drifted.contains("does not re-bind token arms")
                            && drifted.contains("keep the token envelope"),
                        "{drifted}"
                    );
                }
                None => {
                    assert!(
                        drifted.contains("older irlumed or unreadable envelope")
                            && drifted.contains("do not erase an unidentified envelope")
                            && !drifted.contains("this irlumed does not report what kind"),
                        "{drifted}"
                    );
                }
            }

            // 2. Drift checked and clear: green checkmark only when secret kind is identified.
            let clean =
                format_armed_keyring_status("alice", Some("Tier 2"), Some(false), kind).join("\n");
            assert!(
                clean.contains("PCRs match seal") && !clean.contains("PCR DRIFT"),
                "kind={kind:?}: {clean}"
            );
            if kind.is_some() {
                assert!(clean.contains("ARMED \u{2705}"), "kind={kind:?}: {clean}");
            } else {
                assert!(
                    clean.contains("ARMED (kind unknown") && !clean.contains('\u{2705}'),
                    "unknown kind must not print an unqualified green checkmark: {clean}"
                );
            }

            // 3. Drift unverified: no green checkmark, explicitly says unverified.
            let unverified = format_armed_keyring_status("alice", None, None, kind).join("\n");
            assert!(
                unverified.contains("ARMED")
                    && unverified.contains("PCR drift unverified")
                    && !unverified.contains("PCR DRIFT")
                    && !unverified.contains('\u{2705}'),
                "kind={kind:?}: {unverified}"
            );
        }
    }

    #[test]
    fn status_keyring_line_matches_kind_and_never_applauds_drift_or_unverified() {
        assert_eq!(
            format_status_keyring_line(false, None, None, None),
            "not armed (run `irlume keyring arm`)"
        );
        assert_eq!(
            format_status_keyring_legacy_line(true),
            "armed; PCRs unchecked"
        );
        assert!(!format_status_keyring_legacy_line(true).contains('\u{2705}'));
        assert_eq!(
            format_status_keyring_legacy_line(false),
            "not armed (run `irlume keyring arm`)"
        );

        let kinds = [
            Some(K::LoginPassword),
            Some(K::KdeWalletKey),
            Some(K::GnomeKeyringToken),
            None,
        ];
        for kind in kinds {
            let drifted = format_status_keyring_line(true, Some("Tier 2"), Some(true), kind);
            assert!(drifted.contains("PCR DRIFT"), "kind={kind:?}: {drifted}");
            assert!(
                !drifted.contains('\u{2705}'),
                "drifted must not show green checkmark: {drifted}"
            );
            match kind {
                Some(K::LoginPassword | K::KdeWalletKey) => {
                    assert!(
                        drifted.contains("`irlume reseal`")
                            && !drifted.contains("sudo irlume reseal")
                            && drifted.contains("irlume keyring arm"),
                        "{drifted}"
                    );
                }
                Some(K::GnomeKeyringToken) => {
                    assert!(
                        drifted.contains("typed password")
                            && drifted.contains("wired login screen")
                            && drifted.contains("keep the existing token envelope")
                            && !drifted.contains("irlume keyring arm")
                            && !drifted.contains("irlume reseal"),
                        "token drift must recommend wired typed-password login: {drifted}"
                    );
                }
                None => {
                    assert!(
                        drifted.contains("irlume diag")
                            && drifted.contains("do not erase an unidentified envelope")
                            && !drifted.contains("irlume keyring arm"),
                        "unknown kind drift must stop at inspection: {drifted}"
                    );
                }
            }

            let unverified = format_status_keyring_line(true, None, None, kind);
            assert!(
                unverified.contains("PCR drift unverified") && !unverified.contains('\u{2705}'),
                "unverified/unreadable envelope must not show green checkmark: {unverified}"
            );

            let clean = format_status_keyring_line(true, Some("Tier 2"), Some(false), kind);
            assert!(clean.contains("PCRs match seal"), "kind={kind:?}: {clean}");
            if kind.is_some() {
                assert!(clean.contains('\u{2705}'), "kind={kind:?}: {clean}");
            } else {
                assert!(
                    !clean.contains('\u{2705}'),
                    "unknown kind must not print an unqualified green checkmark: {clean}"
                );
            }
        }
    }

    #[test]
    fn keyring_status_falls_back_once_only_on_exact_legacy_bad_request() {
        for legacy_err in ["bad request", "no such request"] {
            for armed in [true, false] {
                let mut calls = Vec::new();
                let (lines, is_token) = query_keyring_status_with("alice", |req| {
                    calls.push(match req {
                        Request::KeyringInfo { .. } => "KeyringInfo",
                        Request::HasSealedPassword { .. } => "HasSealedPassword",
                        _ => "other",
                    });
                    match req {
                        Request::KeyringInfo { .. } => Ok(Response::Error(legacy_err.into())),
                        Request::HasSealedPassword { user } => {
                            assert_eq!(user, "alice");
                            Ok(Response::HasPassword(armed))
                        }
                        _ => unreachable!(),
                    }
                })
                .expect("legacy fallback succeeds");
                assert_eq!(calls, vec!["KeyringInfo", "HasSealedPassword"]);
                assert!(!is_token);
                let joined = lines.join("\n");
                if armed {
                    assert!(
                        joined.contains("ARMED (kind and PCR drift unverified)")
                            && !joined.contains('\u{2705}'),
                        "{legacy_err}: {joined}"
                    );
                } else {
                    assert!(joined.contains("not armed"), "{legacy_err}: {joined}");
                }
            }
        }

        // Current refusal, timeout, and store errors must NOT issue HasSealedPassword.
        for reply in [
            Ok(Response::Error("not authorized to inspect alice".into())),
            Ok(Response::Error("store read I/O error".into())),
            Err("timed out waiting for irlumed".into()),
            Ok(Response::Pong),
        ] {
            let mut calls = 0usize;
            let result = query_keyring_status_with("alice", |_| {
                calls += 1;
                reply.clone()
            });
            assert!(result.is_err(), "expected failure for {reply:?}");
            assert_eq!(calls, 1, "must not fall back on {reply:?}");
        }
    }

    #[test]
    fn destructive_verbs_reject_unknown_flags_and_empty_user_value() {
        use super::validate_user_only_args;
        let argv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

        // Valid invocations pass.
        assert!(validate_user_only_args(
            &argv(&["keyring", "forget", "--user", "bob"]),
            "keyring",
            Some("forget"),
            true
        )
        .is_ok());
        assert!(validate_user_only_args(
            &argv(&["keyring", "forget", "--user=bob", "--force"]),
            "keyring",
            Some("forget"),
            true
        )
        .is_ok());
        assert!(validate_user_only_args(
            &argv(&["recovery", "forget", "--user", "bob"]),
            "recovery",
            Some("forget"),
            false
        )
        .is_ok());
        assert!(
            validate_user_only_args(&argv(&["reseal", "--user=bob"]), "reseal", None, false)
                .is_ok()
        );

        // Mistyped flags (`--usr bob`), empty `--user=`, empty `--user ""`,
        // dangling `--user`, disallowed `--force`, and stray positionals fail.
        for (args, cmd, sub, allow_force) in [
            (
                argv(&["keyring", "forget", "--usr", "bob"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "forget", "--user="]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "forget", "--user", ""]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "forget", "--user"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "forget", "bob"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "arm", "--force"]),
                "keyring",
                Some("arm"),
                false,
            ),
            (
                argv(&["recovery", "forget", "--usr", "bob"]),
                "recovery",
                Some("forget"),
                false,
            ),
            (
                argv(&["recovery", "forget", "--user="]),
                "recovery",
                Some("forget"),
                false,
            ),
            (
                argv(&["recovery", "forget", "--force"]),
                "recovery",
                Some("forget"),
                false,
            ),
            (argv(&["reseal", "--usr", "bob"]), "reseal", None, false),
            (argv(&["reseal", "--user="]), "reseal", None, false),
            (argv(&["reseal", "--force"]), "reseal", None, false),
            (
                argv(&["keyring", "forget", "--user", "alice", "--user", "bob"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["keyring", "forget", "--user=alice", "--user", "bob"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (
                argv(&["recovery", "forget", "--user", "alice", "--user=bob"]),
                "recovery",
                Some("forget"),
                false,
            ),
            (
                argv(&["keyring", "forget", "--user=-bob"]),
                "keyring",
                Some("forget"),
                true,
            ),
            (argv(&["reseal", "--user=-bob"]), "reseal", None, false),
        ] {
            assert!(
                validate_user_only_args(&args, cmd, sub, allow_force).is_err(),
                "must reject {args:?}"
            );
        }

        // Direct handler exit code must be 2 without contacting a daemon.
        assert_eq!(
            super::keyring(
                Some("forget"),
                &argv(&["keyring", "forget", "--usr", "bob"])
            ),
            std::process::ExitCode::from(2)
        );
        assert_eq!(
            super::keyring(Some("forget"), &argv(&["keyring", "forget", "--user="])),
            std::process::ExitCode::from(2)
        );
        assert_eq!(
            crate::recovery::run(
                Some("forget"),
                &argv(&["recovery", "forget", "--usr", "bob"])
            ),
            std::process::ExitCode::from(2)
        );
        assert_eq!(
            crate::recovery::run(Some("forget"), &argv(&["recovery", "forget", "--user="])),
            std::process::ExitCode::from(2)
        );
        assert_eq!(
            crate::commands::reseal(&argv(&["reseal", "--usr", "bob"])),
            std::process::ExitCode::from(2)
        );
        assert_eq!(
            crate::commands::reseal(&argv(&["reseal", "--user="])),
            std::process::ExitCode::from(2)
        );
    }

    #[test]
    fn keyring_metadata_falls_back_only_on_exact_legacy_errors() {
        use super::keyring_metadata_with;
        for legacy in ["bad request", "no such request"] {
            let mut seen = Vec::new();
            let (reply, from_metadata) = keyring_metadata_with("alice", |req| {
                seen.push(match req {
                    Request::KeyringMetadata { .. } => "KeyringMetadata",
                    Request::KeyringInfo { .. } => "KeyringInfo",
                    _ => "other",
                });
                match req {
                    Request::KeyringMetadata { .. } => Ok(Response::Error(legacy.into())),
                    Request::KeyringInfo { .. } => Ok(Response::KeyringInfo {
                        armed: true,
                        policy: None,
                        pcrs: Vec::new(),
                        drifted: None,
                        kind: Some(K::LoginPassword),
                    }),
                    _ => unreachable!(),
                }
            });
            assert_eq!(seen, vec!["KeyringMetadata", "KeyringInfo"]);
            assert!(!from_metadata);
            assert!(matches!(
                reply,
                Ok(Response::KeyringInfo { armed: true, .. })
            ));
        }

        // Non-legacy errors must not fall back to TPM-replaying KeyringInfo.
        let mut calls = 0usize;
        let (reply, from_metadata) = keyring_metadata_with("alice", |_| {
            calls += 1;
            Ok(Response::Error("daemon busy".into()))
        });
        assert_eq!(calls, 1);
        assert!(from_metadata);
        assert!(matches!(reply, Ok(Response::Error(ref e)) if e == "daemon busy"));
    }
}
