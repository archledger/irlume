// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume recovery <status|setup|restore|forget>`: manage the recovery
//! passphrase that backs up the per-user template key (the AES key encrypting
//! enrolled faces at rest). It's the manual backstop for when the TPM seal can
//! no longer be satisfied: Secure Boot off, TPM cleared, a dbx/firmware PCR
//! move, or the disk moved to another machine. Talks to `irlumed`, which owns
//! the TPM and the root-only key store.

use irlume_common::{Request, Response, SecretBytes};
use std::process::ExitCode;

use crate::daemon_request;

pub fn run(sub: Option<&str>, args: &[String]) -> ExitCode {
    let user = crate::user_arg(args);
    match sub {
        None | Some("status") => status(&user),
        Some("setup") => setup(&user),
        Some("restore") => restore(&user),
        Some("forget") => forget(&user),
        _ => {
            eprintln!("usage: irlume recovery <status|setup|restore|forget> [--user U]");
            ExitCode::from(2)
        }
    }
}

pub(crate) fn missing_key_advice(recovery_set: bool) -> &'static str {
    if recovery_set {
        "restore the template key with the existing recovery passphrase: irlume recovery restore"
    } else {
        "Re-enroll to use face login again; no recovery backup is set"
    }
}

fn status(user: &str) -> ExitCode {
    match daemon_request(&Request::RecoveryStatus { user: user.into() }) {
        Ok(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            tpm_present,
            key_present,
        }) => {
            println!("[recovery] '{user}':");
            println!(
                "  templates encrypted : {}",
                match (encrypted, key_present) {
                    (true, true) => "yes ✓ (template key sealed in the TPM)".into(),
                    (true, false) => format!(
                        "yes, but the TEMPLATE KEY IS GONE: {}",
                        missing_key_advice(recovery_set)
                    ),
                    (false, _) => "no (plaintext at rest)".to_string(),
                }
            );
            println!(
                "  recovery passphrase : {}",
                if recovery_set { "SET ✓" } else { "not set" }
            );
            println!(
                "  TPM present         : {}",
                if tpm_present {
                    "yes"
                } else {
                    "no (templates stay plaintext on this host)"
                }
            );
            if encrypted && key_present && !recovery_set {
                println!("  → no backstop: if the TPM seal breaks (dbx/firmware update, TPM clear, disk move),");
                println!("    you'd have to re-enroll. Set one now:  irlume recovery setup");
            }
            ExitCode::SUCCESS
        }
        Ok(other) => {
            eprintln!("[recovery] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[recovery] status failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn setup(user: &str) -> ExitCode {
    println!(
        "[recovery] Setting a recovery passphrase for '{user}'.\n\
         This wraps the face-template key so you can restore it after a TPM clear,\n\
         firmware/dbx update, or disk move, WITHOUT re-enrolling. It is separate\n\
         from your login password; store it somewhere safe (like a BitLocker/LUKS key)."
    );
    println!("[recovery] Setting or replacing recovery requires OS approval for a non-root user.");
    let Some(pass) = read_passphrase_confirmed() else {
        return ExitCode::from(2);
    };
    match daemon_request(&Request::RecoverySetup {
        user: user.into(),
        // Copy out rather than move: `Zeroizing` owns the buffer and wipes
        // it on drop, and `SecretBytes` wipes the copy.
        passphrase: SecretBytes::new(pass.as_bytes().to_vec()),
    }) {
        Ok(Response::Ok(msg)) => {
            println!("[recovery] ✓ {msg}");
            ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("[recovery] setup failed: {e}");
            if e.contains("no template key") {
                eprintln!("[recovery] (templates aren't encrypted yet; enroll a face first, then re-run this.)");
            }
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[recovery] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[recovery] setup failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn restore(user: &str) -> ExitCode {
    println!("[recovery] Restoring '{user}'s template key from the recovery passphrase and re-sealing it to this machine's TPM.");
    let Some(pass) = read_passphrase_once("Recovery passphrase: ") else {
        return ExitCode::from(2);
    };
    match daemon_request(&Request::RecoveryRestore {
        user: user.into(),
        // Copy out rather than move: `Zeroizing` owns the buffer and wipes
        // it on drop, and `SecretBytes` wipes the copy.
        passphrase: SecretBytes::new(pass.as_bytes().to_vec()),
    }) {
        Ok(Response::Ok(msg)) => {
            println!("[recovery] ✓ {msg}");
            println!(
                "[recovery] Template-key restoration does not reset face retry limits or bypass other authentication checks."
            );
            ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("[recovery] restore failed: {e}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[recovery] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[recovery] restore failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn forget(user: &str) -> ExitCode {
    println!("[recovery] Removing recovery requires OS approval for a non-root user.");
    match daemon_request(&Request::RecoveryForget { user: user.into() }) {
        Ok(Response::Ok(msg)) => {
            println!("[recovery] {msg}");
            ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("[recovery] forget failed: {e}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[recovery] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[recovery] forget failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_passphrase_input(prompt: &str, nothing_set: bool) -> Option<zeroize::Zeroizing<String>> {
    match crate::read_password(prompt) {
        Ok(pass) => Some(pass),
        Err(_) => {
            if nothing_set {
                eprintln!("[recovery] could not read passphrase; aborted (nothing set).");
            } else {
                eprintln!("[recovery] could not read passphrase; aborted.");
            }
            None
        }
    }
}

/// No-echo passphrase prompt with confirmation (for `setup`); falls back to a
/// plain stdin line when piped (scripts / tests). Reads through
/// [`crate::read_password`], so both the passphrase and its confirm copy are
/// wiped on drop.
fn read_passphrase_confirmed() -> Option<zeroize::Zeroizing<String>> {
    let pass = read_passphrase_input("Recovery passphrase: ", true)?;
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let confirm = read_passphrase_input("Confirm recovery passphrase: ", true)?;
        if pass != confirm {
            eprintln!("[recovery] passphrases do not match; aborted (nothing set).");
            return None;
        }
    }
    // Strength floor: this passphrase is the only barrier on the recovery
    // envelope against an offline attacker with the disk, so reject a trivial
    // one (a `1`). It is a recovery key, not a login PIN; length is the cheap,
    // language-neutral proxy for entropy.
    //
    // Checked out here rather than inside the terminal arm on purpose. A pipe
    // has no second read to compare against, so confirmation is the one check
    // that cannot apply there; when the floor lived beside it, `irlume recovery
    // setup </dev/null` wrapped the template key under an EMPTY passphrase and
    // reported success.
    if let Some(what) = setup_refusal(&pass) {
        eprintln!("[recovery] {what}; aborted (nothing set).");
        return None;
    }
    Some(pass)
}

/// Why `pass` cannot become a new recovery passphrase, in the words the CLI
/// and the TUI both show, or `None` when it meets the floor irlumed applies
/// ([`irlume_core::recovery::MIN_PASSPHRASE_CHARS`], counted by
/// [`irlume_core::recovery::passphrase_chars`]). Checking here as well keeps a
/// short entry from ever leaving the client, and covers an older irlumed that
/// does not check.
pub(crate) fn setup_refusal(pass: &str) -> Option<String> {
    use irlume_core::recovery::{passphrase_chars, MIN_PASSPHRASE_CHARS};
    if pass.is_empty() {
        Some("empty passphrase".into())
    } else if passphrase_chars(pass.as_bytes()) < MIN_PASSPHRASE_CHARS {
        Some(format!(
            "passphrase too short (minimum {MIN_PASSPHRASE_CHARS} characters)"
        ))
    } else {
        None
    }
}

fn read_passphrase_once(prompt: &str) -> Option<zeroize::Zeroizing<String>> {
    let pass = read_passphrase_input(prompt, false)?;
    if pass.is_empty() {
        eprintln!("[recovery] empty passphrase; aborted.");
        return None;
    }
    Some(pass)
}

#[cfg(test)]
mod tests {
    use super::{read_passphrase_confirmed, read_passphrase_once, setup_refusal};

    /// The CLI and the TUI refuse by this one check: irlumed's floor, counted
    /// in characters rather than bytes, in the words both clients show.
    #[test]
    fn setup_refusal_applies_the_shared_floor_in_characters() {
        assert_eq!(setup_refusal("").as_deref(), Some("empty passphrase"));
        // Eleven characters each; the second is 22 bytes.
        for short in ["elevenchars", "ééééééééééé"] {
            assert_eq!(
                setup_refusal(short).as_deref(),
                Some("passphrase too short (minimum 12 characters)"),
                "{short:?}"
            );
        }
        for enough in ["twelve chars", "éééééééééééé"] {
            assert_eq!(setup_refusal(enough), None, "{enough:?}");
        }
    }

    #[test]
    fn both_passphrase_prompts_hand_back_a_wiping_string() {
        // Type-level pin, the same one `read_password` and
        // `prompt_login_password` carry: heap hygiene is invisible at runtime,
        // so the type is what gets checked. A recovery passphrase unwraps the
        // template key, so it is worth no less than the login password (#348).
        fn accepts_only_a_wiping_prompt(_: fn() -> Option<zeroize::Zeroizing<String>>) {}
        fn accepts_only_a_wiping_prompt_with_text(
            _: fn(&str) -> Option<zeroize::Zeroizing<String>>,
        ) {
        }
        accepts_only_a_wiping_prompt(read_passphrase_confirmed);
        accepts_only_a_wiping_prompt_with_text(read_passphrase_once);
    }
}
