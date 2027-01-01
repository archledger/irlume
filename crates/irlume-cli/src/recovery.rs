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
    let valid_sub = match sub {
        None => None,
        Some(s @ ("status" | "setup" | "restore" | "forget")) => Some(s),
        _ => {
            eprintln!("usage: irlume recovery <status|setup|restore|forget> [--user U]");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = crate::validate_user_only_args(args, "recovery", valid_sub, false) {
        eprintln!("[recovery] {err}");
        return ExitCode::from(2);
    }
    let user = crate::user_arg(args);
    match valid_sub {
        None | Some("status") => status(&user),
        Some("setup") => setup(&user),
        Some("restore") => restore(&user),
        Some("forget") => forget(&user),
        _ => unreachable!(),
    }
}

pub(crate) fn missing_key_advice(recovery_set: bool) -> &'static str {
    if recovery_set {
        "restore the template key with the existing recovery passphrase: irlume recovery restore"
    } else {
        "Re-enroll to use face login again; no recovery backup is set"
    }
}

/// Shared eligibility decision for `irlume recovery setup` across `status`,
/// `status --json`, `setup`, and `doctor` (R2-DIAG-BUG-013 / R2-DIAG-IMP-004).
///
/// - Without a TPM (`tpm_present == false`), irlumed seals no template key, so
///   recovery setup cannot run (`Some(false)`).
/// - With encrypted templates, setup requires the template key to be present
///   (`Some(key_present)`).
/// - With plaintext metadata and a TPM, setup can migrate an EXISTING
///   enrollment (`Some(true)` when `enrolled_profiles == Some(n)` with `n > 0`),
///   cannot run on a confirmed empty store (`Some(false)` when `Some(0)`), and
///   is unknown (`None`) when listing failed.
pub(crate) fn recovery_setup_available(
    tpm_present: bool,
    encrypted: bool,
    key_present: bool,
    enrolled_profiles: Option<usize>,
) -> Option<bool> {
    if !tpm_present {
        Some(false)
    } else if encrypted {
        Some(key_present)
    } else {
        enrolled_profiles.map(|count| count > 0)
    }
}

/// Joined template-encryption + recovery assessment from `RecoveryStatus` and
/// `ListProfiles`, shared by human `status` and `doctor` so both emit the exact
/// same diagnosis and next action without treating an empty store as a
/// plaintext enrollment or hiding a failed profile listing behind file presence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateRecoveryAssessment {
    /// Text for `irlume status`'s `templates : ...` line.
    pub(crate) status_templates_line: String,
    /// Text for `irlume status`'s `recovery pass : ...` line.
    pub(crate) status_recovery_line: String,
    /// Human summary line for `[doctor] templates (<user>): ...`.
    pub(crate) doctor_human_line: String,
    /// Doctor `templates` check `(state, detail)` (sanitized for JSON).
    pub(crate) doctor_templates_check: (crate::doctor_report::State, String),
    /// Doctor `recovery-passphrase` check `(state, optional detail)`.
    pub(crate) doctor_recovery_check: (crate::doctor_report::State, Option<String>),
}

pub(crate) fn assess_template_recovery(
    user: &str,
    encrypted: bool,
    recovery_set: bool,
    key_present: bool,
    tpm_present: bool,
    enrolled_profiles: Option<usize>,
) -> TemplateRecoveryAssessment {
    use crate::doctor_report::State;
    const OK: &str = "\u{2705}";
    const WARN: &str = "\u{26a0}";

    let setup_available =
        recovery_setup_available(tpm_present, encrypted, key_present, enrolled_profiles);

    let (status_templates_line, doctor_templates_phrase, doctor_templates_check) =
        match (encrypted, key_present, enrolled_profiles) {
            (true, true, Some(_)) => (
                format!("encrypted at rest {OK}"),
                "ENCRYPTED \u{2713}",
                (
                    State::Pass,
                    "encrypted templates at rest with sealed template key present".to_owned(),
                ),
            ),
            (true, true, None) => (
                format!(
                    "encrypted at rest (stored; could not verify usability {WARN} - check \
                     `irlume recovery status` and `sudo irlume diag`)"
                ),
                "ENCRYPTED (stored; could not verify usability - check `irlume recovery status` and `sudo irlume diag`)",
                (
                    State::Unknown,
                    "encrypted templates stored with sealed template key present, but profile listing failed; check recovery status and local seal diagnostics"
                        .to_owned(),
                ),
            ),
            (true, false, _) => (
                format!(
                    "encrypted, but the TEMPLATE KEY IS MISSING {WARN} ({})",
                    missing_key_advice(recovery_set)
                ),
                "ENCRYPTED but the TEMPLATE KEY IS MISSING (unreadable)",
                (State::Fail, missing_key_advice(recovery_set).to_owned()),
            ),
            (false, _, Some(0)) => {
                let no_enroll_detail = if tpm_present {
                    "no enrollment stored yet; enroll before setting recovery"
                } else {
                    "no enrollment stored yet; irlume finds no TPM on this host to seal templates"
                };
                (
                    format!("none ({no_enroll_detail})"),
                    "no enrollment yet",
                    (State::Info, no_enroll_detail.to_owned()),
                )
            }
            (false, _, Some(_)) if tpm_present => (
                format!("plaintext {WARN} (run `irlume recovery setup`)"),
                "plaintext at rest",
                (
                    State::Warn,
                    "plaintext templates at rest; run `irlume recovery setup` to encrypt and back up the template key"
                        .to_owned(),
                ),
            ),
            (false, _, Some(_)) => (
                format!("plaintext {WARN} (irlume finds no TPM on this host to seal them)"),
                "plaintext at rest",
                (
                    State::Warn,
                    "plaintext templates at rest (irlume finds no TPM on this host to seal them)"
                        .to_owned(),
                ),
            ),
            (false, _, None) if !tpm_present => (
                format!(
                    "plaintext {WARN} (irlume finds no TPM on this host to seal them; enrollment listing failed)"
                ),
                "plaintext at rest (enrollment listing failed)",
                (
                    State::Unknown,
                    "plaintext metadata reported with no TPM on this host, and enrollment listing failed"
                        .to_owned(),
                ),
            ),
            (false, _, None) => (
                format!(
                    "plaintext metadata (enrollment listing failed {WARN}; usability and recovery setup eligibility unknown)"
                ),
                "plaintext metadata (enrollment listing failed; eligibility unknown)",
                (
                    State::Unknown,
                    "plaintext metadata reported, but enrollment listing failed; usability and recovery setup eligibility unknown"
                        .to_owned(),
                ),
            ),
        };

    let (status_recovery_line, doctor_recovery_phrase, doctor_recovery_check) = if recovery_set {
        (format!("set {OK}"), "SET \u{2713}", (State::Pass, None))
    } else if encrypted && !key_present {
        (
            format!("not set {WARN} (no backup available)"),
            "not set; no backup available",
            (
                State::Warn,
                Some("not set; no backup available to restore the missing template key".to_owned()),
            ),
        )
    } else if !encrypted && enrolled_profiles == Some(0) {
        (
            "not set (no enrollment yet; enroll before setting recovery)".to_owned(),
            "not set (no enrollment yet; enroll before setting recovery)",
            (
                State::Info,
                Some("no enrollment yet; enroll before setting recovery".to_owned()),
            ),
        )
    } else if !tpm_present {
        (
            "not set (irlume finds no TPM on this host to seal a template key)".to_owned(),
            "not set (irlume finds no TPM on this host to seal a template key)",
            (
                State::Warn,
                Some(
                    "not set (irlume finds no TPM on this host to seal a template key)".to_owned(),
                ),
            ),
        )
    } else if setup_available.is_none() {
        (
            format!(
                "not set (enrollment listing failed {WARN}; recovery setup eligibility unknown)"
            ),
            "not set (enrollment listing failed; eligibility unknown)",
            (
                State::Unknown,
                Some("enrollment listing failed; recovery setup eligibility unknown".to_owned()),
            ),
        )
    } else {
        (
            format!("not set {WARN} (run `irlume recovery setup`)"),
            "not set (run `irlume recovery setup`)",
            (
                State::Warn,
                Some("not set; run `irlume recovery setup`".to_owned()),
            ),
        )
    };

    let doctor_human_line = format!(
        "[doctor] templates ({user}): {doctor_templates_phrase} \u{00b7} recovery passphrase {doctor_recovery_phrase}"
    );

    TemplateRecoveryAssessment {
        status_templates_line,
        status_recovery_line,
        doctor_human_line,
        doctor_templates_check,
        doctor_recovery_check,
    }
}

/// Query the daemon for the number of enrolled profiles for `user`, returning
/// `None` if the listing fails or the daemon cannot be reached. Shared by
/// `recovery status` and `diag` so empty stores are never reported as
/// "plaintext at rest".
pub(crate) fn query_enrolled_profile_count(user: &str) -> Option<usize> {
    match daemon_request(&Request::ListProfiles {
        user: user.into(),
        structured_errors: false,
        handles: false,
        report_backend_generation: false,
    }) {
        Ok(Response::Enrollment { profiles, .. }) => Some(profiles.len()),
        _ => None,
    }
}

fn format_status_lines(
    user: &str,
    encrypted: bool,
    recovery_set: bool,
    key_present: bool,
    tpm_present: bool,
    enrolled_profiles: Option<usize>,
) -> Vec<String> {
    let assessment = assess_template_recovery(
        user,
        encrypted,
        recovery_set,
        key_present,
        tpm_present,
        enrolled_profiles,
    );
    let mut lines = vec![
        format!("[recovery] '{user}':"),
        format!(
            "  templates encrypted : {}",
            match (encrypted, key_present) {
                (true, true) => "yes ✓ (template key sealed in the TPM)".to_string(),
                (true, false) => format!(
                    "yes, but the TEMPLATE KEY IS GONE: {}",
                    missing_key_advice(recovery_set)
                ),
                (false, _) => assessment.status_templates_line,
            }
        ),
        format!(
            "  recovery passphrase : {}",
            if recovery_set {
                "SET ✓".to_string()
            } else {
                assessment.status_recovery_line
            }
        ),
        format!(
            "  TPM present         : {}",
            if tpm_present {
                "yes"
            } else {
                "no (templates stay plaintext on this host)"
            }
        ),
    ];
    if encrypted && key_present && !recovery_set {
        lines.push(
            "  → no backstop: if the TPM seal breaks (dbx/firmware update, TPM clear, disk move),"
                .to_string(),
        );
        lines.push("    you'd have to re-enroll. Set one now:  irlume recovery setup".to_string());
    }
    lines
}

fn status(user: &str) -> ExitCode {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    status_with(user, daemon_request, &mut stdout, &mut stderr)
}

fn status_with(
    user: &str,
    mut send: impl FnMut(&Request) -> Result<Response, String>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> ExitCode {
    match send(&Request::RecoveryStatus { user: user.into() }) {
        Ok(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            tpm_present,
            key_present,
        }) => {
            let enrolled_profiles = (!encrypted)
                .then(|| query_enrolled_profile_count(user))
                .flatten();
            for line in format_status_lines(
                user,
                encrypted,
                recovery_set,
                key_present,
                tpm_present,
                enrolled_profiles,
            ) {
                let _ = writeln!(out, "{line}");
            }
            ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            let _ = writeln!(err, "[recovery] status failed: {e}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            let _ = writeln!(err, "[recovery] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            let _ = writeln!(err, "[recovery] status failed: {e}");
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
    use super::{
        assess_template_recovery, read_passphrase_confirmed, read_passphrase_once,
        recovery_setup_available, setup_refusal,
    };
    use crate::doctor_report::State;

    #[test]
    fn recovery_setup_eligibility_matrix_is_consistent_across_status_doctor_and_machine() {
        // Absent store with TPM: setup is NOT available; never recommend `irlume recovery setup`.
        assert_eq!(
            recovery_setup_available(true, false, false, Some(0)),
            Some(false)
        );
        let empty = assess_template_recovery("alice", false, false, false, true, Some(0));
        assert!(
            empty
                .status_templates_line
                .contains("enroll before setting recovery")
                && !empty
                    .status_templates_line
                    .contains("irlume recovery setup"),
            "{empty:?}"
        );
        assert!(
            empty
                .doctor_human_line
                .contains("enroll before setting recovery")
                && !empty.doctor_human_line.contains("irlume recovery setup"),
            "{empty:?}"
        );
        assert_eq!(empty.doctor_templates_check.0, State::Info);
        assert_eq!(empty.doctor_recovery_check.0, State::Info);

        // Existing plaintext enrollment with TPM: preserves valid plaintext migration path.
        assert_eq!(
            recovery_setup_available(true, false, false, Some(1)),
            Some(true)
        );
        let plaintext = assess_template_recovery("alice", false, false, false, true, Some(1));
        assert!(
            plaintext
                .status_templates_line
                .contains("plaintext \u{26a0} (run `irlume recovery setup`)"),
            "{plaintext:?}"
        );
        assert!(
            plaintext
                .doctor_human_line
                .contains("irlume recovery setup"),
            "{plaintext:?}"
        );
        assert_eq!(plaintext.doctor_templates_check.0, State::Warn);
        assert!(
            plaintext
                .doctor_templates_check
                .1
                .contains("plaintext templates at rest"),
            "{plaintext:?}"
        );
        assert_eq!(plaintext.doctor_recovery_check.0, State::Warn);

        // Plaintext with TPM absent: no setup recommendation.
        assert_eq!(
            recovery_setup_available(false, false, false, Some(1)),
            Some(false)
        );
        let no_tpm = assess_template_recovery("alice", false, false, false, false, Some(1));
        assert!(
            !no_tpm
                .status_templates_line
                .contains("irlume recovery setup")
                && no_tpm.status_templates_line.contains("no TPM"),
            "{no_tpm:?}"
        );

        // Plaintext metadata when profile listing failed: unknown eligibility, no setup advice.
        assert_eq!(recovery_setup_available(true, false, false, None), None);
        let unknown_list = assess_template_recovery("alice", false, false, false, true, None);
        assert_eq!(unknown_list.doctor_templates_check.0, State::Unknown);
        assert_eq!(unknown_list.doctor_recovery_check.0, State::Unknown);
        assert!(
            !unknown_list
                .status_templates_line
                .contains("irlume recovery setup")
                && !unknown_list
                    .doctor_human_line
                    .contains("irlume recovery setup"),
            "{unknown_list:?}"
        );

        // Encrypted with key present + healthy listing.
        assert_eq!(
            recovery_setup_available(true, true, true, Some(1)),
            Some(true)
        );
        let enc_ok = assess_template_recovery("alice", true, false, true, true, Some(1));
        assert_eq!(enc_ok.doctor_templates_check.0, State::Pass);
        assert!(
            !enc_ok
                .doctor_templates_check
                .1
                .contains("template key observation complete")
                && enc_ok
                    .doctor_templates_check
                    .1
                    .contains("encrypted templates at rest"),
            "{enc_ok:?}"
        );
        assert_eq!(enc_ok.doctor_recovery_check.0, State::Warn);

        // Encrypted with key present + failed listing: warns usability unverified.
        let enc_unverified = assess_template_recovery("alice", true, true, true, true, None);
        assert_eq!(enc_unverified.doctor_templates_check.0, State::Unknown);
        assert!(
            enc_unverified
                .doctor_human_line
                .contains("could not verify usability")
                && enc_unverified
                    .doctor_human_line
                    .contains("sudo irlume diag"),
            "{enc_unverified:?}"
        );

        // Encrypted with key missing: setup unavailable; restore if backup set, else re-enroll.
        assert_eq!(
            recovery_setup_available(true, true, false, Some(1)),
            Some(false)
        );
        let missing_with_backup =
            assess_template_recovery("alice", true, true, false, true, Some(1));
        assert_eq!(missing_with_backup.doctor_templates_check.0, State::Fail);
        assert!(missing_with_backup
            .doctor_templates_check
            .1
            .contains("irlume recovery restore"));
        let missing_no_backup =
            assess_template_recovery("alice", true, false, false, true, Some(1));
        assert_eq!(missing_no_backup.doctor_templates_check.0, State::Fail);
        assert!(missing_no_backup
            .doctor_templates_check
            .1
            .contains("Re-enroll"));
    }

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

    #[test]
    fn recovery_status_does_not_report_empty_store_as_plaintext() {
        let empty =
            super::format_status_lines("alice", false, false, false, true, Some(0)).join("\n");
        assert!(
            !empty.contains("plaintext"),
            "empty store must not claim plaintext at rest: {empty}"
        );
        assert!(
            empty.contains("no enrollment stored yet"),
            "empty store must report no enrollment yet: {empty}"
        );

        let plaintext =
            super::format_status_lines("alice", false, false, false, true, Some(1)).join("\n");
        assert!(
            plaintext.contains("plaintext"),
            "enrolled plaintext store must warn: {plaintext}"
        );
    }

    #[test]
    fn recovery_status_formats_daemon_error_without_debug_printing_response() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = super::status_with(
            "bob",
            |_| {
                Ok(irlume_common::Response::Error(
                    "not authorized to inspect bob".into(),
                ))
            },
            &mut out,
            &mut err,
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert!(out.is_empty());
        let err = String::from_utf8(err).unwrap();
        assert_eq!(
            err.trim(),
            "[recovery] status failed: not authorized to inspect bob"
        );
        assert!(!err.contains("unexpected response"), "{err}");
    }
}
