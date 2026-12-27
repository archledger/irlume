// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Machine-owner control of the existing privileged PAM intent policy.
//! This command changes no PAM wiring and starts no authentication attempt.

use irlume_common::config;
use std::process::ExitCode;

pub(crate) const OVERRIDE: &str = "IRLUME_PRIVILEGED_FACE_CONSENT";
pub(crate) const SCOPE: &str =
    "Applies machine-wide to configured privileged prompts, including sudo and polkit.";
pub(crate) const WARNING: &str = "A prompt raised by an app, script or another person can authenticate while you are in view. Face matching, anti-spoofing and password fallback stay in place.";

pub(crate) fn state_label(required: Option<bool>) -> &'static str {
    match required {
        Some(true) => "confirmation required (default)",
        Some(false) => "hands-free (owner opt-in)",
        None => "unknown: cannot read settings",
    }
}

pub(crate) fn overridden() -> bool {
    std::env::var_os(OVERRIDE).is_some()
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let required = match args {
        [] => None,
        [status] if status == "status" => None,
        [mode] if mode == "required" => Some(true),
        [mode] if mode == "hands-free" => {
            eprintln!("[consent] {SCOPE}\n{WARNING}\nTo accept: sudo irlume auth consent hands-free --yes");
            return ExitCode::from(2);
        }
        [mode, yes] if mode == "hands-free" && yes == "--yes" => Some(false),
        _ => {
            eprintln!("[consent] usage: irlume auth consent <status|required|hands-free --yes>");
            return ExitCode::from(2);
        }
    };
    let Some(required) = required else {
        let (state, source) = crate::preferences::observed();
        println!(
            "[consent] privileged face authentication: {} ({source})",
            state_label(state.privileged_face_consent)
        );
        if state.consent_overridden {
            println!(
                "Observed policy includes an environment override; the saved setting may differ."
            );
        }
        println!("{SCOPE}");
        if overridden() {
            println!("Local environment override: {OVERRIDE}; the daemon may have a different environment.");
        }
        println!("Login and lock-screen start behavior is configured separately.");
        return ExitCode::SUCCESS;
    };
    // Do not claim the new file value changed a policy hidden by an override.
    if overridden() {
        eprintln!("[consent] environment override {OVERRIDE} is set; remove it before changing the saved setting.");
        return ExitCode::FAILURE;
    }
    let settings_path = config::config_path("settings.conf");
    if let Err(reason) = crate::config_cmd::check_settings_writable(&settings_path) {
        eprintln!("[consent] {reason}");
        return ExitCode::FAILURE;
    }
    if !crate::is_root() {
        eprintln!(
            "[consent] needs root: run sudo irlume auth consent {}",
            if required {
                "required"
            } else {
                "hands-free --yes"
            }
        );
        return ExitCode::FAILURE;
    }
    let val = if required { "1" } else { "0" };
    if let Err(error) = write_consent_locked(required) {
        eprintln!("[consent] could not update settings.conf: {error}");
        return ExitCode::FAILURE;
    }
    println!(
        "[consent] saved privileged face authentication: {}",
        state_label(Some(required))
    );
    println!("{SCOPE} Takes effect on subsequent attempts unless overridden in the PAM or daemon environment.");
    if !required {
        println!("{WARNING}");
    }
    crate::config_cmd::warn_legacy_writer_daemon_override(
        "[consent]",
        irlume_common::settings::SettingKey::PrivilegedFaceConsent,
        val,
    );
    ExitCode::SUCCESS
}

fn write_consent_locked(required: bool) -> std::io::Result<()> {
    let _lock = config::lock_exclusive("settings.conf")?;
    // write_kv also refuses to rewrite a file it cannot read; this check
    // answers first, with the read error for this key.
    if let config::KvObservation::Unknown(error) =
        config::observe_kv("settings.conf", "privileged_face_consent")
    {
        return Err(error);
    }
    crate::config_cmd::check_strict_security_bool_locked(
        irlume_common::settings::SettingKey::PrivilegedFaceConsent,
    )?;
    config::write_kv(
        "settings.conf",
        "privileged_face_consent",
        if required { "1" } else { "0" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_consent_locked_refuses_malformed_or_duplicate_lines() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (dir, _scratch) = crate::testenv::scratch("consent-strict");
        let prev_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
        let prev_consent = std::env::var_os(OVERRIDE);
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var(OVERRIDE);

        let path = dir.join("settings.conf");
        for bad in [
            "privileged_face_consent: 0\n",
            "privileged_face_consent=0\nprivileged_face_consent=1\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            let err = write_consent_locked(false)
                .expect_err("malformed or duplicate privileged_face_consent must be refused");
            assert!(err.to_string().contains("privileged_face_consent"), "{err}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }

        std::fs::write(&path, "privileged_face_consent=1\n").unwrap();
        write_consent_locked(false).expect("valid privileged_face_consent updates");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "privileged_face_consent=0\n"
        );

        for (var, prev) in [("IRLUME_CONFIG_DIR", prev_cfg), (OVERRIDE, prev_consent)] {
            match prev {
                Some(v) => std::env::set_var(var, v),
                None => std::env::remove_var(var),
            }
        }
    }
}
