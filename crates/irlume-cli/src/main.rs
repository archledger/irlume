// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume`: operator CLI. A thin, unprivileged client of `irlumed` (same socket
//! protocol as the PAM module). Enrollment requests are authorized by the daemon
//! via SO_PEERCRED, not by this binary.
//!
//! Run `irlume help` for the user-facing subcommands, or `irlume tui` for the
//! guided setup. Developer/benchmark tools are gated behind `IRLUME_DEV=1`.
//! A selection of the main subcommands:
//!   irlume tui                                   guided setup + live dashboard
//!   irlume enroll [--user U] [--name NAME] [--scans N]  register a face profile
//!   irlume identify                              1:N "who is this?"
//!   irlume doctor                                check cameras/IR/TPM/models
//!   irlume keyring <arm|status|forget>           TPM-sealed keyring/wallet unlock
//!   irlume recovery <status|setup|restore|forget> template-key recovery passphrase
//!   irlume fingerprint <status|add|verify|reset|enable|disable> fprintd companion (face OR fingerprint)
//!   irlume login <status|enable|disable|reconcile> wire face auth into PAM (+--with-polkit for apps)
//!   irlume logs [-f] [debug on|off]              face-auth journal view + tracing switch

mod backend_control;
mod backend_systemd;
mod bitwarden;
mod camera_diagnostics;
mod commands;
mod config_cmd;
mod consent;
mod daemon_client;
mod dev_tools;
mod doctor;
mod doctor_report;
mod endorsement_check;
mod enroll_cmd;
mod fingerprint;
mod gkr_session;
mod keyring_cmd;
mod logintx;
mod logs;
mod machine;
mod measurement_records;
#[cfg(test)]
mod measurement_report_tests;
mod models;
mod nixos;
mod os_release;
mod pad;
mod pamwire;
mod preferences;
mod profile_ir;
mod recovery;
mod retry;
mod seal_storage;
mod secrets;
mod sensor_policy;
mod split;
mod strays;
mod suncal;
mod support_report;
mod tpm_presence;
mod trace;
mod trace_summary;
mod tui;
mod uninstall;
mod upgrade_notice;
mod where_to_report;

pub(crate) use daemon_client::*;
pub(crate) use dev_tools::*;
pub(crate) use doctor::*;
pub(crate) use enroll_cmd::*;
pub(crate) use irlume_auth::{center_edge_ratio, mean_in_bbox};
pub(crate) use keyring_cmd::*;

pub(crate) fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    // BOTH standard spellings. `--name=value` used to be invisible here, and the
    // silence was the danger: `profiles delete --user=alice` parsed as no --user
    // at all, so the fallback named the INVOKING user and the command deleted
    // their enrollment instead of alice's. Every guard that asks "was --user
    // given" reads `flag_present`, which knows the same two spellings.
    for (i, a) in args.iter().enumerate() {
        if a == name {
            return args.get(i + 1).map(String::as_str);
        }
        // `--username=x` must NOT satisfy `--user`: the '=' has to come directly
        // after the flag name.
        if let Some(rest) = a.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
            return Some(rest);
        }
    }
    None
}

/// Was `name` given at all, in either spelling (`--name v` or `--name=v`)?
///
/// Separate from [`flag`] because a dangling flag has no value but is still
/// PRESENT, and that difference is what the `--user` guards act on.
pub(crate) fn flag_present(args: &[String], name: &str) -> bool {
    args.iter()
        .any(|a| a == name || a.strip_prefix(name).is_some_and(|r| r.starts_with('=')))
}

/// Developer / benchmark / research subcommands: hidden from `help` and gated
/// behind `IRLUME_DEV=1`. Most of them open the camera directly (bypassing the
/// daemon, so they EBUSY-conflict on a running install) and some, like
/// `calcapture`, write RAW face embeddings to a plaintext file;
/// `backendcapture` reads systemd and opens no camera. Not for end users.
const DEV_CMDS: &[&str] = &[
    "capture",
    "eval",
    "irbench",
    "genuine",
    "calcapture",
    "normprobe",
    "liveness",
    "selftest",
    "padcapture",
    "padreport",
    "verify",
    "enrolldev",
    "suncal",
    "backendcapture",
];

/// Select the machine handler once, for both dispatch and startup diagnostics.
/// Handlers retain responsibility for validating their complete argument list.
fn machine_handler(args: &[String]) -> Option<fn(&[String]) -> std::process::ExitCode> {
    let handler: fn(&[String]) -> std::process::ExitCode = match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        // Preserve the existing presence-based routing: a contract flag before
        // a subcommand must still reach that command's structured refusal.
        (Some("profiles"), _)
            if args.iter().any(|a| a == "list") && args.iter().any(|a| a == "--json") =>
        {
            machine::profiles_list
        }
        (Some("login"), _)
            if args.iter().any(|a| a == "status") && args.iter().any(|a| a == "--json") =>
        {
            machine::login_status
        }
        // These commands always answer in machine form, even when their
        // invocation is missing --json or --events and must be refused.
        (Some("login"), _) if args.iter().any(|a| a == "plan") => machine::login_plan,
        (Some("login"), _) if args.iter().any(|a| a == "apply") => machine::login_apply,
        (Some("login"), _) if args.iter().any(|a| a == "verify") => machine::login_verify,
        (Some("login"), _) if args.iter().any(|a| a == "rollback") => machine::login_rollback,
        // Human auth subcommands precede the presence-based auth-test route.
        (Some("auth"), Some("backend" | "consent" | "sensor")) => return None,
        (Some("auth"), _) if args.iter().any(|a| a == "test") => machine::auth_test,
        // The capability survives removal of the third-party model lane.
        (Some("models"), _)
            if args.iter().any(|a| a == "list") && args.iter().any(|a| a == "--json") =>
        {
            machine::models_list
        }
        (Some("doctor"), _) if args.iter().any(|a| a == "--json") => machine::doctor,
        (Some("support-report"), _) if args.iter().any(|a| a == "--json") => {
            machine::support_report
        }
        (Some("camera"), _)
            if args.iter().any(|a| a == "diagnostics") && args.iter().any(|a| a == "--json") =>
        {
            machine::camera_diagnostics
        }
        (Some("camera"), _)
            if args.iter().any(|a| a == "census") && args.iter().any(|a| a == "--json") =>
        {
            machine::camera_census
        }
        // Human write subcommands (`set`/`reset`) never use Contract 1 `--json`;
        // presence-based routing for `list`/`get` ensures `--contract N` before
        // the subcommand still reaches the structured refusal.
        (Some("config"), Some("set" | "reset")) => return None,
        (Some("config"), Some("get")) if args.iter().any(|a| a == "--json") => machine::config_get,
        (Some("config"), Some("list")) if args.iter().any(|a| a == "--json") => {
            machine::config_list
        }
        (Some("config"), _)
            if args.iter().any(|a| a == "list") && args.iter().any(|a| a == "--json") =>
        {
            machine::config_list
        }
        (Some("config"), _)
            if args.iter().any(|a| a == "get") && args.iter().any(|a| a == "--json") =>
        {
            machine::config_get
        }
        (Some("status"), _) if args.iter().any(|a| a == "--json") => machine::status,
        (Some("version"), _) if args.iter().any(|a| a == "--json") => machine::version,
        _ => return None,
    };
    Some(handler)
}

fn main() -> std::process::ExitCode {
    // First, before any thread can load a runtime (ADR-0044 §1).
    irlume_common::process::deny_third_party_telemetry();
    // Rust ignores SIGPIPE by default, turning a closed stdout (`irlume … | head`,
    // `| less` then quit, `| grep -q`) into a "failed printing to stdout: Broken
    // pipe" panic + exit 101. Restore the Unix default so we exit quietly like any
    // other CLI when a downstream reader goes away.
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--internal-token-delivery-lock-v1") {
        return if args.len() == 1 {
            pamwire::token_lock_helper()
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    let machine_handler = machine_handler(&args);
    // Human commands keep the typo note, not a refusal. Machine handlers own
    // their structured errors and keep stderr empty; they also avoid this NSS
    // lookup before contract negotiation. This is not an authorization check.
    if machine_handler.is_none() {
        if let Some(named) = flag(&args, "--user").filter(|s| !s.is_empty()) {
            if !irlume_common::platform::user_exists(named) {
                eprintln!(
                    "irlume: note: no user '{named}' on this system, so its per-user state reads as empty"
                );
            }
        }
    }
    // Gate the developer tools unless IRLUME_DEV is set. Exception:
    // `selftest liveness` goes THROUGH the daemon (no direct camera open), so
    // it's a normal diagnostic the TUI's [l] uses, not a dev tool.
    let daemon_selftest = args.first().map(String::as_str) == Some("selftest")
        && args.get(1).map(String::as_str) == Some("liveness");
    if let Some(cmd) = args.first().map(String::as_str) {
        if DEV_CMDS.contains(&cmd) && !daemon_selftest && std::env::var_os("IRLUME_DEV").is_none() {
            eprintln!(
                "[irlume] '{cmd}' is a developer/benchmark tool (most of them open the camera \
                       directly; backendcapture reads systemd and opens no camera; not for \
                       normal use). Set IRLUME_DEV=1 to enable it."
            );
            return std::process::ExitCode::from(2);
        }
    }
    // `--help` ANYWHERE means help, not "run the command and also I asked for
    // help". Matching it only in position 0 meant `irlume detect --help` printed
    // readiness, `irlume enroll --help` fired a capture, `irlume keyring arm
    // --help` prompted for the login password, and `irlume uninstall --help`
    // opened the uninstall confirmation. Asking a program what it does should
    // never be the thing that does it.
    if args.iter().any(|a| a == "--help" || a == "-h") {
        if args.first().map(String::as_str) == Some("split") {
            return split::help();
        }
        if args.first().map(String::as_str) == Some("config") {
            return config_cmd::help();
        }
        if args.first().map(String::as_str) == Some("retry") {
            return retry::help();
        }
        return commands::help();
    }
    if let Some(handler) = machine_handler {
        return handler(&args);
    }
    match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        (Some("selftest"), Some("align")) => selftest_align(&args),
        (Some("selftest"), Some("liveness")) => selftest_liveness(),
        (Some("capture"), _) => capture(&args),
        (Some("eval"), _) => eval(&args),
        (Some("irbench"), _) => irbench(&args),
        (Some("genuine"), _) => genuine(&args),
        (Some("calcapture"), _) => calcapture(&args),
        (Some("padcapture"), _) => pad::padcapture(&args),
        (Some("padreport"), _) => pad::padreport(&args),
        (Some("suncal"), _) => suncal::run(&args),
        (Some("backendcapture"), _) => backend_capture(&args),
        (Some("liveness"), _) => liveness_probe(&args),
        (Some("enroll"), _) => enroll(&args),
        (Some("profiles"), _) => profiles(profiles_sub(&args), &args),
        (Some("verify"), _) => verify(&args),
        (Some("enrolldev"), _) => enrolldev(&args),
        (Some("keyring"), _) => keyring(keyring_sub(&args), &args),
        (Some("recovery"), _) => recovery::run(recovery_sub(&args), &args),
        (Some("retry"), _) => retry::run(recovery_sub(&args), &args),
        (Some("bitwarden"), sub) => bitwarden::run(sub, &args),
        (Some("fingerprint"), _) => fingerprint::run(fingerprint_sub(&args), &args),
        (Some("auth"), Some("backend")) => backend_control::run_backend(&args[2..]),
        (Some("auth"), Some("consent")) => consent::run(&args[2..]),
        (Some("auth"), Some("sensor")) => sensor_policy::run(&args[2..]),
        (Some("config"), _) => config_cmd::run(&args[1..]),
        (Some("login"), sub) => pamwire::run(sub, &args),
        (Some("logs"), sub) => logs::run(sub, &args),
        // Removed with the third-party/BYOM lane (ADR-0015): one clear line
        // for scripts and muscle memory, not silence.
        (Some("models"), _) => models::removed_notice(),
        (Some("biopolicy"), sub) => commands::biopolicy(sub, &args),
        (Some("ir-setup"), _) => ir_setup(&args),
        (Some("camera-tune"), _) => camera_tune(&args),
        (Some("camera-mode"), _) => camera_mode(&args),
        (Some("split"), _) => split::run(&args),
        (Some("set-cameras"), _) => set_cameras(&args),
        (Some("update"), _) => commands::update(&args),
        (Some("uninstall"), _) => uninstall::run(&args),
        (Some("camera"), Some("census")) => camera_census(&args),
        (Some("camera"), Some("diagnostics")) => camera_diagnostics::run_human(&args),
        (Some("camera"), _) => {
            eprintln!("usage: irlume camera <census|diagnostics> [options]");
            std::process::ExitCode::from(2)
        }
        (Some("version"), _) | (Some("--version"), _) | (Some("-V"), _) => {
            println!("irlume {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        (Some("doctor"), _) => doctor(&args),
        (Some("support-report"), _) => support_report::run(&args),
        (Some("trace"), _) => trace::run(&args),
        (Some("normprobe"), _) => normprobe(&args),
        (Some("status"), _) => commands::status(&args),
        (Some("detect"), _) => commands::detect(&args),
        (Some("identify"), _) => commands::identify(&args),
        (Some("diag"), _) => commands::diag(&args),
        (Some("deps"), _) => commands::deps(&args),
        (Some("reseal"), _) => commands::reseal(&args),
        (Some("selinux"), sub) => commands::selinux(sub, &args),
        (Some("setup"), _) => commands::setup(&args),
        (Some("help" | "--help" | "-h"), _) => commands::help(),
        (Some("tui"), _) => match tui::run(&args) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            // Usage errors print their own text (with the page list) and
            // use the CLI-wide exit code 2, not the generic TUI failure.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                std::process::ExitCode::from(2)
            }
            Err(e) => {
                eprintln!("tui: {e}");
                std::process::ExitCode::FAILURE
            }
        },
        (Some(cmd), _) => {
            eprintln!("irlume: unknown command '{cmd}'; run `irlume help`");
            std::process::ExitCode::from(2)
        }
        (None, _) => commands::help(),
    }
}

/// Serializes unit tests that mutate process-global environment variables
/// (PATH, USER, IRLUME_CONFIG_DIR, IRLUME_STATE_DIR, ...): the same pattern as
/// `tui::tests::ENV_LOCK` (which guards IRLUME_SOCKET), shared here so the
/// env-mutating tests in main.rs, commands.rs, and models.rs never race.
#[cfg(test)]
pub(crate) mod testenv {
    pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Removes a test's scratch directory when the test ends, whether it
    /// passed or failed.
    pub(crate) struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A new, empty scratch directory for one test, and the guard that
    /// removes it. Bind the guard to a named variable so that it lives to the
    /// end of the test. The name is random, not built from the process ID: a
    /// later run in another PID namespace can get the same process ID and
    /// would meet a directory an earlier run left. Creation is strict, so
    /// such a directory fails the test instead of being adopted.
    pub(crate) fn scratch(label: &str) -> (std::path::PathBuf, Scratch) {
        let path = std::env::temp_dir().join(format!(
            "irlume-pamedit-{label}-{:08x}",
            rand::random::<u32>()
        ));
        std::fs::create_dir(&path).unwrap();
        (path.clone(), Scratch(path))
    }

    /// A file holding `body` at exactly `mode`. The mode is part of each
    /// test's precondition: a file system that does not keep a bit fails
    /// here, not later as a backup that matches by accident.
    pub(crate) fn file_at(path: &std::path::Path, body: &str, mode: u32) {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(path).unwrap().mode() & 0o7777,
            mode,
            "precondition: {} did not take mode {mode:o}",
            path.display()
        );
    }

    /// Every name in `dir`, sorted, so a test sees a scratch file or a stray
    /// copy left beside the ones it expects.
    pub(crate) fn names_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn scratch_dirs_are_distinct_and_removed_when_their_test_fails() {
        let (first, guard) = scratch("unwind");
        let (second, _second) = scratch("unwind");
        assert_ne!(first, second);
        std::fs::write(first.join("sudo.pre-irlume"), b"x").unwrap();
        let unwound = std::panic::catch_unwind(move || {
            let _guard = guard;
            panic!("fixture failure");
        });
        assert!(unwound.is_err());
        assert!(!first.exists());
        assert!(second.is_dir());
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
