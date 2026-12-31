// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Public, versioned machine output for desktop integrations.
//!
//! Keep this module deliberately narrower than the daemon's private wire
//! protocol. A capability is advertised only after its public command, output
//! shape, and compatibility rules are covered here and in `docs/reference/MACHINE-API.md`.

use irlume_common::{OperationErrorCode, ProfileSummary, Request, Response};
use serde::Serialize;
use serde_json::{json, Value};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Lowest contract this build can speak.
pub const CONTRACT_MIN: u32 = 1;
/// Highest contract this build can speak. Bumping this is a deliberate act: it
/// means a second set of semantics now exists and both must be served.
pub const CONTRACT_MAX: u32 = 1;

/// What a caller gets when it does not say which contract it implements.
///
/// This is pinned to the FIRST contract and must never track `CONTRACT_MAX`.
/// A consumer written against contract 1 that omits the flag has to keep
/// receiving contract 1 on an engine that has since learned contract 2, or the
/// engine would silently change the meaning of a response under a program that
/// never asked for it. "Newest" is the one thing a default must not mean here.
pub const CONTRACT_DEFAULT: u32 = 1;

const CAPABILITIES: &[&str] = &[
    "version-json",
    "profiles-list-json",
    "status-json",
    "doctor-json",
    "login-status-json",
    "auth-test-events",
    "auth-test-guidance",
    "auth-test-detailed-guidance",
    "login-plan-json",
    "login-transactions",
    "models-list-json",
    "camera-diagnostics",
    "camera-census",
    "support-report-json",
    "config-list-json",
    "config-get-json",
];

/// The contract the caller asked for, or the failure to report.
///
/// Parsed before anything else happens, so an unsupported request is refused
/// before the daemon is contacted and before any command with side effects can
/// begin. There are no mutating machine commands yet; this exists so that when
/// one arrives it cannot be reached without an agreed contract.
enum Contract {
    Agreed(u32),
    Malformed,
    Unsupported,
}

/// Machine API flags that consume the next argv token as their value.
///
/// Skipping these flag/value pairs during contract negotiation prevents a
/// malformed flag sequence like `--rgb-format --contract 1 mjpg` from splicing
/// out `--contract 1` and feeding `mjpg` to `--rgb-format`.
pub(crate) fn takes_separate_value(flag: &str) -> bool {
    matches!(
        flag,
        "--user"
            | "--section"
            | "--since"
            | "--rgb-format"
            | "--action"
            | "--plan-id"
            | "--transaction-id"
    )
}

/// Read `--contract N` out of an argument list.
///
/// Deliberately tolerant of absence and intolerant of everything else: a
/// repeated flag, a missing value, a `--contract=...` spelling, a non-numeric
/// value and an out-of-range version are all refusals rather than guesses.
fn negotiate(args: &[String]) -> Contract {
    let mut requested: Option<u32> = None;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if takes_separate_value(token) {
            index += 2;
            continue;
        }
        if token == "--contract" {
            if requested.is_some() {
                return Contract::Malformed;
            }
            let Some(raw) = args.get(index + 1) else {
                return Contract::Malformed;
            };
            let Ok(version) = raw.parse::<u32>() else {
                return Contract::Malformed;
            };
            requested = Some(version);
            index += 2;
            continue;
        }
        if token.starts_with("--contract=") {
            return Contract::Malformed;
        }
        index += 1;
    }
    match requested {
        None => Contract::Agreed(CONTRACT_DEFAULT),
        Some(v) if (CONTRACT_MIN..=CONTRACT_MAX).contains(&v) => Contract::Agreed(v),
        Some(_) => Contract::Unsupported,
    }
}

/// Strip `--contract N` so each command's own validator sees only its flags.
fn without_contract(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        if takes_separate_value(&args[index]) {
            out.push(args[index].clone());
            if let Some(val) = args.get(index + 1) {
                out.push(val.clone());
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if args[index] == "--contract" {
            index += 2;
            continue;
        }
        out.push(args[index].clone());
        index += 1;
    }
    out
}

#[derive(Serialize)]
struct Document {
    contract_version: u32,
    engine_version: &'static str,
    command: &'static str,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<MachineError>,
}

#[derive(Serialize)]
struct MachineError {
    code: &'static str,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'static str>,
}

fn success(command: &'static str, data: Value, contract: u32) -> Document {
    Document {
        // Echo the contract actually in force, so a consumer can assert the
        // engine agreed to the one it implements rather than inferring it.
        contract_version: contract,
        engine_version: env!("CARGO_PKG_VERSION"),
        command,
        ok: true,
        data: Some(data),
        error: None,
    }
}

const CAMERA_NOT_AUTHORIZED_MESSAGE: &str =
    "Not authorized. Run as the account owner in an active local session, or as root.";
const SESSION_UNAVAILABLE_MESSAGE: &str =
    "Could not acquire a session lock. Ensure XDG_RUNTIME_DIR points to a private directory owned by this user, or run as root.";

fn failure(command: &'static str, code: &'static str, retryable: bool, contract: u32) -> Document {
    failure_with_message(command, code, retryable, error_message(code), contract)
}

fn failure_with_message(
    command: &'static str,
    code: &'static str,
    retryable: bool,
    message: Option<&'static str>,
    contract: u32,
) -> Document {
    Document {
        contract_version: contract,
        engine_version: env!("CARGO_PKG_VERSION"),
        command,
        ok: false,
        data: None,
        error: Some(MachineError {
            code,
            retryable,
            message,
        }),
    }
}

fn camera_error_message(code: &str) -> Option<&'static str> {
    if code == "not-authorized" {
        Some(CAMERA_NOT_AUTHORIZED_MESSAGE)
    } else {
        error_message(code)
    }
}

fn camera_diagnostics_error_message(code: &str) -> Option<&'static str> {
    match code {
        "not-authorized" => Some(CAMERA_NOT_AUTHORIZED_MESSAGE),
        "deadline-expired" => Some(
            "Camera diagnostics timed out before completing. Run irlume doctor to inspect camera and daemon health.",
        ),
        "daemon-unavailable" => Some(
            "irlumed is not reachable on its socket; check daemon status with: systemctl status irlumed.",
        ),
        "protocol-error" => Some(
            "The daemon sent an unreadable or unexpected camera diagnostics response; check daemon version and run irlume doctor.",
        ),
        _ => error_message(code),
    }
}

fn classify_daemon_io_code(error: &std::io::Error) -> (&'static str, bool) {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        ("not-authorized", false)
    } else if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        ("deadline-expired", true)
    } else if matches!(
        error.kind(),
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
    ) {
        ("protocol-error", false)
    } else if irlume_common::client::proves_daemon_absent(error) {
        ("daemon-unavailable", true)
    } else {
        ("operation-failed", false)
    }
}

fn classify_camera_diagnostics_failure(
    failure: &crate::DaemonRequestFailure,
) -> (&'static str, bool, &'static str) {
    let (code, retryable) = match failure {
        crate::DaemonRequestFailure::Io(error) => classify_daemon_io_code(error),
        crate::DaemonRequestFailure::Client(_) => ("operation-failed", false),
    };
    let message = match code {
        "not-authorized" => "Not authorized to connect to the irlume daemon socket. Check socket permissions or run as an authorized user.",
        "deadline-expired" => "Camera diagnostics timed out waiting for irlumed. Check daemon status or retry once the daemon is idle.",
        "protocol-error" => "The daemon sent an unreadable or unexpected camera diagnostics response; check daemon version and run irlume doctor.",
        "daemon-unavailable" => "irlumed is not reachable on its socket; check daemon status with: systemctl status irlumed.",
        _ => "Camera diagnostics failed to complete a daemon exchange. Check daemon status with: systemctl status irlumed.",
    };
    (code, retryable, message)
}

fn classify_auth_test_failure(
    error: &std::io::Error,
) -> (&'static str, bool, Option<&'static str>) {
    let (code, retryable) = classify_daemon_io_code(error);
    let message = if code == "not-authorized" {
        Some("Not authorized to connect to the irlume daemon socket. Check socket permissions or run as an authorized user.")
    } else {
        error_message(code)
    };
    (code, retryable, message)
}

/// Map a daemon outcome to a published error code. The mapping is total: an
/// `Unknown` code from a newer daemon degrades to the generic failure rather
/// than inventing a meaning for it.
fn error_code(code: OperationErrorCode) -> &'static str {
    match code {
        OperationErrorCode::CameraBusy => "camera-busy",
        OperationErrorCode::NotAuthorized => "not-authorized",
        OperationErrorCode::DeadlineExpired => "deadline-expired",
        OperationErrorCode::StartupTimedOut => "startup-timed-out",
        // A setup failure for this contract: the daemon's own terminal code
        // matters only to a wait loop (ADR-0029 amendment 2026-12-19).
        OperationErrorCode::OperationFailed
        | OperationErrorCode::EnrollmentWaitExhausted
        | OperationErrorCode::Unknown => "operation-failed",
    }
}

/// The one action line every published failure code carries, so a machine
/// consumer never has to interpret prose to tell a user what to do next. An
/// unknown code deliberately carries none: inventing guidance for a code this
/// build does not know would be a guess, and `Unknown` maps to
/// operation-failed, which has its own line.
fn error_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "camera-busy" => CAMERA_BUSY_MESSAGE,
        "startup-timed-out" => "Camera did not deliver a first frame before startup timed out. Use your password or run irlume doctor.",
        "not-authorized" => "Not authorized. Run as the account owner or as root.",
        "operation-failed" => "Operation failed. Run irlume doctor for a health check.",
        "deadline-expired" => "Authentication window expired. Use your password; do not retry face.",
        "usage-error" => "Usage error. Run the command with --help.",
        "protocol-error" => "The daemon sent an unexpected response; it may be older than this CLI. Run irlume doctor.",
        "daemon-unavailable" => "irlumed is not running; start it with: sudo systemctl enable --now irlumed.",
        "keyring-token-armed" => "A login keyring is keyed to an irlume token that this change would stop delivering. Token disarm is unavailable; retain its envelope and working delivery path.",
        "unsupported-platform" => crate::nixos::LOGIN_UNSUPPORTED_MESSAGE,
        _ => return None,
    })
}

/// One line of an NDJSON event stream.
///
/// The envelope deliberately repeats `contract_version`, `engine_version` and
/// `command` on every line rather than sending a header once. A consumer that
/// reconnects, tails, or drops a line still knows what it is reading, and a
/// line is meaningful on its own in a log.
#[derive(Serialize)]
struct Event {
    contract_version: u32,
    engine_version: &'static str,
    command: &'static str,
    /// Stable for the whole stream: ties every line to one invocation.
    operation_id: String,
    /// Which exclusive session produced this stream. Distinct from
    /// `operation_id` so a future resumable operation can keep the session
    /// while starting a new operation within it.
    session_id: String,
    /// From zero, incrementing by one, no gaps. A consumer detects a lost line
    /// by arithmetic rather than by guessing.
    sequence: u64,
    event: &'static str,
    /// True on exactly one line, always the last. This is the guarantee that
    /// lets a consumer stop reading without a timeout.
    terminal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<MachineError>,
}

/// Emits an NDJSON event stream, owning the sequence and the terminal rule.
///
/// The invariants a consumer is promised cannot be maintained by callers
/// remembering to maintain them, so they live here: the sequence is private and
/// only ever incremented, and finishing consumes the stream so a second
/// terminal line is not expressible.
struct EventStream {
    command: &'static str,
    contract: u32,
    operation_id: String,
    session_id: String,
    sequence: u64,
}

impl EventStream {
    fn new(command: &'static str, contract: u32, session_id: String) -> Self {
        Self {
            command,
            contract,
            operation_id: random_id(),
            session_id,
            sequence: 0,
        }
    }

    fn line(
        &mut self,
        event: &'static str,
        terminal: bool,
        data: Option<Value>,
        error: Option<MachineError>,
    ) {
        let line = Event {
            contract_version: self.contract,
            engine_version: env!("CARGO_PKG_VERSION"),
            command: self.command,
            operation_id: self.operation_id.clone(),
            session_id: self.session_id.clone(),
            sequence: self.sequence,
            event,
            terminal,
            data,
            error,
        };
        self.sequence += 1;
        match serde_json::to_string(&line) {
            // Flush per line: a consumer reads this incrementally, and a block
            // buffer would deliver "started" and "result" together, defeating
            // the point of streaming.
            Ok(text) => {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{text}");
                let _ = out.flush();
            }
            Err(error) => eprintln!("irlume machine event serialization failed: {error}"),
        }
    }

    /// A non-terminal progress line.
    fn progress(&mut self, event: &'static str, data: Value) {
        self.line(event, false, Some(data), None);
    }

    /// The single terminal line. Consumes the stream, so no line can follow it.
    fn finish(mut self, event: &'static str, data: Value, exit: ExitCode) -> ExitCode {
        self.line(event, true, Some(data), None);
        exit
    }

    /// The single terminal line, as a failure.
    fn fail(self, code: &'static str, retryable: bool) -> ExitCode {
        self.fail_with_message(code, retryable, error_message(code))
    }

    fn fail_with_message(
        mut self,
        code: &'static str,
        retryable: bool,
        message: Option<&'static str>,
    ) -> ExitCode {
        self.line(
            "error",
            true,
            None,
            Some(MachineError {
                code,
                retryable,
                message,
            }),
        );
        ExitCode::FAILURE
    }
}

/// A 128-bit random identifier, hex encoded.
///
/// Random rather than sequential: an identifier a consumer may log or display
/// should not encode how many operations this machine has run.
fn random_id() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn emit(document: &Document, exit: ExitCode) -> ExitCode {
    // Serialization only contains compile-time strings and serde_json values,
    // so failure would be a programming error. Keep stdout machine-only even
    // in that case and report the detail on stderr.
    match serde_json::to_string(document) {
        Ok(line) => {
            println!("{line}");
            exit
        }
        Err(error) => {
            eprintln!("irlume machine output serialization failed: {error}");
            ExitCode::FAILURE
        }
    }
}

pub fn version(args: &[String]) -> ExitCode {
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure("version", "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure("version", "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let stripped = without_contract(args);
    if !matches!(
        stripped.as_slice(),
        [cmd, flag]
            if matches!(cmd.as_str(), "version" | "--version" | "-V") && flag == "--json"
    ) {
        return emit(
            &failure("version", "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    emit(
        &success(
            "version",
            json!({
                "capabilities": CAPABILITIES,
                // The range this build can speak. A consumer should pick a
                // version inside it and pass `--contract`, rather than reading
                // `contract_version` off a response and hoping.
                "contract_versions": { "min": CONTRACT_MIN, "max": CONTRACT_MAX },
                "limits": {
                    // Read the engine's own constant rather than repeating the
                    // number. A consumer displays this as the enrollment limit,
                    // so a literal here would silently start lying the day the
                    // store's limit changes.
                    "max_profiles": irlume_core::storage::MAX_PROFILES
                }
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// `irlume status --json`: the readiness summary a desktop integration needs,
/// as values rather than prose.
///
/// Deliberately narrower than the human `status`. It omits camera device paths
/// and the account name: a consumer needs to know whether an IR camera is
/// usable, not which node it is, and it already knows which account it asked
/// about. The observations use the same sources as the human command, with a
/// shorter shared deadline. A field can remain unknown here when a longer
/// interactive query would complete.
pub fn status(args: &[String]) -> ExitCode {
    const COMMAND: &str = "status";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    if !valid_status_args(args) {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let user = crate::user_arg(args);

    // Reachability is reported, not fatal: a consumer wants to render "the
    // daemon is not answering" rather than receive an error with no detail, and
    // the fields that do not need the daemon are still worth having.
    let deadline = Instant::now() + Duration::from_secs(2);
    let reach = crate::commands::classify_reach(irlume_common::client::request_until(
        &Request::Ping,
        deadline,
    ));
    let daemon = match reach {
        crate::commands::DaemonReach::Running => "running",
        crate::commands::DaemonReach::Starting => "starting",
        crate::commands::DaemonReach::AccessDenied => "access-denied",
        crate::commands::DaemonReach::Down => "unreachable",
    };

    // Only a ready daemon receives follow-up observations. All requests share
    // the same deadline; a slow profile load cannot multiply the total budget.
    let observe = |request: &Request| {
        if reach == crate::commands::DaemonReach::Running {
            irlume_common::client::request_until(request, deadline).ok()
        } else {
            None
        }
    };
    // Observe Health once. Management status never needs to open cameras; a
    // configured-path fallback remains explicitly unobserved.
    let camera = match observe(&Request::Health) {
        Some(Response::Health {
            tier,
            rgb_dev,
            ir_dev,
            capture_blocked,
            ..
        }) => {
            let mut camera = json!({
                "known": true,
                "rgb": (rgb_dev.is_some() || tier == "secure") && rgb_dev.as_deref().is_some_and(|p| std::path::Path::new(p).exists()),
                "ir": tier == "secure" && ir_dev.as_deref().is_some_and(|p| std::path::Path::new(p).exists()),
            });
            if let Some(blocked) = capture_blocked {
                camera["capture_blocked"] = json!(blocked);
            }
            camera
        }
        _ => {
            let pair = irlume_camera::configured_pair_no_probe();
            json!({
                "known": false,
                "rgb": pair.as_ref().is_some_and(|(rgb, _)| std::path::Path::new(rgb).exists()),
                "ir": pair.as_ref().is_some_and(|(_, ir)| std::path::Path::new(ir).exists()),
            })
        }
    };
    let keyring = match observe(&Request::KeyringMetadata { user: user.clone() }) {
        Some(Response::KeyringInfo { armed, policy, .. }) => {
            json!({ "known": true, "armed": armed, "policy": policy })
        }
        // Upgrade compatibility: old daemons do not know KeyringMetadata.
        // Never fall back to the live PCR diagnostic merely to render status.
        Some(Response::Error(_)) => {
            match observe(&Request::HasSealedPassword { user: user.clone() }) {
                Some(Response::HasPassword(armed)) => {
                    json!({ "known": true, "armed": armed, "policy": null })
                }
                _ => json!({ "known": false }),
            }
        }
        _ => json!({ "known": false }),
    };
    let recovery_obs = observe(&Request::RecoveryStatus { user: user.clone() });
    let method = irlume_core::policy::method();
    let (enrollment, enrolled_profiles) = match observe(&Request::ListProfiles {
        user: user.clone(),
        structured_errors: true,
        handles: false,
        report_backend_generation: false,
    }) {
        Some(Response::Enrollment { profiles, .. }) => {
            let scans: usize = profiles.iter().map(|p| p.scans.len()).sum();
            let count = profiles.len();
            let mut obj = json!({ "known": true, "profiles": count, "scans": scans });
            if let Some(compatible) = compatible_scans_present(&profiles) {
                obj["has_compatible_scans"] = json!(compatible);
            }
            (obj, Some(count))
        }
        // Unknown is not zero. A consumer must be able to tell "this account has
        // no face enrolled" from "we could not find out".
        _ => (json!({ "known": false }), None),
    };
    let (templates, recovery) = match recovery_obs {
        Some(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            key_present,
            tpm_present,
        }) => {
            let setup_available = crate::recovery::recovery_setup_available(
                tpm_present,
                encrypted,
                key_present,
                enrolled_profiles,
            );
            let mut rec = json!({
                "known": true,
                "passphrase_set": recovery_set,
                "key_present": key_present,
                "tpm_present": tpm_present,
            });
            if let Some(available) = setup_available {
                rec["recovery_setup_available"] = json!(available);
            }
            (
                json!(if encrypted { "encrypted" } else { "plaintext" }),
                rec,
            )
        }
        _ => (json!("unknown"), json!({ "known": false })),
    };

    let fingerprint = irlume_fingerprint::available_until(deadline);

    emit(
        &success(
            COMMAND,
            json!({
                "daemon": daemon,
                "auth_method": format!("{method:?}").to_lowercase(),
                "face_disabled": method.face_disabled(),
                "enrollment": enrollment,
                "templates": templates,
                "keyring": keyring,
                "recovery": recovery,
                "camera": camera,
                // "Whether a fingerprint reader was found", as the schema puts
                // it: fprintd present AND a reader present, the same predicate
                // doctor's line and its `fingerprint-reader` check use. Naming
                // the device is a narrower question and disagreed with both.
                "fingerprint": fingerprint.unwrap_or(false),
                "fingerprint_known": fingerprint.is_some(),
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// Whether enrolled profiles carry at least one scan compatible with the
/// currently loaded recognizer (`status --json` `enrollment.has_compatible_scans`).
/// Returns `None` when no profiles exist or when a legacy daemon omits
/// per-recognizer scan counts (preserving unknown != zero).
fn compatible_scans_present(profiles: &[irlume_common::ProfileSummary]) -> Option<bool> {
    if profiles.is_empty() {
        return None;
    }
    let mut usable = 0usize;
    for profile in profiles {
        match (
            &profile.live_recognizer,
            profile.scans_by_recognizer.is_empty(),
        ) {
            (Some(live), false) => {
                usable += profile.scans_by_recognizer.get(live).copied().unwrap_or(0);
            }
            (Some(_), true) if profile.scans.is_empty() => {}
            _ => return None,
        }
    }
    Some(usable > 0)
}

fn valid_status_args(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("status") {
        return false;
    }
    let mut saw_json = false;
    let mut saw_user = false;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--user" if !saw_user => {
                saw_user = true;
                let Some(user) = args.get(index + 1) else {
                    return false;
                };
                if user.is_empty() || user.starts_with('-') {
                    return false;
                }
                index += 2;
            }
            _ => return false,
        }
    }
    saw_json
}

/// `irlume doctor --json`: every readiness check as an identified result.
///
/// The array is complete. A consumer may assume that a check it knows about and
/// does not find here was not run by this engine version, rather than that it
/// passed silently, which is why this shipped all at once instead of check by
/// check.
pub fn doctor(args: &[String]) -> ExitCode {
    const COMMAND: &str = "doctor";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = without_contract(args);
    if args != ["doctor", "--json"] {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
    // Same pass the human report makes, printing nothing.
    // The machine path is deliberately strict about argv, so it passes none:
    // `--user` is not part of contract 1.
    let _ = crate::doctor_run(&mut report, &[]);
    let checks = report.into_checks();
    emit(
        &success(COMMAND, json!({ "checks": checks }), contract),
        ExitCode::SUCCESS,
    )
}

/// `irlume camera census --json` (#575): machine-readable census of every
/// video-adjacent device on the machine, each row carrying the class, the
/// verdict, and the evidence the classification keyed on. Runs CLI-side like
/// `doctor --json` (it opens `/dev/video*` read-only and walks sysfs; no
/// daemon involved), so the privilege story is doctor's: run with the
/// machine's usual access and unreadable nodes report as their own class
/// with the errno as evidence.
pub fn camera_census(args: &[String]) -> ExitCode {
    const COMMAND: &str = "camera.census";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    if without_contract(args) != ["camera", "census", "--json"] {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let scan = irlume_camera::scan_nodes();
    let entries = irlume_camera::census::census_from(&scan);
    emit(
        &success(
            COMMAND,
            json!({
                "listing_error": scan.listing_error,
                "entries": entries,
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// `irlume config list [--section <all|camera|settings>] --json`:
/// non-secret, camera-free observation of registered `/etc/irlume/settings.conf`
/// keys in the contract-1 machine envelope. Queries `irlumed` first via
/// `Request::SettingsStatus` and falls back to local observation when the
/// daemon is unreachable or predates `SettingsStatus`.
pub fn config_list(args: &[String]) -> ExitCode {
    const COMMAND: &str = "config.list";
    let contract = match negotiate(args) {
        Contract::Agreed(version) => version,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let stripped = without_contract(args);
    let Ok(section) = crate::config_cmd::parse_list_machine_args(&stripped) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    let (snapshot, origin) = crate::preferences::observed_settings();
    let settings: Vec<_> = snapshot
        .settings
        .into_iter()
        .filter(|obs| section.matches(obs.section))
        .collect();
    emit(
        &success(
            COMMAND,
            json!({
                "origin": origin,
                "file_state": snapshot.file_state,
                "section": section.as_str(),
                "settings": settings,
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// `irlume config get <key> --json`: detailed non-secret observation of one
/// registered `/etc/irlume/settings.conf` key in the contract-1 machine
/// envelope.
pub fn config_get(args: &[String]) -> ExitCode {
    const COMMAND: &str = "config.get";
    let contract = match negotiate(args) {
        Contract::Agreed(version) => version,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let stripped = without_contract(args);
    let Ok(key) = crate::config_cmd::parse_get_machine_args(&stripped) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    let (snapshot, origin) = crate::preferences::observed_settings();
    let Some(setting) = snapshot.get(key).cloned() else {
        let code = if origin == irlume_common::client::SettingsOrigin::Daemon {
            "protocol-error"
        } else {
            "operation-failed"
        };
        return emit(&failure(COMMAND, code, false, contract), ExitCode::FAILURE);
    };
    emit(
        &success(
            COMMAND,
            json!({
                "origin": origin,
                "file_state": snapshot.file_state,
                "setting": setting,
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// `irlume support-report --json`: the same privacy-bounded report object as
/// the text artifact, emitted as exactly one contract-1 document and without
/// creating a file or activating a camera.
pub fn support_report(args: &[String]) -> ExitCode {
    const COMMAND: &str = "support-report";
    let contract = match negotiate(args) {
        Contract::Agreed(version) => version,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = without_contract(args);
    let mut since = None;
    let mut saw_json = false;
    let mut index = 1;
    if args.first().map(String::as_str) != Some("support-report") {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--since" if since.is_none() => {
                let Some(raw) = args.get(index + 1) else {
                    return emit(
                        &failure(COMMAND, "usage-error", false, contract),
                        ExitCode::from(2),
                    );
                };
                let Ok(window) = crate::support_report::parse_since_window(Some(raw)) else {
                    return emit(
                        &failure(COMMAND, "usage-error", false, contract),
                        ExitCode::from(2),
                    );
                };
                since = Some(window);
                index += 2;
            }
            value => {
                if let Some(raw) = value.strip_prefix("--since=") {
                    if since.is_none() {
                        let Ok(window) = crate::support_report::parse_since_window(Some(raw))
                        else {
                            return emit(
                                &failure(COMMAND, "usage-error", false, contract),
                                ExitCode::from(2),
                            );
                        };
                        since = Some(window);
                        index += 1;
                        continue;
                    }
                }
                return emit(
                    &failure(COMMAND, "usage-error", false, contract),
                    ExitCode::from(2),
                );
            }
        }
    }
    if !saw_json {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let report = crate::support_report::collect_window(
        since.unwrap_or_else(crate::support_report::SinceWindow::default_window),
        false,
    );
    match serde_json::to_value(report) {
        Ok(value) => emit(&success(COMMAND, value, contract), ExitCode::SUCCESS),
        Err(_) => emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        ),
    }
}

/// `irlume camera diagnostics --json`: machine-readable delivered-rate evidence
/// for the configured camera pair (issue #462). Runs the ordinary gated capture
/// session per present role and reports the exact requested/accepted/delivered
/// rationals, sequence gaps/drops, timestamp clock/source, and same-domain
/// RGB/IR skew. An under-rate stream is a measured `fail` object, never prose.
pub fn camera_diagnostics(args: &[String]) -> ExitCode {
    const COMMAND: &str = "camera.diagnostics";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let options = match crate::camera_diagnostics::parse_args(args, true) {
        Ok(options) => options,
        Err(_) => {
            return emit(
                &failure(COMMAND, "usage-error", false, contract),
                ExitCode::from(2),
            )
        }
    };
    match crate::camera_diagnostics::send_request_io(&options) {
        Ok(Response::CameraDiagnostics(report)) => emit(
            &success(COMMAND, json!(report), contract),
            ExitCode::SUCCESS,
        ),
        Ok(Response::OperationError {
            code, retryable, ..
        }) => {
            let published = error_code(code);
            emit(
                &failure_with_message(
                    COMMAND,
                    published,
                    retryable,
                    camera_diagnostics_error_message(published),
                    contract,
                ),
                ExitCode::FAILURE,
            )
        }
        Ok(Response::Error(_)) => emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        ),
        Ok(_) => emit(
            &failure_with_message(
                COMMAND,
                "protocol-error",
                false,
                camera_diagnostics_error_message("protocol-error"),
                contract,
            ),
            ExitCode::FAILURE,
        ),
        Err(error) => {
            let (code, retryable, message) = classify_camera_diagnostics_failure(&error);
            emit(
                &failure_with_message(COMMAND, code, retryable, Some(message), contract),
                ExitCode::FAILURE,
            )
        }
    }
}

fn login_surface_json_entry(
    id: &str,
    role: &str,
    present: bool,
    wired: bool,
    mode: Option<&str>,
    read_state: crate::pamwire::SurfaceReadState,
    remote_seat_blocked: bool,
) -> Value {
    let mut entry = json!({
        "id": id,
        "role": role,
        "present": present,
        "wired": wired,
    });
    // Absent rather than null when not wired: there is no mode to
    // report, and an explicit null invites a consumer to render one.
    if let Some(mode) = mode {
        entry["mode"] = json!(mode);
    }
    match read_state {
        crate::pamwire::SurfaceReadState::Readable => {}
        crate::pamwire::SurfaceReadState::NonUtf8 => {
            entry["read_error"] = json!("non-utf8");
        }
        crate::pamwire::SurfaceReadState::Unreadable => {
            entry["read_error"] = json!("unreadable");
        }
    }
    if id == "lightdm" && role == crate::pamwire::ROLE_LOGIN && remote_seat_blocked {
        entry["blocked_reason"] = json!("remote_seat_lightdm");
    }
    entry
}

/// `irlume login status --json`: which PAM surfaces carry face auth.
///
/// Reads the same PAM files the human report reads, in the same pass, so the
/// two cannot disagree about what is wired. It publishes PAM SERVICE NAMES
/// rather than `/etc/pam.d` paths, for the same reason `status --json` reports
/// camera capability rather than camera nodes: a consumer needs to know which
/// surface is wired, not where the file lives.
pub fn login_status(args: &[String]) -> ExitCode {
    const COMMAND: &str = "login.status";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    if without_contract(args) != ["login", "status", "--json"] {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }

    let manager = crate::pamwire::login_manager_fact();
    // Unknown is not "none". A host with no `display-manager.service` may be
    // headless or may run a greeter that registers none; either way the engine
    // did not find out, and a consumer must not render that as "no login
    // manager is installed".
    let login_manager = match &manager.name {
        Some(name) => json!({
            "known": true,
            "name": name,
            "recognized": manager.recognized,
            "services": manager.services,
        }),
        None => json!({ "known": false }),
    };

    let surfaces: Vec<Value> = crate::pamwire::surface_facts()
        .iter()
        .map(|s| {
            let remote_blocked = s.id == "lightdm"
                && s.role == crate::pamwire::ROLE_LOGIN
                && crate::pamwire::service_remote_seat_blocked(s.id);
            login_surface_json_entry(
                s.id,
                s.role,
                s.present,
                s.wired,
                s.mode,
                s.read_state,
                remote_blocked,
            )
        })
        .collect();

    let selinux_module = match crate::pamwire::selinux_state() {
        Some(true) => "loaded",
        Some(false) => "not-loaded",
        // The policy store needs root to read, so an ordinary caller gets
        // `unknown` here. It is not a synonym for "not loaded".
        None => "unknown",
    };

    let mut data = json!({
        "login_manager": login_manager,
        "surfaces": surfaces,
        "selinux_module": selinux_module,
    });
    if crate::nixos::host_is_nixos() {
        data["declarative_pam"] = json!(true);
    }

    emit(&success(COMMAND, data, contract), ExitCode::SUCCESS)
}

/// `irlume login plan --json`: what `login enable` or `login disable` would
/// change, without changing anything.
///
/// The plan phase of a login transaction. It runs the identical decision the
/// apply path runs, with writing switched off, so a plan cannot describe an
/// outcome the apply would not produce. Reading PAM files needs no privilege;
/// `requires_root` says that applying does.
///
/// `plan_id` is a digest of the intended action and the state the plan was
/// computed against. It exists so that a later apply can refuse a plan that no
/// longer matches the machine, rather than silently doing something the
/// consumer never displayed. Apply is not implemented yet, so nothing consumes
/// the id; publishing it now means the identifier a consumer stores today is
/// the one apply will check tomorrow.
/// Refuse imperative login transactions on NixOS, where the system
/// configuration owns `/etc/pam.d`. Read-only `login status` and
/// `login verify` remain available.
fn refuse_on_nixos(command: &'static str, contract: u32) -> Option<ExitCode> {
    if crate::nixos::host_is_nixos() {
        irlume_common::dlog!("{command}: refusing on NixOS (declarative PAM)");
        return Some(emit(
            &failure(
                command,
                crate::nixos::LOGIN_UNSUPPORTED_CODE,
                false,
                contract,
            ),
            ExitCode::FAILURE,
        ));
    }
    None
}

pub fn login_plan(args: &[String]) -> ExitCode {
    const COMMAND: &str = "login.plan";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    let Some(action) = valid_login_plan_args(args) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    if let Some(refusal) = refuse_on_nixos(COMMAND, contract) {
        return refusal;
    }
    let enable = action == "enable";
    if let Err(why) = crate::pamwire::enable_permitted(enable, crate::caps_established()) {
        irlume_common::dlog!("{COMMAND}: refusing enable plan: {why}");
        return emit(
            &failure(COMMAND, "daemon-unavailable", true, contract),
            ExitCode::FAILURE,
        );
    }
    // Sudo and polkit are opt-in on the human command and stay opt-in here, so
    // a plan a panel shows never quietly includes surfaces the user did not ask
    // for. Both default off.
    let planned = crate::pamwire::plan(enable, false, false);
    let changes: Vec<Value> = planned
        .iter()
        .map(|surface| {
            json!({
                "surface": surface.id,
                "role": surface.role,
                "change": surface.change.id(),
                "writes": surface.change.writes(),
                "kept": surface.kept,
                // A surface the person's `--adjust-jumps` would handle
                // differently because of an administrator's numeric jump:
                // a kept enable surface it would update, or a surface the
                // run takes irlume's lines out of (a disable's, or one an
                // enable no longer wants wired) where it would remove them
                // rather than leave inactive ones. The API itself never
                // changes such a line.
                "jumps_adjustable": surface.adjustable,
            })
        })
        .collect();
    let writes = planned.iter().filter(|s| s.change.writes()).count();
    emit(
        &success(
            COMMAND,
            json!({
                "plan_id": plan_id(action, &planned),
                "action": action,
                "changes": changes,
                // Counted here rather than left to the consumer, so "nothing to
                // do" is a fact the engine states instead of one a panel infers
                // from change names it may not recognise.
                "writes": writes,
                // `login apply` unconditionally requires root to acquire the
                // PAM lock and write the root-only transaction record, marker,
                // and recipes, even when `writes` is 0.
                "requires_root": true,
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// A digest of the action and the exact per-surface outcomes it was computed
/// against.
///
/// Deliberately covers the outcomes rather than a timestamp or a counter: two
/// plans over an unchanged machine share an id, and any change to what would
/// happen produces a different one. That is the property an apply needs to
/// decide whether the plan it was handed still describes this machine.
fn plan_id(action: &str, planned: &[crate::pamwire::PlannedSurface]) -> String {
    let mut material = String::from(action);
    for surface in planned {
        material.push('\n');
        material.push_str(surface.id);
        material.push(' ');
        material.push_str(surface.change.id());
        material.push(' ');
        // The observed state, not just the intended outcome. Without this an
        // admin could rewrite a stack, leave the anchor intact so the outcome
        // stays `wire`, and an apply carrying the old id would overwrite a stack
        // the consumer never saw.
        material.push_str(&surface.state);
        // And what the plan decided from outside those files (LightDM's
        // remote-login settings): with a stack unwired, face and reseal-only
        // wiring can share the change name and the state.
        material.push_str(match (surface.want, surface.face_blocked) {
            (false, _) => " off",
            (true, false) => " on",
            (true, true) => " on-without-face",
        });
        // Whether the apply fails on the surface: an edited file kept as it
        // is shares the change name and the state whether its irlume lines
        // are right or cannot be updated, which the lines the configuration
        // wants decide.
        if surface.kept {
            material.push_str(" kept");
        }
        // And whether `--adjust-jumps` would handle it differently: the same
        // file can be kept either way, depending on the lines the
        // configuration wants. Only when true, so a plan with no such
        // surface keeps its id.
        if surface.adjustable {
            material.push_str(" adjustable");
        }
    }
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(material.as_bytes());
    // Half the digest. This identifies a plan for a consumer to hand back; it
    // is not a security boundary, and apply re-derives the plan from the
    // machine rather than trusting anything the id encodes.
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn valid_login_plan_args(args: &[String]) -> Option<&'static str> {
    if args.first().map(String::as_str) != Some("login")
        || args.get(1).map(String::as_str) != Some("plan")
    {
        return None;
    }
    let mut action: Option<&'static str> = None;
    let mut saw_json = false;
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--action" if action.is_none() => {
                action = match args.get(index + 1).map(String::as_str) {
                    Some("enable") => Some("enable"),
                    Some("disable") => Some("disable"),
                    _ => return None,
                };
                index += 2;
            }
            _ => return None,
        }
    }
    // Both required: a plan with no stated action would have to guess whether
    // the consumer meant to turn login on or off.
    if saw_json {
        action
    } else {
        None
    }
}

/// Root, or the reason to refuse.
///
/// Checked in the command rather than left to the write failing with EACCES:
/// a mutating command that gets partway before losing permission leaves a PAM
/// stack half-changed, and `not-authorized` up front is a better answer than a
/// partial apply.
fn require_root(command: &'static str, contract: u32) -> Option<ExitCode> {
    // SAFETY: geteuid cannot fail and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        return None;
    }
    Some(emit(
        &failure(command, "not-authorized", false, contract),
        ExitCode::FAILURE,
    ))
}

/// Emit a document with extra top-level fields merged in.
///
/// Used where a FAILURE still carries something the caller needs, such as the
/// transaction id of a partial apply. Contract 1 permits fields to be added, so
/// this stays inside the contract; putting the value on stderr would not,
/// because machine mode promises stderr is empty.
fn emit_with_extra(document: &Document, extra: Value, exit: ExitCode) -> ExitCode {
    let mut value = match serde_json::to_value(document) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("irlume machine output serialization failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let (Some(object), Some(fields)) = (value.as_object_mut(), extra.as_object()) {
        for (key, field) in fields {
            object.insert(key.clone(), field.clone());
        }
    }
    match serde_json::to_string(&value) {
        Ok(line) => {
            println!("{line}");
            exit
        }
        Err(error) => {
            eprintln!("irlume machine output serialization failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Report why a transaction record could not be loaded, without flattening the
/// reasons into one code. A caller told "not found" for a permission problem
/// would go looking for a wrong transaction id.
fn emit_load_failure(
    command: &'static str,
    reason: crate::logintx::LoadFailure,
    contract: u32,
) -> ExitCode {
    let code = match reason {
        crate::logintx::LoadFailure::NotFound => "not-found",
        crate::logintx::LoadFailure::NotAuthorized => "not-authorized",
        crate::logintx::LoadFailure::Unreadable(_) => "operation-failed",
        // Distinct from operation-failed: retrying will never help, and the
        // action a consumer should take is to run the newer irlume, not to
        // report a storage problem.
        crate::logintx::LoadFailure::TooNew { .. } => "unsupported-record",
    };
    emit(&failure(command, code, false, contract), ExitCode::FAILURE)
}

/// Each surface's state, and how many are not as apply left them.
///
/// Split out so it can be driven by a test with a record pointing at temporary
/// files: the command around it needs root and a real PAM tree, but this is the
/// part that decides the answer.
fn verify_surfaces(record: &crate::logintx::Transaction) -> (Vec<Value>, usize) {
    verify_surfaces_with(record, &crate::pamwire::removal_orphans_service)
}

/// Tells whether removing a path would leave its service with no PAM
/// configuration; [`crate::pamwire::removal_orphans_service`] outside tests.
pub(crate) type OrphanTest<'a> = dyn Fn(&std::path::Path) -> bool + 'a;

/// Whether rolling `surface` back would delete a file that is now its
/// service's only PAM configuration: apply created it, and the vendor copy it
/// was made from has gone since. The machine changed in a way the record
/// cannot undo safely, which verify and rollback both call
/// `changed-since-apply`.
fn rollback_orphans(surface: &crate::logintx::SurfaceRecord, orphans: &OrphanTest<'_>) -> bool {
    surface.before.is_none() && orphans(std::path::Path::new(&surface.path))
}

/// [`verify_surfaces`] with the orphan test given, so a test can name
/// surfaces under a temporary root.
pub(crate) fn verify_surfaces_with(
    record: &crate::logintx::Transaction,
    orphans: &OrphanTest<'_>,
) -> (Vec<Value>, usize) {
    let surfaces: Vec<Value> = record
        .surfaces
        .iter()
        .map(|surface| {
            let state = if rollback_orphans(surface, orphans) {
                "changed-since-apply"
            } else {
                match crate::logintx::unchanged_since_apply(surface) {
                    Ok(()) => "as-applied",
                    Err(crate::logintx::RollbackRefusal::ChangedSinceApply) => {
                        "changed-since-apply"
                    }
                    Err(crate::logintx::RollbackRefusal::Unreadable(_)) => "unreadable",
                }
            };
            json!({ "surface": surface.id, "state": state })
        })
        .collect();
    let drifted = surfaces
        .iter()
        .filter(|entry| entry["state"] != "as-applied")
        .count();
    (surfaces, drifted)
}

/// The after-digest a rollback holds a file to, so it replaces or removes only
/// the file the transaction left: the one the record confirmed. An
/// unconfirmed record's digests were never confirmed (`prepare` records
/// `ABSENT` for every surface before anything is written), so its restore
/// writes over whatever is there, which is how an interrupted apply is
/// recovered.
fn confirmed_after(after: Option<&str>, unconfirmed: bool) -> Option<&str> {
    after.filter(|_| !unconfirmed)
}

/// Refuse machine apply before the first PAM write when existing login recipe
/// metadata cannot be captured due to an I/O error (`Unreadable`), so rollback
/// is never left permanently unrecoverable.
fn validate_pre_apply_recipes(
    before: &crate::logintx::LoginRecipesBefore,
) -> Result<(), &'static str> {
    if *before == crate::logintx::LoginRecipesBefore::Unreadable {
        return Err("cannot capture existing login recipe metadata");
    }
    Ok(())
}

/// Whether `login apply` records the self-heal marker for what it just did:
/// when no surface failed, or the only failures are surfaces irlume kept as
/// they were rather than change them as asked, as the human command does.
/// Skipping it for a kept surface left the marker saying "wired" after a
/// disable that unwired every other surface, and the reconcile path unit
/// then wired them all again.
pub(crate) fn marker_follows(applied: &[crate::pamwire::AppliedSurface]) -> bool {
    applied.iter().all(|s| s.error.is_none() || s.kept)
}

/// Host operations used by [`rollback_restore_with`], injectable so tests can
/// drive the production rollback loop across simulated crash/interruption points.
#[expect(
    clippy::type_complexity,
    reason = "internal test-seam callback table for rollback_restore_with"
)]
struct RollbackOps<'a> {
    is_managed_path: &'a dyn Fn(&str) -> bool,
    snapshot: &'a dyn Fn(
        &crate::logintx::Transaction,
        Option<&std::path::Path>,
    ) -> Result<String, String>,
    load_progress: &'a dyn Fn(&str) -> crate::logintx::RollbackProgress,
    note_progress: &'a mut dyn FnMut(&str, &crate::logintx::RollbackProgress) -> Result<(), String>,
    clear_progress: &'a mut dyn FnMut(&str) -> Result<(), String>,
    unchanged_since_apply: &'a dyn Fn(
        &crate::logintx::SurfaceRecord,
        &crate::logintx::RollbackProgress,
    ) -> Result<(), crate::logintx::RollbackRefusal>,
    restore_surface: &'a mut dyn FnMut(
        &std::path::Path,
        Option<&str>,
        Option<(u32, u32, u32)>,
        Option<&str>,
    ) -> Result<(), String>,
    restore_recipes: &'a mut dyn FnMut(
        &crate::logintx::LoginRecipesBefore,
        Option<&crate::logintx::LoginRecipesBefore>,
        bool,
        &[&str],
    ) -> Result<(), String>,
    current_marker: &'a dyn Fn() -> crate::logintx::WiredMarkerBefore,
    any_stack_wired: &'a dyn Fn() -> bool,
    login_greeters_wired: &'a dyn Fn() -> bool,
    lock_screens_wired: &'a dyn Fn() -> bool,
    restore_marker: &'a mut dyn FnMut(&crate::logintx::WiredMarkerBefore) -> Result<(), String>,
}

/// Compute the target `login.wired` state after rolling back a machine login
/// transaction, or `None` when the current marker already has the right state.
///
/// Decouples login greeter maintenance (`login`) and lock-screen maintenance
/// (`lock`, `face_lock_intent`) from opt-in `sudo`/`polkit` scopes so:
/// - rolling back a machine enable after a later `login enable --with-sudo`
///   updates `login.wired` to `login: false` while preserving `sudo`/`polkit`,
///   so `reconcile` continues repairing `sudo`/`polkit` WITHOUT re-wiring the
///   rolled-back greeter,
/// - rolling back when an independently wired lock screen remains active
///   preserves `lock` and `face_lock_intent`, while clearing both when
///   rollback unwires every lock stack,
/// - rolling back when an external stack remains wired never deletes
///   `login.wired`, and
/// - normal rollbacks without drift or surviving external lock/greeter wiring
///   restore `before` verbatim.
fn reconciled_wired_marker(
    before: crate::logintx::WiredMarkerBefore,
    expected_after: Option<crate::logintx::WiredMarkerBefore>,
    current: crate::logintx::WiredMarkerBefore,
    unconfirmed: bool,
    any_stack_wired: bool,
    login_greeters_wired: bool,
    lock_screens_wired: bool,
) -> Option<crate::logintx::WiredMarkerBefore> {
    use crate::logintx::WiredMarkerBefore as M;
    if current == before {
        return None;
    }
    let before_login_scopes = match before {
        M::Absent => (false, false, false),
        M::Present {
            login,
            lock,
            face_lock_intent,
            ..
        } => (login, lock, face_lock_intent),
    };
    if !unconfirmed && expected_after.is_some_and(|after| current != after) {
        return match current {
            M::Absent => None,
            M::Present {
                sudo,
                polkit,
                lock: current_lock,
                face_lock_intent: current_face_lock_intent,
                ..
            } => {
                let merged = M::Present {
                    login: before_login_scopes.0 || login_greeters_wired,
                    sudo,
                    polkit,
                    lock: before_login_scopes.1 || (current_lock && lock_screens_wired),
                    face_lock_intent: before_login_scopes.2
                        || (current_face_lock_intent && lock_screens_wired),
                };
                (merged != current).then_some(merged)
            }
        };
    }
    if matches!(before, M::Absent) && any_stack_wired {
        return match current {
            M::Absent => None,
            M::Present {
                sudo,
                polkit,
                lock: current_lock,
                face_lock_intent: current_face_lock_intent,
                ..
            } => {
                let merged = M::Present {
                    login: login_greeters_wired,
                    sudo,
                    polkit,
                    lock: current_lock && lock_screens_wired,
                    face_lock_intent: current_face_lock_intent && lock_screens_wired,
                };
                (merged != current).then_some(merged)
            }
        };
    }
    if let (
        M::Present {
            login,
            sudo,
            polkit,
            lock,
            face_lock_intent,
        },
        M::Present {
            lock: current_lock,
            face_lock_intent: current_face_lock_intent,
            ..
        },
    ) = (before, current)
    {
        let merged = M::Present {
            login: login || login_greeters_wired,
            sudo,
            polkit,
            lock: lock || (current_lock && lock_screens_wired),
            face_lock_intent: face_lock_intent || (current_face_lock_intent && lock_screens_wired),
        };
        return (merged != current).then_some(merged);
    }
    Some(before)
}

fn surface_rollback_done(
    surface: &crate::logintx::SurfaceRecord,
    progress: &crate::logintx::RollbackProgress,
) -> bool {
    progress.surface_finished(&surface.id)
}

fn begin_rollback_step(
    record_id: &str,
    progress: &mut crate::logintx::RollbackProgress,
    key: &str,
    note_progress: &mut dyn FnMut(&str, &crate::logintx::RollbackProgress) -> Result<(), String>,
) -> Result<(), String> {
    if !progress.started.iter().any(|k| k == key) {
        progress.started.push(key.to_string());
    }
    note_progress(record_id, progress)
}

/// Restore every surface of a transaction, or report what it would restore.
///
/// Shared by the confirmed and the unconfirmed path so the restore itself has
/// one implementation. The decision about whether restoring is safe was
/// already made by the caller. `unconfirmed` changes what is reported, and
/// what each write is held to (see [`confirmed_after`]).
fn rollback_restore(
    command: &'static str,
    record: &crate::logintx::Transaction,
    will_apply: bool,
    contract: u32,
    unconfirmed: bool,
) -> ExitCode {
    let mut note_progress = crate::logintx::note_rollback_progress;
    let mut clear_progress = crate::logintx::clear_rollback_progress;
    let mut restore_surface = crate::pamwire::restore_surface;
    let mut restore_recipes = crate::pamwire::restore_login_recipes_with_drift;
    let mut restore_marker = crate::pamwire::restore_wired_marker;
    let mut ops = RollbackOps {
        is_managed_path: &crate::pamwire::is_managed_path,
        snapshot: &|rec, resume_dir| {
            crate::logintx::snapshot_before_rollback_for(rec, resume_dir)
                .map(|dir| dir.display().to_string())
        },
        load_progress: &crate::logintx::rollback_progress,
        note_progress: &mut note_progress,
        clear_progress: &mut clear_progress,
        unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
        restore_surface: &mut restore_surface,
        restore_recipes: &mut restore_recipes,
        current_marker: &crate::pamwire::snapshot_wired_marker,
        any_stack_wired: &crate::pamwire::any_stack_wired,
        login_greeters_wired: &crate::pamwire::login_greeters_wired,
        lock_screens_wired: &crate::pamwire::lock_screens_wired,
        restore_marker: &mut restore_marker,
    };
    let (doc, extra, exit) =
        rollback_restore_with(command, record, will_apply, contract, unconfirmed, &mut ops);
    match extra {
        Some(extra) => emit_with_extra(&doc, extra, exit),
        None => emit(&doc, exit),
    }
}

fn rollback_restore_with(
    command: &'static str,
    record: &crate::logintx::Transaction,
    will_apply: bool,
    contract: u32,
    unconfirmed: bool,
    ops: &mut RollbackOps<'_>,
) -> (Document, Option<Value>, ExitCode) {
    // Load progress BEFORE dry-run preview as well as apply, so a resumed
    // dry-run reports only surfaces that still have work remaining rather than
    // listing ones an earlier interrupted rollback already finished.
    let mut progress = (ops.load_progress)(&record.id);
    if !will_apply {
        let would_restore: Vec<Value> = record
            .surfaces
            .iter()
            .filter(|s| !surface_rollback_done(s, &progress))
            .map(|s| json!(s.id))
            .collect();
        return (
            success(
                command,
                json!({
                    "transaction_id": record.id,
                    "action": record.action,
                    "unconfirmed": unconfirmed,
                    "would_restore": would_restore,
                    "applied": false,
                }),
                contract,
            ),
            None,
            ExitCode::SUCCESS,
        );
    }
    // Refuse the whole record if it names anything irlume does not manage,
    // BEFORE restoring any of it. Checked here rather than at load so a record
    // can still be read and reported by verify; it is writing that is gated.
    if let Some(stray_path) = record.surfaces.iter().find_map(|s| {
        if !(ops.is_managed_path)(&s.path) {
            Some(s.path.as_str())
        } else {
            s.sidecar
                .as_ref()
                .filter(|sc| !(ops.is_managed_path)(&sc.path))
                .map(|sc| sc.path.as_str())
        }
    }) {
        irlume_common::dlog!("{command}: refusing, record names an unmanaged path: {stray_path}");
        return (
            failure(command, "unmanaged-path", false, contract),
            None,
            ExitCode::FAILURE,
        );
    }
    // An unconfirmed rollback writes over whatever is there without checking,
    // because its after-digests were never confirmed. That is how a machine
    // whose apply was interrupted gets recovered, and equally how a package
    // update or an administrator's later edit gets reverted. Copy it first, and
    // say where: nothing else captures what this is about to overwrite.
    let snapshot = if unconfirmed {
        let legacy_resume = (progress.snapshot_dir.is_none()
            && (!progress.started.is_empty() || !progress.done.is_empty()))
        .then(|| crate::logintx::legacy_rollback_snapshot_dir(&record.id));
        let resume_dir = progress
            .snapshot_dir
            .as_deref()
            .map(std::path::Path::new)
            .or(legacy_resume.as_deref());
        match (ops.snapshot)(record, resume_dir) {
            Ok(dir) => {
                if progress.snapshot_dir.as_deref() != Some(dir.as_str()) {
                    progress.snapshot_dir = Some(dir.clone());
                    if let Err(message) = (ops.note_progress)(&record.id, &progress) {
                        irlume_common::dlog!(
                            "{command}: cannot record rollback snapshot path: {message}"
                        );
                        return (
                            failure(command, "operation-failed", true, contract),
                            None,
                            ExitCode::FAILURE,
                        );
                    }
                }
                Some(dir)
            }
            Err(message) => {
                irlume_common::dlog!("{command}: cannot snapshot before restoring: {message}");
                return (
                    failure(command, "operation-failed", true, contract),
                    None,
                    ExitCode::FAILURE,
                );
            }
        }
    } else {
        None
    };
    // Marking a restore BEGUN before doing it, and finished after, is the same
    // write-ahead ordering the transaction record itself uses. Noting only
    // completions left the window between the write and the note: a kill there
    // leaves a surface (or its backup) holding its before-image with nothing
    // recording it, and the re-run refuses it as drift.
    for surface in &record.surfaces {
        let sidecar_key = crate::logintx::sidecar_progress_id(&surface.id);
        let live_done = progress.finished(&surface.id);
        let sidecar_done = progress.finished(&sidecar_key);
        if live_done && sidecar_done {
            continue;
        }
        // Re-check THIS surface immediately before restoring it. The blanket
        // check above happens before any write, which is what stops a rollback
        // half-completing, but it leaves a window: by the time the loop reaches
        // the last surface, the earlier ones have been written and time has
        // passed. Checking again here narrows the window to a single
        // check-and-write. Skipped for an unconfirmed record, whose digests were
        // never confirmed and so cannot gate anything.
        if !unconfirmed {
            if let Err(reason) = (ops.unchanged_since_apply)(surface, &progress) {
                irlume_common::dlog!(
                    "{command}: {} moved while the rollback was running: {reason:?}",
                    surface.id
                );
                return (
                    failure(command, "changed-since-apply", false, contract),
                    Some(json!({
                        "transaction_id": record.id,
                        "restored": progress.public_done(),
                        "stopped_at": surface.id,
                        // Where the pre-rollback copies are, so a caller that
                        // stopped partway can still find what was overwritten.
                        "snapshot": snapshot,
                    })),
                    ExitCode::FAILURE,
                );
            }
        }
        // Mode and ownership are restored with the content. All three come
        // from the same record, so a partial record restores what it has rather
        // than inventing values.
        let metadata = match (surface.mode, surface.uid, surface.gid) {
            (Some(mode), Some(uid), Some(gid)) => Some((mode, uid, gid)),
            _ => None,
        };
        let live = if live_done {
            Ok(())
        } else {
            // Announced before it happens. Restoring writes the recorded
            // before-content, so doing it twice is the same as doing it once,
            // which is what makes an interrupted one safe to repeat.
            begin_rollback_step(&record.id, &mut progress, &surface.id, ops.note_progress).and_then(
                |()| {
                    (ops.restore_surface)(
                        std::path::Path::new(&surface.path),
                        surface.before.as_deref(),
                        metadata,
                        confirmed_after(Some(&surface.after_sha256), unconfirmed),
                    )
                },
            )
        };
        match live {
            Ok(()) => {
                // Noted BEFORE the backup is touched. Recording the two together
                // is what left a stop between them unresumable: the live file
                // held its before-image and nothing said so, so the re-run
                // checked it against the after-digest and refused it as drift.
                if !live_done {
                    progress.done.push(surface.id.clone());
                    if let Err(message) = (ops.note_progress)(&record.id, &progress) {
                        irlume_common::dlog!("{command}: cannot record progress: {message}");
                        return (
                            failure(command, "operation-failed", false, contract),
                            Some(json!({
                                "transaction_id": record.id,
                                "restored": progress.public_done(),
                                "stopped_at": surface.id,
                                "snapshot": snapshot,
                            })),
                            ExitCode::FAILURE,
                        );
                    }
                }
                // The backup is put back with its surface. Leaving a stale one
                // behind is not inert: a later disable compares the stack with
                // it to choose between restoring it and stripping in place.
                if let Some(sidecar) = surface
                    .sidecar
                    .as_ref()
                    .filter(|_| !sidecar_done)
                    .filter(|s| (ops.is_managed_path)(&s.path))
                {
                    let sidecar_metadata = match (sidecar.mode, sidecar.uid, sidecar.gid) {
                        (Some(mode), Some(uid), Some(gid)) => Some((mode, uid, gid)),
                        _ => None,
                    };
                    // On an unconfirmed rollback of a prepared record whose
                    // backup was absent beforehand, remove the sidecar ONLY if
                    // its bytes match the pre-apply live stack digest recorded
                    // in `created_by_tx_sha256`, preserving any unrelated later
                    // backup untouched.
                    let sidecar_expected = if unconfirmed {
                        if sidecar.before.is_none() && sidecar.after_sha256.is_none() {
                            sidecar.created_by_tx_sha256.as_deref()
                        } else {
                            None
                        }
                    } else {
                        sidecar.after_sha256.as_deref()
                    };
                    // Announced before modifying the backup so a stop between
                    // restoring the sidecar and persisting `done` stays
                    // resumable on retry instead of tripping drift detection.
                    let sidecar_result = begin_rollback_step(
                        &record.id,
                        &mut progress,
                        &sidecar_key,
                        ops.note_progress,
                    )
                    .and_then(|()| {
                        (ops.restore_surface)(
                            std::path::Path::new(&sidecar.path),
                            sidecar.before.as_deref(),
                            sidecar_metadata,
                            sidecar_expected,
                        )
                    });
                    if let Err(message) = sidecar_result {
                        irlume_common::dlog!("{command}: {} backup failed: {message}", surface.id);
                        return (
                            failure(command, "operation-failed", false, contract),
                            Some(json!({
                                "transaction_id": record.id,
                                "restored": progress.public_done(),
                                "stopped_at": surface.id,
                                "snapshot": snapshot,
                            })),
                            ExitCode::FAILURE,
                        );
                    }
                }
                // The sidecar half, noted on its own. Durably, before moving
                // to the next surface: a note written after the whole loop would
                // describe only the runs that did not need it.
                if !sidecar_done {
                    progress.done.push(sidecar_key.clone());
                    if let Err(message) = (ops.note_progress)(&record.id, &progress) {
                        irlume_common::dlog!("{command}: cannot record progress: {message}");
                        return (
                            failure(command, "operation-failed", false, contract),
                            Some(json!({
                                "transaction_id": record.id,
                                "restored": progress.public_done(),
                                "stopped_at": surface.id,
                                "snapshot": snapshot,
                            })),
                            ExitCode::FAILURE,
                        );
                    }
                }
            }
            Err(message) => {
                irlume_common::dlog!("{command}: {} failed: {message}", surface.id);
                // What was already restored travels in the document, because
                // machine mode promises an empty stderr and a caller stopped
                // partway needs to know exactly how far it got.
                return (
                    failure(command, "operation-failed", false, contract),
                    Some(json!({
                        "transaction_id": record.id,
                        "restored": progress.public_done(),
                        "stopped_at": surface.id,
                        // Where the pre-rollback copies are, so a caller that
                        // stopped partway can still find what was overwritten.
                        "snapshot": snapshot,
                    })),
                    ExitCode::FAILURE,
                );
            }
        }
    }
    // Restore recorded greeter recipes and the self-heal marker while still
    // holding the PAM lock and before clearing progress: if either fails,
    // retrying rollback skips every already-restored surface and retries these
    // idempotent metadata restores cleanly. Leaving `login.wired` armed after
    // rolling back an enable would make `irlume-reconcile.path` immediately
    // re-wire the stacks that were just undone.
    if let Some(before) = &record.login_recipes_before {
        let touched: Vec<&str> = record
            .surfaces
            .iter()
            .filter(|s| {
                !matches!(
                    s.change.as_str(),
                    "not-installed" | "not-wired" | "already-correct" | "no-anchor"
                )
            })
            .map(|s| s.id.as_str())
            .collect();
        if let Err(message) = (ops.restore_recipes)(
            before,
            record.login_recipes_after.as_ref(),
            unconfirmed,
            &touched,
        ) {
            irlume_common::dlog!(
                "{command}: restored PAM stacks but could not restore login recipes: {message}"
            );
            return (
                failure(command, "operation-failed", true, contract),
                Some(json!({
                    "transaction_id": record.id,
                    "restored": progress.public_done(),
                    "snapshot": snapshot,
                })),
                ExitCode::FAILURE,
            );
        }
    }
    if let Some(before) = record.wired_marker_before {
        let current = (ops.current_marker)();
        let still_wired = (ops.any_stack_wired)();
        let greeters_wired = (ops.login_greeters_wired)();
        let locks_wired = (ops.lock_screens_wired)();
        if let Some(target) = reconciled_wired_marker(
            before,
            record.wired_marker_after,
            current,
            unconfirmed,
            still_wired,
            greeters_wired,
            locks_wired,
        ) {
            if let Err(message) = (ops.restore_marker)(&target) {
                irlume_common::dlog!(
                    "{command}: restored PAM stacks but could not restore self-heal marker: {message}"
                );
                return (
                    failure(command, "operation-failed", true, contract),
                    Some(json!({
                        "transaction_id": record.id,
                        "restored": progress.public_done(),
                        "snapshot": snapshot,
                    })),
                    ExitCode::FAILURE,
                );
            }
        } else if current != before {
            irlume_common::dlog!(
                "{command}: preserving current login.wired marker (changed since apply or external PAM stacks remain wired)"
            );
        }
    }
    // Every surface is back, so the resume note has nothing left to describe.
    // The snapshot stays: it is for a person, not for the next run.
    //
    // A note that outlives the success it describes is not harmless: the next
    // rollback trusts it and skips those files unchecked, so failing to clear it
    // is reported rather than swallowed.
    if let Err(message) = (ops.clear_progress)(&record.id) {
        irlume_common::dlog!(
            "{command}: restored everything but could not clear progress: {message}"
        );
        return (
            failure(command, "operation-failed", true, contract),
            Some(json!({
                "transaction_id": record.id,
                "restored": progress.public_done(),
                "applied": true,
                "snapshot": snapshot,
            })),
            ExitCode::FAILURE,
        );
    }
    (
        success(
            command,
            json!({
                "transaction_id": record.id,
                "action": record.action,
                "unconfirmed": unconfirmed,
                "restored": progress.public_done(),
                "applied": true,
                "snapshot": snapshot,
            }),
            contract,
        ),
        None,
        ExitCode::SUCCESS,
    )
}

/// What blocks a rollback, kept apart by reason.
///
/// A file that CHANGED and one that cannot be READ are different problems: a
/// consumer told "changed-since-apply" goes looking for an edit, when the truth
/// may be a permission or storage fault the transaction had nothing to do with.
/// Both still stop the rollback, since neither is safe to restore over.
#[derive(Default)]
pub(crate) struct RollbackBlockers<'a> {
    pub(crate) changed: Vec<&'a str>,
    pub(crate) unreadable: Vec<&'a str>,
}

impl RollbackBlockers<'_> {
    pub(crate) fn any(&self) -> bool {
        !self.changed.is_empty() || !self.unreadable.is_empty()
    }
}

fn rollback_blockers(record: &crate::logintx::Transaction) -> RollbackBlockers<'_> {
    rollback_blockers_excluding(record, &crate::logintx::rollback_progress(&record.id))
}

/// The blanket precheck, minus the surfaces a stopped run already put back.
///
/// A restored surface holds its BEFORE content, so it no longer matches the
/// recorded after-digest and reads as drift. Checking it anyway refused the
/// whole record, which is precisely what made a stopped rollback unfinishable:
/// the operator was told their stack had been edited when what had happened is
/// that irlume itself restored part of it.
fn rollback_blockers_excluding<'a>(
    record: &'a crate::logintx::Transaction,
    done: &crate::logintx::RollbackProgress,
) -> RollbackBlockers<'a> {
    rollback_blockers_with(record, done, &crate::pamwire::removal_orphans_service)
}

/// [`rollback_blockers_excluding`] with the orphan test given, so a test can
/// name surfaces under a temporary root.
pub(crate) fn rollback_blockers_with<'a>(
    record: &'a crate::logintx::Transaction,
    done: &crate::logintx::RollbackProgress,
    orphans: &OrphanTest<'_>,
) -> RollbackBlockers<'a> {
    let mut blockers = RollbackBlockers::default();
    for surface in &record.surfaces {
        // Rolling back a created override removes it. When its vendor copy has
        // gone since, that file is the service's only PAM configuration, and
        // removing it leaves the service on the denying `other` stack.
        if !done.touched(&surface.id) && rollback_orphans(surface, orphans) {
            blockers.changed.push(surface.id.as_str());
            continue;
        }
        match crate::logintx::unchanged_since_apply_excluding(surface, done) {
            Ok(()) => {}
            Err(crate::logintx::RollbackRefusal::ChangedSinceApply) => {
                blockers.changed.push(surface.id.as_str());
            }
            Err(crate::logintx::RollbackRefusal::Unreadable(_)) => {
                blockers.unreadable.push(surface.id.as_str());
            }
        }
    }
    blockers
}

/// The transaction record of each surface an apply prepared or wrote.
pub(crate) fn surface_records(
    surfaces: &[crate::pamwire::AppliedSurface],
) -> Vec<crate::logintx::SurfaceRecord> {
    surfaces
        .iter()
        .map(|surface| crate::logintx::SurfaceRecord {
            id: surface.id.to_string(),
            path: surface.path.clone(),
            change: surface.change.id().to_string(),
            before: surface.before.clone(),
            after_sha256: surface.after_sha256.clone(),
            mode: surface.before_metadata.map(|(mode, _, _)| mode),
            uid: surface.before_metadata.map(|(_, uid, _)| uid),
            gid: surface.before_metadata.map(|(_, _, gid)| gid),
            // Recorded only when there was a backup to speak of, so a
            // surface irlume never wired carries no sidecar at all: one that
            // was captured before, or one this run created where there was
            // none. An uncaptured pre-existing backup (`Unreadable`) is never
            // emitted as `before: None`, so rollback can never delete it.
            sidecar: match &surface.sidecar_before {
                crate::pamwire::SidecarBefore::Captured(before) => {
                    Some(crate::logintx::SidecarRecord {
                        path: format!("{}{}", surface.path, crate::pamwire::BACKUP),
                        after_sha256: surface.sidecar_after_sha256.clone(),
                        created_by_tx_sha256: None,
                        before: Some(before.clone()),
                        mode: surface.sidecar_metadata.map(|(mode, _, _)| mode),
                        uid: surface.sidecar_metadata.map(|(_, uid, _)| uid),
                        gid: surface.sidecar_metadata.map(|(_, _, gid)| gid),
                    })
                }
                crate::pamwire::SidecarBefore::Absent => match surface
                    .sidecar_after_sha256
                    .as_deref()
                {
                    Some(digest)
                        if digest != crate::logintx::ABSENT
                            && digest != crate::pamwire::UNREADABLE =>
                    {
                        Some(crate::logintx::SidecarRecord {
                            path: format!("{}{}", surface.path, crate::pamwire::BACKUP),
                            after_sha256: surface.sidecar_after_sha256.clone(),
                            created_by_tx_sha256: None,
                            before: None,
                            mode: surface.sidecar_metadata.map(|(mode, _, _)| mode),
                            uid: surface.sidecar_metadata.map(|(_, uid, _)| uid),
                            gid: surface.sidecar_metadata.map(|(_, _, gid)| gid),
                        })
                    }
                    // Prepared record (before apply writes anything): if a live
                    // stack existed, record its digest so an unconfirmed
                    // rollback after an interrupted apply can remove a backup
                    // this transaction created while preserving any unrelated
                    // later backup.
                    None => surface
                        .before
                        .as_deref()
                        .map(|before| crate::logintx::SidecarRecord {
                            path: format!("{}{}", surface.path, crate::pamwire::BACKUP),
                            after_sha256: None,
                            created_by_tx_sha256: Some(crate::logintx::sha256_hex(
                                before.as_bytes(),
                            )),
                            before: None,
                            mode: surface.sidecar_metadata.map(|(mode, _, _)| mode),
                            uid: surface.sidecar_metadata.map(|(_, uid, _)| uid),
                            gid: surface.sidecar_metadata.map(|(_, _, gid)| gid),
                        }),
                    Some(_) => None,
                },
                crate::pamwire::SidecarBefore::Unreadable => None,
            },
        })
        .collect()
}

/// `irlume login apply --action X --plan-id ID --json`: carry out a plan.
///
/// The plan is re-derived from the machine and its id recomputed. A `plan_id`
/// that no longer matches is refused as `plan-stale`, because the consumer
/// displayed one set of changes and the machine now calls for another; applying
/// anyway would change something nobody was shown. The id is never trusted as
/// input, only compared.
pub fn login_apply(args: &[String]) -> ExitCode {
    const COMMAND: &str = "login.apply";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    let Some((action, supplied_plan)) = valid_login_apply_args(args) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    if let Some(refusal) = refuse_on_nixos(COMMAND, contract) {
        return refusal;
    }
    if let Some(refusal) = require_root(COMMAND, contract) {
        return refusal;
    }
    // Taken BEFORE the plan is revalidated and held past the confirming record,
    // so the whole transaction is one unit. Acquiring it later would leave the
    // staleness check comparing against a stack another irlume process is
    // partway through rewriting, and the record would then describe a state that
    // never existed on disk.
    let _lock = match crate::pamwire::lock_pam() {
        Ok(lock) => lock,
        Err(message) => {
            irlume_common::dlog!("login.apply: refusing, cannot serialise: {message}");
            return emit(
                &failure(COMMAND, "operation-failed", true, contract),
                ExitCode::FAILURE,
            );
        }
    };
    let enable = action == "enable";
    if let Err(why) = crate::pamwire::enable_permitted(enable, crate::caps_established()) {
        irlume_common::dlog!("{COMMAND}: refusing enable apply: {why}");
        return emit(
            &failure(COMMAND, "daemon-unavailable", true, contract),
            ExitCode::FAILURE,
        );
    }
    let planned = crate::pamwire::plan(enable, false, false);
    let current_plan = plan_id(action, &planned);
    if current_plan != supplied_plan {
        return emit(
            &failure(COMMAND, "plan-stale", false, contract),
            ExitCode::FAILURE,
        );
    }
    if enable && !crate::pamwire::pam_module_installed() {
        irlume_common::dlog!(
            "login.apply: refusing enable, pam_irlume.so is not installed in any host PAM security directory"
        );
        return emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        );
    }
    // A run that removes the session line delivering a GNOME keyring token
    // (a disable, or an enable the configuration no longer wants on a login
    // stack) leaves that keyring locked at every login. `irlume login`
    // refuses it unless a person passes --force; a panel has no such
    // override, so it is refused here, before anything is recorded or written.
    match crate::pamwire::tokens_a_run_strands(enable) {
        Ok(users) if users.is_empty() => {}
        Ok(users) => {
            irlume_common::dlog!(
                "login.apply: refusing {action}, keyring token armed for {}",
                users.join(", ")
            );
            return emit(
                &failure(COMMAND, "keyring-token-armed", false, contract),
                ExitCode::FAILURE,
            );
        }
        Err(store) => {
            irlume_common::dlog!("login.apply: refusing {action}, envelope store: {store}");
            return emit(
                &failure(COMMAND, "operation-failed", false, contract),
                ExitCode::FAILURE,
            );
        }
    }

    // WRITE-AHEAD. The before-states are captured and persisted BEFORE the first
    // PAM write, because the alternative has no safe ordering: writing the files
    // first leaves a crash, a kill or a full disk able to strand a changed login
    // stack with nothing describing how to undo it. A record left `prepared`
    // says exactly that happened, and its before-states are still the authority
    // for a rollback.
    //
    // Failing to record is therefore a refusal, not a warning: nothing has been
    // touched yet, so refusing costs the caller a retry rather than a login.
    let prepared = crate::pamwire::prepare(enable, false, false);
    if let Some(bad) = prepared.iter().find(|s| s.error.is_some()) {
        irlume_common::dlog!(
            "login.apply: refusing before writing, cannot capture {}: {}",
            bad.id,
            bad.error
                .as_deref()
                .unwrap_or("unreadable pre-change state")
        );
        return emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        );
    }
    let login_recipes_before = crate::pamwire::snapshot_login_recipes();
    if let Err(reason) = validate_pre_apply_recipes(&login_recipes_before) {
        irlume_common::dlog!(
            "login.apply: refusing before writing, {}: {reason}",
            crate::pamwire::LOGIN_RECIPES
        );
        return emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        );
    }
    let transaction_id = random_id();
    let mut record = crate::logintx::Transaction {
        id: transaction_id,
        schema_version: crate::logintx::SCHEMA_VERSION,
        status: crate::logintx::TransactionStatus::Prepared,
        action: action.to_string(),
        plan_id: current_plan,
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        surfaces: surface_records(&prepared),
        wired_marker_before: Some(crate::pamwire::snapshot_wired_marker()),
        wired_marker_after: None,
        login_recipes_before: Some(login_recipes_before),
        login_recipes_after: None,
    };
    if let Err(message) = record.save() {
        irlume_common::dlog!("login.apply: refusing, cannot record beforehand: {message}");
        return emit(
            &failure(COMMAND, "operation-failed", true, contract),
            ExitCode::FAILURE,
        );
    }

    // The plan is handed to apply so each surface can be re-checked against the
    // state it was planned against, immediately before that surface is written.
    let applied = crate::pamwire::apply(enable, false, false, &planned);
    let failed: Vec<&crate::pamwire::AppliedSurface> =
        applied.iter().filter(|s| s.error.is_some()).collect();
    // Persist greeter recipes identically to the human apply path so LiteRT
    // admission sees the recorded recipe after a machine apply.
    let recipe_error = crate::pamwire::record_applied_recipes(&applied).err();
    if let Some(ref message) = recipe_error {
        irlume_common::dlog!("login.apply: could not record login recipes: {message}");
    }
    // Keep the self-heal marker in step with what was just written, exactly as
    // the human path does. Without this the machine API unwires the files and
    // leaves the marker saying "wired", so `irlume-reconcile.path` fires on the
    // change it just made, re-wires every greeter, and the transaction that
    // asked for the disable is drifted and no longer rollbackable: irlume
    // fighting its own writes.
    //
    // Found on a machine where login was genuinely wired and the path unit
    // active. Neither the container suite nor a bed with nothing wired can show
    // it: there is no reconcile unit in one and nothing to re-wire in the other.
    //
    // The scopes match what `apply` planned: this command wires the greeter and
    // lock screen, and never sudo or polkit, which are their own opt-in.
    let mut marker_error = None;
    if marker_follows(&applied) {
        // Only the scopes this command is responsible for. `login apply` wires
        // the greeter and the lock screen and never touches sudo or polkit, so
        // it must not overwrite their flags: a machine `enable` on a host where
        // someone had opted into face-polkit would otherwise record
        // with_polkit=false and reconcile would quietly stop maintaining it.
        //
        // On disable the marker goes entirely, because a disable unwires every
        // surface including those two.
        let marker = crate::pamwire::read_wired_marker_silent().unwrap_or_default();
        // `with_lock` records whether the lock screen IS wired, not whether this
        // was an enable. Passing `enable` claimed one on every host, including
        // those that wire no lock screen at all, and reconcile then reads a
        // surface that was never ours as a regression to repair. The yield
        // intent mirrors the human path (#607): recorded when the apply wanted
        // face-on-lock and the dedicated Omarchy lane suppressed it.
        if let Err(message) = crate::pamwire::write_wired_marker_checked(
            enable,
            &crate::pamwire::WiredMarker {
                login: enable,
                sudo: marker.sudo,
                polkit: marker.polkit,
                lock: enable && crate::pamwire::lock_wired(),
                face_lock_intent: crate::pamwire::marker_face_lock_intent(
                    enable && crate::pamwire::wants().face_lock,
                ),
            },
        ) {
            irlume_common::dlog!("login.apply: could not update self-heal marker: {message}");
            marker_error = Some(message);
        }
    }

    // Confirm the record AFTER updating `login.wired` and `login-recipes.json`
    // so `wired_marker_after` and `login_recipes_after` record the exact
    // metadata state this transaction left on disk.
    record.surfaces = surface_records(&applied);
    record.wired_marker_after = Some(crate::pamwire::snapshot_wired_marker());
    record.login_recipes_after = Some(crate::pamwire::snapshot_login_recipes());
    record.status = crate::logintx::TransactionStatus::Applied;
    // Rewriting this can fail, and by now the files HAVE changed. The prepared
    // record is already on disk with the before-states, so a rollback remains
    // possible; what is lost is the confirmed after-state, which is why the
    // status matters and why this is still reported as a failure.
    if let Err(message) = record.save() {
        irlume_common::dlog!("login.apply: applied, but confirming the record failed: {message}");
        return emit_with_extra(
            &failure(COMMAND, "operation-failed", false, contract),
            json!({ "transaction_id": record.id, "status": "prepared" }),
            ExitCode::FAILURE,
        );
    }
    let changes: Vec<Value> = applied
        .iter()
        .map(|surface| {
            json!({
                "surface": surface.id,
                "role": surface.role,
                "change": surface.change.id(),
                "applied": surface.error.is_none(),
                "kept": surface.kept,
            })
        })
        .collect();
    let data = json!({
        "transaction_id": record.id,
        "plan_id": record.plan_id,
        "action": action,
        "changes": changes,
        "applied": applied.len() - failed.len(),
        "failed": failed.len(),
    });
    if failed.is_empty() && recipe_error.is_none() && marker_error.is_none() {
        emit(&success(COMMAND, data, contract), ExitCode::SUCCESS)
    } else {
        // A partial apply (or metadata persistence failure) is a failure that
        // still has a transaction id, because the surfaces that DID change are
        // recorded and can be rolled back.
        //
        // The id travels IN THE DOCUMENT, not on stderr. Machine mode promises
        // stdout carries the answer and stderr is empty, and the conformance
        // suite enforces that, so a hint printed there would break a caller that
        // trusts the envelope. Contract 1 permits fields to be added, which is
        // what makes carrying it here possible without a contract bump.
        irlume_common::dlog!(
            "login.apply: {} surface(s) failed (recipe_error={}, marker_error={}); transaction {} can be rolled back",
            failed.len(),
            recipe_error.is_some(),
            marker_error.is_some(),
            record.id
        );
        // Which surfaces failed, and which irlume kept as they were, rides
        // along the same way: the per-surface results the success document
        // has, so a caller can name the refused surface.
        emit_with_extra(
            &failure(COMMAND, "operation-failed", false, contract),
            json!({
                "transaction_id": record.id,
                "failed": failed.len(),
                "changes": changes,
            }),
            ExitCode::FAILURE,
        )
    }
}

/// `irlume login verify --transaction-id ID --json`: is the machine still as
/// that transaction left it?
///
/// Read-only, and deliberately usable without root: a desktop asking "did my
/// change stick" should not need privilege to find out. Reading a record does,
/// though, since the store is root-only, so an unprivileged caller gets
/// `not-authorized` from the load rather than a wrong answer.
pub fn login_verify(args: &[String]) -> ExitCode {
    const COMMAND: &str = "login.verify";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    let Some(id) = valid_transaction_args(args, "verify", false) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    let record = match crate::logintx::Transaction::load(&id) {
        Ok(record) => record,
        Err(reason) => return emit_load_failure(COMMAND, reason, contract),
    };
    // Unknown is a status a newer engine wrote. This build cannot know what it
    // guarantees, so it is treated as cautiously as an unconfirmed one.
    let unconfirmed = !matches!(record.status, crate::logintx::TransactionStatus::Applied);
    let (surfaces, drifted) = verify_surfaces(&record);
    // A rollback that stopped partway left the surfaces it restored holding
    // their BEFORE content, which reads as drift here. Counting those would tell
    // an operator a rollback is unavailable when re-running it is exactly what
    // finishes the job, so they are excluded from the availability answer and
    // named instead.
    let restored = crate::logintx::rollback_progress(&record.id);
    let blocking = rollback_blockers_excluding(&record, &restored);
    emit(
        &success(
            COMMAND,
            json!({
                "transaction_id": record.id,
                "action": record.action,
                "plan_id": record.plan_id,
                // `prepared` means the writes were never confirmed: the process
                // stopped between persisting the before-states and recording the
                // result. The before-states are still usable, the after-digests
                // are not, so drift is not meaningful for such a record.
                // Reported as it is, not folded into "prepared": a consumer
                // meeting `unknown` is looking at a record from a newer engine,
                // which is a different thing to diagnose than an interrupted one.
                "status": match record.status {
                    crate::logintx::TransactionStatus::Applied => "applied",
                    crate::logintx::TransactionStatus::Prepared => "prepared",
                    crate::logintx::TransactionStatus::Unknown => "unknown",
                },
                "surfaces": surfaces,
                "drifted": drifted,
                // Whether a rollback would be accepted right now. Stated by the
                // engine so a consumer does not have to infer it from per-surface
                // states it may not recognise.
                // An unconfirmed record can still be rolled back, but only on
                // request: see login rollback --accept-unconfirmed.
                "rollback_available": !unconfirmed
                    && !blocking.any()
                    && !crate::nixos::host_is_nixos(),
                // Present only when a previous rollback stopped partway. A
                // consumer seeing it knows the drift below is irlume's own
                // work, not somebody's edit. Internal sidecar progress keys are
                // projected to clean public surface IDs.
                "already_restored": restored.public_view(),
            }),
            contract,
        ),
        ExitCode::SUCCESS,
    )
}

/// `irlume login rollback --transaction-id ID --apply --json`: put back what a
/// transaction changed.
///
/// Refuses unless every surface is still exactly as apply left it. Restoring a
/// file something else has edited since would revert a change this transaction
/// never made, so drift stops the whole rollback rather than skipping the
/// drifted surface: a half-rolled-back login stack is its own hazard.
///
/// Without `--apply` it reports what it would restore and touches nothing.
pub fn login_rollback(args: &[String]) -> ExitCode {
    const COMMAND: &str = "login.rollback";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    let Some(id) = valid_transaction_args(args, "rollback", true) else {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    };
    if let Some(refusal) = refuse_on_nixos(COMMAND, contract) {
        return refusal;
    }
    let will_apply = args.iter().any(|a| a == "--apply");
    // Restoring an unconfirmed record gives up the protection against reverting
    // somebody else's later edit, so it has to be asked for by name.
    let accept_unconfirmed = args.iter().any(|a| a == "--accept-unconfirmed");
    // Held across the precheck and every restore, for the same reason apply
    // holds it: the per-surface drift check and the write it authorises are two
    // moments, and another irlume process writing between them is exactly what
    // the check cannot see. A dry run writes nothing and does not take it.
    let _lock = if will_apply {
        if let Some(refusal) = require_root(COMMAND, contract) {
            return refusal;
        }
        match crate::pamwire::lock_pam() {
            Ok(lock) => Some(lock),
            Err(message) => {
                irlume_common::dlog!("login.rollback: refusing, cannot serialise: {message}");
                return emit(
                    &failure(COMMAND, "operation-failed", true, contract),
                    ExitCode::FAILURE,
                );
            }
        }
    } else {
        None
    };
    let record = match crate::logintx::Transaction::load(&id) {
        Ok(record) => record,
        Err(reason) => return emit_load_failure(COMMAND, reason, contract),
    };
    // Every surface is checked BEFORE any is written. A rollback that restored
    // three files and then met a fourth it must refuse would leave the stack in
    // a state neither the transaction nor the admin chose.
    // A `prepared` record never confirmed its writes, so its after-digests
    // cannot gate anything: every existing file would read as drift and rollback
    // would refuse exactly when recovery is most needed. Its before-states are
    // still the authority, so a restore IS possible, but it gives up the
    // protection against reverting somebody else's later edit. That trade is the
    // operator's to make, not something to do silently.
    if !matches!(record.status, crate::logintx::TransactionStatus::Applied) {
        if !accept_unconfirmed {
            irlume_common::dlog!(
                "login.rollback: {} is unconfirmed; needs --accept-unconfirmed",
                record.id
            );
            return emit(
                &failure(COMMAND, "unconfirmed-transaction", false, contract),
                ExitCode::FAILURE,
            );
        }
        if let Some(refusal) = rollback_token_refusal(COMMAND, &record, will_apply, contract) {
            return refusal;
        }
        return rollback_restore(COMMAND, &record, will_apply, contract, true);
    }
    let blockers = rollback_blockers(&record);
    if blockers.any() {
        irlume_common::dlog!(
            "login.rollback: refused; changed {:?}, unreadable {:?}",
            blockers.changed,
            blockers.unreadable
        );
        // A surface that cannot be READ is its own failure, not drift. Calling
        // it drift would send a consumer hunting for an edit nobody made.
        let code = if blockers.changed.is_empty() {
            "operation-failed"
        } else {
            "changed-since-apply"
        };
        return emit(&failure(COMMAND, code, false, contract), ExitCode::FAILURE);
    }
    if let Some(refusal) = rollback_token_refusal(COMMAND, &record, will_apply, contract) {
        return refusal;
    }
    rollback_restore(COMMAND, &record, will_apply, contract, false)
}

/// The refusal for a rollback that would strand a GNOME keyring token, asked
/// once the rollback is otherwise allowed. Restoring a stack from before an
/// enable removes the session line that delivers a token armed since, as a
/// disable would, and is refused the same way. Only an apply is checked: a
/// dry run writes nothing, and without root it cannot read the envelope
/// store.
fn rollback_token_refusal(
    command: &'static str,
    record: &crate::logintx::Transaction,
    will_apply: bool,
    contract: u32,
) -> Option<ExitCode> {
    if !will_apply {
        return None;
    }
    let restores = record
        .surfaces
        .iter()
        .map(|s| (std::path::Path::new(&s.path), s.before.as_deref()));
    match crate::pamwire::tokens_a_restore_strands(restores) {
        Ok(users) if users.is_empty() => None,
        Ok(users) => {
            irlume_common::dlog!(
                "login.rollback: refusing, keyring token armed for {}",
                users.join(", ")
            );
            Some(emit(
                &failure(command, "keyring-token-armed", false, contract),
                ExitCode::FAILURE,
            ))
        }
        Err(store) => {
            irlume_common::dlog!("login.rollback: refusing, envelope store: {store}");
            Some(emit(
                &failure(command, "operation-failed", false, contract),
                ExitCode::FAILURE,
            ))
        }
    }
}

fn valid_login_apply_args(args: &[String]) -> Option<(&'static str, String)> {
    if args.first().map(String::as_str) != Some("login")
        || args.get(1).map(String::as_str) != Some("apply")
    {
        return None;
    }
    let (mut action, mut plan, mut saw_json) = (None, None, false);
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--action" if action.is_none() => {
                action = match args.get(index + 1).map(String::as_str) {
                    Some("enable") => Some("enable"),
                    Some("disable") => Some("disable"),
                    _ => return None,
                };
                index += 2;
            }
            "--plan-id" if plan.is_none() => {
                let value = args.get(index + 1)?;
                if !crate::logintx::is_valid_id(value) {
                    return None;
                }
                plan = Some(value.clone());
                index += 2;
            }
            _ => return None,
        }
    }
    // The plan id is required. Applying without one would mean acting on
    // changes the consumer never saw.
    match (saw_json, action, plan) {
        (true, Some(action), Some(plan)) => Some((action, plan)),
        _ => None,
    }
}

fn valid_transaction_args(args: &[String], sub: &str, allow_apply: bool) -> Option<String> {
    if args.first().map(String::as_str) != Some("login")
        || args.get(1).map(String::as_str) != Some(sub)
    {
        return None;
    }
    let (mut id, mut saw_json, mut saw_apply) = (None, false, false);
    let mut saw_unconfirmed = false;
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--apply" if allow_apply && !saw_apply => {
                saw_apply = true;
                index += 1;
            }
            // Only meaningful where a restore can happen, so it is refused on
            // verify rather than accepted and ignored.
            "--accept-unconfirmed" if allow_apply && !saw_unconfirmed => {
                saw_unconfirmed = true;
                index += 1;
            }
            "--transaction-id" if id.is_none() => {
                let value = args.get(index + 1)?;
                if !crate::logintx::is_valid_id(value) {
                    return None;
                }
                id = Some(value.clone());
                index += 2;
            }
            _ => return None,
        }
    }
    if saw_json {
        id
    } else {
        None
    }
}

/// An exclusive per-user session, held for as long as the guard lives.
///
/// The contract promises one session per user. That is enforced with an
/// advisory lock on a file in a directory only the caller can write (see
/// [`session_dir`]) rather than a recorded process id: a lock is released by
/// the kernel when the holder exits for any reason, including a crash or a
/// kill, so a panel that dies mid-capture cannot leave a user unable to start
/// another session.
pub(crate) struct SessionGuard {
    id: String,
    // Held for its Drop, which closes the descriptor and releases the lock.
    _file: std::fs::File,
}

/// Why a session could not be taken.
///
/// Distinguished because they mean opposite things to a caller: another session
/// will finish, so retrying is right, while a runtime directory that cannot be
/// written will not fix itself and retrying is a spin. Reporting both as
/// `session-busy` told a consumer to keep trying against a permission error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRefusal {
    /// Another session for this user holds the lock.
    Busy,
    /// No directory qualifies for the lock, or the lock could not be created,
    /// opened or verified.
    Unavailable,
}

/// The session lock's file name inside the directory [`session_dir`] opens.
pub(crate) const SESSION_LOCK_NAME: &str = "machine-session.lock";

/// Where root keeps its session lock when it has no runtime directory of its
/// own, as under sudo, pkexec, a system unit or a cron job: a root-owned 0700
/// directory on the `/run` tmpfs, created on first use. The PAM lock
/// (`pamwire::lock_pam`) lives here too.
pub(crate) const ROOT_SESSION_DIR: &str = "/run/irlume";

/// Emit a Contract 1 JSON error envelope for an invocation targeting a machine
/// command that carried non-UTF-8 OS arguments (honoring `--contract` when
/// present so unsupported contracts still return `unsupported-contract`).
pub fn emit_non_utf8_usage_error(command: &'static str, lossy_args: &[String]) -> ExitCode {
    let contract = match negotiate(lossy_args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(command, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(command, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    emit(
        &failure(command, "usage-error", false, contract),
        ExitCode::from(2),
    )
}

impl SessionGuard {
    pub(crate) fn acquire() -> std::result::Result<Self, SessionRefusal> {
        // The effective uid owns what this process creates, so it is the one
        // the directory and the lock are checked against.
        // SAFETY: geteuid cannot fail and touches no memory.
        let uid = unsafe { libc::geteuid() };
        // Root must never trust inherited caller environment variables such as
        // `XDG_RUNTIME_DIR` (e.g. under `sudo -E`); always use `ROOT_SESSION_DIR`.
        let runtime_dir = if uid == 0 {
            None
        } else {
            std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from)
        };
        Self::acquire_in(runtime_dir.as_deref(), uid, root_session_dir(uid))
    }

    /// [`Self::acquire`] with the runtime directory, the caller's uid and the
    /// fallback directory passed in, so tests can use a sandbox for each.
    pub(crate) fn acquire_in(
        runtime_dir: Option<&std::path::Path>,
        uid: u32,
        fallback: Option<&std::path::Path>,
    ) -> std::result::Result<Self, SessionRefusal> {
        let dir = session_dir(runtime_dir, uid, fallback).ok_or(SessionRefusal::Unavailable)?;
        let file = open_session_lock(&dir, uid)?;
        Ok(Self {
            id: random_id(),
            _file: file,
        })
    }
}

/// The fallback directory for `uid` when its runtime directory cannot be used:
/// [`ROOT_SESSION_DIR`] for root and none for anyone else. A shared location
/// such as `/tmp` is never used, because any account can create entries there
/// before the caller does.
fn root_session_dir(uid: u32) -> Option<&'static std::path::Path> {
    (uid == 0).then(|| std::path::Path::new(ROOT_SESSION_DIR))
}

/// Validate a canonical absolute directory path (no empty segments, no trailing
/// slash, no `.` or `..`, no interior NULs) and return its path segments.
fn strict_abs_segments(path: &std::path::Path) -> Option<Vec<&std::ffi::OsStr>> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' || bytes.ends_with(b"/") || bytes.contains(&0) {
        return None;
    }
    let mut parts = Vec::new();
    for segment in bytes[1..].split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return None;
        }
        parts.push(std::ffi::OsStr::from_bytes(segment));
    }
    (!parts.is_empty()).then_some(parts)
}

/// Opens the directory that holds the session lock, or `None` when there is
/// no usable one.
///
/// For non-root callers, the runtime directory is used when it is a canonical
/// absolute path with no symlink ancestors, owned by `uid`, and private
/// (`mode & 0o077 == 0`), as systemd creates `/run/user/<uid>`. For `uid == 0`,
/// `XDG_RUNTIME_DIR` is ignored and `fallback` (`/run/irlume`) is always used
/// (created at `0o700` via `mkdirat` after walking ancestors with `O_NOFOLLOW`).
fn session_dir(
    runtime_dir: Option<&std::path::Path>,
    uid: u32,
    fallback: Option<&std::path::Path>,
) -> Option<std::fs::File> {
    use std::os::unix::fs::MetadataExt as _;
    // Root always ignores XDG_RUNTIME_DIR and uses its dedicated fallback.
    if uid != 0 {
        let runtime = runtime_dir
            .filter(|dir| dir.is_absolute())
            .and_then(|dir| owned_dir(dir, uid));
        if runtime.is_some() {
            return runtime;
        }
    }
    let fallback = fallback?;
    let parts = strict_abs_segments(fallback)?;
    let (leaf, parents) = parts.split_last()?;
    let parent = crate::fs_walk::open_dir_nofollow(
        parents,
        crate::fs_walk::LeafMode::Path,
        crate::fs_walk::MissingDir::Fail,
        |_, _| (),
        |_, meta| meta.is_dir().then_some(()).ok_or(()),
    )
    .ok()?;
    let (dir, _) = crate::fs_walk::open_child_dir_nofollow(
        &parent,
        leaf,
        crate::fs_walk::LeafMode::ReadOnly,
        crate::fs_walk::MissingDir::Create(0o700),
    )
    .ok()?;
    let meta = dir.metadata().ok()?;
    (meta.is_dir() && meta.uid() == uid && (meta.mode() & 0o077) == 0).then_some(dir)
}

/// `path` opened as a directory after walking every ancestor from `/` with
/// `O_PATH | O_NOFOLLOW` (allowing search-only `0711` parent directories),
/// rejecting trailing slashes, `.`, `..`, and symlink ancestors, and requiring
/// ownership by `uid` with private permissions (`mode & 0o077 == 0`).
fn owned_dir(path: &std::path::Path, uid: u32) -> Option<std::fs::File> {
    use std::os::unix::fs::MetadataExt as _;
    let parts = strict_abs_segments(path)?;
    crate::fs_walk::open_dir_nofollow(
        &parts,
        crate::fs_walk::LeafMode::ReadOnly,
        crate::fs_walk::MissingDir::Fail,
        |_, _| (),
        |step, meta| {
            if !meta.is_dir() {
                return Err(());
            }
            if step.is_leaf && (meta.uid() != uid || (meta.mode() & 0o077) != 0) {
                return Err(());
            }
            Ok(())
        },
    )
    .ok()
}

/// Opens the session lock inside `dir`, creating it at 0600 if it is missing,
/// and keeps it only when it is a regular file owned by `uid`.
///
/// The name is resolved through the open directory descriptor, so the lock
/// lands in the directory [`owned_dir`] checked even if the path that named it
/// has changed since. `O_NOFOLLOW` refuses a symlink at the lock's name, and
/// `O_NONBLOCK` keeps a FIFO there from stalling the open. After locking, the
/// descriptor must still name the current file, or a stale opener could
/// replace a newer session's lock or accept an unlinked private lock.
fn open_session_lock(
    dir: &std::fs::File,
    uid: u32,
) -> std::result::Result<std::fs::File, SessionRefusal> {
    open_session_lock_with(dir, uid, || {})
}

/// Keep the open-to-lock boundary observable for deterministic concurrency tests.
fn open_session_lock_with(
    dir: &std::fs::File,
    uid: u32,
    before_lock: impl FnOnce(),
) -> std::result::Result<std::fs::File, SessionRefusal> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    let path = format!("/proc/self/fd/{}/{SESSION_LOCK_NAME}", dir.as_raw_fd());
    let open = |create_new: bool| {
        let mut options = std::fs::OpenOptions::new();
        options
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        if create_new {
            options.create_new(true);
        } else {
            options.create(true).truncate(false);
        }
        options.open(&path)
    };
    let owned = |file: &std::fs::File| {
        file.metadata()
            .ok()
            .filter(|meta| meta.is_file() && meta.uid() == uid)
            .ok_or(SessionRefusal::Unavailable)
    };
    let file = open(false).map_err(|_| SessionRefusal::Unavailable)?;
    let meta = owned(&file)?;
    before_lock();
    lock_exclusive(&file)?;
    let current = std::fs::symlink_metadata(&path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            SessionRefusal::Busy
        } else {
            SessionRefusal::Unavailable
        }
    })?;
    if (current.dev(), current.ino()) != (meta.dev(), meta.ino()) {
        return Err(SessionRefusal::Busy);
    }
    if meta.mode() & 0o077 == 0 {
        return Ok(file);
    }
    // Earlier builds created the lock under the umask. A group or other
    // reader may already hold a descriptor to it, which a mode change does
    // not revoke, so the lock is replaced while this process holds it: a run
    // still using it (an earlier build's, say) makes this one busy above, and
    // the new owner-only file is locked before the old lock is let go. The
    // checked directory is one no other account can create a file in.
    std::fs::remove_file(&path).map_err(|_| SessionRefusal::Unavailable)?;
    let replaced = match open(true) {
        Ok(replaced) => replaced,
        // Another run of this account created it after the unlink.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(SessionRefusal::Busy)
        }
        Err(_) => return Err(SessionRefusal::Unavailable),
    };
    let meta = owned(&replaced)?;
    if meta.mode() & 0o077 != 0 {
        return Err(SessionRefusal::Unavailable);
    }
    lock_exclusive(&replaced)?;
    drop(file);
    Ok(replaced)
}

/// Take the session lock on `file` without waiting. Held elsewhere is the
/// ordinary, retryable case; any other failure is the lock mechanism
/// failing, and telling a consumer to retry that would spin.
fn lock_exclusive(file: &std::fs::File) -> std::result::Result<(), SessionRefusal> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: fd is owned by `file` and outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    Err(if errno == Some(libc::EWOULDBLOCK) {
        SessionRefusal::Busy
    } else {
        SessionRefusal::Unavailable
    })
}

pub(crate) const CAMERA_BUSY_MESSAGE: &str =
    "Camera busy. Close any app using the camera, then retry.";

/// Verification only: no PAM surface or credential release (ADR-0046).
/// Falls back once to legacy `Request::Authenticate` when talking to an older
/// daemon that answers `Error("bad request")`, sharing one monotonic deadline
/// across both attempts so the fallback cannot start a fresh reply budget.
fn auth_test_request(user: String) -> std::io::Result<Response> {
    auth_test_request_with_budget(user, Duration::from_secs(120))
}

fn auth_test_request_with_budget(user: String, budget: Duration) -> std::io::Result<Response> {
    let deadline = std::time::Instant::now()
        .checked_add(budget)
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid reply budget")
        })?;
    let reply = irlume_common::client::request_before_deadline(
        &Request::VerifyTest {
            guidance: false,
            extended_guidance: false,
            user: user.clone(),
            structured_errors: true,
        },
        deadline,
    )?;
    if matches!(&reply, Response::Error(msg) if msg == "bad request") {
        return irlume_common::client::request_before_deadline(
            &Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                brightness_boost_opt_in: false,
                user,
                service: None,
                intent_confirmation: None,
                structured_errors: true,
            },
            deadline,
        );
    }
    Ok(reply)
}

/// `irlume auth test --events=jsonl`: does the claimed user's live face match
/// their own enrolment?
///
/// Verification against one claimed account, never identification. It answers
/// with a verdict and releases nothing: `Request::VerifyTest` (falling back to
/// `Authenticate` on older daemons) returns a decision matching the active
/// camera's hardware tier, while credential release is a separate privileged
/// path this command does not touch. It also cannot alter a profile or a
/// threshold, because it sends no request that could.
///
/// The match score is deliberately NOT reported. A caller that can see a
/// continuous score can hill-climb against it, tuning a presentation until it
/// crosses the threshold, which turns a diagnostic into an oracle. `granted`
/// and `live` are the two facts a settings panel needs, and the reason is a
/// stable code derived from them rather than daemon prose.
pub fn auth_test(args: &[String]) -> ExitCode {
    const COMMAND: &str = "auth.test";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    if !valid_auth_test_args(args) {
        // A usage error is reported as a single document, not as a stream. The
        // stream has not started, and a consumer that mis-invoked the command
        // gets the same shape every other refusal uses.
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let user = crate::user_arg(args);

    // Both of these happen BEFORE the stream begins, and the contract is explicit
    // about that boundary: a refusal before the stream is a single document with
    // exit 2, while exit 1 means the stream started and then failed. Returning 1
    // here told a consumer a capture had begun and died when nothing had run, and
    // `session-busy` is precisely the case a caller retries on.
    let session = match SessionGuard::acquire() {
        Ok(session) => session,
        Err(SessionRefusal::Busy) => {
            return emit(
                &failure(COMMAND, "session-busy", true, contract),
                ExitCode::from(2),
            )
        }
        Err(SessionRefusal::Unavailable) => {
            return emit(
                &failure_with_message(
                    COMMAND,
                    "operation-failed",
                    false,
                    Some(SESSION_UNAVAILABLE_MESSAGE),
                    contract,
                ),
                ExitCode::from(2),
            )
        }
    };
    let mut stream = EventStream::new(COMMAND, contract, session.id.clone());
    // The account is not echoed back. Machine output does not carry usernames,
    // and the caller supplied it, so repeating it would add a name to a stream
    // a desktop may log without adding anything the caller does not know.
    stream.progress("started", json!({ "operation": "auth-test" }));
    stream.progress("capturing", json!({}));

    let response = if args.iter().any(|arg| arg == "--guidance=detailed") {
        irlume_common::client::verify_with_detailed_guidance(
            user,
            Duration::from_secs(120),
            |state| {
                let (hint, coaching) = match state {
                    irlume_common::AuthGuidance::LookTowardCamera => {
                        (Some("look-toward-camera"), Some("look-toward-camera"))
                    }
                    irlume_common::AuthGuidance::MoveCloser => {
                        (Some("look-toward-camera"), Some("move-closer"))
                    }
                    irlume_common::AuthGuidance::MoveFarther => {
                        (Some("look-toward-camera"), Some("move-farther"))
                    }
                    irlume_common::AuthGuidance::CenterFace => {
                        (Some("look-toward-camera"), Some("center-face"))
                    }
                    irlume_common::AuthGuidance::TooBright => {
                        (Some("look-toward-camera"), Some("too-bright"))
                    }
                    irlume_common::AuthGuidance::TooDark => {
                        (Some("look-toward-camera"), Some("too-dark"))
                    }
                    irlume_common::AuthGuidance::SingleFaceOnly => {
                        (Some("look-toward-camera"), Some("single-face-only"))
                    }
                    irlume_common::AuthGuidance::HoldStill => {
                        (Some("look-toward-camera"), Some("hold-still"))
                    }
                    irlume_common::AuthGuidance::Clear => (None, None),
                    irlume_common::AuthGuidance::Unknown => return,
                };
                stream.progress("guidance", json!({ "hint": hint, "coaching": coaching }));
            },
        )
    } else if args.iter().any(|arg| arg == "--guidance") {
        irlume_common::client::verify_with_guidance(user, Duration::from_secs(120), |state| {
            let hint = match state {
                irlume_common::AuthGuidance::LookTowardCamera => Some("look-toward-camera"),
                irlume_common::AuthGuidance::Clear => None,
                _ => return,
            };
            stream.progress("guidance", json!({ "hint": hint }));
        })
    } else {
        auth_test_request(user)
    };
    match response {
        Ok(Response::AuthResult {
            granted,
            live,
            declined_by_gesture,
            refused_by_policy,
            tier,
            cause,
            ..
        }) => {
            if !granted {
                if let Some((code, retryable)) = auth_operational_error(cause) {
                    return stream.fail(code, retryable);
                }
            }
            let effective_policy = refused_by_policy
                || matches!(
                    cause,
                    Some(
                        irlume_common::OutcomeCause::Policy
                            | irlume_common::OutcomeCause::MethodNotAvailable
                            | irlume_common::OutcomeCause::RetryThrottled
                    )
                );
            stream.finish(
                "result",
                auth_test_result_data(granted, live, declined_by_gesture, effective_policy, tier),
                // A refusal is a successful test that answered "no". The command
                // failing and the face not matching are different things, and a
                // consumer must be able to tell them apart.
                ExitCode::SUCCESS,
            )
        }
        Ok(Response::OperationError {
            code, retryable, ..
        }) => {
            let published = error_code(code);
            stream.fail_with_message(published, retryable, camera_error_message(published))
        }
        // Daemon prose is not inspected; see `profiles_list`.
        Ok(Response::Error(_)) => stream.fail("operation-failed", false),
        Ok(_) => stream.fail("protocol-error", false),
        Err(error) => {
            let (code, retryable, message) = classify_auth_test_failure(&error);
            stream.fail_with_message(code, retryable, message)
        }
    }
}

/// Map non-verdict operational `OutcomeCause` values returned inside a denied
/// `Response::AuthResult` to a Contract 1 stream failure `(code, retryable)`
/// instead of misreporting a missing camera or setup failure as `"not-live"`.
fn auth_operational_error(
    cause: Option<irlume_common::OutcomeCause>,
) -> Option<(&'static str, bool)> {
    use irlume_common::OutcomeCause as C;
    match cause? {
        C::CameraInUse => Some(("camera-busy", true)),
        C::StartupTimedOut => Some(("startup-timed-out", true)),
        C::TimedOut => Some(("deadline-expired", true)),
        C::DaemonStarting => Some(("daemon-unavailable", true)),
        C::CameraUnavailable
        | C::SetupUnavailable
        | C::NotEnrolledOnThisCamera
        | C::PrivacyShutter
        | C::LidClosed
        | C::CaptureBlocked
        | C::Cancelled
        | C::Configuration
        | C::Other => Some(("operation-failed", false)),
        // Face verdicts, policy refusals, and unknown causes stay on the result
        // path handled by `auth_test_result_data`.
        C::NoFace
        | C::LivenessRefused
        | C::BelowThreshold
        | C::Policy
        | C::MethodNotAvailable
        | C::RetryThrottled
        | C::Unknown => None,
    }
}

/// A stable reason code for an authentication verdict.
///
/// Derived from the two booleans the daemon already returns, never from its
/// prose. That keeps a reworded daemon message from becoming a breaking API
/// change, which is the same rule the single-document commands follow.
/// Why a refusal happened, at a granularity `reason` cannot express.
///
/// `reason` has three published values and a schema that pins them, so it cannot
/// learn a fourth inside this contract. It also cannot tell the truth about a
/// POLICY refusal: the configured method being fingerprint, the rate limiter, a
/// configuration error, or an older daemon's convenience-tier/biopolicy gate
/// all answer `granted: false, live: false`, which `reason` reports as
/// `not-live`, telling a desktop the user's face looked fake when no face was
/// ever examined. Legacy daemon cancellations had the same problem.
///
/// Added as a NEW field rather than a new `reason` value, which is what the
/// contract allows: a consumer written against contract 1 keeps reading `reason`
/// exactly as before, and one that wants the distinction reads this.
fn auth_refusal(
    granted: bool,
    live: bool,
    declined_by_gesture: bool,
    refused_by_policy: bool,
) -> Option<&'static str> {
    if granted {
        return None;
    }
    if refused_by_policy {
        return Some("policy");
    }
    if declined_by_gesture {
        return Some("declined");
    }
    Some(if live { "no-match" } else { "not-live" })
}

fn auth_reason(granted: bool, live: bool) -> &'static str {
    match (granted, live) {
        (true, _) => "granted",
        (false, false) => "not-live",
        (false, true) => "no-match",
    }
}

fn auth_tier_label(tier: Option<irlume_common::AuthTier>) -> Option<&'static str> {
    match tier {
        Some(irlume_common::AuthTier::Secure) => Some("secure"),
        Some(irlume_common::AuthTier::Convenience) => Some("convenience"),
        Some(irlume_common::AuthTier::Unknown) | None => None,
    }
}

/// Build the Contract 1 `auth.test` terminal result payload, omitting optional
/// properties (`refusal` on grants, `tier` when absent or unknown) so strict
/// JSON Schema validation passes without nullable enum values.
fn auth_test_result_data(
    granted: bool,
    live: bool,
    declined_by_gesture: bool,
    refused_by_policy: bool,
    tier: Option<irlume_common::AuthTier>,
) -> serde_json::Value {
    let mut data = serde_json::Map::new();
    data.insert("granted".into(), json!(granted));
    data.insert("live".into(), json!(live));
    data.insert("reason".into(), json!(auth_reason(granted, live)));
    if let Some(refusal) = auth_refusal(granted, live, declined_by_gesture, refused_by_policy) {
        data.insert("refusal".into(), json!(refusal));
    }
    if let Some(tier) = auth_tier_label(tier) {
        data.insert("tier".into(), json!(tier));
    }
    serde_json::Value::Object(data)
}

fn valid_auth_test_args(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("auth")
        || args.get(1).map(String::as_str) != Some("test")
    {
        return false;
    }
    let mut saw_events = false;
    let mut saw_guidance = false;
    let mut saw_user = false;
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--events=jsonl" if !saw_events => {
                saw_events = true;
                index += 1;
            }
            "--guidance" | "--guidance=detailed" if !saw_guidance => {
                saw_guidance = true;
                index += 1;
            }
            // Preview is a separate capability that this build does not
            // advertise. Refusing it is the honest answer; accepting and
            // ignoring it would let a consumer believe frames were suppressed
            // by policy when they were never implemented.
            arg if arg.starts_with("--preview") => return false,
            "--user" if !saw_user => {
                saw_user = true;
                let Some(user) = args.get(index + 1) else {
                    return false;
                };
                if user.is_empty() || user.starts_with('-') {
                    return false;
                }
                index += 2;
            }
            _ => return false,
        }
    }
    saw_events
}

pub fn profiles_list(args: &[String]) -> ExitCode {
    const COMMAND: &str = "profiles.list";
    // Negotiate first: an unsupported contract is refused before the daemon is
    // contacted at all.
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    let args = &without_contract(args);
    if !valid_profiles_list_args(args) {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    let user = crate::user_arg(args);
    // Ask for typed failures. An older daemon ignores the field and answers
    // with prose, which the `Response::Error` arm below still maps.
    match crate::daemon_request(&Request::ListProfiles {
        user,
        structured_errors: true,
        handles: false,
        report_backend_generation: false,
    }) {
        Ok(Response::Enrollment {
            profiles,
            require_eyes_open,
            ..
        }) => emit(
            &success(
                COMMAND,
                profiles_data(profiles, require_eyes_open),
                contract,
            ),
            ExitCode::SUCCESS,
        ),
        Ok(Response::OperationError {
            code, retryable, ..
        }) => emit(
            &failure(COMMAND, error_code(code), retryable, contract),
            ExitCode::FAILURE,
        ),
        // An older daemon predates the typed variant and answers with prose.
        // Its text is deliberately not inspected: matching on daemon wording
        // would make a message change a breaking API change.
        Ok(Response::Error(_)) => emit(
            &failure(COMMAND, "operation-failed", false, contract),
            ExitCode::FAILURE,
        ),
        Ok(_) => emit(
            &failure(COMMAND, "protocol-error", false, contract),
            ExitCode::FAILURE,
        ),
        Err(_) => emit(
            &failure(COMMAND, "daemon-unavailable", true, contract),
            ExitCode::FAILURE,
        ),
    }
}

fn valid_profiles_list_args(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("profiles")
        || args.get(1).map(String::as_str) != Some("list")
    {
        return false;
    }
    let mut saw_json = false;
    let mut saw_user = false;
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" if !saw_json => {
                saw_json = true;
                index += 1;
            }
            "--user" if !saw_user => {
                saw_user = true;
                let Some(user) = args.get(index + 1) else {
                    return false;
                };
                if user.is_empty() || user.starts_with('-') {
                    return false;
                }
                index += 2;
            }
            _ => return false,
        }
    }
    saw_json
}

/// `irlume models list --json`: per-pipeline-stage model report (#276).
///
/// Each stage's model CANDIDATE — the file this process's search order lands
/// on, with its origin and whether it opened as a regular file — plus whether
/// the stage is open to third-party models (it is not, since ADR-0015), and
/// for the PAD stage the built-in cue marker. Needs no daemon, so it still
/// answers when the daemon will
/// not start. It deliberately does not say "active": the daemon's service
/// unit (or an administrator's drop-in) sets its own environment, which this
/// process cannot observe, so an authoritative loaded-model report can only
/// ever come from the daemon itself.
pub fn models_list(args: &[String]) -> ExitCode {
    const COMMAND: &str = "models.list";
    let contract = match negotiate(args) {
        Contract::Agreed(v) => v,
        Contract::Malformed => {
            return emit(
                &failure(COMMAND, "usage-error", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
        Contract::Unsupported => {
            return emit(
                &failure(COMMAND, "unsupported-contract", false, CONTRACT_DEFAULT),
                ExitCode::from(2),
            )
        }
    };
    if without_contract(args) != ["models", "list", "--json"] {
        return emit(
            &failure(COMMAND, "usage-error", false, contract),
            ExitCode::from(2),
        );
    }
    emit(
        &success(COMMAND, models_list_data(), contract),
        ExitCode::SUCCESS,
    )
}

fn models_list_data() -> Value {
    // The SHIPPED pipeline stages and where each model file resolved. The
    // third-party tier is gone with the BYOM lane (ADR-0015), but this is a
    // CONTRACT-1 shape: `open` stays (false on every stage, which is now
    // simply true — no stage accepts third-party models), the PAD row stays
    // with its built-in candidate, and `third_party` objects are absent
    // exactly as the schema requires for closed stages.
    let mut stages: Vec<Value> = crate::models::stage_statuses()
        .into_iter()
        .map(|s| {
            let candidate = match (s.file, &s.resolved) {
                (None, _) => json!({ "origin": "built-in" }),
                (Some(file), Some(c)) => json!({
                    "file": file,
                    "observed": true,
                    "readable": c.readable,
                    "origin": c.origin,
                    "path": c.path.display().to_string(),
                }),
                (Some(file), None) => json!({
                    "file": file,
                    "observed": false,
                }),
            };
            json!({
                "stage": s.stage,
                "open": false,
                "required": s.required,
                "candidate": candidate,
            })
        })
        .collect();
    stages.push(json!({
        "stage": "pad",
        "open": false,
        "required": false,
        "candidate": { "origin": "built-in" },
    }));
    json!({ "stages": stages })
}

fn profiles_data(profiles: Vec<ProfileSummary>, _require_eyes_open: bool) -> Value {
    // The current enrollment store identifies profiles and scans by their
    // names. Do not falsely present those names as opaque stable IDs. A later
    // contract capability can add mutation-safe IDs after the store owns them.
    let profiles = profiles
        .into_iter()
        .map(|profile| {
            // Per-recognizer counts, and which recognizer is loaded, so a
            // consumer can say which templates are live right now (#288).
            // A profile can hold several recognizers' templates, and only
            // the loaded one's can match; "scans" alone cannot say that.
            //
            // A daemon older than 0.9.0 never sends the counts, and they arrive
            // as an empty map. Rendering that as `"recognizers": []` next to ten
            // scans claims no recognizer can match this profile, which is the
            // "unknown is not zero" mistake this file's own contract forbids and
            // would invite a consumer to prompt for re-enrollment. A 0.9.0
            // daemon always populates the map for a profile that has scans
            // (untagged ones count under the legacy space), so empty-with-scans
            // means only that nobody told us: omit the key instead.
            let live = profile.live_recognizer.clone();
            let recognizers = (!profile.scans_by_recognizer.is_empty() || profile.scans.is_empty())
                .then(|| {
                    profile
                        .scans_by_recognizer
                        .iter()
                        .map(|(space, count)| {
                            json!({
                                "space": space,
                                "scans": count,
                                "live": live.as_deref() == Some(space.as_str()),
                            })
                        })
                        .collect::<Vec<_>>()
                });
            let mut obj = json!({
                "display_name": profile.name,
                "scans": profile.scans.into_iter().map(|name| {
                    json!({ "display_name": name })
                }).collect::<Vec<_>>(),
            });
            if let Some(recognizers) = recognizers {
                obj["recognizers"] = json!(recognizers);
            }
            if let Some(ir) = profile.ir {
                obj["ir"] = json!(ir);
            }
            if let Some(coverage) = profile.coverage {
                obj["coverage"] = json!(coverage);
            }
            obj
        })
        .collect::<Vec<_>>();
    json!({
        "profiles": profiles,
        // FROZEN at false for contract 1. Old daemons may still report true;
        // the retired policy is not part of the current machine semantics.
        "require_eyes_open": false,
        // FROZEN at false for contract 1. The blink gate this reported was
        // retired (ADR-0002), but the field was published in the contract-1
        // schema as REQUIRED, and MACHINE-API.md promises no documented field
        // is removed within a contract version: a consumer deserialising with
        // the pinned schema rejects a document that drops it. It leaves with
        // contract 2.
        "require_challenge": false
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn deadline_expired_maps_to_its_published_code() {
        assert_eq!(
            error_code(OperationErrorCode::DeadlineExpired),
            "deadline-expired"
        );
        assert_eq!(
            error_code(OperationErrorCode::StartupTimedOut),
            "startup-timed-out"
        );
        // The daemon's exhausted enrollment wait keeps the machine contract's
        // existing code (ADR-0029 amendment 2026-12-19).
        assert_eq!(
            error_code(OperationErrorCode::EnrollmentWaitExhausted),
            "operation-failed"
        );
    }

    #[test]
    fn every_published_error_code_carries_an_action_message() {
        let published = [
            "camera-busy",
            "startup-timed-out",
            "not-authorized",
            "operation-failed",
            "deadline-expired",
            "usage-error",
            "protocol-error",
            "daemon-unavailable",
            "keyring-token-armed",
            "unsupported-platform",
        ];
        for code in published {
            let msg = error_message(code);
            assert!(
                msg.is_some_and(|m| !m.is_empty() && m.ends_with('.')),
                "code {code} needs a non-empty action message ending with a period"
            );
        }
    }

    #[test]
    fn unknown_codes_carry_no_message_rather_than_a_wrong_one() {
        assert!(error_message("some-future-code").is_none());
    }

    #[test]
    fn profile_ir_machine_data_preserves_reported_counts_and_omits_unknown() {
        let old: ProfileSummary = serde_json::from_str(r#"{"name":"P","scans":["s"]}"#).unwrap();
        let absent = profiles_data(vec![old.clone()], false);
        assert!(absent["profiles"][0].get("ir").is_none());
        let mut p = old;
        p.ir = Some(irlume_common::ProfileIrSummary {
            compatible_scans: 2,
            unknown_scans: 1,
            calibration_withheld: true,
            ..Default::default()
        });
        let expected = serde_json::to_value(&p.ir).unwrap();
        assert_eq!(profiles_data(vec![p], false)["profiles"][0]["ir"], expected);
    }

    /// A refusal that never looked at a face must not be reported as a liveness
    /// verdict.
    ///
    /// The configured method, the RGB-only tier, the biopolicy gate and the rate
    /// limiter all answer `granted: false, live: false`, and `reason` has three
    /// published values with no room for a fourth, so every one of them read as
    /// `not-live`: a desktop told the user their face looked fake when nothing
    /// had examined it. `reason` keeps its meaning; `refusal` carries the truth.
    #[test]
    fn a_policy_refusal_is_not_reported_as_a_liveness_verdict() {
        // Granted: no refusal at all.
        assert_eq!(auth_refusal(true, true, false, false), None);

        // Policy, which the daemon flags before any capture. `reason` still says
        // not-live, because its values are published and fixed.
        assert_eq!(auth_refusal(false, false, false, true), Some("policy"));
        assert_eq!(auth_reason(false, false), "not-live");

        // A deliberate decline is its own thing, not a spoof verdict.
        assert_eq!(auth_refusal(false, false, true, false), Some("declined"));

        // The two verdicts that DID look at a face keep their meaning.
        assert_eq!(auth_refusal(false, true, false, false), Some("no-match"));
        assert_eq!(auth_refusal(false, false, false, false), Some("not-live"));

        // Policy wins over a gesture flag: it refused before the watch could run.
        assert_eq!(auth_refusal(false, false, true, true), Some("policy"));
    }

    #[test]
    fn auth_test_result_data_omits_refusal_on_grant_and_forwards_known_tiers() {
        use irlume_common::AuthTier;

        let secure_grant = auth_test_result_data(true, true, false, false, Some(AuthTier::Secure));
        assert_eq!(
            secure_grant,
            json!({
                "granted": true,
                "live": true,
                "reason": "granted",
                "tier": "secure",
            })
        );
        assert!(secure_grant.get("refusal").is_none());

        let conv_grant =
            auth_test_result_data(true, true, false, false, Some(AuthTier::Convenience));
        assert_eq!(
            conv_grant,
            json!({
                "granted": true,
                "live": true,
                "reason": "granted",
                "tier": "convenience",
            })
        );
        assert!(conv_grant.get("refusal").is_none());

        for omitted in [None, Some(AuthTier::Unknown)] {
            let grant = auth_test_result_data(true, true, false, false, omitted);
            assert_eq!(
                grant,
                json!({
                    "granted": true,
                    "live": true,
                    "reason": "granted",
                })
            );
            assert!(grant.get("refusal").is_none());
            assert!(grant.get("tier").is_none());
        }

        let policy_deny = auth_test_result_data(false, false, false, true, None);
        assert_eq!(
            policy_deny,
            json!({
                "granted": false,
                "live": false,
                "reason": "not-live",
                "refusal": "policy",
            })
        );
        assert!(policy_deny.get("tier").is_none());

        let live_no_match =
            auth_test_result_data(false, true, false, false, Some(AuthTier::Convenience));
        assert_eq!(
            live_no_match,
            json!({
                "granted": false,
                "live": true,
                "reason": "no-match",
                "refusal": "no-match",
                "tier": "convenience",
            })
        );
    }

    #[test]
    fn auth_test_request_falls_back_to_authenticate_on_bad_request() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = std::path::PathBuf::from(format!("/tmp/irlume-atf-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let mut line1 = String::new();
            BufReader::new(&first).read_line(&mut line1).unwrap();
            assert!(matches!(
                serde_json::from_str::<Request>(&line1).unwrap(),
                Request::VerifyTest {
                    guidance: false,
                    extended_guidance: false,
                    structured_errors: true,
                    ref user,
                } if user == "alice"
            ));
            first.write_all(b"{\"Error\":\"bad request\"}\n").unwrap();

            let (mut second, _) = listener.accept().unwrap();
            let mut line2 = String::new();
            BufReader::new(&second).read_line(&mut line2).unwrap();
            assert!(matches!(
                serde_json::from_str::<Request>(&line2).unwrap(),
                Request::Authenticate {
                    guidance: false,
                    extended_guidance: false,
                    brightness_boost_opt_in: false,
                    structured_errors: true,
                    ref user,
                    service: None,
                    intent_confirmation: None,
                } if user == "alice"
            ));
            second
                .write_all(
                    b"{\"AuthResult\":{\"granted\":true,\"score\":0.95,\"live\":true,\"reason\":\"ok\"}}\n",
                )
                .unwrap();
        });

        let reply = auth_test_request("alice".into());
        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();

        assert!(matches!(
            reply,
            Ok(Response::AuthResult {
                granted: true,
                live: true,
                tier: None,
                ..
            })
        ));
    }

    #[test]
    fn auth_test_request_fallback_shares_the_original_deadline() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{mpsc, Arc};

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = std::path::PathBuf::from(format!("/tmp/irlume-atd-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &path);

        let fallback_seen = Arc::new(AtomicBool::new(false));
        let fallback_seen_srv = Arc::clone(&fallback_seen);
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let mut line1 = String::new();
            BufReader::new(&first).read_line(&mut line1).unwrap();
            std::thread::sleep(Duration::from_millis(450));
            first.write_all(b"{\"Error\":\"bad request\"}\n").unwrap();

            let (second, _) = listener.accept().unwrap();
            let mut line2 = String::new();
            BufReader::new(&second).read_line(&mut line2).unwrap();
            assert!(matches!(
                serde_json::from_str::<Request>(&line2).unwrap(),
                Request::Authenticate {
                    guidance: false,
                    service: None,
                    ..
                }
            ));
            fallback_seen_srv.store(true, Ordering::SeqCst);
            // Hold the fallback connection open without replying until client times out.
            let _ = done_rx.recv_timeout(Duration::from_secs(3));
            drop(second);
        });

        let started = std::time::Instant::now();
        let reply = auth_test_request_with_budget("alice".into(), Duration::from_millis(800));
        let elapsed = started.elapsed();
        drop(done_tx);

        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();

        assert!(
            fallback_seen.load(Ordering::SeqCst),
            "fallback Authenticate request must reach the server"
        );
        assert!(
            reply.is_err(),
            "stalled fallback must fail when shared deadline expires, got {reply:?}"
        );
        // A fresh 800ms budget on the fallback would take >= 450 + 800 = 1250ms.
        assert!(
            elapsed < Duration::from_millis(1150),
            "fallback must share original 800ms deadline, elapsed={elapsed:?}"
        );
    }
    use super::*;

    #[test]
    fn an_absent_contract_flag_always_means_the_first_contract() {
        // The load-bearing rule. A consumer written against contract 1 that
        // omits the flag must keep getting contract 1 after the engine learns
        // contract 2, so this must never be expressed as "the newest".
        assert_eq!(CONTRACT_DEFAULT, 1);
        assert_eq!(CONTRACT_DEFAULT, CONTRACT_MIN);
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        match negotiate(&args(&["version", "--json"])) {
            Contract::Agreed(v) => assert_eq!(v, CONTRACT_DEFAULT),
            _ => panic!("an absent flag must agree, not refuse"),
        }
    }

    #[test]
    fn a_supported_contract_is_agreed_and_an_unsupported_one_is_refused() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for v in CONTRACT_MIN..=CONTRACT_MAX {
            match negotiate(&args(&["version", "--contract", &v.to_string(), "--json"])) {
                Contract::Agreed(got) => assert_eq!(got, v),
                _ => panic!("contract {v} is in range and must be agreed"),
            }
        }
        // Above the range: a consumer built for a contract this engine does not
        // implement must be told so, not served contract 1 semantics silently.
        assert!(matches!(
            negotiate(&args(&["version", "--contract", "2", "--json"])),
            Contract::Unsupported
        ));
        // Zero is not a contract.
        assert!(matches!(
            negotiate(&args(&["version", "--contract", "0", "--json"])),
            Contract::Unsupported
        ));
    }

    #[test]
    fn a_malformed_contract_flag_is_refused_rather_than_guessed() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for bad in [
            vec!["version", "--contract"],                  // no value
            vec!["version", "--contract", "one", "--json"], // not a number
            vec!["version", "--contract", "-1", "--json"],  // not unsigned
            vec!["version", "--contract", "1", "--contract", "1", "--json"], // repeated
            vec!["version", "--contract=1", "--json"],      // equals form unsupported
            vec!["version", "--contract=999", "--json"],    // equals form unsupported
            vec!["version", "--contract=", "--json"],       // empty equals form
        ] {
            assert!(
                matches!(negotiate(&args(&bad)), Contract::Malformed),
                "{bad:?} must be refused"
            );
        }
        // `--contract` appearing as the value of a valued flag is NOT parsed
        // as contract negotiation, leaving the command parser to reject it.
        assert!(matches!(
            negotiate(&args(&[
                "camera",
                "diagnostics",
                "--rgb-format",
                "--contract",
                "999",
                "mjpg",
                "--json"
            ])),
            Contract::Agreed(1)
        ));
    }

    #[test]
    fn stripping_the_flag_leaves_the_command_its_own_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            without_contract(&args(&["profiles", "list", "--contract", "1", "--json"])),
            args(&["profiles", "list", "--json"])
        );
        // A command that never saw the flag is untouched.
        assert_eq!(
            without_contract(&args(&["profiles", "list", "--json"])),
            args(&["profiles", "list", "--json"])
        );
        // Valued flags preserve their following token verbatim so
        // `--section --contract 1 camera` is never spliced into `--section camera`.
        assert_eq!(
            without_contract(&args(&[
                "config",
                "list",
                "--section",
                "--contract",
                "1",
                "camera",
                "--json"
            ])),
            args(&[
                "config",
                "list",
                "--section",
                "--contract",
                "1",
                "camera",
                "--json"
            ])
        );
    }

    #[test]
    fn version_freezes_the_public_envelope_and_capabilities() {
        let document = serde_json::to_value(success(
            "version",
            json!({
                "capabilities": CAPABILITIES,
                "limits": { "max_profiles": 3 }
            }),
            CONTRACT_DEFAULT,
        ))
        .unwrap();

        assert_eq!(document["contract_version"], 1);
        assert_eq!(document["command"], "version");
        assert_eq!(document["ok"], true);
        // Spelled out rather than compared against CAPABILITIES, so adding a
        // capability has to be done here too. That is the point: a capability
        // is a public promise and lands with its documentation, schema and
        // fixtures, never as a side effect of an implementation.
        assert_eq!(
            document["data"]["capabilities"],
            json!([
                "version-json",
                "profiles-list-json",
                "status-json",
                "doctor-json",
                "login-status-json",
                "auth-test-events",
                "auth-test-guidance",
                "auth-test-detailed-guidance",
                "login-plan-json",
                "login-transactions",
                "models-list-json",
                "camera-diagnostics",
                "camera-census",
                "support-report-json",
                "config-list-json",
                "config-get-json"
            ])
        );
        assert!(document.get("error").is_none());
    }

    /// A daemon older than 0.9.0 does not send per-recognizer counts, so they
    /// deserialize to an empty map. Emitting `"recognizers": []` beside ten
    /// scans asserts that no recognizer can match this profile, which is false
    /// and would invite a consumer to prompt for re-enrollment. This is the
    /// upgrade window: a 0.9.0 CLI against a running 0.8.1 daemon, which is
    /// exactly what a user sees between `dnf upgrade` and the daemon restart.
    #[test]
    fn an_old_daemons_missing_recognizer_counts_are_absent_not_empty() {
        let data = profiles_data(
            vec![ProfileSummary {
                name: "BEN".into(),
                scans: vec!["s1".into(), "s2".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            false,
        );
        let profile = &data["profiles"][0];
        assert_eq!(profile["scans"].as_array().unwrap().len(), 2);
        assert!(
            profile.get("recognizers").is_none(),
            "unknown counts must be ABSENT, not an empty array: {profile}"
        );

        // A profile that genuinely has no scans is not the unknown case, and
        // an empty list there is the honest answer.
        let empty = profiles_data(
            vec![ProfileSummary {
                name: "Fresh".into(),
                scans: vec![],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            false,
        );
        assert_eq!(
            empty["profiles"][0]["recognizers"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn profiles_data_emits_coverage_when_present_and_omits_when_absent() {
        use irlume_common::{LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage};
        let cov = ProfileCoverage {
            total_scans: 5,
            max_scans: 30,
            classified_scans: 5,
            yaw: PoseYawBuckets {
                left: 1,
                center: 3,
                right: 1,
            },
            pitch: PosePitchBuckets {
                up: 0,
                level: 5,
                down: 0,
            },
            lighting: LightingBuckets {
                dim: 1,
                normal: 4,
                bright: 0,
            },
            yaw_bins_6: Some([0, 1, 1, 2, 1, 0]),
            pitch_bins_6: Some([0, 0, 0, 5, 0, 0]),
        };
        let data = profiles_data(
            vec![
                ProfileSummary {
                    name: "Tracked".into(),
                    scans: vec!["s1".into()],
                    scans_by_recognizer: Default::default(),
                    live_recognizer: None,
                    ir: None,
                    scan_captured_at: Vec::new(),
                    coverage: Some(cov.clone()),
                },
                ProfileSummary {
                    name: "Legacy".into(),
                    scans: vec!["s1".into()],
                    scans_by_recognizer: Default::default(),
                    live_recognizer: None,
                    ir: None,
                    scan_captured_at: Vec::new(),
                    coverage: None,
                },
            ],
            false,
        );
        assert_eq!(data["profiles"][0]["coverage"], serde_json::json!(cov));
        assert!(data["profiles"][1].get("coverage").is_none());
    }

    #[test]
    fn profiles_report_each_recognizer_and_mark_only_the_loaded_one_live() {
        // #288: a profile can hold several recognizers' templates and only
        // the loaded one's can match, so a consumer needs to know WHICH.
        // Marking every recognizer live would tell it the opposite.
        use irlume_common::ProfileSummary;
        let mut counts = std::collections::BTreeMap::new();
        counts.insert("embed:model-a".to_string(), 7usize);
        counts.insert("embed:model-b".to_string(), 3usize);
        let data = profiles_data(
            vec![ProfileSummary {
                name: "P".into(),
                scans: vec!["s1".into()],
                scans_by_recognizer: counts,
                live_recognizer: Some("embed:model-b".into()),
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            false,
        );
        let recs = data["profiles"][0]["recognizers"].as_array().unwrap();
        assert_eq!(recs.len(), 2);
        let by_space = |space: &str| {
            recs.iter()
                .find(|r| r["space"] == space)
                .unwrap_or_else(|| panic!("missing {space}"))
        };
        assert_eq!(by_space("embed:model-a")["scans"], 7);
        assert_eq!(
            by_space("embed:model-a")["live"],
            false,
            "a recognizer that is not loaded must not read as live"
        );
        assert_eq!(by_space("embed:model-b")["scans"], 3);
        assert_eq!(by_space("embed:model-b")["live"], true);
        // Exactly one entry may be live.
        assert_eq!(
            recs.iter().filter(|r| r["live"] == true).count(),
            1,
            "only the loaded recognizer is live"
        );

        // An older daemon reports neither field. Decoded from WIRE JSON that
        // omits them, not from a struct literal supplying them: a literal
        // would keep passing if the serde defaults were ever removed, which
        // is exactly the compatibility this half claims to guard (#291
        // review).
        let old_wire: ProfileSummary = serde_json::from_str(r#"{"name":"P","scans":["s1"]}"#)
            .expect("an older daemon's summary must still decode");
        assert!(old_wire.scans_by_recognizer.is_empty());
        assert!(old_wire.live_recognizer.is_none());
        let data = profiles_data(vec![old_wire], false);
        // This used to assert an empty ARRAY. It now asserts the key is absent:
        // an empty array beside a populated `scans` list says "no recognizer has
        // templates in this profile", which is a definite claim the CLI cannot
        // support and which would send a consumer to re-enroll a working
        // profile. Absent means unknown, which is what an older daemon leaves us
        // with. The wire-decode half of this test is unchanged and is the point:
        // decoding from real JSON rather than a struct literal is what keeps it
        // honest if the serde defaults are ever removed (#291 review).
        assert!(data["profiles"][0].get("recognizers").is_none());
    }

    #[test]
    fn models_list_reports_the_shipped_stages() {
        // Contract 1 keeps its shape after the BYOM removal (ADR-0015): the
        // four stages remain, `open` is present and false everywhere (no
        // stage accepts third-party models anymore), and no stage carries a
        // third_party object — exactly what the schema requires of closed
        // stages.
        let data = models_list_data();
        let stages = data["stages"].as_array().expect("stages array");
        let names: Vec<&str> = stages
            .iter()
            .map(|s| s["stage"].as_str().expect("stage name"))
            .collect();
        assert_eq!(names, ["detection", "landmarks", "recognition", "pad"]);
        for s in stages {
            assert_eq!(s["open"], false, "stage {}: no stage is open", s["stage"]);
            assert!(
                s.get("third_party").is_none(),
                "stage {}: closed stages carry no third_party",
                s["stage"]
            );
            assert!(s["candidate"].get("file").is_some() || s["candidate"]["origin"] == "built-in");
        }
        assert_eq!(stages[0]["required"], true);
        assert_eq!(stages[3]["candidate"]["origin"], "built-in");
    }
    fn event_value(
        stream: &EventStream,
        sequence: u64,
        event: &'static str,
        terminal: bool,
    ) -> Value {
        serde_json::to_value(Event {
            contract_version: stream.contract,
            engine_version: env!("CARGO_PKG_VERSION"),
            command: stream.command,
            operation_id: stream.operation_id.clone(),
            session_id: stream.session_id.clone(),
            sequence,
            event,
            terminal,
            data: Some(json!({})),
            error: None,
        })
        .unwrap()
    }

    #[test]
    fn an_event_carries_the_whole_envelope_on_every_line() {
        // A consumer that drops a line, tails the stream, or reads it out of a
        // log must still know what it is looking at, so nothing is sent once as
        // a header.
        let stream = EventStream::new("auth.test", 1, "session".into());
        let value = event_value(&stream, 0, "started", false);
        for field in [
            "contract_version",
            "engine_version",
            "command",
            "operation_id",
            "session_id",
            "sequence",
            "event",
            "terminal",
        ] {
            assert!(value.get(field).is_some(), "event is missing {field}");
        }
        assert_eq!(value["contract_version"], 1);
        assert_eq!(value["command"], "auth.test");
    }

    #[test]
    fn the_sequence_starts_at_zero_and_never_repeats() {
        let mut stream = EventStream::new("auth.test", 1, "session".into());
        assert_eq!(stream.sequence, 0);
        stream.sequence += 1;
        stream.sequence += 1;
        // Gapless and monotonic is what lets a consumer detect a lost line by
        // arithmetic instead of by timeout.
        assert_eq!(stream.sequence, 2);
    }

    #[test]
    fn one_operation_id_ties_the_whole_stream_together() {
        let stream = EventStream::new("auth.test", 1, "session".into());
        let first = event_value(&stream, 0, "started", false);
        let last = event_value(&stream, 2, "result", true);
        assert_eq!(first["operation_id"], last["operation_id"]);
        assert_eq!(first["session_id"], last["session_id"]);
        assert_ne!(first["sequence"], last["sequence"]);
    }

    #[test]
    fn two_streams_do_not_share_an_operation_id() {
        let a = EventStream::new("auth.test", 1, "s".into());
        let b = EventStream::new("auth.test", 1, "s".into());
        assert_ne!(a.operation_id, b.operation_id);
        assert_eq!(a.operation_id.len(), 32, "128 bits, hex encoded");
    }

    #[test]
    fn the_verdict_reason_is_derived_from_the_booleans_not_from_prose() {
        // Daemon wording may change freely; these codes may not.
        assert_eq!(auth_reason(true, true), "granted");
        assert_eq!(auth_reason(true, false), "granted");
        assert_eq!(auth_reason(false, false), "not-live");
        assert_eq!(auth_reason(false, true), "no-match");
    }

    /// A record whose surfaces point at files a test controls, so the verify
    /// and rollback decisions can be exercised without root or a PAM tree.
    fn record_over(files: &[(&str, &std::path::Path, &str)]) -> crate::logintx::Transaction {
        crate::logintx::Transaction {
            id: "0123456789abcdef0123456789abcdef".into(),
            schema_version: crate::logintx::SCHEMA_VERSION,
            status: crate::logintx::TransactionStatus::Applied,
            action: "disable".into(),
            plan_id: "f".repeat(32),
            engine_version: "0.0.0".into(),
            surfaces: files
                .iter()
                .map(|(id, path, after)| crate::logintx::SurfaceRecord {
                    id: (*id).to_string(),
                    path: path.display().to_string(),
                    change: "wire".into(),
                    before: Some("before\n".into()),
                    after_sha256: (*after).to_string(),
                    mode: None,
                    uid: None,
                    gid: None,
                    sidecar: None,
                })
                .collect(),
            wired_marker_before: None,
            wired_marker_after: None,
            login_recipes_before: None,
            login_recipes_after: None,
        }
    }

    #[test]
    fn verify_reports_each_surface_and_counts_the_drift() {
        let dir = std::env::temp_dir().join(format!("irlume-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let steady = dir.join("steady");
        let moved = dir.join("moved");
        std::fs::write(&steady, "as applied\n").expect("write");
        std::fs::write(&moved, "somebody edited this\n").expect("write");

        let record = record_over(&[
            (
                "kde",
                steady.as_path(),
                &crate::logintx::sha256_hex(b"as applied\n"),
            ),
            (
                "sudo",
                moved.as_path(),
                &crate::logintx::sha256_hex(b"as applied\n"),
            ),
        ]);
        let (surfaces, drifted) = verify_surfaces(&record);
        assert_eq!(surfaces.len(), 2);
        assert_eq!(surfaces[0]["surface"], "kde");
        assert_eq!(surfaces[0]["state"], "as-applied");
        assert_eq!(surfaces[1]["state"], "changed-since-apply");
        assert_eq!(drifted, 1);

        // Rollback is gated on the same rule, and names what blocks it.
        let blockers = rollback_blockers(&record);
        assert_eq!(blockers.changed, vec!["sudo"]);
        assert!(blockers.unreadable.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An override apply created is the service's only PAM configuration once
    /// its vendor copy is gone: verify calls that drift, rollback refuses it,
    /// and the restore itself will not delete the file.
    /// An apply interrupted before its record was confirmed leaves every
    /// surface recorded with the placeholder after-digest `ABSENT`. Its
    /// rollback (`--accept-unconfirmed`) must still restore a file the apply
    /// changed and remove one it created: the placeholder does not gate the
    /// writes. A confirmed record's digest does.
    #[test]
    fn an_unconfirmed_rollback_is_not_held_to_placeholder_digests() {
        let dir = std::env::temp_dir().join(format!("irlume-unconfirmed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let changed = dir.join("sudo");
        let created = dir.join("plasmalogin");
        std::fs::write(&changed, "wired by the interrupted apply\n").expect("write");
        std::fs::write(&created, "created by the interrupted apply\n").expect("write");
        let placeholder = Some(crate::logintx::ABSENT);
        let never = |_: &std::path::Path| false;
        assert!(
            crate::pamwire::restore_surface_with(
                &changed,
                Some("the original\n"),
                None,
                confirmed_after(placeholder, false),
                &never,
            )
            .is_err(),
            "a confirmed record's digest gates the write"
        );
        crate::pamwire::restore_surface_with(
            &changed,
            Some("the original\n"),
            None,
            confirmed_after(placeholder, true),
            &never,
        )
        .expect("restored");
        assert_eq!(std::fs::read_to_string(&changed).unwrap(), "the original\n");
        crate::pamwire::restore_surface_with(
            &created,
            None,
            None,
            confirmed_after(placeholder, true),
            &never,
        )
        .expect("removed");
        assert!(!created.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_created_override_whose_vendor_copy_left_is_drift_and_never_removed() {
        let dir = std::env::temp_dir().join(format!("irlume-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let etc = dir.join("etc/pam.d/plasmalogin");
        let vendor = dir.join("usr/lib/pam.d/plasmalogin");
        std::fs::create_dir_all(etc.parent().unwrap()).expect("etc dir");
        std::fs::create_dir_all(vendor.parent().unwrap()).expect("vendor dir");
        std::fs::write(&vendor, "auth include system-auth\n").expect("write");
        std::fs::write(&etc, "an override\n").expect("write");
        let mut record = record_over(&[(
            "plasmalogin",
            etc.as_path(),
            &crate::logintx::sha256_hex(b"an override\n"),
        )]);
        // Apply created it.
        record.surfaces[0].before = None;
        record.surfaces[0].change = "materialize-override".into();
        let pairs = [(etc.to_str().unwrap(), vendor.to_str().unwrap())];
        let orphans = |p: &std::path::Path| crate::pamwire::removal_orphans_in(&pairs, p);
        let none = crate::logintx::RollbackProgress::default();

        let (surfaces, drifted) = verify_surfaces_with(&record, &orphans);
        assert_eq!(surfaces[0]["state"], "as-applied");
        assert_eq!(drifted, 0);
        assert!(!rollback_blockers_with(&record, &none, &orphans).any());

        std::fs::remove_file(&vendor).expect("the vendor copy goes");
        let (surfaces, drifted) = verify_surfaces_with(&record, &orphans);
        assert_eq!(surfaces[0]["state"], "changed-since-apply");
        assert_eq!(drifted, 1, "counted, so the refusal has a reason");
        let blockers = rollback_blockers_with(&record, &none, &orphans);
        assert_eq!(blockers.changed, vec!["plasmalogin"]);
        let vendor_gone = |p: &std::path::Path| crate::pamwire::vendor_gone_in(&pairs, p);
        let err = crate::pamwire::restore_surface_with(&etc, None, None, None, &vendor_gone)
            .expect_err("the only configuration is not removed");
        assert!(err.contains("only PAM configuration"), "{err}");
        assert!(etc.exists());
        // The same restore removes a file whose vendor copy is still there.
        std::fs::write(&vendor, "auth include system-auth\n").expect("write");
        crate::pamwire::restore_surface_with(&etc, None, None, None, &vendor_gone)
            .expect("removed");
        assert!(!etc.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rollback_is_allowed_only_when_nothing_drifted() {
        let dir = std::env::temp_dir().join(format!("irlume-rollback-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("kde");
        std::fs::write(&file, "as applied\n").expect("write");
        let record = record_over(&[(
            "kde",
            file.as_path(),
            &crate::logintx::sha256_hex(b"as applied\n"),
        )]);
        assert!(!rollback_blockers(&record).any(), "clean stack rolls back");

        std::fs::write(&file, "changed\n").expect("write");
        let blockers = rollback_blockers(&record);
        assert_eq!(blockers.changed, vec!["kde"]);
        assert!(
            blockers.unreadable.is_empty(),
            "an edit is not a read fault"
        );

        // An unreadable surface blocks a rollback too, but as its OWN reason:
        // it is not evidence the file changed, and reporting it as drift would
        // send a consumer hunting for an edit nobody made.
        std::fs::remove_file(&file).expect("rm");
        std::fs::create_dir(&file).expect("mkdir in its place");
        let blockers = rollback_blockers(&record);
        assert!(blockers.any(), "unreadable still stops the rollback");
        assert_eq!(blockers.unreadable, vec!["kde"]);
        assert!(blockers.changed.is_empty(), "unreadable is not drift");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_apply_requires_an_action_and_a_plan_id() {
        let a = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
        let good = a(&[
            "login",
            "apply",
            "--action",
            "enable",
            "--plan-id",
            "0123456789abcdef0123456789abcdef",
            "--json",
        ]);
        assert_eq!(
            valid_login_apply_args(&good),
            Some(("enable", "0123456789abcdef0123456789abcdef".to_string()))
        );
        for bad in [
            // No plan id: applying without one means acting on changes the
            // consumer never saw.
            vec!["login", "apply", "--action", "enable", "--json"],
            vec![
                "login",
                "apply",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
            ],
            // A plan id that is not a hex identifier.
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                "../etc",
                "--json",
            ],
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                "short",
                "--json",
            ],
            // Unknown action, missing --json, repeats, junk.
            vec![
                "login",
                "apply",
                "--action",
                "wat",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
            ],
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
            ],
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--action",
                "disable",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
            ],
            vec![
                "login",
                "apply",
                "--action",
                "enable",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
                "--wat",
            ],
            vec![
                "login",
                "plan",
                "--action",
                "enable",
                "--plan-id",
                "0123456789abcdef0123456789abcdef",
                "--json",
            ],
        ] {
            assert_eq!(valid_login_apply_args(&a(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn a_transaction_id_shaped_like_a_path_is_refused() {
        let a = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            valid_transaction_args(
                &a(&["login", "verify", "--transaction-id", id, "--json"]),
                "verify",
                false
            ),
            Some(id.to_string())
        );
        // --apply is accepted only where it means something.
        assert_eq!(
            valid_transaction_args(
                &a(&[
                    "login",
                    "rollback",
                    "--transaction-id",
                    id,
                    "--apply",
                    "--json"
                ]),
                "rollback",
                true
            ),
            Some(id.to_string())
        );
        assert_eq!(
            valid_transaction_args(
                &a(&[
                    "login",
                    "verify",
                    "--transaction-id",
                    id,
                    "--apply",
                    "--json"
                ]),
                "verify",
                false
            ),
            None,
            "verify writes nothing, so --apply is meaningless there"
        );
        for bad in [
            vec![
                "login",
                "verify",
                "--transaction-id",
                "../../etc/passwd",
                "--json",
            ],
            vec![
                "login",
                "verify",
                "--transaction-id",
                "../../etc/shadow",
                "--json",
            ],
            vec!["login", "verify", "--json"],
            vec!["login", "verify", "--transaction-id", id],
            vec![
                "login",
                "verify",
                "--transaction-id",
                id,
                "--transaction-id",
                id,
                "--json",
            ],
            vec!["login", "apply", "--transaction-id", id, "--json"],
        ] {
            assert_eq!(
                valid_transaction_args(&a(&bad), "verify", false),
                None,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn login_plan_requires_both_json_and_a_known_action() {
        let a = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_string()).collect() };
        assert_eq!(
            valid_login_plan_args(&a(&["login", "plan", "--action", "enable", "--json"])),
            Some("enable")
        );
        assert_eq!(
            valid_login_plan_args(&a(&["login", "plan", "--json", "--action", "disable"])),
            Some("disable")
        );
        // An action is mandatory: guessing whether the consumer meant on or off
        // is the one thing a plan must never do.
        assert_eq!(
            valid_login_plan_args(&a(&["login", "plan", "--json"])),
            None
        );
        assert_eq!(
            valid_login_plan_args(&a(&["login", "plan", "--action", "enable"])),
            None
        );
        for bad in [
            vec!["login", "plan", "--action", "wat", "--json"],
            vec!["login", "plan", "--action", "--json"],
            vec!["login", "plan", "--action", "enable", "--json", "--json"],
            vec![
                "login", "plan", "--action", "enable", "--action", "disable", "--json",
            ],
            vec!["login", "plan", "--action", "enable", "--json", "--wat"],
        ] {
            assert_eq!(valid_login_plan_args(&a(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn a_plan_id_changes_when_the_file_changes_but_the_outcome_does_not() {
        use crate::pamwire::{PlannedChange, PlannedSurface};
        // Codex found this on #178: the id hashed the outcome LABEL only. An
        // admin can rewrite a stack and leave a valid anchor in place, so the
        // outcome stays `wire` while the file is entirely different. An apply
        // carrying the old id would then overwrite a stack the consumer was
        // never shown, which is the exact thing plan-stale exists to prevent.
        let with_state = |state: &str| {
            vec![PlannedSurface {
                id: "plasmalogin",
                role: "login-screen",
                change: PlannedChange::Wire,
                state: state.to_string(),
                want: true,
                face_blocked: false,
                kept: false,
                adjustable: false,
            }]
        };
        let before = plan_id("enable", &with_state("aaaa"));
        let after = plan_id("enable", &with_state("bbbb"));
        assert_ne!(
            before, after,
            "the same outcome over different file content must not share a plan id"
        );
        // And the id is still stable when genuinely nothing moved.
        assert_eq!(before, plan_id("enable", &with_state("aaaa")));
        // An unreadable surface is its own state, not folded into absent.
        assert_ne!(
            plan_id("enable", &with_state("unreadable")),
            plan_id("enable", &with_state(crate::logintx::ABSENT))
        );
    }

    #[test]
    fn a_plan_id_covers_the_action_and_the_outcomes() {
        use crate::pamwire::{PlannedChange, PlannedSurface};
        let surfaces = |change| {
            vec![PlannedSurface {
                id: "plasmalogin",
                role: "login-screen",
                change,
                state: "same-state".into(),
                want: true,
                face_blocked: false,
                kept: false,
                adjustable: false,
            }]
        };
        let base = plan_id("enable", &surfaces(PlannedChange::Wire));
        // Same machine, same intent: the same id, so a consumer can tell that
        // nothing moved between showing a plan and acting on it.
        assert_eq!(base, plan_id("enable", &surfaces(PlannedChange::Wire)));
        // A different intent over identical state is a different plan.
        assert_ne!(base, plan_id("disable", &surfaces(PlannedChange::Wire)));
        // The same intent over changed state is a different plan. This is the
        // property that lets a later apply refuse a stale one.
        assert_ne!(
            base,
            plan_id("enable", &surfaces(PlannedChange::AlreadyCorrect))
        );
        assert_eq!(base.len(), 32);
        // An edited file kept as it is: whether the apply fails on it is
        // part of the plan, with the change name and the state unchanged.
        let kept = |kept| {
            let mut planned = surfaces(PlannedChange::KeepEditedOverride);
            planned[0].kept = kept;
            planned
        };
        assert_ne!(
            plan_id("enable", &kept(true)),
            plan_id("enable", &kept(false))
        );
        assert_eq!(
            plan_id("enable", &kept(true)),
            plan_id("enable", &kept(true))
        );
        // Whether `--adjust-jumps` would update a kept surface is part of it
        // too, and a plan without such a surface keeps the id it had.
        let adjustable = |adjustable| {
            let mut planned = kept(true);
            planned[0].adjustable = adjustable;
            planned
        };
        assert_ne!(
            plan_id("enable", &adjustable(true)),
            plan_id("enable", &adjustable(false))
        );
        assert_eq!(
            plan_id("enable", &adjustable(false)),
            plan_id("enable", &kept(true))
        );
    }

    #[test]
    fn a_change_that_writes_is_named_as_one() {
        use crate::pamwire::PlannedChange;
        // `writes` counts how many surfaces will be modified on disk.
        for change in [
            PlannedChange::MaterializeOverride,
            PlannedChange::Wire,
            PlannedChange::RemoveOverride,
            PlannedChange::RewireOverride,
            PlannedChange::RestoreBackup,
            PlannedChange::StripInPlace,
        ] {
            assert!(change.writes(), "{change:?} writes to disk");
        }
        for change in [
            PlannedChange::KeepEditedOverride,
            PlannedChange::AlreadyCorrect,
            PlannedChange::NotInstalled,
            PlannedChange::NoAnchor,
            PlannedChange::NotWired,
        ] {
            assert!(!change.writes(), "{change:?} does not write");
        }
    }

    #[test]
    fn every_planned_change_has_a_distinct_stable_id() {
        use crate::pamwire::PlannedChange;
        let all = [
            PlannedChange::MaterializeOverride,
            PlannedChange::Wire,
            PlannedChange::RemoveOverride,
            PlannedChange::RewireOverride,
            PlannedChange::KeepEditedOverride,
            PlannedChange::RestoreBackup,
            PlannedChange::StripInPlace,
            PlannedChange::AlreadyCorrect,
            PlannedChange::NotInstalled,
            PlannedChange::NoAnchor,
            PlannedChange::NotWired,
        ];
        let ids: std::collections::BTreeSet<&str> = all.iter().map(|c| c.id()).collect();
        assert_eq!(ids.len(), all.len(), "two outcomes share a published id");
        for id in ids {
            assert!(!id.is_empty() && id.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        }
    }

    #[test]
    fn auth_test_requires_the_events_flag() {
        assert!(!valid_auth_test_args(&["auth".into(), "test".into()]));
        assert!(valid_auth_test_args(&[
            "auth".into(),
            "test".into(),
            "--events=jsonl".into()
        ]));
    }

    #[test]
    fn auth_test_refuses_preview_rather_than_ignoring_it() {
        // Accepting and dropping the flag would let a consumer believe frames
        // were withheld by policy when the capability simply does not exist.
        for flag in ["--preview=ir-jpeg", "--preview", "--preview=anything"] {
            assert!(
                !valid_auth_test_args(&[
                    "auth".into(),
                    "test".into(),
                    "--events=jsonl".into(),
                    flag.into()
                ]),
                "{flag} must be refused"
            );
        }
    }

    #[test]
    fn auth_test_rejects_repeats_and_unknown_flags() {
        let cases: [&[&str]; 9] = [
            &["auth", "test", "--events=jsonl", "--events=jsonl"],
            &["auth", "test", "--events=jsonl", "--user"],
            &["auth", "test", "--events=jsonl", "--user", "-bad"],
            &["auth", "test", "--events=jsonl", "--wat"],
            &["auth", "test", "--guidance=detailed"],
            &["auth", "test", "--events=jsonl", "--guidance=bogus"],
            &[
                "auth",
                "test",
                "--events=jsonl",
                "--guidance",
                "--guidance=detailed",
            ],
            &[
                "auth",
                "test",
                "--events=jsonl",
                "--guidance=detailed",
                "--guidance",
            ],
            &[
                "auth",
                "test",
                "--events=jsonl",
                "--guidance=detailed",
                "--guidance=detailed",
            ],
        ];
        for case in cases {
            let args: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
            assert!(!valid_auth_test_args(&args), "{case:?} must be refused");
        }
        for ok_case in [
            &["auth", "test", "--events=jsonl", "--user", "someone"][..],
            &["auth", "test", "--events=jsonl", "--guidance"][..],
            &["auth", "test", "--events=jsonl", "--guidance=detailed"][..],
        ] {
            let ok: Vec<String> = ok_case.iter().map(|s| (*s).to_string()).collect();
            assert!(valid_auth_test_args(&ok), "{ok_case:?} must be accepted");
        }
    }

    #[test]
    fn profile_listing_freezes_retired_contract_fields_from_an_old_daemon() {
        let data = profiles_data(
            vec![ProfileSummary {
                name: "Face Profile 1".into(),
                scans: vec!["Scan 1".into()],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            true,
        );

        assert_eq!(data["profiles"][0]["display_name"], "Face Profile 1");
        assert_eq!(data["profiles"][0]["scans"][0]["display_name"], "Scan 1");
        assert!(data["profiles"][0].get("profile_id").is_none());
        assert!(data["profiles"][0]["scans"][0].get("scan_id").is_none());
        assert_eq!(data["require_eyes_open"], false);
        assert_eq!(data["require_challenge"], false);
    }

    #[test]
    fn errors_have_stable_codes_without_daemon_prose() {
        let document = serde_json::to_value(failure(
            "profiles.list",
            "daemon-unavailable",
            true,
            CONTRACT_DEFAULT,
        ))
        .unwrap();

        assert_eq!(document["ok"], false);
        assert_eq!(document["error"]["code"], "daemon-unavailable");
        assert_eq!(document["error"]["retryable"], true);
        assert!(document.get("data").is_none());
    }

    #[test]
    fn profiles_list_rejects_unknown_missing_and_duplicate_flags() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        assert!(valid_profiles_list_args(&args(&[
            "profiles", "list", "--json"
        ])));
        assert!(valid_profiles_list_args(&args(&[
            "profiles", "list", "--user", "alice", "--json"
        ])));
        assert!(!valid_profiles_list_args(&args(&["profiles", "list"])));
        assert!(!valid_profiles_list_args(&args(&[
            "profiles",
            "list",
            "--json",
            "--verbose"
        ])));
        assert!(!valid_profiles_list_args(&args(&[
            "profiles", "list", "--json", "--json"
        ])));
        assert!(!valid_profiles_list_args(&args(&[
            "profiles", "list", "--json", "--user"
        ])));
    }

    /// A scratch directory shaped like a systemd runtime directory: owned by
    /// the test's effective uid, mode 0700 whatever the umask.
    fn runtime_sandbox(label: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "irlume-session-{label}-{}-{sequence}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("sandbox");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        dir
    }

    fn own_uid() -> u32 {
        // SAFETY: geteuid cannot fail and touches no memory.
        unsafe { libc::geteuid() }
    }

    fn outcome(result: std::result::Result<SessionGuard, SessionRefusal>) -> &'static str {
        match result {
            Ok(_) => "acquired",
            Err(SessionRefusal::Busy) => "busy",
            Err(SessionRefusal::Unavailable) => "unavailable",
        }
    }

    fn acquired(result: std::result::Result<SessionGuard, SessionRefusal>) -> SessionGuard {
        match result {
            Ok(guard) => guard,
            Err(SessionRefusal::Busy) => panic!("session refused as busy"),
            Err(SessionRefusal::Unavailable) => panic!("session refused as unavailable"),
        }
    }

    /// Run an immediate lock-release check in its own process. A parallel
    /// test's fork inherits every open descriptor until exec, even CLOEXEC
    /// ones, and can keep a dropped session locked. The env lock does not
    /// exclude those forks. Only this exact test runs in the child, before
    /// it opens any session descriptor.
    fn in_isolated_session_process() -> bool {
        const CHILD: &str = "IRLUME_TEST_SESSION_LOCK_CHILD";
        let thread = std::thread::current();
        let name = thread.name().expect("a named test thread");
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name)
            .output()
            .expect("run the isolated session test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{name}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// The ordinary case: the lock is a 0600 file of the caller's in its
    /// runtime directory, a second session is busy while the first lives, and
    /// dropping the first releases the lock.
    #[test]
    fn session_lock_is_taken_in_a_private_runtime_directory_and_released_on_drop() {
        use std::os::unix::fs::MetadataExt;
        if !in_isolated_session_process() {
            return;
        }
        let dir = runtime_sandbox("normal");
        let uid = own_uid();
        let first = acquired(SessionGuard::acquire_in(Some(&dir), uid, None));
        let meta = std::fs::symlink_metadata(dir.join(SESSION_LOCK_NAME)).expect("lock");
        assert!(meta.is_file());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(
            outcome(SessionGuard::acquire_in(Some(&dir), uid, None)),
            "busy"
        );
        drop(first);
        drop(acquired(SessionGuard::acquire_in(Some(&dir), uid, None)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A child retains forked descriptors only until exec: an executed
    /// program still running must not keep the dropped session locked.
    #[test]
    fn session_lock_is_not_inherited_by_an_executed_child() {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        if !in_isolated_session_process() {
            return;
        }
        let dir = runtime_sandbox("exec");
        let uid = own_uid();
        let session = acquired(SessionGuard::acquire_in(Some(&dir), uid, None));
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("exec cat");
        // spawn can return before the child's CLOEXEC cleanup finishes.
        // Wait for cat to echo before checking release; reap it before asserting.
        let mut input = child.stdin.take().expect("cat's input");
        let mut echoed = [0; 5];
        let ready = input.write_all(b"ready").and_then(|()| {
            child
                .stdout
                .as_mut()
                .expect("cat's output")
                .read_exact(&mut echoed)
        });
        drop(session);
        let result = SessionGuard::acquire_in(Some(&dir), uid, None);
        let running = child.try_wait();
        drop(input);
        let status = child.wait().expect("reap cat");
        ready.expect("cat must echo after exec");
        assert_eq!(&echoed, b"ready");
        assert!(running.expect("check cat").is_none(), "cat exited early");
        assert!(status.success(), "cat: {status}");
        drop(acquired(result));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock an earlier build created under the umask is narrowed to 0600.
    #[test]
    fn session_lock_readable_by_others_is_narrowed_to_its_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = runtime_sandbox("narrow");
        let lock = dir.join(SESSION_LOCK_NAME);
        std::fs::write(&lock, b"").expect("lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        // A descriptor opened while the lock was readable keeps pointing at
        // that file; the session takes a new one instead.
        let earlier = std::fs::File::open(&lock).expect("open the old lock");
        let old_inode = earlier.metadata().expect("old lock").ino();
        let session = acquired(SessionGuard::acquire_in(Some(&dir), own_uid(), None));
        let now = std::fs::metadata(&lock).expect("lock");
        assert_eq!(now.mode() & 0o7777, 0o600);
        assert_ne!(now.ino(), old_inode, "the readable lock was replaced");
        drop(earlier);
        drop(session);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A readable lock an earlier build left, still held by a run using it,
    /// makes this run busy; it is not replaced, so two runs never hold two
    /// different locks at once.
    #[test]
    fn a_held_readable_lock_is_busy_and_not_replaced() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        let dir = runtime_sandbox("held-legacy");
        let lock = dir.join(SESSION_LOCK_NAME);
        std::fs::write(&lock, b"").expect("lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let holder = std::fs::File::open(&lock).expect("open the old lock");
        // SAFETY: fd is owned by `holder` and outlives the call.
        let held = unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(held, 0);
        let old_inode = holder.metadata().expect("old lock").ino();
        assert_eq!(
            outcome(SessionGuard::acquire_in(Some(&dir), own_uid(), None)),
            "busy"
        );
        assert_eq!(
            std::fs::metadata(&lock).expect("lock").ino(),
            old_inode,
            "a held lock is not replaced"
        );
        drop(holder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_lock_rejects_a_stale_opener_after_legacy_replacement() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::sync::mpsc;
        use std::time::Duration;
        if !in_isolated_session_process() {
            return;
        }
        for mode in [0o600, 0o644] {
            let dir = runtime_sandbox("stale-opener");
            let path = dir.join(SESSION_LOCK_NAME);
            std::fs::write(&path, b"").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let directory = owned_dir(&dir, own_uid()).unwrap();
            let uid = own_uid();
            let (opened, ready) = mpsc::sync_channel(1);
            let (resume, wait) = mpsc::sync_channel(1);
            let stale = std::thread::spawn(move || {
                open_session_lock_with(&directory, uid, || {
                    opened.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                })
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            let current = SessionGuard::acquire_in(Some(&dir), uid, None);
            resume.send(()).unwrap();
            let stale = stale.join().unwrap();
            let current = acquired(current);
            let held = current._file.metadata().unwrap();
            let named = std::fs::symlink_metadata(&path).unwrap();
            assert!(
                matches!(stale, Err(SessionRefusal::Busy)),
                "mode {mode:o}: stale opener acquired a second session"
            );
            assert_eq!((named.dev(), named.ino()), (held.dev(), held.ino()));
            assert_eq!(named.mode() & 0o7777, 0o600);
            drop(current);
            drop(acquired(SessionGuard::acquire_in(Some(&dir), uid, None)));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn session_lock_rejects_a_path_removed_after_open() {
        let dir = runtime_sandbox("removed-open-lock");
        let path = dir.join(SESSION_LOCK_NAME);
        let directory = owned_dir(&dir, own_uid()).unwrap();
        let result = open_session_lock_with(&directory, own_uid(), || {
            std::fs::remove_file(&path).unwrap();
        });
        assert!(matches!(result, Err(SessionRefusal::Busy)));
        assert!(!path.exists(), "a stale opener must not recreate the path");
        drop(acquired(SessionGuard::acquire_in(
            Some(&dir),
            own_uid(),
            None,
        )));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A symlink at the lock's name is refused, and the path it names is not
    /// created.
    #[test]
    fn session_lock_refuses_a_symlink_at_the_lock_path_and_does_not_create_its_target() {
        let dir = runtime_sandbox("symlink");
        let elsewhere = runtime_sandbox("symlink-target");
        let target = elsewhere.join("named-by-the-link");
        let lock = dir.join(SESSION_LOCK_NAME);
        std::os::unix::fs::symlink(&target, &lock).expect("symlink");
        assert_eq!(
            outcome(SessionGuard::acquire_in(Some(&dir), own_uid(), None)),
            "unavailable"
        );
        assert!(std::fs::symlink_metadata(&target).is_err());
        assert!(std::fs::symlink_metadata(&lock)
            .expect("link")
            .file_type()
            .is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    /// A runtime directory owned by another account is not used and nothing
    /// is created in it. The other owner is simulated by checking the sandbox
    /// against a uid other than the one that made it.
    #[test]
    fn session_lock_refuses_a_runtime_directory_owned_by_another_account() {
        let dir = runtime_sandbox("foreign");
        let other = own_uid().wrapping_add(1);
        assert_eq!(
            outcome(SessionGuard::acquire_in(Some(&dir), other, None)),
            "unavailable"
        );
        assert!(std::fs::symlink_metadata(dir.join(SESSION_LOCK_NAME)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A runtime directory that group or others can write, or a symlink to a
    /// directory, is not used and nothing is created in it.
    #[test]
    fn session_lock_refuses_a_shared_or_symlinked_runtime_directory() {
        use std::os::unix::fs::PermissionsExt;
        let uid = own_uid();
        let shared = runtime_sandbox("shared");
        for mode in [0o1777, 0o720, 0o702] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode))
                .expect("chmod");
            assert_eq!(
                outcome(SessionGuard::acquire_in(Some(&shared), uid, None)),
                "unavailable",
                "mode {mode:o}"
            );
            assert!(std::fs::symlink_metadata(shared.join(SESSION_LOCK_NAME)).is_err());
        }
        let real = runtime_sandbox("linked");
        let link = shared.join("runtime");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert_eq!(
            outcome(SessionGuard::acquire_in(Some(&link), uid, None)),
            "unavailable"
        );
        assert!(std::fs::symlink_metadata(real.join(SESSION_LOCK_NAME)).is_err());
        let _ = std::fs::remove_dir_all(&shared);
        let _ = std::fs::remove_dir_all(&real);
    }

    /// A lock file that is not the caller's is refused by the owner check on
    /// the opened descriptor. The other owner is simulated as above.
    #[test]
    fn session_lock_owned_by_another_account_is_refused() {
        let dir = runtime_sandbox("foreign-lock");
        std::fs::write(dir.join(SESSION_LOCK_NAME), b"").expect("lock");
        let handle = owned_dir(&dir, own_uid()).expect("the sandbox qualifies");
        assert!(open_session_lock(&handle, own_uid().wrapping_add(1)).is_err());
        assert!(open_session_lock(&handle, own_uid()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a usable runtime directory an account other than root has no
    /// fallback, so `auth test` answers `operation-failed`. An empty or
    /// relative `XDG_RUNTIME_DIR` counts as unset. Only root falls back, to its
    /// own directory under /run.
    #[test]
    fn session_lock_without_a_runtime_directory_is_unavailable_to_other_accounts() {
        let uid = 1000;
        assert_eq!(root_session_dir(uid), None);
        assert_eq!(
            outcome(SessionGuard::acquire_in(None, uid, root_session_dir(uid))),
            "unavailable"
        );
        for value in ["", "run/user/1000"] {
            let dir = std::path::Path::new(value);
            assert_eq!(
                outcome(SessionGuard::acquire_in(
                    Some(dir),
                    uid,
                    root_session_dir(uid)
                )),
                "unavailable",
                "XDG_RUNTIME_DIR={value:?}"
            );
        }
        assert_eq!(
            root_session_dir(0),
            Some(std::path::Path::new("/run/irlume"))
        );
    }

    /// The fallback (root's /run/irlume, here a sandbox) is created at 0700
    /// on first use, and is used both without a runtime directory and when
    /// the runtime directory is not the caller's own, as under `sudo -E`. A
    /// symlink in its place is refused.
    #[test]
    fn session_lock_fallback_is_a_private_directory_created_on_first_use() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !in_isolated_session_process() {
            return;
        }
        let uid = own_uid();
        let parent = runtime_sandbox("fallback");
        let fallback = parent.join("irlume");
        let session = acquired(SessionGuard::acquire_in(None, uid, Some(&fallback)));
        let meta = std::fs::symlink_metadata(&fallback).expect("fallback");
        assert!(meta.is_dir());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o700);
        assert!(fallback.join(SESSION_LOCK_NAME).is_file());
        drop(session);

        let shared = runtime_sandbox("fallback-shared");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
        let session = acquired(SessionGuard::acquire_in(
            Some(&shared),
            uid,
            Some(&fallback),
        ));
        assert!(std::fs::symlink_metadata(shared.join(SESSION_LOCK_NAME)).is_err());
        drop(session);

        let private = runtime_sandbox("fallback-target");
        let linked = parent.join("linked");
        std::os::unix::fs::symlink(&private, &linked).expect("symlink");
        assert_eq!(
            outcome(SessionGuard::acquire_in(None, uid, Some(&linked))),
            "unavailable"
        );
        assert!(std::fs::symlink_metadata(private.join(SESSION_LOCK_NAME)).is_err());
        let _ = std::fs::remove_dir_all(&parent);
        let _ = std::fs::remove_dir_all(&shared);
        let _ = std::fs::remove_dir_all(&private);
    }

    /// `acquire` takes the runtime directory from `XDG_RUNTIME_DIR` for
    /// non-root accounts, while root ignores `XDG_RUNTIME_DIR` and uses its
    /// dedicated fallback directory.
    #[test]
    fn session_lock_reads_the_runtime_directory_from_the_environment() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = runtime_sandbox("env");
        if crate::is_root() {
            // Root always ignores XDG_RUNTIME_DIR; exercise the dedicated
            // fallback path inside a temp root rather than host `/run/irlume`.
            let fallback_parent = runtime_sandbox("env-root-parent");
            let fallback = fallback_parent.join("irlume");
            let session = acquired(SessionGuard::acquire_in(Some(&dir), 0, Some(&fallback)));
            assert!(
                !dir.join(SESSION_LOCK_NAME).exists(),
                "root must ignore XDG_RUNTIME_DIR"
            );
            assert!(fallback.join(SESSION_LOCK_NAME).is_file());
            drop(session);
            let _ = std::fs::remove_dir_all(&fallback_parent);
        } else {
            let saved = std::env::var_os("XDG_RUNTIME_DIR");
            std::env::set_var("XDG_RUNTIME_DIR", &dir);
            let result = SessionGuard::acquire();
            match saved {
                Some(value) => std::env::set_var("XDG_RUNTIME_DIR", value),
                None => std::env::remove_var("XDG_RUNTIME_DIR"),
            }
            let session = acquired(result);
            assert!(dir.join(SESSION_LOCK_NAME).is_file());
            drop(session);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn merge_doc(doc: Document, extra: Option<Value>) -> Value {
        let mut value = serde_json::to_value(doc).expect("serialize doc");
        if let (Some(obj), Some(fields)) = (
            value.as_object_mut(),
            extra.and_then(|v| v.as_object().cloned()),
        ) {
            for (k, v) in fields {
                obj.insert(k, v);
            }
        }
        value
    }

    /// `[T5-P0-02]` + `[T5-P1-01]` + `[T5-P1-04]`: interrupting rollback after a
    /// sidecar backup is restored on disk and before persisting its `done` entry
    /// must remain resumable on retry, and completing rollback must restore both
    /// `wired_marker_before` and `login_recipes_before` before clearing progress.
    #[test]
    fn rollback_sidecar_crash_before_done_persists_started_and_resumes_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "irlume-rollback-sidecar-resume-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let live = dir.join("sddm");
        let sidecar = dir.join("sddm.pre-irlume");
        std::fs::write(&live, "wired\n").expect("live");
        std::fs::write(&sidecar, "applied-backup\n").expect("sidecar");

        let mut record = record_over(&[(
            "sddm",
            live.as_path(),
            &crate::logintx::sha256_hex(b"wired\n"),
        )]);
        record.action = "enable".into();
        record.surfaces[0].sidecar = Some(crate::logintx::SidecarRecord {
            path: sidecar.display().to_string(),
            before: None,
            after_sha256: Some(crate::logintx::sha256_hex(b"applied-backup\n")),
            created_by_tx_sha256: None,
            mode: None,
            uid: None,
            gid: None,
        });
        record.wired_marker_before = Some(crate::logintx::WiredMarkerBefore::Absent);
        let applied_marker = crate::logintx::WiredMarkerBefore::Present {
            login: true,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        };
        record.wired_marker_after = Some(applied_marker);
        record.login_recipes_before = Some(crate::logintx::LoginRecipesBefore::Absent);
        record.login_recipes_after = Some(crate::logintx::LoginRecipesBefore::Absent);

        let sidecar_key = crate::logintx::sidecar_progress_id("sddm");
        let persisted = std::cell::RefCell::new(crate::logintx::RollbackProgress::default());
        let cleared = std::cell::Cell::new(false);
        let marker_restored = std::cell::Cell::new(false);
        let recipes_restored = std::cell::Cell::new(false);

        // Run 1: allow begin(live), done(live), begin(sidecar), restore(sidecar),
        // then fail on done(sidecar) to simulate crash right after sidecar disk write.
        let mut fail_once = true;
        let mut note_progress = |_id: &str, prog: &crate::logintx::RollbackProgress| {
            if fail_once && prog.finished(&sidecar_key) {
                fail_once = false;
                return Err("simulated crash before sidecar done".into());
            }
            *persisted.borrow_mut() = prog.clone();
            Ok(())
        };
        let mut clear_progress = |_id: &str| {
            cleared.set(true);
            *persisted.borrow_mut() = crate::logintx::RollbackProgress::default();
            Ok(())
        };
        let mut restore_surface = |path: &std::path::Path,
                                   before: Option<&str>,
                                   meta: Option<(u32, u32, u32)>,
                                   expected: Option<&str>| {
            crate::pamwire::restore_surface_with(path, before, meta, expected, &|_| false)
        };
        let mut restore_recipes = |before: &crate::logintx::LoginRecipesBefore,
                                   _after: Option<&crate::logintx::LoginRecipesBefore>,
                                   _unconfirmed: bool,
                                   _touched: &[&str]| {
            assert_eq!(*before, crate::logintx::LoginRecipesBefore::Absent);
            recipes_restored.set(true);
            Ok(())
        };
        let mut restore_marker = |before: &crate::logintx::WiredMarkerBefore| {
            assert_eq!(*before, crate::logintx::WiredMarkerBefore::Absent);
            marker_restored.set(true);
            Ok(())
        };
        let load_progress = |_id: &str| persisted.borrow().clone();
        let current_marker = || applied_marker;
        let any_stack_wired = || false;
        let login_greeters_wired = || false;
        let lock_screens_wired = || false;
        let mut ops = RollbackOps {
            is_managed_path: &|_| true,
            snapshot: &|_, _| Ok("/tmp/snap".into()),
            load_progress: &load_progress,
            note_progress: &mut note_progress,
            clear_progress: &mut clear_progress,
            unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
            restore_surface: &mut restore_surface,
            restore_recipes: &mut restore_recipes,
            current_marker: &current_marker,
            any_stack_wired: &any_stack_wired,
            login_greeters_wired: &login_greeters_wired,
            lock_screens_wired: &lock_screens_wired,
            restore_marker: &mut restore_marker,
        };

        let (doc1, extra1, exit1) =
            rollback_restore_with("login.rollback", &record, true, 1, false, &mut ops);
        assert_eq!(exit1, ExitCode::FAILURE);
        let val1 = merge_doc(doc1, extra1);
        assert_eq!(val1["ok"], false);
        assert_eq!(val1["error"]["code"], "operation-failed");
        assert!(!cleared.get(), "progress must remain until retry finishes");
        assert!(
            !marker_restored.get() && !recipes_restored.get(),
            "metadata restore must not run until surfaces finish"
        );
        // Sidecar was already deleted on disk, AND `sidecar_key` is in `started`!
        assert!(!sidecar.exists(), "sidecar backup was already removed");
        assert_eq!(std::fs::read_to_string(&live).unwrap(), "before\n");
        assert!(
            persisted.borrow().touched(&sidecar_key),
            "begin(sidecar_key) must have been persisted before sidecar restore"
        );
        assert!(
            !persisted.borrow().finished(&sidecar_key),
            "done(sidecar_key) was not persisted yet"
        );

        // Precheck on retry must see ZERO blockers despite sidecar already being gone!
        let blockers = rollback_blockers_with(&record, &persisted.borrow(), &|_| false);
        assert!(
            !blockers.any(),
            "resumed rollback must not trip drift detection: changed={:?}, unreadable={:?}",
            blockers.changed,
            blockers.unreadable
        );

        // Dry-run preview while sidecar is still pending must still list `sddm`.
        let (preview_doc, preview_extra, preview_exit) =
            rollback_restore_with("login.rollback", &record, false, 1, false, &mut ops);
        assert_eq!(preview_exit, ExitCode::SUCCESS);
        let preview_val = merge_doc(preview_doc, preview_extra);
        assert_eq!(preview_val["data"]["would_restore"], json!(["sddm"]));

        // Run 2: retry finishes cleanly, restores marker + recipes, and clears progress.
        let (doc2, extra2, exit2) =
            rollback_restore_with("login.rollback", &record, true, 1, false, &mut ops);
        assert_eq!(exit2, ExitCode::SUCCESS);
        let val2 = merge_doc(doc2, extra2);
        assert_eq!(val2["ok"], true);
        assert_eq!(val2["data"]["applied"], true);
        assert!(recipes_restored.get(), "recipes restored before clear");
        assert!(marker_restored.get(), "marker restored before clear");
        assert!(cleared.get(), "progress cleared after full restore");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[T5-P2-02]` + `[T5-P2-03]`: dry-run preview omits surfaces already
    /// completely restored in progress, and an unconfirmed rollback sidecar
    /// failure includes `snapshot` in the failure envelope.
    #[test]
    fn rollback_preview_skips_completed_surfaces_and_backup_error_includes_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "irlume-rollback-preview-snap-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let first = dir.join("sddm");
        let second = dir.join("kde");
        let second_bak = dir.join("kde.pre-irlume");
        std::fs::write(&first, "before\n").expect("first");
        std::fs::write(&second, "wired\n").expect("second");
        std::fs::write(&second_bak, "bak\n").expect("bak");

        let mut record = record_over(&[
            (
                "sddm",
                first.as_path(),
                &crate::logintx::sha256_hex(b"wired\n"),
            ),
            (
                "kde",
                second.as_path(),
                &crate::logintx::sha256_hex(b"wired\n"),
            ),
        ]);
        record.surfaces[1].sidecar = Some(crate::logintx::SidecarRecord {
            path: second_bak.display().to_string(),
            before: None,
            after_sha256: Some(crate::logintx::sha256_hex(b"bak\n")),
            created_by_tx_sha256: None,
            mode: None,
            uid: None,
            gid: None,
        });

        let initial = crate::logintx::RollbackProgress {
            started: vec!["sddm".into(), crate::logintx::sidecar_progress_id("sddm")],
            done: vec!["sddm".into(), crate::logintx::sidecar_progress_id("sddm")],
            snapshot_dir: None,
        };
        let persisted = std::cell::RefCell::new(initial);
        let load_progress = |_id: &str| persisted.borrow().clone();
        let mut note_progress = |_id: &str, prog: &crate::logintx::RollbackProgress| {
            *persisted.borrow_mut() = prog.clone();
            Ok(())
        };
        let mut clear_progress = |_id: &str| Ok(());
        let mut restore_surface = |path: &std::path::Path,
                                   before: Option<&str>,
                                   meta: Option<(u32, u32, u32)>,
                                   expected: Option<&str>| {
            if path == second_bak {
                return Err("injected sidecar restore error".into());
            }
            crate::pamwire::restore_surface_with(path, before, meta, expected, &|_| false)
        };
        let mut restore_recipes = |_: &crate::logintx::LoginRecipesBefore,
                                   _: Option<&crate::logintx::LoginRecipesBefore>,
                                   _: bool,
                                   _: &[&str]| Ok(());
        let mut restore_marker = |_: &crate::logintx::WiredMarkerBefore| Ok(());
        let current_marker = || crate::logintx::WiredMarkerBefore::Absent;
        let any_stack_wired = || false;
        let login_greeters_wired = || false;
        let lock_screens_wired = || false;
        let mut ops = RollbackOps {
            is_managed_path: &|_| true,
            snapshot: &|_, _| Ok("/var/lib/irlume/login-snapshots/snap-123".into()),
            load_progress: &load_progress,
            note_progress: &mut note_progress,
            clear_progress: &mut clear_progress,
            unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
            restore_surface: &mut restore_surface,
            restore_recipes: &mut restore_recipes,
            current_marker: &current_marker,
            any_stack_wired: &any_stack_wired,
            login_greeters_wired: &login_greeters_wired,
            lock_screens_wired: &lock_screens_wired,
            restore_marker: &mut restore_marker,
        };

        // Preview omits already-done `sddm`, keeps pending `kde`.
        let (doc, extra, exit) =
            rollback_restore_with("login.rollback", &record, false, 1, true, &mut ops);
        assert_eq!(exit, ExitCode::SUCCESS);
        let val = merge_doc(doc, extra);
        assert_eq!(val["data"]["would_restore"], json!(["kde"]));

        // Unconfirmed apply that fails on sidecar restore includes `snapshot`.
        let (doc, extra, exit) =
            rollback_restore_with("login.rollback", &record, true, 1, true, &mut ops);
        assert_eq!(exit, ExitCode::FAILURE);
        let val = merge_doc(doc, extra);
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], "operation-failed");
        // `kde` had its live file restored but its sidecar backup failed: it
        // must NOT appear in `restored` while `would_restore` still lists it.
        assert_eq!(val["restored"], json!(["sddm"]));
        assert_eq!(val["stopped_at"], "kde");
        assert_eq!(val["snapshot"], "/var/lib/irlume/login-snapshots/snap-123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_preserves_wired_marker_on_post_apply_drift_or_external_wired_stacks() {
        use crate::logintx::WiredMarkerBefore as M;
        let base = M::Present {
            login: true,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        };
        let with_sudo = M::Present {
            login: true,
            sudo: true,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        };
        let sudo_only = M::Present {
            login: false,
            sudo: true,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        };
        let with_lock = M::Present {
            login: true,
            sudo: true,
            polkit: false,
            lock: true,
            face_lock_intent: false,
        };
        let with_polkit = M::Present {
            login: true,
            sudo: true,
            polkit: true,
            lock: true,
            face_lock_intent: false,
        };
        let sudo_and_polkit_no_lock = M::Present {
            login: true,
            sudo: true,
            polkit: true,
            lock: false,
            face_lock_intent: false,
        };
        let no_login_empty = M::Present {
            login: false,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        };

        // Normal enable -> rollback with no external wired stacks removes login.wired.
        assert_eq!(
            reconciled_wired_marker(M::Absent, Some(base), base, false, false, false, false),
            Some(M::Absent)
        );
        // Later `login enable --with-sudo --apply` updated login.wired -> clear
        // `login` while preserving `sudo` so reconcile repairs sudo without
        // re-wiring rolled-back greeters.
        assert_eq!(
            reconciled_wired_marker(M::Absent, Some(base), with_sudo, false, true, false, false),
            Some(sudo_only)
        );
        // Marker matches `expected_after` but an external stack (e.g. sudo) is
        // still wired while no greeter or lock is wired -> keep marker with login=false.
        assert_eq!(
            reconciled_wired_marker(M::Absent, Some(base), base, false, true, false, false),
            Some(no_login_empty)
        );
        // Existing sudo marker + later polkit opt-in drifted from `expected_after`
        // and rollback unwired the only lock stack -> preserve sudo and polkit
        // while reverting lock to before (false).
        assert_eq!(
            reconciled_wired_marker(
                with_sudo,
                Some(with_lock),
                with_polkit,
                false,
                true,
                true,
                false,
            ),
            Some(sudo_and_polkit_no_lock)
        );
        // Existing sudo marker with unchanged `expected_after` and no surviving
        // lock stack restores prior scope.
        assert_eq!(
            reconciled_wired_marker(
                with_sudo,
                Some(with_lock),
                with_lock,
                false,
                true,
                true,
                false,
            ),
            Some(with_sudo)
        );
        // Normal disable -> rollback re-arms prior marker.
        assert_eq!(
            reconciled_wired_marker(
                with_sudo,
                Some(M::Absent),
                M::Absent,
                false,
                true,
                true,
                false,
            ),
            Some(with_sudo)
        );
        // Unconfirmed rollback refuses to delete login.wired while another
        // stack remains wired (clearing login=false), and deletes it when no
        // stacks remain wired.
        assert_eq!(
            reconciled_wired_marker(M::Absent, None, with_sudo, true, true, false, false),
            Some(sudo_only)
        );
        assert_eq!(
            reconciled_wired_marker(M::Absent, None, base, true, false, false, false),
            Some(M::Absent)
        );

        // Independently wired lock stack surviving rollback (e.g. desktop switch
        // + later human enable) preserves `lock` and `face_lock_intent` while
        // clearing rolled-back greeter maintenance (`login: false`).
        let with_lock_and_intent = M::Present {
            login: true,
            sudo: false,
            polkit: false,
            lock: true,
            face_lock_intent: true,
        };
        let lock_only_with_intent = M::Present {
            login: false,
            sudo: false,
            polkit: false,
            lock: true,
            face_lock_intent: true,
        };
        let with_sudo_and_lock_intent = M::Present {
            login: true,
            sudo: true,
            polkit: false,
            lock: true,
            face_lock_intent: true,
        };
        // Drifted marker: tx wired greeter only (`base`), later desktop switch
        // wired a lock stack + intent -> rollback unwires greeter while lock
        // remains wired.
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                Some(base),
                with_lock_and_intent,
                false,
                true,
                false,
                true,
            ),
            Some(lock_only_with_intent)
        );
        // Non-drifted marker (`before == Absent` and `any_stack_wired`): tx
        // wired greeter + kde, later desktop switch wired cinnamon-screensaver
        // with identical flags -> rollback unwires greeter + kde, cinnamon lock
        // stays wired.
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                Some(with_lock_and_intent),
                with_lock_and_intent,
                false,
                true,
                false,
                true,
            ),
            Some(lock_only_with_intent)
        );
        // Unconfirmed rollback with surviving lock stack also preserves lock + intent.
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                None,
                with_lock_and_intent,
                true,
                true,
                false,
                true,
            ),
            Some(lock_only_with_intent)
        );
        // Existing `before` without lock, later independent lock still wired
        // after rollback preserves lock + intent alongside existing sudo/polkit.
        assert_eq!(
            reconciled_wired_marker(
                with_sudo,
                Some(with_lock),
                with_polkit,
                false,
                true,
                true,
                true,
            ),
            None
        );

        // Conversely, when rollback unwires the ONLY lock stack
        // (`lock_screens_wired == false`), both `lock` and `face_lock_intent`
        // clear cleanly even when an external `sudo` stack keeps login.wired alive.
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                Some(with_lock_and_intent),
                with_sudo_and_lock_intent,
                false,
                true,
                false,
                false,
            ),
            Some(sudo_only)
        );
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                Some(with_lock_and_intent),
                with_lock_and_intent,
                false,
                true,
                false,
                false,
            ),
            Some(no_login_empty)
        );
        assert_eq!(
            reconciled_wired_marker(
                M::Absent,
                None,
                with_sudo_and_lock_intent,
                true,
                true,
                false,
                false,
            ),
            Some(sudo_only)
        );
    }

    #[test]
    fn session_dir_ignores_xdg_runtime_for_root_and_owned_dir_enforces_strict_mode() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let (base, _guard) = crate::testenv::scratch("session-guard-c4-04");
        let uid = std::fs::metadata(&base).unwrap().uid();

        let runtime = base.join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        // For root (uid == 0), XDG_RUNTIME_DIR is ignored even if passed.
        let root_fallback = base.join("root-fallback");
        let _ = std::fs::remove_dir_all(&root_fallback);
        if uid != 0 {
            assert!(
                session_dir(Some(&runtime), 0, Some(&root_fallback)).is_none(),
                "uid 0 must ignore runtime_dir and require root ownership on fallback"
            );
        }

        // owned_dir accepts clean absolute 0o700 path owned by uid.
        assert!(owned_dir(&runtime, uid).is_some());

        // owned_dir rejects 0o750 / 0o755 permissions (mode & 0o077 != 0).
        for bad_mode in [0o750, 0o755, 0o770] {
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                owned_dir(&runtime, uid).is_none(),
                "mode {bad_mode:o} must be rejected"
            );
        }
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        // owned_dir rejects trailing slashes, `.`, `..`, and `//`.
        let with_slash = std::path::PathBuf::from(format!("{}/", runtime.display()));
        let with_dot = runtime.join(".");
        let with_dotdot = runtime.join("..").join("runtime");
        let with_double = std::path::PathBuf::from(format!("{}//", base.display())).join("runtime");
        for bad in [&with_slash, &with_dot, &with_dotdot, &with_double] {
            assert!(
                owned_dir(bad, uid).is_none(),
                "non-canonical path must be rejected: {}",
                bad.display()
            );
        }

        // owned_dir rejects symlinked ancestors (O_NOFOLLOW walk).
        let link_parent = base.join("link-parent");
        std::os::unix::fs::symlink(&base, &link_parent).unwrap();
        assert!(
            owned_dir(&link_parent.join("runtime"), uid).is_none(),
            "symlinked ancestor must be rejected by O_NOFOLLOW walk"
        );
    }

    #[test]
    fn session_guard_acquire_succeeds_through_search_only_0711_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (base, _scratch) = crate::testenv::scratch("session-0711-ancestor");
        let ancestor = base.join("search-only-parent");
        let runtime = ancestor.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            }
        }
        // Mode 0o111 (execute/search only, no read bit) reproduces the exact
        // kernel permission check of a root-owned 0711 ancestor directory for
        // an unprivileged caller: `openat(O_RDONLY)` returns EACCES while
        // `openat(O_PATH)` succeeds.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
        let _restore = RestorePerm(ancestor.clone());

        let uid = own_uid();
        if uid != 0 {
            let prev = std::env::var_os("XDG_RUNTIME_DIR");
            std::env::set_var("XDG_RUNTIME_DIR", &runtime);
            let acquired = SessionGuard::acquire();
            match prev {
                Some(v) => std::env::set_var("XDG_RUNTIME_DIR", v),
                None => std::env::remove_var("XDG_RUNTIME_DIR"),
            }
            assert!(
                acquired.is_ok(),
                "SessionGuard::acquire() must traverse search-only (0711/0111) ancestor via O_PATH"
            );
        } else {
            let acquired = SessionGuard::acquire_in(None, uid, Some(&runtime));
            assert!(
                acquired.is_ok(),
                "fallback SessionGuard::acquire_in() must traverse search-only ancestor via O_PATH"
            );
        }
    }

    #[test]
    fn interrupted_prepared_rollback_cleans_tx_created_sidecar_and_preserves_foreign_backup() {
        let (dir, _guard) = crate::testenv::scratch("prepared-sidecar-a2");
        let live = dir.join("sddm");
        let sidecar = dir.join("sddm.pre-irlume");
        let before = "auth required pam_unix.so\n";
        let bak_sha = crate::logintx::sha256_hex(before.as_bytes());
        std::fs::write(&live, before).unwrap();
        std::fs::write(&sidecar, before).unwrap();

        let make_record = || {
            let mut rec = record_over(&[("sddm", live.as_path(), &bak_sha)]);
            rec.status = crate::logintx::TransactionStatus::Prepared;
            rec.surfaces[0].before = Some(before.into());
            rec.surfaces[0].sidecar = Some(crate::logintx::SidecarRecord {
                path: sidecar.display().to_string(),
                before: None,
                after_sha256: None,
                created_by_tx_sha256: Some(bak_sha.clone()),
                mode: None,
                uid: None,
                gid: None,
            });
            rec
        };

        let run_rb = |record: &crate::logintx::Transaction| {
            let persisted = std::cell::RefCell::new(crate::logintx::RollbackProgress::default());
            let load_progress = |_id: &str| persisted.borrow().clone();
            let mut note_progress = |_id: &str, prog: &crate::logintx::RollbackProgress| {
                *persisted.borrow_mut() = prog.clone();
                Ok(())
            };
            let mut clear_progress = |_id: &str| Ok(());
            let mut restore_surface =
                |path: &std::path::Path,
                 b: Option<&str>,
                 meta: Option<(u32, u32, u32)>,
                 expected: Option<&str>| {
                    crate::pamwire::restore_surface_with(path, b, meta, expected, &|_| false)
                };
            let mut restore_recipes = |_: &crate::logintx::LoginRecipesBefore,
                                       _: Option<&crate::logintx::LoginRecipesBefore>,
                                       _: bool,
                                       _: &[&str]| Ok(());
            let mut restore_marker = |_: &crate::logintx::WiredMarkerBefore| Ok(());
            let current_marker = || crate::logintx::WiredMarkerBefore::Absent;
            let any_stack_wired = || false;
            let login_greeters_wired = || false;
            let lock_screens_wired = || false;
            let mut ops = RollbackOps {
                is_managed_path: &|_| true,
                snapshot: &|_, _| Ok("/tmp/snap".into()),
                load_progress: &load_progress,
                note_progress: &mut note_progress,
                clear_progress: &mut clear_progress,
                unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
                restore_surface: &mut restore_surface,
                restore_recipes: &mut restore_recipes,
                current_marker: &current_marker,
                any_stack_wired: &any_stack_wired,
                login_greeters_wired: &login_greeters_wired,
                lock_screens_wired: &lock_screens_wired,
                restore_marker: &mut restore_marker,
            };
            rollback_restore_with("login.rollback", record, true, 1, true, &mut ops)
        };

        // Case 1: sidecar bytes match `created_by_tx_sha256` -> removed cleanly.
        let rec = make_record();
        let (_doc, _extra, exit) = run_rb(&rec);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(
            !sidecar.exists(),
            "tx-created sidecar matching created_by_tx_sha256 must be removed on interrupted-apply rollback"
        );

        // Case 2: an unrelated later `.pre-irlume` has different bytes -> preserved, fails safely.
        let foreign = "auth required pam_other.so\n";
        std::fs::write(&sidecar, foreign).unwrap();
        let (doc, extra, exit) = run_rb(&rec);
        assert_eq!(exit, ExitCode::FAILURE);
        let val = merge_doc(doc, extra);
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], "operation-failed");
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            foreign,
            "unrelated later .pre-irlume backup must NOT be deleted"
        );
    }

    #[test]
    fn auth_operational_error_distinguishes_camera_faults_from_policy_and_liveness() {
        use irlume_common::OutcomeCause;
        assert_eq!(
            auth_operational_error(Some(OutcomeCause::CameraUnavailable)),
            Some(("operation-failed", false))
        );
        assert_eq!(
            auth_operational_error(Some(OutcomeCause::CameraInUse)),
            Some(("camera-busy", true))
        );
        assert_eq!(
            auth_operational_error(Some(OutcomeCause::SetupUnavailable)),
            Some(("operation-failed", false))
        );
        assert_eq!(
            auth_operational_error(Some(OutcomeCause::LivenessRefused)),
            None
        );
        assert_eq!(auth_operational_error(Some(OutcomeCause::Policy)), None);
        assert_eq!(
            auth_operational_error(Some(OutcomeCause::BelowThreshold)),
            None
        );
        assert_eq!(auth_operational_error(None), None);
    }

    #[test]
    fn rollback_refuses_unmanaged_sidecar_path_before_snapshotting() {
        let mut record = record_over(&[("sddm", std::path::Path::new("/etc/pam.d/sddm"), "abc")]);
        record.surfaces[0].sidecar = Some(crate::logintx::SidecarRecord {
            path: "/etc/shadow".into(),
            before: None,
            after_sha256: None,
            created_by_tx_sha256: None,
            mode: None,
            uid: None,
            gid: None,
        });
        let snap_calls = std::cell::Cell::new(0usize);
        let load_progress = |_id: &str| crate::logintx::RollbackProgress::default();
        let mut note_progress = |_id: &str, _prog: &crate::logintx::RollbackProgress| Ok(());
        let mut clear_progress = |_id: &str| Ok(());
        let mut restore_surface = |_: &std::path::Path,
                                   _: Option<&str>,
                                   _: Option<(u32, u32, u32)>,
                                   _: Option<&str>| Ok(());
        let mut restore_recipes = |_: &crate::logintx::LoginRecipesBefore,
                                   _: Option<&crate::logintx::LoginRecipesBefore>,
                                   _: bool,
                                   _: &[&str]| Ok(());
        let mut restore_marker = |_: &crate::logintx::WiredMarkerBefore| Ok(());
        let current_marker = || crate::logintx::WiredMarkerBefore::Absent;
        let any_stack_wired = || false;
        let login_greeters_wired = || false;
        let lock_screens_wired = || false;
        let snapshot = |_rec: &crate::logintx::Transaction, _resume: Option<&std::path::Path>| {
            snap_calls.set(snap_calls.get() + 1);
            Ok("/tmp/snap".into())
        };
        let is_managed = |p: &str| p.starts_with("/etc/pam.d/");
        let mut ops = RollbackOps {
            is_managed_path: &is_managed,
            snapshot: &snapshot,
            load_progress: &load_progress,
            note_progress: &mut note_progress,
            clear_progress: &mut clear_progress,
            unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
            restore_surface: &mut restore_surface,
            restore_recipes: &mut restore_recipes,
            current_marker: &current_marker,
            any_stack_wired: &any_stack_wired,
            login_greeters_wired: &login_greeters_wired,
            lock_screens_wired: &lock_screens_wired,
            restore_marker: &mut restore_marker,
        };
        let (doc, extra, exit) =
            rollback_restore_with("login.rollback", &record, true, 1, true, &mut ops);
        assert_eq!(exit, ExitCode::FAILURE);
        let val = merge_doc(doc, extra);
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], "unmanaged-path");
        assert_eq!(
            snap_calls.get(),
            0,
            "snapshot must not run when sidecar path is unmanaged"
        );
    }

    #[test]
    fn validate_pre_apply_recipes_refuses_unreadable_before_first_pam_write() {
        let err = validate_pre_apply_recipes(&crate::logintx::LoginRecipesBefore::Unreadable)
            .expect_err("unreadable login recipes must fail pre-apply validation");
        assert!(err.contains("cannot capture"), "{err}");
        assert!(validate_pre_apply_recipes(&crate::logintx::LoginRecipesBefore::Absent).is_ok());
        assert!(validate_pre_apply_recipes(&crate::logintx::LoginRecipesBefore::Invalid).is_ok());
    }

    #[test]
    fn plan_id_changes_when_greeter_recipe_flags_change() {
        let make_planned = |recipe_state: &str| {
            vec![crate::pamwire::PlannedSurface {
                id: "gdm-password",
                role: "login",
                change: crate::pamwire::PlannedChange::Wire,
                state: format!("present sha256:aaa sha256:bbb {recipe_state}"),
                want: true,
                face_blocked: false,
                kept: false,
                adjustable: false,
            }]
        };
        let id_ondemand = plan_id(
            "enable",
            &make_planned("recipe=face:1,keyring:1,ondemand:1"),
        );
        let id_immediate = plan_id(
            "enable",
            &make_planned("recipe=face:1,keyring:1,ondemand:0"),
        );
        assert_ne!(
            id_ondemand, id_immediate,
            "plan_id must bind greeter recipe flags so apply rejects drifted recipes"
        );
    }

    #[test]
    fn resuming_legacy_unconfirmed_rollback_reuses_legacy_snapshot_dir() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!(
            "irlume-rollback-legacy-resume-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let first = dir.join("sddm");
        std::fs::write(&first, "before\n").expect("first");
        let record = record_over(&[(
            "sddm",
            first.as_path(),
            &crate::logintx::sha256_hex(b"wired\n"),
        )]);
        let expected_legacy = crate::logintx::legacy_rollback_snapshot_dir(&record.id);

        let run_case = |initial: crate::logintx::RollbackProgress| -> Option<std::path::PathBuf> {
            let observed: std::cell::RefCell<Option<Option<std::path::PathBuf>>> =
                std::cell::RefCell::new(None);
            let persisted = std::cell::RefCell::new(initial);
            let load_progress = |_id: &str| persisted.borrow().clone();
            let mut note_progress = |_id: &str, prog: &crate::logintx::RollbackProgress| {
                *persisted.borrow_mut() = prog.clone();
                Ok(())
            };
            let mut clear_progress = |_id: &str| Ok(());
            let mut restore_surface =
                |path: &std::path::Path,
                 before: Option<&str>,
                 meta: Option<(u32, u32, u32)>,
                 expected: Option<&str>| {
                    crate::pamwire::restore_surface_with(path, before, meta, expected, &|_| false)
                };
            let mut restore_recipes = |_: &crate::logintx::LoginRecipesBefore,
                                       _: Option<&crate::logintx::LoginRecipesBefore>,
                                       _: bool,
                                       _: &[&str]| Ok(());
            let mut restore_marker = |_: &crate::logintx::WiredMarkerBefore| Ok(());
            let current_marker = || crate::logintx::WiredMarkerBefore::Absent;
            let any_stack_wired = || false;
            let login_greeters_wired = || false;
            let lock_screens_wired = || false;
            let snapshot = |_rec: &crate::logintx::Transaction,
                            resume_dir: Option<&std::path::Path>| {
                *observed.borrow_mut() = Some(resume_dir.map(std::path::Path::to_path_buf));
                Ok(resume_dir
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "/var/lib/irlume/login-snapshots/fresh".into()))
            };
            let mut ops = RollbackOps {
                is_managed_path: &|_| true,
                snapshot: &snapshot,
                load_progress: &load_progress,
                note_progress: &mut note_progress,
                clear_progress: &mut clear_progress,
                unchanged_since_apply: &crate::logintx::unchanged_since_apply_excluding,
                restore_surface: &mut restore_surface,
                restore_recipes: &mut restore_recipes,
                current_marker: &current_marker,
                restore_marker: &mut restore_marker,
                any_stack_wired: &any_stack_wired,
                login_greeters_wired: &login_greeters_wired,
                lock_screens_wired: &lock_screens_wired,
            };
            let (_env, _tx, code) =
                rollback_restore_with("login.rollback", &record, true, 1, true, &mut ops);
            assert_eq!(code, ExitCode::SUCCESS);
            observed.into_inner().expect("snapshot invoked")
        };

        // Legacy interrupted progress (non-empty `started`, `snapshot_dir: None`)
        // must reuse `<store>/<id>.before-rollback`.
        let legacy_resume = run_case(crate::logintx::RollbackProgress {
            started: vec!["sddm".into()],
            done: Vec::new(),
            snapshot_dir: None,
        });
        assert_eq!(legacy_resume.as_deref(), Some(expected_legacy.as_path()));

        // Fresh independent rollback (`started` and `done` empty, `snapshot_dir: None`)
        // must pass `None` to allocate a new generation directory.
        let fresh_resume = run_case(crate::logintx::RollbackProgress::default());
        assert_eq!(fresh_resume, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compatible_scans_present_preserves_unknown_empty_and_mismatch() {
        use std::collections::BTreeMap;
        let profile = |scans: usize, live: Option<&str>, map: &[(&str, usize)]| {
            let mut scans_by_recognizer = BTreeMap::new();
            for (k, v) in map {
                scans_by_recognizer.insert((*k).to_owned(), *v);
            }
            irlume_common::ProfileSummary {
                name: "Face Profile 1".into(),
                scans: (0..scans).map(|i| format!("Scan {i}")).collect(),
                scans_by_recognizer,
                live_recognizer: live.map(str::to_owned),
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }
        };

        // Empty profiles -> None (omit field).
        assert_eq!(compatible_scans_present(&[]), None);
        // Legacy daemon (no live_recognizer / empty counts) -> None (unknown != zero).
        assert_eq!(compatible_scans_present(&[profile(2, None, &[])]), None);
        assert_eq!(
            compatible_scans_present(&[profile(2, Some("glintr100"), &[])]),
            None
        );
        // Compatible scans > 0 -> Some(true).
        assert_eq!(
            compatible_scans_present(&[profile(2, Some("glintr100"), &[("glintr100", 2)])]),
            Some(true)
        );
        // Enrolled profiles exist, but 0 scans belong to loaded recognizer -> Some(false).
        assert_eq!(
            compatible_scans_present(&[profile(2, Some("litert"), &[("glintr100", 2)])]),
            Some(false)
        );
    }

    #[test]
    fn camera_diagnostics_transport_errors_preserve_io_kind_and_honest_messages() {
        use crate::DaemonRequestFailure;

        let eacces = DaemonRequestFailure::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        ));
        let (code, retryable, msg) = classify_camera_diagnostics_failure(&eacces);
        assert_eq!(code, "not-authorized");
        assert!(!retryable);
        assert!(!msg.contains("systemctl enable --now"), "{msg}");

        let timeout = DaemonRequestFailure::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        let (code, retryable, msg) = classify_camera_diagnostics_failure(&timeout);
        assert_eq!(code, "deadline-expired");
        assert!(retryable);
        assert!(
            !msg.contains("Authentication window expired"),
            "diagnostic timeout must not say Authentication window expired: {msg}"
        );

        let malformed = DaemonRequestFailure::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad json",
        ));
        let (code, retryable, msg) = classify_camera_diagnostics_failure(&malformed);
        assert_eq!(code, "protocol-error");
        assert!(!retryable);
        assert!(!msg.contains("systemctl enable --now"), "{msg}");

        let absent = DaemonRequestFailure::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no socket",
        ));
        let (code, retryable, msg) = classify_camera_diagnostics_failure(&absent);
        assert_eq!(code, "daemon-unavailable");
        assert!(retryable);
        assert!(
            msg.contains("systemctl status irlumed") && !msg.contains("systemctl enable --now"),
            "{msg}"
        );

        let deadline_msg = camera_diagnostics_error_message("deadline-expired").unwrap();
        assert!(
            !deadline_msg.contains("Authentication window expired"),
            "{deadline_msg}"
        );

        // auth.test shares the same IO classifier so PermissionDenied, TimedOut,
        // and InvalidData are never mislabeled as daemon-unavailable.
        let (code, retryable, msg) = classify_auth_test_failure(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "eacces",
        ));
        assert_eq!((code, retryable), ("not-authorized", false));
        assert!(!msg.unwrap().contains("systemctl enable --now"));

        let (code, retryable, _) = classify_auth_test_failure(&std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timeout",
        ));
        assert_eq!((code, retryable), ("deadline-expired", true));

        let (code, retryable, _) = classify_auth_test_failure(&std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad json",
        ));
        assert_eq!((code, retryable), ("protocol-error", false));

        let (code, retryable, _) = classify_auth_test_failure(&std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no socket",
        ));
        assert_eq!((code, retryable), ("daemon-unavailable", true));
    }

    #[test]
    fn login_status_surface_blocked_reason_is_emitted_only_for_blocked_lightdm_login() {
        let blocked = login_surface_json_entry(
            "lightdm",
            crate::pamwire::ROLE_LOGIN,
            true,
            false,
            None,
            crate::pamwire::SurfaceReadState::Readable,
            true,
        );
        assert_eq!(blocked["blocked_reason"], json!("remote_seat_lightdm"));

        let unblocked = login_surface_json_entry(
            "lightdm",
            crate::pamwire::ROLE_LOGIN,
            true,
            true,
            Some("on-demand"),
            crate::pamwire::SurfaceReadState::Readable,
            false,
        );
        assert!(unblocked.get("blocked_reason").is_none());

        let other_surface = login_surface_json_entry(
            "sddm",
            crate::pamwire::ROLE_LOGIN,
            true,
            false,
            None,
            crate::pamwire::SurfaceReadState::Readable,
            true,
        );
        assert!(other_surface.get("blocked_reason").is_none());
    }
}
