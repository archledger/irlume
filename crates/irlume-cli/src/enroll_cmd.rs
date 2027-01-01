// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Face enrollment, profile management, and camera selection/tuning commands.

use crate::*;

/// Parse `--scans N` for a command that captures biometrics. A state-changing
/// biometric command must not silently substitute a different operation: an
/// unparseable or zero count is a usage error, not "capture the default". This
/// lives in one place because `enroll` was written without the check that
/// `profiles add-scan` documents, so `enroll --scans abc` fired a real capture
/// at the default count. `Ok(None)` means the flag was absent.
#[cfg(test)]
pub(crate) fn scans_flag(
    args: &[String],
    tool: &str,
) -> Result<Option<usize>, std::process::ExitCode> {
    match flag(args, "--scans") {
        // PRESENT with nothing after it is an omission, not an absence. `flag`
        // answers None for both, so `enroll --scans` fired a real capture at the
        // default count while the user had asked for a number and lost it.
        None if flag_present(args, "--scans") => {
            eprintln!("[{tool}] --scans requires a count");
            Err(std::process::ExitCode::from(2))
        }
        None => Ok(None),
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => Ok(Some(n)),
            _ => {
                eprintln!("[{tool}] --scans must be a positive integer");
                Err(std::process::ExitCode::from(2))
            }
        },
    }
}

/// Parsed arguments for `irlume enroll --improve [--profile P] [--scans N] [--refresh]`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ImproveArgs {
    pub(crate) profile: Option<String>,
    pub(crate) scans: usize,
    pub(crate) refresh: bool,
}

/// Resolution of a target profile for `irlume enroll --improve`.
#[derive(Debug)]
pub(crate) enum ImproveProfileResolution<'a> {
    Selected(&'a irlume_common::ProfileSummary),
    NoProfiles,
    NotFound(String),
    Ambiguous(Vec<String>),
}

/// Consume a global `--user <name>` or `--user=<name>` option at `args[idx]`,
/// validating that it appears at most once and carries a non-flag username.
fn consume_global_user_flag(
    args: &[String],
    idx: usize,
    seen_user: &mut bool,
) -> Option<Result<usize, String>> {
    let token = args.get(idx)?.as_str();
    if token == "--user" {
        if *seen_user {
            return Some(Err("--user may be given only once".into()));
        }
        let Some(value) = args.get(idx + 1).map(String::as_str) else {
            return Some(Err("--user requires a username".into()));
        };
        if value.is_empty() || value.starts_with("--") {
            return Some(Err("--user requires a username".into()));
        }
        *seen_user = true;
        return Some(Ok(idx + 2));
    }
    if let Some(value) = token.strip_prefix("--user=") {
        if *seen_user {
            return Some(Err("--user may be given only once".into()));
        }
        if value.is_empty() || value.starts_with("--") {
            return Some(Err("--user requires a username".into()));
        }
        *seen_user = true;
        return Some(Ok(idx + 1));
    }
    None
}

// `flag` accepts a literal `--refresh` as the value of the first `--name`.
fn has_refresh_option(args: &[String], accepts_name: bool) -> bool {
    let mut args = args.iter().map(String::as_str);
    let mut name_pending = accepts_name;
    while let Some(arg) = args.next() {
        if name_pending && (arg == "--name" || arg.starts_with("--name=")) {
            name_pending = false;
            if arg == "--name" {
                args.next();
            }
        } else if arg == "--refresh" || arg.starts_with("--refresh=") {
            return true;
        }
    }
    false
}

/// Parse `--improve` and its options on `irlume enroll`.
///
/// Returns `Ok(None)` when `--improve` is absent and no `--improve`-only flags
/// were supplied, `Ok(Some(ImproveArgs))` when `--improve` is valid, or
/// `Err(reason)` for exit-2 usage errors.
pub(crate) fn parse_enroll_improve_args(args: &[String]) -> Result<Option<ImproveArgs>, String> {
    if args.iter().any(|a| a.starts_with("--improve=")) {
        return Err("--improve takes no value".into());
    }
    let improve = args.iter().any(|a| a == "--improve");
    if !improve {
        if flag_present(args, "--profile") {
            return Err("--profile is only valid with --improve".into());
        }
        if has_refresh_option(args, true) {
            return Err("--refresh is only valid with --improve".into());
        }
        return Ok(None);
    }

    for incompatible in [
        "--reset",
        "--add-camera",
        "--name",
        "--camera-choice",
        "--split-camera-choice",
    ] {
        if flag_present(args, incompatible) {
            return Err(format!("--improve cannot be combined with {incompatible}"));
        }
    }

    let (profile, scans, refresh) = parse_scan_options(args, "--improve")?;
    Ok(Some(ImproveArgs {
        profile,
        scans: scans.unwrap_or(irlume_core::storage::IMPROVE_SCANS),
        refresh,
    }))
}

fn parse_scan_options(
    args: &[String],
    action: &str,
) -> Result<(Option<String>, Option<usize>, bool), String> {
    let mut idx = usize::from(matches!(
        args.first().map(String::as_str),
        Some("enroll" | "profiles")
    ));
    let mut seen_action = false;
    let mut seen_refresh = false;
    let mut seen_user = false;
    let mut profile: Option<String> = None;
    let mut scans: Option<usize> = None;

    while idx < args.len() {
        let token = args[idx].as_str();
        if token == action {
            if seen_action {
                return Err(format!("{action} may be given only once"));
            }
            seen_action = true;
            idx += 1;
            continue;
        }
        if token.starts_with("--refresh=") {
            return Err("--refresh takes no value".into());
        }
        if token == "--refresh" {
            if seen_refresh {
                return Err("--refresh may be given only once".into());
            }
            seen_refresh = true;
            idx += 1;
            continue;
        }
        if let Some(step) = consume_global_user_flag(args, idx, &mut seen_user) {
            idx = step?;
            continue;
        }
        if token == "--profile" {
            if profile.is_some() {
                return Err("--profile may be given only once".into());
            }
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err("--profile requires a profile name".into());
            };
            if val.is_empty() || val.starts_with("--") {
                return Err("--profile requires a profile name".into());
            }
            profile = Some(val.to_string());
            idx += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--profile=") {
            if profile.is_some() {
                return Err("--profile may be given only once".into());
            }
            if val.is_empty() {
                return Err("--profile requires a profile name".into());
            }
            profile = Some(val.to_string());
            idx += 1;
            continue;
        }
        if token == "--scans" {
            if scans.is_some() {
                return Err("--scans may be given only once".into());
            }
            let Some(raw) = args.get(idx + 1).map(String::as_str) else {
                return Err("--scans requires a count".into());
            };
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "--scans must be a positive integer".to_string())?;
            scans = Some(n);
            idx += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--scans=") {
            if scans.is_some() {
                return Err("--scans may be given only once".into());
            }
            if raw.is_empty() {
                return Err("--scans requires a count".into());
            }
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "--scans must be a positive integer".to_string())?;
            scans = Some(n);
            idx += 1;
            continue;
        }
        return Err(format!("unexpected argument '{token}' with {action}"));
    }

    if !seen_action {
        return Err(format!("missing {action}"));
    }
    Ok((profile, scans, seen_refresh))
}

/// Resolve which existing profile `irlume enroll --improve` should add scans to.
pub(crate) fn resolve_improve_profile<'a>(
    profiles: &'a [irlume_common::ProfileSummary],
    requested: Option<&str>,
) -> ImproveProfileResolution<'a> {
    if profiles.is_empty() {
        return ImproveProfileResolution::NoProfiles;
    }
    if let Some(name) = requested {
        return match profiles.iter().find(|p| p.name == name) {
            Some(p) => ImproveProfileResolution::Selected(p),
            None => ImproveProfileResolution::NotFound(name.to_string()),
        };
    }
    if profiles.len() == 1 {
        ImproveProfileResolution::Selected(&profiles[0])
    } else {
        ImproveProfileResolution::Ambiguous(profiles.iter().map(|p| p.name.clone()).collect())
    }
}

/// Format optional 6-bin heuristic frontal pose spread histograms for CLI output.
fn format_pose_spread_bins(cov: &irlume_common::ProfileCoverage) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(bins) = cov.yaw_bins_6 {
        let filled = bins.iter().filter(|&&c| c > 0).count();
        parts.push(format!(
            "yaw {filled}/6 [{},{},{},{},{},{}]",
            bins[0], bins[1], bins[2], bins[3], bins[4], bins[5]
        ));
    }
    if let Some(bins) = cov.pitch_bins_6 {
        let filled = bins.iter().filter(|&&c| c > 0).count();
        parts.push(format!(
            "pitch {filled}/6 [{},{},{},{},{},{}]",
            bins[0], bins[1], bins[2], bins[3], bins[4], bins[5]
        ));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("pose spread {}", parts.join(" ")))
    }
}

/// Format a concise single-line pose and lighting coverage summary for CLI output.
pub(crate) fn format_coverage_line(cov: &irlume_common::ProfileCoverage) -> String {
    if cov.total_scans == 0 {
        return format!("coverage: 0/{} scans", cov.max_scans);
    }
    if cov.classified_scans == 0 {
        return format!(
            "coverage: legacy ({}/{} scans, no pose/lighting metadata yet)",
            cov.total_scans, cov.max_scans
        );
    }
    let header = if cov.classified_scans < cov.total_scans {
        format!(
            "coverage: {}/{} scans ({} classified)",
            cov.total_scans, cov.max_scans, cov.classified_scans
        )
    } else {
        format!("coverage: {}/{} scans", cov.total_scans, cov.max_scans)
    };
    let mut line = format!(
        "{header} | yaw L:{} C:{} R:{} | pitch U:{} L:{} D:{} | light dim:{} norm:{} bright:{}",
        cov.yaw.left,
        cov.yaw.center,
        cov.yaw.right,
        cov.pitch.up,
        cov.pitch.level,
        cov.pitch.down,
        cov.lighting.dim,
        cov.lighting.normal,
        cov.lighting.bright,
    );
    if let Some(spread) = format_pose_spread_bins(cov) {
        line.push_str(" | ");
        line.push_str(&spread);
    }
    line
}

/// Bind an `enroll --improve` `AddScan` request to the backend generation
/// returned by the listing that selected the target profile.
///
/// On a backend-configured host, refuses when the listing carried no
/// generation, carried the default zero generation, or no longer matches the
/// configured selection instead of re-listing a fresh generation.
pub(crate) fn bind_improve_request(
    user: &str,
    profile: String,
    scans: usize,
    allow_generational_prune: bool,
    listed_generation: Option<[u8; 16]>,
    configured_selection: Option<
        Result<irlume_common::backend::Selection, irlume_common::backend::SelectionError>,
    >,
) -> Result<irlume_common::Request, String> {
    use irlume_common::Request;

    let request = if allow_generational_prune {
        Request::RefreshScan {
            user: user.to_string(),
            profile,
            scans: Some(scans),
            report_enrollment: true,
        }
    } else {
        Request::AddScan {
            user: user.to_string(),
            profile,
            scans: Some(scans),
            report_enrollment: true,
        }
    };
    if let Some(selected) = configured_selection {
        let selected = selected.map_err(|error| error.to_string())?;
        let Some(generation) = listed_generation else {
            return Err(
                "cannot establish the active face store; refresh profiles after restarting irlumed"
                    .into(),
            );
        };
        if generation == [0; 16] || generation != selected.generation {
            return Err(
                "the configured backend is not the one that listed these profiles; restart irlumed and refresh profiles"
                    .into(),
            );
        }
        return Ok(request.bind_profile_generation(generation));
    }
    Ok(match listed_generation {
        Some(generation) => request.bind_profile_generation(generation),
        None => request,
    })
}

const REFRESH_WRITE_NOTICE: &str = "After replacing scans, use a daemon that supports --refresh \
    for all profile edits. An older daemon erases refresh history on write.";

/// Show pose and lighting coverage, then send `AddScan` or an explicit `RefreshScan`.
fn enroll_improve(user: &str, improve: ImproveArgs) -> std::process::ExitCode {
    use irlume_common::{Request, Response};

    let list_reply = daemon_request(&Request::ListProfiles {
        user: user.to_string(),
        structured_errors: false,
        handles: false,
        report_backend_generation: true,
    });
    let (target_profile, pre_coverage, backend_generation) = match list_reply {
        Ok(Response::Enrollment {
            profiles,
            backend_generation,
            ..
        }) => match resolve_improve_profile(&profiles, improve.profile.as_deref()) {
            ImproveProfileResolution::Selected(summary) => (
                summary.name.clone(),
                summary.coverage.clone(),
                backend_generation,
            ),
            ImproveProfileResolution::NoProfiles => {
                eprintln!(
                    "[enroll] '{user}' has no enrolled face profiles yet; run `irlume enroll` first"
                );
                return std::process::ExitCode::FAILURE;
            }
            ImproveProfileResolution::NotFound(name) => {
                eprintln!("[enroll] no face profile '{name}' for '{user}'");
                return std::process::ExitCode::FAILURE;
            }
            ImproveProfileResolution::Ambiguous(names) => {
                eprintln!(
                    "[enroll] '{user}' has multiple face profiles ({}); choose one with --profile <name>",
                    names.join(", ")
                );
                return std::process::ExitCode::from(2);
            }
        },
        Ok(Response::Error(e)) => {
            eprintln!("enroll --improve failed: {e}");
            return std::process::ExitCode::FAILURE;
        }
        Ok(other) => {
            eprintln!("enroll --improve: unexpected response {other:?}");
            return std::process::ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("enroll --improve: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let configured_selection = (!profile_backend_record_absent()).then(|| {
        irlume_common::backend::read_selection(std::path::Path::new(
            irlume_common::backend::SELECTION_PATH,
        ))
    });
    let request = match bind_improve_request(
        user,
        target_profile.clone(),
        improve.scans,
        improve.refresh,
        backend_generation,
        configured_selection,
    ) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("enroll --improve: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    if let Some(cov) = &pre_coverage {
        println!(
            "[enroll] improving '{target_profile}': {}",
            format_coverage_line(cov)
        );
        let tips = cov.suggested_next_conditions();
        if !tips.is_empty() {
            println!("[enroll] suggested next conditions: {}", tips.join("; "));
        }
    }
    if !is_root() {
        eprintln!("[enroll] approve the system authentication dialog before capture; each additional scan request needs approval");
    }
    if improve.refresh {
        eprintln!("[enroll] {REFRESH_WRITE_NOTICE}");
        eprintln!(
            "[enroll] '{user}': refreshing up to {} scan(s) on '{target_profile}' (oldest eligible scans will be replaced if full); stay in frame, look at the camera…",
            improve.scans
        );
    } else {
        eprintln!(
            "[enroll] '{user}': adding {} scan(s) to '{target_profile}'; stay in frame, look at the camera…",
            improve.scans
        );
    }
    match daemon_request_observed(&request) {
        Ok(Response::Enrolled {
            profile,
            added,
            total,
            ambient_lit,
            coverage,
            ..
        }) => {
            if let Some(n) = ambient_lit.filter(|&n| n > 0) {
                println!(
                    "[enroll] {n} scan(s) were lit mainly by the room, not provably by the \
                     IR emitter; dark-room login is unverified. Check it with the lights \
                     off: irlume identify"
                );
            }
            println!("[enroll] improved '{profile}': added {added} scan(s) ({total} total)");
            if let Some(cov) = coverage {
                println!("[enroll] {}", format_coverage_line(&cov));
                let next = cov.suggested_next_conditions();
                if !next.is_empty() {
                    println!("[enroll] next: {}", next.join("; "));
                }
            }
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Ok(msg)) => {
            println!("[enroll] {msg}");
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("enroll --improve failed: {e}");
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("enroll --improve: unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("enroll --improve: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Enrollment mode for ordinary `irlume enroll` (excludes `--improve`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnrollMode {
    New { reset: bool },
    AddCamera,
}

/// Validated arguments for ordinary `irlume enroll` (non-`--improve`).
#[derive(Debug)]
pub(crate) struct OrdinaryEnrollArgs {
    pub(crate) name: Option<String>,
    pub(crate) scans: Option<usize>,
    pub(crate) mode: EnrollMode,
    pub(crate) choice: Option<Box<irlume_common::live_camera::EnrollmentCameraChoice>>,
    pub(crate) split_choice: Option<Box<irlume_common::split_wire::SplitEnrollmentCameraChoice>>,
}

fn is_ordinary_enroll_option(token: &str) -> bool {
    matches!(
        token,
        "--user"
            | "--name"
            | "--scans"
            | "--reset"
            | "--add-camera"
            | "--camera-choice"
            | "--split-camera-choice"
            | "--improve"
            | "--profile"
    ) || [
        "--user=",
        "--name=",
        "--scans=",
        "--reset=",
        "--add-camera=",
        "--camera-choice=",
        "--split-camera-choice=",
        "--improve=",
        "--profile=",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
}

fn decode_enrollment_camera_choice(
    text: &str,
) -> Result<Box<irlume_common::live_camera::EnrollmentCameraChoice>, String> {
    serde_json::from_str::<irlume_common::live_camera::EnrollmentCameraChoice>(text)
        .map(Box::new)
        .map_err(|error| format!("invalid --camera-choice: {error}"))
}

fn decode_split_enrollment_camera_choice(
    text: &str,
) -> Result<Box<irlume_common::split_wire::SplitEnrollmentCameraChoice>, String> {
    // A fixed reason for an unparseable choice, as `split add` gives, with
    // the JSON position when the decoder has one.
    serde_json::from_str(text).map_err(|error: serde_json::Error| {
        let reason = "invalid --split-camera-choice: not a valid split choice";
        match (error.line(), error.column()) {
            (0, _) => reason.to_owned(),
            (line, column) => format!("{reason} (JSON line {line}, column {column})"),
        }
    })
}

/// Parse and validate all arguments for ordinary `irlume enroll` before any
/// RPC is dispatched.
///
/// Distinguishes missing option values from absent options, rejects conflicting
/// modes (`--reset` and `--add-camera` in either order), and keeps
/// `--name=VALUE` working for profile names with leading hyphens.
pub(crate) fn parse_ordinary_enroll_args(args: &[String]) -> Result<OrdinaryEnrollArgs, String> {
    let mut idx = usize::from(args.first().map(String::as_str) == Some("enroll"));
    let mut seen_user = false;
    let mut name: Option<String> = None;
    let mut scans: Option<usize> = None;
    let mut reset = false;
    let mut add_camera = false;
    let mut choice: Option<Box<irlume_common::live_camera::EnrollmentCameraChoice>> = None;
    let mut split_choice: Option<Box<irlume_common::split_wire::SplitEnrollmentCameraChoice>> =
        None;

    while idx < args.len() {
        let token = args[idx].as_str();
        if let Some(step) = consume_global_user_flag(args, idx, &mut seen_user) {
            idx = step?;
            continue;
        }
        if token == "--name" {
            if name.is_some() {
                return Err("--name may be given only once".into());
            }
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err("--name requires a profile name".into());
            };
            if val.is_empty() || is_ordinary_enroll_option(val) {
                return Err("--name requires a profile name".into());
            }
            name = Some(val.to_string());
            idx += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--name=") {
            if name.is_some() {
                return Err("--name may be given only once".into());
            }
            if val.is_empty() {
                return Err("--name requires a profile name".into());
            }
            name = Some(val.to_string());
            idx += 1;
            continue;
        }
        if token == "--scans" {
            if scans.is_some() {
                return Err("--scans may be given only once".into());
            }
            let Some(raw) = args.get(idx + 1).map(String::as_str) else {
                return Err("--scans requires a count".into());
            };
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "--scans must be a positive integer".to_string())?;
            scans = Some(n);
            idx += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--scans=") {
            if scans.is_some() {
                return Err("--scans may be given only once".into());
            }
            if raw.is_empty() {
                return Err("--scans requires a count".into());
            }
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "--scans must be a positive integer".to_string())?;
            scans = Some(n);
            idx += 1;
            continue;
        }
        if token == "--reset" {
            if reset {
                return Err("--reset may be given only once".into());
            }
            reset = true;
            idx += 1;
            continue;
        }
        if token.starts_with("--reset=") {
            return Err("--reset takes no value".into());
        }
        if token == "--add-camera" {
            if add_camera {
                return Err("--add-camera may be given only once".into());
            }
            add_camera = true;
            idx += 1;
            continue;
        }
        if token.starts_with("--add-camera=") {
            return Err("--add-camera takes no value".into());
        }
        if token == "--camera-choice" {
            if choice.is_some() {
                return Err("--camera-choice may be given only once".into());
            }
            let Some(text) = args
                .get(idx + 1)
                .map(String::as_str)
                .filter(|text| !text.is_empty() && !text.starts_with("--"))
            else {
                return Err("--camera-choice needs a JSON choice".into());
            };
            choice = Some(decode_enrollment_camera_choice(text)?);
            idx += 2;
            continue;
        }
        if let Some(text) = token.strip_prefix("--camera-choice=") {
            if choice.is_some() {
                return Err("--camera-choice may be given only once".into());
            }
            if text.is_empty() {
                return Err("--camera-choice needs a JSON choice".into());
            }
            choice = Some(decode_enrollment_camera_choice(text)?);
            idx += 1;
            continue;
        }
        if token == "--split-camera-choice" {
            if split_choice.is_some() {
                return Err("--split-camera-choice may be given only once".into());
            }
            let Some(text) = args
                .get(idx + 1)
                .map(String::as_str)
                .filter(|text| !text.is_empty() && !text.starts_with("--"))
            else {
                return Err("--split-camera-choice needs a JSON choice".into());
            };
            split_choice = Some(decode_split_enrollment_camera_choice(text)?);
            idx += 2;
            continue;
        }
        if let Some(text) = token.strip_prefix("--split-camera-choice=") {
            if split_choice.is_some() {
                return Err("--split-camera-choice may be given only once".into());
            }
            if text.is_empty() {
                return Err("--split-camera-choice needs a JSON choice".into());
            }
            split_choice = Some(decode_split_enrollment_camera_choice(text)?);
            idx += 1;
            continue;
        }
        return Err(format!("unexpected argument '{token}'"));
    }

    if choice.is_some() && split_choice.is_some() {
        return Err("--camera-choice and --split-camera-choice cannot be combined".into());
    }
    if reset && add_camera {
        return Err("--reset and --add-camera cannot be combined".into());
    }
    let mode = if add_camera {
        EnrollMode::AddCamera
    } else {
        EnrollMode::New { reset }
    };
    Ok(OrdinaryEnrollArgs {
        name,
        scans,
        mode,
        choice,
        split_choice,
    })
}

/// `irlume enroll --user U [--name "..."]`: enroll a NEW face profile (captures
/// the default number of scans) via the daemon, which owns the camera. Default
/// profile name is "Face Profile N".
pub(crate) fn enroll(args: &[String]) -> std::process::ExitCode {
    use irlume_common::{Request, Response};
    let user = user_arg(args);
    match parse_enroll_improve_args(args) {
        Ok(Some(improve)) => return enroll_improve(&user, improve),
        Ok(None) => {}
        Err(reason) => {
            eprintln!("[enroll] {reason}");
            return std::process::ExitCode::from(2);
        }
    }
    let parsed = match parse_ordinary_enroll_args(args) {
        Ok(parsed) => parsed,
        Err(reason) => {
            eprintln!("[enroll] {reason}");
            return std::process::ExitCode::from(2);
        }
    };
    let OrdinaryEnrollArgs {
        name,
        scans,
        mode,
        choice,
        split_choice,
    } = parsed;
    let reset = match mode {
        EnrollMode::AddCamera => {
            return enroll_add_camera(&user, name, scans, choice, split_choice);
        }
        EnrollMode::New { reset } => reset,
    };
    if !is_root() {
        eprintln!("[enroll] approve the system authentication dialog before capture; each additional scan request needs approval");
    }
    if reset {
        eprintln!("[enroll] --reset: replacing '{user}'s enrollment after successful capture (preserves the template key and recovery setup)");
    }
    eprintln!(
        "[enroll] '{user}': capturing a new face profile; stay in frame, look at the camera…"
    );
    // The daemon probes an unmeasured ordinary camera pair before the first
    // scan (#340), and that probe holds the line above for up to a minute with
    // no output; without this notice the wait reads as a hang. A split pair
    // gets no probe or emitter preflight (ADR-0032).
    if split_choice.is_some() {
        eprintln!(
            "[enroll] capturing RGB then IR on the chosen split pair (no capture-mode \
             measurement)"
        );
    } else {
        eprintln!(
            "[enroll] if this camera pair has no measured capture mode yet, irlume measures \
             it first (one time, up to a minute; the IR emitter fires)"
        );
    }
    let request = if let Some(pair) = split_choice {
        Request::EnrollSplitOn {
            user: user.clone(),
            profile: name,
            scans,
            reset,
            pair,
        }
    } else {
        match choice {
            Some(pair) => Request::EnrollOn {
                user: user.clone(),
                profile: name,
                scans,
                reset,
                pair,
            },
            None => Request::Enroll {
                user: user.clone(),
                profile: name,
                scans,
                reset,
            },
        }
    };
    match daemon_request(&request) {
        Ok(Response::Enrolled {
            profile,
            created,
            added,
            total,
            ambient_lit,
            coverage,
            ..
        }) => {
            if let Some(n) = ambient_lit.filter(|&n| n > 0) {
                println!(
                    "[enroll] {n} scan(s) were lit mainly by the room, not provably by the \
                     IR emitter; dark-room login is unverified. Check it with the lights \
                     off: irlume identify"
                );
            }
            if created {
                println!("[enroll] enrolled '{profile}' with {total} scans");
            } else {
                println!(
                    "[enroll] this face is already enrolled as '{profile}'; added {added} scans \
                     to it ({total} total). A face can only own one profile; to strengthen \
                     recognition use `irlume profiles add-scan --profile '{profile}'`."
                );
            }
            if let Some(cov) = coverage {
                println!("[enroll] {}", format_coverage_line(&cov));
            }
            println!("[enroll] if face sign-in stops working, `irlume tui` shows why.");
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("enroll failed: {}", enrollment_choice_error(&e, &request));
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("enroll: unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("enroll: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The refusal text for the enrollment `request` that was sent. An older
/// daemon answers a choice request it cannot decode with `bad request`: that
/// means an upgrade, and the client never retries another operation.
pub(crate) fn enrollment_choice_error(error: &str, request: &irlume_common::Request) -> String {
    use irlume_common::Request;
    if error != "bad request" {
        return error.into();
    }
    match request {
        Request::EnrollSplitOn { .. } | Request::AddSplitCameraGroupOn { .. } => {
            "split enrollment needs a newer irlumed; restart it after the upgrade (no fallback attempted)".into()
        }
        Request::EnrollOn { .. } | Request::AddCameraGroupOn { .. } => {
            "operation-scoped camera choice needs a newer irlumed; restart it after the upgrade (no fallback attempted)".into()
        }
        _ => error.into(),
    }
}

/// `irlume enroll --add-camera [--name P] [--camera-choice JSON |
/// --split-camera-choice JSON]`: enroll the CURRENT camera pair, or the pair
/// a choice flag names for this operation only, as a secondary camera group
/// (ADR-0024 §4). Attended capture on that pair; the daemon derives the
/// group from the pair's USB identities and authorizes the addition through
/// the system authentication dialog - the new camera never authorizes its
/// own addition. An unmeasured ordinary pair is measured first; a split pair
/// (ADR-0032) never is.
pub(crate) fn enroll_add_camera(
    user: &str,
    profile: Option<String>,
    scans: Option<usize>,
    choice: Option<Box<irlume_common::live_camera::EnrollmentCameraChoice>>,
    split_choice: Option<Box<irlume_common::split_wire::SplitEnrollmentCameraChoice>>,
) -> std::process::ExitCode {
    use irlume_common::{Request, Response};
    let target = if choice.is_some() || split_choice.is_some() {
        "the chosen pair"
    } else {
        "the CURRENT camera pair"
    };
    if !is_root() {
        eprintln!("[add-camera] approve the system authentication dialog before capture");
    }
    eprintln!(
        "[add-camera] '{user}': capturing this face on {target}; stay in \
         frame, look at the camera…"
    );
    if split_choice.is_some() {
        eprintln!(
            "[add-camera] capturing RGB then IR on the chosen split pair (no capture-mode \
             measurement)"
        );
    } else {
        eprintln!(
            "[add-camera] an unmeasured pair is measured first (one time, up to a minute; \
             the IR emitter fires)"
        );
    }
    let request = if let Some(pair) = split_choice {
        Request::AddSplitCameraGroupOn {
            user: user.to_owned(),
            profile,
            scans,
            pair,
        }
    } else {
        match choice {
            Some(pair) => Request::AddCameraGroupOn {
                user: user.to_owned(),
                profile,
                scans,
                pair,
            },
            None => Request::AddCameraGroup {
                user: user.to_owned(),
                profile,
                scans,
            },
        }
    };
    match daemon_request(&request) {
        Ok(Response::Ok(message)) => {
            println!("[add-camera] {message}");
            println!(
                "[add-camera] manage groups with `irlume profiles` (listing shows every \
                 enrolled camera)"
            );
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!(
                "add-camera failed: {}",
                enrollment_choice_error(&e, &request)
            );
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("add-camera: unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("add-camera: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Camera-group rows for the profiles listing (ADR-0024 Phase 2): one line
/// per secondary group with its state flags, then per-profile counts. A
/// store that exists but cannot be summarized is reported, never silent.
pub(crate) fn print_camera_groups(
    groups: &[irlume_common::CameraGroupSummary],
    store_error: Option<&str>,
) {
    if let Some(error) = store_error {
        println!("[profiles] camera groups unavailable: {error}");
        return;
    }
    if groups.is_empty() {
        return;
    }
    println!("[profiles] enrolled cameras:");
    for group in groups {
        let mut state = Vec::new();
        if group.selected {
            state.push("selected");
        }
        if group.connected {
            state.push("connected");
        } else {
            state.push("disconnected");
        }
        if group.stale {
            state.push("STALE (primary changed; re-add the camera)");
        }
        println!("  {} [{}]", group.id, state.join(", "));
        for row in &group.profiles {
            let calib = if row.calibrated {
                "calibrated"
            } else if row.calibration_fittable {
                "uncalibrated"
            } else {
                "no IR calibration"
            };
            let target = if row.capture_target_met {
                String::new()
            } else {
                format!(
                    " (below the {}-scan target)",
                    irlume_core::storage::DEFAULT_ENROLL_SCANS
                )
            };
            println!(
                "      {} · {} scans{target} · {calib}",
                row.profile, row.scans
            );
        }
    }
}

/// Wrap a value so a shell reads it as ONE argument, whatever it contains.
///
/// Profile names are user text: the rename path accepts any string, root can
/// list another user's profiles, and this crate prints commands for a person
/// to copy. A name carrying a quote would otherwise close the quoting and
/// append its own command to something an administrator runs. Single quotes
/// are closed, escaped, and reopened, the only sequence a POSIX shell accepts
/// inside single quotes.
pub(crate) fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// The flags the profiles family reads as `--flag value` pairs. Kept beside
/// the scanner that steps over them, and pinned against the parsers by a
/// source-scan test, so a new valued flag cannot silently desync the scan.
pub(crate) const PROFILES_VALUED: [&str; 6] = [
    "--user",
    "--profile",
    "--scans",
    "--name",
    "--scan",
    "--group",
];

/// Scan an argument list for its subcommand: the first token that is neither
/// a flag nor the value of a `--flag value` pair, starting after the command
/// word. `--flag=value` spellings carry their own value and need no step.
///
/// This is the shared core behind the flags-first grammar the usage lines
/// document (`irlume <command> [--user U] <subcommand>`, #637 for profiles,
/// the same rule since extended to every per-user subcommand command); the
/// dispatcher used to bind each subcommand to position 1, so a leading flag
/// displaced it and a well-formed command answered usage.
pub(crate) fn subcommand_after_valued<'a>(args: &'a [String], valued: &[&str]) -> Option<&'a str> {
    subcommand_index_after_valued(args, valued).map(|(sub, _)| sub)
}

fn first_bare_after_valued<'a>(
    args: &'a [String],
    start: usize,
    valued: &[&str],
) -> Option<(&'a str, usize)> {
    let mut i = start;
    while i < args.len() {
        let a = args[i].as_str();
        if !a.starts_with('-') {
            return Some((a, i));
        }
        if valued.contains(&a) {
            i += 1;
        }
        i += 1;
    }
    None
}

/// The scanner's index form: forget-model reads a POSITIONAL after the
/// subcommand, so it needs where the subcommand landed, not just what it is.
pub(crate) fn subcommand_index_after_valued<'a>(
    args: &'a [String],
    valued: &[&str],
) -> Option<(&'a str, usize)> {
    first_bare_after_valued(args, 1, valued)
}

/// The `profiles` subcommand, wherever it sits among the flags.
///
/// The usage line documents `irlume profiles [--user U] <subcommand>`, and the
/// machine path above already matches on presence rather than position for the
/// same reason. Reading `args[1]` made a leading flag the subcommand, so the
/// documented order answered usage on a well-formed command: `profiles --user
/// tester list` looked for a subcommand named `--user`.
pub(crate) fn profiles_sub(args: &[String]) -> Option<&str> {
    subcommand_after_valued(args, &PROFILES_VALUED)
}

/// The same flags-first grammar for the other per-user subcommand commands;
/// each takes exactly the global `--user` as its only valued flag.
pub(crate) fn keyring_sub(args: &[String]) -> Option<&str> {
    subcommand_after_valued(args, &["--user"])
}

pub(crate) fn recovery_sub(args: &[String]) -> Option<&str> {
    subcommand_after_valued(args, &["--user"])
}

pub(crate) fn fingerprint_sub(args: &[String]) -> Option<&str> {
    subcommand_after_valued(args, &["--user"])
}

/// The first bare token after the subcommand (forget-model's model name),
/// skipping `--flag value` pairs from [`PROFILES_VALUED`] just like
/// [`subcommand_index_after_valued`] so `forget-model --user alice shipped`
/// parses `"shipped"` rather than `"alice"` and `forget-model --user alice`
/// reports a missing model.
pub(crate) fn positional_after_subcommand(args: &[String]) -> Option<&str> {
    let (_, sub_at) = subcommand_index_after_valued(args, &PROFILES_VALUED)?;
    first_bare_after_valued(args, sub_at + 1, &PROFILES_VALUED).map(|(pos, _)| pos)
}

/// `irlume profiles [list|add-scan|rename|delete|eyes-open] ...`: manage the up-
/// to-3 face profiles and their scans via the daemon.
pub(crate) fn profiles(sub: Option<&str>, args: &[String]) -> std::process::ExitCode {
    use irlume_common::{Request, Response};
    // A supplied `--user` must carry a real username. `user_arg` falls back
    // to SUDO_USER/$USER when the flag is ABSENT, which is right for the bare
    // commands, but a dangling `--user` inheriting that fallback would point
    // a destructive subcommand (forget-model, delete) at the invoking user's
    // own enrollment. Checked here, not in `user_arg`: the fallback semantics
    // of an absent flag belong to every caller, this omission does not.
    if flag_present(args, "--user")
        && !matches!(flag(args, "--user"), Some(u) if !u.is_empty() && !u.starts_with("--"))
    {
        eprintln!("[profiles] --user requires a username");
        return std::process::ExitCode::from(2);
    }
    let user = user_arg(args);
    let quoted_user = shell_single_quote(&user);
    if sub != Some("add-scan") && has_refresh_option(args, sub == Some("rename")) {
        eprintln!("[profiles] --refresh is only valid with add-scan");
        return std::process::ExitCode::from(2);
    }
    let req = match sub {
        None | Some("list") => Request::ListProfiles {
            user,
            structured_errors: false,
            handles: false,
            report_backend_generation: false,
        },
        Some("add-scan") => match parse_scan_options(args, "add-scan") {
            Ok((Some(p), scans, refresh)) => {
                if !is_root() {
                    eprintln!("[profiles] approve the system authentication dialog before capture");
                }
                match (scans, refresh) {
                    (Some(n), true) if n > 1 => eprintln!(
                        "[profiles] refreshing up to {n} scans on '{p}' (oldest eligible scans will be replaced if full); stay in frame, vary your pose slightly…"
                    ),
                    (_, true) => eprintln!(
                        "[profiles] refreshing a scan on '{p}' (oldest eligible scan will be replaced if full); stay in frame…"
                    ),
                    (Some(n), false) if n > 1 => eprintln!(
                        "[profiles] adding {n} scans to '{p}'; stay in frame, vary your pose slightly…"
                    ),
                    (_, false) => eprintln!("[profiles] adding a scan to '{p}'; stay in frame…"),
                }
                eprintln!(
                    "[profiles] scans are recorded for the recognizer the daemon has loaded; \
                     this is also how a profile gains templates for a second model without \
                     re-enrolling as a new person."
                );
                if refresh {
                    eprintln!("[profiles] {REFRESH_WRITE_NOTICE}");
                    Request::RefreshScan {
                        user,
                        profile: p,
                        scans,
                        report_enrollment: true,
                    }
                } else {
                    Request::AddScan {
                        user,
                        profile: p,
                        scans,
                        // Structured reply so the ambient-lit count reaches the
                        // completion note (#312); an older daemon ignores the
                        // flag and answers the legacy Ok prose, handled below.
                        report_enrollment: true,
                    }
                }
            }
            Ok((None, ..)) => return usage_profiles(),
            Err(reason) => {
                eprintln!("[profiles] {reason}");
                return std::process::ExitCode::from(2);
            }
        },
        Some("forget-model") => {
            // Positional: `irlume profiles [flags] forget-model <model>`.
            // Read AFTER the scanned subcommand, not at a fixed index: the
            // flags-first grammar puts the flag values where args[2] used to
            // be. A flag must not be read as the model name when the
            // positional is missing.
            match positional_after_subcommand(args) {
                Some(name) => match crate::models::recognizer_space_for(name) {
                    Ok(space) => Request::ForgetRecognizer { user, space },
                    Err(e) => {
                        eprintln!("[profiles] {e}");
                        return std::process::ExitCode::from(2);
                    }
                },
                None => return usage_profiles(),
            }
        }
        Some("remove-camera") => {
            // `irlume profiles remove-camera --group <id>`: revoke one
            // secondary camera group (ADR-0024 §4.2). A dangling --group
            // must not fall through to usage after the grammar scan.
            if args.iter().any(|a| a == "--group") && flag(args, "--group").is_none() {
                eprintln!("[profiles] --group requires a camera group id (see `irlume profiles`)");
                return std::process::ExitCode::from(2);
            }
            match flag(args, "--group") {
                Some(group) => {
                    println!("[profiles] Removing an enrolled camera requires OS approval for a non-root user.");
                    Request::RemoveCameraGroup {
                        user,
                        group: group.into(),
                    }
                }
                None => return usage_profiles(),
            }
        }
        Some("delete") => {
            if flag_present(args, "--all") {
                if flag_present(args, "--profile") || flag_present(args, "--scan") {
                    eprintln!("[profiles] --all cannot be combined with --profile or --scan");
                    return std::process::ExitCode::from(2);
                }
                if args
                    .iter()
                    .filter(|arg| arg.as_str() == "--all" || arg.starts_with("--all="))
                    .count()
                    != 1
                    || !args.iter().any(|arg| arg == "--all")
                {
                    eprintln!("[profiles] specify --all once, without a value");
                    return std::process::ExitCode::from(2);
                }
                // An account is chosen with `--user` only. A bare name or an
                // unknown option beside `--all` used to be dropped silently,
                // and the removal then went to the fallback user: the
                // administrator's own account under sudo, or `root` in a plain
                // root shell, with nothing removed and success reported. Same
                // shape as the dangling `--user` resolved above.
                let mut user_value = false;
                let mut all_seen = false;
                // How many of the two command words have been seen, in order.
                let mut words = 0;
                // One account: with two --user flags the first one was used.
                let mut user_seen = false;
                for arg in args {
                    if user_value {
                        user_value = false;
                        continue;
                    }
                    match arg.as_str() {
                        "profiles" if words == 0 => words = 1,
                        "delete" if words == 1 => words = 2,
                        "--user" => {
                            if user_seen {
                                eprintln!("[profiles] name one account with --user");
                                return std::process::ExitCode::from(2);
                            }
                            user_seen = true;
                            user_value = true;
                        }
                        "--all" if !all_seen => all_seen = true,
                        other if other.starts_with("--user=") => {
                            if user_seen {
                                eprintln!("[profiles] name one account with --user");
                                return std::process::ExitCode::from(2);
                            }
                            user_seen = true;
                        }
                        other => {
                            eprintln!(
                                "[profiles] unexpected argument `{other}` beside --all; an account is chosen with --user"
                            );
                            return std::process::ExitCode::from(2);
                        }
                    }
                }
                return delete_all_face_data(user);
            }
            // A `--scan` with no value must not widen the deletion from one
            // scan to the whole profile. `flag` cannot tell "absent" from
            // "present with nothing after it", and the arms below read absence
            // as "the user meant the profile", so `profiles delete --profile P
            // --scan` put `DeleteProfile` on the wire from a command whose
            // visible intent was a single scan. Same shape as the dangling
            // `--user` this file resolves above.
            if args.iter().any(|a| a == "--scan") && flag(args, "--scan").is_none() {
                eprintln!("[profiles] --scan requires a scan name");
                return std::process::ExitCode::from(2);
            }
            match (flag(args, "--profile"), flag(args, "--scan")) {
                (Some(p), Some(s)) => Request::DeleteScan {
                    user,
                    profile: p.into(),
                    scan: s.into(),
                },
                (Some(p), None) => Request::DeleteProfile {
                    user,
                    profile: p.into(),
                },
                _ => return usage_profiles(),
            }
        }
        Some("rename") => match (
            flag(args, "--profile"),
            flag(args, "--scan"),
            flag(args, "--name"),
        ) {
            (Some(p), Some(s), Some(n)) => Request::RenameScan {
                user,
                profile: p.into(),
                scan: s.into(),
                new_name: n.into(),
            },
            (Some(p), None, Some(n)) => Request::RenameProfile {
                user,
                profile: p.into(),
                new_name: n.into(),
            },
            _ => return usage_profiles(),
        },
        Some("eyes-open") => match toggle_value(args, "eyes-open") {
            Some(false) => Request::SetRequireEyesOpen { user, on: false },
            Some(true) => {
                eprintln!(
                    "[profiles] eyes-open can only be turned off; this legacy gate cannot be enabled"
                );
                return std::process::ExitCode::from(2);
            }
            None => return usage_profiles(),
        },
        _ => return usage_profiles(),
    };
    if matches!(
        req,
        Request::DeleteProfile { .. } | Request::ForgetRecognizer { .. }
    ) {
        println!("[profiles] Removing a profile or a recognizer's face data requires OS approval for a non-root user.");
        println!("[profiles] If no profiles remain, the added cameras' scans, the template key and the recovery passphrase are also erased.");
    }
    match daemon_request(&req) {
        Ok(Response::Enrollment {
            profiles,
            require_eyes_open,
            camera_groups,
            camera_store_error,
            ..
        }) => {
            if require_eyes_open {
                println!(
                    "[profiles] legacy policy blocks authentication; run: sudo irlume profiles eyes-open off --user {quoted_user}"
                );
            }
            if profiles.is_empty() {
                println!("[profiles] none enrolled");
            } else {
                for p in &profiles {
                    println!("  {} ({} scans)", p.name, p.scans.len());
                    // Per-recognizer breakdown when a profile holds more than
                    // one model's templates, or when the loaded recognizer is
                    // not the one those templates belong to. Only the loaded
                    // recognizer's scans can match, so a bare total would let
                    // a profile look usable when none of it is (#288).
                    let live = p.live_recognizer.as_deref();
                    let live_count = live
                        .and_then(|l| p.scans_by_recognizer.get(l).copied())
                        .unwrap_or(0);
                    let show_breakdown = p.scans_by_recognizer.len() > 1
                        || (live.is_some() && live_count != p.scans.len());
                    if show_breakdown {
                        for (space, count) in &p.scans_by_recognizer {
                            let marker = if live == Some(space.as_str()) {
                                "live"
                            } else {
                                "not loaded"
                            };
                            println!("      {count} scans · recognizer {space} ({marker})");
                        }
                        if live_count == 0 {
                            println!(
                                "      none of these match the loaded recognizer; add scans \
                                 with `irlume profiles add-scan --profile {} --user {quoted_user}`",
                                shell_single_quote(&p.name)
                            );
                        }
                    }
                    for line in profile_ir::lines(p) {
                        println!("      {line}");
                    }
                    if profile_ir::needs_capture(p) {
                        println!("      Add IR scans with an IR camera: irlume profiles add-scan --profile {} --user {quoted_user}", shell_single_quote(&p.name));
                    }
                    if let Some(cov) = &p.coverage {
                        println!("      {}", format_coverage_line(cov));
                    }
                    for s in &p.scans {
                        println!("      - {s}");
                    }
                }
            }
            print_camera_groups(&camera_groups, camera_store_error.as_deref());
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Enrolled {
            added,
            total,
            added_scans,
            ambient_lit,
            coverage,
            ..
        }) => {
            println!(
                "[profiles] added {added} scan(s) ({total} for the loaded recognizer): {}",
                added_scans.join(", ")
            );
            if let Some(n) = ambient_lit.filter(|&n| n > 0) {
                println!(
                    "[profiles] {n} scan(s) were lit mainly by the room, not provably by \
                     the IR emitter; dark-room login is unverified. Check it with the \
                     lights off: irlume identify"
                );
            }
            if let Some(cov) = coverage {
                println!("[profiles] {}", format_coverage_line(&cov));
            }
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Ok(msg)) => {
            println!("[profiles] {msg}");
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("[profiles] {e}");
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[profiles] unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[profiles] {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

pub(crate) fn delete_all_face_data(user: String) -> std::process::ExitCode {
    use irlume_common::{Request, Response};
    println!(
        "[profiles] Removing both face stores for {user}; wallet and retry state are unchanged."
    );
    match daemon_request(&Request::DeleteAllFaceData { user }) {
        Ok(Response::Ok(message)) => {
            println!("[profiles] {message}");
            std::process::ExitCode::SUCCESS
        }
        result => {
            let reason = match result {
                Ok(Response::Error(message)) if message == "bad request" => {
                    "this operation needs a newer irlumed; restart it after the upgrade".into()
                }
                Ok(Response::Error(message)) | Err(message) => message,
                _ => "the daemon returned an unexpected reply".into(),
            };
            eprintln!("[profiles] Account-wide removal did not complete: {reason}");
            eprintln!("[profiles] If the selected daemon cannot serve this request, repair it or explicitly switch to a working backend, then retry the account-wide request.");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `irlume ir-setup [--dry-run]`: enable the IR emitter via the daemon, using
/// only controls the camera's USB descriptor documents. `--dry-run` lists the
/// camera's extension units and sends it nothing.
/// `irlume set-cameras <rgb> <ir>`: persist the active RGB+IR pair. Root only
/// (the daemon writes /etc/irlume/cameras.conf); the TUI camera picker runs this
/// via sudo, and headless setups call it directly.
pub(crate) fn set_cameras(args: &[String]) -> std::process::ExitCode {
    let request = match set_cameras_request(args) {
        Ok(request) => request,
        Err(reason) => {
            eprintln!("{reason}\nusage: irlume set-cameras <rgb-node> <ir-node> [--expected-camera JSON]   (root)");
            return std::process::ExitCode::from(2);
        }
    };
    // A guarded request is never retried as the legacy unguarded operation.
    // Older daemons must refuse rather than silently ignore camera continuity.
    report_ok_response("set-cameras", daemon_request(&request))
}

pub(crate) fn set_cameras_request(args: &[String]) -> Result<irlume_common::Request, &'static str> {
    use irlume_common::Request;
    let (Some(rgb), Some(ir)) = (args.get(1), args.get(2)) else {
        return Err("both camera paths are required");
    };
    match args.len() {
        3 => Ok(Request::SetCameras {
            rgb: rgb.clone(),
            ir: ir.clone(),
        }),
        5 if args[3] == "--expected-camera" => {
            let expected =
                serde_json::from_str::<irlume_common::live_camera::CameraSelection>(&args[4])
                    .map_err(|_| {
                        "invalid expected camera identity; select the camera again in the TUI"
                    })?;
            Ok(Request::SetCamerasIfCurrent {
                rgb: rgb.clone(),
                ir: ir.clone(),
                expected,
            })
        }
        _ => Err("unexpected or incomplete camera-selection arguments"),
    }
}

/// Report the daemon's answer to a request whose success case is
/// `Response::Ok(msg)`: the message on stdout tagged `[tag]`, everything else
/// on stderr with a FAILURE exit code.
pub(crate) fn report_ok_response(
    tag: &str,
    res: Result<irlume_common::Response, String>,
) -> std::process::ExitCode {
    use irlume_common::Response;
    match res {
        Ok(Response::Ok(msg)) => {
            println!("[{tag}] {msg}");
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(e)) => {
            eprintln!("[{tag}] {e}");
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[{tag}] unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[{tag}] {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn parse_ir_setup_args(args: &[String]) -> Result<bool, String> {
    let opts = if args.first().map(String::as_str) == Some("ir-setup") {
        &args[1..]
    } else {
        args
    };
    let mut dry_run = false;
    for arg in opts {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            other => {
                return Err(format!(
                    "[ir-setup] unknown option '{other}' (usage: irlume ir-setup [--dry-run])"
                ));
            }
        }
    }
    Ok(dry_run)
}

pub(crate) fn ir_setup(args: &[String]) -> std::process::ExitCode {
    use irlume_common::Request;
    let dry = match parse_ir_setup_args(args) {
        Ok(dry) => dry,
        Err(msg) => {
            eprintln!("{msg}");
            return std::process::ExitCode::from(2);
        }
    };
    if !dry {
        eprintln!(
            "[ir-setup] this writes to your camera. It uses only the controls your camera's USB\n\
             descriptor documents, and the values it reports for them. A few seconds…"
        );
    }
    report_ok_response(
        "ir-setup",
        daemon_request(&Request::SetupIrEmitter { dry_run: dry }),
    )
}

/// `irlume camera-tune`: measure whether this camera can stream RGB and IR at
/// once without losing signal, and persist the answer. Some Hello modules starve
/// their own RGB interface when both stream (measured: the NexiGo HelloCam N930W
/// keeps 56% of its RGB brightness), which dims the frame recognition runs on;
/// others are unaffected and should keep the faster concurrent path. Only a
/// measurement on the camera in front of the user can tell the two apart.
/// One human-readable drift line per compared arm+role between a reference
/// measurement artifact and a fresh one (ADR-0023 `--verify-record`).
/// Rates are exact rationals in the records; the report renders them as fps
/// for humans while every comparison stays qualitative (faster/slower/same
/// by cross-multiplication, never float equality).
pub(crate) fn measurement_drift_report(
    reference: &[irlume_camera::measurement::MeasurementRecord],
    fresh: &[irlume_camera::measurement::MeasurementRecord],
) -> Vec<String> {
    let fps = |r: irlume_camera::measurement::RateRational| {
        r.deltas as f64 * 1_000_000.0 / r.span_us as f64
    };
    let acceptance = |record: &irlume_camera::measurement::MeasurementRecord| {
        // The producer may reject for reasons beyond the generic policy.
        // Never turn a stored refusal into success when re-evaluating it.
        if !record.acceptance.accepted {
            "false"
        } else if record.acceptance.failures.is_empty()
            && matches!(record.evaluate_acceptance(), Ok(result) if result.accepted)
        {
            "true"
        } else {
            "inconsistent"
        }
    };
    let gap = |value: Option<u64>| value.map_or_else(|| "n/a".into(), |us| us.to_string());
    let mut lines = Vec::new();
    for reference_record in reference {
        let arm = &reference_record.method;
        let Some(fresh_record) = fresh.iter().find(|r| r.method == *arm) else {
            lines.push(format!("{arm}: no fresh {arm} arm ran; cannot compare"));
            continue;
        };
        let reference_acceptance = acceptance(reference_record);
        let fresh_acceptance = acceptance(fresh_record);
        for (role, reference_evidence) in &reference_record.rates {
            let Some((_, fresh_evidence)) = fresh_record.rates.iter().find(|(r, _)| r == role)
            else {
                lines.push(format!("{arm} {role:?}: no fresh rounds; cannot compare"));
                continue;
            };
            let direction = if fresh_evidence.rate_p50.lt(&reference_evidence.rate_p50) {
                "slower"
            } else if reference_evidence.rate_p50.lt(&fresh_evidence.rate_p50) {
                "faster"
            } else {
                "same"
            };
            lines.push(format!(
                "{arm} {role:?}: p50 {:.1} -> {:.1} fps ({direction}); max gap {} -> {} us; rounds {} -> {}; accepted {} -> {}",
                fps(reference_evidence.rate_p50),
                fps(fresh_evidence.rate_p50),
                gap(reference_evidence.max_inter_frame_gap_us),
                gap(fresh_evidence.max_inter_frame_gap_us),
                reference_evidence.rounds_completed,
                fresh_evidence.rounds_completed,
                reference_acceptance,
                fresh_acceptance,
            ));
        }
    }
    for fresh_record in fresh {
        if !reference.iter().any(|r| r.method == fresh_record.method) {
            lines.push(format!(
                "{}: fresh arm with no reference counterpart",
                fresh_record.method
            ));
        }
    }
    lines
}

#[derive(Debug, PartialEq, Eq)]
enum CameraTuneRecordMode {
    None,
    Emit(String),
    Verify(String),
}

#[derive(Debug, PartialEq, Eq)]
struct CameraTuneArgs {
    rounds: Option<usize>,
    record_mode: CameraTuneRecordMode,
}

fn parse_camera_tune_args(args: &[String]) -> Result<CameraTuneArgs, String> {
    let opts = if args.first().map(String::as_str) == Some("camera-tune") {
        &args[1..]
    } else {
        args
    };
    let mut rounds: Option<usize> = None;
    let mut emit_path: Option<String> = None;
    let mut verify_path: Option<String> = None;
    let mut idx = 0;

    while idx < opts.len() {
        let token = opts[idx].as_str();
        if token == "--rounds" {
            if rounds.is_some() {
                return Err("[camera-tune] --rounds may be given only once".into());
            }
            let Some(raw) = opts.get(idx + 1).map(String::as_str) else {
                return Err("[camera-tune] --rounds requires a positive integer".into());
            };
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "[camera-tune] --rounds must be a positive integer".to_string())?;
            rounds = Some(n);
            idx += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--rounds=") {
            if rounds.is_some() {
                return Err("[camera-tune] --rounds may be given only once".into());
            }
            if raw.is_empty() {
                return Err("[camera-tune] --rounds requires a positive integer".into());
            }
            let n = raw
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "[camera-tune] --rounds must be a positive integer".to_string())?;
            rounds = Some(n);
            idx += 1;
            continue;
        }
        if token == "--emit-record" {
            if emit_path.is_some() {
                return Err("[camera-tune] --emit-record may be given only once".into());
            }
            let Some(raw) = opts.get(idx + 1).map(String::as_str) else {
                return Err("[camera-tune] --emit-record requires a file path".into());
            };
            if raw.trim().is_empty() || raw.starts_with("--") {
                return Err("[camera-tune] --emit-record requires a file path".into());
            }
            emit_path = Some(raw.to_string());
            idx += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--emit-record=") {
            if emit_path.is_some() {
                return Err("[camera-tune] --emit-record may be given only once".into());
            }
            if raw.trim().is_empty() {
                return Err("[camera-tune] --emit-record requires a file path".into());
            }
            emit_path = Some(raw.to_string());
            idx += 1;
            continue;
        }
        if token == "--verify-record" {
            if verify_path.is_some() {
                return Err("[camera-tune] --verify-record may be given only once".into());
            }
            let Some(raw) = opts.get(idx + 1).map(String::as_str) else {
                return Err("[camera-tune] --verify-record requires a file path".into());
            };
            if raw.trim().is_empty() || raw.starts_with("--") {
                return Err("[camera-tune] --verify-record requires a file path".into());
            }
            verify_path = Some(raw.to_string());
            idx += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--verify-record=") {
            if verify_path.is_some() {
                return Err("[camera-tune] --verify-record may be given only once".into());
            }
            if raw.trim().is_empty() {
                return Err("[camera-tune] --verify-record requires a file path".into());
            }
            verify_path = Some(raw.to_string());
            idx += 1;
            continue;
        }
        return Err(format!(
            "[camera-tune] unknown option '{token}' \
             (usage: irlume camera-tune [--rounds N] [--emit-record FILE | --verify-record FILE])"
        ));
    }

    let record_mode = match (emit_path, verify_path) {
        (Some(_), Some(_)) => {
            return Err(
                "[camera-tune] --emit-record and --verify-record cannot be combined".into(),
            );
        }
        (Some(path), None) => CameraTuneRecordMode::Emit(path),
        (None, Some(path)) => CameraTuneRecordMode::Verify(path),
        (None, None) => CameraTuneRecordMode::None,
    };
    Ok(CameraTuneArgs {
        rounds,
        record_mode,
    })
}

/// Derive the replay round count for `--verify-record` from the reference
/// artifact's recorded acceptance policy (`min_completed_rounds`), refusing
/// unsupported policy versions, zero/overflowing counts, arm disagreements, or
/// arms whose completed rounds exceed their own policy.
fn reference_replay_rounds(
    records: &[irlume_camera::measurement::MeasurementRecord],
) -> Result<usize, String> {
    let mut expected: Option<usize> = None;
    for record in records {
        if record.policy.policy_version != 1 {
            return Err(format!(
                "unsupported measurement policy version {}",
                record.policy.policy_version
            ));
        }
        if record.policy.min_completed_rounds == 0 {
            return Err("reference policy requires at least 1 round".into());
        }
        let requested = usize::try_from(record.policy.min_completed_rounds)
            .map_err(|_| "reference requested round count is out of range".to_string())?;
        for (_, evidence) in &record.rates {
            if evidence.rounds_completed > record.policy.min_completed_rounds {
                return Err(format!(
                    "reference arm '{}' completed {} rounds, exceeding policy {}",
                    record.method, evidence.rounds_completed, record.policy.min_completed_rounds
                ));
            }
        }
        if let Some(prev) = expected {
            if prev != requested {
                return Err(format!(
                    "reference arms disagree on requested round count ({prev} vs {requested})"
                ));
            }
        } else {
            expected = Some(requested);
        }
    }
    expected.ok_or_else(|| "measurement artifact contains no records".into())
}

const EVIDENCE_PUBLISHED_SAVE_ERROR_PREFIX: &str =
    "measurement evidence published; capture qualification:";

pub(crate) fn camera_tune(args: &[String]) -> std::process::ExitCode {
    use irlume_common::{Request, Response};
    // Parse and validate the full argument list once before creating artifacts
    // or contacting the daemon.
    let parsed = match parse_camera_tune_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return std::process::ExitCode::from(2);
        }
    };
    let mut rounds = parsed.rounds;
    let mut reference_records = None;
    let mut emit_record_path = None;
    match &parsed.record_mode {
        CameraTuneRecordMode::Verify(path) => {
            let records = match measurement_records::read_reference(path) {
                Ok(records) => records,
                Err(error) => {
                    eprintln!("[camera-tune] invalid reference: {error}");
                    return std::process::ExitCode::from(2);
                }
            };
            let replay_rounds = match reference_replay_rounds(&records) {
                Ok(n) => n,
                Err(error) => {
                    eprintln!("[camera-tune] invalid reference: {error}");
                    return std::process::ExitCode::from(2);
                }
            };
            // Reference policy rounds win so both runs judge the same workload.
            rounds = Some(replay_rounds);
            reference_records = Some(records);
        }
        CameraTuneRecordMode::Emit(raw) => match measurement_records::output_path(raw) {
            Ok(path) => emit_record_path = Some(path),
            Err(error) => {
                eprintln!("[camera-tune] invalid output: {error}");
                return std::process::ExitCode::from(2);
            }
        },
        CameraTuneRecordMode::None => {}
    }
    let mut fresh = match &parsed.record_mode {
        CameraTuneRecordMode::Verify(_) => match measurement_records::FreshArtifact::create() {
            Ok(output) => Some(output),
            Err(error) => {
                eprintln!("[camera-tune] cannot prepare fresh evidence: {error}");
                return std::process::ExitCode::FAILURE;
            }
        },
        CameraTuneRecordMode::Emit(_) => match measurement_records::FreshArtifact::create_emit() {
            Ok(output) => Some(output),
            Err(error) => {
                eprintln!("[camera-tune] cannot prepare measurement staging: {error}");
                return std::process::ExitCode::FAILURE;
            }
        },
        CameraTuneRecordMode::None => None,
    };
    let output_path = match fresh.as_ref().map(|output| output.path()).transpose() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("[camera-tune] cannot prepare fresh evidence: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    eprintln!(
        "[camera-tune] tuning uses RGB and IR for up to 60 seconds. \
         Camera shutdown can take longer. If the light stays on, disconnect the camera."
    );
    let response = daemon_request(&Request::TuneCaptureMode {
        rounds,
        emit_record_path: output_path,
    });
    let success = matches!(&response, Ok(Response::Ok(_)));
    let evidence_published = success
        || matches!(
            &response,
            Ok(Response::Error(msg)) if msg.starts_with(EVIDENCE_PUBLISHED_SAVE_ERROR_PREFIX)
        );
    let mut result = report_ok_response("camera-tune", response);
    if evidence_published {
        if let (CameraTuneRecordMode::Emit(raw), Some(dest)) =
            (&parsed.record_mode, emit_record_path.as_deref())
        {
            if let Some(output) = fresh.as_mut() {
                match output.publish_to(std::path::Path::new(dest)) {
                    Ok(warning) => {
                        if let Some(warning) = warning {
                            eprintln!("[camera-tune] {warning}");
                        }
                        eprintln!(
                            "[camera-tune] {raw} is MEASUREMENT EVIDENCE, not a camera profile; \
                             attach it to the PR that contributes this camera's tuning"
                        );
                    }
                    Err(measurement_records::PublishError::DestinationFailed(error)) => {
                        eprintln!(
                            "[camera-tune] cannot publish measurement evidence to {raw}: {error}"
                        );
                        if let Some(staged) = fresh.take() {
                            let retained = staged.retain();
                            if success {
                                eprintln!(
                                    "[camera-tune] tuning succeeded; retained validated \
                                     measurement evidence at {} (copy it to a new destination \
                                     without re-running camera-tune)",
                                    retained.display()
                                );
                            } else {
                                eprintln!(
                                    "[camera-tune] capture qualification was not saved; retained \
                                     validated measurement evidence at {} (copy it to a new \
                                     destination without re-running camera-tune)",
                                    retained.display()
                                );
                            }
                        }
                        result = std::process::ExitCode::FAILURE;
                    }
                    Err(measurement_records::PublishError::StagedInvalid(error)) => {
                        eprintln!(
                            "[camera-tune] cannot publish measurement evidence to {raw}: {error}"
                        );
                        result = std::process::ExitCode::FAILURE;
                    }
                }
            }
        }
    }
    if success {
        if let (Some(reference), Some(output), CameraTuneRecordMode::Verify(verify_record_path)) = (
            reference_records.as_ref(),
            fresh.as_mut(),
            &parsed.record_mode,
        ) {
            match output.read() {
                Ok(records) => {
                    eprintln!("[camera-tune] drift vs {verify_record_path}:");
                    for line in measurement_drift_report(reference, &records) {
                        eprintln!("[camera-tune]   {line}");
                    }
                }
                Err(error) => {
                    eprintln!("[camera-tune] invalid fresh evidence after tuning: {error}");
                    result = std::process::ExitCode::FAILURE;
                }
            }
        }
    }
    if let Some(output) = fresh {
        if let Err(error) = output.finish() {
            eprintln!("[camera-tune] {error}");
            result = std::process::ExitCode::FAILURE;
        }
    }
    result
}

/// `irlume camera census`: every video-adjacent device on the machine,
/// classified once, each line printing the evidence its classification
/// keyed on (#575). The one-shot answer to "broken, an unusable class, or
/// configuration"; `--json` is the machine-readable twin.
pub(crate) fn camera_census(args: &[String]) -> std::process::ExitCode {
    if let Some(extra) = args.get(2) {
        eprintln!(
            "[camera-census] unexpected argument '{extra}' (usage: irlume camera census [--json])"
        );
        return std::process::ExitCode::from(2);
    }
    let scan = irlume_camera::scan_nodes();
    if let Some(why) = &scan.listing_error {
        eprintln!("[camera-census] ⚠ {why}; whether this machine has camera nodes is unknown");
    }
    let entries = irlume_camera::census::census_from(&scan);
    for entry in &entries {
        println!("{}", irlume_camera::census::render_line(entry));
    }
    if let Some(hint) = irlume_camera::census::split_pair_candidate_hint(&entries) {
        println!("{hint}");
    }
    println!("{}", sensor_policy::PAIRED_SUPPORT_NOTE);
    std::process::ExitCode::SUCCESS
}

/// `irlume camera-mode`: report which capture strategy the pair irlume would
/// select uses, and where that verdict came from (a measurement, an auto-switch,
/// or the unmeasured default). Unlike `doctor`, this opens the camera to
/// auto-select the pair, so it answers on an install that never ran `set-cameras`.
pub(crate) fn camera_mode(args: &[String]) -> std::process::ExitCode {
    if let Some(extra) = args.get(1) {
        eprintln!("[camera-mode] unexpected argument '{extra}' (usage: irlume camera-mode)");
        return std::process::ExitCode::from(2);
    }
    use irlume_common::{Request, Response};
    match daemon_request(&Request::CaptureModeStatus) {
        Ok(Response::CaptureModeStatus {
            mode,
            source,
            rgb,
            ir,
            runtime_context,
            qualification_state,
            qualification_reason,
            qualification_context,
            runtime_degradation,
        }) => {
            println!(
                "camera pair: rgb={rgb} ir={}",
                ir.as_deref().unwrap_or("unavailable")
            );
            println!("capture mode: {mode} (daemon source: {source})");
            println!("qualification: {qualification_state}");
            if let Some(reason) = qualification_reason {
                println!("qualification reason: {reason}");
            }
            if let Some(reason) = runtime_degradation {
                println!("runtime degradation: {reason}");
            }
            if let Some(context) = runtime_context {
                println!("runtime context: {context}");
            }
            if let Some(context) = qualification_context {
                println!("exact qualification context: {context}");
            }
            std::process::ExitCode::SUCCESS
        }
        Ok(Response::Error(error)) | Err(error) => {
            eprintln!("[camera-mode] {error}");
            std::process::ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[camera-mode] unexpected response {other:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

pub(crate) fn usage_profiles() -> std::process::ExitCode {
    eprintln!(
        "usage: irlume profiles [--user U] <subcommand>\n  \
        (no sub) | list                         list profiles + scans + cameras\n  \
        add-scan --profile P [--scans N] [--refresh]\n  \
                                                add scans to P (improve recognition, replace\n  \
                                                oldest eligible scans on a full primary profile,\n  \
                                                or add templates for a second model)\n  \
        remove-camera --group ID                remove an enrolled camera group\n  \
                                                (add one with: irlume enroll --add-camera)\n  \
        rename --profile P [--scan S] --name N  rename a profile or a scan\n  \
        delete --profile P [--scan S]           delete a profile or a scan\n  \
        forget-model <model>                    remove one recognizer's scans from every\n  \
                                                profile (shipped | embed:<sha256>)\n  \
        eyes-open off                           one-release migration: clear the retired gate\n  \
        \x20                                       (it cannot be turned on; see issue #386)"
    );
    std::process::ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::{
        LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage, ProfileSummary,
    };

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn summary(name: &str, coverage: Option<ProfileCoverage>) -> ProfileSummary {
        ProfileSummary {
            name: name.into(),
            scans: vec!["Face Scan 1".into()],
            scans_by_recognizer: Default::default(),
            live_recognizer: None,
            ir: None,
            scan_captured_at: Vec::new(),
            coverage,
        }
    }

    #[test]
    fn enroll_improve_parses_defaults_and_rejects_incompatible_flags() {
        assert_eq!(
            parse_enroll_improve_args(&args(&["enroll", "--name", "Main", "--scans", "10"])),
            Ok(None)
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&["enroll", "--improve"])),
            Ok(Some(ImproveArgs {
                profile: None,
                scans: irlume_core::storage::IMPROVE_SCANS,
                refresh: false,
            }))
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&["enroll", "--improve", "--refresh"])),
            Ok(Some(ImproveArgs {
                profile: None,
                scans: irlume_core::storage::IMPROVE_SCANS,
                refresh: true,
            }))
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&[
                "enroll",
                "--improve",
                "--profile",
                "Main",
                "--scans",
                "3"
            ])),
            Ok(Some(ImproveArgs {
                profile: Some("Main".into()),
                scans: 3,
                refresh: false,
            }))
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&[
                "enroll",
                "--improve",
                "--profile=Work",
                "--scans=7",
                "--refresh",
            ])),
            Ok(Some(ImproveArgs {
                profile: Some("Work".into()),
                scans: 7,
                refresh: true,
            }))
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&[
                "enroll",
                "--user",
                "alice",
                "--improve",
                "--profile",
                "Main",
                "--scans",
                "4"
            ])),
            Ok(Some(ImproveArgs {
                profile: Some("Main".into()),
                scans: 4,
                refresh: false,
            }))
        );
        assert_eq!(
            parse_enroll_improve_args(&args(&["enroll", "--improve", "--user=alice"])),
            Ok(Some(ImproveArgs {
                profile: None,
                scans: irlume_core::storage::IMPROVE_SCANS,
                refresh: false,
            }))
        );

        for bad in [
            args(&["enroll", "--improve=yes"]),
            args(&["enroll", "--improve", "--improve"]),
            args(&["enroll", "--refresh"]),
            args(&["enroll", "--refresh", "--scans", "5"]),
            args(&["enroll", "--refresh=yes"]),
            args(&["enroll", "--improve", "--refresh=yes"]),
            args(&["enroll", "--improve", "--refresh", "--refresh"]),
            args(&["enroll", "--improve", "--reset"]),
            args(&["enroll", "--improve", "--add-camera"]),
            args(&["enroll", "--improve", "--name", "Other"]),
            args(&["enroll", "--improve", "--camera-choice", "{}"]),
            args(&["enroll", "--improve", "--split-camera-choice", "{}"]),
            args(&["enroll", "--improve", "--profile"]),
            args(&["enroll", "--improve", "--profile="]),
            args(&["enroll", "--improve", "--profile", "--scans", "3"]),
            args(&["enroll", "--improve", "--profile", "A", "--profile", "B"]),
            args(&["enroll", "--improve", "--scans", "0"]),
            args(&["enroll", "--improve", "--scans", "abc"]),
            args(&["enroll", "--improve", "--scans", "3", "--scans", "5"]),
            args(&["enroll", "--improve", "--user"]),
            args(&["enroll", "--improve", "--user="]),
            args(&["enroll", "--improve", "--user", "--scans", "3"]),
            args(&["enroll", "--improve", "--user", "a", "--user", "b"]),
            args(&["enroll", "--improve", "--scnas", "5"]),
            args(&["enroll", "--improve", "Main"]),
            args(&["enroll", "--profile", "Main"]),
        ] {
            assert!(
                parse_enroll_improve_args(&bad).is_err(),
                "expected refusal for {bad:?}"
            );
        }
    }

    #[test]
    fn enroll_improve_resolves_profiles_for_zero_one_and_multiple() {
        assert!(matches!(
            resolve_improve_profile(&[], None),
            ImproveProfileResolution::NoProfiles
        ));
        let one = [summary("Main", None)];
        assert!(matches!(
            resolve_improve_profile(&one, None),
            ImproveProfileResolution::Selected(p) if p.name == "Main"
        ));
        assert!(matches!(
            resolve_improve_profile(&one, Some("Missing")),
            ImproveProfileResolution::NotFound(name) if name == "Missing"
        ));
        let two = [summary("Main", None), summary("Partner", None)];
        assert!(matches!(
            resolve_improve_profile(&two, None),
            ImproveProfileResolution::Ambiguous(names) if names == vec!["Main", "Partner"]
        ));
        assert!(matches!(
            resolve_improve_profile(&two, Some("Partner")),
            ImproveProfileResolution::Selected(p) if p.name == "Partner"
        ));
    }

    #[test]
    fn format_coverage_line_renders_classified_partial_legacy_and_empty() {
        let empty = ProfileCoverage {
            total_scans: 0,
            max_scans: 30,
            classified_scans: 0,
            yaw: PoseYawBuckets::default(),
            pitch: PosePitchBuckets::default(),
            lighting: LightingBuckets::default(),
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        assert_eq!(format_coverage_line(&empty), "coverage: 0/30 scans");

        let legacy = ProfileCoverage {
            total_scans: 10,
            max_scans: 30,
            classified_scans: 0,
            yaw: PoseYawBuckets::default(),
            pitch: PosePitchBuckets::default(),
            lighting: LightingBuckets::default(),
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        assert!(format_coverage_line(&legacy).contains("legacy"));
        assert!(format_coverage_line(&legacy).contains("10/30"));

        let full = ProfileCoverage {
            total_scans: 5,
            max_scans: 30,
            classified_scans: 5,
            yaw: PoseYawBuckets {
                left: 1,
                center: 3,
                right: 1,
            },
            pitch: PosePitchBuckets {
                up: 1,
                level: 3,
                down: 1,
            },
            lighting: LightingBuckets {
                dim: 1,
                normal: 2,
                bright: 2,
            },
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        let line = format_coverage_line(&full);
        assert!(line.contains("5/30 scans"));
        assert!(line.contains("yaw L:1 C:3 R:1"));
        assert!(line.contains("pitch U:1 L:3 D:1"));
        assert!(line.contains("light dim:1 norm:2 bright:2"));
        assert!(!line.contains("classified"));
        assert!(!line.contains("pose spread"));

        let partial = ProfileCoverage {
            total_scans: 15,
            classified_scans: 5,
            ..full.clone()
        };
        assert!(format_coverage_line(&partial).contains("15/30 scans (5 classified)"));

        let with_bins = ProfileCoverage {
            yaw_bins_6: Some([0, 1, 2, 1, 1, 0]),
            pitch_bins_6: Some([1, 0, 1, 2, 0, 1]),
            ..full.clone()
        };
        let with_bins_line = format_coverage_line(&with_bins);
        assert!(
            with_bins_line.contains("pose spread yaw 4/6 [0,1,2,1,1,0] pitch 4/6 [1,0,1,2,0,1]"),
            "expected 6-bin pose spread in CLI coverage line: {with_bins_line}"
        );

        let yaw_only = ProfileCoverage {
            yaw_bins_6: Some([1, 0, 2, 1, 0, 1]),
            pitch_bins_6: None,
            ..full.clone()
        };
        let yaw_only_line = format_coverage_line(&yaw_only);
        assert!(
            yaw_only_line.contains("pose spread yaw 4/6 [1,0,2,1,0,1]"),
            "expected yaw-only spread: {yaw_only_line}"
        );
        assert!(
            !yaw_only_line.contains("pitch 0/6"),
            "absent pitch_bins_6 must stay hidden: {yaw_only_line}"
        );

        let pitch_only = ProfileCoverage {
            yaw_bins_6: None,
            pitch_bins_6: Some([0, 1, 1, 2, 1, 0]),
            ..full
        };
        let pitch_only_line = format_coverage_line(&pitch_only);
        assert!(
            pitch_only_line.contains("pose spread pitch 4/6 [0,1,1,2,1,0]"),
            "expected pitch-only spread: {pitch_only_line}"
        );
        assert!(
            !pitch_only_line.contains("pose spread yaw"),
            "absent yaw_bins_6 must stay hidden: {pitch_only_line}"
        );

        let legacy_with_pitch_bins = ProfileCoverage {
            pitch_bins_6: Some([0, 0, 0, 1, 0, 0]),
            ..legacy
        };
        let legacy_pitch_line = format_coverage_line(&legacy_with_pitch_bins);
        assert!(legacy_pitch_line.contains("legacy"));
        assert!(
            !legacy_pitch_line.contains("pose spread"),
            "legacy unclassified profile must not show pose spread suffix: {legacy_pitch_line}"
        );
    }

    #[test]
    fn bind_improve_request_retains_listed_generation_and_refuses_changed_backend() {
        use irlume_common::backend::{Backend, Selection};
        use irlume_common::{BackendProfileMutation, Request};

        let gen_a = [0x11; 16];
        let gen_b = [0x22; 16];
        let sel_a = Selection {
            backend: Backend::Hybrid,
            generation: gen_a,
        };
        let sel_b = Selection {
            backend: Backend::Hybrid,
            generation: gen_b,
        };

        // Untouched host with legacy daemon (no generation reported): plain AddScan.
        assert!(matches!(
            bind_improve_request("alice", "Main".into(), 5, false, None, None),
            Ok(Request::AddScan {
                user,
                profile,
                scans: Some(5),
                report_enrollment: true,
            }) if user == "alice" && profile == "Main"
        ));

        // Explicit --refresh uses the separate Request::RefreshScan variant.
        assert!(matches!(
            bind_improve_request("alice", "Main".into(), 5, true, None, None),
            Ok(Request::RefreshScan {
                user,
                profile,
                scans: Some(5),
                report_enrollment: true,
            }) if user == "alice" && profile == "Main"
        ));

        // Untouched host with generation-reporting daemon: retains listed generation.
        assert!(matches!(
            bind_improve_request("alice", "Main".into(), 5, false, Some([0; 16]), None),
            Ok(Request::BackendProfileMutation {
                generation,
                mutation: BackendProfileMutation::AddScan {
                    user,
                    profile,
                    scans: Some(5),
                    report_enrollment: true,
                },
            }) if generation == [0; 16] && user == "alice" && profile == "Main"
        ));

        // Configured host with matching generation binds that exact generation with RefreshScan.
        assert!(matches!(
            bind_improve_request("alice", "Main".into(), 5, true, Some(gen_a), Some(Ok(sel_a))),
            Ok(Request::BackendProfileMutation {
                generation,
                mutation: BackendProfileMutation::RefreshScan {
                    user,
                    profile,
                    scans: Some(5),
                    report_enrollment: true,
                },
            }) if generation == gen_a && user == "alice" && profile == "Main"
        ));

        // Configured host refuses if backend switched between listing and mutation.
        let err = bind_improve_request(
            "alice",
            "Main".into(),
            5,
            false,
            Some(gen_a),
            Some(Ok(sel_b)),
        )
        .unwrap_err();
        assert!(err.contains("configured backend is not the one"), "{err}");

        // Configured host refuses missing or zero generation from listing.
        assert!(
            bind_improve_request("alice", "Main".into(), 5, false, None, Some(Ok(sel_a))).is_err()
        );
        assert!(bind_improve_request(
            "alice",
            "Main".into(),
            5,
            false,
            Some([0; 16]),
            Some(Ok(sel_a))
        )
        .is_err());
    }

    #[test]
    fn parse_ir_setup_args_rejects_unknown_flags_before_probing() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(parse_ir_setup_args(&s(&["ir-setup"])), Ok(false));
        assert_eq!(
            parse_ir_setup_args(&s(&["ir-setup", "--dry-run"])),
            Ok(true)
        );
        for bad in [
            &["ir-setup", "--dryrun"][..],
            &["ir-setup", "--check"][..],
            &["ir-setup", "--dry-run=1"][..],
            &["ir-setup", "extra"][..],
        ] {
            let err =
                parse_ir_setup_args(&s(bad)).expect_err("unknown ir-setup flag must be rejected");
            assert!(err.contains("unknown option"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn parse_camera_tune_args_accepts_both_spellings_and_rejects_unknown_options() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_camera_tune_args(&s(&["camera-tune"])),
            Ok(CameraTuneArgs {
                rounds: None,
                record_mode: CameraTuneRecordMode::None,
            })
        );
        assert_eq!(
            parse_camera_tune_args(&s(&[
                "camera-tune",
                "--rounds",
                "4",
                "--emit-record",
                "out.json",
            ])),
            Ok(CameraTuneArgs {
                rounds: Some(4),
                record_mode: CameraTuneRecordMode::Emit("out.json".into()),
            })
        );
        assert_eq!(
            parse_camera_tune_args(&s(&[
                "camera-tune",
                "--rounds=6",
                "--verify-record=ref.json",
            ])),
            Ok(CameraTuneArgs {
                rounds: Some(6),
                record_mode: CameraTuneRecordMode::Verify("ref.json".into()),
            })
        );
        for bad in [
            &["camera-tune", "--dry-run"][..],
            &["camera-tune", "--round", "1"][..],
            &["camera-tune", "extra"][..],
            &["camera-tune", "--rounds"][..],
            &["camera-tune", "--rounds="][..],
            &["camera-tune", "--rounds", "0"][..],
            &["camera-tune", "--rounds", "2", "--rounds=3"][..],
            &["camera-tune", "--emit-record"][..],
            &["camera-tune", "--emit-record="][..],
            &["camera-tune", "--emit-record", "--rounds", "2"][..],
            &["camera-tune", "--verify-record"][..],
            &["camera-tune", "--verify-record="][..],
            &["camera-tune", "--verify-record", "--rounds", "2"][..],
            &[
                "camera-tune",
                "--emit-record",
                "a.json",
                "--verify-record",
                "b.json",
            ][..],
        ] {
            assert!(
                parse_camera_tune_args(&s(bad)).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn positional_after_subcommand_skips_valued_flags_for_forget_model() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(
            positional_after_subcommand(&s(&[
                "profiles",
                "forget-model",
                "--user",
                "alice",
                "shipped",
            ])),
            Some("shipped")
        );
        assert_eq!(
            positional_after_subcommand(&s(&["profiles", "forget-model", "--user", "alice"])),
            None
        );
        assert_eq!(
            positional_after_subcommand(&s(&[
                "profiles",
                "--user",
                "alice",
                "forget-model",
                "shipped",
            ])),
            Some("shipped")
        );
        assert_eq!(
            positional_after_subcommand(&s(&[
                "profiles",
                "forget-model",
                "--user=alice",
                "shipped",
            ])),
            Some("shipped")
        );
        assert_eq!(
            positional_after_subcommand(&s(&["profiles", "forget-model", "--user=alice"])),
            None
        );
        assert_eq!(
            positional_after_subcommand(&s(&[
                "profiles",
                "forget-model",
                "shipped",
                "--user",
                "alice",
            ])),
            Some("shipped")
        );
    }
}
