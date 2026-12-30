// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! `irlume split`: split-pair management over the daemon's opt-in requests
//! (ADR-0032 §4, §6). Includes both machine-oriented argument shapes (`add`,
//! `remove`, `select`) and guided interactive authorization (`setup`) over the
//! same `SplitMutationGuard` RPC. A new client meeting an older daemon reports
//! unsupported split management and never falls back to `set-cameras` or any
//! less specific operation (ADR-0029 §6 as amended).

use super::flag;
use irlume_common::split_wire::{
    valid_supervisor_id, SplitCandidateRole, SplitMutationGuard, SplitPublicationView,
    SplitRecordSide, SplitSelectionView, SplitSideFacts, SplitSideGuard, SplitStoreState,
};
use irlume_common::Request;
use std::io::{BufRead, IsTerminal, Write};

/// Parse the guard copied from one root listing, without refreshing it after
/// confirmation. JSON preserves every field boundary.
fn parse_guard(text: &str) -> Result<SplitMutationGuard, &'static str> {
    let guard: SplitMutationGuard =
        serde_json::from_str(text).map_err(|_| "--guard needs a JSON guard object")?;
    guard.validate()?;
    Ok(guard)
}

/// JSON preserves serials containing commas, quotes, equals signs and Unicode.
fn parse_side(text: &str) -> Result<SplitSideFacts, &'static str> {
    serde_json::from_str(text).map_err(|_| "--rgb and --ir need JSON side-facts objects")
}

/// What the daemon's answer means in words and exit code. Pure, so the
/// no-fallback rule is testable: an older daemon's answer is reported as
/// unsupported split management, never as a reason to try another request.
pub(crate) fn explain_split_reply(
    reply: Result<&irlume_common::Response, String>,
) -> (String, bool) {
    match reply {
        Ok(irlume_common::Response::Ok(msg)) => (msg.clone(), true),
        Ok(irlume_common::Response::SplitInventory(view)) => {
            (serde_json::to_string(view).unwrap_or_default(), true)
        }
        Ok(irlume_common::Response::SplitStatusView {
            state,
            record_count,
            generation,
            selection_resolves,
        }) => (
            format!(
                "split store: {state:?}, {record_count} record(s), generation {generation:?}, selection resolves: {selection_resolves}",
            ),
            true,
        ),
        Ok(irlume_common::Response::Error(e)) => (
            format!(
                "split management refused: {e}\n(a daemon that predates split management \
                 reports it as unsupported; no fallback to any other operation is attempted)"
            ),
            false,
        ),
        Ok(other) => (format!("unexpected reply from the daemon: {other:?}"), false),
        Err(e) => (format!("could not reach irlumed: {e}"), false),
    }
}

pub(crate) const HELP: &str = "usage:
  irlume split list
  irlume split status                                             (root)
  irlume split setup                                              (root)
  irlume split add --guard JSON --rgb JSON --ir JSON                (root)
  irlume split remove PAIRKEY                                      (root)
  irlume split select PAIRKEY|--clear --guard JSON                  (root)

`sudo irlume split setup` interactively reviews live standalone RGB + IR
candidates, displays the exact publication guard, and asks for explicit
confirmation before submitting one authorization request (never refreshing a
stale guard automatically).

Flags accept --name VALUE or --name=VALUE. Copy exact facts from sudo irlume split list.
Guard JSON: {\"supervisor_id\":\"...\",\"revision\":1,\"rgb\":{\"instance_id\":\"...\",\"generation\":1,\"endpoint\":\"/dev/video0\"},\"ir\":{\"instance_id\":\"...\",\"generation\":1,\"endpoint\":\"/dev/video1\"}}
Side JSON: {\"identity\":\"vid:pid:serial\",\"path\":\"/dev/video0\",\"controller\":\"0000:00:14.0\",\"domain\":\"usb2\",\"ports\":[8]}
Quote JSON and PAIRKEY in the shell. Commas in serials need no extra escaping inside JSON.
  irlume split experimental [status]
  irlume split experimental on --yes                               (root)
  irlume split experimental off                                    (root)

These commands manage authorization only. Split enrollment and authentication stay
disabled unless the machine owner opts in with `sudo irlume split experimental on --yes`
and restarts irlumed; split pairs then use built-in cameras unless
allow_external_split_cameras=1 is set in settings.conf.
The machine --json/--contract interface is not supported by split commands.";

/// The opt-in warning, printed before any change and after enabling.
pub(crate) const EXPERIMENTAL_WARNING: &str = "EXPERIMENTAL: split camera pairs (an RGB \
camera and an IR camera on two USB devices) are not qualified for authentication \
assurance. Their evidence is sequential and grants only on an IR identity match. An \
attested YUYV-only IR camera without per-frame illumination records, such as the \
ThinkPad T480's, is judged per burst, and its lit frames are inferred from each burst's \
own alternation, which other programs with access to the camera can disturb (the \
packaged udev rule closes that window for these cameras once the node is replugged; \
`irlume doctor` reports the node's state). Split pairs \
use built-in cameras unless allow_external_split_cameras=1. The password always remains \
available.";

/// The restart line: irlumed reads `split_camera_pairs` once, at startup.
pub(crate) const EXPERIMENTAL_RESTART: &str =
    "irlumed reads this setting at startup: run `sudo systemctl restart irlumed` to apply it.";

/// One `irlume split experimental` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExperimentalCommand {
    /// Show the saved and the running state.
    Status,
    /// Print the warning and how to accept it; change nothing.
    Warn,
    /// Save `split_camera_pairs=experimental`.
    On,
    /// Save `split_camera_pairs=off`.
    Off,
}

/// Parse the arguments after `split experimental`. Pure.
///
/// # Errors
/// A static reason for any other shape.
pub(crate) fn experimental_command(args: &[String]) -> Result<ExperimentalCommand, &'static str> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["status"] => Ok(ExperimentalCommand::Status),
        ["on"] => Ok(ExperimentalCommand::Warn),
        ["on", "--yes"] => Ok(ExperimentalCommand::On),
        ["off"] => Ok(ExperimentalCommand::Off),
        _ => Err("usage: irlume split experimental [status|on --yes|off]"),
    }
}

/// The saved setting in words.
pub(crate) fn experimental_saved_label(
    observed: irlume_common::config::SplitCameraPairsObservation,
) -> &'static str {
    use irlume_common::config::SplitCameraPairsObservation as Observed;
    match observed {
        Observed::Default => "off (default)",
        Observed::Off => "off (explicit)",
        Observed::Experimental => "EXPERIMENTAL (owner opt-in; not qualified)",
        Observed::Invalid => "invalid setting; split pairs stay disabled",
        Observed::Unreadable => "unknown (settings.conf is unreadable here; try sudo)",
    }
}

/// What the running daemon latched, from its `Health` reply. Pure.
pub(crate) fn experimental_running_label(split_trust: Option<bool>) -> &'static str {
    match split_trust {
        Some(true) => "EXPERIMENTAL split pairs enabled",
        Some(false) => "split pairs disabled",
        None => "the daemon predates experimental split pairs (disabled)",
    }
}

/// The one-line state shown by `irlume status` and `irlume doctor`.
pub(crate) fn experimental_status_line() -> String {
    let saved = experimental_saved_label(irlume_common::config::observe_split_camera_pairs());
    match irlume_common::client::request_poll(&Request::Health) {
        Ok(irlume_common::Response::Health { split_trust, .. }) => format!(
            "saved {saved}; running daemon: {}",
            experimental_running_label(split_trust)
        ),
        _ => format!("saved {saved}; running daemon unavailable"),
    }
}

/// Save the owner's choice under the settings lock. A malformed or
/// unreadable setting is not overwritten blindly.
///
/// # Errors
/// The settings cannot be read safely or written.
pub(crate) fn save_experimental(enabled: bool) -> std::io::Result<()> {
    use irlume_common::config::{self, SplitCameraPairsObservation as Observed};
    let _lock = config::lock_exclusive("settings.conf")?;
    if matches!(
        config::observe_split_camera_pairs(),
        Observed::Invalid | Observed::Unreadable
    ) {
        return Err(std::io::Error::other("settings cannot be safely updated"));
    }
    config::write_kv(
        "settings.conf",
        config::SPLIT_CAMERA_PAIRS_KEY,
        if enabled { "experimental" } else { "off" },
    )
}

/// `irlume split experimental [status|on --yes|off]`.
fn run_experimental(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let command = match experimental_command(args) {
        Ok(command) => command,
        Err(reason) => {
            eprintln!("[split] {reason}");
            return ExitCode::from(2);
        }
    };
    let enabled = match command {
        ExperimentalCommand::Status => {
            println!(
                "[split] experimental split pairs: {}",
                experimental_status_line()
            );
            return ExitCode::SUCCESS;
        }
        ExperimentalCommand::Warn => {
            eprintln!(
                "[split] {EXPERIMENTAL_WARNING}\nTo accept: sudo irlume split experimental on --yes"
            );
            return ExitCode::from(2);
        }
        ExperimentalCommand::On => true,
        ExperimentalCommand::Off => false,
    };
    let settings_path = irlume_common::config::config_path("settings.conf");
    if let Err(reason) = crate::config_cmd::check_settings_writable(&settings_path) {
        eprintln!("[split] {reason}");
        return ExitCode::FAILURE;
    }
    if !super::is_root() {
        eprintln!("[split] changing the machine-wide split camera pair setting requires root");
        return ExitCode::FAILURE;
    }
    if save_experimental(enabled).is_err() {
        eprintln!("[split] could not update settings.conf; inspect an invalid or unreadable split_camera_pairs setting before changing it");
        return ExitCode::FAILURE;
    }
    if enabled {
        println!("[split] saved: split_camera_pairs=experimental");
        println!("{EXPERIMENTAL_WARNING}");
    } else {
        println!("[split] saved: split_camera_pairs=off");
    }
    println!("{EXPERIMENTAL_RESTART}");
    ExitCode::SUCCESS
}

pub(crate) fn help() -> std::process::ExitCode {
    println!("{HELP}");
    std::process::ExitCode::SUCCESS
}

/// Build the request for one `split` invocation. Pure.
///
/// # Errors
/// A static reason when the arguments do not describe one operation.
pub(crate) fn split_request(args: &[String]) -> Result<Request, &'static str> {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return Err("a split subcommand is required");
    };
    let (flags, mut index): (&[&str], usize) = match sub {
        "status" | "list" => (&[], 2),
        "add" => (&["--guard", "--rgb", "--ir"], 2),
        "remove" => (&[], 3),
        "select" => (&["--guard"], 3),
        _ => return Err("unknown split subcommand"),
    };
    let mut seen = std::collections::BTreeSet::new();
    while index < args.len() {
        let token = &args[index];
        let (name, inline) = token
            .split_once('=')
            .map_or((token.as_str(), None), |(k, v)| (k, Some(v)));
        if !flags.contains(&name) || !seen.insert(name) {
            return Err("unknown or repeated split flag");
        }
        let value = if let Some(value) = inline {
            value
        } else {
            index += 1;
            args.get(index)
                .map(String::as_str)
                .ok_or("split flag needs a value")?
        };
        if value.is_empty() || value.starts_with("--") {
            return Err("split flag needs a value");
        }
        index += 1;
    }
    match sub {
        "status" => Ok(Request::SplitStatus),
        "list" => Ok(Request::ListSplitAuthorizations),
        "add" => {
            let guard = parse_guard(flag(args, "--guard").ok_or("add needs --guard")?)?;
            let rgb = parse_side(flag(args, "--rgb").ok_or("add needs --rgb")?)?;
            let ir = parse_side(flag(args, "--ir").ok_or("add needs --ir")?)?;
            Ok(Request::AddSplitAuthorization {
                guard: Box::new(guard),
                rgb: Box::new(rgb),
                ir: Box::new(ir),
            })
        }
        "remove" => {
            let key = args
                .get(2)
                .map(String::as_str)
                .ok_or("remove needs a pair key")?;
            if key.starts_with("--") {
                return Err("remove needs a pair key");
            }
            Ok(Request::RemoveSplitAuthorization {
                pair: key.to_owned(),
            })
        }
        "select" => {
            let guard = parse_guard(flag(args, "--guard").ok_or("select needs --guard")?)?;
            let key = args
                .get(2)
                .map(String::as_str)
                .ok_or("select needs a pair key or --clear")?;
            // `--clear` selects nothing; the empty pair text clears. Blank
            // positional keys (for example a quoted unset shell variable) are
            // rejected rather than silently clearing the selection.
            let pair = if key == "--clear" {
                String::new()
            } else if key.trim().is_empty() || key.starts_with('-') {
                return Err("select needs a non-empty pair key or --clear");
            } else {
                key.to_owned()
            };
            Ok(Request::SelectSplitPair {
                guard: Box::new(guard),
                pair,
            })
        }
        _ => Err("unknown split subcommand"),
    }
}

/// Validate arguments after `split setup`. Pure.
///
/// Guided setup is always interactive and requires explicit administrator
/// confirmation of the displayed candidate pair and live guard (ADR-0032 §4):
/// it takes no flags (including `--yes`, `--json`, or `--contract`).
///
/// # Errors
/// A static usage string for any extra argument or flag.
pub(crate) fn validate_setup_args(args: &[String]) -> Result<(), &'static str> {
    if args.is_empty() {
        Ok(())
    } else {
        Err("usage: sudo irlume split setup (interactive; takes no flags)")
    }
}

/// One unconfigured (or path-updating) RGB + IR split-pair candidate assembled
/// from a single root `SplitPublicationView`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SetupCandidatePair {
    guard: SplitMutationGuard,
    rgb: SplitSideFacts,
    ir: SplitSideFacts,
    updates_existing_path: bool,
}

/// Candidate-pair inventory extracted from one `SplitPublicationView`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SetupCandidates {
    pending: Vec<SetupCandidatePair>,
    already_configured: usize,
}

/// Outcome of one guided `irlume split setup` session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetupOutcome {
    /// Daemon accepted the exact confirmed `AddSplitAuthorization` request.
    Authorized(String),
    /// Administrator cancelled before any mutation request was sent.
    Cancelled,
}

/// Neutralize terminal control characters, Unicode line/paragraph separators,
/// and invisible bidirectional/formatting characters per character when
/// rendering untrusted device or daemon strings in interactive prompts, while
/// leaving normal printable characters untouched. Submitted RPC facts always
/// stay unmodified.
fn display_safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
            )
        {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn same_durable_unit(a: &SplitSideFacts, b: &SplitSideFacts) -> bool {
    a.identity == b.identity
        && a.controller == b.controller
        && a.domain == b.domain
        && a.ports == b.ports
}

/// Match `irlume_common::split_schema::serialize_generation`'s single-line
/// value rule so interactive setup never proposes a side the store refuses.
fn value_reads_back_as_one_line(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn side_has_canonical_fields(side: &SplitSideFacts) -> bool {
    value_reads_back_as_one_line(&side.identity)
        && value_reads_back_as_one_line(&side.path)
        && value_reads_back_as_one_line(&side.controller)
        && !side.ports.is_empty()
        && side.ports.len() <= irlume_common::split_schema::MAX_PORT_ELEMENTS
        && !side.ports.contains(&0)
        && irlume_common::split_key::SplitDomain::parse_canonical(&side.domain).is_ok()
}

/// Extract standalone split-pair candidates from one root `SplitPublicationView`.
///
/// Ordinary composite cameras (same `instance_id` carrying both RGB and IR)
/// are excluded because they already form ordinary single-device pairs
/// (ADR-0032 §1). Exact matches against `view.records` are counted as already
/// configured; pairs matching an existing durable key on a changed `/dev/videoN`
/// path remain selectable as path updates (ADR-0032 §2). Returned candidates
/// are deterministically sorted.
///
/// # Errors
/// Refuses non-writable store states, non-current publications, or non-root
/// share-safe views.
fn collect_setup_candidates(view: &SplitPublicationView) -> Result<SetupCandidates, String> {
    match view.store_state {
        SplitStoreState::Absent | SplitStoreState::Valid => {}
        other => {
            return Err(format!(
                "split store is {other:?}; inspect or repair with `sudo irlume split status` before adding authorizations"
            ));
        }
    }
    if !valid_supervisor_id(&view.supervisor_id) {
        return Err(
            "camera inventory is not currently ready (missing valid publication supervisor id); retry after `irlumed` finishes camera discovery"
                .to_string(),
        );
    }
    if view.revision == 0 {
        return Err(
            "camera inventory is not currently ready (publication revision is zero); retry after `irlumed` publishes a current inventory"
                .to_string(),
        );
    }
    if matches!(view.selected, Some(SplitSelectionView::ShareSafe { .. })) {
        return Err(
            "daemon returned a share-safe selection instead of root facts; run as root with `sudo irlume split setup`"
                .to_string(),
        );
    }

    let mut root_candidates: Vec<(&SplitSideGuard, SplitCandidateRole, &SplitSideFacts)> =
        Vec::new();
    for candidate in &view.candidates {
        match &candidate.facts {
            SplitRecordSide::Root(facts) => {
                root_candidates.push((&candidate.guard, candidate.role, facts));
            }
            SplitRecordSide::ShareSafe(_) => {
                return Err(
                    "daemon returned share-safe projections instead of root facts; run as root with `sudo irlume split setup`"
                        .to_string(),
                );
            }
        }
    }

    let mut existing_records: Vec<(&SplitSideFacts, &SplitSideFacts)> = Vec::new();
    for record in &view.records {
        match (&record.rgb, &record.ir) {
            (SplitRecordSide::Root(rgb), SplitRecordSide::Root(ir)) => {
                existing_records.push((rgb, ir));
            }
            _ => {
                return Err(
                    "daemon returned share-safe authorization records instead of root facts; run as root with `sudo irlume split setup`"
                        .to_string(),
                );
            }
        }
    }

    // Any instance presenting both RGB and IR is an ordinary composite camera,
    // never half of a split pair (ADR-0032 §1).
    let mut rgb_instances = std::collections::BTreeSet::new();
    let mut ir_instances = std::collections::BTreeSet::new();
    for (guard, role, _) in &root_candidates {
        match role {
            SplitCandidateRole::Rgb => {
                rgb_instances.insert(guard.instance_id.as_str());
            }
            SplitCandidateRole::Ir => {
                ir_instances.insert(guard.instance_id.as_str());
            }
        }
    }

    let standalone_rgb: Vec<_> = root_candidates
        .iter()
        .copied()
        .filter(|(guard, role, _)| {
            *role == SplitCandidateRole::Rgb && !ir_instances.contains(guard.instance_id.as_str())
        })
        .collect();
    let standalone_ir: Vec<_> = root_candidates
        .iter()
        .copied()
        .filter(|(guard, role, _)| {
            *role == SplitCandidateRole::Ir && !rgb_instances.contains(guard.instance_id.as_str())
        })
        .collect();

    let mut pending = Vec::new();
    let mut already_configured = 0usize;
    for (rgb_guard, _, rgb_facts) in &standalone_rgb {
        for (ir_guard, _, ir_facts) in &standalone_ir {
            if rgb_guard.generation == 0
                || ir_guard.generation == 0
                || rgb_guard.instance_id == ir_guard.instance_id
                || rgb_guard.endpoint == ir_guard.endpoint
                || rgb_facts.path != rgb_guard.endpoint
                || ir_facts.path != ir_guard.endpoint
                || same_durable_unit(rgb_facts, ir_facts)
                || !side_has_canonical_fields(rgb_facts)
                || !side_has_canonical_fields(ir_facts)
            {
                continue;
            }
            let guard = SplitMutationGuard {
                supervisor_id: view.supervisor_id.clone(),
                revision: view.revision,
                rgb: (*rgb_guard).clone(),
                ir: (*ir_guard).clone(),
            };
            if guard.validate().is_err() {
                continue;
            }
            if existing_records
                .iter()
                .any(|(rec_rgb, rec_ir)| *rec_rgb == *rgb_facts && *rec_ir == *ir_facts)
            {
                already_configured += 1;
                continue;
            }
            let updates_existing_path = existing_records.iter().any(|(rec_rgb, rec_ir)| {
                same_durable_unit(rec_rgb, rgb_facts) && same_durable_unit(rec_ir, ir_facts)
            });
            pending.push(SetupCandidatePair {
                guard,
                rgb: (*rgb_facts).clone(),
                ir: (*ir_facts).clone(),
                updates_existing_path,
            });
        }
    }

    pending.sort_by(|a, b| {
        (
            &a.rgb.path,
            &a.ir.path,
            &a.rgb.identity,
            &a.ir.identity,
            &a.rgb.controller,
            &a.ir.controller,
            &a.rgb.domain,
            &a.ir.domain,
            &a.rgb.ports,
            &a.ir.ports,
            &a.guard.rgb.instance_id,
            &a.guard.ir.instance_id,
        )
            .cmp(&(
                &b.rgb.path,
                &b.ir.path,
                &b.rgb.identity,
                &b.ir.identity,
                &b.rgb.controller,
                &b.ir.controller,
                &b.rgb.domain,
                &b.ir.domain,
                &b.rgb.ports,
                &b.ir.ports,
                &b.guard.rgb.instance_id,
                &b.guard.ir.instance_id,
            ))
    });

    Ok(SetupCandidates {
        pending,
        already_configured,
    })
}

fn write_side_summary<W: Write>(
    output: &mut W,
    role_label: &str,
    facts: &SplitSideFacts,
    guard: &SplitSideGuard,
) -> std::io::Result<()> {
    writeln!(
        output,
        "  {role_label:<3} {} | id {} | controller {} | {} ports {} | instance {} gen {}",
        display_safe(&facts.path),
        display_safe(&facts.identity),
        display_safe(&facts.controller),
        display_safe(&facts.domain),
        irlume_common::split_key::format_ports_text(&facts.ports),
        display_safe(&guard.instance_id),
        guard.generation,
    )
}

fn write_pair_summary<W: Write>(
    output: &mut W,
    header: &str,
    pair: &SetupCandidatePair,
) -> std::io::Result<()> {
    writeln!(output, "{header}")?;
    write_side_summary(output, "RGB", &pair.rgb, &pair.guard.rgb)?;
    write_side_summary(output, "IR", &pair.ir, &pair.guard.ir)?;
    if pair.updates_existing_path {
        writeln!(
            output,
            "  Note: updates the saved node path for an existing authorization."
        )?;
    }
    Ok(())
}

/// Interactive `irlume split setup` workflow over an injected transport and
/// I/O streams. Calls `ListSplitAuthorizations` exactly once, displays the
/// exact candidate pair and live guard, requires explicit administrator
/// confirmation, and submits `AddSplitAuthorization` at most once without ever
/// silently refreshing a stale guard (ADR-0032 §4).
///
/// # Errors
/// Returns an actionable reason when the daemon refuses, no unconfigured pair
/// exists, input selection is invalid, or an I/O failure occurs.
pub(crate) fn run_setup_session<R, W, F>(
    input: &mut R,
    output: &mut W,
    mut send: F,
) -> Result<SetupOutcome, String>
where
    R: BufRead,
    W: Write,
    F: FnMut(Request) -> Result<irlume_common::Response, String>,
{
    let list_reply = send(Request::ListSplitAuthorizations);
    let view = match list_reply {
        Ok(irlume_common::Response::SplitInventory(view)) => view,
        Ok(irlume_common::Response::Error(e)) => {
            return Err(
                explain_split_reply(Ok(&irlume_common::Response::Error(display_safe(&e)))).0,
            );
        }
        Ok(other) => return Err(format!("unexpected reply from the daemon: {other:?}")),
        Err(e) => return Err(format!("could not reach irlumed: {}", display_safe(&e))),
    };

    let candidates = collect_setup_candidates(&view)?;
    if candidates.pending.is_empty() {
        if candidates.already_configured > 0 {
            return Err(format!(
                "all {} detected split-pair candidate(s) are already authorized; inspect with \
                 `sudo irlume split status` or `sudo irlume split list`, or select a pair with \
                 `sudo irlume split select`",
                candidates.already_configured
            ));
        }
        return Err(
            "no standalone RGB and IR split-pair candidates are currently available in irlumed's \
             camera inventory (ordinary single-device RGB+IR cameras do not need split \
             authorization)"
                .to_string(),
        );
    }

    let io_err = |e: std::io::Error| format!("terminal I/O error: {e}");
    writeln!(output, "Split camera authorization setup (ADR-0032)").map_err(io_err)?;
    writeln!(
        output,
        "Publication guard: supervisor {}, revision {}",
        display_safe(&view.supervisor_id),
        view.revision
    )
    .map_err(io_err)?;
    if candidates.already_configured > 0 {
        writeln!(
            output,
            "Note: {} candidate pair(s) already authorized and skipped.",
            candidates.already_configured
        )
        .map_err(io_err)?;
    }
    writeln!(output).map_err(io_err)?;

    let chosen = if candidates.pending.len() == 1 {
        let pair = &candidates.pending[0];
        write_pair_summary(output, "Candidate pair:", pair).map_err(io_err)?;
        pair
    } else {
        for (idx, pair) in candidates.pending.iter().enumerate() {
            write_pair_summary(output, &format!("{})", idx + 1), pair).map_err(io_err)?;
        }
        writeln!(output).map_err(io_err)?;
        write!(
            output,
            "Select pair [1-{}] (or q to cancel): ",
            candidates.pending.len()
        )
        .map_err(io_err)?;
        output.flush().map_err(io_err)?;
        let mut selection = String::new();
        let read = input.read_line(&mut selection).map_err(io_err)?;
        let trimmed = selection.trim();
        if read == 0
            || trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("q")
            || trimmed.eq_ignore_ascii_case("quit")
        {
            writeln!(output, "Cancelled; no split authorization was changed.").map_err(io_err)?;
            return Ok(SetupOutcome::Cancelled);
        }
        let Ok(number) = trimmed.parse::<usize>() else {
            return Err("invalid pair selection; no split authorization was changed".to_string());
        };
        let Some(pair) = number
            .checked_sub(1)
            .and_then(|index| candidates.pending.get(index))
        else {
            return Err("selection out of range; no split authorization was changed".to_string());
        };
        writeln!(output).map_err(io_err)?;
        write_pair_summary(output, "Selected pair:", pair).map_err(io_err)?;
        pair
    };

    writeln!(output).map_err(io_err)?;
    writeln!(output, "Exact guard to submit:").map_err(io_err)?;
    writeln!(
        output,
        "  supervisor={} revision={}",
        display_safe(&chosen.guard.supervisor_id),
        chosen.guard.revision
    )
    .map_err(io_err)?;
    writeln!(
        output,
        "  RGB: instance={} gen={} endpoint={}",
        display_safe(&chosen.guard.rgb.instance_id),
        chosen.guard.rgb.generation,
        display_safe(&chosen.guard.rgb.endpoint),
    )
    .map_err(io_err)?;
    writeln!(
        output,
        "  IR:  instance={} gen={} endpoint={}",
        display_safe(&chosen.guard.ir.instance_id),
        chosen.guard.ir.generation,
        display_safe(&chosen.guard.ir.endpoint),
    )
    .map_err(io_err)?;
    write!(output, "Authorize this split pair? [y/N]: ").map_err(io_err)?;
    output.flush().map_err(io_err)?;

    let mut confirm = String::new();
    let read = input.read_line(&mut confirm).map_err(io_err)?;
    let answer = confirm.trim();
    if read == 0 || !(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")) {
        writeln!(output, "Cancelled; no split authorization was changed.").map_err(io_err)?;
        return Ok(SetupOutcome::Cancelled);
    }

    // ADR-0032 §4: submit once with the exact displayed guard and facts.
    // Never re-fetch `ListSplitAuthorizations` or silently refresh on refusal.
    let request = Request::AddSplitAuthorization {
        guard: Box::new(chosen.guard.clone()),
        rgb: Box::new(chosen.rgb.clone()),
        ir: Box::new(chosen.ir.clone()),
    };
    match send(request) {
        Ok(irlume_common::Response::Ok(msg)) => {
            writeln!(output, "[split] {}", display_safe(&msg)).map_err(io_err)?;
            writeln!(
                output,
                "Authorization alone does not select this pair or enable split enrollment/authentication."
            )
            .map_err(io_err)?;
            writeln!(
                output,
                "Next steps (only if you intend to activate split camera pairs):"
            )
            .map_err(io_err)?;
            let select_hint = if chosen.updates_existing_path {
                "  1. If not already selected, run `sudo irlume split list` for the published pair key and fresh guard, then run `sudo irlume split select '<PAIRKEY>' --guard '<GUARD_JSON>'`."
            } else {
                "  1. Run `sudo irlume split list` for the published pair key and fresh guard, then run `sudo irlume split select '<PAIRKEY>' --guard '<GUARD_JSON>'`."
            };
            writeln!(output, "{select_hint}").map_err(io_err)?;
            writeln!(
                output,
                "  2. Run `sudo irlume split experimental on --yes` and restart irlumed (`sudo systemctl restart irlumed`)."
            )
            .map_err(io_err)?;
            Ok(SetupOutcome::Authorized(msg))
        }
        Ok(irlume_common::Response::Error(e)) => Err(format!(
            "split authorization refused: {}\n\
             No guard was refreshed automatically. Re-run `sudo irlume split setup` to review a \
             fresh listing and confirm again.",
            display_safe(&e)
        )),
        Ok(other) => Err(format!("unexpected reply from the daemon: {other:?}")),
        Err(e) => Err(format!("could not reach irlumed: {}", display_safe(&e))),
    }
}

/// `sudo irlume split setup`: guided interactive authorization over the
/// existing `SplitMutationGuard` RPC.
fn run_setup(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    if let Err(reason) = validate_setup_args(args) {
        eprintln!("[split] {reason}");
        return ExitCode::from(2);
    }
    if !super::is_root() {
        eprintln!("[split] guided split-pair setup requires root: run `sudo irlume split setup`");
        return ExitCode::FAILURE;
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        eprintln!(
            "[split] `irlume split setup` requires an interactive terminal; for scripted use, \
             inspect `sudo irlume split list` and run `sudo irlume split add --guard JSON --rgb JSON --ir JSON`"
        );
        return ExitCode::FAILURE;
    }
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    match run_setup_session(&mut input, &mut output, |request| {
        super::daemon_request(&request).map_err(|e| e.to_string())
    }) {
        Ok(SetupOutcome::Authorized(_)) => ExitCode::SUCCESS,
        Ok(SetupOutcome::Cancelled) => ExitCode::FAILURE,
        Err(reason) => {
            eprintln!("[split] {reason}");
            ExitCode::FAILURE
        }
    }
}

/// `irlume split <status|list|setup|add|remove|select|experimental> ...`
pub(crate) fn run(args: &[String]) -> std::process::ExitCode {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
    {
        return help();
    }
    if args.get(1).map(String::as_str) == Some("experimental") {
        return run_experimental(&args[2..]);
    }
    if args.get(1).map(String::as_str) == Some("setup") {
        return run_setup(&args[2..]);
    }
    let request = match split_request(args) {
        Ok(request) => request,
        Err(reason) => {
            eprintln!("{reason}");
            eprintln!("{HELP}");
            return std::process::ExitCode::from(2);
        }
    };
    let (words, ok) = match super::daemon_request(&request) {
        Ok(response) => explain_split_reply(Ok(&response)),
        Err(e) => explain_split_reply(Err(e.to_string())),
    };
    if ok {
        println!("{words}");
        std::process::ExitCode::SUCCESS
    } else {
        eprintln!("{words}");
        std::process::ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(list: &[&str]) -> Vec<String> {
        // The dispatch hands over argv without the program name.
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_requests_build_from_thin_arguments() {
        let args = argv(&["split", "status"]);
        assert!(matches!(split_request(&args), Ok(Request::SplitStatus)));
        let args = argv(&["split", "list"]);
        assert!(matches!(
            split_request(&args),
            Ok(Request::ListSplitAuthorizations)
        ));
        let args = argv(&[
            "split",
            "add",
            "--guard",
            r#"{"supervisor_id":"0123456789abcdef0123456789abcdef","revision":7,"rgb":{"instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":1,"endpoint":"/dev/video0"},"ir":{"instance_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":2,"endpoint":"/dev/video1"}}"#,
            "--rgb",
            r#"{"identity":"5986:2113:s1","path":"/dev/video0","controller":"0000:00:14.0","domain":"usb2","ports":[8]}"#,
            "--ir",
            r#"{"identity":"5986:1141:s2","path":"/dev/video1","controller":"0000:00:14.0","domain":"usb2","ports":[5]}"#,
        ]);
        let Ok(Request::AddSplitAuthorization { guard, rgb, ir }) = split_request(&args) else {
            panic!("add must build");
        };
        assert_eq!(guard.revision, 7);
        assert_eq!(guard.rgb.generation, 1);
        assert_eq!(rgb.ports, vec![8]);
        assert_eq!(ir.domain, "usb2");
        let args = argv(&["split", "remove", "split1;a|c|usb2|1;b|c|usb2|2"]);
        let Ok(Request::RemoveSplitAuthorization { pair }) = split_request(&args) else {
            panic!("remove must build");
        };
        assert!(pair.starts_with("split1;"));
    }

    #[test]
    fn an_older_daemon_reads_as_unsupported_and_never_falls_back() {
        let (words, ok) = explain_split_reply(Ok(&irlume_common::Response::Error(
            "unknown request variant".into(),
        )));
        assert!(!ok);
        assert!(words.contains("unsupported"), "{words}");
        // The no-fallback rule of ADR-0029 §6: no other operation is named.
        for forbidden in ["set-cameras", "SetCameras", "retr"] {
            assert!(!words.contains(forbidden), "{words}");
        }
    }

    #[test]
    fn successful_replies_carry_the_answer() {
        let (words, ok) = explain_split_reply(Ok(&irlume_common::Response::Ok(
            "split authorization published as generation 2".into(),
        )));
        assert!(ok);
        assert!(words.contains("generation 2"));
    }

    #[test]
    fn review_side_json_preserves_comma_and_quote_in_serial() {
        let expected = SplitSideFacts {
            identity: "5986:2113:serial,\"quoted\"".into(),
            path: "/dev/video0".into(),
            controller: "0000:00:14.0".into(),
            domain: "usb2".into(),
            ports: vec![8],
        };
        let text = serde_json::to_string(&expected).unwrap();
        assert_eq!(parse_side(&text).unwrap(), expected);
    }

    #[test]
    fn review_flag_equals_form_preserves_json_value() {
        let args = argv(&["split", "add", "--rgb={\"identity\":\"a,b=c\"}"]);
        assert_eq!(flag(&args, "--rgb"), Some("{\"identity\":\"a,b=c\"}"));
    }

    #[test]
    fn review_split_rejects_unnegotiated_or_duplicate_flags_before_dispatch() {
        for args in [
            argv(&["split", "status", "--json"]),
            argv(&["split", "remove", "key", "--contract=1"]),
            argv(&["split", "add", "--guard", "{}", "--guard={}"]),
            argv(&["split", "add", "--rgb"]),
        ] {
            assert!(split_request(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn experimental_needs_an_explicit_yes_and_names_nothing_else() {
        use ExperimentalCommand::{Off, On, Status, Warn};
        for (list, expected) in [
            (&[][..], Ok(Status)),
            (&["status"][..], Ok(Status)),
            (&["on"][..], Ok(Warn)),
            (&["on", "--yes"][..], Ok(On)),
            (&["off"][..], Ok(Off)),
        ] {
            assert_eq!(experimental_command(&argv(list)), expected, "{list:?}");
        }
        for list in [
            &["--yes"][..],
            &["on", "--yes", "--yes"][..],
            &["on", "yes"][..],
            &["off", "--yes"][..],
            &["enable"][..],
            &["status", "--json"][..],
        ] {
            assert!(experimental_command(&argv(list)).is_err(), "{list:?}");
        }
    }

    #[test]
    fn experimental_labels_never_read_an_old_daemon_as_enabled() {
        assert_eq!(
            experimental_running_label(None),
            "the daemon predates experimental split pairs (disabled)"
        );
        assert!(experimental_running_label(Some(false)).contains("disabled"));
        assert!(experimental_running_label(Some(true)).contains("EXPERIMENTAL"));
        use irlume_common::config::SplitCameraPairsObservation as Observed;
        for observed in [Observed::Default, Observed::Off, Observed::Invalid] {
            assert!(!experimental_saved_label(observed).contains("EXPERIMENTAL"));
        }
        assert!(experimental_saved_label(Observed::Experimental).contains("not qualified"));
    }

    /// The owner's choice round-trips through settings.conf and a malformed
    /// setting is left for the owner to inspect rather than overwritten.
    #[test]
    fn experimental_saving_round_trips_and_refuses_a_malformed_setting() {
        use irlume_common::config::{observe_split_camera_pairs, SplitCameraPairsObservation};
        let _g = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("irlume-split-exp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        save_experimental(true).unwrap();
        assert_eq!(
            observe_split_camera_pairs(),
            SplitCameraPairsObservation::Experimental
        );
        save_experimental(false).unwrap();
        assert_eq!(
            observe_split_camera_pairs(),
            SplitCameraPairsObservation::Off
        );
        std::fs::write(dir.join("settings.conf"), "split_camera_pairs=maybe\n").unwrap();
        assert!(save_experimental(true).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("settings.conf")).unwrap(),
            "split_camera_pairs=maybe\n"
        );
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn review_select_rejects_option_like_and_blank_keys_before_dispatch() {
        let guard = r#"{"supervisor_id":"0123456789abcdef0123456789abcdef","revision":7,"rgb":{"instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":1,"endpoint":"/dev/video0"},"ir":{"instance_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":2,"endpoint":"/dev/video1"}}"#;
        for key in ["--json", "--contract=1", "--unknown", "", "   ", "\t\n"] {
            assert!(
                split_request(&argv(&["split", "select", key, "--guard", guard])).is_err(),
                "select must reject {key:?} before dispatch"
            );
        }
        assert!(matches!(
            split_request(&argv(&["split", "select", "--clear", "--guard", guard])),
            Ok(Request::SelectSplitPair { pair, .. }) if pair.is_empty()
        ));
        let canonical = "usb:046d:085e@0000:00:14.0/1-2+usb:3277:0059@0000:00:14.0/1-4";
        assert!(matches!(
            split_request(&argv(&["split", "select", canonical, "--guard", guard])),
            Ok(Request::SelectSplitPair { pair, .. }) if pair == canonical
        ));
    }

    const TEST_SUPER: &str = "0123456789abcdef0123456789abcdef";
    const TEST_RGB_INSTANCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TEST_IR_INSTANCE_1: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TEST_IR_INSTANCE_2: &str = "cccccccccccccccccccccccccccccccc";
    const TEST_COMPOSITE_INSTANCE: &str = "dddddddddddddddddddddddddddddddd";

    fn root_candidate(
        instance_id: &str,
        generation: u64,
        role: SplitCandidateRole,
        identity: &str,
        path: &str,
        ports: Vec<u8>,
    ) -> irlume_common::split_wire::SplitCandidateView {
        irlume_common::split_wire::SplitCandidateView {
            guard: SplitSideGuard {
                instance_id: instance_id.into(),
                generation,
                endpoint: path.into(),
            },
            role,
            facts: SplitRecordSide::Root(SplitSideFacts {
                identity: identity.into(),
                path: path.into(),
                controller: "0000:00:14.0".into(),
                domain: "usb2".into(),
                ports,
            }),
        }
    }

    fn base_inventory(
        candidates: Vec<irlume_common::split_wire::SplitCandidateView>,
    ) -> SplitPublicationView {
        SplitPublicationView {
            supervisor_id: TEST_SUPER.into(),
            revision: 7,
            store_state: SplitStoreState::Absent,
            records: Vec::new(),
            selected: None,
            candidates,
            authorization: None,
        }
    }

    #[test]
    fn setup_args_accept_bare_subcommand_and_reject_flags() {
        assert_eq!(validate_setup_args(&[]), Ok(()));
        for extra in [
            argv(&["--yes"]),
            argv(&["-y"]),
            argv(&["--json"]),
            argv(&["--contract=1"]),
            argv(&["extra"]),
        ] {
            assert!(validate_setup_args(&extra).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn setup_session_authorizes_single_cross_vendor_pair_with_exact_displayed_guard() {
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            "5986:2113:rgb-serial",
            "/dev/video0",
            vec![8],
        );
        let ir = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "0bda:5538:ir-serial",
            "/dev/video2",
            vec![5],
        );
        let view = base_inventory(vec![rgb.clone(), ir.clone()]);
        let mut input = std::io::Cursor::new(b"yes\n");
        let mut output = Vec::new();
        let mut sent = Vec::new();

        let outcome = run_setup_session(&mut input, &mut output, |req| {
            sent.push(req.clone());
            match req {
                Request::ListSplitAuthorizations => {
                    Ok(irlume_common::Response::SplitInventory(view.clone()))
                }
                Request::AddSplitAuthorization { .. } => Ok(irlume_common::Response::Ok(
                    "split authorization published as generation 1".into(),
                )),
                other => panic!("unexpected request: {other:?}"),
            }
        });

        assert_eq!(
            outcome,
            Ok(SetupOutcome::Authorized(
                "split authorization published as generation 1".into()
            ))
        );
        assert_eq!(sent.len(), 2);
        assert!(matches!(sent[0], Request::ListSplitAuthorizations));
        let Request::AddSplitAuthorization {
            guard,
            rgb: sent_rgb,
            ir: sent_ir,
        } = &sent[1]
        else {
            panic!("expected AddSplitAuthorization, got {:?}", sent[1]);
        };
        assert_eq!(guard.supervisor_id, TEST_SUPER);
        assert_eq!(guard.revision, 7);
        assert_eq!(guard.rgb, rgb.guard);
        assert_eq!(guard.ir, ir.guard);
        assert_eq!(SplitRecordSide::Root((**sent_rgb).clone()), rgb.facts);
        assert_eq!(SplitRecordSide::Root((**sent_ir).clone()), ir.facts);

        let transcript = String::from_utf8(output).unwrap();
        assert!(transcript.contains(TEST_SUPER), "{transcript}");
        assert!(transcript.contains("revision 7"), "{transcript}");
        assert!(transcript.contains("5986:2113:rgb-serial"), "{transcript}");
        assert!(transcript.contains("0bda:5538:ir-serial"), "{transcript}");
        assert!(
            transcript.contains("Authorization alone does not select this pair"),
            "{transcript}"
        );
    }

    #[test]
    fn setup_session_refusal_or_eof_never_submits_mutation() {
        let view = base_inventory(vec![
            root_candidate(
                TEST_RGB_INSTANCE,
                1,
                SplitCandidateRole::Rgb,
                "5986:2113:s1",
                "/dev/video0",
                vec![8],
            ),
            root_candidate(
                TEST_IR_INSTANCE_1,
                2,
                SplitCandidateRole::Ir,
                "0bda:5538:s2",
                "/dev/video2",
                vec![5],
            ),
        ]);

        for reply in [b"n\n".as_slice(), b"\n".as_slice(), b"".as_slice()] {
            let mut input = std::io::Cursor::new(reply);
            let mut output = Vec::new();
            let mut sent = Vec::new();
            let outcome = run_setup_session(&mut input, &mut output, |req| {
                sent.push(req.clone());
                match req {
                    Request::ListSplitAuthorizations => {
                        Ok(irlume_common::Response::SplitInventory(view.clone()))
                    }
                    other => panic!("refusal must never submit {other:?}"),
                }
            });
            assert_eq!(outcome, Ok(SetupOutcome::Cancelled));
            assert_eq!(sent.len(), 1);
            assert!(matches!(sent[0], Request::ListSplitAuthorizations));
        }
    }

    #[test]
    fn setup_session_never_silently_refreshes_guard_on_daemon_refusal() {
        let view = base_inventory(vec![
            root_candidate(
                TEST_RGB_INSTANCE,
                1,
                SplitCandidateRole::Rgb,
                "5986:2113:s1",
                "/dev/video0",
                vec![8],
            ),
            root_candidate(
                TEST_IR_INSTANCE_1,
                2,
                SplitCandidateRole::Ir,
                "0bda:5538:s2",
                "/dev/video2",
                vec![5],
            ),
        ]);
        let mut input = std::io::Cursor::new(b"y\n");
        let mut output = Vec::new();
        let mut list_calls = 0usize;
        let mut add_calls = 0usize;

        let err = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                list_calls += 1;
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            Request::AddSplitAuthorization { .. } => {
                add_calls += 1;
                Ok(irlume_common::Response::Error(
                    "split mutation refused: split guard does not match the current publication"
                        .into(),
                ))
            }
            other => panic!("unexpected request: {other:?}"),
        })
        .expect_err("stale guard refusal must fail");

        assert_eq!(
            list_calls, 1,
            "ADR-0032 §4: must never re-fetch ListSplitAuthorizations after confirmation"
        );
        assert_eq!(add_calls, 1);
        assert!(
            err.contains("split guard does not match the current publication"),
            "{err}"
        );
        assert!(
            err.contains("No guard was refreshed automatically"),
            "{err}"
        );
    }

    #[test]
    fn setup_session_multi_pair_selection_submits_chosen_pair_and_handles_cancel_or_invalid() {
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            "5986:2113:rgb",
            "/dev/video0",
            vec![8],
        );
        let ir1 = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "5986:1141:ir1",
            "/dev/video2",
            vec![5],
        );
        let ir2 = root_candidate(
            TEST_IR_INSTANCE_2,
            3,
            SplitCandidateRole::Ir,
            "0bda:5538:ir2",
            "/dev/video4",
            vec![6],
        );
        let view = base_inventory(vec![rgb, ir1, ir2.clone()]);

        // Select pair 2 and confirm.
        let mut input = std::io::Cursor::new(b"2\ny\n");
        let mut output = Vec::new();
        let mut submitted_ir = None;
        let outcome = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            Request::AddSplitAuthorization { guard, .. } => {
                submitted_ir = Some(guard.ir);
                Ok(irlume_common::Response::Ok(
                    "split authorization published as generation 2".into(),
                ))
            }
            other => panic!("unexpected request: {other:?}"),
        });
        assert!(matches!(outcome, Ok(SetupOutcome::Authorized(_))));
        assert_eq!(submitted_ir, Some(ir2.guard));

        // Cancel at selection prompt.
        let mut input = std::io::Cursor::new(b"q\n");
        let mut output = Vec::new();
        let outcome = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            other => panic!("cancel must not send {other:?}"),
        });
        assert_eq!(outcome, Ok(SetupOutcome::Cancelled));

        // Out-of-range selection fails without sending mutation.
        let mut input = std::io::Cursor::new(b"9\n");
        let mut output = Vec::new();
        let err = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            other => panic!("invalid selection must not send {other:?}"),
        })
        .expect_err("out-of-range selection must fail");
        assert!(err.contains("out of range"), "{err}");
    }

    #[test]
    fn setup_session_rejects_empty_composite_already_configured_non_root_and_bad_store() {
        // Zero candidates.
        let empty = base_inventory(Vec::new());
        let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
            Ok(irlume_common::Response::SplitInventory(empty.clone()))
        })
        .expect_err("empty candidates must fail");
        assert!(err.contains("no standalone RGB and IR"), "{err}");

        // Ordinary composite camera (same instance_id has both RGB and IR) is excluded.
        let composite = base_inventory(vec![
            root_candidate(
                TEST_COMPOSITE_INSTANCE,
                1,
                SplitCandidateRole::Rgb,
                "046d:085e:comp",
                "/dev/video0",
                vec![2],
            ),
            root_candidate(
                TEST_COMPOSITE_INSTANCE,
                1,
                SplitCandidateRole::Ir,
                "046d:085e:comp",
                "/dev/video2",
                vec![2],
            ),
        ]);
        let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
            Ok(irlume_common::Response::SplitInventory(composite.clone()))
        })
        .expect_err("ordinary composite device must not be offered as split pair");
        assert!(err.contains("no standalone RGB and IR"), "{err}");

        // Already-configured exact pair refuses cleanly.
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            "5986:2113:s1",
            "/dev/video0",
            vec![8],
        );
        let ir = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "0bda:5538:s2",
            "/dev/video2",
            vec![5],
        );
        let mut already = base_inventory(vec![rgb.clone(), ir.clone()]);
        already.store_state = SplitStoreState::Valid;
        already
            .records
            .push(irlume_common::split_wire::SplitRecordView {
                key: Some(
                    "split1;5986:2113:s1|0000:00:14.0|usb2|8;0bda:5538:s2|0000:00:14.0|usb2|5"
                        .into(),
                ),
                rgb: rgb.facts.clone(),
                ir: ir.facts.clone(),
            });
        let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
            Ok(irlume_common::Response::SplitInventory(already.clone()))
        })
        .expect_err("already-configured pair must refuse");
        assert!(err.contains("already authorized"), "{err}");

        // Same durable key with a renumbered node path stays selectable as an update.
        let mut renumbered = already.clone();
        renumbered.candidates[1] = root_candidate(
            TEST_IR_INSTANCE_1,
            3,
            SplitCandidateRole::Ir,
            "0bda:5538:s2",
            "/dev/video4",
            vec![5],
        );
        let mut out = Vec::new();
        let outcome = run_setup_session(
            &mut std::io::Cursor::new(b"y\n"),
            &mut out,
            |req| match req {
                Request::ListSplitAuthorizations => {
                    Ok(irlume_common::Response::SplitInventory(renumbered.clone()))
                }
                Request::AddSplitAuthorization { .. } => Ok(irlume_common::Response::Ok(
                    "split authorization published as generation 2".into(),
                )),
                other => panic!("unexpected request: {other:?}"),
            },
        );
        assert!(matches!(outcome, Ok(SetupOutcome::Authorized(_))));
        let out_text = String::from_utf8(out).unwrap();
        assert!(
            out_text.contains("updates the saved node path"),
            "{out_text}"
        );

        // Non-root share-safe reply refuses cleanly.
        let mut share_safe = base_inventory(vec![irlume_common::split_wire::SplitCandidateView {
            guard: SplitSideGuard {
                instance_id: TEST_RGB_INSTANCE.into(),
                generation: 1,
                endpoint: "opaque-token".into(),
            },
            role: SplitCandidateRole::Rgb,
            facts: SplitRecordSide::ShareSafe(irlume_common::split_wire::SplitSideProjection {
                controller_label: "0000:00:14.0".into(),
                domain_label: "usb2".into(),
                ports: vec![8],
            }),
        }]);
        share_safe.store_state = SplitStoreState::Absent;
        let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
            Ok(irlume_common::Response::SplitInventory(share_safe.clone()))
        })
        .expect_err("share-safe listing must fail");
        assert!(err.contains("share-safe"), "{err}");

        // Non-writable store states refuse before prompting.
        for bad_state in [
            SplitStoreState::Unreadable,
            SplitStoreState::Malformed,
            SplitStoreState::DigestMismatch,
        ] {
            let mut bad = base_inventory(vec![rgb.clone(), ir.clone()]);
            bad.store_state = bad_state;
            let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
                Ok(irlume_common::Response::SplitInventory(bad.clone()))
            })
            .expect_err("bad store state must refuse");
            assert!(err.contains("split store is"), "{err}");
        }

        // Older daemon refusal preserves no-fallback messaging.
        let err = run_setup_session(&mut std::io::Cursor::new(b""), &mut Vec::new(), |_| {
            Ok(irlume_common::Response::Error(
                "unknown request variant".into(),
            ))
        })
        .expect_err("older daemon must refuse");
        assert!(err.contains("unsupported"), "{err}");
        assert!(!err.contains("set-cameras"), "{err}");
    }

    #[test]
    fn display_safe_escapes_control_bidi_and_line_separators_per_char_and_keeps_rpc_unmodified() {
        let hostile = "cam\x1b[31m\r\n\u{202e}rl\u{2066}iso\u{2028}sep\u{2029}ok";
        let safe = display_safe(hostile);
        assert!(safe.starts_with("cam\\u{1b}[31m\\r\\n"), "{safe}");
        assert!(
            safe.contains("\\u{202e}rl\\u{2066}iso\\u{2028}sep\\u{2029}ok"),
            "{safe}"
        );
        assert!(
            !safe.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}'
                            | '\u{200b}'..='\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{2069}'
                            | '\u{feff}'
                    )
            }),
            "display_safe must leave zero raw control/bidi/line-sep chars: {safe:?}"
        );
        // Normal characters pass through unmodified (no whole-string escaping).
        assert_eq!(display_safe("5986:2113:café-1"), "5986:2113:café-1");

        // Bidi override and isolate in a valid single-line identity must be
        // escaped in the interactive transcript while submitting the exact
        // unmodified SplitSideFacts over RPC.
        let bidi_identity = "5986:2113:\u{202e}spoof\u{2066}iso";
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            bidi_identity,
            "/dev/video0",
            vec![8],
        );
        let ir = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "0bda:5538:ir-serial",
            "/dev/video2",
            vec![5],
        );
        let view = base_inventory(vec![rgb.clone(), ir]);
        let mut input = std::io::Cursor::new(b"yes\n");
        let mut output = Vec::new();
        let mut submitted_rgb = None;
        let daemon_ok = "published \x1b[31m\r\n\u{202e}\u{2066}\u{2028}ok";
        let outcome = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            Request::AddSplitAuthorization { rgb, .. } => {
                submitted_rgb = Some(*rgb);
                Ok(irlume_common::Response::Ok(daemon_ok.into()))
            }
            other => panic!("unexpected request: {other:?}"),
        });
        assert_eq!(outcome, Ok(SetupOutcome::Authorized(daemon_ok.into())));
        assert_eq!(
            SplitRecordSide::Root(submitted_rgb.expect("RGB facts submitted")),
            rgb.facts,
            "submitted SplitSideFacts must stay byte-for-byte unmodified"
        );
        let transcript = String::from_utf8(output).unwrap();
        assert!(
            transcript.contains("\\u{202e}spoof\\u{2066}iso"),
            "{transcript}"
        );
        assert!(
            transcript.contains("\\u{1b}[31m\\r\\n\\u{202e}\\u{2066}\\u{2028}ok"),
            "{transcript}"
        );
        for line in transcript.lines() {
            assert!(
                !line.chars().any(|c| {
                    c.is_control()
                        || matches!(
                            c,
                            '\u{061c}'
                                | '\u{200b}'..='\u{200f}'
                                | '\u{2028}'..='\u{202e}'
                                | '\u{2060}'..='\u{2069}'
                                | '\u{feff}'
                        )
                }),
                "printed line must not contain raw control/bidi/line-sep chars: {line:?}"
            );
        }

        // Daemon error replies with ANSI/control/bidi/line-sep chars are escaped too.
        let mut input = std::io::Cursor::new(b"y\n");
        let err = run_setup_session(&mut input, &mut Vec::new(), |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            Request::AddSplitAuthorization { .. } => Ok(irlume_common::Response::Error(
                "bad \x1b[31m\r\n\u{202e}\u{2066}\u{2028}err".into(),
            )),
            other => panic!("unexpected request: {other:?}"),
        })
        .expect_err("daemon error must fail");
        assert!(
            err.contains("bad \\u{1b}[31m\\r\\n\\u{202e}\\u{2066}\\u{2028}err"),
            "{err}"
        );
        assert!(!err.contains('\x1b') && !err.contains('\u{202e}') && !err.contains('\u{2028}'));

        // Candidates violating split_schema single-line or port-count bounds
        // are filtered out before prompting.
        for bad_identity in [
            "5986:2113:\x1b[31m",
            "5986:2113:a\nb",
            "5986:2113:a\rb",
            "5986:2113:a\u{2028}b",
            "5986:2113:a\u{2029}b",
            " 5986:2113:padded",
        ] {
            let bad_view = base_inventory(vec![
                root_candidate(
                    TEST_RGB_INSTANCE,
                    1,
                    SplitCandidateRole::Rgb,
                    bad_identity,
                    "/dev/video0",
                    vec![8],
                ),
                root_candidate(
                    TEST_IR_INSTANCE_1,
                    2,
                    SplitCandidateRole::Ir,
                    "0bda:5538:ir",
                    "/dev/video2",
                    vec![5],
                ),
            ]);
            assert!(
                collect_setup_candidates(&bad_view)
                    .unwrap()
                    .pending
                    .is_empty(),
                "non-single-line identity {bad_identity:?} must be skipped"
            );
        }
        let too_many_ports = base_inventory(vec![
            root_candidate(
                TEST_RGB_INSTANCE,
                1,
                SplitCandidateRole::Rgb,
                "5986:2113:rgb",
                "/dev/video0",
                vec![1, 2, 3, 4, 5, 6, 7],
            ),
            root_candidate(
                TEST_IR_INSTANCE_1,
                2,
                SplitCandidateRole::Ir,
                "0bda:5538:ir",
                "/dev/video2",
                vec![5],
            ),
        ]);
        assert!(
            collect_setup_candidates(&too_many_ports)
                .unwrap()
                .pending
                .is_empty(),
            "port chains exceeding MAX_PORT_ELEMENTS must be skipped"
        );
    }

    #[test]
    fn setup_candidates_are_sorted_deterministically_regardless_of_input_order() {
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            "5986:2113:rgb",
            "/dev/video0",
            vec![8],
        );
        let ir1 = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "5986:1141:ir1",
            "/dev/video2",
            vec![5],
        );
        let ir2 = root_candidate(
            TEST_IR_INSTANCE_2,
            3,
            SplitCandidateRole::Ir,
            "0bda:5538:ir2",
            "/dev/video4",
            vec![6],
        );
        let forward = base_inventory(vec![rgb.clone(), ir1.clone(), ir2.clone()]);
        let reversed = base_inventory(vec![ir2, ir1, rgb]);

        let forward_list = collect_setup_candidates(&forward).unwrap();
        let reversed_list = collect_setup_candidates(&reversed).unwrap();
        assert_eq!(forward_list, reversed_list);
        assert_eq!(forward_list.pending[0].ir.path, "/dev/video2");
        assert_eq!(forward_list.pending[1].ir.path, "/dev/video4");

        let mut out_fwd = Vec::new();
        let mut out_rev = Vec::new();
        let _ = run_setup_session(&mut std::io::Cursor::new(b"q\n"), &mut out_fwd, |_| {
            Ok(irlume_common::Response::SplitInventory(forward.clone()))
        });
        let _ = run_setup_session(&mut std::io::Cursor::new(b"q\n"), &mut out_rev, |_| {
            Ok(irlume_common::Response::SplitInventory(reversed.clone()))
        });
        assert_eq!(out_fwd, out_rev);
    }

    #[test]
    fn setup_candidates_reject_zero_revision_zero_generation_and_share_safe_selection() {
        let rgb = root_candidate(
            TEST_RGB_INSTANCE,
            1,
            SplitCandidateRole::Rgb,
            "5986:2113:rgb",
            "/dev/video0",
            vec![8],
        );
        let ir = root_candidate(
            TEST_IR_INSTANCE_1,
            2,
            SplitCandidateRole::Ir,
            "0bda:5538:ir",
            "/dev/video2",
            vec![5],
        );

        let mut zero_rev = base_inventory(vec![rgb.clone(), ir.clone()]);
        zero_rev.revision = 0;
        assert!(collect_setup_candidates(&zero_rev)
            .expect_err("revision 0 must refuse")
            .contains("revision is zero"));

        let mut share_safe_sel = base_inventory(vec![rgb.clone(), ir.clone()]);
        share_safe_sel.selected = Some(SplitSelectionView::ShareSafe { resolves: true });
        assert!(collect_setup_candidates(&share_safe_sel)
            .expect_err("share-safe selection must refuse")
            .contains("share-safe selection"));

        let zero_rgb_gen = base_inventory(vec![
            root_candidate(
                TEST_RGB_INSTANCE,
                0,
                SplitCandidateRole::Rgb,
                "5986:2113:rgb",
                "/dev/video0",
                vec![8],
            ),
            ir.clone(),
        ]);
        assert!(collect_setup_candidates(&zero_rgb_gen)
            .unwrap()
            .pending
            .is_empty());

        let zero_ir_gen = base_inventory(vec![
            rgb,
            root_candidate(
                TEST_IR_INSTANCE_1,
                0,
                SplitCandidateRole::Ir,
                "0bda:5538:ir",
                "/dev/video2",
                vec![5],
            ),
        ]);
        assert!(collect_setup_candidates(&zero_ir_gen)
            .unwrap()
            .pending
            .is_empty());
    }

    #[test]
    fn setup_session_multi_pair_boundary_inputs_never_submit_mutation() {
        let view = base_inventory(vec![
            root_candidate(
                TEST_RGB_INSTANCE,
                1,
                SplitCandidateRole::Rgb,
                "5986:2113:rgb",
                "/dev/video0",
                vec![8],
            ),
            root_candidate(
                TEST_IR_INSTANCE_1,
                2,
                SplitCandidateRole::Ir,
                "5986:1141:ir1",
                "/dev/video2",
                vec![5],
            ),
            root_candidate(
                TEST_IR_INSTANCE_2,
                3,
                SplitCandidateRole::Ir,
                "0bda:5538:ir2",
                "/dev/video4",
                vec![6],
            ),
        ]);

        for (raw, expected_err) in [
            (b"0\n".as_slice(), "out of range"),
            (b"-1\n".as_slice(), "invalid pair selection"),
            (b"abc\n".as_slice(), "invalid pair selection"),
            (
                b"99999999999999999999999999999999\n".as_slice(),
                "invalid pair selection",
            ),
        ] {
            let mut input = std::io::Cursor::new(raw);
            let mut output = Vec::new();
            let err = run_setup_session(&mut input, &mut output, |req| match req {
                Request::ListSplitAuthorizations => {
                    Ok(irlume_common::Response::SplitInventory(view.clone()))
                }
                other => panic!("boundary input must never send {other:?}"),
            })
            .expect_err("invalid index must fail");
            assert!(err.contains(expected_err), "{raw:?} -> {err}");
        }

        // EOF at the selection prompt cancels cleanly without mutation.
        let mut input = std::io::Cursor::new(b"");
        let mut output = Vec::new();
        let outcome = run_setup_session(&mut input, &mut output, |req| match req {
            Request::ListSplitAuthorizations => {
                Ok(irlume_common::Response::SplitInventory(view.clone()))
            }
            other => panic!("EOF cancel must never send {other:?}"),
        });
        assert_eq!(outcome, Ok(SetupOutcome::Cancelled));
    }
}
