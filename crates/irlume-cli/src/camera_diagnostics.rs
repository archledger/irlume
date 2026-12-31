// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume camera diagnostics`: strict argument parser, wire request builder,
//! and share-safe human summary for delivered-rate and format diagnostics.

use std::fmt::Write as _;
use std::process::ExitCode;

use irlume_common::{
    CameraCaptureStats, CameraDiagnosticsOptions, CameraDiagnosticsReport, CameraIlluminationNode,
    CameraIlluminationState, CameraRoleDiagnostic, CameraStreamRateEvidence, DiagnosticRgbFormat,
    Request, Response,
};

const USAGE: &str = "usage: irlume camera diagnostics [--concurrent] [--rgb-format <auto|yuyv|nv12|mjpg>] [--compare-formats] [--json]";

fn parse_rgb_format_value(raw: &str) -> Result<Option<DiagnosticRgbFormat>, &'static str> {
    if raw.eq_ignore_ascii_case("auto") {
        Ok(None)
    } else if let Some(fmt) = DiagnosticRgbFormat::parse_cli(raw) {
        Ok(Some(fmt))
    } else {
        Err("invalid --rgb-format value; expected auto, yuyv, nv12, or mjpg")
    }
}

fn is_contract_flag(token: &str) -> bool {
    token == "--contract"
}

pub(crate) fn parse_args(
    args: &[String],
    json_mode: bool,
) -> Result<CameraDiagnosticsOptions, &'static str> {
    if args.first().map(String::as_str) != Some("camera") {
        return Err(USAGE);
    }

    let mut seen_json = false;
    let mut seen_contract = false;
    let mut seen_concurrent = false;
    let mut seen_compare = false;
    let mut seen_rgb_format = false;
    let mut rgb_format: Option<DiagnosticRgbFormat> = None;

    let mut index = 1;
    if json_mode
        && args
            .get(index)
            .map(String::as_str)
            .is_some_and(is_contract_flag)
    {
        let Some(raw_version) = args.get(index + 1) else {
            return Err(USAGE);
        };
        if raw_version.parse::<u32>().is_err() {
            return Err(USAGE);
        }
        seen_contract = true;
        index += 2;
    }

    if args.get(index).map(String::as_str) != Some("diagnostics") {
        return Err(USAGE);
    }
    index += 1;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--json" {
            if !json_mode || seen_json {
                return Err(USAGE);
            }
            seen_json = true;
            index += 1;
        } else if is_contract_flag(token) {
            if !json_mode || seen_contract {
                return Err(USAGE);
            }
            let Some(raw_version) = args.get(index + 1) else {
                return Err(USAGE);
            };
            if raw_version.parse::<u32>().is_err() {
                return Err(USAGE);
            }
            seen_contract = true;
            index += 2;
        } else if token == "--concurrent" {
            if seen_concurrent {
                return Err(USAGE);
            }
            seen_concurrent = true;
            index += 1;
        } else if token == "--compare-formats" {
            if seen_compare {
                return Err(USAGE);
            }
            seen_compare = true;
            index += 1;
        } else if token == "--rgb-format" {
            if seen_rgb_format {
                return Err(USAGE);
            }
            let Some(raw) = args.get(index + 1) else {
                return Err(USAGE);
            };
            rgb_format = parse_rgb_format_value(raw)?;
            seen_rgb_format = true;
            index += 2;
        } else if let Some(raw) = token.strip_prefix("--rgb-format=") {
            if seen_rgb_format {
                return Err(USAGE);
            }
            rgb_format = parse_rgb_format_value(raw)?;
            seen_rgb_format = true;
            index += 1;
        } else {
            return Err(USAGE);
        }
    }

    if json_mode && !seen_json {
        return Err(USAGE);
    }
    if seen_compare && seen_rgb_format {
        return Err("cannot combine --compare-formats and --rgb-format");
    }

    Ok(CameraDiagnosticsOptions {
        concurrent: seen_concurrent,
        rgb_format,
        compare_formats: seen_compare,
        structured_errors: json_mode,
    })
}

pub(crate) fn build_request(options: &CameraDiagnosticsOptions) -> Request {
    if !options.concurrent
        && options.rgb_format.is_none()
        && !options.compare_formats
        && !options.structured_errors
    {
        Request::CameraDiagnostics
    } else {
        Request::CameraDiagnosticsWithOptions(options.clone())
    }
}

/// Send a camera diagnostics request built from `options`.
///
/// When `options.structured_errors` is requested without extra capture flags,
/// falls back once to legacy `Request::CameraDiagnostics` if an older daemon
/// answers `Response::Error("bad request")`, sharing one monotonic deadline
/// across both attempts.
pub(crate) fn send_request_io(
    options: &CameraDiagnosticsOptions,
) -> Result<Response, crate::DaemonRequestFailure> {
    let req = build_request(options);
    let has_extra_flags =
        options.concurrent || options.rgb_format.is_some() || options.compare_formats;
    if has_extra_flags || !options.structured_errors {
        return crate::daemon_request_io(&req);
    }
    let budget = std::time::Duration::from_secs(crate::request_timeout_secs(&req));
    let deadline = std::time::Instant::now()
        .checked_add(budget)
        .ok_or_else(|| {
            crate::DaemonRequestFailure::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid reply budget",
            ))
        })?;
    let reply = irlume_common::client::request_before_deadline(&req, deadline)
        .map_err(crate::DaemonRequestFailure::Io)?;
    if matches!(&reply, Response::Error(msg) if msg == "bad request") {
        return irlume_common::client::request_before_deadline(
            &Request::CameraDiagnostics,
            deadline,
        )
        .map_err(crate::DaemonRequestFailure::Io);
    }
    Ok(reply)
}

fn format_fps(num: u64, den: u64) -> String {
    if den == 0 {
        "n/a".into()
    } else {
        format!("{:.2} fps", num as f64 / den as f64)
    }
}

fn format_timing_parts(ev: &CameraStreamRateEvidence) -> Option<String> {
    let mut parts = Vec::with_capacity(2);
    if let Some(startup_ms) = ev.startup_ms {
        parts.push(format!("startup {startup_ms} ms"));
    }
    match (ev.ae_warmup_frames, ev.ae_warmup_ms) {
        (Some(frames), Some(ms)) => parts.push(format!("warmup {frames}f / {ms} ms")),
        (Some(frames), None) => parts.push(format!("warmup {frames}f")),
        (None, Some(ms)) => parts.push(format!("warmup {ms} ms")),
        (None, None) => {}
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn format_role_line(label: &str, role: &CameraRoleDiagnostic) -> String {
    let prefix = if label == "IR" { "IR:  " } else { "RGB: " };
    let Some(ev) = &role.evidence else {
        return format!("{prefix}{}", role.state);
    };
    let mut line = format!("{prefix}{}", role.state);
    if let (Some(fourcc), Some(w), Some(h)) = (&ev.fourcc, ev.width, ev.height) {
        let _ = write!(line, " | {fourcc} {w}x{h}");
    } else if let Some(fourcc) = &ev.fourcc {
        let _ = write!(line, " | {fourcc}");
    }
    let delivered = format_fps(ev.delivered_num, ev.delivered_den);
    let floor = format_fps(u64::from(ev.floor_num), u64::from(ev.floor_den));
    let span_s = ev.window_span_us as f64 / 1_000_000.0;
    let _ = write!(
        line,
        " | {delivered} delivered (floor {floor}, tol {}%, {} deltas / {span_s:.3} s, drops {}",
        ev.tolerance_percent, ev.window_count, ev.cumulative_drops
    );
    if let Some(parked) = ev.parked_startup_buffers {
        let _ = write!(line, ", parked {parked}");
    }
    line.push(')');
    if let Some(timing) = format_timing_parts(ev) {
        let _ = write!(line, " | {timing}");
    }
    line
}

fn format_skew_line(
    skew_us: Option<i64>,
    rgb: &CameraRoleDiagnostic,
    ir: &CameraRoleDiagnostic,
) -> String {
    match skew_us {
        Some(us) => {
            let ms = us as f64 / 1_000.0;
            let domain = match (&rgb.evidence, &ir.evidence) {
                (Some(r), Some(_)) => format!(" ({} / {})", r.clock, r.source),
                _ => String::new(),
            };
            format!("Skew (IR - RGB): {ms:+.1} ms{domain}")
        }
        None => "Skew: unavailable (different clocks or missing role)".into(),
    }
}

fn format_illumination_line(illum: &CameraIlluminationState) -> String {
    let node = match illum.node {
        CameraIlluminationNode::Present => "present",
        CameraIlluminationNode::Absent => "absent",
    };
    match (
        illum.frames_classified,
        illum.frames_lit,
        illum.ambient_observed,
    ) {
        (Some(classified), Some(lit), Some(ambient)) => {
            let ambient_text = if ambient {
                "ambient observed"
            } else {
                "ambient not observed"
            };
            format!(
                "Illumination: metadata node {node} | {classified} classified, {lit} lit, {ambient_text}"
            )
        }
        _ => format!("Illumination: metadata node {node} | illumination statistics unavailable"),
    }
}

fn format_capture_stats_line(stats: &CameraCaptureStats) -> Option<String> {
    let mut parts = Vec::with_capacity(3);
    if let Some(exposure_100ns) = stats.exposure_time_100ns {
        let ms = exposure_100ns as f64 / 10_000.0;
        parts.push(format!("Exposure: {ms:.1} ms"));
    }
    if let Some(iso) = stats.iso_speed {
        parts.push(format!("ISO {iso}"));
    }
    if let (Some(num), Some(den)) = (stats.sensor_framerate_num, stats.sensor_framerate_den) {
        if den > 0 {
            let fps = f64::from(num) / f64::from(den);
            parts.push(format!("Sensor: {fps:.1} fps"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

fn format_summary_role(role: &CameraRoleDiagnostic) -> String {
    match &role.evidence {
        Some(ev) => {
            let fps = format_fps(ev.delivered_num, ev.delivered_den);
            match format_timing_parts(ev) {
                Some(timing) => format!("{} ({fps}, {timing})", role.state),
                None => format!("{} ({fps})", role.state),
            }
        }
        None => role.state.clone(),
    }
}

fn write_pass_lines(
    out: &mut String,
    indent: &str,
    rgb: &CameraRoleDiagnostic,
    ir: &CameraRoleDiagnostic,
    skew_us: Option<i64>,
    illumination: Option<&CameraIlluminationState>,
) {
    let _ = writeln!(out, "{indent}{}", format_role_line("RGB", rgb));
    if let Some(controls) = rgb.rgb_controls.as_deref().filter(|c| !c.is_empty()) {
        let _ = writeln!(
            out,
            "{indent}RGB controls (pre-tune): {}",
            irlume_common::format_rgb_control_diagnostics(controls)
        );
    }
    let _ = writeln!(out, "{indent}{}", format_role_line("IR", ir));
    let _ = writeln!(out, "{indent}{}", format_skew_line(skew_us, rgb, ir));
    if let Some(illum) = illumination {
        let _ = writeln!(out, "{indent}{}", format_illumination_line(illum));
        if let Some(stats_line) = illum
            .capture_stats
            .as_ref()
            .and_then(format_capture_stats_line)
        {
            let _ = writeln!(out, "{indent}{stats_line}");
        }
        if illum.metadata_inverted == Some(true) {
            let _ = writeln!(
                out,
                "{indent}[!] Illumination metadata inverted (dark frames brighter than lit frames; firmware flags ignored)"
            );
        }
    }
}

pub(crate) fn render_human(report: &CameraDiagnosticsReport) -> String {
    let mut out = String::new();
    if report.comparisons.is_empty() {
        let _ = writeln!(
            out,
            "Camera diagnostics (strategy: {})",
            report.capture_strategy
        );
        write_pass_lines(
            &mut out,
            "  ",
            &report.rgb,
            &report.ir,
            report.skew_us,
            report.illumination.as_ref(),
        );
        return out;
    }

    let _ = writeln!(
        out,
        "Camera diagnostics (strategy: {}, {} formats)",
        report.capture_strategy,
        report.comparisons.len()
    );
    for (idx, pass) in report.comparisons.iter().enumerate() {
        let _ = writeln!(out, "[{}] RGB format: {}", idx + 1, pass.rgb_format);
        write_pass_lines(
            &mut out,
            "  ",
            &pass.rgb,
            &pass.ir,
            pass.skew_us,
            pass.illumination.as_ref(),
        );
    }
    let _ = writeln!(out, "Summary:");
    for pass in &report.comparisons {
        let _ = writeln!(
            out,
            "  {}: RGB {} | IR {}",
            pass.rgb_format,
            format_summary_role(&pass.rgb),
            format_summary_role(&pass.ir)
        );
    }
    out
}

pub(crate) fn run_human(args: &[String]) -> ExitCode {
    let options = match parse_args(args, false) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let req = build_request(&options);
    match crate::daemon_request(&req) {
        Ok(Response::CameraDiagnostics(report)) => {
            print!("{}", render_human(&report));
            ExitCode::SUCCESS
        }
        Ok(Response::Error(message)) => {
            eprintln!("irlume camera diagnostics: {message}");
            ExitCode::FAILURE
        }
        Ok(Response::OperationError { code, .. }) => {
            eprintln!("irlume camera diagnostics: daemon returned error ({code:?})");
            ExitCode::FAILURE
        }
        Ok(_) => {
            eprintln!("irlume camera diagnostics: unexpected daemon reply");
            ExitCode::FAILURE
        }
        Err(message) => {
            eprintln!("irlume camera diagnostics: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::{
        CameraFormatDiagnostic, CameraIlluminationNode, CameraIlluminationState,
        CameraRoleDiagnostic, CameraStreamRateEvidence, DiagnosticRgbFormat,
    };

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn sample_evidence(
        role: &str,
        fourcc: Option<&str>,
        size: Option<(u32, u32)>,
        delivered: (u64, u64),
        meets_floor: bool,
        parked: Option<u32>,
    ) -> CameraStreamRateEvidence {
        CameraStreamRateEvidence {
            role: role.into(),
            requested_num: 1,
            requested_den: 30,
            accepted_num: 1,
            accepted_den: 30,
            floor_num: 15,
            floor_den: 1,
            tolerance_percent: 98,
            window_count: 30,
            window_span_us: 1_001_000,
            delivered_num: delivered.0,
            delivered_den: delivered.1,
            meets_floor,
            sequence_gap: 0,
            cumulative_drops: 0,
            clock: "monotonic".into(),
            source: "end_of_frame".into(),
            latest_timestamp_us: if role == "rgb" { 1_000_000 } else { 1_014_200 },
            stream_epoch: 1,
            fourcc: fourcc.map(str::to_owned),
            width: size.map(|(w, _)| w),
            height: size.map(|(_, h)| h),
            parked_startup_buffers: parked,
            startup_ms: None,
            ae_warmup_frames: None,
            ae_warmup_ms: None,
        }
    }

    #[test]
    fn parse_args_matrix_accepts_valid_and_rejects_duplicates_injection_and_conflicts() {
        // Valid human invocations
        assert_eq!(
            parse_args(&argv(&["camera", "diagnostics"]), false).unwrap(),
            CameraDiagnosticsOptions::default()
        );
        assert_eq!(
            parse_args(&argv(&["camera", "diagnostics", "--concurrent"]), false).unwrap(),
            CameraDiagnosticsOptions {
                concurrent: true,
                ..Default::default()
            }
        );
        assert_eq!(
            parse_args(
                &argv(&["camera", "diagnostics", "--rgb-format", "mjpg"]),
                false
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                rgb_format: Some(DiagnosticRgbFormat::Mjpg),
                ..Default::default()
            }
        );
        assert_eq!(
            parse_args(
                &argv(&["camera", "diagnostics", "--rgb-format=MJPG"]),
                false
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                rgb_format: Some(DiagnosticRgbFormat::Mjpg),
                ..Default::default()
            }
        );
        assert_eq!(
            parse_args(
                &argv(&["camera", "diagnostics", "--rgb-format", "auto"]),
                false
            )
            .unwrap(),
            CameraDiagnosticsOptions::default()
        );
        assert_eq!(
            parse_args(
                &argv(&["camera", "diagnostics", "--concurrent", "--compare-formats"]),
                false
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                concurrent: true,
                compare_formats: true,
                ..Default::default()
            }
        );

        // Valid JSON invocations
        assert_eq!(
            parse_args(&argv(&["camera", "diagnostics", "--json"]), true).unwrap(),
            CameraDiagnosticsOptions {
                structured_errors: true,
                ..Default::default()
            }
        );
        assert_eq!(
            parse_args(
                &argv(&[
                    "camera",
                    "diagnostics",
                    "--json",
                    "--contract",
                    "1",
                    "--concurrent",
                    "--rgb-format",
                    "yuyv",
                ]),
                true
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                concurrent: true,
                rgb_format: Some(DiagnosticRgbFormat::Yuyv),
                compare_formats: false,
                structured_errors: true,
            }
        );

        // Reject duplicates, value-injection, mutual exclusion, unknown flags, positional args.
        for (json_mode, bad) in [
            (true, vec!["camera", "diagnostics", "--json", "--json"]),
            (
                true,
                vec![
                    "camera",
                    "diagnostics",
                    "--json",
                    "--contract",
                    "1",
                    "--contract",
                    "1",
                ],
            ),
            (
                true,
                vec!["camera", "diagnostics", "--rgb-format", "--json"],
            ),
            (
                true,
                vec![
                    "camera",
                    "diagnostics",
                    "--json",
                    "--rgb-format",
                    "--contract",
                    "1",
                ],
            ),
            (
                true,
                vec!["camera", "diagnostics", "--json", "--contract=1"],
            ),
            (false, vec!["camera", "diagnostics", "--rgb-format"]),
            (false, vec!["camera", "diagnostics", "--rgb-format="]),
            (
                false,
                vec!["camera", "diagnostics", "--rgb-format", "bogus"],
            ),
            (false, vec!["camera", "diagnostics", "--rgb-format=rgb3"]),
            (
                false,
                vec!["camera", "diagnostics", "--concurrent", "--concurrent"],
            ),
            (
                false,
                vec![
                    "camera",
                    "diagnostics",
                    "--compare-formats",
                    "--compare-formats",
                ],
            ),
            (
                false,
                vec![
                    "camera",
                    "diagnostics",
                    "--rgb-format",
                    "mjpg",
                    "--rgb-format",
                    "yuyv",
                ],
            ),
            (
                false,
                vec![
                    "camera",
                    "diagnostics",
                    "--compare-formats",
                    "--rgb-format",
                    "mjpg",
                ],
            ),
            (
                false,
                vec![
                    "camera",
                    "diagnostics",
                    "--compare-formats",
                    "--rgb-format",
                    "auto",
                ],
            ),
            (
                true,
                vec!["camera", "diagnostics", "--json", "--events=jsonl"],
            ),
            (false, vec!["camera", "diagnostics", "--unknown"]),
            (false, vec!["camera", "diagnostics", "extra"]),
            (false, vec!["camera", "diagnostics", "--json"]),
            (false, vec!["camera", "diagnostics", "--contract", "1"]),
            (true, vec!["camera", "diagnostics"]),
        ] {
            assert!(
                parse_args(&argv(&bad), json_mode).is_err(),
                "expected Err for json_mode={json_mode} args={bad:?}"
            );
        }
    }

    #[test]
    fn build_request_uses_legacy_variant_for_defaults_and_options_variant_for_flags() {
        assert!(matches!(
            build_request(&CameraDiagnosticsOptions::default()),
            Request::CameraDiagnostics
        ));
        assert!(matches!(
            build_request(&CameraDiagnosticsOptions {
                structured_errors: true,
                ..Default::default()
            }),
            Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
                concurrent: false,
                rgb_format: None,
                compare_formats: false,
                structured_errors: true,
            })
        ));
        assert!(matches!(
            build_request(&CameraDiagnosticsOptions {
                concurrent: true,
                structured_errors: true,
                ..Default::default()
            }),
            Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
                concurrent: true,
                rgb_format: None,
                compare_formats: false,
                structured_errors: true,
            })
        ));
        assert!(matches!(
            build_request(&CameraDiagnosticsOptions {
                rgb_format: Some(DiagnosticRgbFormat::Yuyv),
                ..Default::default()
            }),
            Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
                concurrent: false,
                rgb_format: Some(DiagnosticRgbFormat::Yuyv),
                compare_formats: false,
                structured_errors: false,
            })
        ));
        assert!(matches!(
            build_request(&CameraDiagnosticsOptions {
                compare_formats: true,
                ..Default::default()
            }),
            Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
                concurrent: false,
                rgb_format: None,
                compare_formats: true,
                structured_errors: false,
            })
        ));
    }

    #[test]
    fn render_human_covers_single_concurrent_fail_missing_parked_older_daemon_and_compare_summary()
    {
        let rgb_ev = sample_evidence(
            "rgb",
            Some("YUYV"),
            Some((640, 480)),
            (30_000, 1001),
            true,
            None,
        );
        let ir_ev = sample_evidence("ir", Some("GREY"), Some((640, 360)), (15, 1), true, Some(1));
        let concurrent = CameraDiagnosticsReport {
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(rgb_ev.clone()),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev.clone()),
                rgb_controls: None,
            },
            skew_us: Some(14_200),
            capture_strategy: "concurrent".into(),
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: Some(10),
                frames_lit: Some(5),
                ambient_observed: Some(true),
                capture_stats: None,
                metadata_inverted: None,
            }),
            comparisons: Vec::new(),
        };
        let rendered = render_human(&concurrent);
        assert!(
            rendered.contains("Camera diagnostics (strategy: concurrent)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("RGB: measured | YUYV 640x480 | 29.97 fps delivered"),
            "{rendered}"
        );
        assert!(
            rendered.contains("IR:  measured | GREY 640x360 | 15.00 fps delivered"),
            "{rendered}"
        );
        assert!(rendered.contains(", parked 1)"), "{rendered}");
        assert!(
            rendered.contains("Skew (IR - RGB): +14.2 ms (monotonic / end_of_frame)"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "Illumination: metadata node present | 10 classified, 5 lit, ambient observed"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("/dev/video"));
        assert!(!rendered.contains('\u{2014}'));

        // Older daemon omitting fourcc/width/height + missing IR + no skew.
        let older_ev = sample_evidence("rgb", None, None, (15, 2), false, None);
        let older = CameraDiagnosticsReport {
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "fail".into(),
                evidence: Some(older_ev),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: false,
                state: "missing".into(),
                evidence: None,
                rgb_controls: None,
            },
            skew_us: None,
            capture_strategy: "burst".into(),
            illumination: None,
            comparisons: Vec::new(),
        };
        let older_text = render_human(&older);
        assert!(
            older_text.contains("RGB: fail | 7.50 fps delivered"),
            "{older_text}"
        );
        assert!(older_text.contains("IR:  missing"), "{older_text}");
        assert!(
            older_text.contains("Skew: unavailable (different clocks or missing role)"),
            "{older_text}"
        );
        assert!(!older_text.contains("Illumination:"));
        assert!(!older_text.contains("parked"));

        // Multi-format comparison summary.
        let pass_yuyv = CameraFormatDiagnostic {
            rgb_format: "YUYV".into(),
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "fail".into(),
                evidence: Some(sample_evidence(
                    "rgb",
                    Some("YUYV"),
                    Some((640, 480)),
                    (7455, 1000),
                    false,
                    None,
                )),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev.clone()),
                rgb_controls: None,
            },
            skew_us: Some(14_200),
            capture_strategy: "concurrent".into(),
            illumination: concurrent.illumination,
        };
        let pass_mjpg = CameraFormatDiagnostic {
            rgb_format: "MJPG".into(),
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(sample_evidence(
                    "rgb",
                    Some("MJPG"),
                    Some((640, 480)),
                    (30, 1),
                    true,
                    None,
                )),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev),
                rgb_controls: None,
            },
            skew_us: Some(9_500),
            capture_strategy: "concurrent".into(),
            illumination: concurrent.illumination,
        };
        let compare = CameraDiagnosticsReport {
            rgb: pass_yuyv.rgb.clone(),
            ir: pass_yuyv.ir.clone(),
            skew_us: pass_yuyv.skew_us,
            capture_strategy: "concurrent".into(),
            illumination: pass_yuyv.illumination,
            comparisons: vec![pass_yuyv, pass_mjpg],
        };
        let cmp_text = render_human(&compare);
        assert!(cmp_text.contains("[1] RGB format: YUYV"), "{cmp_text}");
        assert!(cmp_text.contains("[2] RGB format: MJPG"), "{cmp_text}");
        assert!(cmp_text.contains("Summary:"), "{cmp_text}");
        assert!(cmp_text.contains("YUYV: RGB fail (7.46 fps)"), "{cmp_text}");
        assert!(
            cmp_text.contains("MJPG: RGB measured (30.00 fps)"),
            "{cmp_text}"
        );
        assert!(!cmp_text.contains('\u{2014}'));

        // IR failed delivered-rate gate retains fail evidence with None illumination stats:
        // must not claim capture did not run.
        let ir_rate_fail = CameraDiagnosticsReport {
            rgb: concurrent.rgb.clone(),
            ir: CameraRoleDiagnostic {
                known: true,
                state: "fail".into(),
                evidence: Some(sample_evidence(
                    "ir",
                    Some("GREY"),
                    Some((640, 360)),
                    (10, 1),
                    false,
                    None,
                )),
                rgb_controls: None,
            },
            skew_us: Some(5_000),
            capture_strategy: "burst".into(),
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: None,
                frames_lit: None,
                ambient_observed: None,
                capture_stats: None,
                metadata_inverted: None,
            }),
            comparisons: Vec::new(),
        };
        let ir_fail_text = render_human(&ir_rate_fail);
        assert!(
            ir_fail_text.contains(
                "Illumination: metadata node present | illumination statistics unavailable"
            ),
            "{ir_fail_text}"
        );
        assert!(
            !ir_fail_text.contains("capture did not run"),
            "missing stats after IR capture must not claim capture did not run: {ir_fail_text}"
        );
    }

    #[test]
    fn render_human_includes_capture_stats_and_inversion_warning_only_when_present() {
        let rgb_ev = sample_evidence("rgb", Some("YUYV"), Some((640, 480)), (30, 1), true, None);
        let ir_ev = sample_evidence("ir", Some("GREY"), Some((640, 360)), (30, 1), true, None);
        let with_stats = CameraDiagnosticsReport {
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(rgb_ev.clone()),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev.clone()),
                rgb_controls: None,
            },
            skew_us: Some(10_000),
            capture_strategy: "burst".into(),
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: Some(10),
                frames_lit: Some(5),
                ambient_observed: Some(false),
                capture_stats: Some(irlume_common::CameraCaptureStats {
                    exposure_time_100ns: Some(40_000),
                    iso_speed: Some(400),
                    sensor_framerate_num: Some(30),
                    sensor_framerate_den: Some(1),
                }),
                metadata_inverted: Some(true),
            }),
            comparisons: Vec::new(),
        };
        let rendered = render_human(&with_stats);
        assert!(
            rendered.contains("Exposure: 4.0 ms | ISO 400 | Sensor: 30.0 fps"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[!] Illumination metadata inverted"),
            "{rendered}"
        );
        assert!(!rendered.contains("/dev/video"));
        assert!(!rendered.contains('\u{2014}'));

        let without_stats = CameraDiagnosticsReport {
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: Some(10),
                frames_lit: Some(5),
                ambient_observed: Some(true),
                capture_stats: None,
                metadata_inverted: None,
            }),
            ..with_stats
        };
        let plain = render_human(&without_stats);
        assert!(!plain.contains("Exposure:"), "{plain}");
        assert!(!plain.contains("ISO "), "{plain}");
        assert!(!plain.contains("Sensor:"), "{plain}");
        assert!(
            !plain.contains("[!] Illumination metadata inverted"),
            "{plain}"
        );
    }

    #[test]
    fn render_human_surfaces_startup_and_warmup_timing_in_role_and_compare_summary_lines() {
        let mut yuyv_ev = sample_evidence(
            "rgb",
            Some("YUYV"),
            Some((640, 480)),
            (7455, 1000),
            false,
            None,
        );
        yuyv_ev.startup_ms = Some(185);
        yuyv_ev.ae_warmup_frames = Some(6);
        yuyv_ev.ae_warmup_ms = Some(802);

        let mut mjpg_ev =
            sample_evidence("rgb", Some("MJPG"), Some((640, 480)), (30, 1), true, None);
        mjpg_ev.startup_ms = Some(132);
        mjpg_ev.ae_warmup_frames = Some(6);
        mjpg_ev.ae_warmup_ms = Some(201);

        let mut ir_ev =
            sample_evidence("ir", Some("GREY"), Some((640, 360)), (15, 1), true, Some(1));
        ir_ev.startup_ms = Some(118);
        ir_ev.ae_warmup_frames = Some(4);
        ir_ev.ae_warmup_ms = Some(267);

        let pass_yuyv = CameraFormatDiagnostic {
            rgb_format: "YUYV".into(),
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "fail".into(),
                evidence: Some(yuyv_ev),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev.clone()),
                rgb_controls: None,
            },
            skew_us: Some(14_200),
            capture_strategy: "concurrent".into(),
            illumination: None,
        };
        let pass_mjpg = CameraFormatDiagnostic {
            rgb_format: "MJPG".into(),
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(mjpg_ev),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev),
                rgb_controls: None,
            },
            skew_us: Some(9_500),
            capture_strategy: "concurrent".into(),
            illumination: None,
        };
        let report = CameraDiagnosticsReport {
            rgb: pass_yuyv.rgb.clone(),
            ir: pass_yuyv.ir.clone(),
            skew_us: pass_yuyv.skew_us,
            capture_strategy: "concurrent".into(),
            illumination: None,
            comparisons: vec![pass_yuyv, pass_mjpg],
        };
        let rendered = render_human(&report);
        assert!(
            rendered.contains(") | startup 185 ms, warmup 6f / 802 ms"),
            "{rendered}"
        );
        assert!(
            rendered.contains(") | startup 132 ms, warmup 6f / 201 ms"),
            "{rendered}"
        );
        assert!(
            rendered.contains(", parked 1) | startup 118 ms, warmup 4f / 267 ms"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "YUYV: RGB fail (7.46 fps, startup 185 ms, warmup 6f / 802 ms) | IR measured (15.00 fps, startup 118 ms, warmup 4f / 267 ms)"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "MJPG: RGB measured (30.00 fps, startup 132 ms, warmup 6f / 201 ms) | IR measured (15.00 fps, startup 118 ms, warmup 4f / 267 ms)"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("/dev/video"));
        assert!(!rendered.contains('\u{2014}'));

        // Older daemon omitting startup/warmup leaves lines clean without timing clauses.
        let legacy = CameraDiagnosticsReport {
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(sample_evidence(
                    "rgb",
                    Some("YUYV"),
                    Some((640, 480)),
                    (30, 1),
                    true,
                    None,
                )),
                rgb_controls: None,
            },
            ir: CameraRoleDiagnostic {
                known: false,
                state: "missing".into(),
                evidence: None,
                rgb_controls: None,
            },
            skew_us: None,
            capture_strategy: "burst".into(),
            illumination: None,
            comparisons: Vec::new(),
        };
        let legacy_rendered = render_human(&legacy);
        assert!(!legacy_rendered.contains("startup"), "{legacy_rendered}");
        assert!(!legacy_rendered.contains("warmup"), "{legacy_rendered}");
    }

    #[test]
    fn render_human_includes_rgb_controls_only_when_present_and_non_empty() {
        use irlume_common::RgbControlDiagnostic;

        let rgb_ev = sample_evidence("rgb", Some("YUYV"), Some((640, 480)), (30, 1), true, None);
        let ir_ev = sample_evidence("ir", Some("GREY"), Some((640, 360)), (15, 1), true, None);
        let sample_controls = vec![
            RgbControlDiagnostic {
                key: "blc".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "ae".into(),
                kind: "menu".into(),
                current: Some(3),
                default: 3,
                minimum: 0,
                maximum: 3,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "ae_prio".into(),
                kind: "boolean".into(),
                current: Some(1),
                default: 0,
                minimum: 0,
                maximum: 1,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "plf".into(),
                kind: "menu".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "awb".into(),
                kind: "boolean".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 0,
                step: 0,
                flags: Vec::new(),
            },
        ];

        let with_controls = CameraDiagnosticsReport {
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(rgb_ev.clone()),
                rgb_controls: Some(sample_controls.clone()),
            },
            ir: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(ir_ev.clone()),
                rgb_controls: None,
            },
            skew_us: Some(10_000),
            capture_strategy: "burst".into(),
            illumination: None,
            comparisons: Vec::new(),
        };
        let rendered = render_human(&with_controls);
        assert!(
            rendered.contains(
                "  RGB controls (pre-tune): blc=1(def=1,0..=2) ae=3(def=3,0..=3) ae_prio=1(def=0,0..=1) plf=1(def=1,0..=2) awb=1(def=1)\n"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("/dev/video"));
        assert!(!rendered.contains('\u{2014}'));

        // Empty probed list and None must both omit the RGB controls line.
        for empty_case in [None, Some(Vec::new())] {
            let report = CameraDiagnosticsReport {
                rgb: CameraRoleDiagnostic {
                    rgb_controls: empty_case,
                    ..with_controls.rgb.clone()
                },
                ..with_controls.clone()
            };
            let plain = render_human(&report);
            assert!(!plain.contains("RGB controls (pre-tune):"), "{plain}");
        }

        // Multi-format comparison surfaces RGB controls per pass.
        let pass_mjpg_controls = vec![RgbControlDiagnostic {
            key: "af".into(),
            kind: "boolean".into(),
            current: None,
            default: 1,
            minimum: 0,
            maximum: 1,
            step: 1,
            flags: vec!["disabled".into(), "grabbed".into()],
        }];
        let pass1 = CameraFormatDiagnostic {
            rgb_format: "YUYV".into(),
            rgb: with_controls.rgb.clone(),
            ir: with_controls.ir.clone(),
            skew_us: Some(10_000),
            capture_strategy: "concurrent".into(),
            illumination: None,
        };
        let pass2 = CameraFormatDiagnostic {
            rgb_format: "MJPG".into(),
            rgb: CameraRoleDiagnostic {
                known: true,
                state: "measured".into(),
                evidence: Some(sample_evidence(
                    "rgb",
                    Some("MJPG"),
                    Some((640, 480)),
                    (30, 1),
                    true,
                    None,
                )),
                rgb_controls: Some(pass_mjpg_controls),
            },
            ir: with_controls.ir.clone(),
            skew_us: Some(8_000),
            capture_strategy: "concurrent".into(),
            illumination: None,
        };
        let compare = CameraDiagnosticsReport {
            rgb: pass1.rgb.clone(),
            ir: pass1.ir.clone(),
            skew_us: pass1.skew_us,
            capture_strategy: "concurrent".into(),
            illumination: None,
            comparisons: vec![pass1, pass2],
        };
        let cmp_rendered = render_human(&compare);
        assert!(
            cmp_rendered.contains(
                "  RGB controls (pre-tune): blc=1(def=1,0..=2) ae=3(def=3,0..=3) ae_prio=1(def=0,0..=1) plf=1(def=1,0..=2) awb=1(def=1)\n"
            ),
            "{cmp_rendered}"
        );
        assert!(
            cmp_rendered
                .contains("  RGB controls (pre-tune): af=?(def=1,0..=1,flags=disabled|grabbed)\n"),
            "{cmp_rendered}"
        );
    }

    #[test]
    fn daemon_client_timeout_assigns_380s_to_camera_diagnostics_with_options() {
        assert_eq!(
            crate::daemon_client::request_timeout_secs(&Request::CameraDiagnostics),
            120
        );
        assert_eq!(
            crate::daemon_client::request_timeout_secs(&Request::CameraDiagnosticsWithOptions(
                CameraDiagnosticsOptions::default(),
            )),
            380
        );
    }

    #[test]
    fn older_daemon_bad_request_refuses_without_silent_fallback() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let _env_guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("irlume-diag-older-daemon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("irlumed.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(false).unwrap();
        let seen_requests = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen_requests);
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                seen_clone.fetch_add(1, Ordering::AcqRel);
                let reply =
                    serde_json::to_string(&irlume_common::Response::Error("bad request".into()))
                        .unwrap();
                let _ = writeln!(stream, "{reply}");
                let _ = stream.flush();
            }
        });

        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &sock_path);
        let req = build_request(&CameraDiagnosticsOptions {
            concurrent: true,
            structured_errors: false,
            ..Default::default()
        });
        let reply = crate::daemon_client::daemon_request(&req);
        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            seen_requests.load(Ordering::Acquire),
            1,
            "must not silently fall back to a second legacy request"
        );
        match reply {
            Ok(irlume_common::Response::Error(msg)) => {
                assert!(
                    msg.contains("restart or upgrade irlumed"),
                    "expected actionable older-daemon hint, got: {msg}"
                );
            }
            other => panic!("expected Response::Error with upgrade hint, got: {other:?}"),
        }
    }

    #[test]
    fn parse_args_accepts_contract_before_diagnostics_in_json_mode_and_rejects_invalid_forms() {
        assert_eq!(
            parse_args(
                &argv(&["camera", "--contract", "1", "diagnostics", "--json"]),
                true
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                structured_errors: true,
                ..Default::default()
            }
        );
        assert_eq!(
            parse_args(
                &argv(&[
                    "camera",
                    "--contract",
                    "1",
                    "diagnostics",
                    "--concurrent",
                    "--json",
                ]),
                true
            )
            .unwrap(),
            CameraDiagnosticsOptions {
                concurrent: true,
                structured_errors: true,
                ..Default::default()
            }
        );
        for (json_mode, bad) in [
            (false, vec!["camera", "--contract", "1", "diagnostics"]),
            (
                true,
                vec![
                    "camera",
                    "--contract",
                    "1",
                    "diagnostics",
                    "--json",
                    "--contract",
                    "1",
                ],
            ),
            (
                true,
                vec!["camera", "--contract", "abc", "diagnostics", "--json"],
            ),
        ] {
            assert!(
                parse_args(&argv(&bad), json_mode).is_err(),
                "must reject {bad:?} (json_mode={json_mode})"
            );
        }
    }
}
