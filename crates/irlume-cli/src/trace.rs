// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Bounded privileged trace recording and offline typed explanation.

use crate::support_report::effective_uid;
use irlume_common::artifact::SecureArtifact;
use irlume_common::diagnostics::{
    parse_trace, CaptureSchedule, OperationClass, ShareSafeEventKind, TraceEventKind, TraceLimits,
    TraceMetric, TraceRecord, TraceStage, TraceValidator, TraceVerdict,
    CURRENT_TRACE_SCHEMA_VERSION, DEFAULT_TRACE_DURATION_MS, MAX_TRACE_BYTES,
    MAX_TRACE_DURATION_MS, MAX_TRACE_LINE_BYTES, V5_TRACE_SCHEMA_VERSION,
};
use irlume_common::{Request, Response};
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

pub(crate) fn run(args: &[String]) -> ExitCode {
    match args.get(1).map(String::as_str) {
        Some("summary") => run_summary(args),
        Some("explain") => run_explain(args),
        Some("analyze") => run_analyze(args),
        Some("record") | None | Some("--duration" | "--output") => run_record(args),
        Some(value) if value.starts_with("--duration=") || value.starts_with("--output=") => {
            run_record(args)
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: irlume trace [record] [--duration 60s] [--output FILE.jsonl]\n       irlume trace summary FILE.jsonl [--output FILE.txt]\n       irlume trace explain FILE.jsonl [--output FILE.txt]\n       irlume trace analyze FILE.jsonl [--output FILE.txt]"
    );
    ExitCode::from(2)
}

fn run_record(args: &[String]) -> ExitCode {
    let options = match parse_record_args(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("irlume trace: {message}");
            return ExitCode::from(2);
        }
    };
    if effective_uid() != 0 {
        eprintln!("irlume trace: recording requires root; use `sudo irlume trace`");
        return ExitCode::from(2);
    }
    eprintln!(
        "irlume trace: privileged diagnostic oracle; exact liveness and match values may be sensitive. No frames, embeddings, credentials, account/profile names, or raw emitter payloads are recorded."
    );
    let output = options.output.unwrap_or_else(default_output_path);
    match record(&output, options.duration) {
        Ok(path) => {
            println!("Diagnostic trace created: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("irlume trace: {message}");
            ExitCode::FAILURE
        }
    }
}

fn record(output: &Path, duration: Duration) -> Result<PathBuf, String> {
    // Refuse unsafe storage before taking the daemon's singleton trace slot.
    // The validator below also enforces any smaller daemon-applied byte limit.
    let mut artifact = SecureArtifact::create(output, MAX_TRACE_BYTES)
        .map_err(|error| format!("{}: {error}", output.display()))?;
    let (mut reader, mut validator) = match subscribe(duration) {
        Ok(subscription) => subscription,
        Err(message) => {
            // Setup writes only to the socket, never to this opened partial.
            // Keep data-bearing partials after acceptance recoverable as before.
            if let Err(error) = std::fs::remove_file(artifact.partial_path()) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(format!(
                        "{message}; failed to remove empty partial at {}: {error}",
                        artifact.partial_path().display()
                    ));
                }
            }
            return Err(message);
        }
    };

    loop {
        let line = match read_bounded_line(&mut reader, MAX_TRACE_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(format!(
                    "trace ended without a terminal record; recoverable partial kept at {}",
                    artifact.partial_path().display()
                ));
            }
            Err(message) => {
                return Err(format!(
                    "{message}; recoverable partial kept at {}",
                    artifact.partial_path().display()
                ));
            }
        };
        let record = validator.push_line(&line).map_err(|error| {
            format!(
                "invalid trace: {error}; recoverable partial kept at {}",
                artifact.partial_path().display()
            )
        })?;
        artifact.write_chunk(&line).map_err(|error| {
            format!(
                "write failed: {error}; recoverable partial kept at {}",
                artifact.partial_path().display()
            )
        })?;
        if record.terminal {
            validator.finish().map_err(|error| {
                format!(
                    "invalid terminal: {error}; recoverable partial kept at {}",
                    artifact.partial_path().display()
                )
            })?;
            let published = artifact
                .commit()
                .map_err(|error| format!("{}: {error}", output.display()))?;
            if let Some(warning) = published.durability_warning {
                eprintln!("irlume trace: durability warning: {warning}");
            }
            return Ok(published.final_path);
        }
    }
}

fn subscribe(duration: Duration) -> Result<(BufReader<UnixStream>, TraceValidator), String> {
    let requested_ms = u64::try_from(duration.as_millis()).unwrap_or(MAX_TRACE_DURATION_MS);
    let timeout = duration.saturating_add(Duration::from_secs(30));
    let mut stream = irlume_common::client::connect_stream(timeout)
        .map_err(|error| format!("connect: {error}"))?;
    let mut request = serde_json::to_vec(&Request::TraceSubscribe {
        duration_ms: requested_ms,
        trace_schema: Some(CURRENT_TRACE_SCHEMA_VERSION),
    })
    .map_err(|error| format!("encode request: {error}"))?;
    request.push(b'\n');
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .map_err(|error| format!("send request: {error}"))?;

    let mut reader = BufReader::new(stream);
    let header = read_bounded_line(&mut reader, MAX_TRACE_LINE_BYTES)?
        .ok_or_else(|| "daemon closed before accepting the trace".to_owned())?;
    let limits = match serde_json::from_slice::<Response>(&header)
        .map_err(|error| format!("invalid daemon response: {error}"))?
    {
        Response::TraceAccepted { limits } => limits,
        Response::Error(message) => return Err(message),
        other => return Err(format!("unexpected daemon response: {other:?}")),
    };
    let validator =
        TraceValidator::new(limits).map_err(|error| format!("invalid daemon limits: {error}"))?;
    Ok((reader, validator))
}

fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    let read = std::io::Read::take(
        &mut *reader,
        u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1),
    )
    .read_until(b'\n', &mut line)
    .map_err(|error| format!("read failed: {error}"))?;
    if read == 0 {
        return Ok(None);
    }
    if line.len() > limit || !line.ends_with(b"\n") {
        return Err("trace line exceeded its bound or was truncated".into());
    }
    Ok(Some(line))
}

struct RecordOptions {
    output: Option<PathBuf>,
    duration: Duration,
}

fn parse_record_args(args: &[String]) -> Result<RecordOptions, &'static str> {
    if args.first().map(String::as_str) != Some("trace") {
        return Err("invalid command");
    }
    let mut index = usize::from(args.get(1).map(String::as_str) == Some("record")) + 1;
    let mut output = None;
    let mut duration = None;
    while index < args.len() {
        match args[index].as_str() {
            "--duration" if duration.is_none() => {
                duration = Some(parse_duration(
                    args.get(index + 1).ok_or("--duration requires a value")?,
                )?);
                index += 2;
            }
            value if value.starts_with("--duration=") && duration.is_none() => {
                let raw = value.strip_prefix("--duration=").unwrap_or_default();
                duration = Some(parse_duration(raw)?);
                index += 1;
            }
            "--output" if output.is_none() => {
                let raw = args.get(index + 1).ok_or("--output requires a path")?;
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 2;
            }
            value if value.starts_with("--output=") && output.is_none() => {
                let raw = value.strip_prefix("--output=").unwrap_or_default();
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 1;
            }
            _ => return Err("usage: irlume trace [record] [--duration 60s] [--output FILE.jsonl]"),
        }
    }
    if output.as_deref().is_some_and(|path| {
        path.extension().and_then(|extension| extension.to_str()) != Some("jsonl")
    }) {
        return Err("--output must end in .jsonl");
    }
    Ok(RecordOptions {
        output,
        duration: duration.unwrap_or(Duration::from_millis(DEFAULT_TRACE_DURATION_MS)),
    })
}

fn parse_duration(raw: &str) -> Result<Duration, &'static str> {
    let (number, multiplier) = if let Some(number) = raw.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = raw.strip_suffix('s') {
        (number, 1_000)
    } else if let Some(number) = raw.strip_suffix('m') {
        (number, 60_000)
    } else {
        return Err("duration must end in ms, s, or m");
    };
    let value = number
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or("duration must be a positive integer")?;
    Ok(Duration::from_millis(
        value.saturating_mul(multiplier).min(MAX_TRACE_DURATION_MS),
    ))
}

fn default_output_path() -> PathBuf {
    PathBuf::from(format!(
        "irlume-trace-{}.jsonl",
        crate::support_report::utc_filename_timestamp()
    ))
}

#[derive(Debug)]
struct SummaryOutput {
    stdout: String,
    durability_warning: Option<String>,
}

fn run_summary(args: &[String]) -> ExitCode {
    let (input, output) = match parse_summary_args(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("irlume trace summary: {message}");
            return ExitCode::from(2);
        }
    };
    match summary(&input, output.as_deref()) {
        Ok(outcome) => {
            if let Some(warning) = outcome.durability_warning {
                eprintln!("irlume trace summary: durability warning: {warning}");
            }
            print!("{}", outcome.stdout);
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("irlume trace summary: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse_summary_args(args: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    if args.get(1).map(String::as_str) != Some("summary") {
        return Err("invalid command");
    }
    let input = args.get(2).ok_or("a .jsonl trace path is required")?;
    if input.starts_with('-') {
        return Err("a .jsonl trace path is required");
    }
    let mut output = None;
    let mut index = 3;
    while index < args.len() {
        match args[index].as_str() {
            "--output" if output.is_none() => {
                let raw = args.get(index + 1).ok_or("--output requires a path")?;
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 2;
            }
            value => {
                if let Some(path) = value.strip_prefix("--output=") {
                    if output.is_none() {
                        if path.is_empty() {
                            return Err("--output requires a path");
                        }
                        output = Some(PathBuf::from(path));
                        index += 1;
                        continue;
                    }
                }
                return Err("usage: irlume trace summary FILE.jsonl [--output FILE.txt]");
            }
        }
    }
    if output.as_deref().is_some_and(|path| {
        path.extension().and_then(|extension| extension.to_str()) != Some("txt")
    }) {
        return Err("--output must end in .txt");
    }
    Ok((PathBuf::from(input), output))
}

fn summary(input: &Path, output: Option<&Path>) -> Result<SummaryOutput, String> {
    let file =
        std::fs::File::open(input).map_err(|error| format!("{}: {error}", input.display()))?;
    let limits = TraceLimits::bounded(MAX_TRACE_DURATION_MS);
    let parsed = parse_trace(BufReader::new(file), limits).map_err(|error| error.to_string())?;
    let rendered = crate::trace_summary::summarize_records(parsed.records())?;
    let Some(output) = output else {
        return Ok(SummaryOutput {
            stdout: rendered,
            durability_warning: None,
        });
    };
    if !u64::try_from(rendered.len()).is_ok_and(|bytes| bytes <= MAX_TRACE_BYTES) {
        return Err(format!(
            "{}: artifact byte limit exceeded",
            output.display()
        ));
    }
    let result = (|| {
        let mut artifact = SecureArtifact::create(output, MAX_TRACE_BYTES)?;
        artifact.write_chunk(rendered.as_bytes())?;
        artifact.commit()
    })();
    result
        .map(|published| SummaryOutput {
            stdout: format!(
                "Share-safe trace summary created: {}\n",
                published.final_path.display()
            ),
            durability_warning: published.durability_warning,
        })
        .map_err(|error: std::io::Error| format!("{}: {error}", output.display()))
}

fn parse_analyze_args(args: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    if args.get(1).map(String::as_str) != Some("analyze") {
        return Err("invalid command");
    }
    let input = args.get(2).ok_or("a .jsonl trace path is required")?;
    if input.starts_with('-') {
        return Err("a .jsonl trace path is required");
    }
    let mut output = None;
    let mut index = 3;
    while index < args.len() {
        match args[index].as_str() {
            "--output" if output.is_none() => {
                let raw = args.get(index + 1).ok_or("--output requires a path")?;
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 2;
            }
            value if value.starts_with("--output=") && output.is_none() => {
                let raw = value.strip_prefix("--output=").unwrap_or_default();
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 1;
            }
            _ => return Err("usage: irlume trace analyze FILE.jsonl [--output FILE.txt]"),
        }
    }
    if output.as_deref().is_some_and(|path| {
        path.extension().and_then(|extension| extension.to_str()) != Some("txt")
    }) {
        return Err("--output must end in .txt");
    }
    Ok((PathBuf::from(input), output))
}

fn run_analyze(args: &[String]) -> ExitCode {
    let (input, output) = match parse_analyze_args(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("irlume trace analyze: {message}");
            return ExitCode::from(2);
        }
    };
    let rendered = match analyze(&input) {
        Ok(rendered) => rendered,
        Err(message) => {
            eprintln!("irlume trace analyze: {message}");
            return ExitCode::FAILURE;
        }
    };
    let Some(output) = output else {
        print!("{rendered}");
        return ExitCode::SUCCESS;
    };
    let result = (|| {
        let mut artifact = SecureArtifact::create(&output, MAX_TRACE_BYTES)?;
        artifact.write_chunk(rendered.as_bytes())?;
        artifact.commit()
    })();
    match result {
        Ok(published) => {
            println!("Trace analysis created: {}", published.final_path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("irlume trace analyze: {}: {error}", output.display());
            ExitCode::FAILURE
        }
    }
}

fn run_explain(args: &[String]) -> ExitCode {
    let (input, output) = match parse_explain_args(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("irlume trace explain: {message}");
            return ExitCode::from(2);
        }
    };
    let export = output.as_deref().map(|path| (path, MAX_TRACE_BYTES));
    match explain(&input, export) {
        Ok(rendered) => {
            print!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("irlume trace explain: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse_explain_args(args: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    if args.get(1).map(String::as_str) != Some("explain") {
        return Err("invalid command");
    }
    let input = args.get(2).ok_or("a .jsonl trace path is required")?;
    if input.starts_with('-') {
        return Err("a .jsonl trace path is required");
    }
    let mut output = None;
    let mut index = 3;
    while index < args.len() {
        match args[index].as_str() {
            "--output" if output.is_none() => {
                let raw = args.get(index + 1).ok_or("--output requires a path")?;
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 2;
            }
            value if value.starts_with("--output=") && output.is_none() => {
                let raw = value.strip_prefix("--output=").unwrap_or_default();
                if raw.is_empty() {
                    return Err("--output requires a path");
                }
                output = Some(PathBuf::from(raw));
                index += 1;
            }
            _ => return Err("usage: irlume trace explain FILE.jsonl [--output FILE.txt]"),
        }
    }
    if output.as_deref().is_some_and(|path| {
        path.extension().and_then(|extension| extension.to_str()) != Some("txt")
    }) {
        return Err("--output must end in .txt");
    }
    Ok((PathBuf::from(input), output))
}

fn explain(input: &Path, export: Option<(&Path, u64)>) -> Result<String, String> {
    let file =
        std::fs::File::open(input).map_err(|error| format!("{}: {error}", input.display()))?;
    let limits = TraceLimits::bounded(MAX_TRACE_DURATION_MS);
    let parsed = parse_trace(BufReader::new(file), limits).map_err(|error| error.to_string())?;
    let mut rendered = render_timeline(parsed.records(), true);
    let Some((output, limit)) = export else {
        return Ok(rendered);
    };

    let fits = |len| u64::try_from(len).is_ok_and(|bytes| bytes <= limit);
    if !fits(rendered.len()) {
        // Summaries are optional. Render the same parsed trace without them
        // rather than refusing an export the timeline alone could fit.
        drop(rendered);
        rendered = render_timeline(parsed.records(), false);
    }
    if !fits(rendered.len()) {
        return Err(format!(
            "{}: artifact byte limit exceeded",
            output.display()
        ));
    }

    let result = (|| {
        let mut artifact = SecureArtifact::create(output, limit)?;
        artifact.write_chunk(rendered.as_bytes())?;
        artifact.commit()
    })();
    result
        .map(|published| {
            format!(
                "Trace explanation created: {}\n",
                published.final_path.display()
            )
        })
        .map_err(|error: std::io::Error| format!("{}: {error}", output.display()))
}

fn render_timeline(records: &[TraceRecord], include_summaries: bool) -> String {
    use std::fmt::Write as _;
    let mut by_operation: BTreeMap<String, Vec<&TraceRecord>> = BTreeMap::new();
    let mut dropped = 0_u64;
    for record in records {
        let operation_id = serde_json::to_string(&record.operation_id)
            .unwrap_or_else(|_| "\"invalid\"".into())
            .trim_matches('"')
            .to_owned();
        by_operation.entry(operation_id).or_default().push(record);
        if let TraceEventKind::EventsDropped { count } = record.event {
            dropped = dropped.saturating_add(count);
        }
    }

    let mut output = String::new();
    if let Some(record) = records.first() {
        writeln!(
            output,
            "Irlume diagnostic trace schema {}",
            record.trace_schema
        )
        .unwrap();
    } else {
        writeln!(output, "Irlume diagnostic trace (empty)").unwrap();
    }
    writeln!(output, "Records: {}", records.len()).unwrap();
    writeln!(output, "Events dropped before recording: {dropped}").unwrap();
    for (operation_id, operation_records) in by_operation {
        writeln!(output).unwrap();
        writeln!(
            output,
            "Operation {operation_id} ({:?})",
            operation_records[0].operation
        )
        .unwrap();
        if include_summaries {
            if let Some(status) = ir_washout_summary(&operation_records) {
                let exposure_suffix = ir_washout_exposure_suffix(&operation_records, dropped);
                writeln!(
                    output,
                    "  IR face-region washout: {status}{exposure_suffix}"
                )
                .unwrap();
            }
        }
        for record in operation_records {
            writeln!(
                output,
                "  +{:>10} us  #{}  {}{}",
                record.monotonic_us,
                record.sequence,
                render_event(&record.event),
                if record.terminal { " [terminal]" } else { "" }
            )
            .unwrap();
        }
    }
    output
}

pub(crate) fn ir_washout_summary(records: &[&TraceRecord]) -> Option<&'static str> {
    let operation = records.first()?.operation;
    if !matches!(
        operation,
        OperationClass::Authentication
            | OperationClass::Enrollment
            | OperationClass::Identification
    ) {
        return None;
    }

    let mut completed = false;
    let mut above_limit = None;
    for record in records {
        // A reused ID cannot support a common finding. Suppress the summary
        // only; the timeline still shows the validated records.
        if record.operation != operation || completed {
            return None;
        }
        completed = matches!(
            record.event,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished { .. },
            }
        );
        above_limit = above_limit.max(recorded_ir_clipping(&record.event));
    }
    // Above-limit evidence takes precedence over other recorded comparisons.
    // A zero value does not establish that the producer sampled any pixels.
    Some(match above_limit {
        Some(true) => "saturation observed above the recorded limit",
        Some(false) => "recorded clipping values did not exceed their recorded limits",
        None => "insufficient evidence (no usable recorded clipping measurement)",
    })
}

const IR_FACE_ROI_MIN_SCHEMA: u32 = 8;

/// Share-safe categorical exposure-response suffix for IR washout summaries.
///
/// Reflects whether Schema 8+ native-IR Face-AE ROI was applied within
/// `records`. Drain counts alone cannot establish auto-exposure convergence, so
/// current schemas report drained IR/lit/RGB counts with `"convergence unknown"`.
/// Below schema 8 the telemetry does not exist (`"not recorded by this schema"`),
/// and on schema 8+ without an observed application we distinguish dropped
/// traces and incomplete windows instead of claiming `"not tested"`
/// categorically (R2-DIAG-BUG-017).
pub(crate) fn ir_washout_exposure_suffix(records: &[&TraceRecord], dropped: u64) -> String {
    let schema = records
        .first()
        .map(|record| record.trace_schema)
        .unwrap_or(0);
    let mut applied = false;
    let mut drain_counts: Option<(u32, u32, u32)> = None;
    let mut has_finished = false;
    let mut left_clipped = false;
    for record in records {
        match record.event {
            TraceEventKind::IrFaceRoi {
                outcome: irlume_common::diagnostics::IrFaceRoiTraceOutcome::Applied,
                settle_ir_frames,
                settle_lit_frames,
                settle_rgb_frames,
                ..
            } => {
                applied = true;
                if let (Some(ir), Some(lit), Some(rgb)) =
                    (settle_ir_frames, settle_lit_frames, settle_rgb_frames)
                {
                    drain_counts = Some((ir, lit, rgb));
                }
            }
            TraceEventKind::StageTiming {
                stage: TraceStage::IrFaceRoiSettle,
                elapsed_us,
            } => {
                applied = true;
                if elapsed_us > record.monotonic_us {
                    left_clipped = true;
                }
            }
            TraceEventKind::StageTiming { elapsed_us, .. } => {
                if elapsed_us > record.monotonic_us {
                    left_clipped = true;
                }
            }
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished { .. },
            } => {
                has_finished = true;
            }
            _ => {}
        }
    }
    if let Some((ir, lit, rgb)) = drain_counts {
        format!(
            "; IR Face-AE ROI applied; drained {ir} IR, {lit} lit, {rgb} RGB; convergence unknown"
        )
    } else if applied {
        "; IR Face-AE ROI applied; convergence unknown".to_owned()
    } else if schema < IR_FACE_ROI_MIN_SCHEMA {
        "; exposure response not recorded by this schema".to_owned()
    } else if dropped > 0 {
        "; exposure response unknown (events dropped before recording)".to_owned()
    } else if !has_finished || left_clipped {
        "; exposure response: no application observed in this window (incomplete operation)"
            .to_owned()
    } else {
        "; exposure response: no application observed in this window".to_owned()
    }
}

pub(crate) fn recorded_ir_clipping(event: &TraceEventKind) -> Option<bool> {
    let TraceEventKind::Decision {
        verdict: TraceVerdict::Live | TraceVerdict::Spoof | TraceVerdict::Uncertain,
        measurements,
    } = event
    else {
        return None;
    };
    let mut clipping = measurements
        .iter()
        .filter(|measurement| measurement.metric == TraceMetric::IrSaturatedFraction);
    let reading = clipping.next()?;
    let limit = reading.threshold?;
    // Neither illumination flags nor rate evidence measure clipping. Compare
    // the recorded fraction with its own limit, not today's policy.
    let fraction = 0.0..=1.0;
    (clipping.next().is_none() && fraction.contains(&reading.value) && fraction.contains(&limit))
        .then_some(reading.value > limit)
}

fn render_event(event: &TraceEventKind) -> String {
    // Every value is a closed enum, finite number, validated SafeLabel, or
    // exact contract. No daemon/user prose is accepted into this renderer.
    format!("{event:?}")
}

/// One stage interval: the record's timestamp is the stage END, so the
/// interval is `[monotonic_us - elapsed_us, monotonic_us]`.
pub(crate) struct StageInterval {
    pub(crate) stage: String,
    pub(crate) start_us: u64,
    pub(crate) end_us: u64,
}

/// Result of reconstructing one stage interval within a trace window
/// (R2-DIAG-BUG-016): detects `elapsed_us > monotonic_us` before clamping the
/// in-window start to `0`, so left-clipped late subscriptions are never
/// reported as complete whole-operation envelopes.
pub(crate) struct ObservedStageInterval {
    pub(crate) interval: StageInterval,
    pub(crate) left_clipped: bool,
}

pub(crate) fn stage_interval_observed(
    stage: TraceStage,
    monotonic_us: u64,
    elapsed_us: u64,
) -> ObservedStageInterval {
    match monotonic_us.checked_sub(elapsed_us) {
        Some(start_us) => ObservedStageInterval {
            interval: StageInterval {
                stage: format!("{stage:?}"),
                start_us,
                end_us: monotonic_us,
            },
            left_clipped: false,
        },
        None => ObservedStageInterval {
            interval: StageInterval {
                stage: format!("{stage:?}"),
                start_us: 0,
                end_us: monotonic_us,
            },
            left_clipped: true,
        },
    }
}

/// A merged block keeps the stages that form its boundaries: the interval
/// with the earliest start and the interval whose end is the block's end,
/// which is not necessarily the last one appended.
pub(crate) struct MergedBlock {
    pub(crate) start_us: u64,
    pub(crate) end_us: u64,
    pub(crate) start_stage: String,
    pub(crate) end_stage: String,
}

pub(crate) fn merge_intervals(mut intervals: Vec<StageInterval>) -> Vec<MergedBlock> {
    intervals.sort_by_key(|interval| (interval.start_us, interval.end_us));
    let mut merged: Vec<MergedBlock> = Vec::new();
    for interval in intervals {
        match merged.last_mut() {
            Some(block) if interval.start_us <= block.end_us => {
                if interval.end_us > block.end_us {
                    block.end_us = interval.end_us;
                    block.end_stage = interval.stage;
                }
            }
            _ => merged.push(MergedBlock {
                start_us: interval.start_us,
                end_us: interval.end_us,
                start_stage: interval.stage.clone(),
                end_stage: interval.stage,
            }),
        }
    }
    merged
}

pub(crate) fn union_us(blocks: &[MergedBlock]) -> u64 {
    blocks
        .iter()
        .map(|block| block.end_us - block.start_us)
        .sum()
}

fn render_analysis(records: &[TraceRecord]) -> String {
    use std::fmt::Write as _;
    let mut by_operation: BTreeMap<String, Vec<&TraceRecord>> = BTreeMap::new();
    let mut dropped = 0_u64;
    for record in records {
        let operation_id = serde_json::to_string(&record.operation_id)
            .unwrap_or_else(|_| "\"invalid\"".into())
            .trim_matches('"')
            .to_owned();
        by_operation.entry(operation_id).or_default().push(record);
        if let TraceEventKind::EventsDropped { count } = record.event {
            dropped = dropped.saturating_add(count);
        }
    }
    let mut output = String::new();
    if let Some(record) = records.first() {
        writeln!(
            output,
            "Irlume diagnostic trace schema {}",
            record.trace_schema
        )
        .unwrap();
    } else {
        writeln!(output, "Irlume diagnostic trace (empty)").unwrap();
    }
    writeln!(output, "Records: {}", records.len()).unwrap();
    writeln!(output, "Events dropped before recording: {dropped}").unwrap();
    for (operation_id, operation_records) in by_operation {
        writeln!(output).unwrap();
        writeln!(
            output,
            "Operation {operation_id} ({:?})",
            operation_records[0].operation
        )
        .unwrap();
        let mut intervals = Vec::new();
        let mut left_clipped = false;
        for record in &operation_records {
            if let TraceEventKind::StageTiming { stage, elapsed_us } = record.event {
                let observed = stage_interval_observed(stage, record.monotonic_us, elapsed_us);
                left_clipped |= observed.left_clipped;
                intervals.push(observed.interval);
            }
        }
        if intervals.is_empty() {
            // Every daemon trace also carries a control group (the stream's
            // TraceStarted and terminal Finished) that records no stages and
            // never receives OperationFinished; it is not a timed operation.
            writeln!(output, "  no stage timings").unwrap();
            continue;
        }
        // A trace whose recording deadline expired mid-operation ends with
        // only the stream's global terminal record: the timed operation
        // never got its OperationFinished transition, so its remaining
        // stages went unobserved and full-looking envelope numbers would be
        // fiction.
        let completed = operation_records.iter().any(|record| {
            matches!(
                record.event,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished { .. },
                }
            )
        });
        if !completed {
            writeln!(
                output,
                "  REFUSED: operation cut off before completion (no OperationFinished event)"
            )
            .unwrap();
            continue;
        }
        // Finalization is reported at most once per operation (the release
        // of the owned streaming sessions through the engine return), so a
        // second record is structurally impossible; refusing it keeps the
        // containment pairing a single linear scan instead of quadratic
        // rescans on a bounded 50,000-event trace.
        let finalization_count = operation_records
            .iter()
            .filter(|record| {
                matches!(
                    record.event,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::Finalization,
                        ..
                    }
                )
            })
            .count();
        if finalization_count > 1 {
            writeln!(
                output,
                "  REFUSED: {finalization_count} Finalization records; at most one is possible per operation"
            )
            .unwrap();
            continue;
        }
        // The span starts at the earliest reconstructed interval start when
        // recording began mid-operation, so the union never exceeds it and
        // the leading edge stays an explicit edge rather than vanishing.
        let span_start_us = operation_records
            .iter()
            .map(|record| record.monotonic_us)
            .chain(intervals.iter().map(|interval| interval.start_us))
            .min()
            .unwrap_or(0);
        let span_end_us = operation_records
            .last()
            .map(|record| record.monotonic_us)
            .unwrap_or(span_start_us);
        let span_us = span_end_us.saturating_sub(span_start_us);
        let blocks = merge_intervals(intervals);
        let stage_union = union_us(&blocks);
        let residual_us = span_us.saturating_sub(stage_union);
        if left_clipped {
            writeln!(
                output,
                "  window=left-clipped (stage started before trace subscription; totals cover observed window only)"
            )
            .unwrap();
            writeln!(output, "  observed_window_span_us={span_us}").unwrap();
            writeln!(output, "  observed_stage_union_us={stage_union}").unwrap();
            writeln!(output, "  observed_residual_us={residual_us}").unwrap();
        } else {
            writeln!(output, "  span_us={span_us}").unwrap();
            writeln!(output, "  stage_union_us={stage_union}").unwrap();
            writeln!(output, "  residual_us={residual_us}").unwrap();
        }
        // The sequential envelope is the union of the sequential intervals
        // alone: an end-to-end stage that spans the whole engine call must
        // not absorb setup, evaluation or matching into this number. The
        // grouped route reports its batch through the Sequential* stages,
        // but the ordinary sequential branch, split-pair capture and the
        // concurrent-failure fallback report plain RgbCapture/IrCapture:
        // those intervals join the envelope only when the operation's own
        // evidence shows a sequential schedule or a fallback to one, so a
        // concurrent pair's simultaneous captures stay excluded.
        // Which generic captures the sequential envelope covers:
        // - a Sequential schedule covers them all;
        // - a fallback covers only the retry emitted after the fallback
        //   marker: the pair before it is the discarded concurrent attempt,
        //   and a held-pair failure can emit the marker with no retry at all;
        // - a Concurrent schedule (no fallback) excludes them;
        // - generic captures with NO schedule or fallback evidence mean
        //   recording began after the marker: the schedule is unknown, not
        //   concurrent, so the projection is unavailable rather than zero.
        // Classification walks the operation's segments: each
        // CaptureScheduleSelected starts a fresh segment, so a fallback's
        // sequential retry never swallows a later attempt that re-selected
        // the concurrent schedule (a grace-window retry after a self-heal
        // recapture is concurrent again, because the capture mode is not
        // demoted). Within a segment, a fallback boundary still includes
        // the retry that follows it.
        let segments = collect_segments(&operation_records);
        let has_generic_captures = operation_records.iter().any(|record| {
            matches!(
                record.event,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture | TraceStage::IrCapture,
                    ..
                }
            )
        });
        let any_evidence = segments.iter().any(SegmentRule::has_evidence);
        let capture_route_ran = operation_records.iter().any(|record| {
            matches!(
                record.event,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CaptureSetup | TraceStage::Finalization,
                    ..
                }
            )
        });
        let sequential = if !any_evidence && (has_generic_captures || capture_route_ran) {
            // Generic captures or a capture route without any schedule
            // evidence: the evidence predates the recording, and a zero
            // would read as a confident concurrent pair.
            None
        } else {
            sequential_intervals(&operation_records, &segments)
        };
        if let Some((intervals, seq_left_clipped)) = sequential {
            let sequential_blocks = merge_intervals(intervals);
            let sequential_union = union_us(&sequential_blocks);
            if left_clipped || seq_left_clipped {
                writeln!(output, "  observed_sequential_union_us={sequential_union}").unwrap();
            } else {
                writeln!(output, "  sequential_union_us={sequential_union}").unwrap();
            }
        } else {
            writeln!(
                output,
                "  sequential_union_us=unavailable (schedule or capture evidence predates recording)"
            )
            .unwrap();
        }
        writeln!(output, "  blocks:").unwrap();
        for block in &blocks {
            writeln!(
                output,
                "    {:>10}..{:<10} {}..{}",
                block.start_us, block.end_us, block.start_stage, block.end_stage
            )
            .unwrap();
        }
        writeln!(output, "  gaps:").unwrap();
        let leading_us = blocks[0].start_us.saturating_sub(span_start_us);
        if leading_us > 0 {
            writeln!(
                output,
                "    gap_us={leading_us} after operation-start before {}",
                blocks[0].start_stage
            )
            .unwrap();
        }
        for pair in blocks.windows(2) {
            let gap_us = pair[1].start_us.saturating_sub(pair[0].end_us);
            if gap_us > 0 {
                writeln!(
                    output,
                    "    gap_us={gap_us} after {} before {}",
                    pair[0].end_stage, pair[1].start_stage
                )
                .unwrap();
            }
        }
        let trailing_us = span_end_us.saturating_sub(blocks[blocks.len() - 1].end_us);
        if trailing_us > 0 {
            writeln!(
                output,
                "    gap_us={trailing_us} after {} before operation-end",
                blocks[blocks.len() - 1].end_stage
            )
            .unwrap();
        }
        for record in &operation_records {
            if let TraceEventKind::StageTiming {
                stage: TraceStage::Finalization,
                elapsed_us,
            } = record.event
            {
                let start_us = record.monotonic_us.saturating_sub(elapsed_us);
                let contained: Vec<String> = operation_records
                    .iter()
                    .filter_map(|other| match other.event {
                        TraceEventKind::StageTiming { stage, elapsed_us } => {
                            let other_start = other.monotonic_us.saturating_sub(elapsed_us);
                            (other_start >= start_us
                                && other.monotonic_us <= record.monotonic_us
                                && stage != TraceStage::Finalization)
                                .then(|| format!("{stage:?}"))
                        }
                        _ => None,
                    })
                    .collect();
                writeln!(
                    output,
                    "  finalization_us={elapsed_us} contains={}",
                    if contained.is_empty() {
                        "-".to_owned()
                    } else {
                        contained.join("+")
                    }
                )
                .unwrap();
            }
        }
    }
    output
}

/// One schedule segment's evidence window: every
/// CaptureScheduleSelected opens a segment that runs until the next one;
/// `fallback` is the sequence of its CaptureFallback marker, if any.
pub(crate) struct SegmentRule {
    start_sequence: u64,
    end_sequence: u64,
    schedule: Option<CaptureSchedule>,
    fallback: Option<u64>,
}

impl SegmentRule {
    /// Whether this segment contains the sequence at all.
    fn contains(&self, sequence: u64) -> bool {
        sequence >= self.start_sequence && sequence < self.end_sequence
    }

    /// Whether a generic capture at this sequence joins the sequential
    /// envelope under this segment's rule.
    fn covers(&self, sequence: u64) -> bool {
        match self.schedule {
            Some(CaptureSchedule::Sequential) => true,
            Some(CaptureSchedule::Concurrent) | None => {
                self.fallback.is_some_and(|boundary| sequence > boundary)
            }
        }
    }

    /// Whether the segment carries any evidence at all.
    pub(crate) fn has_evidence(&self) -> bool {
        self.schedule.is_some() || self.fallback.is_some()
    }
}

pub(crate) fn collect_segments(operation_records: &[&TraceRecord]) -> Vec<SegmentRule> {
    let mut segments: Vec<SegmentRule> = vec![SegmentRule {
        start_sequence: 0,
        end_sequence: u64::MAX,
        schedule: None,
        fallback: None,
    }];
    for record in operation_records {
        match record.event {
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::CaptureScheduleSelected { schedule, .. },
            } => {
                // A new selection closes the running segment at this
                // sequence; each segment keeps its own rule and its own
                // bounds, so a later Sequential selection cannot reach
                // back over an earlier concurrent segment's captures.
                let boundary = record.sequence;
                segments.last_mut().unwrap().end_sequence = boundary;
                segments.push(SegmentRule {
                    start_sequence: boundary,
                    end_sequence: u64::MAX,
                    schedule: Some(schedule),
                    fallback: None,
                });
            }
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::CaptureFallback { .. },
            } => {
                let segment = segments.last_mut().unwrap();
                if segment.fallback.is_none() {
                    segment.fallback = Some(record.sequence);
                }
            }
            _ => {}
        }
    }
    segments
}

pub(crate) fn sequential_intervals(
    operation_records: &[&TraceRecord],
    segments: &[SegmentRule],
) -> Option<(Vec<StageInterval>, bool)> {
    // Both lists are sequence-ordered, so one forward pass assigns each
    // generic capture to the single segment containing it: no per-capture
    // scan of every segment (a bounded trace can alternate markers and
    // captures up to the event limit).
    let mut cursor = 0_usize;
    let mut intervals = Vec::new();
    let mut any_left_clipped = false;
    for record in operation_records {
        let (stage, elapsed_us) = match record.event {
            TraceEventKind::StageTiming { stage, elapsed_us } => (stage, elapsed_us),
            _ => continue,
        };
        while cursor + 1 < segments.len() && !segments[cursor].contains(record.sequence) {
            cursor += 1;
        }
        let name = format!("{stage:?}");
        let generic_covered = if matches!(stage, TraceStage::RgbCapture | TraceStage::IrCapture) {
            let segment = segments.get(cursor)?;
            // A later selection says nothing about the initial segment's
            // captures. Every generic capture needs its own segment's evidence.
            if !segment.has_evidence() {
                return None;
            }
            segment.contains(record.sequence) && segment.covers(record.sequence)
        } else {
            false
        };
        if name.starts_with("Sequential") || generic_covered {
            let observed = stage_interval_observed(stage, record.monotonic_us, elapsed_us);
            any_left_clipped |= observed.left_clipped;
            intervals.push(observed.interval);
        }
    }
    Some((intervals, any_left_clipped))
}

fn analyze(input: &Path) -> Result<String, String> {
    let file =
        std::fs::File::open(input).map_err(|error| format!("{}: {error}", input.display()))?;
    let limits = TraceLimits::bounded(MAX_TRACE_DURATION_MS);
    let parsed = parse_trace(BufReader::new(file), limits).map_err(|error| error.to_string())?;
    let records = parsed.records();
    // The envelope projection is only defined for the schema that carries
    // the sequential capture stages; an older trace without them would
    // report a sequential envelope of zero that is indistinguishable from
    // an operation that never used sequential capture. Schemas 6 and 7 add
    // rate evidence (and parked startup buffer counts), and schema 8 adds
    // `IrFaceRoi` (ignored by the envelope) plus `IrFaceRoiSettle` (included
    // in `stage_union_us` and excluded from `sequential_union_us`), so a
    // schema 5 trace still analyzes.
    if let Some(first) = records.first() {
        if first.trace_schema < V5_TRACE_SCHEMA_VERSION {
            return Err(format!(
                "trace analyze requires schema {V5_TRACE_SCHEMA_VERSION} or newer; this trace is schema {}",
                first.trace_schema
            ));
        }
    }
    // One operation id names one logical operation, so a trace that reuses
    // an id across operation classes would merge unrelated records under
    // the first class's label and let either operation's completion satisfy
    // the gates for the combined group.
    let mut class_by_operation: BTreeMap<String, String> = BTreeMap::new();
    for record in records {
        let operation_id = serde_json::to_string(&record.operation_id)
            .unwrap_or_else(|_| "\"invalid\"".into())
            .trim_matches('"')
            .to_owned();
        let class = format!("{:?}", record.operation);
        match class_by_operation.get(&operation_id) {
            Some(seen) if *seen != class => {
                return Err(format!(
                    "operation id {operation_id} spans multiple operation classes; timing analysis refused"
                ));
            }
            Some(_) => {}
            None => {
                class_by_operation.insert(operation_id, class);
            }
        }
    }
    // A completed operation ends at its completion: exactly one
    // OperationFinished, and it is that id's final record. A trace that
    // reuses an id within one class, or appends stages after a completion,
    // would otherwise merge both logical operations into one
    // authoritative-looking span.
    let mut completions: BTreeMap<String, u64> = BTreeMap::new();
    for record in records {
        let operation_id = serde_json::to_string(&record.operation_id)
            .unwrap_or_else(|_| "\"invalid\"".into())
            .trim_matches('"')
            .to_owned();
        let finished = matches!(
            record.event,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished { .. },
            }
        );
        if finished {
            *completions.entry(operation_id).or_insert(0) += 1;
        } else if completions.contains_key(&operation_id) {
            return Err(format!(
                "operation id {operation_id} has records after its completion; timing analysis refused"
            ));
        }
    }
    if let Some((operation_id, count)) = completions.iter().find(|(_, c)| **c > 1) {
        return Err(format!(
            "operation id {operation_id} has {count} completion events; timing analysis refused"
        ));
    }
    // A monotonic clock produced these timestamps, so decreasing values
    // WITHIN one operation mean a malformed or corrupted trace; the
    // interval reconstruction would treat them as valid endpoints and
    // render a stage union exceeding the span with a silently zeroed
    // residual. Interleaved operations each carry their own monotonic
    // sequence, so file order alone is not the invariant.
    let mut by_operation: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for record in records {
        let operation_id = serde_json::to_string(&record.operation_id)
            .unwrap_or_else(|_| "\"invalid\"".into())
            .trim_matches('"')
            .to_owned();
        by_operation
            .entry(operation_id)
            .or_default()
            .push(record.monotonic_us);
    }
    if by_operation
        .values()
        .any(|times| times.windows(2).any(|pair| pair[1] < pair[0]))
    {
        return Err("trace timestamps are not monotonic; timing analysis refused".into());
    }
    // Dropped events make every per-operation decomposition incomplete, so
    // refuse instead of rendering authoritative-looking numbers. The marker
    // count is attacker-influenced input: saturate rather than wrap, or
    // u64::MAX followed by 1 would fold back under the refusal threshold.
    let dropped: u64 = records
        .iter()
        .filter_map(|record| match record.event {
            TraceEventKind::EventsDropped { count } => Some(count),
            _ => None,
        })
        .fold(0_u64, u64::saturating_add);
    if dropped > 0 {
        return Err(format!(
            "trace dropped {dropped} events before recording; timing analysis refused"
        ));
    }
    Ok(render_analysis(records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::diagnostics::{
        CategoricalOutcome, OperationClass, OperationId, TraceWarning, TRACE_SCHEMA_VERSION,
    };
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;

    fn fixture_record(sequence: u64, event: TraceEventKind, terminal: bool) -> TraceRecord {
        TraceRecord {
            trace_schema: TRACE_SCHEMA_VERSION,
            sequence,
            monotonic_us: sequence * 1_000,
            utc_unix_ms: 1,
            operation_id: OperationId::from_bytes([7; 16]),
            operation: OperationClass::Authentication,
            event,
            terminal,
        }
    }

    /// Removes a test's scratch directory when the test ends, whether it
    /// passed or failed.
    struct Sandbox(PathBuf);

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A new, empty scratch directory for one test, and the guard that
    /// removes it. Bind the guard to a named variable so that it lives to
    /// the end of the test. The name is random, not built from the process
    /// ID: a later run in another PID namespace can get the same process ID
    /// and would meet a directory an earlier run left. The random part is
    /// 32 bits, kept short because tests bind `daemon.sock` here and
    /// `sun_path` holds 108 bytes.
    fn sandbox(label: &str) -> (PathBuf, Sandbox) {
        let path = std::env::temp_dir().join(format!(
            "irlume-trace-{label}-{:08x}",
            rand::random::<u32>()
        ));
        std::fs::create_dir(&path).unwrap();
        (path.clone(), Sandbox(path))
    }

    #[test]
    fn sandboxes_are_distinct_and_removed_when_their_test_fails() {
        let (first, guard) = sandbox("unwind");
        let (second, _second) = sandbox("unwind");
        assert_ne!(first, second);
        std::fs::write(first.join("left.txt"), b"x").unwrap();
        let unwound = std::panic::catch_unwind(move || {
            let _guard = guard;
            panic!("fixture failure");
        });
        assert!(unwound.is_err());
        assert!(!first.exists());
        assert!(second.is_dir());
    }

    fn serve_fixture(listener: UnixListener, limits: TraceLimits, records: Vec<TraceRecord>) {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request_line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut request_line)
            .unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&request_line).unwrap(),
            Request::TraceSubscribe { .. }
        ));
        let requested: serde_json::Value = serde_json::from_str(&request_line).unwrap();
        assert_eq!(
            requested["TraceSubscribe"]["trace_schema"],
            serde_json::json!(CURRENT_TRACE_SCHEMA_VERSION),
            "current CLI must negotiate the current trace vocabulary"
        );
        serde_json::to_writer(&mut stream, &Response::TraceAccepted { limits }).unwrap();
        stream.write_all(b"\n").unwrap();
        for record in records {
            serde_json::to_writer(&mut stream, &record).unwrap();
            stream.write_all(b"\n").unwrap();
        }
    }

    #[test]
    fn record_arguments_are_bounded_and_require_jsonl() {
        let parsed = parse_record_args(&[
            "trace".into(),
            "--duration".into(),
            "10m".into(),
            "--output=x.jsonl".into(),
        ])
        .unwrap();
        assert_eq!(
            parsed.duration,
            Duration::from_millis(MAX_TRACE_DURATION_MS)
        );
        assert!(parse_record_args(&["trace".into(), "--output=x.txt".into()]).is_err());
        assert!(parse_duration("NaNs").is_err());
        assert!(parse_duration("0s").is_err());
    }

    #[test]
    fn explanation_groups_typed_events_and_reports_drops_without_prose() {
        let limits = TraceLimits::bounded(1_000);
        let records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(1, TraceEventKind::EventsDropped { count: 4 }, false),
            fixture_record(
                2,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Denied,
                },
                true,
            ),
        ];
        let rendered = render_timeline(&records, true);
        assert!(rendered.contains("Operation 07070707070707070707070707070707"));
        assert!(rendered.contains("Events dropped before recording: 4"));
        assert!(rendered.contains("[terminal]"));
    }

    #[test]
    fn explanation_classifies_legacy_clipping_without_guessing() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, ExactFraction, LEGACY_TRACE_SCHEMA_VERSION,
        };

        let stream = |active_ir| TraceEventKind::StreamEvidence {
            role: CameraRoleLabel::Ir,
            delivered: ExactFraction::new(15, 1).unwrap(),
            minimum: ExactFraction::new(15, 1).unwrap(),
            dropped_frames: 0,
            continuity_epoch: 0,
            active_ir,
        };
        for (label, events, status) in [
            (
                "recorded zero without proof of sampling",
                vec![stream(None), clipping_decision(&[(0.0, Some(0.1))])],
                "recorded clipping values did not exceed their recorded limits",
            ),
            (
                "equal to the recorded limit",
                vec![clipping_decision(&[(0.1, Some(0.1))])],
                "recorded clipping values did not exceed their recorded limits",
            ),
            (
                "use the recorded limit, not the current policy",
                vec![clipping_decision(&[(0.2, Some(0.25))])],
                "recorded clipping values did not exceed their recorded limits",
            ),
            (
                "active IR alone, without a decision",
                vec![stream(Some(true))],
                "insufficient evidence (no usable recorded clipping measurement)",
            ),
            (
                "missing limit or invalid fraction",
                vec![
                    clipping_decision(&[(0.0, None)]),
                    clipping_decision(&[(1.1, Some(0.1))]),
                    clipping_decision(&[(0.0, Some(-0.1))]),
                ],
                "insufficient evidence (no usable recorded clipping measurement)",
            ),
            (
                "ambiguous duplicate measurements",
                vec![clipping_decision(&[(0.2, Some(0.1)), (0.0, Some(0.1))])],
                "insufficient evidence (no usable recorded clipping measurement)",
            ),
        ] {
            let records = events
                .into_iter()
                .map(|event| (7, OperationClass::Authentication, event))
                .collect();
            let output = explain_clipping_fixture(LEGACY_TRACE_SCHEMA_VERSION, records);
            let lines: Vec<_> = output
                .lines()
                .filter(|line| line.contains("IR face-region washout:"))
                .collect();
            assert_eq!(
                lines,
                [format!(
                    "  IR face-region washout: {status}; exposure response not recorded by this schema"
                )],
                "{label}:\n{output}"
            );
        }
    }

    #[test]
    fn explanation_groups_clipping_by_operation_without_hiding_rate_evidence() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, RateEvidenceDecision, TraceVerdict, V6_TRACE_SCHEMA_VERSION,
        };

        for schema in [
            V5_TRACE_SCHEMA_VERSION,
            V6_TRACE_SCHEMA_VERSION,
            CURRENT_TRACE_SCHEMA_VERSION,
        ] {
            use OperationClass::{Authentication, Enrollment, Identification};
            let mut records = vec![
                (
                    1,
                    Authentication,
                    clipping_decision_with_verdict(TraceVerdict::Spoof, &[(0.2, Some(0.1))]),
                ),
                (
                    2,
                    Enrollment,
                    clipping_decision_with_verdict(TraceVerdict::Live, &[(0.2, Some(0.25))]),
                ),
                (1, Authentication, clipping_decision(&[(0.0, Some(0.1))])),
                (1, Authentication, clipping_decision(&[])),
                (3, Identification, clipping_decision(&[])),
                (
                    1,
                    Authentication,
                    TraceEventKind::EventsDropped { count: 1 },
                ),
                (
                    3,
                    Identification,
                    clipping_decision_with_verdict(TraceVerdict::Match, &[(0.9, Some(0.1))]),
                ),
                (
                    3,
                    Identification,
                    clipping_decision_with_verdict(TraceVerdict::NoMatch, &[(0.9, Some(0.1))]),
                ),
            ];
            if schema >= V6_TRACE_SCHEMA_VERSION {
                records.insert(
                    0,
                    (
                        1,
                        Authentication,
                        rate_evidence(
                            CameraRoleLabel::Ir,
                            RateEvidenceDecision::ProbeAdmitted,
                            5,
                            None,
                            30,
                            40,
                        ),
                    ),
                );
                records.push((
                    3,
                    Identification,
                    rate_evidence(
                        CameraRoleLabel::Ir,
                        RateEvidenceDecision::FullWindow,
                        30,
                        None,
                        30,
                        140,
                    ),
                ));
            }
            let output = explain_clipping_fixture(schema, records);
            assert!(output.starts_with(&format!("Irlume diagnostic trace schema {schema}\n")));
            let summaries: Vec<_> = output
                .lines()
                .filter(|line| {
                    line.starts_with("Operation ") || line.contains("IR face-region washout:")
                })
                .collect();
            let expected_suffix = if schema < IR_FACE_ROI_MIN_SCHEMA {
                "; exposure response not recorded by this schema"
            } else {
                "; exposure response unknown (events dropped before recording)"
            };
            assert_eq!(
                summaries,
                [
                    "Operation 01010101010101010101010101010101 (Authentication)".to_owned(),
                    format!("  IR face-region washout: saturation observed above the recorded limit{expected_suffix}"),
                    "Operation 02020202020202020202020202020202 (Enrollment)".to_owned(),
                    format!("  IR face-region washout: recorded clipping values did not exceed their recorded limits{expected_suffix}"),
                    "Operation 03030303030303030303030303030303 (Identification)".to_owned(),
                    format!("  IR face-region washout: insufficient evidence (no usable recorded clipping measurement){expected_suffix}"),
                    "Operation 09090909090909090909090909090909 (Lifecycle)".to_owned(),
                ],
                "{output}"
            );
            let rate_line = "  +      1000 us  #1  RateEvidence { role: Ir, decision: ProbeAdmitted, deltas: 5, probe_deltas: None, offset_us: 30, elapsed_us: 40, parked_startup_buffers: None }";
            assert_eq!(
                output.lines().filter(|line| *line == rate_line).count(),
                usize::from(schema >= V6_TRACE_SCHEMA_VERSION),
                "{output}"
            );
        }
    }

    #[test]
    fn explanation_suppresses_clipping_for_ambiguous_operation_groups() {
        use OperationClass::{Authentication, Status};

        let complete = || TraceEventKind::Shared {
            transition: ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Completed,
            },
        };
        let late_record = || TraceEventKind::StageTiming {
            stage: TraceStage::CameraOpen,
            elapsed_us: 1,
        };
        for (label, extras) in [
            ("mixed operation classes", vec![(1, Status, late_record())]),
            (
                "record after completion",
                vec![
                    (1, Authentication, complete()),
                    (1, Authentication, late_record()),
                ],
            ),
            (
                "repeated completion",
                vec![
                    (1, Authentication, complete()),
                    (1, Authentication, complete()),
                ],
            ),
            (
                "one completion at the end",
                vec![(2, Authentication, complete())],
            ),
        ] {
            let mut records = vec![
                (1, Authentication, clipping_decision(&[(0.2, Some(0.1))])),
                (2, Authentication, clipping_decision(&[(0.1, Some(0.1))])),
                (3, Status, clipping_decision(&[(0.9, Some(0.1))])),
            ];
            let control = label == "one completion at the end";
            records.extend(extras);
            let output = explain_clipping_fixture(CURRENT_TRACE_SCHEMA_VERSION, records);
            let summaries: Vec<_> = output
                .lines()
                .filter(|line| line.contains("IR face-region washout:"))
                .collect();
            let mut expected = vec![if control {
                "  IR face-region washout: recorded clipping values did not exceed their recorded limits; exposure response: no application observed in this window"
            } else {
                "  IR face-region washout: recorded clipping values did not exceed their recorded limits; exposure response: no application observed in this window (incomplete operation)"
            }];
            if control {
                expected.insert(0, "  IR face-region washout: saturation observed above the recorded limit; exposure response: no application observed in this window (incomplete operation)");
            }
            assert_eq!(summaries, expected, "{label}:\n{output}");
            assert!(output.contains("Operation 03030303030303030303030303030303 (Status)"));
            assert_eq!(
                output.matches("Decision {").count(),
                3,
                "{label}:\n{output}"
            );
            assert!(output.contains("[terminal]"), "{label}:\n{output}");
        }
    }

    fn clipping_decision(fractions: &[(f64, Option<f64>)]) -> TraceEventKind {
        clipping_decision_with_verdict(
            irlume_common::diagnostics::TraceVerdict::Uncertain,
            fractions,
        )
    }

    fn clipping_decision_with_verdict(
        verdict: irlume_common::diagnostics::TraceVerdict,
        fractions: &[(f64, Option<f64>)],
    ) -> TraceEventKind {
        use irlume_common::diagnostics::{TraceMeasurement, TraceMetric};
        TraceEventKind::Decision {
            verdict,
            measurements: fractions
                .iter()
                .map(|&(value, limit)| {
                    TraceMeasurement::new(TraceMetric::IrSaturatedFraction, value, limit).unwrap()
                })
                .collect(),
        }
    }

    fn explain_clipping_fixture(
        schema: u32,
        records: Vec<(u8, OperationClass, TraceEventKind)>,
    ) -> String {
        let (dir, _sandbox) = sandbox("ir-washout");
        let path = dir.join("trace.jsonl");
        write_clipping_fixture(&path, schema, records);
        explain(&path, None).unwrap()
    }

    fn write_clipping_fixture(
        path: &Path,
        schema: u32,
        records: Vec<(u8, OperationClass, TraceEventKind)>,
    ) {
        let started = TraceEventKind::TraceStarted {
            limits: TraceLimits::bounded(60_000),
            warning: TraceWarning::PrivilegedDiagnosticOracle,
        };
        let finished = TraceEventKind::Finished {
            outcome: CategoricalOutcome::Completed,
        };
        let mut bytes = Vec::new();
        for (sequence, (id, operation, event)) in [(9, OperationClass::Lifecycle, started)]
            .into_iter()
            .chain(records)
            .chain([(9, OperationClass::Lifecycle, finished)])
            .enumerate()
        {
            let terminal = matches!(event, TraceEventKind::Finished { .. });
            let mut record = fixture_record(sequence as u64, event, terminal);
            record.trace_schema = schema;
            record.operation_id = OperationId::from_bytes([id; 16]);
            record.operation = operation;
            serde_json::to_writer(&mut bytes, &record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn explanation_export_omits_only_summaries_to_fit_and_preflights_the_timeline() {
        let (dir, _sandbox) = sandbox("explain-export-limit");
        let path = dir.join("trace.jsonl");
        write_clipping_fixture(
            &path,
            CURRENT_TRACE_SCHEMA_VERSION,
            vec![(
                1,
                OperationClass::Authentication,
                clipping_decision(&[(0.2, Some(0.1))]),
            )],
        );
        let full = explain(&path, None).unwrap();
        let timeline = full.replace(
            "  IR face-region washout: saturation observed above the recorded limit; exposure response: no application observed in this window (incomplete operation)\n",
            "",
        );
        assert!(timeline.len() < full.len());

        for (name, cap, expected) in [
            ("full.txt", full.len(), &full),
            ("one-over.txt", full.len() - 1, &timeline),
            ("timeline.txt", timeline.len(), &timeline),
        ] {
            let output = dir.join(name);
            let cap = u64::try_from(cap).unwrap();
            assert_eq!(
                explain(&path, Some((&output, cap))).unwrap(),
                format!("Trace explanation created: {}\n", output.display())
            );
            assert_eq!(std::fs::read_to_string(&output).unwrap(), *expected);
            assert_eq!(
                output.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let files = || -> std::collections::BTreeSet<_> {
            std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect()
        };
        let before = files();
        let refused = dir.join("refused.txt");
        let cap = u64::try_from(timeline.len() - 1).unwrap();
        assert_eq!(
            explain(&path, Some((&refused, cap))).unwrap_err(),
            format!("{}: artifact byte limit exceeded", refused.display())
        );
        assert_eq!(files(), before);
    }

    #[test]
    fn bounded_reader_rejects_truncation_and_oversize() {
        let mut truncated = BufReader::new(&b"{}"[..]);
        assert!(read_bounded_line(&mut truncated, 8).is_err());
        let mut oversized = BufReader::new(&b"123456789\n"[..]);
        assert!(read_bounded_line(&mut oversized, 8).is_err());
    }

    #[test]
    fn subscription_setup_connection_failure_leaves_no_empty_partial() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("setup-unavailable");
        let target = dir.join("capture.jsonl");
        let unrelated = dir.join("untouched.txt");
        std::fs::write(&unrelated, b"keep").unwrap();
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", dir.join("absent.sock"));
        let result = record(&target, Duration::from_millis(10));
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        assert!(result.unwrap_err().contains("connect:"));
        assert!(!target.exists());
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"keep");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn subscription_setup_response_failures_leave_no_empty_partials() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut invalid_limits = TraceLimits::bounded(10);
        invalid_limits.max_bytes = 0;
        let cases = [
            (
                "busy",
                serde_json::to_vec(&Response::Error(
                    "a diagnostic trace is already active".into(),
                ))
                .unwrap(),
                "already active",
            ),
            (
                "refused",
                serde_json::to_vec(&Response::Error("trace record requires root".into())).unwrap(),
                "requires root",
            ),
            ("closed", Vec::new(), "closed before accepting"),
            (
                "malformed",
                b"{invalid}".to_vec(),
                "invalid daemon response",
            ),
            (
                "invalid-limits",
                serde_json::to_vec(&Response::TraceAccepted {
                    limits: invalid_limits,
                })
                .unwrap(),
                "invalid daemon limits",
            ),
        ];
        let mut leftovers = Vec::new();
        for (label, mut reply, expected_error) in cases {
            let (dir, _sandbox) = sandbox(label);
            let socket = dir.join("daemon.sock");
            let target = dir.join("capture.jsonl");
            let unrelated = dir.join("untouched.txt");
            std::fs::write(&unrelated, b"keep").unwrap();
            if !reply.is_empty() {
                reply.push(b'\n');
            }
            let listener = UnixListener::bind(&socket).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut request)
                    .unwrap();
                assert!(matches!(
                    serde_json::from_str::<Request>(&request).unwrap(),
                    Request::TraceSubscribe { .. }
                ));
                stream.write_all(&reply).unwrap();
            });
            let previous = std::env::var_os("IRLUME_SOCKET");
            std::env::set_var("IRLUME_SOCKET", &socket);
            let result = record(&target, Duration::from_millis(10));
            match previous {
                Some(value) => std::env::set_var("IRLUME_SOCKET", value),
                None => std::env::remove_var("IRLUME_SOCKET"),
            }
            server.join().unwrap();
            assert!(result.unwrap_err().contains(expected_error), "{label}");
            assert!(!target.exists(), "{label}");
            assert_eq!(std::fs::read(&unrelated).unwrap(), b"keep");
            let partials: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name.to_string_lossy().contains(".partial."))
                .collect();
            if !partials.is_empty() {
                leftovers.push((label, partials));
            }
        }
        assert!(
            leftovers.is_empty(),
            "setup failures left partials: {leftovers:?}"
        );
    }

    #[test]
    fn subscription_setup_cleanup_failure_reports_the_original_error_and_partial_path() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("setup-cleanup-error");
        let socket = dir.join("daemon.sock");
        let target = dir.join("capture.jsonl");
        let fixture_dir = dir.clone();
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut request)
                .unwrap();
            let partial = std::fs::read_dir(&fixture_dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .contains(".partial.")
                })
                .unwrap();
            // A directory makes unlink fail independently of the test UID.
            std::fs::rename(&partial, fixture_dir.join("original-empty-partial")).unwrap();
            std::fs::create_dir(&partial).unwrap();
            std::fs::write(partial.join("untouched.txt"), b"keep").unwrap();
            serde_json::to_writer(&mut stream, &Response::Error("fixture refusal".into())).unwrap();
            stream.write_all(b"\n").unwrap();
            partial
        });
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let result = record(&target, Duration::from_millis(10));
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let partial = server.join().unwrap();
        let error = result.unwrap_err();
        assert!(error.contains("fixture refusal"));
        assert!(error.contains("failed to remove empty partial"));
        assert!(error.contains(&partial.display().to_string()));
        assert_eq!(
            std::fs::read(partial.join("untouched.txt")).unwrap(),
            b"keep"
        );
        assert!(!target.exists());
    }

    #[test]
    fn invalid_artifact_storage_is_refused_before_trace_subscription() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("storage-before-subscribe");
        let socket = dir.join("daemon.sock");
        let invalid_parent = dir.join("not-a-directory");
        std::fs::write(&invalid_parent, b"synthetic").unwrap();
        let target = invalid_parent.join("capture.jsonl");
        let listener = UnixListener::bind(&socket).unwrap();
        let (observed, observation) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let Request::TraceSubscribe { duration_ms, .. } = serde_json::from_str(&line).unwrap()
            else {
                panic!("expected the controlled subscription fixture");
            };
            observed.send(()).unwrap();
            serde_json::to_writer(
                &mut stream,
                &Response::TraceAccepted {
                    limits: TraceLimits::bounded(1000),
                },
            )
            .unwrap();
            stream.write_all(b"\n").unwrap();
            duration_ms
        });
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let result = record(&target, Duration::from_millis(1000));
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        // Release the fixture if the recorder correctly made no connection.
        // Zero identifies this cleanup request, not the recorder's 1000 ms.
        let mut cleanup = if observation.try_recv().is_err() {
            Some(std::os::unix::net::UnixStream::connect(&socket).unwrap())
        } else {
            None
        };
        if let Some(stream) = cleanup.as_mut() {
            serde_json::to_writer(
                &mut *stream,
                &Request::TraceSubscribe {
                    duration_ms: 0,
                    trace_schema: None,
                },
            )
            .unwrap();
            stream.write_all(b"\n").unwrap();
        }
        let observed_duration = server.join().unwrap();
        assert!(result.unwrap_err().contains(&target.display().to_string()));
        assert_eq!(
            observed_duration, 0,
            "recorder subscribed before checking storage"
        );
    }

    #[test]
    fn complete_trace_is_published_mode_0600_and_parseable() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("publish");
        let socket = dir.join("daemon.sock");
        let target = dir.join("capture.jsonl");
        let limits = TraceLimits::bounded(10);
        let records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || serve_fixture(listener, limits, records));
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let published = record(&target, Duration::from_millis(10)).unwrap();
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        server.join().unwrap();

        assert_eq!(published, target);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let parsed =
            parse_trace(BufReader::new(std::fs::File::open(target).unwrap()), limits).unwrap();
        assert_eq!(parsed.records().len(), 2);
    }

    #[test]
    fn a_smaller_daemon_byte_limit_is_enforced_before_persisting_records() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("negotiated-byte-limit");
        let socket = dir.join("daemon.sock");
        let target = dir.join("capture.jsonl");
        let mut limits = TraceLimits::bounded(10);
        limits.max_bytes = 128;
        let started = fixture_record(
            0,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        );
        assert!(serde_json::to_vec(&started).unwrap().len() > 128);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || serve_fixture(listener, limits, vec![started]));
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let result = record(&target, Duration::from_millis(10));
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        server.join().unwrap();
        assert!(result
            .unwrap_err()
            .contains("trace exceeds its bounded limits"));
        assert!(!target.exists());
        let partials: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".partial."))
            .collect();
        assert_eq!(partials.len(), 1);
        assert_eq!(partials[0].metadata().unwrap().len(), 0);
    }

    #[test]
    fn disconnect_without_terminal_keeps_partial_and_never_publishes_final() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (dir, _sandbox) = sandbox("partial");
        let socket = dir.join("daemon.sock");
        let target = dir.join("capture.jsonl");
        let limits = TraceLimits::bounded(10);
        let records = vec![fixture_record(
            0,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        )];
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || serve_fixture(listener, limits, records));
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let error = record(&target, Duration::from_millis(10)).unwrap_err();
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        server.join().unwrap();

        assert!(error.contains("without a terminal record"));
        assert!(!target.exists());
        let partials = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".partial."))
            .count();
        assert_eq!(partials, 1);
    }

    #[test]
    fn new_recorder_accepts_legacy_daemon_and_current_daemon_streams() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for schema in [1, CURRENT_TRACE_SCHEMA_VERSION] {
            let (dir, _sandbox) = sandbox("negotiated");
            let socket = dir.join("daemon.sock");
            let target = dir.join("capture.jsonl");
            let limits = TraceLimits::bounded(10);
            let mut records = vec![
                fixture_record(
                    0,
                    TraceEventKind::TraceStarted {
                        limits,
                        warning: TraceWarning::PrivilegedDiagnosticOracle,
                    },
                    false,
                ),
                fixture_record(
                    1,
                    TraceEventKind::Finished {
                        outcome: CategoricalOutcome::Completed,
                    },
                    true,
                ),
            ];
            for record in &mut records {
                record.trace_schema = schema;
            }
            let listener = UnixListener::bind(&socket).unwrap();
            let server = std::thread::spawn(move || serve_fixture(listener, limits, records));
            let previous = std::env::var_os("IRLUME_SOCKET");
            std::env::set_var("IRLUME_SOCKET", &socket);
            let published = record(&target, Duration::from_millis(10));
            match previous {
                Some(value) => std::env::set_var("IRLUME_SOCKET", value),
                None => std::env::remove_var("IRLUME_SOCKET"),
            }
            server.join().unwrap();
            assert_eq!(published.unwrap(), target);
            let parsed = parse_trace(
                BufReader::new(std::fs::File::open(&target).unwrap()),
                limits,
            )
            .unwrap();
            assert!(parsed
                .records()
                .iter()
                .all(|record| record.trace_schema == schema));
            assert!(render_timeline(parsed.records(), true)
                .starts_with(&format!("Irlume diagnostic trace schema {schema}\n")));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn invalid_version_stream_never_publishes_or_persists_the_bad_record() {
        use irlume_common::diagnostics::TraceRefusalReason;
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for mislabeled_event in [false, true] {
            let (dir, _sandbox) = sandbox("schema-refusal");
            let socket = dir.join("daemon.sock");
            let target = dir.join("capture.jsonl");
            let limits = TraceLimits::bounded(10);
            let mut started = fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            );
            started.trace_schema = 1;
            let mut invalid = fixture_record(
                1,
                if mislabeled_event {
                    TraceEventKind::AuthenticationRefusal {
                        reason: TraceRefusalReason::RgbPadPending,
                    }
                } else {
                    TraceEventKind::Finished {
                        outcome: CategoricalOutcome::Completed,
                    }
                },
                !mislabeled_event,
            );
            invalid.trace_schema = if mislabeled_event {
                1
            } else {
                CURRENT_TRACE_SCHEMA_VERSION
            };
            let listener = UnixListener::bind(&socket).unwrap();
            let server =
                std::thread::spawn(move || serve_fixture(listener, limits, vec![started, invalid]));
            let previous = std::env::var_os("IRLUME_SOCKET");
            std::env::set_var("IRLUME_SOCKET", &socket);
            let result = record(&target, Duration::from_millis(10));
            match previous {
                Some(value) => std::env::set_var("IRLUME_SOCKET", value),
                None => std::env::remove_var("IRLUME_SOCKET"),
            }
            server.join().unwrap();
            assert!(result.unwrap_err().contains("unsupported trace schema"));
            assert!(!target.exists());
            let partial = std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .find(|entry| entry.file_name().to_string_lossy().contains(".partial."))
                .unwrap();
            let bytes = std::fs::read_to_string(partial.path()).unwrap();
            assert_eq!(
                bytes.lines().count(),
                1,
                "only validated records may be persisted"
            );
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn explanation_renders_refusal_and_stage_labels_without_raw_reason_text() {
        use irlume_common::diagnostics::{TraceRefusalReason, TraceStage};
        let records = vec![
            fixture_record(
                0,
                TraceEventKind::AuthenticationRefusal {
                    reason: TraceRefusalReason::RgbPadPending,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IdentityInference,
                    elapsed_us: 12,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::StageTiming {
                    stage: TraceStage::StreamOwnerRelease,
                    elapsed_us: 13,
                },
                false,
            ),
        ];
        let rendered = render_timeline(&records, true);
        assert!(rendered.starts_with(&format!(
            "Irlume diagnostic trace schema {TRACE_SCHEMA_VERSION}\n"
        )));
        assert!(rendered.contains("AuthenticationRefusal { reason: RgbPadPending }"));
        assert!(rendered.contains("IdentityInference"));
        assert!(rendered.contains("StreamOwnerRelease"));
    }

    /// `irlume trace explain` reads a schema 5 file with the sequential
    /// The analyze projection reports the union/residual decomposition the
    /// sequential-path timing attribution needs (#856): interval union so a
    /// nested GroupedEvaluation cannot double count, residual gaps named by
    /// their bordering stages, the sequential envelope, and each
    /// Finalization paired with the stages it contains.
    #[test]
    fn analyze_pairs_finalization_and_reports_union_residual_and_gaps() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, OperationId, TraceStage,
        };
        let stage_record =
            |sequence: u64, monotonic_us: u64, stage: TraceStage, elapsed_us: u64| {
                let mut record = fixture_record(
                    sequence,
                    TraceEventKind::StageTiming { stage, elapsed_us },
                    false,
                );
                record.monotonic_us = monotonic_us;
                record
            };
        // Production shape: a control operation carries the stream's
        // TraceStarted and terminal Finished (no stages, never an
        // OperationFinished), the timed work operation carries the schedule
        // evidence, its stages and its completion, and a second timed
        // operation runs the concurrent schedule.
        let control = |sequence: u64, event: TraceEventKind, monotonic_us: u64, terminal: bool| {
            let mut record = fixture_record(sequence, event, terminal);
            record.monotonic_us = monotonic_us;
            record.operation_id = OperationId::from_bytes([9; 16]);
            record
        };
        let mut records = vec![control(
            0,
            TraceEventKind::TraceStarted {
                limits: TraceLimits::bounded(1_000),
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            0,
            false,
        )];
        let schedule = |sequence: u64, monotonic_us: u64, sequential: bool| {
            let mut record = fixture_record(
                sequence,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: if sequential {
                            CaptureSchedule::Sequential
                        } else {
                            CaptureSchedule::Concurrent
                        },
                        source: CaptureScheduleSource::SequentialDefault,
                    },
                },
                false,
            );
            record.monotonic_us = monotonic_us;
            record
        };
        records.push(schedule(1, 5_000, true));
        // Interval plan (us): nesting GroupedEvaluation inside Finalization
        // must not double count in the union, and the deliberate gaps must
        // surface as residual attributed to their bordering stages.
        records.extend([
            stage_record(2, 100_000, TraceStage::CameraOpen, 98_000),
            // Generic sequential captures: plain RgbCapture/IrCapture stages
            // under a sequential schedule join the envelope.
            stage_record(3, 140_000, TraceStage::RgbCapture, 20_000),
            stage_record(4, 160_000, TraceStage::IrCapture, 10_000),
            stage_record(5, 200_000, TraceStage::EnrollmentLoad, 38_000),
            stage_record(6, 250_000, TraceStage::SequentialRgbStart, 2_000),
            stage_record(7, 350_000, TraceStage::SequentialRgbSample, 90_000),
            stage_record(8, 360_000, TraceStage::SequentialRgbSample, 10_000),
            stage_record(9, 365_000, TraceStage::SequentialRgbRelease, 5_000),
            stage_record(10, 480_000, TraceStage::SequentialIrStart, 100_000),
            stage_record(11, 500_000, TraceStage::SequentialIrSample, 20_000),
            stage_record(12, 506_000, TraceStage::SequentialIrRelease, 6_000),
            stage_record(13, 540_000, TraceStage::GroupedEvaluation, 10_000),
            stage_record(14, 560_000, TraceStage::Finalization, 30_000),
            // An end-to-end stage spanning nearly the whole operation: the
            // sequential envelope must still exclude it, and the trailing
            // edge gap must name it as the block's end stage, not the last
            // sequential stage appended inside it.
            stage_record(15, 565_000, TraceStage::EngineAuthenticate, 555_000),
        ]);
        let mut operation_finished = fixture_record(
            16,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed,
                },
            },
            false,
        );
        operation_finished.monotonic_us = 568_000;
        records.push(operation_finished);
        // A concurrent-schedule operation: its RgbCapture/IrCapture stay out
        // of the sequential envelope.
        records.push(schedule(17, 9_000, false));
        records.last_mut().unwrap().operation_id = OperationId::from_bytes([5; 16]);
        for (sequence, monotonic_us, stage, elapsed_us) in [
            (18_u64, 12_000_u64, TraceStage::RgbCapture, 2_000_u64),
            (19, 14_000, TraceStage::IrCapture, 1_000),
        ] {
            let mut record = stage_record(sequence, monotonic_us, stage, elapsed_us);
            record.operation_id = OperationId::from_bytes([5; 16]);
            records.push(record);
        }
        let mut concurrent_finished = fixture_record(
            20,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed,
                },
            },
            false,
        );
        concurrent_finished.monotonic_us = 15_000;
        concurrent_finished.operation_id = OperationId::from_bytes([5; 16]);
        records.push(concurrent_finished);
        // A fallback operation: the concurrent attempt's captures precede
        // the fallback marker, the sequential retry's follow it - only the
        // retry joins the envelope.
        let fallback_op = |sequence: u64, event: TraceEventKind| {
            let mut record = fixture_record(sequence, event, false);
            record.operation_id = OperationId::from_bytes([3; 16]);
            record
        };
        // The production fallback shape: a Concurrent schedule was selected
        // first, its pair failed, and the retry after the marker runs
        // sequentially.
        let mut concurrent_selected = schedule(21, 200_000, false);
        concurrent_selected.operation_id = OperationId::from_bytes([3; 16]);
        records.push(concurrent_selected);
        let (mut r, mut i) = (
            fallback_op(
                22,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 30_000,
                },
            ),
            fallback_op(
                23,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrCapture,
                    elapsed_us: 25_000,
                },
            ),
        );
        r.monotonic_us = 230_000;
        i.monotonic_us = 235_000;
        records.push(r);
        records.push(i);
        let mut marker = fallback_op(
            24,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                },
            },
        );
        marker.monotonic_us = 236_000;
        records.push(marker);
        let (mut r, mut i) = (
            fallback_op(
                25,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 20_000,
                },
            ),
            fallback_op(
                26,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrCapture,
                    elapsed_us: 15_000,
                },
            ),
        );
        r.monotonic_us = 260_000;
        i.monotonic_us = 280_000;
        records.push(r);
        records.push(i);
        let mut fallback_finished = fallback_op(
            27,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed,
                },
            },
        );
        fallback_finished.monotonic_us = 285_000;
        records.push(fallback_finished);
        // An unknown-schedule operation: generic captures with no schedule
        // or fallback marker (recording began after the marker).
        let unknown_op = |sequence: u64, event: TraceEventKind| {
            let mut record = fixture_record(sequence, event, false);
            record.operation_id = OperationId::from_bytes([1; 16]);
            record
        };
        let (mut r, mut i) = (
            unknown_op(
                28,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 40_000,
                },
            ),
            unknown_op(
                29,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrCapture,
                    elapsed_us: 30_000,
                },
            ),
        );
        r.monotonic_us = 340_000;
        i.monotonic_us = 380_000;
        records.push(r);
        records.push(i);
        let mut unknown_finished = unknown_op(
            30,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed,
                },
            },
        );
        unknown_finished.monotonic_us = 385_000;
        records.push(unknown_finished);
        records.push(control(
            31,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            570_000,
            true,
        ));
        let (dir, _sandbox) = sandbox("analyze-v5");
        let path = dir.join("trace.jsonl");
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&path, bytes).unwrap();

        let rendered = analyze(&path).unwrap();
        // The work operation's span runs from the earliest reconstructed
        // interval start (2_000) to its OperationFinished (568_000).
        assert!(rendered.contains("span_us=566000"), "{rendered}");
        // The EngineAuthenticate end-to-end interval merges everything into
        // one block [2_000, 565_000]; the nested GroupedEvaluation still
        // counts once inside it.
        assert!(rendered.contains("stage_union_us=563000"), "{rendered}");
        assert!(rendered.contains("residual_us=3000"), "{rendered}");
        // The sequential envelope: the Sequential* intervals plus the plain
        // RgbCapture/IrCapture the sequential schedule covers, never the
        // end-to-end block that contains them.
        assert!(
            rendered.contains("sequential_union_us=263000"),
            "{rendered}"
        );
        // The concurrent-schedule operation's captures stay excluded.
        assert!(rendered.contains("sequential_union_us=0"), "{rendered}");
        // The fallback operation's envelope covers only the retry after the
        // fallback marker (20_000 + 15_000), not the discarded concurrent
        // attempt before it (30_000 + 25_000).
        assert!(rendered.contains("sequential_union_us=35000"), "{rendered}");
        assert!(
            !rendered.contains("sequential_union_us=55000"),
            "{rendered}"
        );
        // The unknown-schedule operation reports an unavailable projection,
        // not a zero that would read as a concurrent pair.
        assert!(
            rendered.contains("sequential_union_us=unavailable"),
            "{rendered}"
        );
        // The control group records no stages and is never refused.
        assert!(rendered.contains("no stage timings"), "{rendered}");
        assert!(!rendered.contains("cut off"), "{rendered}");
        // Finalization pairing names the evaluation it contains.
        assert!(
            rendered.contains("finalization_us=30000 contains=GroupedEvaluation"),
            "{rendered}"
        );
        // Edge gaps are listed and attributed: the leading edge names the
        // block's start stage, and the trailing edge names the stage whose
        // end forms the block boundary (EngineAuthenticate, not the last
        // sequential stage appended inside it).
        // The concurrent operation's leading edge (schedule record at 9_000
        // before its first capture interval at 10_000) is listed too.
        assert!(
            rendered.contains("gap_us=1000 after operation-start before RgbCapture"),
            "{rendered}"
        );
        assert!(
            rendered.contains("gap_us=3000 after EngineAuthenticate before operation-end"),
            "{rendered}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn analyze_handles_deferred_sequential_ir_release_after_grouped_evaluation() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, OperationId, TraceStage,
        };
        let stage_record =
            |sequence: u64, monotonic_us: u64, stage: TraceStage, elapsed_us: u64| {
                let mut record = fixture_record(
                    sequence,
                    TraceEventKind::StageTiming { stage, elapsed_us },
                    false,
                );
                record.monotonic_us = monotonic_us;
                record
            };
        let control = |sequence: u64, event: TraceEventKind, monotonic_us: u64, terminal: bool| {
            let mut record = fixture_record(sequence, event, terminal);
            record.monotonic_us = monotonic_us;
            record.operation_id = OperationId::from_bytes([9; 16]);
            record
        };
        let mut sched = fixture_record(
            1,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::CaptureScheduleSelected {
                    schedule: CaptureSchedule::Sequential,
                    source: CaptureScheduleSource::SequentialDefault,
                },
            },
            false,
        );
        sched.monotonic_us = 1_000;
        let mut finished = fixture_record(
            10,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Completed,
                },
            },
            false,
        );
        finished.monotonic_us = 560_000;
        let records = vec![
            control(
                0,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(1_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                0,
                false,
            ),
            sched,
            stage_record(2, 100_000, TraceStage::SequentialRgbStart, 10_000),
            stage_record(3, 200_000, TraceStage::SequentialRgbSample, 100_000),
            stage_record(4, 210_000, TraceStage::SequentialRgbRelease, 10_000),
            stage_record(5, 310_000, TraceStage::SequentialIrStart, 100_000),
            stage_record(6, 400_000, TraceStage::SequentialIrSample, 90_000),
            stage_record(7, 450_000, TraceStage::GroupedEvaluation, 50_000),
            stage_record(8, 550_000, TraceStage::SequentialIrRelease, 100_000),
            stage_record(9, 555_000, TraceStage::Finalization, 5_000),
            finished,
            control(
                11,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                565_000,
                true,
            ),
        ];
        let (dir, _sandbox) = sandbox("analyze-v5-deferred-ir");
        let path = dir.join("trace.jsonl");
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&path, bytes).unwrap();
        let rendered = analyze(&path).unwrap();
        assert!(
            rendered.contains("sequential_union_us=410000"),
            "{rendered}"
        );
        assert!(
            rendered.contains("finalization_us=5000 contains=-"),
            "{rendered}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn issue1150_capture_less_operation_has_a_zero_sequential_envelope() {
        let records = [
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::QueueWait,
                    elapsed_us: 100,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::EngineAuthenticate,
                    elapsed_us: 500,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
                false,
            ),
        ];

        let rendered = render_analysis(&records);
        assert!(rendered.contains("sequential_union_us=0\n"), "{rendered}");
        assert!(!rendered.contains("unavailable"), "{rendered}");
    }

    #[test]
    fn issue1150_later_schedule_does_not_classify_initial_unknown_captures() {
        use irlume_common::diagnostics::CaptureScheduleSource;

        for schedule in [CaptureSchedule::Concurrent, CaptureSchedule::Sequential] {
            let records = [
                fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::RgbCapture,
                        elapsed_us: 500,
                    },
                    false,
                ),
                fixture_record(
                    1,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::IrCapture,
                        elapsed_us: 500,
                    },
                    false,
                ),
                fixture_record(
                    2,
                    TraceEventKind::Shared {
                        transition: ShareSafeEventKind::CaptureScheduleSelected {
                            schedule,
                            source: CaptureScheduleSource::StoredQualification,
                        },
                    },
                    false,
                ),
                fixture_record(
                    3,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::RgbCapture,
                        elapsed_us: 500,
                    },
                    false,
                ),
                fixture_record(
                    4,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::IrCapture,
                        elapsed_us: 500,
                    },
                    false,
                ),
                fixture_record(
                    5,
                    TraceEventKind::Shared {
                        transition: ShareSafeEventKind::OperationFinished {
                            outcome: CategoricalOutcome::Completed,
                        },
                    },
                    false,
                ),
            ];

            let rendered = render_analysis(&records);
            let envelope = rendered
                .lines()
                .find(|line| line.trim_start().starts_with("sequential_union_us="))
                .unwrap();
            assert!(
                envelope.contains("=unavailable"),
                "{schedule:?}: {rendered}"
            );

            // An empty initial sentinel is not uncertainty. Once those
            // unclassified captures are absent, the known segment is numeric.
            let known = render_analysis(&records[2..]);
            let expected = if schedule == CaptureSchedule::Sequential {
                1_000
            } else {
                0
            };
            assert!(
                known.contains(&format!("sequential_union_us={expected}\n")),
                "{schedule:?}: {known}"
            );
        }
    }

    #[test]
    fn analyze_derives_partial_operation_spans_from_reconstructed_starts() {
        use irlume_common::diagnostics::TraceStage;
        // Recording began mid-operation: the first record is a stage whose
        // interval started before it. The span must start at the
        // reconstructed start so the union never exceeds the span.
        let mut records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(60_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 50_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 10_000,
                },
                false,
            ),
            fixture_record(
                3,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                4,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let times = [100_000_u64, 100_000, 115_000, 118_000, 120_000];
        for (record, time) in records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        // The stream's start and terminal records belong to the trace's control
        // group, not this operation.
        records[0].operation_id = irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
        records.last_mut().unwrap().operation_id =
            irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
        let (dir, _sandbox) = sandbox("analyze-partial");
        let path = dir.join("trace.jsonl");
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&path, bytes).unwrap();
        let rendered = analyze(&path).unwrap();
        // Span from the reconstructed CameraOpen start (50_000) to the
        // operation's completion (118_000); the stream terminal belongs to
        // the control group. Union 60_000; both gaps listed.
        assert!(rendered.contains("span_us=68000"), "{rendered}");
        assert!(rendered.contains("stage_union_us=60000"), "{rendered}");
        assert!(rendered.contains("residual_us=8000"), "{rendered}");
        assert!(
            rendered.contains("gap_us=5000 after CameraOpen before Finalization"),
            "{rendered}"
        );
        assert!(
            rendered.contains("gap_us=3000 after Finalization before operation-end"),
            "{rendered}"
        );
        // A capture route ran (Finalization) without schedule evidence or
        // capture records: the sequential envelope is unavailable, not 0.
        assert!(
            rendered.contains("sequential_union_us=unavailable"),
            "{rendered}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn analyze_refuses_dropped_events_and_older_schemas() {
        use irlume_common::diagnostics::{TraceStage, V4_TRACE_SCHEMA_VERSION};
        // A legacy-schema trace whose stages all predate the sequential
        // vocabulary parses cleanly, but the envelope projection refuses it:
        // a zero sequential envelope would read as "no sequential capture".
        let mut records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(60_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        records[0].operation_id = irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
        for record in &mut records {
            record.trace_schema = V4_TRACE_SCHEMA_VERSION;
        }
        // Every sub-fixture's stream control records belong to the trace's
        // control group, matching production traces.
        let write = |path: &Path, records: &mut Vec<TraceRecord>| {
            if !matches!(
                records.first().map(|r| &r.event),
                Some(TraceEventKind::TraceStarted { .. })
            ) {
                let mut start = fixture_record(
                    0,
                    TraceEventKind::TraceStarted {
                        limits: TraceLimits::bounded(60_000),
                        warning: TraceWarning::PrivilegedDiagnosticOracle,
                    },
                    false,
                );
                if let Some(first) = records.first() {
                    start.trace_schema = first.trace_schema;
                    start.monotonic_us = first.monotonic_us;
                }
                records.insert(0, start);
                for (seq, record) in records.iter_mut().enumerate() {
                    record.sequence = seq as u64;
                }
            }
            records[0].operation_id = irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
            records.last_mut().unwrap().operation_id =
                irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
            let mut bytes = Vec::new();
            for record in records.iter() {
                serde_json::to_writer(&mut bytes, record).unwrap();
                bytes.push(b'\n');
            }
            std::fs::write(path, bytes).unwrap();
        };
        let (dir, _sandbox) = sandbox("analyze-refusals");
        let older = dir.join("older.jsonl");
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&older, bytes).unwrap();
        let error = analyze(&older).unwrap_err();
        assert!(error.contains("requires schema"), "{error}");

        // Dropped events make every decomposition incomplete: refuse rather
        // than render authoritative-looking numbers.
        let dropped = dir.join("dropped.jsonl");
        let mut dropped_records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(60_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(1, TraceEventKind::EventsDropped { count: 3 }, false),
        ];
        dropped_records.push(fixture_record(
            2,
            TraceEventKind::StageTiming {
                stage: TraceStage::CameraOpen,
                elapsed_us: 1_000,
            },
            false,
        ));
        dropped_records.push(fixture_record(
            3,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));
        write(&dropped, &mut dropped_records);
        let error = analyze(&dropped).unwrap_err();
        assert!(error.contains("dropped 3 events"), "{error}");

        // Saturating accumulation: a maximal count followed by one more
        // marker must still refuse rather than wrap back under the
        // threshold in release builds.
        let wrapping = dir.join("wrapping.jsonl");
        let mut wrapping_records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(60_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(1, TraceEventKind::EventsDropped { count: u64::MAX }, false),
            fixture_record(2, TraceEventKind::EventsDropped { count: 1 }, false),
        ];
        wrapping_records.push(fixture_record(
            3,
            TraceEventKind::StageTiming {
                stage: TraceStage::CameraOpen,
                elapsed_us: 1_000,
            },
            false,
        ));
        wrapping_records.push(fixture_record(
            4,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));
        write(&wrapping, &mut wrapping_records);
        assert!(analyze(&wrapping).is_err(), "saturated sum must refuse");

        // At most one Finalization per operation: a second is structurally
        // impossible and the pairing stays linear, so the operation is
        // refused instead of rescanned.
        let doubled = dir.join("doubled.jsonl");
        let mut doubled_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                3,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                4,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        write(&doubled, &mut doubled_records);
        let rendered = analyze(&doubled).unwrap();
        assert!(
            rendered.contains("REFUSED: 2 Finalization records"),
            "{rendered}"
        );

        // A trace whose deadline expired mid-operation: the stream terminal
        // record is present, but the operation never finished, so its
        // envelope numbers must be refused rather than rendered.
        let cutoff = dir.join("cutoff.jsonl");
        let mut cutoff_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SequentialRgbSample,
                    elapsed_us: 5_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        write(&cutoff, &mut cutoff_records);
        let rendered = analyze(&cutoff).unwrap();
        assert!(
            rendered.contains("REFUSED: operation cut off before completion"),
            "{rendered}"
        );
        assert!(!rendered.contains("sequential_union_us"), "{rendered}");

        // Contiguous sequences with decreasing timestamps inside one
        // operation: the interval reconstruction must refuse rather than
        // render a union exceeding the span with a zeroed residual.
        let backwards = dir.join("backwards.jsonl");
        let mut backwards_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrCapture,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
        ];
        let times = [200_000_u64, 100_000, 100_000];
        for (record, time) in backwards_records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        backwards_records.push(fixture_record(
            3,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));
        backwards_records.last_mut().unwrap().monotonic_us = 100_000;
        write(&backwards, &mut backwards_records);
        let error = analyze(&backwards).unwrap_err();
        assert!(error.contains("not monotonic"), "{error}");

        // A capture route that ran entirely before the subscription: no
        // schedule marker and no capture record, but CaptureSetup and
        // Finalization say a capture route ran and went unobserved - the
        // envelope is unavailable, not a confident zero.
        let pre_sub = dir.join("pre-subscription.jsonl");
        let pre_sub_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CaptureSetup,
                    elapsed_us: 4_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 10_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                3,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let times = [100_000_u64, 110_000, 120_000, 120_000];
        let mut pre_sub_records = pre_sub_records;
        for (record, time) in pre_sub_records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        write(&pre_sub, &mut pre_sub_records);
        let rendered = analyze(&pre_sub).unwrap();
        assert!(
            rendered.contains(
                "sequential_union_us=unavailable (schedule or capture evidence predates recording)"
            ),
            "{rendered}"
        );

        // One operation id reused across operation classes: the ids name
        // different logical operations and must not be merged.
        let reused = dir.join("reused-id.jsonl");
        let mut reused_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        reused_records[1].operation = irlume_common::diagnostics::OperationClass::Status;
        let times = [100_000_u64, 110_000, 120_000];
        for (record, time) in reused_records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        write(&reused, &mut reused_records);
        let error = analyze(&reused).unwrap_err();
        assert!(
            error.contains("spans multiple operation classes"),
            "{error}"
        );

        // Same-class id reuse, and stages appended after a completion: the
        // earlier completion must not license one merged span.
        let trailing = dir.join("trailing.jsonl");
        let mut trailing_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrCapture,
                    elapsed_us: 2_000,
                },
                false,
            ),
            fixture_record(
                3,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let times = [100_000_u64, 105_000, 110_000, 120_000];
        for (record, time) in trailing_records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        write(&trailing, &mut trailing_records);
        let error = analyze(&trailing).unwrap_err();
        assert!(error.contains("records after its completion"), "{error}");

        let twice = dir.join("twice-finished.jsonl");
        let mut twice_records = vec![
            fixture_record(
                0,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            fixture_record(
                3,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let times = [100_000_u64, 105_000, 105_000, 120_000];
        for (record, time) in twice_records.iter_mut().zip(times) {
            record.monotonic_us = time;
        }
        write(&twice, &mut twice_records);
        let error = analyze(&twice).unwrap_err();
        assert!(error.contains("2 completion events"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Reads a schema-5 trace that exercises every sequential capture phase
    /// and the grouped evaluation, and refuses the same stages in a file
    /// labeled with an older schema.
    #[test]
    fn explain_reads_schema_5_sequential_capture_stages_and_refuses_them_below() {
        use irlume_common::diagnostics::{TraceStage, V4_TRACE_SCHEMA_VERSION};
        let stages = [
            TraceStage::SequentialRgbStart,
            TraceStage::SequentialRgbSample,
            TraceStage::SequentialRgbRelease,
            TraceStage::SequentialIrStart,
            TraceStage::SequentialIrSample,
            TraceStage::SequentialIrRelease,
            TraceStage::GroupedEvaluation,
        ];
        let limits = TraceLimits::bounded(1_000);
        let mut records = vec![fixture_record(
            0,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        )];
        for (index, stage) in stages.iter().enumerate() {
            records.push(fixture_record(
                index as u64 + 1,
                TraceEventKind::StageTiming {
                    stage: *stage,
                    elapsed_us: 1_000 * (index as u64 + 1),
                },
                false,
            ));
        }
        records.push(fixture_record(
            stages.len() as u64 + 1,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));
        let write = |path: &Path, records: &[TraceRecord]| {
            let mut bytes = Vec::new();
            for record in records {
                serde_json::to_writer(&mut bytes, record).unwrap();
                bytes.push(b'\n');
            }
            std::fs::write(path, bytes).unwrap();
        };
        let (dir, _sandbox) = sandbox("explain-v5");
        let current = dir.join("current.jsonl");
        write(&current, &records);
        let rendered = explain(&current, None).unwrap();
        assert!(rendered.starts_with(&format!(
            "Irlume diagnostic trace schema {CURRENT_TRACE_SCHEMA_VERSION}\n"
        )));
        for (index, stage) in stages.iter().enumerate() {
            assert!(
                rendered.contains(&format!(
                    "StageTiming {{ stage: {stage:?}, elapsed_us: {} }}",
                    1_000 * (index + 1)
                )),
                "{rendered}"
            );
        }

        for record in &mut records {
            record.trace_schema = V4_TRACE_SCHEMA_VERSION;
        }
        let older = dir.join("older.jsonl");
        write(&older, &records);
        assert!(explain(&older, None)
            .unwrap_err()
            .contains("unsupported trace schema"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn rate_evidence(
        role: irlume_common::diagnostics::CameraRoleLabel,
        decision: irlume_common::diagnostics::RateEvidenceDecision,
        deltas: u32,
        probe_deltas: Option<u32>,
        offset_us: u64,
        elapsed_us: u64,
    ) -> TraceEventKind {
        TraceEventKind::RateEvidence {
            role,
            decision,
            deltas,
            probe_deltas,
            offset_us,
            elapsed_us,
            parked_startup_buffers: None,
        }
    }

    /// `irlume trace explain` prints each stream's rate evidence under the
    /// pair fill it belongs to, with the decision, the delta counts and the
    /// stream's own timing, and refuses the same records in a file labeled
    /// with a schema that does not define them.
    #[test]
    fn explain_prints_each_streams_rate_evidence_and_refuses_it_below_schema_6() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, RateEvidenceDecision, V6_TRACE_SCHEMA_VERSION,
        };
        let limits = TraceLimits::bounded(1_000);
        let records = vec![
            fixture_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            fixture_record(
                1,
                TraceEventKind::StageTiming {
                    stage: TraceStage::StreamArm,
                    elapsed_us: 30_000,
                },
                false,
            ),
            fixture_record(
                2,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RateEstablishment,
                    elapsed_us: 8_417_000,
                },
                false,
            ),
            fixture_record(
                3,
                rate_evidence(
                    CameraRoleLabel::Rgb,
                    RateEvidenceDecision::FullWindow,
                    30,
                    None,
                    95,
                    8_390_000,
                ),
                false,
            ),
            fixture_record(
                4,
                rate_evidence(
                    CameraRoleLabel::Ir,
                    RateEvidenceDecision::FullWindow,
                    30,
                    None,
                    333_000,
                    2_010_000,
                ),
                false,
            ),
            fixture_record(
                5,
                rate_evidence(
                    CameraRoleLabel::Rgb,
                    RateEvidenceDecision::ProbeMissed,
                    30,
                    Some(15),
                    0,
                    8_390_000,
                ),
                false,
            ),
            fixture_record(
                6,
                rate_evidence(
                    CameraRoleLabel::Ir,
                    RateEvidenceDecision::ProbeAdmitted,
                    5,
                    None,
                    333_000,
                    340_000,
                ),
                false,
            ),
            fixture_record(
                7,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Denied,
                },
                true,
            ),
        ];
        let write = |path: &Path, records: &[TraceRecord]| {
            let mut bytes = Vec::new();
            for record in records {
                serde_json::to_writer(&mut bytes, record).unwrap();
                bytes.push(b'\n');
            }
            std::fs::write(path, bytes).unwrap();
        };
        let (dir, _sandbox) = sandbox("explain-v6");
        let current = dir.join("current.jsonl");
        write(&current, &records);
        let rendered = explain(&current, None).unwrap();
        assert!(rendered.starts_with(&format!(
            "Irlume diagnostic trace schema {CURRENT_TRACE_SCHEMA_VERSION}\n"
        )));
        let evidence_lines = [
            format!(
                "RateEvidence {{ role: {:?}, decision: {:?}, deltas: 30, probe_deltas: None, offset_us: 95, elapsed_us: 8390000, parked_startup_buffers: None }}",
                CameraRoleLabel::Rgb,
                RateEvidenceDecision::FullWindow
            ),
            format!(
                "RateEvidence {{ role: {:?}, decision: {:?}, deltas: 30, probe_deltas: None, offset_us: 333000, elapsed_us: 2010000, parked_startup_buffers: None }}",
                CameraRoleLabel::Ir,
                RateEvidenceDecision::FullWindow
            ),
            format!(
                "RateEvidence {{ role: {:?}, decision: {:?}, deltas: 30, probe_deltas: Some(15), offset_us: 0, elapsed_us: 8390000, parked_startup_buffers: None }}",
                CameraRoleLabel::Rgb,
                RateEvidenceDecision::ProbeMissed
            ),
            format!(
                "RateEvidence {{ role: {:?}, decision: {:?}, deltas: 5, probe_deltas: None, offset_us: 333000, elapsed_us: 340000, parked_startup_buffers: None }}",
                CameraRoleLabel::Ir,
                RateEvidenceDecision::ProbeAdmitted
            ),
        ];
        let block = rendered
            .find("  +      2000 us  #2  StageTiming { stage: RateEstablishment, elapsed_us: 8417000 }")
            .expect("the pair fill keeps its own block line");
        // Each record prints once, in file order, right after the block it
        // decomposes; nothing else in the timeline changes.
        let mut previous = block;
        for (record, line) in (3..7).zip(&evidence_lines) {
            let whole = format!("  +{:>10} us  #{record}  {line}", record * 1_000);
            let positions: Vec<_> = rendered
                .match_indices(&whole)
                .map(|(index, _)| index)
                .collect();
            assert_eq!(positions.len(), 1, "{rendered}");
            assert!(positions[0] > previous, "{rendered}");
            previous = positions[0];
        }
        assert_eq!(rendered.matches("RateEvidence {").count(), 4, "{rendered}");

        // Schema 6 accepts RateEvidence without parked_startup_buffers, and
        // refuses parked_startup_buffers: Some(_), which belongs to schema 7.
        let mut schema6_records = records.clone();
        for record in &mut schema6_records {
            record.trace_schema = V6_TRACE_SCHEMA_VERSION;
        }
        let schema6 = dir.join("schema-6.jsonl");
        write(&schema6, &schema6_records);
        let rendered6 = explain(&schema6, None).unwrap();
        assert!(rendered6.starts_with(&format!(
            "Irlume diagnostic trace schema {V6_TRACE_SCHEMA_VERSION}\n"
        )));

        let mut schema7_parked = records.clone();
        for record in &mut schema7_parked {
            record.trace_schema = irlume_common::diagnostics::V7_TRACE_SCHEMA_VERSION;
        }
        if let TraceEventKind::RateEvidence {
            parked_startup_buffers,
            ..
        } = &mut schema7_parked[4].event
        {
            *parked_startup_buffers = Some(2);
        }
        let parked7_path = dir.join("schema-7-parked.jsonl");
        write(&parked7_path, &schema7_parked);
        let rendered7_parked = explain(&parked7_path, None).unwrap();
        assert!(rendered7_parked.starts_with(&format!(
            "Irlume diagnostic trace schema {}\n",
            irlume_common::diagnostics::V7_TRACE_SCHEMA_VERSION
        )));
        assert!(
            rendered7_parked.contains("parked_startup_buffers: Some(2)"),
            "{rendered7_parked}"
        );

        let mut schema8_roi = records.clone();
        let finished_rec = schema8_roi.pop().unwrap();
        schema8_roi.push(fixture_record(
            7,
            TraceEventKind::StageTiming {
                stage: TraceStage::IrFaceRoiSettle,
                elapsed_us: 1_200_000,
            },
            false,
        ));
        schema8_roi.push(fixture_record(
            8,
            TraceEventKind::IrFaceRoi {
                outcome: irlume_common::diagnostics::IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(24),
                settle_lit_frames: Some(12),
                settle_rgb_frames: Some(9),
            },
            false,
        ));
        schema8_roi.push(fixture_record(
            9,
            TraceEventKind::IrFaceRoi {
                outcome: irlume_common::diagnostics::IrFaceRoiTraceOutcome::Applied,
                proactive: true,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            },
            false,
        ));
        let mut finished_v8 = finished_rec;
        finished_v8.sequence = 10;
        schema8_roi.push(finished_v8);
        let roi8_path = dir.join("schema-8-roi.jsonl");
        write(&roi8_path, &schema8_roi);
        let rendered8_roi = explain(&roi8_path, None).unwrap();
        assert!(rendered8_roi.starts_with(&format!(
            "Irlume diagnostic trace schema {CURRENT_TRACE_SCHEMA_VERSION}\n"
        )));
        assert!(
            rendered8_roi.contains("StageTiming { stage: IrFaceRoiSettle, elapsed_us: 1200000 }"),
            "{rendered8_roi}"
        );
        assert!(
            rendered8_roi.contains(
                "IrFaceRoi { outcome: Applied, proactive: false, settle_ir_frames: Some(24), settle_lit_frames: Some(12), settle_rgb_frames: Some(9) }"
            ),
            "{rendered8_roi}"
        );
        assert!(
            rendered8_roi.contains(
                "IrFaceRoi { outcome: Applied, proactive: true, settle_ir_frames: None, settle_lit_frames: None, settle_rgb_frames: None }"
            ),
            "{rendered8_roi}"
        );
        let mut schema7_roi = schema8_roi;
        for record in &mut schema7_roi {
            record.trace_schema = irlume_common::diagnostics::V7_TRACE_SCHEMA_VERSION;
        }
        let roi7_path = dir.join("schema-7-roi.jsonl");
        write(&roi7_path, &schema7_roi);
        assert!(explain(&roi7_path, None)
            .unwrap_err()
            .contains("unsupported trace schema"));

        let mut schema6_parked = schema7_parked;
        for record in &mut schema6_parked {
            record.trace_schema = V6_TRACE_SCHEMA_VERSION;
        }
        let parked6_path = dir.join("schema-6-parked.jsonl");
        write(&parked6_path, &schema6_parked);
        assert!(explain(&parked6_path, None)
            .unwrap_err()
            .contains("unsupported trace schema"));

        for schema in [
            V5_TRACE_SCHEMA_VERSION,
            irlume_common::diagnostics::V4_TRACE_SCHEMA_VERSION,
        ] {
            let mut older_records = records.clone();
            for record in &mut older_records {
                record.trace_schema = schema;
            }
            let older = dir.join(format!("older-{schema}.jsonl"));
            write(&older, &older_records);
            assert!(explain(&older, None)
                .unwrap_err()
                .contains("unsupported trace schema"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Schemas 6 and 7 add non-timing rate evidence, and schema 8 adds `IrFaceRoi`
    /// (ignored by the timing envelope) plus `IrFaceRoiSettle` (included in
    /// `stage_union_us`, excluded from `sequential_union_us`, and separate from
    /// `Finalization` containment).
    #[test]
    fn analyze_accepts_schemas_5_through_8_with_rate_evidence_and_roi_settle() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, CaptureSchedule, CaptureScheduleSource, IrFaceRoiTraceOutcome,
            RateEvidenceDecision, V6_TRACE_SCHEMA_VERSION, V7_TRACE_SCHEMA_VERSION,
            V8_TRACE_SCHEMA_VERSION,
        };
        let write = |path: &Path, records: &mut Vec<TraceRecord>| {
            records[0].operation_id = irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
            records.last_mut().unwrap().operation_id =
                irlume_common::diagnostics::OperationId::from_bytes([9; 16]);
            let mut bytes = Vec::new();
            for record in records.iter() {
                serde_json::to_writer(&mut bytes, record).unwrap();
                bytes.push(b'\n');
            }
            std::fs::write(path, bytes).unwrap();
        };
        let (dir, _sandbox) = sandbox("analyze-v6");
        for schema in [
            V5_TRACE_SCHEMA_VERSION,
            V6_TRACE_SCHEMA_VERSION,
            V7_TRACE_SCHEMA_VERSION,
            V8_TRACE_SCHEMA_VERSION,
            CURRENT_TRACE_SCHEMA_VERSION,
        ] {
            // Stream arm 30 ms after its start, the pair fill 8.417 s later.
            let mut records = vec![
                fixture_record(
                    0,
                    TraceEventKind::TraceStarted {
                        limits: TraceLimits::bounded(60_000),
                        warning: TraceWarning::PrivilegedDiagnosticOracle,
                    },
                    false,
                ),
                fixture_record(
                    0,
                    TraceEventKind::Shared {
                        transition: ShareSafeEventKind::CaptureScheduleSelected {
                            schedule: CaptureSchedule::Concurrent,
                            source: CaptureScheduleSource::StoredQualification,
                        },
                    },
                    false,
                ),
                fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::StreamArm,
                        elapsed_us: 30_000,
                    },
                    false,
                ),
                fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::RateEstablishment,
                        elapsed_us: 8_417_000,
                    },
                    false,
                ),
            ];
            // Only schema 6+ may carry rate evidence; schema 7+ may carry parked_startup_buffers.
            if schema >= V6_TRACE_SCHEMA_VERSION {
                let mut ev = rate_evidence(
                    CameraRoleLabel::Rgb,
                    RateEvidenceDecision::ProbeAdmitted,
                    5,
                    None,
                    0,
                    670_000,
                );
                if schema >= V7_TRACE_SCHEMA_VERSION {
                    if let TraceEventKind::RateEvidence {
                        parked_startup_buffers,
                        ..
                    } = &mut ev
                    {
                        *parked_startup_buffers = Some(2);
                    }
                }
                records.push(fixture_record(0, ev, false));
            }
            if schema >= V8_TRACE_SCHEMA_VERSION {
                records.push(fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::IrFaceRoiSettle,
                        elapsed_us: 1_200_000,
                    },
                    false,
                ));
                records.push(fixture_record(
                    0,
                    TraceEventKind::IrFaceRoi {
                        outcome: IrFaceRoiTraceOutcome::Applied,
                        proactive: false,
                        settle_ir_frames: Some(24),
                        settle_lit_frames: Some(12),
                        settle_rgb_frames: Some(9),
                    },
                    false,
                ));
                records.push(fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::StreamOwnerRelease,
                        elapsed_us: 10_000,
                    },
                    false,
                ));
                records.push(fixture_record(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::Finalization,
                        elapsed_us: 15_000,
                    },
                    false,
                ));
            }
            records.extend([
                fixture_record(
                    0,
                    TraceEventKind::Shared {
                        transition: ShareSafeEventKind::OperationFinished {
                            outcome: CategoricalOutcome::Completed,
                        },
                    },
                    false,
                ),
                fixture_record(
                    0,
                    TraceEventKind::Finished {
                        outcome: CategoricalOutcome::Completed,
                    },
                    true,
                ),
            ]);
            // The sequence is each record's place in the stream and the
            // monotonic time its end on the daemon's clock.
            let ends_us: &[u64] = if schema >= V8_TRACE_SCHEMA_VERSION {
                &[
                    900_000, 1_000_000, 1_030_000, 9_447_000, 9_447_010, 10_647_000, 10_647_010,
                    10_657_000, 10_662_000, 10_662_010, 10_662_020,
                ]
            } else if schema >= V6_TRACE_SCHEMA_VERSION {
                &[
                    900_000, 1_000_000, 1_030_000, 9_447_000, 9_447_010, 9_447_020, 9_447_030,
                ]
            } else {
                &[
                    900_000, 1_000_000, 1_030_000, 9_447_000, 9_447_020, 9_447_030,
                ]
            };
            for (index, record) in records.iter_mut().enumerate() {
                record.sequence = index as u64;
                record.monotonic_us = ends_us[index];
                record.trace_schema = schema;
            }
            // The stream's control group holds the terminal record.
            let path = dir.join(format!("trace-{schema}.jsonl"));
            write(&path, &mut records);
            let rendered = analyze(&path).unwrap();
            assert!(
                rendered.contains("  sequential_union_us=0\n"),
                "schema {schema} concurrent stages must keep sequential_union_us=0: {rendered}"
            );
            if schema >= V8_TRACE_SCHEMA_VERSION {
                assert!(
                    rendered.contains("  stage_union_us=9662000\n"),
                    "schema {schema}: {rendered}"
                );
                assert!(
                    rendered.contains("StreamArm..Finalization"),
                    "schema {schema}: {rendered}"
                );
                assert!(
                    rendered.contains("  finalization_us=15000 contains=StreamOwnerRelease\n"),
                    "schema {schema} Finalization must not absorb IrFaceRoiSettle: {rendered}"
                );
                assert!(!rendered.contains("IrFaceRoi {"), "{rendered}");
            } else {
                assert!(
                    rendered.contains("  stage_union_us=8447000\n"),
                    "schema {schema}: {rendered}"
                );
                assert!(
                    rendered.contains("StreamArm..RateEstablishment"),
                    "{rendered}"
                );
            }
            assert!(!rendered.contains("RateEvidence"), "{rendered}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn summary_arguments_require_jsonl_and_txt_output() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_summary_args(&s(&["trace", "summary", "capture.jsonl"])).unwrap(),
            (PathBuf::from("capture.jsonl"), None)
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output",
                "summary.txt",
            ]))
            .unwrap(),
            (
                PathBuf::from("capture.jsonl"),
                Some(PathBuf::from("summary.txt"))
            )
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output=summary.txt",
            ]))
            .unwrap(),
            (
                PathBuf::from("capture.jsonl"),
                Some(PathBuf::from("summary.txt"))
            )
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output=--output=report.txt",
            ]))
            .unwrap(),
            (
                PathBuf::from("capture.jsonl"),
                Some(PathBuf::from("--output=report.txt"))
            )
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output",
                "--output=report.txt",
            ]))
            .unwrap(),
            (
                PathBuf::from("capture.jsonl"),
                Some(PathBuf::from("--output=report.txt"))
            )
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output",
                "./--output=report.txt",
            ]))
            .unwrap(),
            (
                PathBuf::from("capture.jsonl"),
                Some(PathBuf::from("./--output=report.txt"))
            )
        );
        assert_eq!(
            parse_summary_args(&s(&["trace", "summary"])).unwrap_err(),
            "a .jsonl trace path is required"
        );
        assert_eq!(
            parse_summary_args(&s(&["trace", "summary", "--output", "summary.txt"])).unwrap_err(),
            "a .jsonl trace path is required"
        );
        assert_eq!(
            parse_summary_args(&s(&[
                "trace",
                "summary",
                "capture.jsonl",
                "--output",
                "summary.json",
            ]))
            .unwrap_err(),
            "--output must end in .txt"
        );
        assert!(parse_summary_args(&s(&[
            "trace",
            "summary",
            "capture.jsonl",
            "--output",
            "a.txt",
            "--output=b.txt",
        ]))
        .is_err());
        assert!(parse_summary_args(&s(&["trace", "summary", "capture.jsonl", "--bogus"])).is_err());
    }

    #[test]
    fn summary_writes_mode_0600_file_and_refuses_to_replace_existing() {
        use irlume_common::diagnostics::TraceMeasurement;

        let (dir, _sandbox) = sandbox("summary-publish");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let input = dir.join("trace.jsonl");
        let output = dir.join("summary.txt");
        let ctrl_id = OperationId::from_bytes([0x00; 16]);
        let op_id = OperationId::from_bytes([0xab; 16]);
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 0,
                monotonic_us: 0,
                utc_unix_ms: 1,
                operation_id: ctrl_id,
                operation: OperationClass::Status,
                event: TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                terminal: false,
            },
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 1,
                monotonic_us: 10_000,
                utc_unix_ms: 1,
                operation_id: op_id,
                operation: OperationClass::Authentication,
                event: TraceEventKind::Decision {
                    verdict: TraceVerdict::NoMatch,
                    measurements: vec![TraceMeasurement::new(
                        TraceMetric::MatchCosine,
                        0.812345,
                        Some(0.555555),
                    )
                    .unwrap()],
                },
                terminal: false,
            },
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 2,
                monotonic_us: 20_000,
                utc_unix_ms: 1,
                operation_id: op_id,
                operation: OperationClass::Authentication,
                event: TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                terminal: false,
            },
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 3,
                monotonic_us: 30_000,
                utc_unix_ms: 1,
                operation_id: ctrl_id,
                operation: OperationClass::Status,
                event: TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                terminal: true,
            },
        ];
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&input, &bytes).unwrap();

        let confirmation = summary(&input, Some(&output)).unwrap();
        assert!(
            confirmation
                .stdout
                .contains("Share-safe trace summary created:"),
            "{}",
            confirmation.stdout
        );
        assert!(
            confirmation.durability_warning.is_none(),
            "0700 parent directory must sync cleanly: {:?}",
            confirmation.durability_warning
        );
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let written = std::fs::read_to_string(&output).unwrap();
        assert!(
            written.contains(&format!(
                "Irlume share-safe trace summary (schema {CURRENT_TRACE_SCHEMA_VERSION})"
            )),
            "{written}"
        );
        assert!(!written.contains("0.812"), "{written}");
        assert!(!written.contains("MatchCosine"), "{written}");
        assert!(!written.contains("abababab"), "{written}");

        // Second call against the existing file must fail closed (RENAME_NOREPLACE)
        // and leave the existing contents untouched.
        let err = summary(&input, Some(&output)).unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(std::fs::read_to_string(&output).unwrap(), written);
    }

    #[test]
    fn summary_rejects_corrupted_and_non_monotonic_trace_files() {
        let (dir, _sandbox) = sandbox("summary-corrupt");
        let limits = TraceLimits::bounded(60_000);

        // Truncated trace (no terminal record).
        let truncated = dir.join("truncated.jsonl");
        let start = TraceRecord {
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
            sequence: 0,
            monotonic_us: 0,
            utc_unix_ms: 1,
            operation_id: OperationId::from_bytes([0x00; 16]),
            operation: OperationClass::Status,
            event: TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            terminal: false,
        };
        let mut raw = serde_json::to_vec(&start).unwrap();
        raw.push(b'\n');
        std::fs::write(&truncated, &raw).unwrap();
        assert!(summary(&truncated, None).is_err());

        // Non-monotonic timestamps within an operation.
        let non_mono = dir.join("non-monotonic.jsonl");
        let op_id = OperationId::from_bytes([0x33; 16]);
        let records = vec![
            start,
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 1,
                monotonic_us: 50_000,
                utc_unix_ms: 1,
                operation_id: op_id,
                operation: OperationClass::Authentication,
                event: TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                terminal: false,
            },
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 2,
                monotonic_us: 40_000,
                utc_unix_ms: 1,
                operation_id: op_id,
                operation: OperationClass::Authentication,
                event: TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                terminal: false,
            },
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: 3,
                monotonic_us: 60_000,
                utc_unix_ms: 1,
                operation_id: OperationId::from_bytes([0x00; 16]),
                operation: OperationClass::Status,
                event: TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                terminal: true,
            },
        ];
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        std::fs::write(&non_mono, &bytes).unwrap();
        let err = summary(&non_mono, None).unwrap_err();
        assert!(err.contains("not monotonic"), "{err}");
    }

    #[test]
    fn explain_ir_washout_reflects_applied_ir_face_roi_instead_of_not_tested() {
        use irlume_common::diagnostics::{
            CategoricalOutcome, IrFaceRoiTraceOutcome, OperationClass, OperationId,
            ShareSafeEventKind, TraceEventKind, TraceLimits, TraceRecord, TraceStage, TraceWarning,
            CURRENT_TRACE_SCHEMA_VERSION,
        };

        let make = |seq: u64, us: u64, op: [u8; 16], class: OperationClass, event| {
            let terminal = matches!(event, TraceEventKind::Finished { .. });
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: seq,
                monotonic_us: us,
                utc_unix_ms: 1,
                operation_id: OperationId::from_bytes(op),
                operation: class,
                event,
                terminal,
            }
        };

        let ctrl = [0x00; 16];
        let op_settled = [0x11; 16];
        let op_settle_stage_only = [0x22; 16];
        let op_zero_settle = [0x2a; 16];
        let op_rejected = [0x33; 16];
        let records = vec![
            make(
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits: TraceLimits::bounded(60_000),
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
            ),
            make(
                1,
                100_000,
                op_settled,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(20),
                    settle_lit_frames: Some(10),
                    settle_rgb_frames: Some(8),
                },
            ),
            make(
                2,
                110_000,
                op_settled,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
            ),
            make(
                3,
                200_000,
                op_settle_stage_only,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrFaceRoiSettle,
                    elapsed_us: 80_000,
                },
            ),
            make(
                4,
                210_000,
                op_settle_stage_only,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
            ),
            make(
                5,
                250_000,
                op_zero_settle,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(0),
                    settle_lit_frames: Some(0),
                    settle_rgb_frames: Some(0),
                },
            ),
            make(
                6,
                260_000,
                op_zero_settle,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
            ),
            make(
                7,
                300_000,
                op_rejected,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Rejected,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
            ),
            make(
                8,
                310_000,
                op_rejected,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
            ),
            make(
                9,
                320_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
            ),
        ];

        let rendered = render_timeline(&records, true);
        let washout_lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("IR face-region washout:"))
            .collect();
        assert_eq!(washout_lines.len(), 4, "{rendered}");
        assert!(
            washout_lines[0].ends_with(
                "; IR Face-AE ROI applied; drained 20 IR, 10 lit, 8 RGB; convergence unknown"
            ),
            "{:?}",
            washout_lines[0]
        );
        assert!(
            !washout_lines[0].contains("settled")
                && !washout_lines[0].contains("exposure response not tested"),
            "{:?}",
            washout_lines[0]
        );
        assert!(
            washout_lines[1].ends_with("; IR Face-AE ROI applied; convergence unknown"),
            "{:?}",
            washout_lines[1]
        );
        assert!(
            !washout_lines[1].contains("exposure response not tested"),
            "{:?}",
            washout_lines[1]
        );
        assert!(
            washout_lines[2].ends_with(
                "; IR Face-AE ROI applied; drained 0 IR, 0 lit, 0 RGB; convergence unknown"
            ),
            "settle_ir_frames=Some(0) must report drained counts with convergence unknown: {:?}",
            washout_lines[2]
        );
        assert!(
            washout_lines[3]
                .ends_with("; exposure response: no application observed in this window"),
            "{:?}",
            washout_lines[3]
        );
    }

    #[test]
    fn ir_washout_exposure_suffix_covers_unlit_frame_zero_error_and_dropped_events() {
        use irlume_common::diagnostics::{
            CategoricalOutcome, IrFaceRoiTraceOutcome, OperationClass, OperationId,
            ShareSafeEventKind, TraceEventKind, TraceLimits, TraceRecord, TraceWarning,
            CURRENT_TRACE_SCHEMA_VERSION,
        };

        let make = |seq: u64, mono: u64, op: [u8; 16], class: OperationClass, event| {
            let terminal = matches!(event, TraceEventKind::Finished { .. });
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: seq,
                monotonic_us: mono,
                utc_unix_ms: 1_700_000_000_000 + seq,
                operation_id: OperationId::from_bytes(op),
                operation: class,
                event,
                terminal,
            }
        };

        let ctrl = [0x00; 16];
        let op_unlit = [0x11; 16];
        let op_error = [0x22; 16];
        let op_untested = [0x33; 16];
        let limits = TraceLimits::bounded(60_000);

        let records = vec![
            make(
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
            ),
            make(
                1,
                10_000,
                op_unlit,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(1),
                    settle_lit_frames: Some(0),
                    settle_rgb_frames: Some(0),
                },
            ),
            make(
                2,
                15_000,
                op_unlit,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
            ),
            make(
                3,
                20_000,
                op_error,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
            ),
            make(
                4,
                25_000,
                op_error,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
            ),
            make(
                5,
                30_000,
                op_untested,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
            ),
            make(
                6,
                40_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
            ),
        ];

        let rendered = render_timeline(&records, true);
        let washout: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("IR face-region washout:"))
            .collect();
        assert_eq!(washout.len(), 3, "{rendered}");
        assert!(
            washout[0].ends_with(
                "; IR Face-AE ROI applied; drained 1 IR, 0 lit, 0 RGB; convergence unknown"
            ),
            "1/0/0 unlit drain must never claim settled: {:?}",
            washout[0]
        );
        assert!(!washout[0].contains("settled"), "{:?}", washout[0]);
        assert!(
            washout[1].ends_with("; IR Face-AE ROI applied; convergence unknown"),
            "drain error (None counts) must report convergence unknown: {:?}",
            washout[1]
        );
        assert!(
            washout[2].ends_with("; exposure response: no application observed in this window"),
            "{:?}",
            washout[2]
        );

        // With dropped events, absence of an IrFaceRoi record cannot claim "not tested".
        let mut dropped = records;
        dropped.insert(
            1,
            make(
                1,
                5_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::EventsDropped { count: 1 },
            ),
        );
        for (i, rec) in dropped.iter_mut().enumerate() {
            rec.sequence = i as u64;
        }
        let rendered_dropped = render_timeline(&dropped, true);
        let dropped_washout: Vec<&str> = rendered_dropped
            .lines()
            .filter(|line| line.contains("IR face-region washout:"))
            .collect();
        assert_eq!(dropped_washout.len(), 3, "{rendered_dropped}");
        assert!(
            dropped_washout[2]
                .ends_with("; exposure response unknown (events dropped before recording)"),
            "dropped events must suppress categorical 'exposure response not tested': {:?}",
            dropped_washout[2]
        );
    }

    #[test]
    fn offline_readers_reject_end_only_and_malformed_framing_but_accept_idle_pair() {
        use irlume_common::diagnostics::{
            CategoricalOutcome, OperationClass, OperationId, TraceEventKind, TraceLimits,
            TraceRecord, TraceWarning, CURRENT_TRACE_SCHEMA_VERSION,
        };

        let (dir, _sandbox) = sandbox("framing-readers");
        let limits = TraceLimits::bounded(60_000);
        let ctrl = OperationId::from_bytes([0x00; 16]);
        let rec = |sequence: u64, event: TraceEventKind, terminal: bool| TraceRecord {
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
            sequence,
            monotonic_us: sequence * 1000,
            utc_unix_ms: 1_700_000_000_000 + sequence,
            operation_id: ctrl,
            operation: OperationClass::Status,
            event,
            terminal,
        };
        let started = |seq| {
            rec(
                seq,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            )
        };
        let finished = |seq, terminal| {
            rec(
                seq,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                terminal,
            )
        };
        let write_case = |name: &str, recs: &[TraceRecord]| -> PathBuf {
            let path = dir.join(name);
            let mut body = Vec::new();
            for r in recs {
                serde_json::to_writer(&mut body, r).unwrap();
                body.push(b'\n');
            }
            std::fs::write(&path, body).unwrap();
            path
        };

        let end_only = write_case("end-only.jsonl", &[finished(0, true)]);
        let missing_start = write_case(
            "missing-start.jsonl",
            &[
                rec(
                    0,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::Detection,
                        elapsed_us: 100,
                    },
                    false,
                ),
                finished(1, true),
            ],
        );
        let dup_start = write_case(
            "dup-start.jsonl",
            &[started(0), started(1), finished(2, true)],
        );
        let nonterminal_finish = write_case(
            "nonterminal-finish.jsonl",
            &[started(0), finished(1, false), finished(2, true)],
        );
        for bad in [&end_only, &missing_start, &dup_start, &nonterminal_finish] {
            assert!(summary(bad, None).is_err(), "summary accepted {bad:?}");
            assert!(explain(bad, None).is_err(), "explain accepted {bad:?}");
            assert!(analyze(bad).is_err(), "analyze accepted {bad:?}");
        }

        let idle_pair = write_case("idle.jsonl", &[started(0), finished(1, true)]);
        assert!(summary(&idle_pair, None).is_ok());
        assert!(explain(&idle_pair, None).is_ok());
        assert!(analyze(&idle_pair).is_ok());
    }

    #[test]
    fn inline_flag_parsers_strip_at_most_one_prefix_and_validate_empty_values() {
        let s = |items: &[&str]| {
            items
                .iter()
                .map(|item| (*item).to_owned())
                .collect::<Vec<_>>()
        };

        // Record: nested --output= strips only once; nested --duration= fails; = inside path works.
        let rec_nested =
            parse_record_args(&s(&["trace", "record", "--output=--output=case.jsonl"])).unwrap();
        assert_eq!(
            rec_nested.output,
            Some(PathBuf::from("--output=case.jsonl"))
        );
        let rec_eq = parse_record_args(&s(&["trace", "--output=dir/a=b.jsonl"])).unwrap();
        assert_eq!(rec_eq.output, Some(PathBuf::from("dir/a=b.jsonl")));
        assert!(parse_record_args(&s(&["trace", "--duration=--duration=10s"])).is_err());
        assert!(parse_record_args(&s(&["trace", "--duration="])).is_err());
        assert!(parse_record_args(&s(&["trace", "--output="])).is_err());
        assert!(parse_record_args(&s(&["trace", "--output", ""])).is_err());

        // Analyze & explain: match summary single-prefix strip, = inside paths, reject empty.
        for (verb, parser) in [
            (
                "summary",
                parse_summary_args
                    as fn(&[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str>,
            ),
            (
                "analyze",
                parse_analyze_args
                    as fn(&[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str>,
            ),
            (
                "explain",
                parse_explain_args
                    as fn(&[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str>,
            ),
        ] {
            let nested = parser(&s(&[
                "trace",
                verb,
                "in.jsonl",
                "--output=--output=case.txt",
            ]))
            .unwrap_or_else(|e| panic!("{verb}: {e}"));
            assert_eq!(nested.1, Some(PathBuf::from("--output=case.txt")), "{verb}");
            let with_eq = parser(&s(&["trace", verb, "in.jsonl", "--output=a=b.txt"]))
                .unwrap_or_else(|e| panic!("{verb}: {e}"));
            assert_eq!(with_eq.1, Some(PathBuf::from("a=b.txt")), "{verb}");
            assert!(
                parser(&s(&["trace", verb, "in.jsonl", "--output="])).is_err(),
                "{verb}"
            );
            assert!(
                parser(&s(&["trace", verb, "in.jsonl", "--output", ""])).is_err(),
                "{verb}"
            );
        }
    }

    #[test]
    fn analyze_places_speculative_identity_at_worker_completion_not_vote5_consumption() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, CategoricalOutcome, OperationClass,
            OperationId, ShareSafeEventKind, SpeculativeIdentityOutcome, TraceEventKind,
            TraceLimits, TraceRecord, TraceWarning, CURRENT_TRACE_SCHEMA_VERSION,
        };

        let limits = TraceLimits::bounded(60_000);
        let ctrl = OperationId::from_bytes([0x00; 16]);
        let op = OperationId::from_bytes([0x55; 16]);
        let rec = |seq: u64, mono: u64, id: OperationId, class: OperationClass, event| {
            let terminal = matches!(event, TraceEventKind::Finished { .. });
            TraceRecord {
                trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
                sequence: seq,
                monotonic_us: mono,
                utc_unix_ms: 1_700_000_000_000 + seq,
                operation_id: id,
                operation: class,
                event,
                terminal,
            }
        };

        // Speculative worker runs [10_000..30_000] overlapping Vote-5 capture
        // [10_000..45_000], then Vote-5 consumes at t=70_000 without emitting
        // a misplaced IdentityInference at [50_000..70_000].
        let records = vec![
            rec(
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
            ),
            rec(
                1,
                10_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Concurrent,
                        source: CaptureScheduleSource::StoredQualification,
                    },
                },
            ),
            rec(
                2,
                30_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 20_000,
                },
            ),
            rec(
                3,
                45_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 35_000,
                },
            ),
            rec(
                4,
                70_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                },
            ),
            rec(
                5,
                75_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
            ),
            rec(
                6,
                80_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
            ),
        ];

        let analysis = render_analysis(&records);
        assert!(
            analysis.contains("10000..45000") && analysis.contains("stage_union_us=35000"),
            "worker [10000..30000] overlapped inside capture [10000..45000] must keep union=35000 (not shifted to 50000..70000): {analysis}"
        );
        assert!(
            analysis.contains("sequential_union_us=0"),
            "speculative concurrent stage must not count toward sequential_union_us: {analysis}"
        );
    }

    #[test]
    fn left_clipped_late_subscription_and_exact_boundary_are_distinguished() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, CategoricalOutcome, OperationClass,
            OperationId, ShareSafeEventKind, SpeculativeIdentityOutcome, TraceEventKind,
            TraceLimits, TraceRecord, TraceStage, TraceWarning, CURRENT_TRACE_SCHEMA_VERSION,
        };

        let limits = TraceLimits::bounded(60_000);
        let ctrl = OperationId::from_bytes([0x00; 16]);
        let op_clipped = OperationId::from_bytes([0xaa; 16]);
        let op_exact = OperationId::from_bytes([0xbb; 16]);
        let rec = |sequence: u64,
                   monotonic_us: u64,
                   operation_id: OperationId,
                   operation: OperationClass,
                   event: TraceEventKind| TraceRecord {
            trace_schema: CURRENT_TRACE_SCHEMA_VERSION,
            sequence,
            monotonic_us,
            utc_unix_ms: 1_700_000_000_000 + sequence,
            operation_id,
            operation,
            terminal: matches!(event, TraceEventKind::Finished { .. }),
            event,
        };

        // Late subscription: 20 ms stage finishes at +5 ms -> elapsed_us > monotonic_us.
        let clipped_records = vec![
            rec(
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
            ),
            rec(
                1,
                5_000,
                op_clipped,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 20_000,
                },
            ),
            rec(
                2,
                6_000,
                op_clipped,
                OperationClass::Authentication,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                },
            ),
            rec(
                3,
                7_000,
                op_clipped,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
            ),
            rec(
                4,
                8_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
            ),
        ];
        let clipped_analysis = render_analysis(&clipped_records);
        assert!(
            clipped_analysis.contains("window=left-clipped")
                && clipped_analysis.contains("observed_window_span_us=7000")
                && clipped_analysis.contains("observed_stage_union_us=5000")
                && clipped_analysis.contains("observed_residual_us=2000")
                && !clipped_analysis.contains("\n  span_us="),
            "left-clipped trace must not emit unqualified whole-operation span_us:\n{clipped_analysis}"
        );
        let clipped_timeline = render_timeline(&clipped_records, true);
        assert!(
            clipped_timeline
                .contains("no application observed in this window (incomplete operation)")
                && !clipped_timeline.contains("exposure response not tested"),
            "{clipped_timeline}"
        );

        // Exact boundary: elapsed_us == monotonic_us is NOT left-clipped.
        let exact_records = vec![
            rec(
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
            ),
            rec(
                1,
                1_000,
                op_exact,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Sequential,
                        source: CaptureScheduleSource::StoredQualification,
                    },
                },
            ),
            rec(
                2,
                5_000,
                op_exact,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 5_000,
                },
            ),
            rec(
                3,
                7_000,
                op_exact,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
            ),
            rec(
                4,
                8_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
            ),
        ];
        let exact_analysis = render_analysis(&exact_records);
        assert!(
            !exact_analysis.contains("left-clipped")
                && exact_analysis.contains("  span_us=7000\n")
                && exact_analysis.contains("  sequential_union_us=5000\n"),
            "exact boundary elapsed_us == monotonic_us must not be flagged left-clipped:\n{exact_analysis}"
        );

        // Schema 7 trace must say "not recorded by this schema", never "not tested".
        let mut v7 = exact_records;
        for record in &mut v7 {
            record.trace_schema = 7;
        }
        let v7_timeline = render_timeline(&v7, true);
        assert!(
            v7_timeline.contains("exposure response not recorded by this schema")
                && !v7_timeline.contains("exposure response not tested"),
            "{v7_timeline}"
        );
    }
}
